package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/gmaique/mcpwho/internal/config"
	"github.com/gmaique/mcpwho/internal/proxy"
)

// initAnswers is what "mcpwho init" needs to know to write a configuration.
type initAnswers struct {
	publicURL string
	domains   []string
	emails    []string
	upstreams []initUpstream
	aggregate bool
	auditPath string
}

type initUpstream struct {
	name string
	url  string
	// tokenVar is the environment variable holding the upstream's bearer
	// token, or empty when the upstream needs none.
	tokenVar string
}

var (
	upstreamName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	envVarName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	domainName   = regexp.MustCompile(`^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	emailAddress = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// initCommand writes a starting configuration. Every answer can be given as
// a flag; the ones that are missing are asked on stdin. Secrets are never
// asked for: the file refers to environment variables, which is also why it
// can be written readable by others (a container user has to read it).
func initCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("init", stderr)
	output := fs.String("output", "mcpwho.yaml", "file to write; never overwritten")
	publicURL := fs.String("public-url", "", "address clients will use, such as https://mcp.example.com")
	auditPath := fs.String("audit", "", "path of the audit log")
	aggregate := fs.String("aggregate", "", "yes or no: one address that publishes every upstream's tools")
	var allow, upstreams listFlag
	fs.Var(&allow, "allow", "Google Workspace domain or e-mail address that may sign in; repeatable")
	fs.Var(&upstreams, "upstream", "NAME=URL or NAME=URL,TOKEN_ENV_VAR; repeatable")
	if extra, err := parseInterleaved(fs, args); err != nil {
		return err
	} else if len(extra) > 0 {
		return usageError("init takes no arguments, got %q", extra[0])
	}
	if _, err := os.Stat(*output); err == nil {
		return fmt.Errorf("%s already exists; choose another --output", *output)
	}

	ask := &asker{in: bufio.NewReader(stdin), out: stdout}
	var a initAnswers
	var err error

	if a.publicURL, err = ask.value(*publicURL, "Address clients will use to reach mcpwho", "http://localhost:8080", checkPublicURL); err != nil {
		return err
	}
	a.publicURL = strings.TrimRight(a.publicURL, "/")

	who := strings.Join(allow, ",")
	if who, err = ask.value(who, "Who may sign in: Google Workspace domains and/or e-mail addresses, separated by commas", "", checkAllowList); err != nil {
		return err
	}
	a.domains, a.emails = splitAllowList(who)

	if len(upstreams) > 0 {
		for _, raw := range upstreams {
			up, err := parseUpstreamFlag(raw)
			if err != nil {
				return err
			}
			a.upstreams = append(a.upstreams, up)
		}
	} else if a.upstreams, err = ask.upstreams(); err != nil {
		return err
	}
	if err := checkUpstreams(a.upstreams); err != nil {
		return err
	}

	if len(a.upstreams) > 1 {
		answer, err := ask.value(*aggregate, "Publish all of them at one address as well, with one sign-in? (yes/no)", "yes", checkYesNo)
		if err != nil {
			return err
		}
		a.aggregate = isYes(answer)
	}

	if a.auditPath, err = ask.value(*auditPath, "Audit log file", "mcpwho-audit.jsonl", checkPath); err != nil {
		return err
	}

	doc := renderConfig(a)
	// The file must be one mcpwho accepts. Variables are given a stand-in
	// value so that the check does not depend on the environment.
	if _, err := config.Parse([]byte(doc), func(string) (string, bool) { return "placeholder-placeholder-placeholder", true }); err != nil {
		return fmt.Errorf("the generated configuration is not valid, which is a bug in mcpwho: %w", err)
	}
	f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, doc); err != nil {
		return errors.Join(err, f.Close())
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprint(stdout, nextSteps(a, *output))
	return nil
}

// asker reads answers from stdin, one line each.
type asker struct {
	in  *bufio.Reader
	out io.Writer
}

// value returns given when it is set, and otherwise asks until check accepts
// the answer. An empty answer means the default.
func (a *asker) value(given, question, def string, check func(string) error) (string, error) {
	if given != "" {
		if err := check(given); err != nil {
			return "", &usageErr{msg: err.Error()}
		}
		return given, nil
	}
	for {
		if def != "" {
			fmt.Fprintf(a.out, "%s [%s]: ", question, def)
		} else {
			fmt.Fprintf(a.out, "%s: ", question)
		}
		line, err := a.line()
		if err != nil {
			return "", fmt.Errorf("no answer to %q: %w", question, err)
		}
		if line == "" {
			line = def
		}
		if err := check(line); err != nil {
			fmt.Fprintf(a.out, "  %v\n", err)
			continue
		}
		return line, nil
	}
}

func (a *asker) line() (string, error) {
	line, err := a.in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *asker) upstreams() ([]initUpstream, error) {
	fmt.Fprintln(a.out, "MCP servers to put behind mcpwho. An empty name ends the list.")
	var list []initUpstream
	for {
		fmt.Fprintf(a.out, "Name of MCP server %d (letters, digits, - and _): ", len(list)+1)
		name, err := a.line()
		if err != nil && len(list) == 0 {
			return nil, fmt.Errorf("no MCP server given: %w", err)
		}
		if name == "" {
			if len(list) == 0 {
				fmt.Fprintln(a.out, "  at least one is needed")
				continue
			}
			return list, nil
		}
		if !upstreamName.MatchString(name) {
			fmt.Fprintln(a.out, "  use 1 to 32 letters, digits, - or _")
			continue
		}
		address, err := a.value("", "  Its URL", "", checkUpstreamURL)
		if err != nil {
			return nil, err
		}
		tokenVar, err := a.value("", "  Environment variable with its bearer token, or none", defaultTokenVar(name), checkTokenVar)
		if err != nil {
			return nil, err
		}
		if tokenVar == "none" {
			tokenVar = ""
		}
		list = append(list, initUpstream{name: name, url: address, tokenVar: tokenVar})
	}
}

func defaultTokenVar(name string) string {
	return strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_MCP_TOKEN"
}

// parseUpstreamFlag reads NAME=URL or NAME=URL,TOKEN_ENV_VAR.
func parseUpstreamFlag(raw string) (initUpstream, error) {
	name, rest, ok := strings.Cut(raw, "=")
	if !ok {
		return initUpstream{}, usageError("--upstream %q: want NAME=URL or NAME=URL,TOKEN_ENV_VAR", raw)
	}
	up := initUpstream{name: name, url: rest}
	if i := strings.LastIndexByte(rest, ','); i >= 0 {
		up.url, up.tokenVar = rest[:i], rest[i+1:]
	}
	if !upstreamName.MatchString(up.name) {
		return initUpstream{}, usageError("--upstream %q: the name takes 1 to 32 letters, digits, - or _", raw)
	}
	if err := checkUpstreamURL(up.url); err != nil {
		return initUpstream{}, usageError("--upstream %q: %v", raw, err)
	}
	if up.tokenVar != "" && !envVarName.MatchString(up.tokenVar) {
		return initUpstream{}, usageError("--upstream %q: %q is not the name of an environment variable", raw, up.tokenVar)
	}
	return up, nil
}

func checkUpstreams(list []initUpstream) error {
	seen := map[string]bool{}
	for _, up := range list {
		if seen[up.name] {
			return usageError("MCP server %q is listed twice", up.name)
		}
		seen[up.name] = true
		if strings.Contains(up.name, proxy.DefaultSeparator) {
			return usageError("the name %q contains %q, which separates the server from the tool in the aggregate address", up.name, proxy.DefaultSeparator)
		}
	}
	return nil
}

func checkPublicURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an http(s) address", raw)
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("give the origin only (scheme and host), without a path: %q", raw)
	}
	return nil
}

func checkUpstreamURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an http(s) URL", raw)
	}
	return nil
}

func checkTokenVar(v string) error {
	if v == "none" || envVarName.MatchString(v) {
		return nil
	}
	return fmt.Errorf("%q is not the name of an environment variable (or none)", v)
}

func checkYesNo(v string) error {
	switch strings.ToLower(v) {
	case "y", "yes", "n", "no":
		return nil
	}
	return errors.New("answer yes or no")
}

func isYes(v string) bool { return strings.HasPrefix(strings.ToLower(v), "y") }

func checkPath(v string) error {
	if v == "" || strings.ContainsAny(v, "\n\r") {
		return errors.New("give a file path")
	}
	return nil
}

func checkAllowList(raw string) error {
	domains, emails := splitAllowList(raw)
	if len(domains)+len(emails) == 0 {
		return errors.New("give at least one domain (example.com) or address (ana@example.com); without one any Google account could sign in")
	}
	for _, d := range domains {
		if !domainName.MatchString(d) {
			return fmt.Errorf("%q is neither a domain nor an e-mail address", d)
		}
	}
	for _, e := range emails {
		if !emailAddress.MatchString(e) {
			return fmt.Errorf("%q is not an e-mail address", e)
		}
	}
	return nil
}

func splitAllowList(raw string) (domains, emails []string) {
	for _, item := range strings.Split(raw, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		switch {
		case item == "":
		case strings.Contains(item, "@"):
			emails = append(emails, item)
		default:
			domains = append(domains, item)
		}
	}
	return domains, emails
}

// listenAddress is the port of the public URL on every interface when the
// URL names one, and :8080 behind a TLS-terminating proxy otherwise.
func listenAddress(publicURL string) string {
	u, err := url.Parse(publicURL)
	if err != nil || u.Port() == "" {
		return ":8080"
	}
	if host := u.Hostname(); host == "localhost" || host == "127.0.0.1" {
		return "127.0.0.1:" + u.Port()
	}
	return ":" + u.Port()
}

func yamlList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = strconv.Quote(item)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func renderConfig(a initAnswers) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("# Written by \"mcpwho init\". Every key, with its default, is described in\n")
	p("# mcpwho.example.yaml. Secrets are read from the environment (${NAME}).\n\n")
	listen := listenAddress(a.publicURL)
	if strings.HasPrefix(listen, "127.0.0.1:") {
		p("# This machine only. In a container, or to serve other machines, use %s.\n", strconv.Quote(strings.TrimPrefix(listen, "127.0.0.1")))
	}
	p("listen: %s\n", strconv.Quote(listen))
	p("# The address clients use. Each MCP server's address is this plus its prefix.\n")
	p("public_url: %s\n\n", strconv.Quote(a.publicURL))

	p("# People sign in with Google; mcpwho issues the tokens the clients use.\n")
	p("# In the Google Cloud console, create an OAuth client of type \"Web\n")
	p("# application\" with this authorized redirect URI:\n")
	p("#   %s/oauth/callback\n", a.publicURL)
	p("login:\n")
	p("  provider: google\n")
	p("  client_id: ${GOOGLE_CLIENT_ID}\n")
	p("  client_secret: ${GOOGLE_CLIENT_SECRET}\n")
	if len(a.domains) > 0 {
		p("  allowed_domains: %s\n", yamlList(a.domains))
	}
	if len(a.emails) > 0 {
		p("  allowed_emails: %s\n", yamlList(a.emails))
	}
	p("  # Registered clients and refresh tokens (hashed), so that a restart does\n")
	p("  # not sign everybody out.\n")
	p("  state_file: mcpwho-state.json\n\n")

	p("auth:\n")
	p("  required_scopes: [mcp:call]\n")
	p("  scopes_supported: [mcp:call]\n\n")

	p("upstreams:\n")
	for _, up := range a.upstreams {
		p("  - name: %s\n", up.name)
		p("    prefix: /mcp/%s\n", up.name)
		p("    url: %s\n", strconv.Quote(up.url))
		if up.tokenVar != "" {
			p("    # mcpwho's own credential for this server. The client's token is never forwarded.\n")
			p("    bearer_token: ${%s}\n", up.tokenVar)
		}
	}
	p("\n")

	if a.aggregate {
		p("# One address for every server above: %s/mcp, where a tool is named\n", a.publicURL)
		p("# <server>__<tool>.\n")
		p("aggregate:\n")
		p("  prefix: /mcp\n\n")
	}

	p("audit:\n")
	p("  path: %s\n\n", strconv.Quote(a.auditPath))

	p("# Everyone who may sign in may call every tool, except the ones that look\n")
	p("# destructive. To restrict by person, add groups; see \"Policy\" in the README.\n")
	p("policy:\n")
	p("  default: deny\n")
	p("  rules:\n")
	p("    - users: [\"*\"]\n")
	p("      allow: [\"*\"]\n")
	p("    - agents: [\"*\"]\n")
	p("      deny: [\"delete_*\"]\n")
	return b.String()
}

func nextSteps(a initAnswers, output string) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	p("\nWrote %s.\n\n", output)
	p("1. In the Google Cloud console, create an OAuth client of type \"Web application\"\n")
	p("   with this authorized redirect URI:\n")
	p("     %s/oauth/callback\n", a.publicURL)
	p("2. Set the variables the file refers to:\n")
	p("     export GOOGLE_CLIENT_ID=...\n")
	p("     export GOOGLE_CLIENT_SECRET=...\n")
	for _, up := range a.upstreams {
		if up.tokenVar != "" {
			p("     export %s=...\n", up.tokenVar)
		}
	}
	p("3. Start it:\n")
	p("     mcpwho serve --config %s\n", output)
	p("4. Add it to an MCP client as an HTTP server:\n")
	if a.aggregate {
		p("     %s/mcp   (every server)\n", a.publicURL)
	}
	for _, up := range a.upstreams {
		p("     %s/mcp/%s\n", a.publicURL, up.name)
	}
	return b.String()
}
