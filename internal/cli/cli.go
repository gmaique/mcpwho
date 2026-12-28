// Package cli implements the mcpwho command line.
package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/app"
	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/config"
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=...".
var Version = "dev"

const usage = `mcpwho - identity-attributing reverse proxy for MCP servers

Usage:
  mcpwho init [--output FILE] [--public-url URL] [--allow DOMAIN|EMAIL]... [--upstream NAME=URL[,TOKEN_ENV_VAR]]...
              [--aggregate yes|no] [--audit FILE]
  mcpwho serve --config FILE
  mcpwho audit verify FILE [--expect-head HASH] [--expect-records N]
  mcpwho audit report FILE [--agent GLOB] [--user GLOB] [--tool GLOB] [--since DURATION|RFC3339]
  mcpwho token mint --config FILE --agent ID --user ID [--upstream NAME] [--actor ID]... [--scope "a b"] [--ttl 10m]
  mcpwho version

"init" writes a starting configuration and asks for whatever the flags leave
out. It never asks for a secret: the file refers to environment variables.

"token mint" signs with an HS256 static key from the config. It exists for
local trials and tests; production tokens come from your authorization server.
`

// Run executes the command line and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunWithInput(args, os.Stdin, stdout, stderr)
}

// RunWithInput is Run with the source of interactive answers made explicit.
func RunWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "init":
		err = initCommand(args[1:], stdin, stdout, stderr)
	case "serve":
		err = serve(args[1:], stderr)
	case "audit":
		err = auditCommand(args[1:], stdout, stderr)
	case "token":
		err = tokenCommand(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "mcpwho", Version)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
	default:
		err = usageError("unknown command %q", args[0])
	}
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "mcpwho:", err)
	var ue *usageErr
	if errors.As(err, &ue) {
		return 2
	}
	return 1
}

type usageErr struct{ msg string }

func (e *usageErr) Error() string { return e.msg }

func usageError(format string, args ...any) error {
	return &usageErr{msg: fmt.Sprintf(format, args...) + " (see 'mcpwho help')"}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseInterleaved parses flags that may come before or after positional
// arguments and returns the positionals.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, &usageErr{msg: err.Error()}
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func serve(args []string, stderr io.Writer) error {
	fs := newFlagSet("serve", stderr)
	configPath := fs.String("config", "mcpwho.yaml", "path to the configuration file")
	if _, err := parseInterleaved(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	log := app.NewLogger(cfg.Log)
	app.Version = Version
	a, err := app.New(cfg, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runErr := a.Run(ctx)
	return errors.Join(runErr, a.Close())
}

func auditCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError("audit needs a subcommand: verify or report")
	}
	switch args[0] {
	case "verify":
		return auditVerify(args[1:], stdout, stderr)
	case "report":
		return auditReport(args[1:], stdout, stderr)
	default:
		return usageError("unknown audit subcommand %q", args[0])
	}
}

func auditVerify(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("audit verify", stderr)
	expectHead := fs.String("expect-head", "", "fail unless the last record has this hash")
	expectRecords := fs.Uint64("expect-records", 0, "fail unless the log holds at least this many records")
	files, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return usageError("audit verify takes exactly one file")
	}
	file, err := os.Open(files[0])
	if err != nil {
		return err
	}
	defer file.Close()

	summary, err := audit.Verify(file, nil)
	if err != nil {
		fmt.Fprintf(stdout, "FAILED after %d valid records\n", summary.Records)
		return err
	}
	if *expectHead != "" && !strings.EqualFold(*expectHead, summary.HeadHash) {
		return fmt.Errorf("chain is intact but its head is %s, not the expected %s: records were removed from or added to the end", summary.HeadHash, *expectHead)
	}
	if summary.Records < *expectRecords {
		return fmt.Errorf("chain is intact but holds %d records, fewer than the expected %d: records were removed from the end", summary.Records, *expectRecords)
	}
	fmt.Fprintf(stdout, "OK  records=%d  head=%s\n", summary.Records, summary.HeadHash)
	return nil
}

func auditReport(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("audit report", stderr)
	agent := fs.String("agent", "", "only this agent (glob)")
	user := fs.String("user", "", "only this user (glob)")
	tool := fs.String("tool", "", "only tools/call records for this tool (glob)")
	since := fs.String("since", "", "only records newer than a duration ago (24h) or an RFC 3339 time")
	files, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return usageError("audit report takes exactly one file")
	}
	filter := audit.Filter{Agent: *agent, User: *user, Tool: *tool}
	if *since != "" {
		if filter.Since, err = parseSince(*since, time.Now()); err != nil {
			return err
		}
	}
	file, err := os.Open(files[0])
	if err != nil {
		return err
	}
	defer file.Close()

	report := audit.NewReport(filter)
	summary, verifyErr := audit.Verify(file, report.Add)
	if verifyErr != nil {
		fmt.Fprintf(stdout, "chain: BROKEN (%v); the report covers the %d records before the break\n", verifyErr, summary.Records)
	} else {
		fmt.Fprintf(stdout, "chain: ok (%d records, head %s)\n", summary.Records, summary.HeadHash)
	}
	if err := report.Write(stdout); err != nil {
		return err
	}
	return verifyErr
}

func parseSince(value string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(value); err == nil {
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, usageError("--since: %q is neither a duration nor an RFC 3339 time", value)
	}
	return t, nil
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func tokenCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "mint" {
		return usageError("token needs the subcommand mint")
	}
	fs := newFlagSet("token mint", stderr)
	configPath := fs.String("config", "mcpwho.yaml", "configuration holding an HS256 static key")
	agent := fs.String("agent", "", "client_id claim: the agent")
	user := fs.String("user", "", "sub claim: the end user")
	upstream := fs.String("upstream", "", "upstream, or aggregate, whose resource URL becomes the audience (default: the first upstream)")
	scope := fs.String("scope", "", "space-separated scopes")
	ttl := fs.Duration("ttl", 10*time.Minute, "token lifetime")
	var actors stringList
	fs.Var(&actors, "actor", "RFC 8693 actor; repeat for a chain, current actor first")
	if _, err := parseInterleaved(fs, args[1:]); err != nil {
		return err
	}
	if *agent == "" || *user == "" {
		return usageError("token mint needs --agent and --user")
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	token, err := mint(cfg, mintRequest{
		Agent: *agent, User: *user, Upstream: *upstream, Scope: *scope, Actors: actors, TTL: *ttl, Now: time.Now(),
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, token)
	return nil
}

type mintRequest struct {
	Agent, User, Upstream, Scope string
	Actors                       []string
	TTL                          time.Duration
	Now                          time.Time
}

func mint(cfg *config.Config, req mintRequest) (string, error) {
	var key *config.StaticKey
	for i := range cfg.Auth.StaticKeys {
		if cfg.Auth.StaticKeys[i].Algorithm == "HS256" {
			key = &cfg.Auth.StaticKeys[i]
			break
		}
	}
	if key == nil {
		return "", errors.New("the configuration has no HS256 static key; token mint only works against a development configuration")
	}

	prefix := cfg.Upstreams[0].Prefix
	if req.Upstream != "" {
		found := false
		for _, u := range cfg.Upstreams {
			if u.Name == req.Upstream {
				prefix, found = u.Prefix, true
			}
		}
		// The aggregate is a resource of its own, with its own audience.
		if a := cfg.Aggregate; !found && a != nil && a.Name == req.Upstream {
			prefix, found = a.Prefix, true
		}
		if !found {
			return "", fmt.Errorf("no upstream or aggregate named %q in the configuration", req.Upstream)
		}
	}
	audience := cfg.PublicURL + prefix
	if prefix == "/" {
		audience = cfg.PublicURL
	}

	var jti [12]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	claims := jwt.MapClaims{
		"iss":       cfg.Auth.Issuer,
		"sub":       req.User,
		"client_id": req.Agent,
		"aud":       audience,
		"iat":       req.Now.Unix(),
		"exp":       req.Now.Add(req.TTL).Unix(),
		"jti":       hex.EncodeToString(jti[:]),
	}
	if req.Scope != "" {
		claims["scope"] = req.Scope
	}
	var act map[string]any
	for i := len(req.Actors) - 1; i >= 0; i-- {
		next := map[string]any{"sub": req.Actors[i]}
		if act != nil {
			next["act"] = act
		}
		act = next
	}
	if act != nil {
		claims["act"] = act
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	if key.KID != "" {
		token.Header["kid"] = key.KID
	}
	signed, err := token.SignedString([]byte(key.Secret))
	if err != nil {
		return "", fmt.Errorf("sign token: %w", err)
	}
	return signed, nil
}
