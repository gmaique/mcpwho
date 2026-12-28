package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/config"
)

const devConfig = `
public_url: http://127.0.0.1:18080
auth:
  issuer: https://idp.example.com
  static_keys:
    - kid: dev
      algorithm: HS256
      secret: 0123456789abcdef0123456789abcdef
upstreams:
  - name: demo
    prefix: /mcp/demo
    url: http://127.0.0.1:19101/mcp
  - name: tickets
    prefix: /mcp/tickets
    url: http://127.0.0.1:19102/mcp
`

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestTokenMintProducesTokensTheProxyAccepts(t *testing.T) {
	configPath := writeFile(t, "mcpwho.yaml", devConfig)
	code, stdout, stderr := run("token", "mint", "--config", configPath,
		"--agent", "support-bot", "--user", "alice", "--upstream", "tickets",
		"--actor", "support-bot", "--actor", "planner", "--scope", "mcp:call mcp:read", "--ttl", "2m")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	token := strings.TrimSpace(stdout)

	validator, err := auth.NewValidator(auth.Options{
		Issuer:     "https://idp.example.com",
		StaticKeys: []auth.StaticKey{{ID: "dev", Algorithm: "HS256", Secret: []byte("0123456789abcdef0123456789abcdef")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := validator.Validate(context.Background(), token, []string{"http://127.0.0.1:18080/mcp/tickets"})
	if err != nil {
		t.Fatalf("minted token was rejected: %v", err)
	}
	if id.Agent != "support-bot" || id.User != "alice" || strings.Join(id.Actors, ">") != "support-bot>planner" ||
		strings.Join(id.Scopes, ",") != "mcp:call,mcp:read" || id.TokenID == "" {
		t.Errorf("identity = %+v", id)
	}
	if _, err := validator.Validate(context.Background(), token, []string{"http://127.0.0.1:18080/mcp/demo"}); err == nil {
		t.Error("a token minted for one upstream was accepted for another")
	}
}

func TestTokenMintRefusesProductionConfigurations(t *testing.T) {
	configPath := writeFile(t, "mcpwho.yaml", `
public_url: https://mcp.example.com
auth:
  issuer: https://idp.example.com
  jwks_url: https://idp.example.com/jwks.json
upstreams:
  - {name: demo, prefix: /mcp/demo, url: "https://up.example.com/mcp"}
`)
	code, _, stderr := run("token", "mint", "--config", configPath, "--agent", "a", "--user", "u")
	if code != 1 || !strings.Contains(stderr, "no HS256 static key") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestMintExpiry(t *testing.T) {
	cfg, err := config.Parse([]byte(devConfig), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	token, err := mint(cfg, mintRequest{Agent: "a", User: "u", TTL: time.Minute, Now: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	validator, _ := auth.NewValidator(auth.Options{
		Issuer:     "https://idp.example.com",
		StaticKeys: []auth.StaticKey{{ID: "dev", Algorithm: "HS256", Secret: []byte("0123456789abcdef0123456789abcdef")}},
	})
	if _, err := validator.Validate(context.Background(), token, []string{"http://127.0.0.1:18080/mcp/demo"}); err == nil {
		t.Fatal("a token minted an hour ago with a one-minute lifetime was accepted")
	}
	if _, err := mint(cfg, mintRequest{Agent: "a", User: "u", Upstream: "nope", TTL: time.Minute, Now: time.Now()}); err == nil {
		t.Fatal("an unknown upstream was accepted")
	}
}

func writeAuditLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := audit.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	add := func(agent, user, tool, decision, reason, outcome string) {
		rec := &audit.Record{
			Time:  time.Now().UTC().Format(time.RFC3339Nano),
			Agent: agent, User: user, Upstream: "demo", Kind: "request", Method: "tools/call", Name: tool,
			Decision: decision, DenyReason: reason, Outcome: outcome, DurationMS: 4,
		}
		if err := w.Append(rec); err != nil {
			t.Fatal(err)
		}
	}
	add("support-bot", "alice", "echo", "allow", "", "ok")
	add("support-bot", "alice", "delete_record", "deny", "tool_not_allowed", "denied")
	add("ide-agent", "bob", "echo", "allow", "", "tool_error")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuditVerifyCommand(t *testing.T) {
	path := writeAuditLog(t)

	code, stdout, _ := run("audit", "verify", path)
	if code != 0 || !strings.HasPrefix(stdout, "OK  records=3  head=") {
		t.Fatalf("exit %d: %q", code, stdout)
	}
	head := strings.TrimSpace(stdout[strings.Index(stdout, "head=")+len("head="):])

	// Flags may follow the file name.
	if code, _, stderr := run("audit", "verify", path, "--expect-head", head, "--expect-records", "3"); code != 0 {
		t.Fatalf("anchored verification failed: %s", stderr)
	}

	data, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(data, []byte("\n"))

	t.Run("modified record", func(t *testing.T) {
		tampered := writeFile(t, "a.jsonl", strings.Replace(string(data), `"user":"alice"`, `"user":"carol"`, 1))
		code, stdout, stderr := run("audit", "verify", tampered)
		if code != 1 || !strings.Contains(stdout, "FAILED after 0 valid records") || !strings.Contains(stderr, "line 1") {
			t.Fatalf("exit %d: %q %q", code, stdout, stderr)
		}
	})
	t.Run("deleted record", func(t *testing.T) {
		thinned := writeFile(t, "b.jsonl", string(lines[0])+string(lines[2]))
		code, _, stderr := run("audit", "verify", thinned)
		if code != 1 || !strings.Contains(stderr, "line 2") {
			t.Fatalf("exit %d: %q", code, stderr)
		}
	})
	t.Run("truncated tail is caught by the anchored head", func(t *testing.T) {
		cut := writeFile(t, "c.jsonl", string(lines[0])+string(lines[1]))
		if code, _, _ := run("audit", "verify", cut); code != 0 {
			t.Fatal("a cut chain verifies on its own; that is the documented limit")
		}
		code, _, stderr := run("audit", "verify", "--expect-head", head, cut)
		if code != 1 || !strings.Contains(stderr, "removed from or added to the end") {
			t.Fatalf("exit %d: %q", code, stderr)
		}
		code, _, stderr = run("audit", "verify", "--expect-records", "3", cut)
		if code != 1 || !strings.Contains(stderr, "fewer than the expected 3") {
			t.Fatalf("exit %d: %q", code, stderr)
		}
	})
}

func TestAuditReportCommand(t *testing.T) {
	path := writeAuditLog(t)

	code, stdout, stderr := run("audit", "report", path)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"chain: ok (3 records", "records: 3", "support-bot", "ide-agent", "tool_not_allowed"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("report lacks %q:\n%s", want, stdout)
		}
	}

	code, stdout, _ = run("audit", "report", "--agent", "ide-*", "--since", "1h", path)
	if code != 0 || !strings.Contains(stdout, "records: 1 ") || strings.Contains(stdout, "support-bot") {
		t.Errorf("filtered report (exit %d):\n%s", code, stdout)
	}

	code, stdout, _ = run("audit", "report", path, "--user", "alice", "--tool", "delete_*")
	if code != 0 || !strings.Contains(stdout, "records: 1 ") || !strings.Contains(stdout, "delete_record") {
		t.Errorf("filtered report (exit %d):\n%s", code, stdout)
	}

	data, _ := os.ReadFile(path)
	tampered := writeFile(t, "t.jsonl", strings.Replace(string(data), `"name":"delete_record"`, `"name":"echo"`, 1))
	code, stdout, _ = run("audit", "report", tampered)
	if code != 1 || !strings.Contains(stdout, "chain: BROKEN") || !strings.Contains(stdout, "records: 1 ") {
		t.Errorf("report over a tampered log (exit %d):\n%s", code, stdout)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := [][]string{
		{},
		{"frobnicate"},
		{"audit"},
		{"audit", "verify"},
		{"audit", "report", "a", "b"},
		{"audit", "report", "x", "--since", "yesterday"},
		{"token"},
		{"token", "mint", "--agent", "a"},
		{"serve", "--no-such-flag"},
	}
	for _, args := range tests {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("mcpwho %s: exit %d, want 2", strings.Join(args, " "), code)
		}
	}
	if code, stdout, _ := run("version"); code != 0 || !strings.HasPrefix(stdout, "mcpwho ") {
		t.Errorf("version: exit %d, %q", code, stdout)
	}
	if code, _, stderr := run("serve", "--config", "/nonexistent/mcpwho.yaml"); code != 1 || !strings.Contains(stderr, "config") {
		t.Errorf("serve with a missing config: exit %d, %q", code, stderr)
	}
}

func TestTokenMintForTheAggregate(t *testing.T) {
	configPath := writeFile(t, "mcpwho.yaml", devConfig+"aggregate:\n  prefix: /mcp\n")
	code, stdout, stderr := run("token", "mint", "--config", configPath, "--agent", "ide", "--user", "alice", "--upstream", "all")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	validator, err := auth.NewValidator(auth.Options{
		Issuer:     "https://idp.example.com",
		StaticKeys: []auth.StaticKey{{ID: "dev", Algorithm: "HS256", Secret: []byte("0123456789abcdef0123456789abcdef")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(stdout)
	if _, err := validator.Validate(context.Background(), token, []string{"http://127.0.0.1:18080/mcp"}); err != nil {
		t.Errorf("token minted for the aggregate was rejected there: %v", err)
	}
	if _, err := validator.Validate(context.Background(), token, []string{"http://127.0.0.1:18080/mcp/demo"}); err == nil {
		t.Error("a token minted for the aggregate was accepted for an upstream")
	}
	if code, _, _ := run("token", "mint", "--config", configPath, "--agent", "ide", "--user", "alice", "--upstream", "nope"); code == 0 {
		t.Error("an unknown name was accepted")
	}
}

func runInput(input string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = RunWithInput(args, strings.NewReader(input), &out, &errOut)
	return code, out.String(), errOut.String()
}

// loadGenerated parses a file written by init the way serve would, with
// every referenced variable set.
func loadGenerated(t *testing.T, path string) *config.Config {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(data, func(string) (string, bool) { return "0123456789abcdef0123456789abcdef", true })
	if err != nil {
		t.Fatalf("generated configuration does not load: %v\n%s", err, data)
	}
	return cfg
}

func TestInitAsksForWhatIsMissingAndWritesALoadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpwho.yaml")
	answers := strings.Join([]string{
		"https://mcp.example.com/", // public URL, with a slash to trim
		"Example.com, Ana@Partner.org",
		"grafana", "https://grafana.internal/mcp", "", // default token variable
		"bad name", // refused, asked again
		"docs", "http://docs.internal:9000/mcp", "none",
		"", // end of the list
		"", // aggregate: default yes
		"", // audit: default
	}, "\n") + "\n"
	code, stdout, stderr := runInput(answers, "init", "--output", path)
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, stderr, stdout)
	}
	cfg := loadGenerated(t, path)

	if cfg.PublicURL != "https://mcp.example.com" || cfg.Listen != ":8080" {
		t.Errorf("public_url %q, listen %q", cfg.PublicURL, cfg.Listen)
	}
	if cfg.Login == nil || len(cfg.Login.AllowedDomains) != 1 || cfg.Login.AllowedDomains[0] != "example.com" ||
		len(cfg.Login.AllowedEmails) != 1 || cfg.Login.AllowedEmails[0] != "ana@partner.org" {
		t.Errorf("login: %+v", cfg.Login)
	}
	if len(cfg.Upstreams) != 2 {
		t.Fatalf("upstreams: %+v", cfg.Upstreams)
	}
	if up := cfg.Upstreams[0]; up.Name != "grafana" || up.Prefix != "/mcp/grafana" || up.URL != "https://grafana.internal/mcp" || up.BearerToken == "" {
		t.Errorf("first upstream: %+v", up)
	}
	if up := cfg.Upstreams[1]; up.Name != "docs" || up.BearerToken != "" {
		t.Errorf("second upstream: %+v", up)
	}
	if cfg.Aggregate == nil || cfg.Aggregate.Prefix != "/mcp" {
		t.Errorf("aggregate: %+v", cfg.Aggregate)
	}
	if cfg.Audit.Path != "mcpwho-audit.jsonl" || cfg.Policy.Default != "deny" {
		t.Errorf("audit %q, policy default %q", cfg.Audit.Path, cfg.Policy.Default)
	}

	raw, _ := os.ReadFile(path)
	for _, want := range []string{"${GOOGLE_CLIENT_SECRET}", "${GRAFANA_MCP_TOKEN}", "https://mcp.example.com/oauth/callback"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("file lacks %q", want)
		}
	}
	for _, want := range []string{"export GRAFANA_MCP_TOKEN=", "https://mcp.example.com/oauth/callback", "mcpwho serve --config " + path, "https://mcp.example.com/mcp/docs"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("next steps lack %q:\n%s", want, stdout)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("file mode: %v %v", info.Mode(), err)
	}
}

func TestInitFromFlagsAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.yaml")
	code, _, stderr := runInput("", "init", "--output", path, "--public-url", "http://localhost:18080",
		"--allow", "ana@example.com", "--upstream", "tickets=http://127.0.0.1:9000/mcp,TICKETS_TOKEN", "--audit", "/var/log/a.jsonl")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	cfg := loadGenerated(t, path)
	if cfg.Listen != "127.0.0.1:18080" {
		t.Errorf("listen %q: a localhost address should not be opened to the network", cfg.Listen)
	}
	if cfg.Aggregate != nil {
		t.Error("one upstream needs no aggregate address")
	}
	if len(cfg.Login.AllowedDomains) != 0 || cfg.Login.AllowedEmails[0] != "ana@example.com" {
		t.Errorf("login: %+v", cfg.Login)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `use ":18080"`) {
		t.Errorf("no hint about listening beyond this machine:\n%s", raw)
	}
	if !strings.Contains(string(raw), "bearer_token: ${TICKETS_TOKEN}") {
		t.Errorf("token variable not referenced:\n%s", raw)
	}
}

func TestInitAggregateCanBeDeclined(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.yaml")
	code, _, stderr := runInput("", "init", "--output", path, "--public-url", "https://mcp.example.com", "--allow", "example.com",
		"--upstream", "a=https://a.example/mcp", "--upstream", "b=https://b.example/mcp", "--aggregate", "no", "--audit", "audit.jsonl")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if cfg := loadGenerated(t, path); cfg.Aggregate != nil {
		t.Errorf("aggregate written though declined: %+v", cfg.Aggregate)
	}
}

func TestInitRefusals(t *testing.T) {
	dir := t.TempDir()
	existing := writeFile(t, "mcpwho.yaml", "keep me")
	base := []string{"--public-url", "https://mcp.example.com", "--allow", "example.com", "--audit", "a.jsonl"}
	tests := []struct {
		name  string
		args  []string
		input string
		want  string
	}{
		{"existing file", append([]string{"init", "--output", existing, "--upstream", "a=https://a.example/mcp"}, base...), "", "already exists"},
		{"public url with a path", []string{"init", "--output", filepath.Join(dir, "1.yaml"), "--public-url", "https://mcp.example.com/mcp"}, "", "without a path"},
		{"nobody allowed", []string{"init", "--output", filepath.Join(dir, "2.yaml"), "--public-url", "https://mcp.example.com", "--allow", "not a domain"}, "", "neither a domain"},
		{"malformed upstream", append([]string{"init", "--output", filepath.Join(dir, "3.yaml"), "--upstream", "a"}, base...), "", "NAME=URL"},
		{"upstream twice", append([]string{"init", "--output", filepath.Join(dir, "4.yaml"), "--upstream", "a=https://a.example/mcp", "--upstream", "a=https://b.example/mcp"}, base...), "", "listed twice"},
		{"name with the separator", append([]string{"init", "--output", filepath.Join(dir, "5.yaml"), "--upstream", "a__b=https://a.example/mcp"}, base...), "", "separates"},
		{"token variable that is a secret", append([]string{"init", "--output", filepath.Join(dir, "6.yaml"), "--upstream", "a=https://a.example/mcp,s3cr3t-value!"}, base...), "", "environment variable"},
		{"input ends early", []string{"init", "--output", filepath.Join(dir, "7.yaml")}, "https://mcp.example.com\n", "no answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runInput(tt.input, tt.args...)
			if code == 0 {
				t.Fatalf("accepted:\n%s", stdout)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr %q lacks %q", stderr, tt.want)
			}
		})
	}
	if data, _ := os.ReadFile(existing); string(data) != "keep me" {
		t.Errorf("existing file was changed: %q", data)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("refused runs left files behind: %v", entries)
	}
}
