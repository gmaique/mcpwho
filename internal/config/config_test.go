package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := values[name]
		return v, ok
	}
}

const minimal = `
public_url: https://mcp.example.com/
auth:
  issuer: https://idp.example.com
  jwks_url: https://idp.example.com/jwks.json
upstreams:
  - name: github
    prefix: /mcp/github/
    url: https://upstream.example.com/mcp
`

func TestDefaults(t *testing.T) {
	cfg, err := Parse([]byte(minimal), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]bool{
		"listen":                 cfg.Listen == ":8080",
		"public_url trimmed":     cfg.PublicURL == "https://mcp.example.com",
		"prefix trimmed":         cfg.Upstreams[0].Prefix == "/mcp/github",
		"jwks ttl":               cfg.Auth.JWKSCacheTTL == 10*time.Minute,
		"authorization servers":  len(cfg.Auth.AuthorizationServers) == 1 && cfg.Auth.AuthorizationServers[0] == "https://idp.example.com",
		"agent claims":           strings.Join(cfg.Auth.Claims.Agent, ",") == "client_id,azp",
		"user claim":             cfg.Auth.Claims.User == "sub",
		"identity header":        cfg.IdentityHeader.Name == "X-Mcpwho-Identity" && cfg.IdentityHeader.TTL == time.Minute,
		"policy default":         cfg.Policy.Default == "allow",
		"argument values off":    !cfg.Audit.LogArgumentValues,
		"unknown sessions":       cfg.Sessions.Unknown == "reject",
		"request limit":          cfg.Limits.MaxRequestBytes == 1<<20,
		"upstream header wait":   cfg.Upstreams[0].ResponseHeaderTimeout == 2*time.Minute,
		"shutdown grace":         cfg.Server.ShutdownTimeout == 15*time.Second,
		"log":                    cfg.Log.Level == "info" && cfg.Log.Format == "json",
		"metric label caps":      cfg.Metrics.MaxAgentLabels == 500 && cfg.Metrics.MaxToolLabels == 200,
		"no rate limits":         cfg.Policy.RateLimits.PerAgent == nil,
		"refresh interval":       cfg.Auth.JWKSMinRefreshInterval == 30*time.Second,
		"session ttl":            cfg.Sessions.TTL == 24*time.Hour,
		"inspect limit":          cfg.Limits.MaxInspectBytes == 4<<20,
		"audit path":             cfg.Audit.Path == "mcpwho-audit.jsonl",
		"read header timeout":    cfg.Server.ReadHeaderTimeout == 10*time.Second,
		"body read timeout":      cfg.Server.ReadTimeout == 30*time.Second,
		"idle timeout":           cfg.Server.IdleTimeout == 2*time.Minute,
		"session cap":            cfg.Sessions.Max == 100_000,
		"scope claim":            cfg.Auth.Claims.Scope == "scope",
		"identity header on":     !cfg.IdentityHeader.Disabled,
		"admin listener is off":  cfg.AdminListen == "",
		"no extra audiences":     len(cfg.Auth.ExtraAudiences) == 0,
		"leeway defaults to off": cfg.Auth.Leeway == 0,
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("default for %s is wrong", name)
		}
	}
}

func TestEnvironmentExpansion(t *testing.T) {
	doc := minimal + `
    bearer_token: ${UP_TOKEN}
    headers:
      X-Api-Key: "key-${UP_KEY}"
`
	cfg, err := Parse([]byte(doc), env(map[string]string{"UP_TOKEN": "t0ken", "UP_KEY": "k"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams[0].BearerToken != "t0ken" || cfg.Upstreams[0].Headers["X-Api-Key"] != "key-k" {
		t.Errorf("upstream = %+v", cfg.Upstreams[0])
	}

	_, err = Parse([]byte(doc), env(map[string]string{"UP_TOKEN": "t0ken"}))
	if err == nil || !strings.Contains(err.Error(), "UP_KEY") {
		t.Fatalf("err = %v, want one naming the unset variable", err)
	}
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{
			name: "misspelled key",
			doc:  minimal + "polcy:\n  default: deny\n",
			want: "polcy",
		},
		{
			name: "misspelled nested key",
			doc:  minimal + "policy:\n  rules:\n    - agents: [a]\n      alow: [x]\n",
			want: "alow",
		},
		{
			name: "no upstreams",
			doc:  "public_url: https://mcp.example.com\nauth:\n  issuer: https://i.example.com\n  jwks_url: https://i.example.com/j\n",
			want: "upstreams",
		},
		{
			name: "public_url with a path",
			doc:  strings.Replace(minimal, "https://mcp.example.com/", "https://mcp.example.com/base", 1),
			want: "public_url",
		},
		{
			name: "no keys",
			doc:  strings.Replace(minimal, "  jwks_url: https://idp.example.com/jwks.json\n", "", 1),
			want: "jwks_url or static_keys",
		},
		{
			name: "no issuer",
			doc:  strings.Replace(minimal, "  issuer: https://idp.example.com\n", "", 1),
			want: "auth.issuer",
		},
		{
			name: "duplicate prefix",
			doc:  minimal + "  - name: other\n    prefix: /mcp/github\n    url: https://b.example.com/mcp\n",
			want: "used twice",
		},
		{
			name: "reserved prefix",
			doc:  strings.Replace(minimal, "/mcp/github/", "/.well-known/x", 1),
			want: "reserved",
		},
		{
			name: "relative upstream url",
			doc:  strings.Replace(minimal, "https://upstream.example.com/mcp", "upstream:9000", 1),
			want: "upstreams[0].url",
		},
		{
			name: "identity header set as a static upstream header",
			doc:  minimal + "    headers:\n      x-mcpwho-identity: forged\n",
			want: "identity header",
		},
		{
			name: "two upstream credentials",
			doc:  minimal + "    bearer_token: a\n    headers:\n      authorization: Bearer b\n",
			want: "not both",
		},
		{
			name: "policy default",
			doc:  minimal + "policy:\n  default: maybe\n",
			want: "policy.default",
		},
		{
			name: "hs256 without secret",
			doc:  strings.Replace(minimal, "  jwks_url: https://idp.example.com/jwks.json\n", "  static_keys:\n    - kid: a\n      algorithm: HS256\n", 1),
			want: "needs secret",
		},
		{
			name: "static key algorithm",
			doc:  strings.Replace(minimal, "  jwks_url: https://idp.example.com/jwks.json\n", "  static_keys:\n    - kid: a\n      algorithm: none\n", 1),
			want: "algorithm",
		},
		{
			name: "bad duration",
			doc:  minimal + "sessions:\n  ttl: soon\n",
			want: "decode",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc), env(nil))
			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want one mentioning %q", err, tt.want)
			}
		})
	}
}

// The shipped configuration files must stay loadable.
func TestAllowedOrigins(t *testing.T) {
	cfg, err := Parse([]byte(minimal), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AllowedOrigins) != 0 {
		t.Errorf("allowed_origins defaults to %v, want none", cfg.AllowedOrigins)
	}

	cfg, err = Parse([]byte(minimal+"allowed_origins: [\"HTTPS://App.Example.com:443\", \"http://localhost:5173\"]\n"), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.AllowedOrigins, " "); got != "https://app.example.com http://localhost:5173" {
		t.Errorf("allowed_origins = %q, want them normalized", got)
	}

	for _, bad := range []string{"\"*\"", "app.example.com", "https://app.example.com/", "https://app.example.com/app", "\"null\"", "ftp://app.example.com"} {
		_, err := Parse([]byte(minimal+"allowed_origins: ["+bad+"]\n"), env(nil))
		if err == nil || !strings.Contains(err.Error(), "allowed_origins[0]") {
			t.Errorf("allowed_origins: [%s]: err = %v, want it to name allowed_origins[0]", bad, err)
		}
	}
}

func TestShippedConfigurations(t *testing.T) {
	values := env(map[string]string{
		"MCPWHO_DEV_SECRET":   strings.Repeat("s", 32),
		"DEMO_UPSTREAM_TOKEN": "x",
		"GITHUB_MCP_TOKEN":    "x",
		"TICKETS_API_KEY":     "x",
		"GOOGLE_CLIENT_ID":    "id", "GOOGLE_CLIENT_SECRET": "secret", "GRAFANA_MCP_TOKEN": "x",
		"METRICS_KEY_A": "a", "METRICS_KEY_B": "b", "METRICS_KEY_C": "c",
		"MCPWHO_ALLOWED_EMAIL": "someone@example.com",
	})
	for _, path := range []string{"../../examples/mcpwho.yaml", "../../mcpwho.example.yaml", "../../examples/team.yaml", "../../examples/login.yaml", "../../examples/google-local.yaml", "../../examples/compose/mcpwho.yaml", "../../examples/compose/google.yaml"} {
		t.Run(path, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := Parse(data, values)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Upstreams) == 0 || len(cfg.Policy.Rules) == 0 {
				t.Errorf("parsed configuration looks empty: %+v", cfg)
			}
		})
	}
}

func TestReferenceConfigurationValues(t *testing.T) {
	data, err := os.ReadFile("../../mcpwho.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data, env(map[string]string{"GITHUB_MCP_TOKEN": "gh", "TICKETS_API_KEY": "tk"}))
	if err != nil {
		t.Fatal(err)
	}
	limit := cfg.Policy.RateLimits.PerAgentTool
	if limit == nil || limit.Rate != 60 || limit.Per != time.Minute || limit.Burst != 10 {
		t.Errorf("per_agent_tool = %+v", limit)
	}
	if cfg.Upstreams[1].Headers["X-Api-Key"] != "tk" || cfg.Upstreams[0].BearerToken != "gh" {
		t.Errorf("upstream credentials were not read")
	}
	if len(cfg.AllowedOrigins) != 0 {
		t.Errorf("the reference configuration allows origins %v; the documented default is none", cfg.AllowedOrigins)
	}
	if cfg.Auth.Leeway != 30*time.Second || cfg.AdminListen != "127.0.0.1:9090" {
		t.Errorf("leeway = %v, admin = %q", cfg.Auth.Leeway, cfg.AdminListen)
	}
}

const pooled = `
public_url: https://mcp.example.com
auth:
  issuer: https://idp.example.com
  jwks_url: https://idp.example.com/jwks.json
upstreams:
  - name: metrics
    prefix: /mcp/metrics
    url: https://upstream.example.com/mcp
    headers:
      X-Team: platform
    credentials:
      - name: a
        bearer_token: ${KEY_A}
      - name: b
        headers:
          X-Api-Key: ${KEY_B}
`

func TestCredentialPool(t *testing.T) {
	cfg, err := Parse([]byte(pooled), env(map[string]string{"KEY_A": "ka", "KEY_B": "kb"}))
	if err != nil {
		t.Fatal(err)
	}
	u := cfg.Upstreams[0]
	if len(u.Credentials) != 2 || u.Credentials[0].BearerToken != "ka" || u.Credentials[1].Headers["X-Api-Key"] != "kb" {
		t.Errorf("credentials = %+v", u.Credentials)
	}
	if u.CredentialCooldown != time.Minute {
		t.Errorf("credential_cooldown defaults to %v, want 1m", u.CredentialCooldown)
	}

	bad := map[string]string{
		"with bearer_token":  strings.Replace(pooled, "    headers:\n      X-Team: platform\n", "    bearer_token: x\n", 1),
		"duplicate name":     strings.Replace(pooled, "name: b", "name: a", 1),
		"name with a space":  strings.Replace(pooled, "name: b", "name: \"b c\"", 1),
		"empty credential":   pooled + "      - name: c\n",
		"two authorizations": pooled + "      - name: c\n        bearer_token: x\n        headers:\n          authorization: Basic y\n",
		"identity header":    pooled + "      - name: c\n        headers:\n          X-Mcpwho-Identity: y\n",
		"negative cooldown":  pooled + "    credential_cooldown: -1s\n",
	}
	for name, doc := range bad {
		if doc == pooled {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := Parse([]byte(doc), env(map[string]string{"KEY_A": "ka", "KEY_B": "kb"})); err == nil || !strings.Contains(err.Error(), "upstreams[0]") {
			t.Errorf("%s: err = %v, want one naming upstreams[0]", name, err)
		}
	}
}

const withLogin = `
public_url: https://mcp.example.com
login:
  client_id: ${GID}
  client_secret: ${GSECRET}
  allowed_domains: [Example.com]
  allowed_emails: [Dana@Example.org]
upstreams:
  - name: metrics
    prefix: /mcp/metrics
    url: https://upstream.example.com/mcp
`

func TestLogin(t *testing.T) {
	values := env(map[string]string{"GID": "id", "GSECRET": "secret"})
	cfg, err := Parse([]byte(withLogin), values)
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.Login
	checks := map[string]bool{
		"provider":           l.Provider == "google",
		"secrets expanded":   l.ClientID == "id" && l.ClientSecret == "secret",
		"lists lower-cased":  l.AllowedDomains[0] == "example.com" && l.AllowedEmails[0] == "dana@example.org",
		"lifetimes":          l.AccessTokenTTL == time.Hour && l.RefreshTokenTTL == 7*24*time.Hour,
		"issuer is itself":   cfg.Auth.Issuer == "https://mcp.example.com",
		"one auth server":    len(cfg.Auth.AuthorizationServers) == 1 && cfg.Auth.AuthorizationServers[0] == "https://mcp.example.com",
		"agent is client_id": strings.Join(cfg.Auth.Claims.Agent, ",") == "client_id",
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("%s: unexpected value in %+v / %+v", name, l, cfg.Auth)
		}
	}

	bad := map[string]struct{ doc, want string }{
		"nobody admitted": {strings.Replace(strings.Replace(withLogin, "  allowed_domains: [Example.com]\n", "", 1), "  allowed_emails: [Dana@Example.org]\n", "", 1), "any Google account"},
		"no secret":       {strings.Replace(withLogin, "  client_secret: ${GSECRET}\n", "", 1), "client_secret"},
		"other provider":  {strings.Replace(withLogin, "login:\n", "login:\n  provider: okta\n", 1), "login.provider"},
		"domain is email": {strings.Replace(withLogin, "[Example.com]", "[\"@example.com\"]", 1), "allowed_domains[0]"},
		"email is glob":   {strings.Replace(withLogin, "[Dana@Example.org]", "[\"*@example.org\"]", 1), "allowed_emails[0]"},
		"second issuer":   {withLogin + "auth:\n  issuer: https://idp.example.com\n", "auth.issuer"},
		"foreign keys":    {withLogin + "auth:\n  jwks_url: https://idp.example.com/jwks.json\n", "jwks_url and static_keys"},
		"user claim":      {withLogin + "auth:\n  claims:\n    user: email\n", "auth.claims.user"},
		"reserved prefix": {strings.Replace(withLogin, "/mcp/metrics", "/oauth/x", 1), "reserved"},
		"scope lockout":   {withLogin + "auth:\n  required_scopes: [mcp:call]\n", "no token could carry it"},
		"shared key file": {strings.Replace(withLogin, "login:\n", "login:\n  signing_key_file: /k.pem\n", 1) + "identity_header:\n  signing_key_file: /k.pem\n", "must not be the same file"},
	}
	for name, tc := range bad {
		if tc.doc == withLogin {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := Parse([]byte(tc.doc), values); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", name, err, tc.want)
		}
	}
}

// With login the user is a lower-cased address, so patterns written with
// capitals are folded at load. Otherwise a deny rule naming "Bob@Example.com"
// would never match and would fail open.
func TestLoginLowerCasesUserPatterns(t *testing.T) {
	policy := "policy:\n  groups:\n    sre: [Alice@Example.com]\n  rules:\n    - users: [Bob@Example.com]\n      deny: [\"*\"]\n    - groups: [sre]\n      allow: [\"*\"]\n"
	cfg, err := Parse([]byte(withLogin+policy), env(map[string]string{"GID": "id", "GSECRET": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Policy.Groups["sre"][0]; got != "alice@example.com" {
		t.Errorf("group member = %q", got)
	}
	if got := cfg.Policy.Rules[0].Users[0]; got != "bob@example.com" {
		t.Errorf("rule user = %q", got)
	}

	// Without login, users are whatever the issuer puts in the token and
	// case is left alone.
	cfg, err = Parse([]byte(minimal+policy), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Policy.Rules[0].Users[0]; got != "Bob@Example.com" {
		t.Errorf("rule user without login = %q, want it untouched", got)
	}
}

func TestPolicyGroupsAreRead(t *testing.T) {
	doc := minimal + "policy:\n  groups:\n    sre: [alice@example.com]\n  rules:\n    - groups: [sre]\n      allow: [\"*\"]\n"
	cfg, err := Parse([]byte(doc), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Policy.Groups["sre"]; len(got) != 1 || got[0] != "alice@example.com" {
		t.Errorf("groups = %v", cfg.Policy.Groups)
	}
	if got := cfg.Policy.Rules[0].Groups; len(got) != 1 || got[0] != "sre" {
		t.Errorf("rule groups = %v", got)
	}
}

const aggregated = `
public_url: https://mcp.example.com
auth:
  issuer: https://idp.example.com
  jwks_url: https://idp.example.com/jwks
upstreams:
  - name: grafana
    prefix: /mcp/grafana
    url: http://127.0.0.1:9001/mcp
  - name: metrics
    prefix: /mcp/metrics
    url: http://127.0.0.1:9002/mcp
aggregate:
  prefix: /mcp
`

func TestAggregate(t *testing.T) {
	cfg, err := Parse([]byte(aggregated), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Aggregate
	if a.Name != "all" || a.Separator != "__" || a.Timeout != 10*time.Second || strings.Join(a.Upstreams, ",") != "grafana,metrics" {
		t.Errorf("defaults = %+v", a)
	}

	bad := map[string]string{
		"no prefix":              strings.Replace(aggregated, "  prefix: /mcp\n", "  name: all\n", 1),
		"prefix of an upstream":  strings.Replace(aggregated, "  prefix: /mcp\n", "  prefix: /mcp/grafana\n", 1),
		"reserved prefix":        strings.Replace(aggregated, "  prefix: /mcp\n", "  prefix: /oauth\n", 1),
		"name of an upstream":    aggregated + "  name: metrics\n",
		"unknown upstream":       aggregated + "  upstreams: [grafana, nope]\n",
		"upstream twice":         aggregated + "  upstreams: [grafana, grafana]\n",
		"separator in a name":    strings.Replace(aggregated, "name: metrics", "name: team__metrics", 1),
		"separator with a space": aggregated + "  separator: \"a b\"\n",
		"negative timeout":       aggregated + "  timeout: -1s\n",
		"name with a dot":        strings.Replace(aggregated, "name: metrics", "name: metrics.v2", 1),
		"names that collide":     strings.Replace(aggregated, "name: metrics", "name: grafana_", 1),
		"rule on the aggregate":  aggregated + "policy:\n  rules:\n    - agents: [\"*\"]\n      upstreams: [all]\n      deny: [\"delete_*\"]\n",
		"rule on no upstream":    aggregated + "policy:\n  rules:\n    - agents: [\"*\"]\n      upstreams: [grafanna]\n      deny: [\"delete_*\"]\n",
	}
	ruled := aggregated + "policy:\n  rules:\n    - agents: [\"*\"]\n      upstreams: [\"graf*\"]\n      deny: [\"delete_*\"]\n"
	if _, err := Parse([]byte(ruled), env(nil)); err != nil {
		t.Errorf("a rule on an upstream behind the aggregate was refused: %v", err)
	}
	for name, doc := range bad {
		if doc == aggregated {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := Parse([]byte(doc), env(nil)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoginAllowListsExpandEnvironment(t *testing.T) {
	doc := strings.Replace(withLogin, "allowed_emails: [", "allowed_emails: [\"${WHO}\", ", 1)
	if doc == withLogin {
		t.Fatal("the replacement did not apply")
	}
	values := map[string]string{"GID": "id", "GSECRET": "secret", "WHO": "Erin@Example.org"}
	cfg, err := Parse([]byte(doc), env(values))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Login.AllowedEmails[0] != "erin@example.org" {
		t.Errorf("allowed_emails[0] = %q", cfg.Login.AllowedEmails[0])
	}
	delete(values, "WHO")
	if _, err := Parse([]byte(doc), env(values)); err == nil {
		t.Error("an unset variable in the allow list was accepted")
	}
}
