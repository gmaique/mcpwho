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
	})
	for _, path := range []string{"../../examples/mcpwho.yaml", "../../mcpwho.example.yaml"} {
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
