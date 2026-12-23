// Package config loads and validates the YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/gmaique/mcpwho/internal/glob"
	"github.com/gmaique/mcpwho/internal/mcp"
)

// Config is the whole configuration file.
type Config struct {
	// Listen is the address MCP clients connect to.
	Listen string `yaml:"listen"`
	// AdminListen, when set, moves /metrics and /healthz to a separate
	// listener so they are not reachable by MCP clients.
	AdminListen string `yaml:"admin_listen"`
	// PublicURL is the origin clients use to reach the proxy. Resource
	// identifiers (and therefore expected token audiences) derive from it.
	PublicURL string `yaml:"public_url"`
	// AllowedOrigins are the web origins (scheme://host[:port]) accepted in
	// the Origin header of requests to MCP endpoints. Empty means every
	// request that carries an Origin header is refused.
	AllowedOrigins []string `yaml:"allowed_origins"`

	Auth Auth `yaml:"auth"`
	// Login, when set, makes the proxy its own authorization server: people
	// sign in with a Google account and the proxy issues the access tokens.
	// It replaces auth.issuer and the keys under auth.
	Login          *Login         `yaml:"login"`
	IdentityHeader IdentityHeader `yaml:"identity_header"`
	Upstreams      []Upstream     `yaml:"upstreams"`
	// Aggregate, when set, publishes the tools of several upstreams at one
	// more address, with one sign-in for all of them.
	Aggregate *Aggregate `yaml:"aggregate"`
	Audit     Audit      `yaml:"audit"`
	Policy    Policy     `yaml:"policy"`
	Sessions  Sessions   `yaml:"sessions"`
	Limits    Limits     `yaml:"limits"`
	Metrics   Metrics    `yaml:"metrics"`
	Server    Server     `yaml:"server"`
	Log       Log        `yaml:"log"`
}

// Auth configures token validation.
type Auth struct {
	Issuer                 string        `yaml:"issuer"`
	JWKSURL                string        `yaml:"jwks_url"`
	JWKSCacheTTL           time.Duration `yaml:"jwks_cache_ttl"`
	JWKSMinRefreshInterval time.Duration `yaml:"jwks_min_refresh_interval"`
	StaticKeys             []StaticKey   `yaml:"static_keys"`
	Leeway                 time.Duration `yaml:"leeway"`
	// ExtraAudiences are accepted in addition to each route's own resource
	// URL, for authorization servers that cannot issue per-resource
	// audiences.
	ExtraAudiences       []string `yaml:"extra_audiences"`
	AuthorizationServers []string `yaml:"authorization_servers"`
	RequiredScopes       []string `yaml:"required_scopes"`
	ScopesSupported      []string `yaml:"scopes_supported"`
	Claims               Claims   `yaml:"claims"`
}

// Login configures the built-in authorization server.
type Login struct {
	// Provider is the identity provider people sign in with. Only "google".
	Provider     string `yaml:"provider"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	// AllowedDomains admits every account of these Google Workspace
	// organizations. AllowedEmails admits single accounts. At least one of
	// the two is required: without them any Google account could sign in.
	AllowedDomains []string `yaml:"allowed_domains"`
	AllowedEmails  []string `yaml:"allowed_emails"`
	// SigningKeyFile holds the EC P-256 key that signs access tokens. Without
	// it a key is generated at start and every token dies with the process.
	SigningKeyFile string `yaml:"signing_key_file"`
	// StateFile keeps registered clients and refresh tokens (hashed) across
	// restarts. Without it they are held in memory.
	StateFile       string        `yaml:"state_file"`
	AccessTokenTTL  time.Duration `yaml:"access_token_ttl"`
	RefreshTokenTTL time.Duration `yaml:"refresh_token_ttl"`
	// Endpoints overrides the provider's addresses. It exists for tests and
	// for the demo; Google's are the default.
	Endpoints LoginEndpoints `yaml:"endpoints"`
}

// LoginEndpoints are the identity provider's addresses.
type LoginEndpoints struct {
	AuthorizationURL string   `yaml:"authorization_url"`
	TokenURL         string   `yaml:"token_url"`
	JWKSURL          string   `yaml:"jwks_url"`
	Issuers          []string `yaml:"issuers"`
}

// StaticKey is a verification key held in the configuration.
type StaticKey struct {
	KID           string `yaml:"kid"`
	Algorithm     string `yaml:"algorithm"`
	Secret        string `yaml:"secret"`
	PublicKeyFile string `yaml:"public_key_file"`
}

// Claims maps token claims to identity fields.
type Claims struct {
	Agent []string `yaml:"agent"`
	User  string   `yaml:"user"`
	Scope string   `yaml:"scope"`
}

// IdentityHeader configures the signed assertion sent to upstreams.
type IdentityHeader struct {
	Disabled       bool          `yaml:"disabled"`
	Name           string        `yaml:"name"`
	TTL            time.Duration `yaml:"ttl"`
	SigningKeyFile string        `yaml:"signing_key_file"`
}

// Upstream is one MCP server behind the proxy.
// Aggregate is one address for the tools of several upstreams. A tool is
// published there as <upstream><separator><tool>; policy, rate limits and
// the audit log keep working on the upstream and the tool's own name.
type Aggregate struct {
	// Name identifies the aggregate in the audit log and on the consent page.
	Name   string `yaml:"name"`
	Prefix string `yaml:"prefix"`
	// Upstreams are the names of the upstreams behind it; all of them when
	// empty.
	Upstreams []string `yaml:"upstreams"`
	Separator string   `yaml:"separator"`
	// Timeout bounds each upstream's part of a tools/list, and the handshake
	// that opens a session on an upstream.
	Timeout time.Duration `yaml:"timeout"`
}

type Upstream struct {
	Name   string `yaml:"name"`
	Prefix string `yaml:"prefix"`
	URL    string `yaml:"url"`
	// BearerToken is the proxy's own credential for this upstream.
	BearerToken string `yaml:"bearer_token"`
	// Headers are sent with every call to this upstream, whichever
	// credential is used.
	Headers map[string]string `yaml:"headers"`
	// Credentials is a pool of accounts for this upstream, used in turn. It
	// replaces BearerToken.
	Credentials []Credential `yaml:"credentials"`
	// CredentialCooldown is how long a credential is set aside after the
	// upstream answers 429, 401 or 403 to it without a Retry-After.
	CredentialCooldown time.Duration `yaml:"credential_cooldown"`
	// ResponseHeaderTimeout bounds how long the upstream may take to start
	// responding. It does not bound the length of a stream.
	ResponseHeaderTimeout time.Duration `yaml:"response_header_timeout"`
}

// Credential is one account of an upstream's pool.
type Credential struct {
	// Name appears in the audit log and in metrics.
	Name        string            `yaml:"name"`
	BearerToken string            `yaml:"bearer_token"`
	Headers     map[string]string `yaml:"headers"`
}

// Audit configures the audit log.
type Audit struct {
	Path string `yaml:"path"`
	// LogArgumentValues stores raw tool arguments. Off by default: arguments
	// routinely contain personal data and secrets.
	LogArgumentValues bool `yaml:"log_argument_values"`
	Sync              bool `yaml:"sync"`
}

// Policy configures tool access and rate limits.
type Policy struct {
	Default string `yaml:"default"`
	// Groups maps a group name to the users (globs) that belong to it.
	Groups     map[string][]string `yaml:"groups"`
	Rules      []Rule              `yaml:"rules"`
	RateLimits RateLimits          `yaml:"rate_limits"`
}

// Rule is one policy rule.
type Rule struct {
	Agents    []string `yaml:"agents"`
	Users     []string `yaml:"users"`
	Groups    []string `yaml:"groups"`
	Upstreams []string `yaml:"upstreams"`
	Allow     []string `yaml:"allow"`
	Deny      []string `yaml:"deny"`
}

// RateLimits holds the three token buckets.
type RateLimits struct {
	PerAgent     *RateLimit `yaml:"per_agent"`
	PerUser      *RateLimit `yaml:"per_user"`
	PerAgentTool *RateLimit `yaml:"per_agent_tool"`
}

// RateLimit is "rate tokens every per, up to burst".
type RateLimit struct {
	Rate  float64       `yaml:"rate"`
	Per   time.Duration `yaml:"per"`
	Burst int           `yaml:"burst"`
}

// Sessions configures session binding for pre-2026-07-28 clients.
type Sessions struct {
	TTL time.Duration `yaml:"ttl"`
	Max int           `yaml:"max"`
	// Unknown is what to do with a session id the proxy has no binding for:
	// "reject" (answer 404 so the client initializes again) or "bind" (trust
	// the first identity that presents it).
	Unknown string `yaml:"unknown"`
}

// Limits bounds request and inspected response sizes.
type Limits struct {
	MaxRequestBytes int64 `yaml:"max_request_bytes"`
	MaxInspectBytes int   `yaml:"max_inspect_bytes"`
}

// Metrics bounds label cardinality.
type Metrics struct {
	MaxAgentLabels int `yaml:"max_agent_labels"`
	MaxToolLabels  int `yaml:"max_tool_labels"`
}

// Server configures HTTP server timeouts.
type Server struct {
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
}

// Log configures logging.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Load reads, expands, defaults and validates the file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	cfg, err := Parse(data, os.LookupEnv)
	if err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return cfg, nil
}

var aggregateMemberName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

var credentialName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Parse decodes a configuration document. Unknown keys are errors, so a
// misspelled policy key cannot silently disable a restriction. References of
// the form ${NAME} in secret-bearing fields are replaced from the
// environment.
func Parse(data []byte, lookupEnv func(string) (string, bool)) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if err := cfg.expand(lookupEnv); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) expand(lookupEnv func(string) (string, bool)) error {
	var missing []string
	expand := func(s string) string {
		return envRef.ReplaceAllStringFunc(s, func(ref string) string {
			name := envRef.FindStringSubmatch(ref)[1]
			value, ok := lookupEnv(name)
			if !ok {
				missing = append(missing, name)
			}
			return value
		})
	}
	for i := range c.Auth.StaticKeys {
		c.Auth.StaticKeys[i].Secret = expand(c.Auth.StaticKeys[i].Secret)
	}
	if c.Login != nil {
		c.Login.ClientID = expand(c.Login.ClientID)
		c.Login.ClientSecret = expand(c.Login.ClientSecret)
		// So a file kept in a repository need not name the people let in.
		for i := range c.Login.AllowedEmails {
			c.Login.AllowedEmails[i] = expand(c.Login.AllowedEmails[i])
		}
		for i := range c.Login.AllowedDomains {
			c.Login.AllowedDomains[i] = expand(c.Login.AllowedDomains[i])
		}
	}
	for i := range c.Upstreams {
		c.Upstreams[i].BearerToken = expand(c.Upstreams[i].BearerToken)
		for name, value := range c.Upstreams[i].Headers {
			c.Upstreams[i].Headers[name] = expand(value)
		}
		for j := range c.Upstreams[i].Credentials {
			cred := &c.Upstreams[i].Credentials[j]
			cred.BearerToken = expand(cred.BearerToken)
			for name, value := range cred.Headers {
				cred.Headers[name] = expand(value)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("environment variables not set: %s", strings.Join(missing, ", "))
	}
	return nil
}

func (c *Config) applyDefaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	if a := c.Aggregate; a != nil {
		if a.Name == "" {
			a.Name = "all"
		}
		if a.Separator == "" {
			a.Separator = "__"
		}
		if len(a.Upstreams) == 0 {
			for _, u := range c.Upstreams {
				a.Upstreams = append(a.Upstreams, u.Name)
			}
		}
		def(&a.Timeout, 10*time.Second)
	}
	if c.Login != nil {
		if c.Login.Provider == "" {
			c.Login.Provider = "google"
		}
		def(&c.Login.AccessTokenTTL, time.Hour)
		def(&c.Login.RefreshTokenTTL, 7*24*time.Hour)
		// The proxy is the issuer of the tokens it accepts. Its tokens name
		// the client in client_id and the person, by e-mail, in sub.
		if c.Auth.Issuer == "" {
			c.Auth.Issuer = c.PublicURL
		}
		if len(c.Auth.Claims.Agent) == 0 {
			c.Auth.Claims.Agent = []string{"client_id"}
		}
	}
	def(&c.Auth.JWKSCacheTTL, 10*time.Minute)
	def(&c.Auth.JWKSMinRefreshInterval, 30*time.Second)
	if len(c.Auth.AuthorizationServers) == 0 && c.Auth.Issuer != "" {
		c.Auth.AuthorizationServers = []string{c.Auth.Issuer}
	}
	if len(c.Auth.Claims.Agent) == 0 {
		c.Auth.Claims.Agent = []string{"client_id", "azp"}
	}
	if c.Auth.Claims.User == "" {
		c.Auth.Claims.User = "sub"
	}
	if c.Auth.Claims.Scope == "" {
		c.Auth.Claims.Scope = "scope"
	}
	if c.IdentityHeader.Name == "" {
		c.IdentityHeader.Name = "X-Mcpwho-Identity"
	}
	def(&c.IdentityHeader.TTL, time.Minute)
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if u.Prefix != "/" {
			u.Prefix = strings.TrimRight(u.Prefix, "/")
		}
		def(&u.ResponseHeaderTimeout, 2*time.Minute)
		def(&u.CredentialCooldown, time.Minute)
	}
	if c.Audit.Path == "" {
		c.Audit.Path = "mcpwho-audit.jsonl"
	}
	if c.Policy.Default == "" {
		c.Policy.Default = "allow"
	}
	def(&c.Sessions.TTL, 24*time.Hour)
	if c.Sessions.Max == 0 {
		c.Sessions.Max = 100_000
	}
	if c.Sessions.Unknown == "" {
		c.Sessions.Unknown = "reject"
	}
	if c.Limits.MaxRequestBytes == 0 {
		c.Limits.MaxRequestBytes = 1 << 20
	}
	if c.Limits.MaxInspectBytes == 0 {
		c.Limits.MaxInspectBytes = 4 << 20
	}
	if c.Metrics.MaxAgentLabels == 0 {
		c.Metrics.MaxAgentLabels = 500
	}
	if c.Metrics.MaxToolLabels == 0 {
		c.Metrics.MaxToolLabels = 200
	}
	def(&c.Server.ReadHeaderTimeout, 10*time.Second)
	def(&c.Server.ReadTimeout, 30*time.Second)
	def(&c.Server.IdleTimeout, 2*time.Minute)
	def(&c.Server.ShutdownTimeout, 15*time.Second)
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "json"
	}
}

func (c *Config) validate() error {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	if err := absoluteURL(c.PublicURL); err != nil {
		add("public_url: %v", err)
	} else if u, _ := url.Parse(c.PublicURL); u.Path != "" {
		add("public_url: must be an origin without a path, got %q", c.PublicURL)
	}

	for i, raw := range c.AllowedOrigins {
		origin, err := mcp.NormalizeOrigin(raw)
		if err != nil {
			add("allowed_origins[%d]: %v", i, err)
			continue
		}
		c.AllowedOrigins[i] = origin
	}

	if c.Login != nil {
		c.validateLogin(add)
	} else {
		if c.Auth.Issuer == "" {
			add("auth.issuer: required (or configure login)")
		}
		if c.Auth.JWKSURL == "" && len(c.Auth.StaticKeys) == 0 {
			add("auth: set jwks_url or static_keys")
		}
	}
	if c.Auth.JWKSURL != "" {
		if err := absoluteURL(c.Auth.JWKSURL); err != nil {
			add("auth.jwks_url: %v", err)
		}
	}
	for i, k := range c.Auth.StaticKeys {
		switch k.Algorithm {
		case "HS256":
			if k.Secret == "" {
				add("auth.static_keys[%d]: HS256 needs secret", i)
			}
		case "RS256", "ES256":
			if k.PublicKeyFile == "" {
				add("auth.static_keys[%d]: %s needs public_key_file", i, k.Algorithm)
			}
		default:
			add("auth.static_keys[%d]: algorithm must be HS256, RS256 or ES256", i)
		}
	}

	if len(c.Upstreams) == 0 {
		add("upstreams: at least one is required")
	}
	names, prefixes := map[string]bool{}, map[string]bool{}
	for i, u := range c.Upstreams {
		if u.Name == "" {
			add("upstreams[%d].name: required", i)
		}
		if names[u.Name] {
			add("upstreams[%d].name: %q is used twice", i, u.Name)
		}
		names[u.Name] = true
		if !strings.HasPrefix(u.Prefix, "/") {
			add("upstreams[%d].prefix: must start with /", i)
		}
		if strings.HasPrefix(u.Prefix, "/.well-known") || u.Prefix == "/metrics" || u.Prefix == "/healthz" ||
			u.Prefix == "/oauth" || strings.HasPrefix(u.Prefix, "/oauth/") {
			add("upstreams[%d].prefix: %q is reserved", i, u.Prefix)
		}
		if prefixes[u.Prefix] {
			add("upstreams[%d].prefix: %q is used twice", i, u.Prefix)
		}
		prefixes[u.Prefix] = true
		if err := absoluteURL(u.URL); err != nil {
			add("upstreams[%d].url: %v", i, err)
		}
		for name := range u.Headers {
			if http.CanonicalHeaderKey(name) == http.CanonicalHeaderKey(c.IdentityHeader.Name) {
				add("upstreams[%d].headers: %q is the identity header", i, name)
			}
		}
		if u.BearerToken != "" {
			for name := range u.Headers {
				if http.CanonicalHeaderKey(name) == "Authorization" {
					add("upstreams[%d]: set bearer_token or an Authorization header, not both", i)
				}
			}
		}
		if u.BearerToken != "" && len(u.Credentials) > 0 {
			add("upstreams[%d]: set bearer_token or credentials, not both", i)
		}
		if u.CredentialCooldown < 0 {
			add("upstreams[%d].credential_cooldown: must not be negative", i)
		}
		credNames := map[string]bool{}
		for j, cred := range u.Credentials {
			switch {
			case !credentialName.MatchString(cred.Name):
				add("upstreams[%d].credentials[%d].name: required, letters, digits, dot, dash and underscore only", i, j)
			case credNames[cred.Name]:
				add("upstreams[%d].credentials[%d].name: %q is used twice", i, j, cred.Name)
			}
			credNames[cred.Name] = true
			if cred.BearerToken == "" && len(cred.Headers) == 0 {
				add("upstreams[%d].credentials[%d]: needs bearer_token or headers", i, j)
			}
			for name := range cred.Headers {
				canonical := http.CanonicalHeaderKey(name)
				if canonical == http.CanonicalHeaderKey(c.IdentityHeader.Name) {
					add("upstreams[%d].credentials[%d].headers: %q is the identity header", i, j, name)
				}
				if canonical == "Authorization" && cred.BearerToken != "" {
					add("upstreams[%d].credentials[%d]: set bearer_token or an Authorization header, not both", i, j)
				}
			}
		}
	}

	if a := c.Aggregate; a != nil {
		if !credentialName.MatchString(a.Name) {
			add("aggregate.name: letters, digits, dot, dash and underscore only")
		}
		if names[a.Name] {
			add("aggregate.name: %q is the name of an upstream", a.Name)
		}
		if !strings.HasPrefix(a.Prefix, "/") {
			add("aggregate.prefix: must start with /")
		}
		if strings.HasPrefix(a.Prefix, "/.well-known") || a.Prefix == "/metrics" || a.Prefix == "/healthz" ||
			a.Prefix == "/oauth" || strings.HasPrefix(a.Prefix, "/oauth/") {
			add("aggregate.prefix: %q is reserved", a.Prefix)
		}
		if prefixes[a.Prefix] {
			add("aggregate.prefix: %q is the prefix of an upstream", a.Prefix)
		}
		if !credentialName.MatchString(a.Separator) {
			add("aggregate.separator: letters, digits, dot, dash and underscore only")
		}
		if a.Timeout < 0 {
			add("aggregate.timeout: must not be negative")
		}
		members := map[string]bool{}
		for i, name := range a.Upstreams {
			switch {
			case !names[name]:
				add("aggregate.upstreams[%d]: no upstream is named %q", i, name)
			case members[name]:
				add("aggregate.upstreams[%d]: %q is listed twice", i, name)
			case !aggregateMemberName.MatchString(name):
				// The name becomes the start of a tool name, and clients
				// limit what a tool name may contain and how long it is.
				add("aggregate.upstreams[%d]: the name %q must be 1 to 32 letters, digits, dashes or underscores to be published in tool names", i, name)
			case a.Separator != "" && strings.Contains(name, a.Separator):
				add("aggregate.upstreams[%d]: the name %q contains the separator %q", i, name, a.Separator)
			}
			members[name] = true
		}
		for i, name := range a.Upstreams {
			for _, other := range a.Upstreams {
				if name != other && strings.HasPrefix(other+a.Separator, name+a.Separator) {
					add("aggregate.upstreams[%d]: tools of %q and %q could be published under the same name", i, name, other)
				}
			}
		}
	}
	// A rule is matched against the upstream a call goes to. One that names
	// nothing that exists, such as the aggregate, would never apply; for a
	// deny rule that is a rule silently not enforced.
	for i, rule := range c.Policy.Rules {
		for _, pattern := range rule.Upstreams {
			matched := false
			for name := range names {
				matched = matched || glob.Match(pattern, name)
			}
			switch {
			case matched:
			case c.Aggregate != nil && glob.Match(pattern, c.Aggregate.Name):
				add("policy.rules[%d].upstreams: %q is the aggregate; rules name the upstreams behind it", i, pattern)
			default:
				add("policy.rules[%d].upstreams: %q matches no upstream", i, pattern)
			}
		}
	}

	if c.Policy.Default != "allow" && c.Policy.Default != "deny" {
		add("policy.default: must be allow or deny")
	}
	if c.Sessions.Unknown != "reject" && c.Sessions.Unknown != "bind" {
		add("sessions.unknown: must be reject or bind")
	}
	if c.Log.Format != "json" && c.Log.Format != "text" {
		add("log.format: must be json or text")
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level: must be debug, info, warn or error")
	}

	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// validateLogin checks the login section. With it the proxy trusts only the
// tokens it issues, so the settings that name another issuer are refused
// instead of being silently ignored.
func (c *Config) validateLogin(add func(string, ...any)) {
	l := c.Login
	if l.Provider != "google" {
		add("login.provider: only google is supported")
	}
	if l.ClientID == "" || l.ClientSecret == "" {
		add("login: client_id and client_secret are required")
	}
	if len(l.AllowedDomains) == 0 && len(l.AllowedEmails) == 0 {
		add("login: set allowed_domains or allowed_emails; without them any Google account could sign in")
	}
	for i, domain := range l.AllowedDomains {
		if domain == "" || strings.ContainsAny(domain, "@/ ") {
			add("login.allowed_domains[%d]: %q is not a domain", i, domain)
		}
		l.AllowedDomains[i] = strings.ToLower(domain)
	}
	for i, email := range l.AllowedEmails {
		if at := strings.IndexByte(email, '@'); at <= 0 || at == len(email)-1 || strings.ContainsAny(email, " *") {
			add("login.allowed_emails[%d]: %q is not an e-mail address", i, email)
		}
		l.AllowedEmails[i] = strings.ToLower(email)
	}
	if l.AccessTokenTTL < 0 || l.RefreshTokenTTL < 0 {
		add("login: token lifetimes must not be negative")
	}
	if c.Auth.Issuer != c.PublicURL {
		add("auth.issuer: with login the issuer is public_url; remove it")
	}
	if c.Auth.JWKSURL != "" || len(c.Auth.StaticKeys) > 0 {
		add("auth: with login, jwks_url and static_keys must not be set")
	}
	if len(c.Auth.AuthorizationServers) > 1 || (len(c.Auth.AuthorizationServers) == 1 && c.Auth.AuthorizationServers[0] != c.PublicURL) {
		add("auth.authorization_servers: with login the proxy is the only authorization server; remove it")
	}
	if c.Auth.Claims.User != "sub" {
		add("auth.claims.user: with login the user is always the sub claim; remove it")
	}
	// A token can only carry scopes the authorization server grants, so a
	// required scope it does not offer would lock everybody out.
	for _, scope := range c.Auth.RequiredScopes {
		if !slices.Contains(c.Auth.ScopesSupported, scope) {
			add("auth.required_scopes: %q is not in auth.scopes_supported, so no token could carry it", scope)
		}
	}
	// Access tokens and identity assertions are both signed under the
	// proxy's name. Separate keys are one of the two things that keep an
	// assertion from being accepted as an access token.
	if l.SigningKeyFile != "" && l.SigningKeyFile == c.IdentityHeader.SigningKeyFile {
		add("login.signing_key_file: must not be the same file as identity_header.signing_key_file")
	}
	// The user of a signed-in person is the e-mail address in lower case.
	// Patterns are matched as written, so one with a capital letter would
	// never match, and a deny rule written that way would silently not
	// apply.
	for name, members := range c.Policy.Groups {
		for i, member := range members {
			c.Policy.Groups[name][i] = strings.ToLower(member)
		}
	}
	for i := range c.Policy.Rules {
		for j, user := range c.Policy.Rules[i].Users {
			c.Policy.Rules[i].Users[j] = strings.ToLower(user)
		}
	}
	for name, raw := range map[string]string{
		"authorization_url": l.Endpoints.AuthorizationURL, "token_url": l.Endpoints.TokenURL, "jwks_url": l.Endpoints.JWKSURL,
	} {
		if raw == "" {
			continue
		}
		if err := absoluteURL(raw); err != nil {
			add("login.endpoints.%s: %v", name, err)
		}
	}
}

func absoluteURL(raw string) error {
	if raw == "" {
		return errors.New("required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an absolute http(s) URL", raw)
	}
	return nil
}
