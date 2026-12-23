// Package authserver is an embedded OAuth 2.1 authorization server for MCP
// clients. It delegates the user login to an OpenID Connect provider (Google
// by default) and then issues mcpwho's own access tokens.
//
// The provider cannot be the issuer directly: it has no dynamic client
// registration, no RFC 8707 resource parameter, and its ID tokens are
// addressed to the provider client id rather than to an MCP resource. So the
// flow has two legs. The MCP client runs authorization code + PKCE against
// this package; this package runs authorization code + PKCE against the
// provider, admits or refuses the signed-in account, and only then hands the
// MCP client a code of its own.
package authserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/jwks"
)

// AccessTokenType is the JWT "typ" header of the access tokens issued here
// (RFC 9068).
const AccessTokenType = "at+jwt"

// Endpoint paths. They are fixed: the metadata document advertises them and
// MCP clients cache that document.
const (
	pathMetadata  = "/.well-known/oauth-authorization-server"
	pathOIDC      = "/.well-known/openid-configuration"
	pathJWKS      = "/oauth/jwks.json"
	pathRegister  = "/oauth/register"
	pathAuthorize = "/oauth/authorize"
	pathConsent   = "/oauth/consent"
	pathCallback  = "/oauth/callback"
	pathToken     = "/oauth/token"
)

// Defaults for the provider leg: Google's OpenID Connect endpoints.
const (
	googleAuthorizationURL = "https://accounts.google.com/o/oauth2/v2/auth"
	googleTokenURL         = "https://oauth2.googleapis.com/token"
	googleJWKSURL          = "https://www.googleapis.com/oauth2/v3/certs"
)

const (
	defaultAccessTokenTTL  = time.Hour
	defaultRefreshTokenTTL = 7 * 24 * time.Hour
	defaultMaxClients      = 10000

	maxBodyBytes      = 64 << 10
	maxPending        = 10000
	pendingTTL        = 10 * time.Minute
	codeTTL           = 60 * time.Second
	usedCodeRetention = 5 * time.Minute
	corsAllowHeaders  = "Content-Type, Authorization, MCP-Protocol-Version"
)

// Options configures a Server.
type Options struct {
	// PublicURL is the origin of the proxy, without a trailing slash. It is
	// the issuer of every token.
	PublicURL string
	// Resources maps each canonical resource URL to a display name (the
	// upstream name). A token may be requested only for one of these.
	Resources map[string]string
	// ScopesSupported is advertised in the metadata. The granted scope is
	// the requested scope intersected with it, or all of it when the
	// request names none.
	ScopesSupported []string
	// Provider is the OpenID Connect provider the login is delegated to.
	Provider Provider
	// AllowedDomains are Google Workspace domains, matched against the ID
	// token "hd" claim.
	AllowedDomains []string
	// AllowedEmails are exact email addresses.
	AllowedEmails []string
	// SigningKey signs access tokens (P-256). Nil generates an ephemeral
	// key, which invalidates every access token at restart.
	SigningKey *ecdsa.PrivateKey
	// StatePath is a JSON file for registered clients and refresh tokens.
	// Empty keeps them in memory only.
	StatePath string
	// AccessTokenTTL and RefreshTokenTTL default to 1h and 7 days.
	AccessTokenTTL, RefreshTokenTTL time.Duration
	// MaxClients bounds the dynamic registration store. Default 10000.
	MaxClients int
	Logger     *slog.Logger
	Now        func() time.Time
	// HTTPClient is used for provider calls and client-id metadata fetches.
	// Nil selects safe defaults; a non-nil client is used as given, so the
	// caller then owns the protection against server-side request forgery
	// on metadata fetches.
	HTTPClient *http.Client
}

// Provider describes the OpenID Connect provider.
type Provider struct {
	ClientID, ClientSecret string
	// AuthorizationURL, TokenURL and JWKSURL default to Google's.
	AuthorizationURL, TokenURL, JWKSURL string
	// Issuers are the accepted "iss" values. Google documents both forms of
	// its issuer, which are the default.
	Issuers []string
}

// Server is the authorization server. Create it with New.
type Server struct {
	issuer      string
	resources   map[string]string // resource without trailing slash -> canonical key of Options.Resources
	names       map[string]string // canonical resource -> display name
	scopes      []string
	provider    Provider
	providerTag string // how the consent page names the provider
	providerSrc string // origin of the provider authorization endpoint, for the CSP
	domains     map[string]struct{}
	emails      map[string]struct{}
	hdHint      string

	key *ecdsa.PrivateKey
	kid string
	jwk []byte // JWKS document
	md  []byte // metadata document

	accessTTL  time.Duration
	refreshTTL time.Duration
	maxClients int
	log        *slog.Logger
	now        func() time.Time
	secure     bool // PublicURL is https: __Host- cookies with Secure

	providerHTTP *http.Client
	metadataHTTP *http.Client
	providerKeys *jwks.Remote
	idTokens     *jwt.Parser

	statePath string
	saveMu    sync.Mutex // serializes snapshots and file writes; taken before mu

	mu        sync.Mutex
	clients   map[string]*client
	documents map[string]cachedDocument
	pending   map[string]*pendingAuth
	states    map[string]*pendingAuth
	codes     map[string]*authCode
	usedCodes map[string]usedCode
	refresh   map[string]*refreshRecord

	routes map[string]route
}

type route struct {
	methods []string
	cors    bool
	handle  http.HandlerFunc
}

// New validates opts and returns a Server. It refuses to start without an
// allowlist: with neither AllowedDomains nor AllowedEmails every account the
// provider can authenticate would be admitted.
func New(opts Options) (*Server, error) {
	issuer, secure, err := checkPublicURL(opts.PublicURL)
	if err != nil {
		return nil, err
	}
	s := &Server{
		issuer:     issuer,
		secure:     secure,
		resources:  map[string]string{},
		names:      map[string]string{},
		domains:    map[string]struct{}{},
		emails:     map[string]struct{}{},
		accessTTL:  opts.AccessTokenTTL,
		refreshTTL: opts.RefreshTokenTTL,
		maxClients: opts.MaxClients,
		log:        opts.Logger,
		now:        opts.Now,
		statePath:  opts.StatePath,
		clients:    map[string]*client{},
		documents:  map[string]cachedDocument{},
		pending:    map[string]*pendingAuth{},
		states:     map[string]*pendingAuth{},
		codes:      map[string]*authCode{},
		usedCodes:  map[string]usedCode{},
		refresh:    map[string]*refreshRecord{},
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.accessTTL <= 0 {
		s.accessTTL = defaultAccessTokenTTL
	}
	if s.refreshTTL <= 0 {
		s.refreshTTL = defaultRefreshTokenTTL
	}
	if s.maxClients <= 0 {
		s.maxClients = defaultMaxClients
	}

	if len(opts.Resources) == 0 {
		return nil, errors.New("authserver: at least one resource is required")
	}
	for resource, name := range opts.Resources {
		u, err := url.Parse(resource)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Fragment != "" {
			return nil, fmt.Errorf("authserver: resource %q must be an absolute http(s) URL without a fragment", resource)
		}
		trimmed := trimSlash(resource)
		if other, dup := s.resources[trimmed]; dup {
			return nil, fmt.Errorf("authserver: resources %q and %q differ only by a trailing slash", other, resource)
		}
		s.resources[trimmed] = resource
		s.names[resource] = name
	}
	for _, scope := range opts.ScopesSupported {
		if scope == "" || strings.ContainsAny(scope, " \t\r\n\"\\") {
			return nil, fmt.Errorf("authserver: invalid scope %q", scope)
		}
		if !slices.Contains(s.scopes, scope) {
			s.scopes = append(s.scopes, scope)
		}
	}

	for _, d := range opts.AllowedDomains {
		d = normalize(d)
		if d == "" {
			continue
		}
		if strings.Contains(d, "@") {
			return nil, fmt.Errorf("authserver: allowed domain %q must be a domain, not an email", d)
		}
		s.domains[d] = struct{}{}
	}
	for _, e := range opts.AllowedEmails {
		e = normalize(e)
		if e == "" {
			continue
		}
		if !strings.Contains(e, "@") {
			return nil, fmt.Errorf("authserver: allowed email %q is not an email address", e)
		}
		s.emails[e] = struct{}{}
	}
	if len(s.domains) == 0 && len(s.emails) == 0 {
		return nil, errors.New("authserver: configure allowed domains or allowed emails; without an allowlist any account of the provider would be admitted")
	}
	// The hd parameter only pre-selects the account at the provider. It is
	// sent when it cannot hide an account that an email entry would admit.
	if len(s.domains) == 1 && len(s.emails) == 0 {
		for d := range s.domains {
			s.hdHint = d
		}
	}

	if err := s.setProvider(opts.Provider, opts.HTTPClient); err != nil {
		return nil, err
	}

	s.key = opts.SigningKey
	if s.key == nil {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("authserver: generate signing key: %w", err)
		}
		s.key = generated
	}
	if s.key.Curve != elliptic.P256() {
		return nil, errors.New("authserver: signing key must be ECDSA P-256")
	}
	if err := s.buildDocuments(); err != nil {
		return nil, err
	}
	if err := s.load(); err != nil {
		return nil, err
	}

	s.routes = map[string]route{
		pathMetadata:  {methods: []string{http.MethodGet, http.MethodHead}, cors: true, handle: s.handleMetadata},
		pathOIDC:      {methods: []string{http.MethodGet, http.MethodHead}, cors: true, handle: s.handleMetadata},
		pathJWKS:      {methods: []string{http.MethodGet, http.MethodHead}, cors: true, handle: s.handleJWKS},
		pathRegister:  {methods: []string{http.MethodPost}, cors: true, handle: s.handleRegister},
		pathToken:     {methods: []string{http.MethodPost}, cors: true, handle: s.handleToken},
		pathAuthorize: {methods: []string{http.MethodGet}, handle: s.handleAuthorize},
		pathConsent:   {methods: []string{http.MethodPost}, handle: s.handleConsent},
		pathCallback:  {methods: []string{http.MethodGet}, handle: s.handleCallback},
	}
	return s, nil
}

func checkPublicURL(raw string) (issuer string, secure bool, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, fmt.Errorf("authserver: parse public URL %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false, fmt.Errorf("authserver: public URL %q must be an absolute http(s) URL", raw)
	}
	// The issuer is an origin: RFC 8414 would move the metadata path for an
	// issuer with a path, and __Host- cookies need Path=/ anyway.
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, "?") || strings.HasSuffix(raw, "#") {
		return "", false, fmt.Errorf("authserver: public URL %q must be an origin without path, query or trailing slash", raw)
	}
	return raw, u.Scheme == "https", nil
}

func (s *Server) setProvider(p Provider, client *http.Client) error {
	if p.ClientID == "" || p.ClientSecret == "" {
		return errors.New("authserver: provider client id and client secret are required")
	}
	if p.AuthorizationURL == "" {
		p.AuthorizationURL = googleAuthorizationURL
	}
	if p.TokenURL == "" {
		p.TokenURL = googleTokenURL
	}
	if p.JWKSURL == "" {
		p.JWKSURL = googleJWKSURL
	}
	if len(p.Issuers) == 0 {
		p.Issuers = []string{"https://accounts.google.com", "accounts.google.com"}
	}
	for _, raw := range []string{p.AuthorizationURL, p.TokenURL, p.JWKSURL} {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("authserver: provider URL %q must be an absolute http(s) URL", raw)
		}
	}
	authURL, _ := url.Parse(p.AuthorizationURL)
	s.provider = p
	s.providerSrc = cspSource(p.AuthorizationURL)
	s.providerTag = authURL.Host
	if authURL.Host == "accounts.google.com" {
		s.providerTag = "Google (accounts.google.com)"
	}

	if client != nil {
		s.providerHTTP = client
		// A copy, so that refusing redirects on metadata fetches does not
		// change the caller's client.
		noRedirect := *client
		noRedirect.CheckRedirect = refuseRedirect
		s.metadataHTTP = &noRedirect
	} else {
		// The provider endpoints are chosen by the operator and may be on a
		// private network; metadata URLs are chosen by whoever calls
		// /oauth/authorize and go through the guarded dialer.
		s.providerHTTP = &http.Client{Timeout: 15 * time.Second}
		s.metadataHTTP = newGuardedClient()
	}
	s.providerKeys = jwks.NewRemote(p.JWKSURL, jwks.RemoteOptions{Client: s.providerHTTP, Now: s.now})
	s.idTokens = jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "ES256"}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(idTokenLeeway),
		jwt.WithTimeFunc(s.now),
	)
	return nil
}

// Handler serves every endpoint of the authorization server.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt, ok := s.routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		allowed := rt.methods
		if rt.cors {
			// These endpoints use no cookies, so any origin may read them:
			// browser-based MCP clients call them cross-origin.
			allowed = append(slices.Clone(rt.methods), http.MethodOptions)
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", strings.Join(allowed, ", "))
				w.Header().Set("Access-Control-Max-Age", "86400")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		if !slices.Contains(rt.methods, r.Method) {
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rt.handle(w, r)
	})
}

// Paths returns the exact paths Handler serves, for the caller's mux.
func (s *Server) Paths() []string {
	return []string{
		pathMetadata, pathOIDC, pathJWKS, pathRegister,
		pathAuthorize, pathConsent, pathCallback, pathToken,
	}
}

// Issuer returns the issuer identifier, which is the public URL.
func (s *Server) Issuer() string { return s.issuer }

// PublicKey returns the key that verifies access tokens.
func (s *Server) PublicKey() *ecdsa.PublicKey { return &s.key.PublicKey }

// KeyID returns the "kid" placed in access-token headers: the RFC 7638
// thumbprint of the public key.
func (s *Server) KeyID() string { return s.kid }

// admitted reports whether an account may use the server. A domain is
// matched only against the provider's hd claim: the part after the @ of an
// email says nothing about who administers the account.
func (s *Server) admitted(email, hd string) bool {
	if _, ok := s.emails[email]; ok && email != "" {
		return true
	}
	if _, ok := s.domains[hd]; ok && hd != "" {
		return true
	}
	return false
}

func (s *Server) buildDocuments() error {
	pub := &s.key.PublicKey
	jwk, err := jwks.FromPublicKey("", pub)
	if err != nil {
		return fmt.Errorf("authserver: %w", err)
	}
	// RFC 7638: SHA-256 over the required members in lexicographic order.
	thumb := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + jwk.X + `","y":"` + jwk.Y + `"}`))
	s.kid = base64.RawURLEncoding.EncodeToString(thumb[:])
	jwk.Kid = s.kid
	if s.jwk, err = json.Marshal(jwks.Set{Keys: []jwks.JWK{jwk}}); err != nil {
		return fmt.Errorf("authserver: encode key set: %w", err)
	}
	scopes := s.scopes
	if scopes == nil {
		scopes = []string{}
	}
	s.md, err = json.Marshal(map[string]any{
		"issuer":                                         s.issuer,
		"authorization_endpoint":                         s.issuer + pathAuthorize,
		"token_endpoint":                                 s.issuer + pathToken,
		"registration_endpoint":                          s.issuer + pathRegister,
		"jwks_uri":                                       s.issuer + pathJWKS,
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"scopes_supported":                               scopes,
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          true,
	})
	if err != nil {
		return fmt.Errorf("authserver: encode metadata: %w", err)
	}
	return nil
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.md)
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.jwk)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// oauthError writes an RFC 6749 section 5.2 / RFC 7591 section 3.2.2 error.
func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// randomToken returns n random bytes, base64url encoded.
func randomToken(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf) // never fails: crypto/rand aborts the program instead
	return base64.RawURLEncoding.EncodeToString(buf)
}

// hashToken is how codes and refresh tokens are stored: a leaked state file
// or memory dump must not yield a usable credential.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func trimSlash(s string) string { return strings.TrimSuffix(s, "/") }
