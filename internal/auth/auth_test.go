package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/jwks"
)

const (
	issuer   = "https://idp.example.com"
	resource = "https://mcp.example.com/mcp/github"
)

var (
	now    = time.Unix(1_800_000_000, 0)
	secret = []byte("0123456789abcdef0123456789abcdef")
)

func clock() time.Time { return now }

func baseClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss":       issuer,
		"aud":       resource,
		"sub":       "alice",
		"client_id": "support-bot",
		"iat":       now.Unix(),
		"exp":       now.Add(5 * time.Minute).Unix(),
	}
}

func sign(t *testing.T, method jwt.SigningMethod, key any, kid string, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func reasonOf(t *testing.T, err error) Reason {
	t.Helper()
	var authErr *Error
	if !errors.As(err, &authErr) {
		t.Fatalf("err = %v, want *auth.Error", err)
	}
	return authErr.Reason
}

func TestValidateStaticHS256(t *testing.T) {
	v, err := NewValidator(Options{
		Issuer:     issuer,
		StaticKeys: []StaticKey{{ID: "dev", Algorithm: "HS256", Secret: secret}},
		Now:        clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(jwt.MapClaims)
		token  func(t *testing.T, c jwt.MapClaims) string
		want   Reason
	}{
		{name: "valid"},
		{name: "audience as array containing the resource", mutate: func(c jwt.MapClaims) { c["aud"] = []string{"https://other.example.com", resource} }},
		{name: "audience of another resource", mutate: func(c jwt.MapClaims) { c["aud"] = "https://mcp.example.com/mcp/jira" }, want: ReasonBadAudience},
		{name: "no audience", mutate: func(c jwt.MapClaims) { delete(c, "aud") }, want: ReasonBadAudience},
		{name: "expired", mutate: func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Second).Unix() }, want: ReasonExpired},
		{name: "no expiry", mutate: func(c jwt.MapClaims) { delete(c, "exp") }, want: ReasonBadClaims},
		{name: "not yet valid", mutate: func(c jwt.MapClaims) { c["nbf"] = now.Add(time.Minute).Unix() }, want: ReasonNotYetValid},
		{name: "other issuer", mutate: func(c jwt.MapClaims) { c["iss"] = "https://evil.example.com" }, want: ReasonBadIssuer},
		{name: "no agent claim", mutate: func(c jwt.MapClaims) { delete(c, "client_id") }, want: ReasonBadClaims},
		{name: "no subject", mutate: func(c jwt.MapClaims) { delete(c, "sub") }, want: ReasonBadClaims},
		{
			name: "signed with another secret",
			token: func(t *testing.T, c jwt.MapClaims) string {
				return sign(t, jwt.SigningMethodHS256, []byte(strings.Repeat("x", 32)), "dev", c)
			},
			want: ReasonBadSignature,
		},
		{
			name:  "unknown kid",
			token: func(t *testing.T, c jwt.MapClaims) string { return sign(t, jwt.SigningMethodHS256, secret, "nope", c) },
			want:  ReasonUnknownKey,
		},
		{
			name:  "HS512 against an HS256 key",
			token: func(t *testing.T, c jwt.MapClaims) string { return sign(t, jwt.SigningMethodHS512, secret, "dev", c) },
			want:  ReasonBadSignature,
		},
		{
			name: "alg none",
			token: func(t *testing.T, c jwt.MapClaims) string {
				return sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "dev", c)
			},
			want: ReasonBadSignature,
		},
		{
			name:  "garbage",
			token: func(*testing.T, jwt.MapClaims) string { return "not.a.jwt" },
			want:  ReasonMalformed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := baseClaims()
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			token := sign(t, jwt.SigningMethodHS256, secret, "dev", claims)
			if tt.token != nil {
				token = tt.token(t, claims)
			}
			id, err := v.Validate(context.Background(), token, []string{resource})
			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if id.Agent != "support-bot" || id.User != "alice" || id.Issuer != issuer {
					t.Errorf("identity = %+v", id)
				}
				return
			}
			if err == nil {
				t.Fatalf("token accepted, want %s", tt.want)
			}
			if got := reasonOf(t, err); got != tt.want {
				t.Errorf("reason = %s, want %s (%v)", got, tt.want, err)
			}
		})
	}
}

func TestLeewayToleratesClockSkew(t *testing.T) {
	v, err := NewValidator(Options{
		Issuer:     issuer,
		Leeway:     30 * time.Second,
		StaticKeys: []StaticKey{{ID: "dev", Algorithm: "HS256", Secret: secret}},
		Now:        clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	claims := baseClaims()
	claims["exp"] = now.Add(-10 * time.Second).Unix()
	if _, err := v.Validate(context.Background(), sign(t, jwt.SigningMethodHS256, secret, "dev", claims), []string{resource}); err != nil {
		t.Fatalf("token inside the leeway was rejected: %v", err)
	}
}

func TestNewValidatorRejectsWeakConfiguration(t *testing.T) {
	tests := map[string]Options{
		"no issuer":      {StaticKeys: []StaticKey{{Algorithm: "HS256", Secret: secret}}},
		"no keys":        {Issuer: issuer},
		"short secret":   {Issuer: issuer, StaticKeys: []StaticKey{{Algorithm: "HS256", Secret: []byte("short")}}},
		"unknown alg":    {Issuer: issuer, StaticKeys: []StaticKey{{Algorithm: "none"}}},
		"rs256 no key":   {Issuer: issuer, StaticKeys: []StaticKey{{Algorithm: "RS256"}}},
		"hs512 rejected": {Issuer: issuer, StaticKeys: []StaticKey{{Algorithm: "HS512", Secret: secret}}},
	}
	for name, opts := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := NewValidator(opts); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

// jwksServer publishes a mutable key set and counts fetches.
type jwksServer struct {
	*httptest.Server
	mu      sync.Mutex
	set     jwks.Set
	fetches atomic.Int32
}

func newJWKSServer(t *testing.T) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.fetches.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(s.set)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) publish(t *testing.T, keys map[string]any) {
	t.Helper()
	set := jwks.Set{}
	for kid, pub := range keys {
		jwk, err := jwks.FromPublicKey(kid, pub)
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, jwk)
	}
	s.mu.Lock()
	s.set = set
	s.mu.Unlock()
}

func TestValidateJWKSWithRotation(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	srv := newJWKSServer(t)
	srv.publish(t, map[string]any{"rsa-1": &rsaKey.PublicKey, "ec-1": &ecKey.PublicKey})

	current := now
	var mu sync.Mutex
	tick := func() time.Time { mu.Lock(); defer mu.Unlock(); return current }
	advance := func(d time.Duration) { mu.Lock(); current = current.Add(d); mu.Unlock() }

	remote := jwks.NewRemote(srv.URL, jwks.RemoteOptions{
		Client: srv.Client(), CacheTTL: time.Hour, MinRefreshInterval: 30 * time.Second, Now: tick,
	})
	v, err := NewValidator(Options{Issuer: issuer, Remote: remote, Now: tick})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	audiences := []string{resource}

	if _, err := v.Validate(ctx, sign(t, jwt.SigningMethodRS256, rsaKey, "rsa-1", baseClaims()), audiences); err != nil {
		t.Fatalf("RS256: %v", err)
	}
	if _, err := v.Validate(ctx, sign(t, jwt.SigningMethodES256, ecKey, "ec-1", baseClaims()), audiences); err != nil {
		t.Fatalf("ES256: %v", err)
	}
	if got := srv.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}

	// The provider starts signing with a key the proxy has not seen.
	rotatedToken := sign(t, jwt.SigningMethodES256, rotated, "ec-2", baseClaims())
	_, err = v.Validate(ctx, rotatedToken, audiences)
	if got := reasonOf(t, err); got != ReasonUnknownKey {
		t.Fatalf("reason = %s, want unknown_key while the refresh is throttled", got)
	}

	srv.publish(t, map[string]any{"ec-1": &ecKey.PublicKey, "ec-2": &rotated.PublicKey})
	advance(31 * time.Second)
	if _, err := v.Validate(ctx, rotatedToken, audiences); err != nil {
		t.Fatalf("token signed with the rotated key was rejected after a refresh: %v", err)
	}
	if got := srv.fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2 (one refresh for the unknown kid)", got)
	}

	// rsa-1 was withdrawn by that refresh.
	_, err = v.Validate(ctx, sign(t, jwt.SigningMethodRS256, rsaKey, "rsa-1", baseClaims()), audiences)
	if got := reasonOf(t, err); got != ReasonUnknownKey {
		t.Fatalf("reason = %s, want unknown_key for a withdrawn key", got)
	}
}

// The classic key-confusion attack: take the RSA public key, which is
// public, and use its bytes as an HMAC secret.
func TestJWKSModeRejectsHMACSignedWithPublicKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := newJWKSServer(t)
	srv.publish(t, map[string]any{"rsa-1": &rsaKey.PublicKey})
	remote := jwks.NewRemote(srv.URL, jwks.RemoteOptions{Client: srv.Client(), Now: clock})
	v, err := NewValidator(Options{Issuer: issuer, Remote: remote, Now: clock})
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	forged := sign(t, jwt.SigningMethodHS256, der, "rsa-1", baseClaims())
	if _, err := v.Validate(context.Background(), forged, []string{resource}); err == nil {
		t.Fatal("HS256 token was accepted by a validator that only trusts a JWKS")
	}

	// And an ES256 header pointing at the RSA key must fail as well.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	confused := sign(t, jwt.SigningMethodES256, ecKey, "rsa-1", baseClaims())
	_, err = v.Validate(context.Background(), confused, []string{resource})
	if got := reasonOf(t, err); got != ReasonBadSignature {
		t.Fatalf("reason = %s, want bad_signature", got)
	}
}

func TestKeysUnavailableIsNotAnInvalidToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	remote := jwks.NewRemote(srv.URL, jwks.RemoteOptions{Client: srv.Client(), Now: clock})
	v, err := NewValidator(Options{Issuer: issuer, Remote: remote, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = v.Validate(context.Background(), sign(t, jwt.SigningMethodES256, ecKey, "k", baseClaims()), []string{resource})
	if got := reasonOf(t, err); got != ReasonKeysUnavailable {
		t.Fatalf("reason = %s, want keys_unavailable", got)
	}
	if c := ChallengeFor(err); c.Status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", c.Status)
	}
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		header string
		want   string
		reason Reason
	}{
		{name: "bearer", url: "/mcp", header: "Bearer abc", want: "abc"},
		{name: "scheme is case-insensitive", url: "/mcp", header: "bearer abc", want: "abc"},
		{name: "missing", url: "/mcp", reason: ReasonMissingToken},
		{name: "basic", url: "/mcp", header: "Basic abc", reason: ReasonMissingToken},
		{name: "empty token", url: "/mcp", header: "Bearer ", reason: ReasonMissingToken},
		{name: "token in query", url: "/mcp?access_token=abc", header: "Bearer abc", reason: ReasonTokenInQuery},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tt.url, nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			got, err := BearerToken(r)
			if tt.reason != "" {
				if reason := reasonOf(t, err); reason != tt.reason {
					t.Fatalf("reason = %s, want %s", reason, tt.reason)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestMetadataURL(t *testing.T) {
	tests := map[string]string{
		"https://mcp.example.com":             "https://mcp.example.com/.well-known/oauth-protected-resource",
		"https://mcp.example.com/":            "https://mcp.example.com/.well-known/oauth-protected-resource",
		"https://mcp.example.com/mcp/github":  "https://mcp.example.com/.well-known/oauth-protected-resource/mcp/github",
		"http://127.0.0.1:8080/mcp/demo":      "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo",
		"https://mcp.example.com/mcp/github/": "https://mcp.example.com/.well-known/oauth-protected-resource/mcp/github",
	}
	for resource, want := range tests {
		got, err := MetadataURL(resource)
		if err != nil || got != want {
			t.Errorf("MetadataURL(%q) = %q, %v; want %q", resource, got, err, want)
		}
	}
	if _, err := MetadataURL("/relative"); err == nil {
		t.Error("a relative resource must be rejected")
	}
}

func TestChallengeHeaders(t *testing.T) {
	const meta = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp/github"
	tests := []struct {
		name   string
		err    error
		status int
		header string
	}{
		{
			name:   "no token: bare challenge with discovery pointer",
			err:    &Error{Reason: ReasonMissingToken, Err: errors.New("x")},
			status: 401,
			header: `Bearer resource_metadata="` + meta + `"`,
		},
		{
			name:   "expired",
			err:    &Error{Reason: ReasonExpired, Err: errors.New("x")},
			status: 401,
			header: `Bearer error="invalid_token", error_description="the access token expired", resource_metadata="` + meta + `"`,
		},
		{
			name:   "wrong audience does not leak the expected value",
			err:    &Error{Reason: ReasonBadAudience, Err: errors.New("token audience [a] does not include https://secret")},
			status: 401,
			header: `Bearer error="invalid_token", error_description="the access token was not issued for this resource", resource_metadata="` + meta + `"`,
		},
		{
			name:   "scope",
			err:    &Error{Reason: ReasonScope, Err: errors.New(`missing scope "mcp:call"`)},
			status: 403,
			header: `Bearer error="insufficient_scope", error_description="missing scope \"mcp:call\"", scope="mcp:call", resource_metadata="` + meta + `"`,
		},
		{
			name:   "token in query",
			err:    &Error{Reason: ReasonTokenInQuery, Err: errors.New("no")},
			status: 400,
			header: `Bearer error="invalid_request", error_description="no", resource_metadata="` + meta + `"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ChallengeFor(tt.err)
			if tt.status == 403 {
				c.Scope = "mcp:call"
			}
			if c.Status != tt.status {
				t.Errorf("status = %d, want %d", c.Status, tt.status)
			}
			if got := c.Header(meta); got != tt.header {
				t.Errorf("header\n got %s\nwant %s", got, tt.header)
			}
		})
	}
}

// A token whose payload was altered after signing must fail, whatever the
// altered claim says.
func TestTamperedPayload(t *testing.T) {
	v, err := NewValidator(Options{
		Issuer:     issuer,
		StaticKeys: []StaticKey{{ID: "dev", Algorithm: "HS256", Secret: secret}},
		Now:        clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(sign(t, jwt.SigningMethodHS256, secret, "dev", baseClaims()), ".")
	claims := baseClaims()
	claims["sub"] = "mallory"
	payload, _ := json.Marshal(claims)
	parts[1] = base64.RawURLEncoding.EncodeToString(payload)
	_, err = v.Validate(context.Background(), strings.Join(parts, "."), []string{resource})
	if got := reasonOf(t, err); got != ReasonBadSignature {
		t.Fatalf("reason = %s, want bad_signature", got)
	}
}

func TestRequiredTokenType(t *testing.T) {
	v, err := NewValidator(Options{
		Issuer:       issuer,
		StaticKeys:   []StaticKey{{ID: "dev", Algorithm: "HS256", Secret: secret}},
		RequiredType: "at+jwt",
		Now:          clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	signTyped := func(typ string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims())
		token.Header["kid"] = "dev"
		if typ == "" {
			delete(token.Header, "typ")
		} else {
			token.Header["typ"] = typ
		}
		signed, err := token.SignedString(secret)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	for _, typ := range []string{"at+jwt", "AT+JWT"} {
		if _, err := v.Validate(context.Background(), signTyped(typ), []string{resource}); err != nil {
			t.Errorf("typ %q: %v", typ, err)
		}
	}
	// A correctly signed JWT of any other type is not an access token.
	for _, typ := range []string{"JWT", "mcpwho-identity+jwt", ""} {
		_, err := v.Validate(context.Background(), signTyped(typ), []string{resource})
		if err == nil {
			t.Errorf("typ %q was accepted", typ)
			continue
		}
		if got := reasonOf(t, err); got != ReasonMalformed {
			t.Errorf("typ %q: reason %s, want %s", typ, got, ReasonMalformed)
		}
	}
}
