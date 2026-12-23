package authserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/jwks"
)

const (
	testIssuer     = "https://mcp.example.com"
	testResource   = "https://mcp.example.com/mcp/files"
	testRedirect   = "https://client.example.org/callback"
	testVerifier   = "verifier-verifier-verifier-verifier-verifier-0123"
	providerClient = "provider-client-id"
	providerSecret = "provider-client-secret"
	providerIssuer = "https://accounts.google.com"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// fakeProvider is a minimal OpenID Connect provider: a JWKS and a token
// endpoint that checks the confidential-client credentials and the PKCE
// verifier before signing the ID token prepared by the test.
type fakeProvider struct {
	t      *testing.T
	srv    *httptest.Server
	key    *ecdsa.PrivateKey
	signer *ecdsa.PrivateKey // overrides key when a test wants a bad signature
	kid    string
	// redirectURI is the callback the server under test must send.
	redirectURI string

	mu       sync.Mutex
	codes    map[string]providerCode
	lastForm url.Values
}

type providerCode struct {
	challenge string
	claims    jwt.MapClaims
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	fp := &fakeProvider{t: t, key: mustKey(t), kid: "provider-key-1", codes: map[string]providerCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk, err := jwks.FromPublicKey(fp.kid, &fp.key.PublicKey)
		if err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(jwks.Set{Keys: []jwks.JWK{jwk}})
	})
	mux.HandleFunc("/token", fp.token)
	fp.srv = httptest.NewServer(mux)
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	fp.mu.Lock()
	fp.lastForm = r.PostForm
	code, ok := fp.codes[r.PostForm.Get("code")]
	delete(fp.codes, r.PostForm.Get("code"))
	signer := fp.key
	if fp.signer != nil {
		signer = fp.signer
	}
	fp.mu.Unlock()
	switch {
	case !ok,
		r.PostForm.Get("grant_type") != "authorization_code",
		r.PostForm.Get("client_id") != providerClient,
		r.PostForm.Get("client_secret") != providerSecret,
		r.PostForm.Get("redirect_uri") != fp.redirectURI,
		pkceChallenge(r.PostForm.Get("code_verifier")) != code.challenge:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		return
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, code.claims)
	token.Header["kid"] = fp.kid
	signed, err := token.SignedString(signer)
	if err != nil {
		fp.t.Error(err)
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "access_token": "unused", "token_type": "Bearer"})
}

// setSigner makes the provider sign with a key that is not in its JWKS.
func (fp *fakeProvider) setSigner(key *ecdsa.PrivateKey) {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.signer = key
}

// tokenForm returns the last request the token endpoint received.
func (fp *fakeProvider) tokenForm() url.Values {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return fp.lastForm
}

func (fp *fakeProvider) issue(challenge string, claims jwt.MapClaims) string {
	code := randomToken(8)
	fp.mu.Lock()
	defer fp.mu.Unlock()
	fp.codes[code] = providerCode{challenge: challenge, claims: claims}
	return code
}

// env drives a Server through its handler with a hand-kept cookie jar, so
// that the public URL can be https (and the cookies __Host- prefixed)
// without a TLS listener.
type env struct {
	t       *testing.T
	srv     *Server
	h       http.Handler
	fp      *fakeProvider
	clock   *fakeClock
	opts    Options
	cookies map[string]string
}

func baseOptions(fp *fakeProvider, clock *fakeClock) Options {
	return Options{
		PublicURL:       testIssuer,
		Resources:       map[string]string{testResource: "files"},
		ScopesSupported: []string{"mcp:read", "mcp:write"},
		Provider: Provider{
			ClientID:         providerClient,
			ClientSecret:     providerSecret,
			AuthorizationURL: fp.srv.URL + "/authorize",
			TokenURL:         fp.srv.URL + "/token",
			JWKSURL:          fp.srv.URL + "/jwks",
		},
		AllowedDomains: []string{"Example.com"},
		Now:            clock.Now,
		HTTPClient:     fp.srv.Client(),
	}
}

func newEnv(t *testing.T, mod func(*Options)) *env {
	t.Helper()
	clock := &fakeClock{t: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}
	fp := newFakeProvider(t)
	opts := baseOptions(fp, clock)
	if mod != nil {
		mod(&opts)
	}
	fp.redirectURI = opts.PublicURL + pathCallback
	e := &env{t: t, fp: fp, clock: clock, opts: opts}
	e.restart(nil)
	return e
}

// restart builds a new Server from the same options, as a process restart
// would, and forgets the browser cookies.
func (e *env) restart(mod func(*Options)) {
	e.t.Helper()
	if mod != nil {
		mod(&e.opts)
	}
	srv, err := New(e.opts)
	if err != nil {
		e.t.Fatalf("New: %v", err)
	}
	e.srv = srv
	e.h = srv.Handler()
	e.cookies = map[string]string{}
}

func (e *env) do(req *http.Request) *httptest.ResponseRecorder {
	e.t.Helper()
	for name, value := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(e.cookies, c.Name)
		} else {
			e.cookies[c.Name] = c.Value
		}
	}
	return rec
}

func (e *env) get(target string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(httptest.NewRequest(http.MethodGet, target, nil))
}

func (e *env) postForm(path string, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return e.do(req)
}

func (e *env) postJSON(path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		e.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(data)))
	req.Header.Set("Content-Type", "application/json")
	return e.do(req)
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, rec.Body.String())
	}
	return out
}

func (e *env) register(name string, redirects ...string) string {
	e.t.Helper()
	rec := e.postJSON(pathRegister, map[string]any{"client_name": name, "redirect_uris": redirects})
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("register: status %d: %s", rec.Code, rec.Body.String())
	}
	id, _ := decodeJSON(e.t, rec)["client_id"].(string)
	if id == "" {
		e.t.Fatal("register: no client_id")
	}
	return id
}

// authParams returns a valid authorization request for clientID.
func authParams(clientID string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {testRedirect},
		"code_challenge":        {pkceChallenge(testVerifier)},
		"code_challenge_method": {"S256"},
		"resource":              {testResource},
		"state":                 {"client-state"},
		"scope":                 {"mcp:read"},
	}
}

func (e *env) authorize(params url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.get(pathAuthorize + "?" + params.Encode())
}

var hiddenField = regexp.MustCompile(`<input type="hidden" name="(id|csrf)" value="([^"]*)">`)

func consentFields(t *testing.T, body string) (id, csrf string) {
	t.Helper()
	for _, m := range hiddenField.FindAllStringSubmatch(body, -1) {
		if m[1] == "id" {
			id = m[2]
		} else {
			csrf = m[2]
		}
	}
	if id == "" || csrf == "" {
		t.Fatalf("consent page lacks the hidden fields: %s", body)
	}
	return id, csrf
}

func location(t *testing.T, rec *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	loc := rec.Header().Get("Location")
	if loc == "" {
		t.Fatalf("no Location header; status %d: %s", rec.Code, rec.Body.String())
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// approve runs /oauth/authorize and approves the consent page. It returns
// the provider authorization URL the browser is sent to.
func (e *env) approve(params url.Values) *url.URL {
	e.t.Helper()
	page := e.authorize(params)
	if page.Code != http.StatusOK {
		e.t.Fatalf("authorize: status %d: %s", page.Code, page.Body.String())
	}
	id, csrf := consentFields(e.t, page.Body.String())
	rec := e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}})
	if rec.Code != http.StatusSeeOther {
		e.t.Fatalf("consent: status %d: %s", rec.Code, rec.Body.String())
	}
	return location(e.t, rec)
}

// idClaims are the claims of a well-formed ID token for the request that
// produced providerURL.
func (e *env) idClaims(providerURL *url.URL) jwt.MapClaims {
	now := e.clock.Now()
	return jwt.MapClaims{
		"iss":            providerIssuer,
		"aud":            providerClient,
		"azp":            providerClient,
		"sub":            "google-subject-1",
		"email":          "Alice@Example.com",
		"email_verified": true,
		"hd":             "example.com",
		"nonce":          providerURL.Query().Get("nonce"),
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	}
}

// callback plays the provider's part: it signs an ID token, optionally
// altered by mod, and sends the browser back to /oauth/callback.
func (e *env) callback(providerURL *url.URL, mod func(jwt.MapClaims)) *httptest.ResponseRecorder {
	e.t.Helper()
	claims := e.idClaims(providerURL)
	if mod != nil {
		mod(claims)
	}
	code := e.fp.issue(providerURL.Query().Get("code_challenge"), claims)
	q := url.Values{"state": {providerURL.Query().Get("state")}, "code": {code}}
	return e.get(pathCallback + "?" + q.Encode())
}

// login runs the whole browser part and returns the authorization code
// delivered to the client.
func (e *env) login(params url.Values, mod func(jwt.MapClaims)) string {
	e.t.Helper()
	rec := e.callback(e.approve(params), mod)
	if rec.Code != http.StatusSeeOther {
		e.t.Fatalf("callback: status %d: %s", rec.Code, rec.Body.String())
	}
	code := location(e.t, rec).Query().Get("code")
	if code == "" {
		e.t.Fatalf("callback delivered no code: %s", rec.Header().Get("Location"))
	}
	return code
}

func (e *env) token(form url.Values) (int, map[string]any) {
	e.t.Helper()
	rec := e.postForm(pathToken, form)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		e.t.Errorf("token response Cache-Control = %q, want no-store", got)
	}
	return rec.Code, decodeJSON(e.t, rec)
}

func codeForm(clientID, code string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {testRedirect},
		"code_verifier": {testVerifier},
	}
}

func refreshForm(clientID, token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {clientID}}
}

// signIn registers nothing: it logs the default user in for clientID and
// returns the token response.
func (e *env) signIn(clientID string, mod func(jwt.MapClaims)) map[string]any {
	e.t.Helper()
	status, body := e.token(codeForm(clientID, e.login(authParams(clientID), mod)))
	if status != http.StatusOK {
		e.t.Fatalf("token: status %d: %v", status, body)
	}
	return body
}

func (e *env) accessClaims(raw string) (*jwt.Token, jwt.MapClaims) {
	e.t.Helper()
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"ES256"}), jwt.WithTimeFunc(e.clock.Now), jwt.WithExpirationRequired())
	token, err := parser.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return e.srv.PublicKey(), nil })
	if err != nil {
		e.t.Fatalf("access token does not verify with PublicKey(): %v", err)
	}
	return token, claims
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}
