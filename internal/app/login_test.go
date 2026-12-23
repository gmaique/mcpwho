package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/config"
	"github.com/gmaique/mcpwho/internal/jwks"
	"github.com/gmaique/mcpwho/internal/testserver"
)

// fakeGoogle is an OpenID Connect provider that signs in whoever the test
// says is sitting at the browser, without asking. It signs ID tokens with
// RS256, as Google does.
type fakeGoogle struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu     sync.Mutex
	person jwt.MapClaims // claims of the next sign-in
	codes  map[string]jwt.MapClaims
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGoogle{key: key, codes: map[string]jwt.MapClaims{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		g.mu.Lock()
		claims := jwt.MapClaims{
			"iss": "https://accounts.google.com", "aud": q.Get("client_id"), "nonce": q.Get("nonce"),
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		}
		for k, v := range g.person {
			claims[k] = v
		}
		code := fmt.Sprintf("code-%d", len(g.codes))
		g.codes[code] = claims
		g.mu.Unlock()
		back := q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
		http.Redirect(w, r, back, http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		g.mu.Lock()
		claims, ok := g.codes[r.PostForm.Get("code")]
		g.mu.Unlock()
		if !ok || r.PostForm.Get("client_secret") != "google-secret" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "g1"
		signed, _ := tok.SignedString(g.key)
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed})
	})
	mux.HandleFunc("/certs", func(w http.ResponseWriter, _ *http.Request) {
		jwk, _ := jwks.FromPublicKey("g1", &g.key.PublicKey)
		_ = json.NewEncoder(w).Encode(jwks.Set{Keys: []jwks.JWK{jwk}})
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGoogle) nextSignIn(email, hd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.person = jwt.MapClaims{"sub": "google-" + email, "email": email, "email_verified": true}
	if hd != "" {
		g.person["hd"] = hd
	}
}

var hiddenField = regexp.MustCompile(`name="(id|csrf)" value="([^"]+)"`)

// The whole team setup through real listeners: a client discovers the
// authorization server from a 401, registers, the person approves and signs
// in at the provider, and the token that comes out is the one the proxy
// accepts. Calls then rotate over two upstream accounts, group rules decide,
// and the audit log names the person and the account.
func TestSignInThenCallThroughPooledUpstream(t *testing.T) {
	google := newFakeGoogle(t)
	fake := testserver.New(testserver.Options{RequireBearer: "up"})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Both accounts of the pool are valid at this upstream.
		if key := r.Header.Get("X-Api-Key"); key == "key-a" || key == "key-b" {
			r.Header.Set("Authorization", "Bearer up")
		}
		fake.ServeHTTP(w, r)
	}))
	defer upstream.Close()

	listen := freeAddr(t)
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	doc := fmt.Sprintf(`
listen: %[1]s
public_url: http://%[1]s
login:
  client_id: google-client
  client_secret: google-secret
  allowed_domains: [example.com]
  state_file: %[4]s
  endpoints:
    authorization_url: %[2]s/auth
    token_url: %[2]s/token
    jwks_url: %[2]s/certs
auth:
  required_scopes: [mcp:call]
  scopes_supported: [mcp:call]
upstreams:
  - name: metrics
    prefix: /mcp/metrics
    url: "%[3]s"
    credentials:
      - {name: account-a, headers: {X-Api-Key: key-a}}
      - {name: account-b, headers: {X-Api-Key: key-b}}
audit:
  path: %[5]s
policy:
  default: deny
  groups:
    sre: [alice@example.com]
  rules:
    - groups: [sre]
      allow: [echo, add]
`, listen, google.srv.URL, upstream.URL, filepath.Join(dir, "login.json"), auditPath)
	cfg, err := config.Parse([]byte(doc), os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, shutdown := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	base := "http://" + listen
	waitReady(t, base+"/healthz")

	endpoint := base + "/mcp/metrics"
	call := func(bearer string, id int, tool string) *http.Response {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{"text":"hi"}}}`, id, tool)
		req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", tool)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	getJSON := func(u string) map[string]any {
		resp, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d, %v", u, resp.StatusCode, err)
		}
		return out
	}

	// Discovery, the way a client does it: 401, resource metadata, server
	// metadata.
	unauth := call("", 1, "echo")
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("call without a token: status %d", unauth.StatusCode)
	}
	challenge := unauth.Header.Get("WWW-Authenticate")
	metadataURL := regexp.MustCompile(`resource_metadata="([^"]+)"`).FindStringSubmatch(challenge)
	if metadataURL == nil {
		t.Fatalf("no resource_metadata in %q", challenge)
	}
	resource := getJSON(metadataURL[1])
	servers, _ := resource["authorization_servers"].([]any)
	if len(servers) != 1 || servers[0] != base {
		t.Fatalf("authorization_servers = %v, want the proxy itself", servers)
	}
	meta := getJSON(base + "/.well-known/oauth-authorization-server")
	if meta["issuer"] != base {
		t.Fatalf("issuer = %v", meta["issuer"])
	}

	// Registration.
	const redirect = "http://127.0.0.1:9/callback"
	regBody := `{"client_name":"Test Client","redirect_uris":["` + redirect + `"]}`
	regResp, err := http.Post(meta["registration_endpoint"].(string), "application/json", strings.NewReader(regBody))
	if err != nil {
		t.Fatal(err)
	}
	var registered struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&registered)
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated || registered.ClientID == "" {
		t.Fatalf("registration: status %d", regResp.StatusCode)
	}

	// signIn runs the browser part and returns where the browser ends up:
	// the client's redirect URI with a code, or the last page shown.
	signIn := func(verifier string) (*url.URL, *http.Response) {
		jar, _ := cookiejar.New(nil)
		browser := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(req.URL.String(), redirect) {
				return http.ErrUseLastResponse
			}
			return nil
		}}
		sum := sha256.Sum256([]byte(verifier))
		authorize := meta["authorization_endpoint"].(string) + "?" + url.Values{
			"response_type": {"code"}, "client_id": {registered.ClientID}, "redirect_uri": {redirect},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
			"resource": {endpoint}, "state": {"client-state"}, "scope": {"mcp:call"},
		}.Encode()
		page, err := browser.Get(authorize)
		if err != nil {
			t.Fatal(err)
		}
		html, _ := io.ReadAll(page.Body)
		page.Body.Close()
		if page.StatusCode != http.StatusOK || !strings.Contains(string(html), "Test Client") || !strings.Contains(string(html), "127.0.0.1:9") {
			t.Fatalf("consent page: status %d, body %s", page.StatusCode, html)
		}
		form := url.Values{"action": {"approve"}}
		for _, m := range hiddenField.FindAllStringSubmatch(string(html), -1) {
			form.Set(m[1], m[2])
		}
		resp, err := browser.PostForm(base+"/oauth/consent", form)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		location, _ := resp.Location()
		return location, resp
	}

	// Someone outside the organization signs in at Google and gets nothing.
	google.nextSignIn("mallory@example.org", "example.org")
	if location, resp := signIn(strings.Repeat("v", 43)); location != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("outsider: status %d, location %v; want a 403 page and no redirect", resp.StatusCode, location)
	}

	// Alice does.
	verifier := strings.Repeat("a", 64)
	google.nextSignIn("Alice@Example.com", "example.com")
	location, _ := signIn(verifier)
	if location == nil || location.Query().Get("code") == "" || location.Query().Get("state") != "client-state" {
		t.Fatalf("sign-in did not end at the client with a code: %v", location)
	}
	tokenResp, err := http.PostForm(meta["token_endpoint"].(string), url.Values{
		"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "client_id": {registered.ClientID},
		"redirect_uri": {redirect}, "code_verifier": {verifier}, "resource": {endpoint},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(tokenResp.Body).Decode(&tokens)
	tokenResp.Body.Close()
	if tokenResp.StatusCode != http.StatusOK || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("token endpoint: status %d", tokenResp.StatusCode)
	}

	// The token works at the proxy, and only what the group allows.
	for id := 1; id <= 4; id++ {
		if resp := call(tokens.AccessToken, id, "echo"); resp.StatusCode != http.StatusOK {
			t.Fatalf("echo %d: status %d", id, resp.StatusCode)
		}
	}
	denied := call(tokens.AccessToken, 5, "delete_record")
	body, _ := io.ReadAll(denied.Body)
	if !strings.Contains(string(body), "not permitted") {
		t.Errorf("delete_record: %s", body)
	}

	// An identity assertion is a JWT issued by this same process under the
	// same issuer name. It is signed with another key and has another type,
	// so it must not pass for an access token.
	for _, captured := range fake.Requests() {
		if assertion := captured.Header.Get("X-Mcpwho-Identity"); assertion != "" {
			if resp := call(assertion, 6, "echo"); resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("identity assertion used as a bearer token: status %d, want 401", resp.StatusCode)
			}
			break
		}
	}

	shutdown()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a.Close()

	file, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var used []string
	summary, err := audit.Verify(file, func(rec audit.Record) {
		if rec.User != "alice@example.com" || rec.Agent != registered.ClientID {
			t.Errorf("record %d: user %q agent %q", rec.Seq, rec.User, rec.Agent)
		}
		if rec.Decision == audit.DecisionAllow {
			used = append(used, rec.Credential)
		} else if rec.Name != "delete_record" || rec.Credential != "" {
			t.Errorf("denied record: tool %q credential %q", rec.Name, rec.Credential)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 5 {
		t.Errorf("audit records = %d, want 5", summary.Records)
	}
	if got := strings.Join(used, " "); got != "account-a account-b account-a account-b" {
		t.Errorf("credentials used = %q", got)
	}
}
