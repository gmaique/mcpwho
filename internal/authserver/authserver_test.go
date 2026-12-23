package authserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/jwks"
)

func TestHappyPath(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("Example Client", testRedirect)

	providerURL := e.approve(authParams(clientID))
	pq := providerURL.Query()
	wantProvider := map[string]string{
		"response_type":         "code",
		"client_id":             providerClient,
		"redirect_uri":          testIssuer + "/oauth/callback",
		"scope":                 "openid email",
		"code_challenge_method": "S256",
		"hd":                    "example.com",
	}
	for k, want := range wantProvider {
		if got := pq.Get(k); got != want {
			t.Errorf("provider request %s = %q, want %q", k, got, want)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if pq.Get(k) == "" {
			t.Errorf("provider request lacks %s", k)
		}
	}
	if !strings.HasPrefix(providerURL.String(), e.fp.srv.URL+"/authorize?") {
		t.Errorf("provider redirect = %s", providerURL)
	}
	if got := e.cookies["__Host-mcpwho-state"]; got != pq.Get("state") {
		t.Errorf("state cookie = %q, want the provider state", got)
	}
	if _, ok := e.cookies["__Host-mcpwho-consent"]; ok {
		t.Error("consent cookie was not cleared after approval")
	}

	rec := e.callback(providerURL, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback status = %d: %s", rec.Code, rec.Body.String())
	}
	back := location(t, rec)
	if got := back.Scheme + "://" + back.Host + back.Path; got != testRedirect {
		t.Errorf("client redirect = %q, want %q", got, testRedirect)
	}
	if back.Query().Get("state") != "client-state" || back.Query().Get("iss") != testIssuer {
		t.Errorf("client redirect query = %s", back.RawQuery)
	}
	if _, ok := e.cookies["__Host-mcpwho-state"]; ok {
		t.Error("state cookie was not cleared after the callback")
	}
	// The provider leg used PKCE and the confidential-client secret: the
	// fake provider refuses the exchange otherwise, and this is what it saw.
	if form := e.fp.tokenForm(); form.Get("code_verifier") == "" || form.Get("client_secret") != providerSecret {
		t.Errorf("provider token request = %v", form)
	}

	form := codeForm(clientID, back.Query().Get("code"))
	form.Set("resource", testResource)
	status, body := e.token(form)
	if status != http.StatusOK {
		t.Fatalf("token status = %d: %v", status, body)
	}
	if str(body, "token_type") != "Bearer" || body["expires_in"] != float64(3600) || str(body, "scope") != "mcp:read" || str(body, "refresh_token") == "" {
		t.Errorf("token response = %v", body)
	}

	token, claims := e.accessClaims(str(body, "access_token"))
	if token.Header["typ"] != AccessTokenType || token.Header["kid"] != e.srv.KeyID() || token.Header["alg"] != "ES256" {
		t.Errorf("access token header = %v", token.Header)
	}
	want := map[string]any{
		"iss":        testIssuer,
		"aud":        testResource, // a string, not an array
		"sub":        "alice@example.com",
		"email":      "alice@example.com",
		"google_sub": "google-subject-1",
		"hd":         "example.com",
		"client_id":  clientID,
		"scope":      "mcp:read",
		"iat":        float64(e.clock.Now().Unix()),
		"exp":        float64(e.clock.Now().Add(time.Hour).Unix()),
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %s = %#v, want %#v", k, claims[k], v)
		}
	}
	if str(claims, "jti") == "" {
		t.Error("access token has no jti")
	}
}

func TestScopeDefaultsToAllSupported(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	params := authParams(clientID)
	params.Del("scope")
	// One trailing slash on the resource is tolerated; the token still
	// names the canonical resource.
	params.Set("resource", testResource+"/")
	status, body := e.token(codeForm(clientID, e.login(params, nil)))
	if status != http.StatusOK || str(body, "scope") != "mcp:read mcp:write" {
		t.Fatalf("status %d, body %v", status, body)
	}
	_, claims := e.accessClaims(str(body, "access_token"))
	if claims["aud"] != testResource {
		t.Errorf("aud = %v, want the canonical resource", claims["aud"])
	}
}

func TestRefreshRotationAndReuseDetection(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	first := str(e.signIn(clientID, nil), "refresh_token")

	status, body := e.token(refreshForm(clientID, first))
	if status != http.StatusOK {
		t.Fatalf("refresh: status %d: %v", status, body)
	}
	second := str(body, "refresh_token")
	if second == "" || second == first {
		t.Fatalf("refresh token was not rotated: %q", second)
	}
	_, claims := e.accessClaims(str(body, "access_token"))
	if claims["sub"] != "alice@example.com" || claims["aud"] != testResource || claims["client_id"] != clientID || claims["scope"] != "mcp:read" {
		t.Errorf("refreshed access token claims = %v", claims)
	}

	// Another client cannot use the token, and trying does not burn it.
	if status, body := e.token(refreshForm("someone-else", second)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("refresh with another client_id: status %d, body %v", status, body)
	}
	status, body = e.token(refreshForm(clientID, second))
	if status != http.StatusOK {
		t.Fatalf("second refresh: status %d: %v", status, body)
	}
	third := str(body, "refresh_token")

	// Reuse of a rotated token: refused, and the newest token dies with it.
	if status, body := e.token(refreshForm(clientID, first)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("reused refresh token: status %d, body %v", status, body)
	}
	if status, body := e.token(refreshForm(clientID, third)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("family survived reuse detection: status %d, body %v", status, body)
	}
}

func TestRefreshFamilyExpiryIsAbsolute(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.RefreshTokenTTL = 3 * time.Hour })
	clientID := e.register("c", testRedirect)
	refresh := str(e.signIn(clientID, nil), "refresh_token")
	for range 2 {
		e.clock.Advance(time.Hour)
		status, body := e.token(refreshForm(clientID, refresh))
		if status != http.StatusOK {
			t.Fatalf("refresh: status %d: %v", status, body)
		}
		refresh = str(body, "refresh_token")
	}
	// Three hours after the login, even though the token is one hour old.
	e.clock.Advance(time.Hour)
	if status, body := e.token(refreshForm(clientID, refresh)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("refresh after family expiry: status %d, body %v", status, body)
	}
}

func TestRefreshScopeAndResource(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	params := authParams(clientID)
	params.Set("scope", "mcp:read mcp:write")
	_, body := e.token(codeForm(clientID, e.login(params, nil)))
	refresh := str(body, "refresh_token")

	form := refreshForm(clientID, refresh)
	form.Set("scope", "admin")
	if status, body := e.token(form); status != http.StatusBadRequest || str(body, "error") != "invalid_scope" {
		t.Errorf("wider scope: status %d, body %v", status, body)
	}
	form = refreshForm(clientID, refresh)
	form.Set("resource", "https://mcp.example.com/mcp/other")
	if status, body := e.token(form); status != http.StatusBadRequest || str(body, "error") != "invalid_target" {
		t.Errorf("other resource: status %d, body %v", status, body)
	}
	// Neither failure consumed the token; a narrower scope is granted.
	form = refreshForm(clientID, refresh)
	form.Set("scope", "mcp:write")
	status, body := e.token(form)
	if status != http.StatusOK || str(body, "scope") != "mcp:write" {
		t.Fatalf("narrowed refresh: status %d, body %v", status, body)
	}
}

func TestCodeReplayRevokesTokens(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	code := e.login(authParams(clientID), nil)

	status, body := e.token(codeForm(clientID, code))
	if status != http.StatusOK {
		t.Fatalf("first use: status %d: %v", status, body)
	}
	refresh := str(body, "refresh_token")

	if status, body := e.token(codeForm(clientID, code)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("replayed code: status %d, body %v", status, body)
	}
	if status, body := e.token(refreshForm(clientID, refresh)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("refresh token survived a code replay: status %d, body %v", status, body)
	}
}

func TestCodeGrantErrors(t *testing.T) {
	tests := []struct {
		name      string
		mod       func(form url.Values)
		wantError string
	}{
		{"wrong verifier", func(f url.Values) { f.Set("code_verifier", strings.Repeat("x", 43)) }, "invalid_grant"},
		{"missing verifier", func(f url.Values) { f.Del("code_verifier") }, "invalid_request"},
		{"challenge sent as verifier", func(f url.Values) { f.Set("code_verifier", pkceChallenge(testVerifier)) }, "invalid_grant"},
		{"another client", func(f url.Values) { f.Set("client_id", "another-client") }, "invalid_grant"},
		{"another redirect URI", func(f url.Values) { f.Set("redirect_uri", testRedirect+"/") }, "invalid_grant"},
		{"another resource", func(f url.Values) { f.Set("resource", "https://mcp.example.com/mcp/other") }, "invalid_target"},
		{"missing code", func(f url.Values) { f.Del("code") }, "invalid_request"},
		{"made-up code", func(f url.Values) { f.Set("code", "made-up") }, "invalid_grant"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			clientID := e.register("c", testRedirect)
			code := e.login(authParams(clientID), nil)
			form := codeForm(clientID, code)
			tc.mod(form)
			status, body := e.token(form)
			if status != http.StatusBadRequest || str(body, "error") != tc.wantError {
				t.Fatalf("status %d, body %v, want 400 %s", status, body, tc.wantError)
			}
			if _, ok := body["access_token"]; ok {
				t.Fatal("an access token was issued")
			}
			// The failed attempt consumed the code, except where the
			// request never named it.
			if tc.name == "missing code" || tc.name == "made-up code" {
				return
			}
			if status, body := e.token(codeForm(clientID, code)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
				t.Errorf("code still usable after a failed attempt: status %d, body %v", status, body)
			}
		})
	}
}

func TestCodeExpires(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	code := e.login(authParams(clientID), nil)
	e.clock.Advance(61 * time.Second)
	if status, body := e.token(codeForm(clientID, code)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("expired code: status %d, body %v", status, body)
	}
}

func TestTokenEndpointGrantTypes(t *testing.T) {
	e := newEnv(t, nil)
	if status, body := e.token(url.Values{"grant_type": {"client_credentials"}}); status != http.StatusBadRequest || str(body, "error") != "unsupported_grant_type" {
		t.Errorf("status %d, body %v", status, body)
	}
	if status, body := e.token(url.Values{}); status != http.StatusBadRequest || str(body, "error") != "invalid_request" {
		t.Errorf("status %d, body %v", status, body)
	}
	// Parameters in the query string are ignored.
	rec := e.do(httptest.NewRequest(http.MethodPost, pathToken+"?grant_type=refresh_token&refresh_token=x&client_id=y", nil))
	if body := decodeJSON(t, rec); rec.Code != http.StatusBadRequest || str(body, "error") != "invalid_request" {
		t.Errorf("query-string grant: status %d, body %v", rec.Code, body)
	}
}

func TestAuthorizeErrorsRedirectToClient(t *testing.T) {
	tests := []struct {
		name      string
		mod       func(p url.Values)
		wantError string
	}{
		{"token response type", func(p url.Values) { p.Set("response_type", "token") }, "unsupported_response_type"},
		{"missing response type", func(p url.Values) { p.Del("response_type") }, "unsupported_response_type"},
		{"missing code challenge", func(p url.Values) { p.Del("code_challenge") }, "invalid_request"},
		{"plain challenge method", func(p url.Values) { p.Set("code_challenge_method", "plain") }, "invalid_request"},
		{"missing challenge method", func(p url.Values) { p.Del("code_challenge_method") }, "invalid_request"},
		{"short code challenge", func(p url.Values) { p.Set("code_challenge", "short") }, "invalid_request"},
		{"missing resource", func(p url.Values) { p.Del("resource") }, "invalid_target"},
		{"unknown resource", func(p url.Values) { p.Set("resource", "https://mcp.example.com/mcp/other") }, "invalid_target"},
		{"resource prefix", func(p url.Values) { p.Set("resource", "https://mcp.example.com/mcp") }, "invalid_target"},
		{"two resources", func(p url.Values) { p.Add("resource", testResource) }, "invalid_target"},
		{"unsupported scope only", func(p url.Values) { p.Set("scope", "admin") }, "invalid_scope"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			params := authParams(e.register("c", testRedirect))
			tc.mod(params)
			rec := e.authorize(params)
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302: %s", rec.Code, rec.Body.String())
			}
			back := location(t, rec)
			if !strings.HasPrefix(back.String(), testRedirect+"?") {
				t.Errorf("redirected to %s", back)
			}
			q := back.Query()
			if q.Get("error") != tc.wantError || q.Get("state") != "client-state" || q.Get("iss") != testIssuer || q.Get("error_description") == "" {
				t.Errorf("redirect query = %s, want error %s", back.RawQuery, tc.wantError)
			}
			if q.Has("code") {
				t.Error("a code was issued")
			}
			if len(e.srv.pending) != 0 {
				t.Error("a pending authorization was stored")
			}
		})
	}
}

func TestAuthorizeNeverRedirectsToUnregisteredURI(t *testing.T) {
	tests := []struct {
		name string
		mod  func(p url.Values)
	}{
		{"unknown client", func(p url.Values) { p.Set("client_id", "nobody") }},
		{"missing client", func(p url.Values) { p.Del("client_id") }},
		{"missing redirect URI", func(p url.Values) { p.Del("redirect_uri") }},
		{"other host", func(p url.Values) { p.Set("redirect_uri", "https://attacker.example.org/callback") }},
		{"trailing slash", func(p url.Values) { p.Set("redirect_uri", testRedirect+"/") }},
		{"extra query", func(p url.Values) { p.Set("redirect_uri", testRedirect+"?x=1") }},
		{"path prefix", func(p url.Values) { p.Set("redirect_uri", testRedirect+"/../evil") }},
		{"upper-case host", func(p url.Values) { p.Set("redirect_uri", "https://CLIENT.example.org/callback") }},
		// Also wrong in every other way: the redirect check still wins.
		{"other host and bad request", func(p url.Values) {
			p.Set("redirect_uri", "https://attacker.example.org/callback")
			p.Set("response_type", "token")
			p.Del("code_challenge")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			params := authParams(e.register("c", testRedirect))
			tc.mod(params)
			rec := e.authorize(params)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", rec.Code)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("redirected to %s", loc)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Errorf("Content-Type = %q, want an HTML page", ct)
			}
			if strings.Contains(rec.Body.String(), "attacker.example.org") {
				t.Error("the error page echoes the unregistered redirect URI")
			}
			if len(e.srv.pending) != 0 {
				t.Error("a pending authorization was stored")
			}
		})
	}
}

func TestConsentPage(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register(`<script>alert(1)</script>`, "http://127.0.0.1:53123/cb", testRedirect)
	params := authParams(clientID)
	params.Set("redirect_uri", "http://127.0.0.1:53123/cb")
	params.Set("scope", "mcp:read mcp:write")
	rec := e.authorize(params)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()

	if strings.Contains(body, "<script") {
		t.Error("client_name was not escaped")
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"self-declared by the application and is not verified",
		`<span class="host">127.0.0.1:53123</span>`,
		"http://127.0.0.1:53123/cb",
		"loopback address",
		"<strong>files</strong>",
		testResource,
		"<code>mcp:read</code>",
		"<code>mcp:write</code>",
		"Sign-in continues at " + strings.TrimPrefix(e.fp.srv.URL, "http://"),
		`name="action" value="approve"`,
		`name="action" value="deny"`,
		`<form method="post" action="/oauth/consent">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}

	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "style-src 'unsafe-inline'", "form-action 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	// form-action also names the two places the form's redirect can lead
	// to, and nothing else.
	wantFormAction := "form-action 'self' " + e.fp.srv.URL + " http://127.0.0.1:53123;"
	if !strings.Contains(csp, wantFormAction) {
		t.Errorf("CSP %q lacks %q", csp, wantFormAction)
	}
	wantHeaders := map[string]string{
		"X-Frame-Options": "DENY",
		"Cache-Control":   "no-store",
		"Referrer-Policy": "no-referrer",
	}
	for k, want := range wantHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("the consent page sends CORS headers")
	}

	cookie := rec.Header().Get("Set-Cookie")
	_, csrf := consentFields(t, body)
	for _, want := range []string{"__Host-mcpwho-consent=" + csrf, "Path=/", "Secure", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("Set-Cookie %q lacks %q", cookie, want)
		}
	}
	if strings.Contains(cookie, "Domain=") {
		t.Errorf("Set-Cookie %q has a Domain, which __Host- forbids", cookie)
	}
}

func TestConsentPageWithoutLoopbackOrGoogle(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Provider.AuthorizationURL = ""
	})
	clientID := e.register("Native", "myapp://callback", testRedirect)

	rec := e.authorize(authParams(clientID))
	body := rec.Body.String()
	if strings.Contains(body, "loopback address") {
		t.Error("loopback warning shown for an https redirect URI")
	}
	if !strings.Contains(body, `<span class="host">client.example.org</span>`) || !strings.Contains(body, "Sign-in continues at Google (accounts.google.com)") {
		t.Errorf("consent page: %s", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://accounts.google.com https://client.example.org;") {
		t.Errorf("CSP = %q", csp)
	}

	params := authParams(clientID)
	params.Set("redirect_uri", "myapp://callback")
	rec = e.authorize(params)
	if !strings.Contains(rec.Body.String(), `<span class="host">myapp:</span>`) {
		t.Errorf("private-use scheme is not prominent: %s", rec.Body.String())
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://accounts.google.com myapp:;") {
		t.Errorf("CSP = %q", csp)
	}
}

func TestCookiesOverPlainHTTP(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.PublicURL = "http://localhost:8080" })
	clientID := e.register("c", testRedirect)
	rec := e.authorize(authParams(clientID))
	cookie := rec.Header().Get("Set-Cookie")
	if !strings.HasPrefix(cookie, "mcpwho-consent=") || strings.Contains(cookie, "Secure") || !strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=Lax") {
		t.Errorf("consent cookie over http = %q", cookie)
	}
	id, csrf := consentFields(t, rec.Body.String())
	rec = e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("consent status = %d", rec.Code)
	}
	if _, ok := e.cookies["mcpwho-state"]; !ok {
		t.Errorf("no mcpwho-state cookie: %v", rec.Header().Values("Set-Cookie"))
	}
	for _, c := range rec.Header().Values("Set-Cookie") {
		if strings.Contains(c, "Secure") || strings.Contains(c, "__Host-") {
			t.Errorf("cookie over http = %q", c)
		}
	}
}

func TestConsentRequiresCSRFToken(t *testing.T) {
	tests := []struct {
		name string
		// mod alters the form and the cookie jar of an otherwise valid POST.
		mod func(form url.Values, cookies map[string]string)
	}{
		{"no field", func(f url.Values, _ map[string]string) { f.Del("csrf") }},
		{"wrong field", func(f url.Values, _ map[string]string) { f.Set("csrf", "wrong") }},
		{"no cookie", func(_ url.Values, c map[string]string) { delete(c, "__Host-mcpwho-consent") }},
		{"wrong cookie", func(_ url.Values, c map[string]string) { c["__Host-mcpwho-consent"] = "wrong" }},
		{"cookie and field agree with each other only", func(f url.Values, c map[string]string) {
			f.Set("csrf", "forged")
			c["__Host-mcpwho-consent"] = "forged"
		}},
	}
	for _, action := range []string{"approve", "deny"} {
		for _, tc := range tests {
			t.Run(action+"/"+tc.name, func(t *testing.T) {
				e := newEnv(t, nil)
				clientID := e.register("c", testRedirect)
				page := e.authorize(authParams(clientID))
				id, csrf := consentFields(t, page.Body.String())
				saved := e.cookies["__Host-mcpwho-consent"]

				form := url.Values{"id": {id}, "csrf": {csrf}, "action": {action}}
				tc.mod(form, e.cookies)
				rec := e.postForm(pathConsent, form)
				if rec.Code != http.StatusForbidden {
					t.Errorf("status = %d, want 403", rec.Code)
				}
				if loc := rec.Header().Get("Location"); loc != "" {
					t.Errorf("redirected to %s", loc)
				}
				if len(e.srv.states) != 0 {
					t.Error("a provider state was created")
				}

				// The forged POST did not cancel the real request.
				e.cookies["__Host-mcpwho-consent"] = saved
				rec = e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}})
				if rec.Code != http.StatusSeeOther {
					t.Errorf("genuine approval after a forged one: status %d", rec.Code)
				}
			})
		}
	}
}

func TestConsentUnknownOrAnsweredRequest(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	page := e.authorize(authParams(clientID))
	id, csrf := consentFields(t, page.Body.String())
	form := url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}}

	if rec := e.postForm(pathConsent, url.Values{"id": {"unknown"}, "csrf": {csrf}, "action": {"approve"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown id: status %d", rec.Code)
	}
	if rec := e.postForm(pathConsent, form); rec.Code != http.StatusSeeOther {
		t.Fatalf("approval: status %d", rec.Code)
	}
	// A second submission must not mint a second provider state.
	e.cookies["__Host-mcpwho-consent"] = csrf
	if rec := e.postForm(pathConsent, form); rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Errorf("second approval: status %d", rec.Code)
	}
	if len(e.srv.states) != 1 {
		t.Errorf("provider states = %d, want 1", len(e.srv.states))
	}

	// An expired request is refused even with the right token.
	page = e.authorize(authParams(clientID))
	id, csrf = consentFields(t, page.Body.String())
	e.clock.Advance(pendingTTL + time.Second)
	if rec := e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("expired request: status %d", rec.Code)
	}
}

func TestConsentDeny(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	page := e.authorize(authParams(clientID))
	id, csrf := consentFields(t, page.Body.String())

	rec := e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"deny"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d", rec.Code)
	}
	back := location(t, rec)
	q := back.Query()
	if !strings.HasPrefix(back.String(), testRedirect+"?") || q.Get("error") != "access_denied" || q.Get("state") != "client-state" || q.Get("iss") != testIssuer {
		t.Errorf("redirect = %s", back)
	}
	if len(e.srv.pending) != 0 || len(e.srv.states) != 0 {
		t.Error("the denied request is still pending")
	}
	if _, ok := e.cookies["__Host-mcpwho-consent"]; ok {
		t.Error("consent cookie was not cleared")
	}
	// It cannot be approved afterwards.
	e.cookies["__Host-mcpwho-consent"] = csrf
	if rec := e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("approval after denial: status %d", rec.Code)
	}
}

func TestCallbackState(t *testing.T) {
	newFlow := func(t *testing.T) (*env, *url.URL) {
		e := newEnv(t, nil)
		return e, e.approve(authParams(e.register("c", testRedirect)))
	}
	refused := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body.String())
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("redirected to %s", loc)
		}
	}

	t.Run("state differs from the cookie", func(t *testing.T) {
		e, providerURL := newFlow(t)
		e.cookies["__Host-mcpwho-state"] = "another-browser"
		refused(t, e.callback(providerURL, nil))
		if len(e.srv.codes) != 0 {
			t.Error("a code was issued")
		}
	})
	t.Run("no cookie", func(t *testing.T) {
		e, providerURL := newFlow(t)
		delete(e.cookies, "__Host-mcpwho-state")
		refused(t, e.callback(providerURL, nil))
	})
	t.Run("no state parameter", func(t *testing.T) {
		e, _ := newFlow(t)
		refused(t, e.get(pathCallback+"?code=x"))
	})
	t.Run("unknown state", func(t *testing.T) {
		e, _ := newFlow(t)
		e.cookies["__Host-mcpwho-state"] = "made-up"
		refused(t, e.get(pathCallback+"?state=made-up&code=x"))
	})
	t.Run("expired state", func(t *testing.T) {
		e, providerURL := newFlow(t)
		e.clock.Advance(pendingTTL + time.Second)
		refused(t, e.callback(providerURL, nil))
	})
	t.Run("state reuse", func(t *testing.T) {
		e, providerURL := newFlow(t)
		state := providerURL.Query().Get("state")
		if rec := e.callback(providerURL, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("first callback: status %d", rec.Code)
		}
		e.cookies["__Host-mcpwho-state"] = state
		refused(t, e.callback(providerURL, nil))
		if len(e.srv.codes) != 1 {
			t.Errorf("codes = %d, want 1", len(e.srv.codes))
		}
	})
	t.Run("state is consumed by a failed callback", func(t *testing.T) {
		e, providerURL := newFlow(t)
		state := providerURL.Query().Get("state")
		e.callback(providerURL, func(c jwt.MapClaims) { c["nonce"] = "wrong" })
		e.cookies["__Host-mcpwho-state"] = state
		refused(t, e.callback(providerURL, nil))
	})
}

func TestCallbackProviderError(t *testing.T) {
	e := newEnv(t, nil)
	providerURL := e.approve(authParams(e.register("c", testRedirect)))
	rec := e.get(pathCallback + "?error=access_denied&state=" + url.QueryEscape(providerURL.Query().Get("state")))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	q := location(t, rec).Query()
	if q.Get("error") != "access_denied" || q.Get("state") != "client-state" || q.Has("code") {
		t.Errorf("redirect query = %v", q)
	}
	if len(e.srv.pending) != 0 || len(e.srv.states) != 0 {
		t.Error("the request is still pending")
	}
}

func TestIDTokenValidation(t *testing.T) {
	tests := []struct {
		name string
		mod  func(e *env, c jwt.MapClaims)
	}{
		{"wrong audience", func(_ *env, c jwt.MapClaims) { c["aud"] = "another-client"; delete(c, "azp") }},
		{"audience shared with another party", func(_ *env, c jwt.MapClaims) {
			c["aud"] = []string{providerClient, "another-client"}
			c["azp"] = "another-client"
		}},
		{"wrong issuer", func(_ *env, c jwt.MapClaims) { c["iss"] = "https://accounts.example.org" }},
		{"missing issuer", func(_ *env, c jwt.MapClaims) { delete(c, "iss") }},
		{"wrong nonce", func(_ *env, c jwt.MapClaims) { c["nonce"] = "another-nonce" }},
		{"missing nonce", func(_ *env, c jwt.MapClaims) { delete(c, "nonce") }},
		{"expired", func(e *env, c jwt.MapClaims) { c["exp"] = e.clock.Now().Add(-10 * time.Minute).Unix() }},
		{"no expiry", func(_ *env, c jwt.MapClaims) { delete(c, "exp") }},
		{"bad signature", func(e *env, _ jwt.MapClaims) { e.fp.setSigner(mustKey(e.t)) }},
		{"email not verified", func(_ *env, c jwt.MapClaims) { c["email_verified"] = false }},
		{"email not verified as a string", func(_ *env, c jwt.MapClaims) { c["email_verified"] = "false" }},
		{"email_verified absent", func(_ *env, c jwt.MapClaims) { delete(c, "email_verified") }},
		{"no email", func(_ *env, c jwt.MapClaims) { delete(c, "email") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, nil)
			providerURL := e.approve(authParams(e.register("c", testRedirect)))
			rec := e.callback(providerURL, func(c jwt.MapClaims) { tc.mod(e, c) })
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			q := location(t, rec).Query()
			if q.Get("error") != "server_error" || q.Has("code") || q.Get("state") != "client-state" {
				t.Errorf("redirect query = %v", q)
			}
			if len(e.srv.codes) != 0 {
				t.Error("a code was issued")
			}
		})
	}

	t.Run("email_verified as the string true is accepted", func(t *testing.T) {
		e := newEnv(t, nil)
		clientID := e.register("c", testRedirect)
		e.login(authParams(clientID), func(c jwt.MapClaims) { c["email_verified"] = "true" })
	})
	t.Run("second form of the issuer is accepted", func(t *testing.T) {
		e := newEnv(t, nil)
		clientID := e.register("c", testRedirect)
		e.login(authParams(clientID), func(c jwt.MapClaims) { c["iss"] = "accounts.google.com" })
	})
}

func TestProviderExchangeFailure(t *testing.T) {
	e := newEnv(t, nil)
	providerURL := e.approve(authParams(e.register("c", testRedirect)))
	// A code the provider does not know.
	rec := e.get(pathCallback + "?code=unknown&state=" + url.QueryEscape(providerURL.Query().Get("state")))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if q := location(t, rec).Query(); q.Get("error") != "server_error" || q.Has("code") {
		t.Errorf("redirect query = %v", q)
	}
}

func TestAdmission(t *testing.T) {
	tests := []struct {
		name     string
		domains  []string
		emails   []string
		mod      func(c jwt.MapClaims)
		admitted bool
	}{
		{"allowed domain", []string{"example.com"}, nil, nil, true},
		{"hd compared without case", []string{"example.com"}, nil, func(c jwt.MapClaims) { c["hd"] = "EXAMPLE.com" }, true},
		{"another domain", []string{"example.com"}, nil, func(c jwt.MapClaims) {
			c["hd"] = "example.org"
			c["email"] = "mallory@example.org"
		}, false},
		{"no hd but the email ends with the allowed domain", []string{"example.com"}, nil, func(c jwt.MapClaims) { delete(c, "hd") }, false},
		{"empty hd", []string{"example.com"}, nil, func(c jwt.MapClaims) { c["hd"] = "" }, false},
		{"allowed email without hd", nil, []string{"Alice@example.com"}, func(c jwt.MapClaims) { delete(c, "hd") }, true},
		{"another email", nil, []string{"bob@example.com"}, nil, false},
		{"email list and domain list, domain matches", []string{"example.com"}, []string{"bob@example.org"}, nil, true},
		{"email list and domain list, email matches", []string{"example.org"}, []string{"alice@example.com"}, nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) {
				o.AllowedDomains = tc.domains
				o.AllowedEmails = tc.emails
			})
			clientID := e.register("c", testRedirect)
			rec := e.callback(e.approve(authParams(clientID)), tc.mod)
			if tc.admitted {
				if rec.Code != http.StatusSeeOther || !location(t, rec).Query().Has("code") {
					t.Fatalf("status %d, Location %q", rec.Code, rec.Header().Get("Location"))
				}
				return
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403", rec.Code)
			}
			if loc := rec.Header().Get("Location"); loc != "" {
				t.Errorf("redirected to %s", loc)
			}
			email := "alice@example.com"
			if tc.name == "another domain" {
				email = "mallory@example.org"
			}
			if !strings.Contains(rec.Body.String(), email) {
				t.Errorf("the page does not name %s: %s", email, rec.Body.String())
			}
			if len(e.srv.codes) != 0 {
				t.Error("a code was issued")
			}
		})
	}
}

func TestHDHint(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
		emails  []string
		want    string
	}{
		{"one domain", []string{"Example.com"}, nil, "example.com"},
		{"two domains", []string{"example.com", "example.org"}, nil, ""},
		{"one domain and an email", []string{"example.com"}, []string{"bob@example.org"}, ""},
		{"emails only", nil, []string{"alice@example.com"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) {
				o.AllowedDomains = tc.domains
				o.AllowedEmails = tc.emails
			})
			q := e.approve(authParams(e.register("c", testRedirect))).Query()
			if got := q.Get("hd"); got != tc.want || q.Has("hd") != (tc.want != "") {
				t.Errorf("hd = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAllowlistRemovalBlocksRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	key := mustKey(t)
	e := newEnv(t, func(o *Options) {
		o.StatePath = path
		o.SigningKey = key
		o.AllowedDomains = nil
		o.AllowedEmails = []string{"alice@example.com", "bob@example.com"}
	})
	clientID := e.register("c", testRedirect)
	refresh := str(e.signIn(clientID, nil), "refresh_token")

	// Same state file, alice no longer listed.
	e.restart(func(o *Options) { o.AllowedEmails = []string{"bob@example.com"} })
	if status, body := e.token(refreshForm(clientID, refresh)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Fatalf("refresh after removal: status %d, body %v", status, body)
	}
	// Putting her back does not revive the old session.
	e.restart(func(o *Options) { o.AllowedEmails = []string{"alice@example.com"} })
	if status, body := e.token(refreshForm(clientID, refresh)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Errorf("refresh after re-adding: status %d, body %v", status, body)
	}
}

func TestDomainRemovalBlocksRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	e := newEnv(t, func(o *Options) { o.StatePath = path })
	clientID := e.register("c", testRedirect)
	refresh := str(e.signIn(clientID, nil), "refresh_token")
	e.restart(func(o *Options) { o.AllowedDomains = []string{"example.org"} })
	if status, body := e.token(refreshForm(clientID, refresh)); status != http.StatusBadRequest || str(body, "error") != "invalid_grant" {
		t.Fatalf("status %d, body %v", status, body)
	}
}

func TestPersistenceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	key := mustKey(t)
	e := newEnv(t, func(o *Options) {
		o.StatePath = path
		o.SigningKey = key
	})
	clientID := e.register("Persistent", testRedirect)
	tokens := e.signIn(clientID, nil)
	kid := e.srv.KeyID()
	used := str(tokens, "refresh_token")
	_, body := e.token(refreshForm(clientID, used))
	refresh := str(body, "refresh_token")

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{used, refresh, str(tokens, "access_token")} {
		if strings.Contains(string(data), secret) {
			t.Error("the state file holds a token in clear")
		}
	}
	var file struct {
		Version int               `json:"version"`
		Clients []json.RawMessage `json:"clients"`
		Tokens  []json.RawMessage `json:"refresh_tokens"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.Version != 1 || len(file.Clients) != 1 || len(file.Tokens) != 2 {
		t.Errorf("state file = version %d, %d clients, %d refresh tokens", file.Version, len(file.Clients), len(file.Tokens))
	}
	if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*.tmp")); len(leftovers) != 0 {
		t.Errorf("temporary files left behind: %v", leftovers)
	}

	e.restart(nil)
	if e.srv.KeyID() != kid {
		t.Error("key id changed although the signing key did not")
	}
	// The access token issued before the restart still verifies.
	e.accessClaims(str(tokens, "access_token"))
	// The client survived: a new authorization request reaches consent.
	if rec := e.authorize(authParams(clientID)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Persistent") {
		t.Fatalf("authorize after restart: status %d", rec.Code)
	}
	// The refresh token survived.
	status, body := e.token(refreshForm(clientID, refresh))
	if status != http.StatusOK {
		t.Fatalf("refresh after restart: status %d: %v", status, body)
	}
	newest := str(body, "refresh_token")

	// So did the fact that the first one was used: reuse is still detected.
	e.restart(nil)
	if status, _ := e.token(refreshForm(clientID, used)); status != http.StatusBadRequest {
		t.Errorf("reuse after restart: status %d", status)
	}
	if status, _ := e.token(refreshForm(clientID, newest)); status != http.StatusBadRequest {
		t.Errorf("family survived reuse detected after a restart: status %d", status)
	}
}

func TestExpiredRefreshRecordsAreDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	e := newEnv(t, func(o *Options) { o.StatePath = path })
	clientID := e.register("c", testRedirect)
	refresh := str(e.signIn(clientID, nil), "refresh_token")

	e.clock.Advance(defaultRefreshTokenTTL + time.Minute)
	e.restart(nil)
	if len(e.srv.refresh) != 0 {
		t.Errorf("%d expired refresh records loaded", len(e.srv.refresh))
	}
	if status, _ := e.token(refreshForm(clientID, refresh)); status != http.StatusBadRequest {
		t.Errorf("expired refresh token: status %d", status)
	}
	// Any save rewrites the file without them.
	e.register("another", testRedirect)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"refresh_tokens":[]`) {
		t.Errorf("state file still lists refresh tokens: %s", data)
	}
}

func TestStateFileErrors(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	fp := newFakeProvider(t)

	t.Run("missing file is a first start", func(t *testing.T) {
		opts := baseOptions(fp, clock)
		opts.StatePath = filepath.Join(t.TempDir(), "absent.json")
		if _, err := New(opts); err != nil {
			t.Fatal(err)
		}
	})
	for name, content := range map[string]string{
		"not JSON":        "{not json",
		"unknown version": `{"version":2,"clients":[],"refresh_tokens":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			opts := baseOptions(fp, clock)
			opts.StatePath = filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(opts.StatePath, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := New(opts)
			if err == nil || !strings.Contains(err.Error(), opts.StatePath) {
				t.Fatalf("err = %v, want one naming %s", err, opts.StatePath)
			}
		})
	}
}

func TestSaveFailureDoesNotFailTheRequest(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.StatePath = filepath.Join(t.TempDir(), "missing-directory", "state.json")
	})
	// register asserts the 201.
	clientID := e.register("c", testRedirect)
	if rec := e.authorize(authParams(clientID)); rec.Code != http.StatusOK {
		t.Errorf("the client is not usable from memory: status %d", rec.Code)
	}
}

func TestRegisterValidation(t *testing.T) {
	none, secret := "none", "client_secret_basic"
	tests := []struct {
		name      string
		body      any
		wantError string // "" means accepted
	}{
		{"https", map[string]any{"redirect_uris": []string{"https://client.example.org/cb"}}, ""},
		{"https with query", map[string]any{"redirect_uris": []string{"https://client.example.org/cb?tenant=1"}}, ""},
		{"http localhost", map[string]any{"redirect_uris": []string{"http://localhost:8765/cb"}}, ""},
		{"http 127.0.0.1", map[string]any{"redirect_uris": []string{"http://127.0.0.1:8765/cb"}}, ""},
		{"http ::1", map[string]any{"redirect_uris": []string{"http://[::1]:8765/cb"}}, ""},
		{"private-use scheme", map[string]any{"redirect_uris": []string{"myapp://oauth/callback"}}, ""},
		{"reverse-domain scheme", map[string]any{"redirect_uris": []string{"com.example.app:/oauth"}}, ""},
		{"auth method none", map[string]any{"redirect_uris": []string{testRedirect}, "token_endpoint_auth_method": none}, ""},
		{"explicit grant and response types", map[string]any{"redirect_uris": []string{testRedirect}, "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}}, ""},
		{"ten redirect URIs", map[string]any{"redirect_uris": slices.Repeat([]string{testRedirect}, 10)}, ""},

		{"no redirect URIs", map[string]any{"client_name": "x"}, "invalid_redirect_uri"},
		{"empty redirect URIs", map[string]any{"redirect_uris": []string{}}, "invalid_redirect_uri"},
		{"eleven redirect URIs", map[string]any{"redirect_uris": slices.Repeat([]string{testRedirect}, 11)}, "invalid_redirect_uri"},
		{"http on a public host", map[string]any{"redirect_uris": []string{"http://client.example.org/cb"}}, "invalid_redirect_uri"},
		{"http on a lookalike of localhost", map[string]any{"redirect_uris": []string{"http://localhost.example.org/cb"}}, "invalid_redirect_uri"},
		{"http on a private address", map[string]any{"redirect_uris": []string{"http://192.168.1.10/cb"}}, "invalid_redirect_uri"},
		{"fragment", map[string]any{"redirect_uris": []string{"https://client.example.org/cb#frag"}}, "invalid_redirect_uri"},
		{"empty fragment", map[string]any{"redirect_uris": []string{"https://client.example.org/cb#"}}, "invalid_redirect_uri"},
		{"relative", map[string]any{"redirect_uris": []string{"/cb"}}, "invalid_redirect_uri"},
		{"no host", map[string]any{"redirect_uris": []string{"https:///cb"}}, "invalid_redirect_uri"},
		{"credentials", map[string]any{"redirect_uris": []string{"https://user@client.example.org/cb"}}, "invalid_redirect_uri"},
		{"host that would break a header", map[string]any{"redirect_uris": []string{"https://client.example.org;script-src/cb"}}, "invalid_redirect_uri"},
		{"IPv6 zone carrying a header directive", map[string]any{"redirect_uris": []string{"https://[fe80::1%25;frame-ancestors%20*%20x]/cb"}}, "invalid_redirect_uri"},
		{"javascript", map[string]any{"redirect_uris": []string{"javascript:alert(1)"}}, "invalid_redirect_uri"},
		{"JavaScript in upper case", map[string]any{"redirect_uris": []string{"JavaScript:alert(1)"}}, "invalid_redirect_uri"},
		{"data", map[string]any{"redirect_uris": []string{"data:text/html,x"}}, "invalid_redirect_uri"},
		{"file", map[string]any{"redirect_uris": []string{"file:///etc/passwd"}}, "invalid_redirect_uri"},
		{"vbscript", map[string]any{"redirect_uris": []string{"vbscript:x"}}, "invalid_redirect_uri"},
		{"blob", map[string]any{"redirect_uris": []string{"blob:https://client.example.org/1"}}, "invalid_redirect_uri"},
		{"about", map[string]any{"redirect_uris": []string{"about:blank"}}, "invalid_redirect_uri"},
		{"whitespace", map[string]any{"redirect_uris": []string{"https://client.example.org/cb x"}}, "invalid_redirect_uri"},
		{"one bad among good", map[string]any{"redirect_uris": []string{testRedirect, "http://client.example.org/cb"}}, "invalid_redirect_uri"},
		{"confidential client", map[string]any{"redirect_uris": []string{testRedirect}, "token_endpoint_auth_method": secret}, "invalid_client_metadata"},
		{"implicit grant", map[string]any{"redirect_uris": []string{testRedirect}, "grant_types": []string{"implicit"}}, "invalid_client_metadata"},
		{"token response type", map[string]any{"redirect_uris": []string{testRedirect}, "response_types": []string{"token"}}, "invalid_client_metadata"},
		{"very long name", map[string]any{"redirect_uris": []string{testRedirect}, "client_name": strings.Repeat("n", 300)}, "invalid_client_metadata"},
		{"not an object", []string{"x"}, "invalid_client_metadata"},
	}
	e := newEnv(t, nil)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := e.postJSON(pathRegister, tc.body)
			body := decodeJSON(t, rec)
			if tc.wantError != "" {
				if rec.Code != http.StatusBadRequest || str(body, "error") != tc.wantError {
					t.Errorf("status %d, body %v, want 400 %s", rec.Code, body, tc.wantError)
				}
				return
			}
			if rec.Code != http.StatusCreated {
				t.Fatalf("status %d, body %v, want 201", rec.Code, body)
			}
			if str(body, "client_id") == "" || str(body, "token_endpoint_auth_method") != "none" ||
				body["client_id_issued_at"] != float64(e.clock.Now().Unix()) || body["redirect_uris"] == nil ||
				body["grant_types"] == nil || body["response_types"] == nil {
				t.Errorf("registration response = %v", body)
			}
			if _, ok := body["client_secret"]; ok {
				t.Error("a client secret was issued to a public client")
			}
		})
	}

	t.Run("body over 64 KiB", func(t *testing.T) {
		rec := e.postJSON(pathRegister, map[string]any{"redirect_uris": []string{testRedirect}, "padding": strings.Repeat("p", 70<<10)})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d", rec.Code)
		}
	})
}

func TestMaxClientsEviction(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MaxClients = 3 })
	known := func(id string) bool {
		return e.authorize(authParams(id)).Code == http.StatusOK
	}
	a := e.register("a", testRedirect)
	e.clock.Advance(time.Second)
	b := e.register("b", testRedirect)
	e.clock.Advance(time.Second)
	c := e.register("c", testRedirect)
	e.clock.Advance(time.Second)

	// a is the oldest registration, but it is the only one in use.
	refresh := str(e.signIn(a, nil), "refresh_token")
	e.clock.Advance(time.Second)

	d := e.register("d", testRedirect)
	if len(e.srv.clients) != 3 {
		t.Fatalf("clients = %d, want 3", len(e.srv.clients))
	}
	if known(b) || !known(a) || !known(c) || !known(d) {
		t.Errorf("after one eviction: a=%v b=%v c=%v d=%v, want b evicted", known(a), known(b), known(c), known(d))
	}
	e.clock.Advance(time.Second)
	f := e.register("f", testRedirect)
	e.clock.Advance(time.Second)
	g := e.register("g", testRedirect)
	if !known(a) || known(c) || known(d) || !known(f) || !known(g) {
		t.Errorf("after three evictions: a=%v c=%v d=%v f=%v g=%v, want only c and d evicted", known(a), known(c), known(d), known(f), known(g))
	}

	// Once every client has been used, the least recently used one goes,
	// and its refresh tokens with it.
	e.clock.Advance(time.Second)
	e.signIn(f, nil)
	e.clock.Advance(time.Second)
	e.signIn(g, nil)
	e.clock.Advance(time.Second)
	e.register("h", testRedirect)
	if known(a) || !known(f) || !known(g) {
		t.Errorf("least recently used client was not the one evicted: a=%v f=%v g=%v", known(a), known(f), known(g))
	}
	if status, _ := e.token(refreshForm(a, refresh)); status != http.StatusBadRequest {
		t.Errorf("refresh token of an evicted client: status %d", status)
	}
}

func TestPendingAuthorizationsAreBounded(t *testing.T) {
	e := newEnv(t, nil)
	clientID := e.register("c", testRedirect)
	first := e.authorize(authParams(clientID))
	id, csrf := consentFields(t, first.Body.String())
	for range maxPending {
		e.clock.Advance(time.Millisecond)
		req := httptest.NewRequest(http.MethodGet, pathAuthorize+"?"+authParams(clientID).Encode(), nil)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
	}
	if got := len(e.srv.pending); got != maxPending {
		t.Fatalf("pending = %d, want %d", got, maxPending)
	}
	// The oldest one was evicted.
	e.cookies["__Host-mcpwho-consent"] = csrf
	if rec := e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("evicted request: status %d", rec.Code)
	}
}

func TestClientMetadataDocument(t *testing.T) {
	var docs *httptest.Server
	var fetches atomic.Int32
	docs = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		self := docs.URL + r.URL.Path
		doc := map[string]any{"client_id": self, "client_name": "Document Client", "redirect_uris": []string{testRedirect}}
		switch r.URL.Path {
		case "/client.json":
		case "/mismatch.json":
			doc["client_id"] = docs.URL + "/client.json"
		case "/no-redirects.json":
			delete(doc, "redirect_uris")
		case "/bad-redirect.json":
			doc["redirect_uris"] = []string{"http://client.example.org/cb"}
		case "/confidential.json":
			doc["token_endpoint_auth_method"] = "client_secret_post"
		case "/moved.json":
			http.Redirect(w, r, "/client.json", http.StatusFound)
			return
		case "/huge.json":
			doc["padding"] = strings.Repeat("p", 70<<10)
		case "/not-json":
			_, _ = w.Write([]byte("<html>"))
			return
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(docs.Close)

	// The TLS test client also reaches the plain-http fake provider.
	e := newEnv(t, func(o *Options) { o.HTTPClient = docs.Client() })

	clientID := docs.URL + "/client.json"
	rec := e.authorize(authParams(clientID))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Document Client") {
		t.Fatalf("authorize with a metadata document: status %d: %s", rec.Code, rec.Body.String())
	}
	// The whole flow works with the URL as client id.
	tokens := e.signIn(clientID, nil)
	_, claims := e.accessClaims(str(tokens, "access_token"))
	if claims["client_id"] != clientID {
		t.Errorf("client_id claim = %v", claims["client_id"])
	}
	if status, body := e.token(refreshForm(clientID, str(tokens, "refresh_token"))); status != http.StatusOK {
		t.Errorf("refresh: status %d, body %v", status, body)
	}
	if fetches.Load() != 1 {
		t.Errorf("document fetched %d times, want 1 (cached)", fetches.Load())
	}
	// The cache expires after an hour.
	e.clock.Advance(metadataCacheTTL + time.Second)
	e.authorize(authParams(clientID))
	if fetches.Load() != 2 {
		t.Errorf("document fetched %d times after the cache expired, want 2", fetches.Load())
	}

	// The redirect URI rule applies to documents as well.
	params := authParams(clientID)
	params.Set("redirect_uri", "https://attacker.example.org/callback")
	if rec := e.authorize(params); rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Errorf("unregistered redirect URI: status %d", rec.Code)
	}

	for _, path := range []string{"/mismatch.json", "/no-redirects.json", "/bad-redirect.json", "/confidential.json", "/moved.json", "/huge.json", "/not-json", "/absent.json"} {
		t.Run(path, func(t *testing.T) {
			rec := e.authorize(authParams(docs.URL + path))
			if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
				t.Errorf("status %d, Location %q, want a 400 page", rec.Code, rec.Header().Get("Location"))
			}
		})
	}

	t.Run("not fetched", func(t *testing.T) {
		before := fetches.Load()
		for _, id := range []string{
			strings.Replace(docs.URL, "https://", "http://", 1) + "/client.json", // not https
			docs.URL,       // no path
			docs.URL + "/", // root path
			docs.URL + "/client.json#frag",
			strings.Replace(docs.URL, "https://", "https://user@", 1) + "/client.json",
		} {
			if rec := e.authorize(authParams(id)); rec.Code != http.StatusBadRequest {
				t.Errorf("%s: status %d", id, rec.Code)
			}
		}
		if got := fetches.Load(); got != before {
			t.Errorf("%d fetches for ids that are not metadata document URLs", got-before)
		}
	})
}

func TestBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.8.9.10", "::1",
		"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"fc00::1", "fd12:3456::1",
		"169.254.169.254", "fe80::1", "fe80::1%eth0",
		"100.64.0.1", "100.127.255.255",
		"0.0.0.0", "::", "0.1.2.3",
		"224.0.0.1", "239.255.255.250", "ff02::1", "ff05::2",
		"255.255.255.255", "240.0.0.1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1",
		"64:ff9b::7f00:1", "2002:7f00:1::", "::127.0.0.1",
	}
	for _, s := range blocked {
		if !blockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s is not blocked", s)
		}
	}
	allowed := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "172.15.255.255",
		"100.63.255.255", "100.128.0.1", "169.253.0.1", "192.167.1.1",
		"2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8",
	}
	for _, s := range allowed {
		if blockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s is blocked", s)
		}
	}
	if !blockedAddr(netip.Addr{}) {
		t.Error("the zero address is not blocked")
	}

	// The dialer hook sees "ip:port".
	for address, wantBlocked := range map[string]bool{
		"127.0.0.1:443":              true,
		"[::1]:443":                  true,
		"[::ffff:192.168.0.1]:443":   true,
		"10.1.2.3:8080":              true,
		"not-an-address":             true,
		"localhost:443":              true,
		"8.8.8.8:443":                false,
		"[2606:4700:4700::1111]:443": false,
	} {
		err := guardControl("tcp", address, nil)
		if (err != nil) != wantBlocked {
			t.Errorf("guardControl(%q) = %v, want blocked=%v", address, err, wantBlocked)
		}
		if err != nil && !errors.Is(err, errBlockedAddress) {
			t.Errorf("guardControl(%q) = %v, want errBlockedAddress", address, err)
		}
	}
}

// The default client must refuse a loopback destination when it dials, and
// must not follow redirects.
func TestDefaultMetadataClientIsGuarded(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the guarded client reached a loopback server")
	}))
	t.Cleanup(target.Close)

	fp := newFakeProvider(t)
	opts := baseOptions(fp, &fakeClock{t: time.Now()})
	opts.HTTPClient = nil
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.metadataHTTP.Get(target.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("request to a loopback address succeeded")
	}
	if !errors.Is(err, errBlockedAddress) {
		t.Errorf("err = %v, want errBlockedAddress", err)
	}
	if srv.metadataHTTP.CheckRedirect == nil || !errors.Is(srv.metadataHTTP.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Error("the default metadata client follows redirects")
	}
	if tr, ok := srv.metadataHTTP.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Error("the default metadata client may go through a proxy")
	}
	// An injected client is not modified.
	injected := &http.Client{}
	opts.HTTPClient = injected
	if _, err := New(opts); err != nil {
		t.Fatal(err)
	}
	if injected.CheckRedirect != nil {
		t.Error("New changed the injected HTTP client")
	}
}

func TestNewValidation(t *testing.T) {
	fp := newFakeProvider(t)
	clock := &fakeClock{t: time.Now()}
	tests := []struct {
		name    string
		mod     func(o *Options)
		wantErr string
	}{
		{"defaults are valid", func(*Options) {}, ""},
		{"emails only", func(o *Options) { o.AllowedDomains = nil; o.AllowedEmails = []string{"a@example.com"} }, ""},
		{"no allowlist", func(o *Options) { o.AllowedDomains = nil; o.AllowedEmails = nil }, "allowlist"},
		{"blank allowlist entries", func(o *Options) { o.AllowedDomains = []string{" "}; o.AllowedEmails = []string{""} }, "allowlist"},
		{"email among the domains", func(o *Options) { o.AllowedDomains = []string{"a@example.com"} }, "domain"},
		{"domain among the emails", func(o *Options) { o.AllowedEmails = []string{"example.com"} }, "email"},
		{"no public URL", func(o *Options) { o.PublicURL = "" }, "public URL"},
		{"public URL with trailing slash", func(o *Options) { o.PublicURL = "https://mcp.example.com/" }, "public URL"},
		{"public URL with path", func(o *Options) { o.PublicURL = "https://mcp.example.com/base" }, "public URL"},
		{"no resources", func(o *Options) { o.Resources = nil }, "resource"},
		{"relative resource", func(o *Options) { o.Resources = map[string]string{"/mcp": "x"} }, "resource"},
		{"no provider client id", func(o *Options) { o.Provider.ClientID = "" }, "provider"},
		{"no provider secret", func(o *Options) { o.Provider.ClientSecret = "" }, "provider"},
		{"bad provider URL", func(o *Options) { o.Provider.TokenURL = "not a url" }, "provider URL"},
		{"scope with a space", func(o *Options) { o.ScopesSupported = []string{"a b"} }, "scope"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := baseOptions(fp, clock)
			tc.mod(&opts)
			srv, err := New(opts)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if srv.Issuer() != opts.PublicURL {
					t.Errorf("Issuer() = %q", srv.Issuer())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.wantErr)
			}
		})
	}

	t.Run("provider defaults to Google", func(t *testing.T) {
		opts := baseOptions(fp, clock)
		opts.Provider = Provider{ClientID: "id", ClientSecret: "secret"}
		srv, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		p := srv.provider
		if p.AuthorizationURL != "https://accounts.google.com/o/oauth2/v2/auth" || p.TokenURL != "https://oauth2.googleapis.com/token" ||
			p.JWKSURL != "https://www.googleapis.com/oauth2/v3/certs" || !slices.Equal(p.Issuers, []string{"https://accounts.google.com", "accounts.google.com"}) {
			t.Errorf("provider defaults = %+v", p)
		}
	})
}

func TestMetadataAndKeys(t *testing.T) {
	e := newEnv(t, nil)
	for _, path := range []string{pathMetadata, pathOIDC} {
		rec := e.get(path)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: status %d, Content-Type %q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"issuer":                                         testIssuer,
			"authorization_endpoint":                         testIssuer + "/oauth/authorize",
			"token_endpoint":                                 testIssuer + "/oauth/token",
			"registration_endpoint":                          testIssuer + "/oauth/register",
			"jwks_uri":                                       testIssuer + "/oauth/jwks.json",
			"response_types_supported":                       []any{"code"},
			"grant_types_supported":                          []any{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":               []any{"S256"},
			"token_endpoint_auth_methods_supported":          []any{"none"},
			"scopes_supported":                               []any{"mcp:read", "mcp:write"},
			"authorization_response_iss_parameter_supported": true,
			"client_id_metadata_document_supported":          true,
		}
		if len(got) != len(want) {
			t.Errorf("%s has %d members, want %d: %v", path, len(got), len(want), got)
		}
		for k, v := range want {
			gotJSON, _ := json.Marshal(got[k])
			wantJSON, _ := json.Marshal(v)
			if string(gotJSON) != string(wantJSON) {
				t.Errorf("%s: %s = %s, want %s", path, k, gotJSON, wantJSON)
			}
		}
	}

	rec := e.get(pathJWKS)
	keys, err := jwks.Parse(rec.Body.Bytes())
	if err != nil || len(keys) != 1 {
		t.Fatalf("JWKS: %v, %d keys: %s", err, len(keys), rec.Body.String())
	}
	if keys[0].ID != e.srv.KeyID() || keys[0].Algorithm != "ES256" || !e.srv.PublicKey().Equal(keys[0].Public) {
		t.Errorf("JWKS key = %+v", keys[0])
	}
	if strings.Contains(rec.Body.String(), `"d"`) {
		t.Error("the JWKS exposes a private member")
	}

	// RFC 7638 thumbprint, computed independently.
	pub := e.srv.PublicKey()
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + enc(pub.X.FillBytes(make([]byte, 32))) + `","y":"` + enc(pub.Y.FillBytes(make([]byte, 32))) + `"}`))
	if e.srv.KeyID() != enc(sum[:]) {
		t.Errorf("KeyID() = %q, want the RFC 7638 thumbprint %q", e.srv.KeyID(), enc(sum[:]))
	}
}

func TestCORSAndMethods(t *testing.T) {
	e := newEnv(t, nil)
	tests := []struct {
		path  string
		cors  bool
		allow string
		wrong string // a method the endpoint does not accept
	}{
		{pathMetadata, true, "GET, HEAD, OPTIONS", http.MethodPost},
		{pathOIDC, true, "GET, HEAD, OPTIONS", http.MethodPost},
		{pathJWKS, true, "GET, HEAD, OPTIONS", http.MethodDelete},
		{pathRegister, true, "POST, OPTIONS", http.MethodGet},
		{pathToken, true, "POST, OPTIONS", http.MethodGet},
		{pathAuthorize, false, "GET", http.MethodPost},
		{pathConsent, false, "POST", http.MethodGet},
		{pathCallback, false, "GET", http.MethodPost},
	}
	if got := e.srv.Paths(); len(got) != len(tests) {
		t.Errorf("Paths() = %v", got)
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			if !slices.Contains(e.srv.Paths(), tc.path) {
				t.Errorf("Paths() lacks %s", tc.path)
			}
			rec := e.do(httptest.NewRequest(tc.wrong, tc.path, nil))
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != tc.allow {
				t.Errorf("%s: status %d, Allow %q, want 405 and %q", tc.wrong, rec.Code, rec.Header().Get("Allow"), tc.allow)
			}

			pre := httptest.NewRequest(http.MethodOptions, tc.path, nil)
			pre.Header.Set("Origin", "https://claude.ai")
			pre.Header.Set("Access-Control-Request-Method", "POST")
			rec = e.do(pre)
			if !tc.cors {
				if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Headers") != "" {
					t.Errorf("OPTIONS: status %d, headers %v", rec.Code, rec.Header())
				}
				return
			}
			if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "*" ||
				rec.Header().Get("Access-Control-Allow-Headers") != "Content-Type, Authorization, MCP-Protocol-Version" ||
				rec.Header().Get("Access-Control-Allow-Methods") != tc.allow {
				t.Errorf("preflight: status %d, headers %v", rec.Code, rec.Header())
			}
		})
	}

	// The actual responses carry the header too, including errors.
	if rec := e.get(pathMetadata); rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("metadata response lacks the CORS header")
	}
	if rec := e.postForm(pathToken, url.Values{}); rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("token error response lacks the CORS header")
	}
	if rec := e.postJSON(pathRegister, map[string]any{}); rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("registration error response lacks the CORS header")
	}
	// The browser-facing endpoints never do.
	clientID := e.register("c", testRedirect)
	page := e.authorize(authParams(clientID))
	id, csrf := consentFields(t, page.Body.String())
	consent := e.postForm(pathConsent, url.Values{"id": {id}, "csrf": {csrf}, "action": {"approve"}})
	callback := e.callback(location(t, consent), nil)
	for name, rec := range map[string]*httptest.ResponseRecorder{"authorize": page, "consent": consent, "callback": callback} {
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s sends a CORS header", name)
		}
	}
	if rec := e.get("/oauth/unknown"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown path: status %d", rec.Code)
	}
}

// lockedBuffer collects log output from handlers that may run concurrently.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestLogging(t *testing.T) {
	logs := &lockedBuffer{}
	e := newEnv(t, func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		o.StatePath = filepath.Join(t.TempDir(), "missing-directory", "state.json")
	})
	clientID := e.register("c", testRedirect)
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), e.opts.StatePath) {
		t.Errorf("a failed save was not logged at Error with the path: %s", logs.String())
	}

	rec := e.callback(e.approve(authParams(clientID)), func(c jwt.MapClaims) {
		c["email"] = "mallory@example.org"
		c["hd"] = "example.org"
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rec.Code)
	}
	refusal := ""
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "mallory@example.org") {
			refusal = line
		}
	}
	if !strings.Contains(refusal, "level=INFO") {
		t.Errorf("the refused sign-in was not logged at Info: %q", refusal)
	}

	// Nothing secret reaches the log.
	tokens := e.signIn(clientID, nil)
	status, body := e.token(refreshForm(clientID, str(tokens, "refresh_token")))
	if status != http.StatusOK {
		t.Fatalf("refresh: status %d", status)
	}
	e.token(refreshForm(clientID, str(tokens, "refresh_token"))) // reuse, logged at Warn
	out := logs.String()
	for _, secret := range []string{str(tokens, "refresh_token"), str(tokens, "access_token"), str(body, "refresh_token"), providerSecret} {
		if strings.Contains(out, secret) {
			t.Error("a credential was written to the log")
		}
	}
	if !strings.Contains(out, "level=WARN") {
		t.Errorf("refresh token reuse was not logged at Warn: %s", out)
	}
}

// Several browsers and clients at once, saving to the same file: mostly a
// target for the race detector.
func TestConcurrentLogins(t *testing.T) {
	base := newEnv(t, func(o *Options) { o.StatePath = filepath.Join(t.TempDir(), "state.json") })
	const users = 8
	var wg sync.WaitGroup
	for range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := &env{t: t, srv: base.srv, h: base.h, fp: base.fp, clock: base.clock, opts: base.opts, cookies: map[string]string{}}
			reg := e.postJSON(pathRegister, map[string]any{"redirect_uris": []string{testRedirect}})
			var created struct {
				ClientID string `json:"client_id"`
			}
			if err := json.Unmarshal(reg.Body.Bytes(), &created); err != nil || created.ClientID == "" {
				t.Errorf("register: %v: %s", err, reg.Body.String())
				return
			}
			page := e.authorize(authParams(created.ClientID))
			fields := map[string]string{}
			for _, m := range hiddenField.FindAllStringSubmatch(page.Body.String(), -1) {
				fields[m[1]] = m[2]
			}
			consent := e.postForm(pathConsent, url.Values{"id": {fields["id"]}, "csrf": {fields["csrf"]}, "action": {"approve"}})
			providerURL, err := url.Parse(consent.Header().Get("Location"))
			if err != nil || consent.Code != http.StatusSeeOther {
				t.Errorf("consent: status %d", consent.Code)
				return
			}
			back, err := url.Parse(e.callback(providerURL, nil).Header().Get("Location"))
			if err != nil {
				t.Error(err)
				return
			}
			rec := e.postForm(pathToken, codeForm(created.ClientID, back.Query().Get("code")))
			var tokens struct {
				Refresh string `json:"refresh_token"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &tokens); err != nil || rec.Code != http.StatusOK {
				t.Errorf("token: status %d: %s", rec.Code, rec.Body.String())
				return
			}
			if rec := e.postForm(pathToken, refreshForm(created.ClientID, tokens.Refresh)); rec.Code != http.StatusOK {
				t.Errorf("refresh: status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()

	// The file on disk is the complete final state.
	base.restart(nil)
	if len(base.srv.clients) != users || len(base.srv.refresh) != 2*users {
		t.Errorf("after reload: %d clients and %d refresh records, want %d and %d", len(base.srv.clients), len(base.srv.refresh), users, 2*users)
	}
}

func TestCSPSource(t *testing.T) {
	tests := map[string]string{
		"https://client.example.org/cb?x=1":                "https://client.example.org",
		"https://client.example.org:8443/cb":               "https://client.example.org:8443",
		"http://127.0.0.1:53123/cb":                        "http://127.0.0.1:53123",
		"http://[::1]:8765/cb":                             "http://[::1]:8765",
		"myapp://callback":                                 "myapp:",
		"com.example.app:/oauth":                           "com.example.app:",
		"https://client.example.org;script-src/cb":         "",
		"https://[fe80::1%25;frame-ancestors%20*%20x]/cb":  "",
		"https://[fe80::1%25eth0]/cb":                      "",
		"https://client.example.org,https://example.org/a": "",
		"/relative":   "",
		"https:///cb": "",
	}
	for raw, want := range tests {
		if got := cspSource(raw); got != want {
			t.Errorf("cspSource(%q) = %q, want %q", raw, got, want)
		}
	}
}
