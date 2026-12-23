package authserver

import (
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	maxStateLength = 4096
	cookieConsent  = "consent"
	cookieState    = "state"
)

// pendingAuth is one authorization request between /oauth/authorize and
// /oauth/callback. It lives in memory only: losing it at restart costs the
// user one more click, and it never has to be trusted across processes.
type pendingAuth struct {
	id          string
	clientID    string
	redirectURI string
	state       string
	challenge   string
	resource    string
	scope       string
	csrf        string
	created     time.Time
	expires     time.Time

	// Provider leg, created only once the user approved.
	approved      bool
	providerState string
	nonce         string
	verifier      string
}

type consentView struct {
	ClientName   string
	ClientID     string
	RedirectURI  string
	RedirectHost string
	Loopback     bool
	NativeScheme string
	ResourceName string
	ResourceURL  string
	Scopes       []string
	Provider     string
	PendingID    string
	CSRF         string
	Action       string
}

type messageView struct {
	Title   string
	Message string
}

const pageStyle = `body{font-family:system-ui,sans-serif;background:#f4f4f5;color:#18181b;margin:0;padding:2rem 1rem}
main{max-width:34rem;margin:0 auto;background:#fff;border:1px solid #d4d4d8;border-radius:8px;padding:1.5rem 2rem}
h1{font-size:1.25rem}dt{font-size:.8rem;color:#52525b;margin-top:1rem}dd{margin:.2rem 0 0;overflow-wrap:anywhere}
.host{font-size:1.15rem;font-weight:700}.note{font-size:.85rem;color:#52525b}
.warn{background:#fef3c7;border:1px solid #f59e0b;border-radius:6px;padding:.6rem .8rem;font-size:.9rem;margin-top:.5rem}
code{font-family:ui-monospace,monospace;font-size:.85rem}
.actions{display:flex;gap:.75rem;margin-top:1.5rem}
button{font:inherit;padding:.55rem 1.2rem;border-radius:6px;border:1px solid #a1a1aa;background:#fff;cursor:pointer}
button.approve{background:#18181b;color:#fff;border-color:#18181b}`

var consentTemplate = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize access</title>
<style>` + pageStyle + `</style>
</head>
<body>
<main>
<h1>An application is asking for access</h1>
<dl>
<dt>Application</dt>
<dd><strong>{{if .ClientName}}{{.ClientName}}{{else}}(no name given){{end}}</strong>
<div class="note">This name is self-declared by the application and is not verified.</div>
<div class="note">Client ID: <code>{{.ClientID}}</code></div></dd>
<dt>After you approve, you will be sent to</dt>
<dd>{{if .RedirectHost}}<span class="host">{{.RedirectHost}}</span>{{else}}<span class="host">{{.NativeScheme}}:</span> <span class="note">(an application installed on this device)</span>{{end}}
<div><code>{{.RedirectURI}}</code></div>
{{if .Loopback}}<div class="warn">This is a loopback address: the authorization goes to whatever program is listening on that port of this computer. Continue only if you just started this sign-in yourself.</div>{{end}}
<div class="note">Approve only if you recognize this destination.</div></dd>
<dt>It will be able to access</dt>
<dd><strong>{{.ResourceName}}</strong><div><code>{{.ResourceURL}}</code></div></dd>
<dt>Scopes</dt>
<dd>{{if .Scopes}}{{range .Scopes}}<code>{{.}}</code> {{end}}{{else}}<span class="note">none</span>{{end}}</dd>
<dt>Sign-in</dt>
<dd>Sign-in continues at {{.Provider}}. Your password is never shown to this server or to the application.</dd>
</dl>
<form method="post" action="{{.Action}}">
<input type="hidden" name="id" value="{{.PendingID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="actions">
<button class="approve" type="submit" name="action" value="approve">Approve</button>
<button type="submit" name="action" value="deny">Deny</button>
</div>
</form>
</main>
</body>
</html>
`))

var messageTemplate = template.Must(template.New("message").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>` + pageStyle + `</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
</main>
</body>
</html>
`))

// pageHeaders are sent with every HTML page. formTargets extends
// form-action with the places the consent form's redirect may lead to:
// some browsers apply form-action to the whole redirect chain of a form
// submission, so with 'self' alone the redirect to the provider (or back to
// the client on Deny) would be blocked there.
func pageHeaders(w http.ResponseWriter, formTargets ...string) {
	formAction := "form-action 'self'"
	for _, target := range formTargets {
		if target != "" {
			formAction += " " + target
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "+formAction+"; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
}

// messagePage renders a terminal page. It is used whenever redirecting back
// to the client would be unsafe (the redirect URI is not trusted yet) or
// pointless (the user is not allowed in).
func (s *Server) messagePage(w http.ResponseWriter, status int, title, message string) {
	pageHeaders(w)
	w.WriteHeader(status)
	if err := messageTemplate.Execute(w, messageView{Title: title, Message: message}); err != nil {
		s.log.Error("render page", "error", err)
	}
}

func (s *Server) cookieName(kind string) string {
	// The __Host- prefix makes the browser refuse the cookie unless it is
	// Secure, has Path=/ and no Domain, so a sibling subdomain cannot plant
	// it. It cannot be used over plain http, which is local development.
	if s.secure {
		return "__Host-mcpwho-" + kind
	}
	return "mcpwho-" + kind
}

func (s *Server) setCookie(w http.ResponseWriter, kind, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(kind),
		Value:    value,
		Path:     "/",
		MaxAge:   int(pendingTTL / time.Second),
		Secure:   s.secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, kind string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(kind),
		Path:     "/",
		MaxAge:   -1,
		Secure:   s.secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// withQuery adds params to a redirect URI, keeping any query it already has.
func withQuery(raw string, params url.Values) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// redirectToClient sends an authorization response. The iss parameter
// (RFC 9207) lets a client that talks to several authorization servers tell
// which one answered.
func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, redirectURI, state string, params url.Values) {
	if state != "" {
		params.Set("state", state)
	}
	params.Set("iss", s.issuer)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	status := http.StatusFound
	if r.Method == http.MethodPost {
		status = http.StatusSeeOther
	}
	http.Redirect(w, r, withQuery(redirectURI, params), status)
}

func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, description string) {
	s.redirectToClient(w, r, redirectURI, state, url.Values{
		"error":             {code},
		"error_description": {description},
	})
}

func validChallenge(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// grantScope intersects the requested scope with the supported ones. ok is
// false when the client asked only for scopes this server does not have.
func (s *Server) grantScope(requested string) (granted string, ok bool) {
	fields := strings.Fields(requested)
	if len(fields) == 0 {
		return strings.Join(s.scopes, " "), true
	}
	var kept []string
	for _, scope := range s.scopes {
		if slices.Contains(fields, scope) {
			kept = append(kept, scope)
		}
	}
	if len(kept) == 0 && len(s.scopes) > 0 {
		return "", false
	}
	return strings.Join(kept, " "), true
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	// Until the client and its redirect URI are known to match, nothing may
	// be sent to the redirect URI: an attacker could otherwise use this
	// endpoint as an open redirector, or receive a code.
	clientID := q.Get("client_id")
	c, err := s.lookupClient(r.Context(), clientID)
	if err != nil {
		s.log.Info("authorization refused: unknown client", "client_id", clientID, "error", err)
		s.messagePage(w, http.StatusBadRequest, "Unknown application",
			"The application that sent you here is not registered with this server, so the request was not processed.")
		return
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" || !slices.Contains(c.RedirectURIs, redirectURI) {
		s.log.Info("authorization refused: redirect URI not registered", "client_id", clientID)
		s.messagePage(w, http.StatusBadRequest, "Redirect address not registered",
			"The application asked to be sent to an address it did not register, so the request was not processed.")
		return
	}

	state := q.Get("state")
	if len(state) > maxStateLength {
		s.redirectError(w, r, redirectURI, "", "invalid_request", "state is too long")
		return
	}
	if q.Get("response_type") != "code" {
		s.redirectError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	challenge := q.Get("code_challenge")
	if challenge == "" {
		s.redirectError(w, r, redirectURI, state, "invalid_request", "code_challenge is required")
		return
	}
	// An absent method means "plain" in RFC 7636, which OAuth 2.1 drops.
	if q.Get("code_challenge_method") != "S256" {
		s.redirectError(w, r, redirectURI, state, "invalid_request", "code_challenge_method must be S256")
		return
	}
	if !validChallenge(challenge) {
		s.redirectError(w, r, redirectURI, state, "invalid_request", "code_challenge is malformed")
		return
	}
	if len(q["resource"]) != 1 {
		s.redirectError(w, r, redirectURI, state, "invalid_target", "exactly one resource parameter is required")
		return
	}
	resource, ok := s.resources[trimSlash(q.Get("resource"))]
	if !ok {
		s.redirectError(w, r, redirectURI, state, "invalid_target", "the requested resource is not served here")
		return
	}
	scope, ok := s.grantScope(q.Get("scope"))
	if !ok {
		s.redirectError(w, r, redirectURI, state, "invalid_scope", "none of the requested scopes is supported")
		return
	}

	now := s.now()
	p := &pendingAuth{
		id:          randomToken(24),
		clientID:    c.ID,
		redirectURI: redirectURI,
		state:       state,
		challenge:   challenge,
		resource:    resource,
		scope:       scope,
		csrf:        randomToken(32),
		created:     now,
		expires:     now.Add(pendingTTL),
	}
	s.mu.Lock()
	if len(s.pending) >= maxPending {
		s.shrinkPendingLocked(now)
	}
	s.pending[p.id] = p
	s.mu.Unlock()

	view := consentView{
		ClientName:   c.Name,
		ClientID:     c.ID,
		RedirectURI:  redirectURI,
		ResourceName: s.names[resource],
		ResourceURL:  resource,
		Scopes:       strings.Fields(scope),
		Provider:     s.providerTag,
		PendingID:    p.id,
		CSRF:         p.csrf,
		Action:       pathConsent,
	}
	if u, err := url.Parse(redirectURI); err == nil {
		if u.Scheme == "http" || u.Scheme == "https" {
			view.RedirectHost = u.Host
			view.Loopback = loopbackHost(u.Hostname())
		} else {
			view.NativeScheme = u.Scheme
		}
	}
	if view.ResourceName == "" {
		view.ResourceName = resource
	}

	s.setCookie(w, cookieConsent, p.csrf)
	pageHeaders(w, s.providerSrc, cspSource(redirectURI))
	if err := consentTemplate.Execute(w, view); err != nil {
		s.log.Error("render consent page", "error", err)
	}
}

// shrinkPendingLocked makes room for one more pending authorization:
// expired ones go first, then the oldest.
func (s *Server) shrinkPendingLocked(now time.Time) {
	var oldest *pendingAuth
	for _, p := range s.pending {
		if !now.Before(p.expires) {
			s.dropPendingLocked(p)
			continue
		}
		if oldest == nil || p.created.Before(oldest.created) {
			oldest = p
		}
	}
	if len(s.pending) >= maxPending && oldest != nil {
		s.dropPendingLocked(oldest)
	}
}

func (s *Server) dropPendingLocked(p *pendingAuth) {
	delete(s.pending, p.id)
	if p.providerState != "" {
		delete(s.states, p.providerState)
	}
}

func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		s.messagePage(w, http.StatusBadRequest, "Request not understood", "The form could not be read.")
		return
	}
	id := r.PostForm.Get("id")
	field := r.PostForm.Get("csrf")
	action := r.PostForm.Get("action")
	var fromCookie string
	if c, err := r.Cookie(s.cookieName(cookieConsent)); err == nil {
		fromCookie = c.Value
	}

	now := s.now()
	s.mu.Lock()
	p := s.pending[id]
	if p == nil || !now.Before(p.expires) || p.approved {
		if p != nil && !p.approved {
			s.dropPendingLocked(p)
		}
		s.mu.Unlock()
		s.messagePage(w, http.StatusBadRequest, "Request expired",
			"This authorization request expired or was already answered. Start again from the application.")
		return
	}
	// Both halves are required: the field proves the request came from the
	// page this server rendered, the cookie proves it came from the browser
	// that page was rendered for. The pending request is kept, so a forged
	// POST cannot cancel the real user's flow.
	if fromCookie == "" || field == "" || !equal(fromCookie, p.csrf) || !equal(field, p.csrf) {
		s.mu.Unlock()
		s.messagePage(w, http.StatusForbidden, "Request refused",
			"This form was not submitted from the page this server showed you. Start again from the application.")
		return
	}

	switch action {
	case "deny":
		s.dropPendingLocked(p)
		s.mu.Unlock()
		s.clearCookie(w, cookieConsent)
		s.redirectError(w, r, p.redirectURI, p.state, "access_denied", "the user denied the request")
	case "approve":
		// Nothing of the provider leg exists before this point: a request
		// nobody approved never reaches the provider.
		p.approved = true
		p.providerState = randomToken(32)
		p.nonce = randomToken(32)
		p.verifier = randomToken(48)
		p.expires = now.Add(pendingTTL)
		s.states[p.providerState] = p
		target := s.providerRedirect(p)
		s.mu.Unlock()

		s.clearCookie(w, cookieConsent)
		s.setCookie(w, cookieState, p.providerState)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, target, http.StatusSeeOther)
	default:
		s.mu.Unlock()
		s.messagePage(w, http.StatusBadRequest, "Request not understood", "Choose Approve or Deny.")
	}
}

func (s *Server) providerRedirect(p *pendingAuth) string {
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {s.provider.ClientID},
		"redirect_uri":          {s.issuer + pathCallback},
		"scope":                 {"openid email"},
		"state":                 {p.providerState},
		"nonce":                 {p.nonce},
		"code_challenge":        {pkceChallenge(p.verifier)},
		"code_challenge_method": {"S256"},
	}
	if s.hdHint != "" {
		params.Set("hd", s.hdHint)
	}
	return withQuery(s.provider.AuthorizationURL, params)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	var fromCookie string
	if c, err := r.Cookie(s.cookieName(cookieState)); err == nil {
		fromCookie = c.Value
	}
	// The cookie ties the provider response to the browser that approved
	// the consent page. Without it an attacker could finish their own login
	// in the victim's browser (login CSRF).
	if state == "" || fromCookie == "" || !equal(state, fromCookie) {
		s.messagePage(w, http.StatusBadRequest, "Sign-in could not be completed",
			"This sign-in response does not belong to a request started in this browser. Start again from the application.")
		return
	}

	now := s.now()
	s.mu.Lock()
	p := s.states[state]
	if p != nil {
		// Single use: gone before anything else is looked at.
		s.dropPendingLocked(p)
	}
	s.mu.Unlock()
	s.clearCookie(w, cookieState)
	if p == nil || !now.Before(p.expires) {
		s.messagePage(w, http.StatusBadRequest, "Sign-in could not be completed",
			"This sign-in request expired or was already used. Start again from the application.")
		return
	}

	if providerError := q.Get("error"); providerError != "" {
		s.log.Info("provider returned an error", "error", providerError, "client_id", p.clientID)
		s.redirectError(w, r, p.redirectURI, p.state, "access_denied", "sign-in was not completed at the identity provider")
		return
	}
	code := q.Get("code")
	if code == "" {
		s.redirectError(w, r, p.redirectURI, p.state, "server_error", "the identity provider returned no code")
		return
	}
	idToken, err := s.exchangeCode(r.Context(), code, p.verifier)
	if err != nil {
		s.log.Error("provider code exchange failed", "error", err)
		s.redirectError(w, r, p.redirectURI, p.state, "server_error", "the sign-in could not be confirmed with the identity provider")
		return
	}
	who, err := s.verifyIDToken(r.Context(), idToken, p.nonce)
	if err != nil {
		s.log.Warn("provider ID token refused", "error", err)
		s.redirectError(w, r, p.redirectURI, p.state, "server_error", "the identity provider's answer could not be verified")
		return
	}
	if !s.admitted(who.email, who.hd) {
		// No redirect: the client gets nothing, and the user needs to see
		// which account was refused to know what to ask for.
		s.log.Info("sign-in refused: account not on the allowlist", "email", who.email, "hd", who.hd, "client_id", p.clientID)
		s.messagePage(w, http.StatusForbidden, "Account not allowed",
			"The account "+who.email+" is not allowed to use this server. Ask its administrator for access, or sign in with another account.")
		return
	}

	code = randomToken(32)
	s.mu.Lock()
	s.sweepCodesLocked(now)
	s.codes[hashToken(code)] = &authCode{
		clientID:    p.clientID,
		redirectURI: p.redirectURI,
		challenge:   p.challenge,
		resource:    p.resource,
		scope:       p.scope,
		email:       who.email,
		subject:     who.subject,
		hd:          who.hd,
		expires:     now.Add(codeTTL),
	}
	s.mu.Unlock()
	s.log.Info("sign-in admitted", "email", who.email, "client_id", p.clientID, "resource", p.resource)

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	params := url.Values{"code": {code}, "iss": {s.issuer}}
	if p.state != "" {
		params.Set("state", p.state)
	}
	http.Redirect(w, r, withQuery(p.redirectURI, params), http.StatusSeeOther)
}
