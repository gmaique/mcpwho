package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	maxRedirectURIs      = 10
	maxRedirectURILength = 2048
	maxClientNameLength  = 256
	metadataFetchTimeout = 5 * time.Second
	metadataCacheTTL     = time.Hour
	maxCachedDocuments   = 1000
)

// client is a public OAuth client: either registered dynamically (RFC 7591)
// or described by a client-id metadata document.
type client struct {
	ID            string   `json:"client_id"`
	Name          string   `json:"client_name,omitempty"`
	RedirectURIs  []string `json:"redirect_uris"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	IssuedAt      int64    `json:"client_id_issued_at"`
	// LastUsed is when the client last obtained a token. It stays zero
	// until a login completes, which is what eviction looks at first.
	LastUsed time.Time `json:"last_used"`
}

type cachedDocument struct {
	client  client
	expires time.Time
}

var errUnknownClient = errors.New("unknown client")

// refusedSchemes can make a browser run or open something instead of
// handing the response to an application.
var refusedSchemes = []string{
	"javascript", "data", "file", "vbscript", "blob", "about",
	"view-source", "ftp", "ws", "wss", "mailto", "tel", "sms",
}

// checkRedirectURI applies the registration rules: https anywhere, http only
// on loopback, or a private-use scheme for native applications.
func checkRedirectURI(raw string) error {
	if raw == "" || len(raw) > maxRedirectURILength {
		return fmt.Errorf("redirect URI must be between 1 and %d characters", maxRedirectURILength)
	}
	for _, c := range raw {
		if c <= ' ' || c == 0x7f {
			return errors.New("redirect URI holds whitespace or control characters")
		}
	}
	if strings.Contains(raw, "#") {
		return errors.New("redirect URI must not have a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("redirect URI is not a valid URL")
	}
	if u.Scheme == "" {
		return errors.New("redirect URI must be absolute")
	}
	switch u.Scheme {
	case "https", "http":
		host := u.Hostname()
		if host == "" || u.User != nil || !plainHost(host) {
			return errors.New("redirect URI needs a plain host and no credentials")
		}
		if u.Scheme == "http" && !loopbackHost(host) {
			return errors.New("http redirect URIs are accepted only for localhost, 127.0.0.1 and [::1]")
		}
	default:
		if slices.Contains(refusedSchemes, u.Scheme) {
			return fmt.Errorf("redirect URI scheme %q is not accepted", u.Scheme)
		}
	}
	return nil
}

// plainHost accepts DNS names and IP literals only. Go's URL parser lets
// characters such as ';' and ',' through in a host, and the host ends up in
// a Content-Security-Policy header and on the consent page.
func plainHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		// An IPv6 zone is free text, and means nothing in a redirect URI.
		return addr.Zone() == ""
	}
	for _, c := range host {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

func loopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// cspSource renders where raw points as a CSP source expression: the origin
// for http(s), the bare scheme for a private-use scheme. It returns "" for
// anything it cannot express safely.
func cspSource(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return u.Scheme + ":"
	}
	host := u.Hostname()
	if host == "" || !plainHost(host) {
		return ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	source := u.Scheme + "://" + host
	// Last line of defence: nothing that could end the directive or start
	// another source may reach the header.
	if strings.ContainsAny(source, " \t;,'\"%") {
		return ""
	}
	return source
}

type registrationRequest struct {
	RedirectURIs  []string `json:"redirect_uris"`
	ClientName    string   `json:"client_name"`
	AuthMethod    *string  `json:"token_endpoint_auth_method"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
}

type registrationResponse struct {
	ClientID      string   `json:"client_id"`
	IssuedAt      int64    `json:"client_id_issued_at"`
	ClientName    string   `json:"client_name,omitempty"`
	RedirectURIs  []string `json:"redirect_uris"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	AuthMethod    string   `json:"token_endpoint_auth_method"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "the request body is unreadable or larger than 64 KiB")
		return
	}
	var req registrationRequest
	if err := json.Unmarshal(body, &req); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "the request body is not a JSON object")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("redirect_uris must hold between 1 and %d entries", maxRedirectURIs))
		return
	}
	for _, uri := range req.RedirectURIs {
		if err := checkRedirectURI(uri); err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}
	// Only public clients: there is no secret to issue or to check, and
	// every grant is protected by PKCE instead.
	if req.AuthMethod != nil && *req.AuthMethod != "none" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", `token_endpoint_auth_method must be "none"`)
		return
	}
	if len(req.ClientName) > maxClientNameLength {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", fmt.Sprintf("client_name is longer than %d bytes", maxClientNameLength))
		return
	}
	grants := req.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code", "refresh_token"}
	}
	for _, g := range grants {
		if g != "authorization_code" && g != "refresh_token" {
			oauthError(w, http.StatusBadRequest, "invalid_client_metadata", fmt.Sprintf("grant type %q is not supported", g))
			return
		}
	}
	if !slices.Contains(grants, "authorization_code") {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "grant_types must include authorization_code")
		return
	}
	responses := req.ResponseTypes
	if len(responses) == 0 {
		responses = []string{"code"}
	}
	if len(responses) != 1 || responses[0] != "code" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", `response_types must be ["code"]`)
		return
	}

	c := client{
		ID:            randomToken(24),
		Name:          req.ClientName,
		RedirectURIs:  req.RedirectURIs,
		GrantTypes:    grants,
		ResponseTypes: responses,
		IssuedAt:      s.now().Unix(),
	}
	s.mu.Lock()
	for len(s.clients) >= s.maxClients {
		s.evictClientLocked()
	}
	stored := c
	s.clients[c.ID] = &stored
	s.mu.Unlock()
	s.save()

	writeJSON(w, http.StatusCreated, registrationResponse{
		ClientID:      c.ID,
		IssuedAt:      c.IssuedAt,
		ClientName:    c.Name,
		RedirectURIs:  c.RedirectURIs,
		GrantTypes:    c.GrantTypes,
		ResponseTypes: c.ResponseTypes,
		AuthMethod:    "none",
	})
}

// evictClientLocked drops the least recently used client. Registrations
// that never completed a login count as the least recently used, oldest
// first: registration is open to anyone, so a flood of it must displace
// other unused registrations before it displaces a client people sign in
// with.
func (s *Server) evictClientLocked() {
	var victim *client
	for _, c := range s.clients {
		if victim == nil || c.LastUsed.Before(victim.LastUsed) ||
			(c.LastUsed.Equal(victim.LastUsed) && (c.IssuedAt < victim.IssuedAt || (c.IssuedAt == victim.IssuedAt && c.ID < victim.ID))) {
			victim = c
		}
	}
	if victim == nil {
		return
	}
	delete(s.clients, victim.ID)
	// Its refresh tokens could never be redeemed again.
	for hash, rec := range s.refresh {
		if rec.ClientID == victim.ID {
			delete(s.refresh, hash)
		}
	}
}

// touchClientLocked records a completed token grant for eviction order.
func (s *Server) touchClientLocked(id string) {
	if c, ok := s.clients[id]; ok {
		c.LastUsed = s.now()
	}
}

// lookupClient resolves a client id: a registered client, or a client-id
// metadata document when the id is an https URL with a path.
func (s *Server) lookupClient(ctx context.Context, id string) (client, error) {
	now := s.now()
	s.mu.Lock()
	if c, ok := s.clients[id]; ok {
		found := *c
		s.mu.Unlock()
		return found, nil
	}
	if doc, ok := s.documents[id]; ok && now.Before(doc.expires) {
		s.mu.Unlock()
		return doc.client, nil
	}
	s.mu.Unlock()

	if !isDocumentID(id) {
		return client{}, errUnknownClient
	}
	c, err := s.fetchDocument(ctx, id)
	if err != nil {
		return client{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.documents) >= maxCachedDocuments {
		s.shrinkDocumentsLocked(now)
	}
	s.documents[id] = cachedDocument{client: c, expires: now.Add(metadataCacheTTL)}
	return c, nil
}

func (s *Server) shrinkDocumentsLocked(now time.Time) {
	oldest := ""
	for id, doc := range s.documents {
		if !now.Before(doc.expires) {
			delete(s.documents, id)
			continue
		}
		if oldest == "" || doc.expires.Before(s.documents[oldest].expires) {
			oldest = id
		}
	}
	if len(s.documents) >= maxCachedDocuments && oldest != "" {
		delete(s.documents, oldest)
	}
}

// isDocumentID reports whether a client id has the shape of a client-id
// metadata document URL.
func isDocumentID(id string) bool {
	if !strings.HasPrefix(id, "https://") || len(id) > maxRedirectURILength || strings.Contains(id, "#") {
		return false
	}
	u, err := url.Parse(id)
	if err != nil || u.Host == "" || u.User != nil || !plainHost(u.Hostname()) {
		return false
	}
	return u.Path != "" && u.Path != "/"
}

type metadataDocument struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
	AuthMethod   string   `json:"token_endpoint_auth_method"`
}

func (s *Server) fetchDocument(ctx context.Context, id string) (client, error) {
	ctx, cancel := context.WithTimeout(ctx, metadataFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return client{}, fmt.Errorf("build metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.metadataHTTP.Do(req)
	if err != nil {
		return client{}, fmt.Errorf("fetch client metadata: %w", err)
	}
	defer resp.Body.Close()
	// Redirects are not followed, so a 3xx lands here too: the document
	// must live at the client id itself.
	if resp.StatusCode != http.StatusOK {
		return client{}, fmt.Errorf("fetch client metadata: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return client{}, fmt.Errorf("read client metadata: %w", err)
	}
	if len(body) > maxBodyBytes {
		return client{}, errors.New("client metadata document is larger than 64 KiB")
	}
	var doc metadataDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return client{}, errors.New("client metadata document is not JSON")
	}
	// Exact match: otherwise any host could publish a document claiming to
	// be someone else's client.
	if doc.ClientID != id {
		return client{}, errors.New("client metadata document names a different client_id")
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > maxRedirectURIs {
		return client{}, fmt.Errorf("client metadata document must list between 1 and %d redirect_uris", maxRedirectURIs)
	}
	for _, uri := range doc.RedirectURIs {
		if err := checkRedirectURI(uri); err != nil {
			return client{}, fmt.Errorf("client metadata document: %w", err)
		}
	}
	if doc.AuthMethod != "" && doc.AuthMethod != "none" {
		return client{}, errors.New("client metadata document asks for client authentication, only public clients are supported")
	}
	name := doc.ClientName
	if len(name) > maxClientNameLength {
		name = name[:maxClientNameLength]
	}
	return client{
		ID:            id,
		Name:          strings.ToValidUTF8(name, ""),
		RedirectURIs:  doc.RedirectURIs,
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
	}, nil
}
