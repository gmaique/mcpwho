// Package proxy is the HTTP handler: it authenticates a caller, reads the
// MCP message, applies policy, forwards to the upstream with the proxy's own
// credential, relays the response and writes the audit record.
package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/metrics"
	"github.com/gmaique/mcpwho/internal/policy"
	"github.com/gmaique/mcpwho/internal/session"
)

// JWKSPath is where the proxy publishes the key that signs identity
// assertions.
const JWKSPath = "/.well-known/mcpwho/jwks.json"

// RequestIDHeader carries the audit record's request id back to the client.
const RequestIDHeader = "X-Mcpwho-Request-Id"

// Denial reasons specific to session binding; policy reasons live in the
// policy package.
const (
	ReasonSessionUnknown  = "session_unknown"
	ReasonSessionMismatch = "session_identity_mismatch"
	ReasonAuditDown       = "audit_unavailable"
)

// ReasonOriginNotAllowed labels, in mcpwho_auth_failures_total, a request
// refused because of its Origin header. Like a failed authentication it is
// refused before any identity is established, so it is not in the audit log.
const ReasonOriginNotAllowed = "origin_not_allowed"

// Route is one upstream MCP server and the path it is published under.
type Route struct {
	Name   string
	Prefix string
	Target *url.URL
	// Headers are sent to the upstream with every call, whichever credential
	// is used.
	Headers http.Header
	// pool holds the proxy's own credentials for the upstream.
	pool *credentialPool
	// Resource is the canonical URL of this route, which is also the
	// audience tokens must carry.
	Resource    string
	MetadataURL string
	Audiences   []string
	Client      *http.Client
	// members and separator are set on an aggregate route, which has no
	// upstream of its own: it publishes the tools of its members, each under
	// the member's name, the separator and the tool's own name.
	members   []*Route
	separator string
}

// NewRoute derives the resource identifier and metadata location of a route
// from the proxy's public origin.
//
// headers go to the upstream with every call. credentials are the accounts
// the proxy can call the upstream with; with more than one, calls rotate
// among them and one that the upstream rate limits or rejects is set aside
// for cooldown (DefaultCredentialCooldown when zero).
func NewRoute(name, prefix, publicURL string, target *url.URL, headers http.Header, credentials []Credential, cooldown time.Duration, extraAudiences []string, client *http.Client) (*Route, error) {
	resource := strings.TrimRight(publicURL, "/") + strings.TrimSuffix(prefix, "/")
	if prefix == "/" {
		resource = strings.TrimRight(publicURL, "/")
	}
	metadataURL, err := auth.MetadataURL(resource)
	if err != nil {
		return nil, err
	}
	return &Route{
		Name:        name,
		Prefix:      prefix,
		Target:      target,
		Headers:     headers,
		pool:        newCredentialPool(credentials, cooldown, nil),
		Resource:    resource,
		MetadataURL: metadataURL,
		Audiences:   append([]string{resource}, extraAudiences...),
		Client:      client,
	}, nil
}

// Appender is the audit sink.
type Appender interface {
	Append(rec *audit.Record) error
}

// Options wires a Proxy.
type Options struct {
	Routes    []*Route
	Validator *auth.Validator
	// Signer issues identity assertions for upstreams. Nil disables them.
	Signer         *identity.Signer
	IdentityHeader string
	Policy         *policy.Engine
	Audit          Appender
	// RefuseOnAuditFailure stops forwarding calls while the audit log cannot
	// be written.
	RefuseOnAuditFailure bool
	Metrics              *metrics.Metrics
	Sessions             *session.Store
	// BindUnknownSessions accepts a session id the proxy has never seen and
	// binds it to the first identity presenting it.
	BindUnknownSessions bool
	// AllowedOrigins are the web origins whose requests are accepted. A
	// request with an Origin header that is not among them is refused with
	// 403; with the list empty that is every request carrying the header. A
	// request without the header is not affected.
	AllowedOrigins       []string
	RequiredScopes       []string
	AuthorizationServers []string
	ScopesSupported      []string
	MaxRequestBytes      int64
	MaxInspectBytes      int
	// AggregateTimeout bounds each upstream's part of a request the proxy
	// answers for several of them, such as a tools/list on an aggregate.
	AggregateTimeout time.Duration
	// ServerVersion is what the proxy reports about itself where it answers
	// as an MCP server.
	ServerVersion string
	// BodyReadTimeout bounds how long a client may take to send its request
	// body. Zero means no bound.
	BodyReadTimeout   time.Duration
	LogArgumentValues bool
	Logger            *slog.Logger
	Now               func() time.Time
}

// Proxy implements http.Handler.
type Proxy struct {
	opts       Options
	routes     []*Route
	origins    map[string]struct{}
	log        *slog.Logger
	now        func() time.Time
	auditDown  atomic.Bool
	inProgress sync.WaitGroup
}

// New returns a Proxy.
func New(opts Options) (*Proxy, error) {
	if len(opts.Routes) == 0 {
		return nil, errors.New("proxy: no routes")
	}
	if opts.Validator == nil || opts.Policy == nil || opts.Audit == nil || opts.Metrics == nil || opts.Sessions == nil {
		return nil, errors.New("proxy: validator, policy, audit, metrics and sessions are required")
	}
	if opts.IdentityHeader == "" {
		opts.IdentityHeader = "X-Mcpwho-Identity"
	}
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = 1 << 20
	}
	if opts.MaxInspectBytes <= 0 {
		opts.MaxInspectBytes = 4 << 20
	}
	if opts.AggregateTimeout <= 0 {
		opts.AggregateTimeout = 10 * time.Second
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "dev"
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	origins := make(map[string]struct{}, len(opts.AllowedOrigins))
	for _, raw := range opts.AllowedOrigins {
		origin, err := mcp.NormalizeOrigin(raw)
		if err != nil {
			return nil, fmt.Errorf("proxy: allowed origin: %w", err)
		}
		origins[origin] = struct{}{}
	}
	for _, route := range opts.Routes {
		if route.pool == nil {
			route.pool = newCredentialPool(nil, 0, nil)
		}
		route.pool.now = opts.Now
	}
	return &Proxy{opts: opts, routes: opts.Routes, origins: origins, log: opts.Logger, now: opts.Now}, nil
}

// originAllowed applies the DNS-rebinding protection the Streamable HTTP
// transport requires. Clients that are not browsers send no Origin header
// and pass. A browser always sends one on a cross-origin POST, so a page
// that reaches the proxy through a rebound name is refused unless its origin
// was configured. More than one Origin header, or a value that is not an
// origin (such as "null"), is refused as well.
func (p *Proxy) originAllowed(r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	if len(values) > 1 {
		return false
	}
	origin, err := mcp.NormalizeOrigin(strings.TrimSpace(values[0]))
	if err != nil {
		return false
	}
	_, ok := p.origins[origin]
	return ok
}

// Wait blocks until every request being served has written its audit record.
func (p *Proxy) Wait() { p.inProgress.Wait() }

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == auth.WellKnownPath || strings.HasPrefix(path, auth.WellKnownPath+"/"):
		p.serveResourceMetadata(w, r)
		return
	case path == JWKSPath:
		p.serveJWKS(w, r)
		return
	}
	route := p.match(path)
	if route == nil {
		http.NotFound(w, r)
		return
	}
	p.inProgress.Add(1)
	defer p.inProgress.Done()
	p.serveMCP(w, r, route)
}

// match finds the route published at path. MCP has a single endpoint per
// server, so only the prefix itself (with or without a trailing slash) is a
// route; nothing below it is forwarded.
func (p *Proxy) match(path string) *Route {
	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}
	for _, route := range p.routes {
		if path == route.Prefix {
			return route
		}
	}
	return nil
}

func (p *Proxy) serveResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resourcePath := strings.TrimPrefix(r.URL.Path, auth.WellKnownPath)
	if resourcePath == "" {
		resourcePath = "/"
	}
	for _, route := range p.routes {
		if route.Prefix != resourcePath {
			continue
		}
		writeJSON(w, http.StatusOK, auth.ResourceMetadata{
			Resource:               route.Resource,
			AuthorizationServers:   p.opts.AuthorizationServers,
			ScopesSupported:        p.opts.ScopesSupported,
			BearerMethodsSupported: []string{"header"},
			ResourceName:           route.Name,
		})
		return
	}
	http.NotFound(w, r)
}

func (p *Proxy) serveJWKS(w http.ResponseWriter, r *http.Request) {
	if p.opts.Signer == nil {
		http.NotFound(w, r)
		return
	}
	set, err := p.opts.Signer.JWKS()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, set)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// call is the state of one message as it moves through the proxy.
type call struct {
	route *Route
	// pinned is the credential the call's session was opened with. A call
	// that has one is sent with it and with no other.
	pinned   string
	isPinned bool
	id       identity.Identity
	msg      *mcp.Message
	rec      audit.Record
	start    time.Time
	out      *recorder
}

func (p *Proxy) serveMCP(w http.ResponseWriter, r *http.Request, route *Route) {
	start := p.now()
	requestID := newRequestID()
	w.Header().Set(RequestIDHeader, requestID)

	if !p.originAllowed(r) {
		p.opts.Metrics.AuthFailure(ReasonOriginNotAllowed)
		p.log.Info("origin not allowed", "upstream", route.Name, "origin", r.Header.Get("Origin"), "remote", r.RemoteAddr)
		writeRPCError(w, http.StatusForbidden, nil, mcp.CodeInvalidRequest, "the Origin header names an origin this endpoint does not accept", nil)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeRPCError(w, http.StatusMethodNotAllowed, nil, mcp.CodeInvalidRequest, "this endpoint accepts POST only", nil)
		return
	}

	id, err := p.authenticate(r, route)
	if err != nil {
		p.rejectUnauthenticated(w, r, route, err)
		return
	}

	c := &call{
		route: route,
		id:    id,
		start: start,
		out:   &recorder{ResponseWriter: w, now: p.now},
		rec: audit.Record{
			RequestID: requestID,
			Upstream:  route.Name,
			Agent:     id.Agent,
			User:      id.User,
			Issuer:    id.Issuer,
			Actors:    id.Actors,
			TokenID:   id.TokenID,
			Decision:  audit.DecisionAllow,
			Outcome:   audit.OutcomeUnknown,
		},
	}
	p.opts.Metrics.InFlight(route.Name, 1)
	defer p.opts.Metrics.InFlight(route.Name, -1)
	defer p.finish(c)

	if p.opts.RefuseOnAuditFailure && p.auditDown.Load() {
		p.deny(c, http.StatusServiceUnavailable, mcp.CodeUpstreamFailure,
			"the audit log is unavailable; calls are refused until it can be written", ReasonAuditDown, audit.OutcomeDenied, 0)
		return
	}
	body, ok := p.readMessage(c, r)
	if !ok {
		return
	}
	if route.members != nil {
		p.serveAggregate(c, r, body)
		return
	}
	if !p.admit(c, r) {
		return
	}
	p.forward(c, r, body)
}

func (p *Proxy) authenticate(r *http.Request, route *Route) (identity.Identity, error) {
	token, err := auth.BearerToken(r)
	if err != nil {
		return identity.Identity{}, err
	}
	id, err := p.opts.Validator.Validate(r.Context(), token, route.Audiences)
	if err != nil {
		return identity.Identity{}, err
	}
	if missing := id.HasScopes(p.opts.RequiredScopes); len(missing) > 0 {
		return identity.Identity{}, &auth.Error{
			Reason: auth.ReasonScope,
			Err:    fmt.Errorf("missing scope %s", strings.Join(missing, " ")),
		}
	}
	return id, nil
}

// rejectUnauthenticated answers a request that never established an
// identity. Such requests are counted and logged but not written to the
// audit log: the log records what identified callers did, and anyone on the
// network could otherwise grow it without limit.
func (p *Proxy) rejectUnauthenticated(w http.ResponseWriter, r *http.Request, route *Route, err error) {
	challenge := auth.ChallengeFor(err)
	reason := "invalid_token"
	var authErr *auth.Error
	if errors.As(err, &authErr) {
		reason = string(authErr.Reason)
	}
	if reason == string(auth.ReasonScope) {
		challenge.Scope = strings.Join(p.opts.RequiredScopes, " ")
	}
	p.opts.Metrics.AuthFailure(reason)
	p.log.Info("authentication failed", "upstream", route.Name, "reason", reason, "remote", r.RemoteAddr, "error", err.Error())

	if challenge.Status != http.StatusServiceUnavailable {
		w.Header().Set("WWW-Authenticate", challenge.Header(route.MetadataURL))
	}
	message := challenge.Description
	if message == "" {
		message = "authentication required"
	}
	writeRPCError(w, challenge.Status, nil, mcp.CodeInvalidRequest, message, nil)
}

// readMessage reads and parses the body and fills the audit record with what
// the message says. It reports false when the request was already answered.
func (p *Proxy) readMessage(c *call, r *http.Request) ([]byte, bool) {
	deadline := http.NewResponseController(c.out)
	if p.opts.BodyReadTimeout > 0 {
		_ = deadline.SetReadDeadline(time.Now().Add(p.opts.BodyReadTimeout))
	}
	body, err := io.ReadAll(http.MaxBytesReader(c.out, r.Body, p.opts.MaxRequestBytes))
	if p.opts.BodyReadTimeout > 0 {
		_ = deadline.SetReadDeadline(time.Time{})
	}
	if err != nil {
		if !p.withinRequestRate(c) {
			return nil, false
		}
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			p.refuse(c, http.StatusRequestEntityTooLarge, mcp.CodeInvalidRequest,
				fmt.Sprintf("request body exceeds %d bytes", p.opts.MaxRequestBytes), audit.OutcomeInvalid)
			return nil, false
		}
		p.refuse(c, http.StatusBadRequest, mcp.CodeParseError, "could not read the request body", audit.OutcomeInvalid)
		return nil, false
	}

	msg, err := mcp.Parse(body)
	if err == nil {
		c.msg = msg
		p.describe(c, r)
	}
	if !p.withinRequestRate(c) {
		return nil, false
	}
	if err != nil {
		var protoErr *mcp.Error
		if !errors.As(err, &protoErr) {
			protoErr = &mcp.Error{Code: mcp.CodeParseError, Message: "invalid JSON-RPC message"}
		}
		p.refuse(c, http.StatusBadRequest, protoErr.Code, protoErr.Message, audit.OutcomeInvalid)
		return nil, false
	}

	revision := strings.TrimSpace(r.Header.Get(mcp.HeaderProtocolVersion))
	if revision != "" && !mcp.ValidRevision(revision) {
		p.refuse(c, http.StatusBadRequest, mcp.CodeInvalidRequest, "malformed MCP-Protocol-Version header", audit.OutcomeInvalid)
		return nil, false
	}
	c.rec.ProtocolVersion = revision
	if mcp.MirrorsHeaders(revision) {
		if err := mcp.CheckHeaders(r.Header, msg); err != nil {
			var protoErr *mcp.Error
			errors.As(err, &protoErr)
			p.refuse(c, http.StatusBadRequest, protoErr.Code, protoErr.Message, audit.OutcomeInvalid)
			return nil, false
		}
	}
	return body, true
}

func (p *Proxy) describe(c *call, r *http.Request) {
	msg := c.msg
	c.rec.Kind = string(msg.Kind)
	c.rec.Method = msg.Method
	c.rec.Name = msg.Name
	c.rec.RPCID = string(msg.ID)
	c.rec.ArgKeys = msg.ArgKeys
	c.rec.ArgsSHA256 = msg.ArgsSHA256
	if p.opts.LogArgumentValues {
		c.rec.Args = msg.Args
	}
	if msg.Client != nil {
		c.rec.ClientDeclared = &audit.ClientDeclared{Name: msg.Client.Name, Version: msg.Client.Version, Source: "request"}
	}
	traceparent := msg.TraceParent
	if traceparent == "" {
		traceparent = r.Header.Get("Traceparent")
	}
	c.rec.TraceID = traceID(traceparent)
}

// withinRequestRate applies the per-agent and per-user limits. They count
// every authenticated message, malformed ones included, so that no kind of
// request lets a caller grow the audit log faster than its limit.
func (p *Proxy) withinRequestRate(c *call) bool {
	d := p.opts.Policy.CheckRequestRate(c.id.Agent, c.id.User)
	if d.Allowed {
		return true
	}
	p.deny(c, http.StatusTooManyRequests, mcp.CodeRateLimited, "rate limit exceeded", d.Reason, audit.OutcomeRateLimited, d.RetryAfter)
	return false
}

// admit applies session binding, tool policy and the per-tool rate limit. It reports
// false when the request was refused and already answered.
func (p *Proxy) admit(c *call, r *http.Request) bool {
	if mcp.HasSessions(c.rec.ProtocolVersion) && !p.checkSession(c, r) {
		return false
	}
	if c.msg.Method != mcp.MethodToolsCall {
		return true
	}
	return p.admitTool(c)
}

// admitTool applies tool policy and the per-tool rate limit to a tools/call.
// It reads the upstream and the tool from the call, which on an aggregate
// are the member and the tool's own name, never the published one.
func (p *Proxy) admitTool(c *call) bool {
	if d := p.opts.Policy.CheckTool(c.id.Agent, c.id.User, c.route.Name, c.msg.Name); !d.Allowed {
		// Answered with HTTP 200 and a JSON-RPC error: an HTTP 403 here would
		// read as an OAuth scope problem and send clients into a pointless
		// re-authorization.
		p.deny(c, http.StatusOK, mcp.CodePolicyDenied,
			fmt.Sprintf("tool %q is not permitted for this client", c.msg.Name), d.Reason, audit.OutcomeDenied, 0)
		return false
	}
	if d := p.opts.Policy.CheckToolRate(c.id.Agent, c.route.Name, c.msg.Name); !d.Allowed {
		p.deny(c, http.StatusTooManyRequests, mcp.CodeRateLimited, "rate limit exceeded", d.Reason, audit.OutcomeRateLimited, d.RetryAfter)
		return false
	}
	return true
}

func (p *Proxy) checkSession(c *call, r *http.Request) bool {
	sessionID := r.Header.Get(mcp.HeaderSessionID)
	if sessionID == "" || c.msg.Method == mcp.MethodInitialize {
		return true
	}
	c.rec.SessionSHA256 = hashSessionID(sessionID)
	binding, known := p.opts.Sessions.Lookup(c.route.Name, sessionID)
	if !known && p.opts.BindUnknownSessions {
		// The proxy does not know which credential opened this session. With
		// a pool it can only guess; a wrong guess makes the upstream answer
		// "session not found" and the client initializes again.
		adopted := session.Binding{Principal: c.id.Key()}
		if i, ok := c.route.pool.pick(nil); ok {
			adopted.Credential = c.route.pool.creds[i].Name
		}
		binding, _ = p.opts.Sessions.Bind(c.route.Name, sessionID, adopted)
		known = true
	}
	// Unknown and foreign sessions get the same answer, so a caller probing
	// session ids learns nothing about which ones exist.
	const message = "session not found; initialize again"
	if !known {
		p.deny(c, http.StatusNotFound, mcp.CodeSessionNotFound, message, ReasonSessionUnknown, audit.OutcomeDenied, 0)
		return false
	}
	if binding.Principal != c.id.Key() {
		p.deny(c, http.StatusNotFound, mcp.CodeSessionNotFound, message, ReasonSessionMismatch, audit.OutcomeDenied, 0)
		return false
	}
	c.pinned, c.isPinned = binding.Credential, true
	if c.rec.ClientDeclared == nil && binding.Client != nil {
		c.rec.ClientDeclared = &audit.ClientDeclared{Name: binding.Client.Name, Version: binding.Client.Version, Source: "session"}
	}
	return true
}

// refuse answers a malformed request.
func (p *Proxy) refuse(c *call, status, code int, message, outcome string) {
	c.rec.Outcome = outcome
	c.rec.Detail = message
	c.rec.RPCErrorCode = &code
	writeRPCError(c.out, status, c.messageID(), code, message, nil)
}

// deny answers a well-formed request that policy does not let through.
func (p *Proxy) deny(c *call, status, code int, message, reason, outcome string, retryAfter time.Duration) {
	c.rec.Decision = audit.DecisionDeny
	c.rec.DenyReason = reason
	c.rec.Outcome = outcome
	c.rec.RPCErrorCode = &code
	data := map[string]any{"reason": reason, "request_id": c.rec.RequestID}
	if retryAfter > 0 {
		seconds := int(math.Ceil(retryAfter.Seconds()))
		c.out.Header().Set("Retry-After", strconv.Itoa(seconds))
		data["retry_after_seconds"] = seconds
	}
	writeRPCError(c.out, status, c.messageID(), code, message, data)
}

func (c *call) messageID() json.RawMessage {
	if c.msg == nil {
		return nil
	}
	return c.msg.ID
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data map[string]any) {
	body := mcp.ErrorBody(id, code, message, data)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// statusClientClosed is recorded when the client went away before any
// response status was written. It is never sent on the wire.
const statusClientClosed = 499

func (p *Proxy) finish(c *call) {
	end := p.now()
	c.rec.Time = end.UTC().Format(time.RFC3339Nano)
	c.rec.HTTPStatus = c.out.status
	if c.rec.HTTPStatus == 0 {
		c.rec.HTTPStatus = statusClientClosed
	}
	c.rec.ResponseBytes = c.out.bytes
	elapsed := end.Sub(c.start)
	c.rec.DurationMS = millis(elapsed)
	c.rec.TTFBMS = c.rec.DurationMS
	if !c.out.firstByte.IsZero() {
		c.rec.TTFBMS = millis(c.out.firstByte.Sub(c.start))
	}

	err := p.opts.Audit.Append(&c.rec)
	p.opts.Metrics.AuditWritten(err)
	p.auditDown.Store(err != nil)
	if err != nil {
		p.log.Error("audit record not written", "request_id", c.rec.RequestID, "error", err.Error())
	}

	p.opts.Metrics.Call(c.rec.Agent, c.rec.Upstream, c.rec.Method, c.rec.Name, c.rec.Outcome, elapsed)
	if c.rec.Decision == audit.DecisionDeny {
		p.opts.Metrics.Denial(c.rec.Upstream, c.rec.DenyReason)
	}
	p.log.Debug("call",
		"request_id", c.rec.RequestID, "upstream", c.rec.Upstream, "agent", c.rec.Agent, "user", c.rec.User,
		"method", c.rec.Method, "name", c.rec.Name, "outcome", c.rec.Outcome, "duration_ms", c.rec.DurationMS)
}

func millis(d time.Duration) float64 {
	return math.Round(d.Seconds()*1e6) / 1e3
}

func newRequestID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic("proxy: system random source failed: " + err.Error())
	}
	return hex.EncodeToString(raw[:])
}

// hashSessionID keeps session ids, which are bearer secrets in the older
// revisions, out of the audit log while still letting records of one session
// be grouped.
func hashSessionID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// traceID extracts the trace id from a W3C traceparent value.
func traceID(traceparent string) string {
	parts := strings.Split(strings.TrimSpace(traceparent), "-")
	if len(parts) != 4 || len(parts[1]) != 32 {
		return ""
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return ""
	}
	return parts[1]
}

// recorder observes what is written to the client.
type recorder struct {
	http.ResponseWriter
	now       func() time.Time
	status    int
	bytes     int64
	firstByte time.Time
}

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if r.firstByte.IsZero() && len(b) > 0 {
		r.firstByte = r.now()
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer's Flush.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
