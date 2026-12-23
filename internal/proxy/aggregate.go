package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/session"
)

// An aggregate route is one address for several upstreams. The proxy is the
// MCP server there, in the revisions that have sessions: it answers the
// handshake itself, publishes the tools of
// every member under "<member><separator><tool>", and sends each tools/call
// to the member the name points at. Policy, the credential pool, the audit
// record and the identity assertion all work on the member and on the tool's
// own name, exactly as on the member's own address.
//
// Only tools are aggregated. Resources, prompts, and requests a server sends
// back to the client have no member to be attributed to here and are not
// offered.

// DefaultSeparator stands between the member's name and the tool's name.
// Two underscores, because every client accepts them in a tool name and few
// tools contain them.
const DefaultSeparator = "__"

// ReasonSessionRequired is recorded when a request of a revision that has
// sessions reaches an aggregate without one.
const ReasonSessionRequired = "session_required"

const (
	methodDiscover = "server/discover"
	methodPing     = "ping"

	codeMethodNotFound = -32601
	// codeUnsupportedRevision is the error MCP 2026-07-28 defines for a
	// protocol version the server does not speak.
	codeUnsupportedRevision = -32022
	codeInvalidParams       = -32602

	// maxListPages bounds how many pages of one upstream's tools/list are
	// followed, so a server that never ends its list cannot hold a request.
	maxListPages = 20
)

// sessionRevisions are the revisions with sessions that an aggregate speaks,
// newest first.
var sessionRevisions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

// NewAggregate returns a route that publishes the tools of members at one
// address. It is its own protected resource: a token for it is not a token
// for a member's address, nor the reverse.
func NewAggregate(name, prefix, publicURL string, members []*Route, separator string, extraAudiences []string) (*Route, error) {
	if len(members) == 0 {
		return nil, errors.New("proxy: an aggregate needs at least one upstream")
	}
	if separator == "" {
		separator = DefaultSeparator
	}
	for _, m := range members {
		if m.members != nil {
			return nil, fmt.Errorf("proxy: aggregate %q cannot contain aggregate %q", name, m.Name)
		}
		if strings.Contains(m.Name, separator) {
			return nil, fmt.Errorf("proxy: upstream name %q contains the separator %q", m.Name, separator)
		}
		for _, other := range members {
			if m != other && strings.HasPrefix(other.Name+separator, m.Name+separator) {
				return nil, fmt.Errorf("proxy: tools of %q and %q could be published under the same name", m.Name, other.Name)
			}
		}
	}
	route, err := NewRoute(name, prefix, publicURL, nil, nil, nil, 0, extraAudiences, nil)
	if err != nil {
		return nil, err
	}
	route.members, route.separator = members, separator
	return route, nil
}

// MemberNames lists the upstreams behind an aggregate route; nil for any
// other route.
func (r *Route) MemberNames() []string {
	names := make([]string, 0, len(r.members))
	for _, m := range r.members {
		names = append(names, m.Name)
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

// split finds the member and the tool a published name stands for.
func (r *Route) split(published string) (*Route, string, bool) {
	for _, m := range r.members {
		prefix := m.Name + r.separator
		if len(published) > len(prefix) && strings.HasPrefix(published, prefix) {
			return m, published[len(prefix):], true
		}
	}
	return nil, "", false
}

// aggregateSession is what the proxy keeps for one client session on an
// aggregate: the sessions it opened, on the client's behalf, on the members.
type aggregateSession struct {
	revision string

	mu      sync.Mutex
	members map[string]*memberSession
}

// memberSession is the proxy's session on one member. An upstream session
// belongs to the credential that opened it, so the calls of the client
// session to that member all go out with the same one.
type memberSession struct {
	mu   sync.Mutex
	open bool
	memberLink
}

// memberLink is what a request needs to travel inside a member session.
type memberLink struct {
	id         string
	credential string
	revision   string
}

func (s *aggregateSession) member(name string) *memberSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.members[name]
	if !ok {
		m = &memberSession{}
		s.members[name] = m
	}
	return m
}

// forget drops the session on a member that the member no longer knows, so
// the next call opens a new one. id guards against dropping a session that
// another call has just reopened.
func (s *aggregateSession) forget(name, id string) {
	m := s.member(name)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.open && m.id == id {
		m.open = false
	}
}

func (p *Proxy) serveAggregate(c *call, r *http.Request, body []byte) {
	if c.msg.Method == methodDiscover {
		// Naming only revisions with sessions is how a server tells a client
		// of a later one to fall back to initialize.
		p.answer(c, map[string]any{
			"supportedVersions": sessionRevisions,
			"capabilities":      aggregateCapabilities(),
			"serverInfo":        p.serverInfo(),
			"resultType":        "complete",
		})
		return
	}
	if !mcp.HasSessions(c.rec.ProtocolVersion) {
		p.unsupportedRevision(c)
		return
	}
	var sess *aggregateSession
	if c.msg.Method != mcp.MethodInitialize {
		var ok bool
		if sess, ok = p.aggregateSessionOf(c, r); !ok {
			return
		}
	}
	switch {
	case c.msg.Kind == mcp.KindResponse:
		// An answer to a request some server sent the client. On an aggregate
		// there is no telling which member asked.
		c.rec.Outcome = audit.OutcomeAccepted
		c.rec.Detail = "client responses are not routed on an aggregate endpoint"
		c.out.WriteHeader(http.StatusAccepted)
	case c.msg.Kind == mcp.KindNotification:
		c.rec.Outcome = audit.OutcomeAccepted
		c.out.WriteHeader(http.StatusAccepted)
	case c.msg.Method == mcp.MethodInitialize:
		p.aggregateInitialize(c, body)
	case c.msg.Method == methodPing:
		p.answer(c, map[string]any{})
	case c.msg.Method == mcp.MethodToolsList:
		p.aggregateList(c, r, body, sess)
	case c.msg.Method == mcp.MethodToolsCall:
		p.aggregateCall(c, r, body, sess)
	default:
		p.answerError(c, codeMethodNotFound, "this endpoint aggregates tools only; "+c.msg.Method+" is not available here")
	}
}

// unsupportedRevision refuses a request made in a revision without sessions.
// An aggregate speaks only the revisions that have them: there the proxy can
// hold a session of its own with each member in whatever revision the member
// speaks. Without sessions it would have to pass the client's revision on to
// members that may not know it, and to answer in a form it has not been
// tested to produce.
func (p *Proxy) unsupportedRevision(c *call) {
	code := codeUnsupportedRevision
	c.rec.Outcome = audit.OutcomeInvalid
	c.rec.RPCErrorCode = &code
	c.rec.Detail = "revision " + c.rec.ProtocolVersion + " is not spoken on an aggregate endpoint"
	writeRPCError(c.out, http.StatusBadRequest, c.messageID(), code, "unsupported protocol version",
		map[string]any{"supported": sessionRevisions, "requested": c.rec.ProtocolVersion})
}

func aggregateCapabilities() map[string]any {
	return map[string]any{"tools": map[string]any{}}
}

func (p *Proxy) serverInfo() map[string]any {
	return map[string]any{"name": "mcpwho", "version": p.opts.ServerVersion}
}

// answer replies to a request the proxy handles itself.
func (p *Proxy) answer(c *call, result any) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.msg.ID, "result": result})
	if err != nil {
		p.upstreamFailed(c, "could not encode the response")
		return
	}
	c.rec.Outcome = audit.OutcomeOK
	c.out.Header().Set("Content-Type", "application/json")
	c.out.Header().Set("Content-Length", strconv.Itoa(len(body)))
	c.out.WriteHeader(http.StatusOK)
	_, _ = c.out.Write(body)
}

func (p *Proxy) answerError(c *call, code int, message string) {
	c.rec.Outcome = audit.OutcomeRPCError
	c.rec.RPCErrorCode = &code
	c.rec.Detail = message
	writeRPCError(c.out, http.StatusOK, c.messageID(), code, message, nil)
}

// aggregateInitialize opens a client session. Nothing is opened on the
// members yet: that happens when the session first needs one of them.
func (p *Proxy) aggregateInitialize(c *call, body []byte) {
	var req struct {
		Params struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &req)
	revision := sessionRevisions[0]
	if slices.Contains(sessionRevisions, req.Params.ProtocolVersion) {
		revision = req.Params.ProtocolVersion
	}

	sessionID := newRequestID() + newRequestID()
	p.opts.Sessions.Bind(c.route.Name, sessionID, session.Binding{
		Principal: c.id.Key(),
		Client:    c.msg.Client,
		State:     &aggregateSession{revision: revision, members: map[string]*memberSession{}},
	})
	c.rec.SessionSHA256 = hashSessionID(sessionID)
	c.out.Header().Set(mcp.HeaderSessionID, sessionID)
	p.answer(c, map[string]any{
		"protocolVersion": revision,
		"capabilities":    aggregateCapabilities(),
		"serverInfo":      p.serverInfo(),
	})
}

// aggregateSessionOf finds the client session a request belongs to and
// checks that the caller is the one that opened it.
func (p *Proxy) aggregateSessionOf(c *call, r *http.Request) (*aggregateSession, bool) {
	sessionID := r.Header.Get(mcp.HeaderSessionID)
	if sessionID == "" {
		p.deny(c, http.StatusBadRequest, mcp.CodeInvalidRequest, "Mcp-Session-Id header is required; initialize first",
			ReasonSessionRequired, audit.OutcomeDenied, 0)
		return nil, false
	}
	c.rec.SessionSHA256 = hashSessionID(sessionID)
	binding, known := p.opts.Sessions.Lookup(c.route.Name, sessionID)
	sess, _ := binding.State.(*aggregateSession)
	const message = "session not found; initialize again"
	if !known || sess == nil {
		p.deny(c, http.StatusNotFound, mcp.CodeSessionNotFound, message, ReasonSessionUnknown, audit.OutcomeDenied, 0)
		return nil, false
	}
	if binding.Principal != c.id.Key() {
		p.deny(c, http.StatusNotFound, mcp.CodeSessionNotFound, message, ReasonSessionMismatch, audit.OutcomeDenied, 0)
		return nil, false
	}
	if c.rec.ClientDeclared == nil && binding.Client != nil {
		c.rec.ClientDeclared = &audit.ClientDeclared{Name: binding.Client.Name, Version: binding.Client.Version, Source: "session"}
	}
	return sess, true
}

// aggregateCall sends a tools/call to the member its name points at. From
// here on the call is a call to that member: the record, policy and the
// rate limits all see the member and the tool's own name.
func (p *Proxy) aggregateCall(c *call, r *http.Request, body []byte, sess *aggregateSession) {
	aggregate := c.route
	member, tool, ok := aggregate.split(c.msg.Name)
	if !ok {
		p.answerError(c, codeInvalidParams, fmt.Sprintf("unknown tool %q", c.msg.Name))
		return
	}
	msg := *c.msg
	msg.Name = tool
	c.msg, c.route = &msg, member
	c.rec.Name, c.rec.Upstream, c.rec.Via = tool, member.Name, aggregate.Name

	if !p.admitTool(c) {
		return
	}
	renamed, err := mcp.RenameTarget(body, tool)
	if err != nil {
		p.upstreamFailed(c, "could not rewrite the request for the upstream")
		return
	}

	for attempt := 0; ; attempt++ {
		req := r.Clone(r.Context())
		opened, ok := p.openMember(r.Context(), c.id, aggregate.Name, sess, member)
		if !ok {
			p.upstreamFailed(c, "could not open a session on the upstream")
			return
		}
		useMemberSession(c, req, opened)
		resp := p.send(c, req, renamed)
		if resp == nil {
			return
		}
		forgotten := resp.StatusCode == http.StatusNotFound
		// The session on the member is the proxy's own, so a rate limit on
		// the account it was opened with need not reach the client while
		// another account is free: the proxy opens a session with that one.
		limited := resp.StatusCode == http.StatusTooManyRequests && member.pool.hasUntried(nil)
		if attempt == 0 && (forgotten || limited) {
			// Either answer says the member did not act on the call.
			drain(resp)
			sess.forget(member.Name, opened.id)
			continue
		}
		p.relay(c, r, resp)
		resp.Body.Close()
		return
	}
}

// useMemberSession points a request at the proxy's session on a member.
func useMemberSession(c *call, req *http.Request, opened memberLink) {
	req.Header.Del(mcp.HeaderSessionID)
	if opened.id != "" {
		req.Header.Set(mcp.HeaderSessionID, opened.id)
	}
	req.Header.Set(mcp.HeaderProtocolVersion, opened.revision)
	c.pinned, c.isPinned = opened.credential, true
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}

// internalCall is a call the proxy makes to a member on its own account
// while serving a client: the handshake of a session, or one member's part
// of a tools/list.
func (p *Proxy) internalCall(id identity.Identity, aggregate string, member *Route, method, revision string) *call {
	return &call{
		route: member,
		id:    id,
		msg:   &mcp.Message{Kind: mcp.KindRequest, Method: method},
		start: p.now(),
		out:   &recorder{ResponseWriter: &nullWriter{header: http.Header{}}, now: p.now},
		rec: audit.Record{
			RequestID:       newRequestID(),
			Upstream:        member.Name,
			Via:             aggregate,
			Agent:           id.Agent,
			User:            id.User,
			Issuer:          id.Issuer,
			Actors:          id.Actors,
			TokenID:         id.TokenID,
			Kind:            string(mcp.KindRequest),
			Method:          method,
			ProtocolVersion: revision,
			Decision:        audit.DecisionAllow,
			Outcome:         audit.OutcomeUnknown,
		},
	}
}

// nullWriter takes what an internal call would have written to a client.
type nullWriter struct{ header http.Header }

func (w *nullWriter) Header() http.Header         { return w.header }
func (w *nullWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nullWriter) WriteHeader(int)             {}

func internalRequest(ctx context.Context) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	return req
}

// openMember returns the proxy's session on a member for this client
// session, opening it first if there is none. The handshake is the proxy's:
// it is not in the audit log, which records what callers asked for.
func (p *Proxy) openMember(ctx context.Context, id identity.Identity, aggregate string, sess *aggregateSession, member *Route) (memberLink, bool) {
	m := sess.member(member.Name)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.open {
		return m.memberLink, true
	}

	ctx, cancel := context.WithTimeout(ctx, p.opts.AggregateTimeout)
	defer cancel()
	hello, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": "mcpwho-initialize", "method": mcp.MethodInitialize,
		"params": map[string]any{
			"protocolVersion": sess.revision,
			"capabilities":    map[string]any{},
			"clientInfo":      p.serverInfo(),
		},
	})
	init := p.internalCall(id, aggregate, member, mcp.MethodInitialize, sess.revision)
	resp := p.send(init, internalRequest(ctx), hello)
	if resp == nil {
		return memberLink{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		p.log.Warn("upstream refused the session handshake", "upstream", member.Name, "status", resp.StatusCode)
		return memberLink{}, false
	}
	reply, ok := p.readReply(resp)
	if !ok {
		return memberLink{}, false
	}
	var answer struct {
		Error  json.RawMessage `json:"error"`
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	if err := json.Unmarshal(reply, &answer); err != nil || len(answer.Error) > 0 {
		p.log.Warn("upstream answered the session handshake with an error", "upstream", member.Name)
		return memberLink{}, false
	}
	revision := answer.Result.ProtocolVersion
	if !mcp.ValidRevision(revision) {
		revision = sess.revision
	}
	opened := memberLink{id: resp.Header.Get(mcp.HeaderSessionID), credential: init.rec.Credential, revision: revision}

	ready := p.internalCall(id, aggregate, member, "notifications/initialized", sess.revision)
	ready.msg.Kind = mcp.KindNotification
	req := internalRequest(ctx)
	useMemberSession(ready, req, opened)
	if resp := p.send(ready, req, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); resp != nil {
		drain(resp)
	}

	m.open, m.memberLink = true, opened
	return opened, true
}

// readReply returns the JSON-RPC response carried by an upstream's answer,
// whether it came as JSON or as an event stream.
func (p *Proxy) readReply(resp *http.Response) ([]byte, bool) {
	limit := p.opts.MaxInspectBytes
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil || len(body) > limit || resp.Header.Get("Content-Encoding") != "" {
		return nil, false
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType != "text/event-stream" {
		_, ok := mcp.ReadReply(body)
		return body, ok
	}
	parser := mcp.NewSSEParser(false, limit)
	for _, ev := range parser.Feed(append(body, '\n', '\n')) {
		if ev.Oversized {
			continue
		}
		if _, ok := mcp.ReadReply(ev.Data); ok {
			return ev.Data, true
		}
	}
	return nil, false
}

// listing is one member's part of an aggregate tools/list.
type listing struct {
	tools  []json.RawMessage
	hidden int
	failed bool
}

// aggregateList asks every member for its tools at once and answers with
// all of them in one page. A member that fails or is too slow is left out,
// and named in the record, rather than failing the list for the others.
func (p *Proxy) aggregateList(c *call, r *http.Request, body []byte, sess *aggregateSession) {
	members := c.route.members
	ctx, cancel := context.WithTimeout(r.Context(), p.opts.AggregateTimeout)
	defer cancel()

	parts := make([]listing, len(members))
	var wg sync.WaitGroup
	for i, member := range members {
		wg.Add(1)
		go func() {
			defer wg.Done()
			parts[i] = p.listMember(ctx, c, r, body, sess, member)
		}()
	}
	wg.Wait()

	tools := []json.RawMessage{}
	var missing []string
	for i, part := range parts {
		if part.failed {
			missing = append(missing, members[i].Name)
			continue
		}
		tools = append(tools, part.tools...)
		c.rec.ToolsHidden += part.hidden
	}
	if r.Context().Err() != nil {
		c.rec.Outcome = audit.OutcomeCancelled
		return
	}
	if len(missing) == len(members) {
		p.upstreamFailed(c, "no upstream answered tools/list")
		return
	}
	p.answer(c, map[string]any{"tools": tools})
	if len(missing) > 0 {
		c.rec.Detail = "upstreams left out of the list: " + strings.Join(missing, ", ")
	}
}

// listMember fetches every page of one member's tools/list, drops the tools
// the caller may not call, and renames the rest. It writes its own audit
// record, so that the credential it used on the member is accounted for.
func (p *Proxy) listMember(ctx context.Context, c *call, r *http.Request, body []byte, sess *aggregateSession, member *Route) listing {
	aggregate := c.route
	leg := p.internalCall(c.id, aggregate.Name, member, mcp.MethodToolsList, c.rec.ProtocolVersion)
	leg.rec.ClientDeclared, leg.rec.TraceID, leg.rec.SessionSHA256 = c.rec.ClientDeclared, c.rec.TraceID, c.rec.SessionSHA256
	leg.rec.Detail = "part of request " + c.rec.RequestID
	defer p.finish(leg)

	fail := func(detail string) listing {
		if leg.rec.Outcome == audit.OutcomeUnknown {
			leg.rec.Outcome = audit.OutcomeUpstreamError
		}
		leg.rec.Detail += "; " + detail
		if leg.out.status == 0 {
			leg.out.status = http.StatusBadGateway
		}
		return listing{failed: true}
	}

	var out listing
	cursor := ""
	for page := 0; page < maxListPages; page++ {
		pageBody, err := mcp.WithCursor(body, cursor)
		if err != nil {
			return fail("could not build the request")
		}
		req := r.Clone(ctx)
		opened, ok := p.openMember(ctx, c.id, aggregate.Name, sess, member)
		if !ok {
			return fail("could not open a session on the upstream")
		}
		useMemberSession(leg, req, opened)
		resp := p.send(leg, req, pageBody)
		if resp == nil {
			return fail("no response")
		}
		leg.out.status = resp.StatusCode
		if resp.StatusCode != http.StatusOK {
			drain(resp)
			if resp.StatusCode == http.StatusNotFound {
				sess.forget(member.Name, opened.id)
			}
			return fail("upstream answered " + strconv.Itoa(resp.StatusCode))
		}
		reply, ok := p.readReply(resp)
		resp.Body.Close()
		if !ok {
			return fail("response could not be read")
		}
		tools, next, err := mcp.ListedTools(reply)
		if err != nil {
			return fail("response is not a tool list")
		}
		for _, tool := range tools {
			name, err := mcp.ToolName(tool)
			if err != nil {
				return fail("response has a tool without a name")
			}
			if !p.opts.Policy.CheckTool(c.id.Agent, c.id.User, member.Name, name).Allowed {
				out.hidden++
				continue
			}
			published, err := mcp.RenameTool(tool, member.Name+aggregate.separator+name)
			if err != nil {
				return fail("a tool could not be renamed")
			}
			out.tools = append(out.tools, published)
		}
		if cursor = next; cursor == "" {
			leg.rec.Outcome = audit.OutcomeOK
			leg.rec.ToolsHidden = out.hidden
			return out
		}
	}
	return fail("tool list has more than " + strconv.Itoa(maxListPages) + " pages")
}
