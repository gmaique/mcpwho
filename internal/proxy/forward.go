package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/session"
)

// forwardedHeaders lists the client headers that reach the upstream by exact
// name. It is an allowlist on purpose: Authorization, cookies and anything
// else a client sends stay at the proxy. Two more are forwarded besides this
// list: every Mcp-Param-* header (see forwardedByPrefix), and Mcp-Session-Id
// for revisions that have sessions.
var forwardedHeaders = []string{
	"Accept",
	"Content-Type",
	mcp.HeaderProtocolVersion,
	mcp.HeaderMethod,
	mcp.HeaderName,
	"Last-Event-Id",
	"Traceparent",
	"Tracestate",
	"Baggage",
	"User-Agent",
}

// paramHeaderPrefix marks the headers that mirror tool parameters annotated
// with x-mcp-header (2026-07-28). The proxy has no tool schemas, so it cannot
// tell which of them the upstream expects; the specification requires an
// intermediary that does not recognize one to forward it. The prefix is in
// the canonical form net/http gives header names, which makes the match
// case-insensitive.
const paramHeaderPrefix = "Mcp-Param-"

// forwardedByPrefix reports whether a client header is forwarded because of
// its prefix rather than its exact name.
func forwardedByPrefix(name string) bool {
	canonical := http.CanonicalHeaderKey(name)
	return len(canonical) > len(paramHeaderPrefix) && strings.HasPrefix(canonical, paramHeaderPrefix)
}

var hopByHopHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length",
}

func (p *Proxy) forward(c *call, r *http.Request, body []byte) {
	resp := p.send(c, r, body)
	if resp == nil {
		return
	}
	defer resp.Body.Close()

	p.bindSession(c, resp)
	p.relay(c, r, resp)
}

// relay sends the upstream's response to the client and reads the outcome
// from it.
func (p *Proxy) relay(c *call, r *http.Request, resp *http.Response) {
	header := c.out.Header()
	for name, values := range resp.Header {
		header[name] = values
	}
	for _, name := range hopByHopHeaders {
		header.Del(name)
	}
	if c.rec.Via != "" {
		// The session with the upstream is the proxy's, not the client's.
		header.Del(mcp.HeaderSessionID)
	}

	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	encoded := resp.Header.Get("Content-Encoding") != ""
	switch {
	case mediaType == "text/event-stream" && !encoded:
		p.relaySSE(r.Context(), c, resp)
	case mediaType == "application/json" && !encoded:
		p.relayJSON(r.Context(), c, resp)
	default:
		p.relayOpaque(r.Context(), c, resp)
	}
}

// send delivers the call to the upstream and returns the response to relay,
// or nil when the call was already answered or abandoned.
//
// With a pool of credentials it is also where rotation happens. A 429, 401
// or 403 sets the credential aside and the call goes out again with the next
// one. That is safe for these three statuses only: each says the upstream
// refused the request before acting on it, the body is held in memory, and
// nothing has been relayed to the client yet. A timeout or a 5xx is never
// retried, because the tool may have run.
func (p *Proxy) send(c *call, r *http.Request, body []byte) *http.Response {
	pool := c.route.pool
	tried := map[int]bool{}
	for {
		index, ok := p.credentialFor(c, tried)
		if !ok {
			// Only when another call set the last free credential aside
			// between this call's refusal and its next attempt.
			p.upstreamFailed(c, "every upstream credential is set aside")
			return nil
		}
		tried[index] = true
		cred := pool.creds[index]
		c.rec.Credential = cred.Name
		c.rec.CredentialRetries = len(tried) - 1

		upstreamReq, err := p.upstreamRequest(c, r, body, cred)
		if err != nil {
			p.log.Error("building upstream request failed", "request_id", c.rec.RequestID, "error", err.Error())
			p.upstreamFailed(c, "could not build the upstream request")
			return nil
		}
		resp, err := c.route.Client.Do(upstreamReq)
		if err != nil {
			if r.Context().Err() != nil {
				c.rec.Outcome = audit.OutcomeCancelled
				return nil
			}
			p.log.Warn("upstream request failed", "request_id", c.rec.RequestID, "upstream", c.route.Name, "error", err.Error())
			p.upstreamFailed(c, "upstream request failed")
			return nil
		}

		limited := resp.StatusCode == http.StatusTooManyRequests
		rejected := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
		if !limited && !rejected {
			p.opts.Metrics.CredentialUse(c.route.Name, cred.Name, CredentialOK)
			return resp
		}

		result := CredentialRateLimited
		if rejected {
			result = CredentialRejected
		}
		p.opts.Metrics.CredentialUse(c.route.Name, cred.Name, result)
		pool.setAside(index, retryAfter(resp.Header, p.now()))
		p.log.Warn("upstream refused the proxy credential", "request_id", c.rec.RequestID, "upstream", c.route.Name,
			"credential", cred.Name, "status", resp.StatusCode)

		if !c.isPinned && pool.hasUntried(tried) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			continue
		}
		if rejected {
			// A 401 or 403 from the upstream is about the proxy's credential,
			// not the caller's token. Relaying it would start the client's
			// OAuth flow against a problem the client cannot fix.
			resp.Body.Close()
			p.upstreamFailed(c, "upstream answered "+strconv.Itoa(resp.StatusCode)+" to the proxy credential")
			return nil
		}
		// Every credential is rate limited: the client gets the upstream's
		// own 429, Retry-After included.
		return resp
	}
}

// credentialFor chooses the credential for the next attempt of a call.
func (p *Proxy) credentialFor(c *call, tried map[int]bool) (int, bool) {
	if c.isPinned {
		if len(tried) > 0 {
			return 0, false
		}
		if index, ok := c.route.pool.index(c.pinned); ok {
			return index, true
		}
		return 0, true
	}
	return c.route.pool.pick(tried)
}

// upstreamRequest builds the request the upstream sees. The body is the
// client's, byte for byte. The URL is the configured one: the client's query
// string is not forwarded.
func (p *Proxy) upstreamRequest(c *call, r *http.Request, body []byte, cred Credential) (*http.Request, error) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, c.route.Target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for _, name := range forwardedHeaders {
		if values := r.Header.Values(name); len(values) > 0 {
			req.Header[http.CanonicalHeaderKey(name)] = values
		}
	}
	for name, values := range r.Header {
		if forwardedByPrefix(name) {
			req.Header[http.CanonicalHeaderKey(name)] = values
		}
	}
	if mcp.HasSessions(c.rec.ProtocolVersion) {
		if sessionID := r.Header.Get(mcp.HeaderSessionID); sessionID != "" {
			req.Header.Set(mcp.HeaderSessionID, sessionID)
		}
	}
	for name, values := range c.route.Headers {
		req.Header[name] = values
	}
	for name, values := range cred.Headers {
		req.Header[name] = values
	}
	if p.opts.Signer != nil {
		assertion, err := p.opts.Signer.Sign(identity.Assertion{
			Identity:   c.id,
			Audience:   c.route.Name,
			RequestID:  c.rec.RequestID,
			Method:     c.msg.Method,
			Name:       c.msg.Name,
			ArgsSHA256: c.msg.ArgsSHA256,
		})
		if err != nil {
			return nil, err
		}
		req.Header.Set(p.opts.IdentityHeader, assertion)
	}
	return req, nil
}

func (p *Proxy) upstreamFailed(c *call, detail string) {
	c.rec.Outcome = audit.OutcomeUpstreamError
	c.rec.Detail = detail
	code := mcp.CodeUpstreamFailure
	c.rec.RPCErrorCode = &code
	if c.out.status != 0 {
		return
	}
	for name := range c.out.Header() {
		if name != RequestIDHeader {
			c.out.Header().Del(name)
		}
	}
	writeRPCError(c.out, http.StatusBadGateway, c.messageID(), code, "the upstream MCP server could not be reached or misbehaved",
		map[string]any{"request_id": c.rec.RequestID})
}

// bindSession ties a session the upstream just created to the caller that
// initialized it.
func (p *Proxy) bindSession(c *call, resp *http.Response) {
	if c.msg.Method != mcp.MethodInitialize || !mcp.HasSessions(c.rec.ProtocolVersion) {
		return
	}
	sessionID := resp.Header.Get(mcp.HeaderSessionID)
	if sessionID == "" || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return
	}
	c.rec.SessionSHA256 = hashSessionID(sessionID)
	existing, created := p.opts.Sessions.Bind(c.route.Name, sessionID, session.Binding{
		Principal: c.id.Key(), Client: c.msg.Client, Credential: c.rec.Credential,
	})
	if !created && existing.Principal != c.id.Key() {
		p.log.Warn("upstream reissued a session id that is bound to another identity", "request_id", c.rec.RequestID, "upstream", c.route.Name)
	}
}

func (p *Proxy) filtersTools(c *call, resp *http.Response) bool {
	return c.msg.Method == mcp.MethodToolsList && resp.StatusCode == http.StatusOK && p.opts.Policy.RestrictsTools()
}

func (p *Proxy) keepTool(c *call) func(string) bool {
	return func(tool string) bool {
		return p.opts.Policy.CheckTool(c.id.Agent, c.id.User, c.route.Name, tool).Allowed
	}
}

func (p *Proxy) relayJSON(ctx context.Context, c *call, resp *http.Response) {
	limit := p.opts.MaxInspectBytes
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		if ctx.Err() != nil {
			c.rec.Outcome = audit.OutcomeCancelled
			return
		}
		p.upstreamFailed(c, "reading the upstream response failed")
		return
	}
	oversized := len(body) > limit

	if p.filtersTools(c, resp) {
		// Failing closed: a tool list that cannot be inspected is not shown.
		if oversized {
			p.upstreamFailed(c, "tools/list response exceeds the inspection limit")
			return
		}
		filtered, hidden, err := mcp.FilterTools(body, p.keepTool(c))
		if err != nil {
			p.upstreamFailed(c, "tools/list response could not be filtered")
			return
		}
		body, c.rec.ToolsHidden = filtered, hidden
	}

	if !oversized {
		c.out.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	c.out.WriteHeader(resp.StatusCode)
	if _, err := c.out.Write(body); err != nil {
		c.rec.Outcome = audit.OutcomeCancelled
		return
	}
	if oversized {
		if _, err := io.Copy(c.out, resp.Body); err != nil {
			c.rec.Outcome = cancelledOr(ctx, audit.OutcomeUpstreamError)
			return
		}
		c.rec.Outcome = statusOutcome(c, resp.StatusCode)
		c.rec.Detail = "response larger than the inspection limit; outcome not read"
		return
	}
	if reply, ok := mcp.ReadReply(body); ok {
		p.recordReply(c, reply)
		return
	}
	c.rec.Outcome = statusOutcome(c, resp.StatusCode)
}

func (p *Proxy) relayOpaque(ctx context.Context, c *call, resp *http.Response) {
	if p.filtersTools(c, resp) {
		p.upstreamFailed(c, "tools/list response has a form that cannot be filtered")
		return
	}
	c.out.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(c.out, resp.Body); err != nil {
		c.rec.Outcome = cancelledOr(ctx, audit.OutcomeUpstreamError)
		return
	}
	c.rec.Outcome = statusOutcome(c, resp.StatusCode)
}

// relaySSE forwards a stream chunk by chunk, flushing after each one, and
// reads the events on the side to learn the outcome. Nothing is held back,
// with one exception: when the stream answers a tools/list that policy must
// filter, events are forwarded whole so the final one can be rewritten.
func (p *Proxy) relaySSE(ctx context.Context, c *call, resp *http.Response) {
	c.rec.Streamed = true
	filtering := p.filtersTools(c, resp)
	limit := p.opts.MaxInspectBytes

	if c.out.Header().Get("X-Accel-Buffering") == "" {
		c.out.Header().Set("X-Accel-Buffering", "no")
	}
	flusher := http.NewResponseController(c.out)
	c.out.WriteHeader(resp.StatusCode)
	_ = flusher.Flush()

	parser := mcp.NewSSEParser(filtering, limit)
	var reply *mcp.Reply
	write := func(b []byte) bool {
		if _, err := c.out.Write(b); err != nil {
			return false
		}
		return flusher.Flush() == nil
	}
	outcome := func(fallback string) string {
		if reply != nil {
			return c.rec.Outcome
		}
		return fallback
	}

	chunk := make([]byte, 32<<10)
	for {
		n, readErr := resp.Body.Read(chunk)
		if n > 0 {
			if !filtering && !write(chunk[:n]) {
				c.rec.Outcome = outcome(audit.OutcomeCancelled)
				return
			}
			for _, ev := range parser.Feed(chunk[:n]) {
				if filtering {
					raw, ok := p.filterEvent(c, ev)
					if !ok {
						c.rec.Outcome = audit.OutcomeUpstreamError
						c.rec.Detail = "tools/list stream could not be filtered; stream closed"
						return
					}
					if !write(raw) {
						c.rec.Outcome = outcome(audit.OutcomeCancelled)
						return
					}
				}
				if ev.Oversized || reply != nil {
					continue
				}
				if r, ok := mcp.ReadReply(ev.Data); ok {
					reply = &r
					p.recordReply(c, r)
				}
			}
			if filtering && parser.Pending() > limit {
				c.rec.Outcome = audit.OutcomeUpstreamError
				c.rec.Detail = "tools/list event exceeds the inspection limit; stream closed"
				return
			}
		}
		if readErr == nil {
			continue
		}
		switch {
		case reply != nil:
		case errors.Is(readErr, io.EOF) && c.msg.Kind == mcp.KindRequest:
			c.rec.Outcome = audit.OutcomeIncomplete
		case errors.Is(readErr, io.EOF):
			c.rec.Outcome = statusOutcome(c, resp.StatusCode)
		default:
			c.rec.Outcome = cancelledOr(ctx, audit.OutcomeUpstreamError)
		}
		return
	}
}

// filterEvent returns the bytes to forward for one event of a filtered
// tools/list stream. Events other than the response pass through unchanged.
func (p *Proxy) filterEvent(c *call, ev mcp.SSEEvent) ([]byte, bool) {
	if ev.Oversized {
		return nil, false
	}
	if _, isReply := mcp.ReadReply(ev.Data); !isReply {
		return ev.Raw, true
	}
	filtered, hidden, err := mcp.FilterTools(ev.Data, p.keepTool(c))
	if err != nil {
		return nil, false
	}
	if hidden == 0 {
		return ev.Raw, true
	}
	c.rec.ToolsHidden = hidden

	var out bytes.Buffer
	for _, line := range bytes.FieldsFunc(ev.Raw, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if bytes.Equal(line, []byte("data")) || bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	out.WriteString("data: ")
	out.Write(filtered)
	out.WriteString("\n\n")
	return out.Bytes(), true
}

func (p *Proxy) recordReply(c *call, reply mcp.Reply) {
	switch {
	case reply.ErrorCode != nil:
		c.rec.Outcome = audit.OutcomeRPCError
		c.rec.RPCErrorCode = reply.ErrorCode
	case reply.InputRequired:
		c.rec.Outcome = audit.OutcomeInputRequired
	case reply.ToolError:
		c.rec.Outcome = audit.OutcomeToolError
	default:
		c.rec.Outcome = audit.OutcomeOK
	}
}

// statusOutcome classifies a response that carried no JSON-RPC reply to the
// request.
func statusOutcome(c *call, status int) string {
	switch {
	case status >= 200 && status <= 299 && c.msg.Kind != mcp.KindRequest:
		return audit.OutcomeAccepted
	case status >= 200 && status <= 299:
		return audit.OutcomeUnknown
	default:
		return audit.OutcomeUpstreamError
	}
}

func cancelledOr(ctx context.Context, otherwise string) string {
	if ctx.Err() != nil {
		return audit.OutcomeCancelled
	}
	return otherwise
}
