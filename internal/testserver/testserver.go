// Package testserver is a small fake MCP server over Streamable HTTP. It
// backs the proxy's tests and the demo in examples/. It implements just
// enough of the protocol to exercise a proxy: server/discover, tools/list
// and tools/call, answered as JSON or as an SSE stream, for the stateless
// revision 2026-07-28 and for the session-based revisions before it.
//
// It is not a reference implementation of MCP. Result payloads are plausible
// rather than exhaustive.
package testserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/mcp"
)

// Tool names served by the fake.
const (
	ToolEcho      = "echo"
	ToolAdd       = "add"
	ToolCountdown = "countdown"
	ToolFail      = "fail"
	ToolWhoAmI    = "whoami"
	ToolDelete    = "delete_record"
)

var toolDescriptions = []struct{ name, description string }{
	{ToolEcho, "Returns the text it is given."},
	{ToolAdd, "Adds two numbers."},
	{ToolCountdown, "Counts down, streaming one progress notification per step."},
	{ToolFail, "Always reports a tool error."},
	{ToolWhoAmI, "Reports the caller identity asserted by the proxy."},
	{ToolDelete, "Pretends to delete a record."},
}

// Captured is one request as the server received it.
type Captured struct {
	Header http.Header
	Body   []byte
}

// Options configures a Server.
type Options struct {
	// RequireBearer, when set, is the credential the server expects.
	RequireBearer string
	// Verifier, when set, checks the proxy's identity assertion; whoami then
	// reports the verified identity.
	Verifier       *identity.Verifier
	IdentityHeader string
	// StreamAll answers every request with an SSE stream.
	StreamAll bool
	// Step, when set, is received from before each SSE event after the
	// first, letting a test hold the stream open deterministically.
	Step <-chan struct{}
	// StepDelay is slept between SSE events when Step is nil.
	StepDelay time.Duration
}

// Server is the fake MCP server.
type Server struct {
	opts Options

	mu       sync.Mutex
	captured []Captured
	sessions map[string]struct{}
}

// New returns a Server.
func New(opts Options) *Server {
	if opts.IdentityHeader == "" {
		opts.IdentityHeader = "X-Mcpwho-Identity"
	}
	return &Server{opts: opts, sessions: map[string]struct{}{}}
}

// Requests returns every request received so far.
func (s *Server) Requests() []Captured {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Captured(nil), s.captured...)
}

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.captured = append(s.captured, Captured{Header: r.Header.Clone(), Body: body})
	s.mu.Unlock()

	if s.opts.RequireBearer != "" && r.Header.Get("Authorization") != "Bearer "+s.opts.RequireBearer {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, nil, mcp.CodeParseError, "invalid JSON")
		return
	}

	revision := r.Header.Get(mcp.HeaderProtocolVersion)
	if mcp.MirrorsHeaders(revision) {
		if r.Header.Get(mcp.HeaderMethod) != req.Method ||
			(req.Method == mcp.MethodToolsCall && r.Header.Get(mcp.HeaderName) != req.Params.Name) {
			writeError(w, http.StatusBadRequest, req.ID, mcp.CodeHeaderMismatch, "header does not match body")
			return
		}
	} else if !s.checkSession(w, r, req) {
		return
	}

	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	s.dispatch(w, r, req, revision)
}

// checkSession implements the session rules of the older revisions: every
// request after initialize must carry a session id the server issued.
func (s *Server) checkSession(w http.ResponseWriter, r *http.Request, req rpcRequest) bool {
	if req.Method == mcp.MethodInitialize {
		return true
	}
	sessionID := r.Header.Get(mcp.HeaderSessionID)
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, req.ID, mcp.CodeInvalidRequest, "Mcp-Session-Id header is required")
		return false
	}
	s.mu.Lock()
	_, known := s.sessions[sessionID]
	s.mu.Unlock()
	if !known {
		writeError(w, http.StatusNotFound, req.ID, mcp.CodeInvalidRequest, "session not found")
		return false
	}
	return true
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, req rpcRequest, revision string) {
	switch req.Method {
	case mcp.MethodInitialize:
		sessionID := newSessionID()
		s.mu.Lock()
		s.sessions[sessionID] = struct{}{}
		s.mu.Unlock()
		w.Header().Set(mcp.HeaderSessionID, sessionID)
		if revision == "" {
			revision = "2025-11-25"
		}
		s.reply(w, r, req, map[string]any{
			"protocolVersion": revision,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      serverInfo(),
		})
	case "server/discover":
		s.reply(w, r, req, map[string]any{
			"supportedVersions": []string{mcp.RevisionStateless, "2025-11-25", "2025-06-18"},
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"serverInfo":        serverInfo(),
		})
	case "ping":
		s.reply(w, r, req, map[string]any{})
	case mcp.MethodToolsList:
		tools := make([]map[string]any, 0, len(toolDescriptions))
		for _, t := range toolDescriptions {
			tools = append(tools, map[string]any{
				"name":        t.name,
				"description": t.description,
				"inputSchema": map[string]any{"type": "object"},
			})
		}
		s.reply(w, r, req, map[string]any{"tools": tools})
	case mcp.MethodToolsCall:
		s.callTool(w, r, req)
	default:
		writeError(w, http.StatusOK, req.ID, -32601, "method not found")
	}
}

func serverInfo() map[string]any {
	return map[string]any{"name": "fake-mcp", "version": "0.1.0"}
}

func (s *Server) callTool(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	args := req.Params.Arguments
	switch req.Params.Name {
	case ToolEcho:
		text, _ := args["text"].(string)
		s.reply(w, r, req, textResult(text, false))
	case ToolAdd:
		a, _ := args["a"].(float64)
		b, _ := args["b"].(float64)
		s.reply(w, r, req, textResult(fmt.Sprintf("%g", a+b), false))
	case ToolFail:
		s.reply(w, r, req, textResult("the tool failed on purpose", true))
	case ToolDelete:
		s.reply(w, r, req, textResult("deleted", false))
	case ToolWhoAmI:
		s.reply(w, r, req, textResult(s.whoAmI(r), false))
	case ToolCountdown:
		from, _ := args["from"].(float64)
		s.countdown(w, r, req, int(from))
	default:
		writeError(w, http.StatusOK, req.ID, -32602, "unknown tool: "+req.Params.Name)
	}
}

func (s *Server) whoAmI(r *http.Request) string {
	if s.opts.Verifier == nil {
		return "identity assertions are not verified by this server"
	}
	token := r.Header.Get(s.opts.IdentityHeader)
	if token == "" {
		return "no identity assertion received"
	}
	a, err := s.opts.Verifier.Verify(r.Context(), token)
	if err != nil {
		return "identity assertion rejected: " + err.Error()
	}
	out := fmt.Sprintf("verified: agent=%s user=%s issuer=%s", a.Identity.Agent, a.Identity.User, a.Identity.Issuer)
	if len(a.Identity.Actors) > 0 {
		out += " actors=" + strings.Join(a.Identity.Actors, ",")
	}
	return out
}

func textResult(text string, isError bool) map[string]any {
	result := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
	if isError {
		result["isError"] = true
	}
	return result
}

func (s *Server) reply(w http.ResponseWriter, r *http.Request, req rpcRequest, result any) {
	response := map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}
	if s.opts.StreamAll {
		stream := newStream(w)
		if !s.wait(r.Context()) {
			return
		}
		stream.send(response)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) countdown(w http.ResponseWriter, r *http.Request, req rpcRequest, from int) {
	if from < 1 {
		from = 3
	}
	stream := newStream(w)
	for i := from; i >= 1; i-- {
		if i != from && !s.wait(r.Context()) {
			return
		}
		stream.send(map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/progress",
			"params":  map[string]any{"progress": from - i + 1, "total": from, "message": fmt.Sprintf("%d", i)},
		})
	}
	if !s.wait(r.Context()) {
		return
	}
	stream.send(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": textResult("liftoff", false)})
}

// wait pauses between SSE events. It reports false when the client went
// away, which the protocol defines as cancellation.
func (s *Server) wait(ctx context.Context) bool {
	if s.opts.Step != nil {
		select {
		case <-s.opts.Step:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if s.opts.StepDelay <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-time.After(s.opts.StepDelay):
		return true
	case <-ctx.Done():
		return false
	}
}

type stream struct {
	w       http.ResponseWriter
	flusher *http.ResponseController
}

func newStream(w http.ResponseWriter) *stream {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	st := &stream{w: w, flusher: http.NewResponseController(w)}
	_ = st.flusher.Flush()
	return st
}

func (st *stream) send(message any) {
	data, err := json.Marshal(message)
	if err != nil {
		return
	}
	fmt.Fprintf(st.w, "event: message\ndata: %s\n\n", data)
	_ = st.flusher.Flush()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(mcp.ErrorBody(id, code, message, nil))
}

func newSessionID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic("testserver: system random source failed: " + err.Error())
	}
	return hex.EncodeToString(raw[:])
}
