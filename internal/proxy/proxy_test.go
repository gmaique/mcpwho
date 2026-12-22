package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/policy"
	"github.com/gmaique/mcpwho/internal/testserver"
)

func TestCallIsForwardedAndAttributed(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	token := h.tokenWith(tokenOptions{
		agent: "support-bot", user: "alice",
		act: map[string]any{"sub": "support-bot", "act": map[string]any{"sub": "planner"}},
	})
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"text":"s3cret-value","lang":"en"},` +
		`"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"Totally Trusted Client","version":"9"},` +
		`"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}}}`

	resp := h.send(request{token: token, revision: stateless, body: body})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := h.decode(resp); string(got.ID) != "7" || !strings.Contains(string(got.Result), "s3cret-value") {
		t.Fatalf("response = %+v", got)
	}

	rec := h.lastRecord()
	if rec.Agent != "support-bot" || rec.User != "alice" || rec.Issuer != testIssuer {
		t.Errorf("identity in record = %s / %s / %s", rec.Agent, rec.User, rec.Issuer)
	}
	if !slices.Equal(rec.Actors, []string{"support-bot", "planner"}) {
		t.Errorf("actors = %v", rec.Actors)
	}
	if rec.Method != "tools/call" || rec.Name != "echo" || rec.RPCID != "7" || rec.Upstream != "demo" {
		t.Errorf("call in record = %s %s id=%s upstream=%s", rec.Method, rec.Name, rec.RPCID, rec.Upstream)
	}
	if rec.Decision != audit.DecisionAllow || rec.Outcome != audit.OutcomeOK || rec.HTTPStatus != 200 {
		t.Errorf("decision/outcome/status = %s/%s/%d", rec.Decision, rec.Outcome, rec.HTTPStatus)
	}
	if !slices.Equal(rec.ArgKeys, []string{"lang", "text"}) || len(rec.ArgsSHA256) != 64 {
		t.Errorf("arg keys = %v, hash = %q", rec.ArgKeys, rec.ArgsSHA256)
	}
	if rec.Args != nil {
		t.Errorf("argument values were logged without opt-in: %s", rec.Args)
	}
	if rec.ClientDeclared == nil || rec.ClientDeclared.Name != "Totally Trusted Client" || rec.ClientDeclared.Verified || rec.ClientDeclared.Source != "request" {
		t.Errorf("client_declared = %+v, want the declared name marked unverified", rec.ClientDeclared)
	}
	if rec.TraceID != "0af7651916cd43dd8448eb211c80319c" {
		t.Errorf("trace id = %q", rec.TraceID)
	}
	if rec.ProtocolVersion != stateless || rec.TokenID == "" || rec.ResponseBytes == 0 || rec.DurationMS <= 0 || rec.TTFBMS <= 0 || rec.TTFBMS > rec.DurationMS {
		t.Errorf("record = %+v", rec)
	}
	if rec.RequestID == "" || rec.RequestID != resp.Header.Get(RequestIDHeader) {
		t.Errorf("request id %q is not the one returned to the client (%q)", rec.RequestID, resp.Header.Get(RequestIDHeader))
	}

	raw, err := json.Marshal(h.records())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "s3cret-value") {
		t.Error("an argument value reached the audit log")
	}
}

func TestArgumentValuesAreLoggedOnlyOnOptIn(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll, logArguments: true})
	h.send(request{token: h.token("a", "u"), revision: stateless, body: callBody(1, "echo", `{"text":"visible"}`)})
	if rec := h.lastRecord(); string(rec.Args) != `{"text":"visible"}` {
		t.Fatalf("args = %s", rec.Args)
	}
}

func TestClientTokenNeverReachesUpstream(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	token := h.token("support-bot", "alice")

	resp := h.send(request{
		token: token, revision: stateless, body: callBody(1, "echo", `{"text":"hi"}`),
		headers: map[string]string{
			"Cookie":          "session=abc",
			"X-Api-Key":       "client-key",
			identityHeaderKey: "forged.by.client",
			"Mcp-Session-Id":  "stale-session",
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	captured := h.upstream.Requests()
	if len(captured) != 1 {
		t.Fatalf("upstream saw %d requests, want 1", len(captured))
	}
	got := captured[0]
	if auth := got.Header.Get("Authorization"); auth != "Bearer "+upstreamToken {
		t.Errorf("upstream Authorization = %q, want the proxy's own credential", auth)
	}
	for name, values := range got.Header {
		for _, v := range values {
			if strings.Contains(v, token) {
				t.Errorf("the client's token was forwarded in %s", name)
			}
		}
	}
	if strings.Contains(string(got.Body), token) {
		t.Error("the client's token was forwarded in the body")
	}
	for _, name := range []string{"Cookie", "X-Api-Key"} {
		if got.Header.Get(name) != "" {
			t.Errorf("client header %s was forwarded", name)
		}
	}
	if got.Header.Get("Mcp-Session-Id") != "" {
		t.Error("Mcp-Session-Id was forwarded for a revision that has no sessions")
	}
	if got.Header.Get(mcp.HeaderMethod) != "tools/call" || got.Header.Get(mcp.HeaderName) != "echo" || got.Header.Get(mcp.HeaderProtocolVersion) != stateless {
		t.Errorf("protocol headers were not forwarded: %v", got.Header)
	}

	assertion := got.Header.Get(identityHeaderKey)
	if assertion == "forged.by.client" || len(got.Header.Values(identityHeaderKey)) != 1 {
		t.Fatalf("a client-supplied identity header reached the upstream: %v", got.Header.Values(identityHeaderKey))
	}
	verified, err := h.verifier().Verify(context.Background(), assertion)
	if err != nil {
		t.Fatalf("upstream cannot verify the proxy's assertion against the published JWKS: %v", err)
	}
	rec := h.lastRecord()
	if verified.Identity.Agent != "support-bot" || verified.Identity.User != "alice" || verified.Identity.Issuer != testIssuer {
		t.Errorf("asserted identity = %+v", verified.Identity)
	}
	if verified.Method != "tools/call" || verified.Name != "echo" || verified.ArgsSHA256 != rec.ArgsSHA256 || verified.RequestID != rec.RequestID {
		t.Errorf("assertion is not bound to the call: %+v", verified)
	}

	wrongAudience := h.verifier()
	wrongAudience.Audience = "other"
	if _, err := wrongAudience.Verify(context.Background(), assertion); err == nil {
		t.Error("an assertion minted for one upstream verified for another")
	}
}

func TestBodyIsForwardedUntouched(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	body := "{ \"jsonrpc\" : \"2.0\",\n  \"id\": 1, \"method\": \"tools/call\",\n \"params\": {\"name\": \"echo\", \"arguments\": {\"text\": \"a<b>&c\"}} }"
	h.send(request{token: h.token("a", "u"), revision: stateless, body: body})
	if got := string(h.upstream.Requests()[0].Body); got != body {
		t.Errorf("upstream body\n got %q\nwant %q", got, body)
	}
}

func TestAuthenticationFailures(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll, requiredScopes: []string{"mcp:call"}})
	metadata := h.baseURL + "/.well-known/oauth-protected-resource/mcp/demo"
	good := tokenOptions{agent: "a", user: "u", scope: "mcp:call other"}

	tests := []struct {
		name      string
		token     func() string
		url       string
		status    int
		challenge string
		reason    string
	}{
		{name: "valid", token: func() string { return h.tokenWith(good) }, status: 200},
		{
			name: "no token", token: func() string { return "" }, status: 401,
			challenge: `Bearer resource_metadata="` + metadata + `"`, reason: "missing_token",
		},
		{
			name: "expired",
			token: func() string {
				o := good
				o.expiresIn = -time.Minute
				return h.tokenWith(o)
			},
			status:    401,
			challenge: `Bearer error="invalid_token", error_description="the access token expired", resource_metadata="` + metadata + `"`,
			reason:    "expired",
		},
		{
			name: "issued for another route of the same proxy",
			token: func() string {
				o := good
				o.audience = h.baseURL + "/mcp/other"
				return h.tokenWith(o)
			},
			status:    401,
			challenge: `Bearer error="invalid_token", error_description="the access token was not issued for this resource", resource_metadata="` + metadata + `"`,
			reason:    "bad_audience",
		},
		{
			name:      "garbage",
			token:     func() string { return "abc" },
			status:    401,
			challenge: `Bearer error="invalid_token", error_description="the access token is malformed", resource_metadata="` + metadata + `"`,
			reason:    "malformed_token",
		},
		{
			name: "missing scope",
			token: func() string {
				o := good
				o.scope = "other"
				return h.tokenWith(o)
			},
			status:    403,
			challenge: `Bearer error="insufficient_scope", error_description="missing scope mcp:call", scope="mcp:call", resource_metadata="` + metadata + `"`,
			reason:    "insufficient_scope",
		},
		{
			name: "token in query string", token: func() string { return h.tokenWith(good) }, url: h.endpoint + "?access_token=abc",
			status:    400,
			challenge: `Bearer error="invalid_request", error_description="access tokens must not be sent in the query string", resource_metadata="` + metadata + `"`,
			reason:    "token_in_query",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(h.upstream.Requests())
			resp := h.send(request{token: tt.token(), revision: stateless, body: listBody, url: tt.url})
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != tt.challenge {
				t.Errorf("WWW-Authenticate\n got %s\nwant %s", got, tt.challenge)
			}
			if tt.status == 200 {
				return
			}
			if len(h.upstream.Requests()) != before {
				t.Error("an unauthenticated request reached the upstream")
			}
			if got := h.decode(resp); got.Error == nil {
				t.Error("rejection carries no JSON-RPC error body")
			}
			if !strings.Contains(scrapeMetrics(t, h), `mcpwho_auth_failures_total{reason="`+tt.reason+`"} 1`) {
				t.Errorf("auth failure metric for %s not incremented", tt.reason)
			}
		})
	}

	// Only the authenticated call is in the audit log.
	if records := h.records(); len(records) != 1 {
		t.Errorf("audit log has %d records, want 1", len(records))
	}
}

func scrapeMetrics(t *testing.T, h *harness) string {
	t.Helper()
	rec := &bodyRecorder{header: http.Header{}}
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	h.metrics.Handler().ServeHTTP(rec, req)
	return rec.body.String()
}

type bodyRecorder struct {
	header http.Header
	body   strings.Builder
}

func (r *bodyRecorder) Header() http.Header         { return r.header }
func (r *bodyRecorder) WriteHeader(int)             {}
func (r *bodyRecorder) Write(b []byte) (int, error) { return r.body.Write(b) }

func TestProtectedResourceMetadata(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll, requiredScopes: []string{"mcp:call"}})

	resp, err := h.server.Client().Get(h.baseURL + "/.well-known/oauth-protected-resource/mcp/demo")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("status = %d, content type = %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var meta auth.ResourceMetadata
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if meta.Resource != h.baseURL+"/mcp/demo" {
		t.Errorf("resource = %s", meta.Resource)
	}
	if !slices.Equal(meta.AuthorizationServers, []string{testIssuer}) || !slices.Equal(meta.ScopesSupported, []string{"mcp:call"}) ||
		!slices.Equal(meta.BearerMethodsSupported, []string{"header"}) {
		t.Errorf("metadata = %+v", meta)
	}

	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp/nope"} {
		resp, err := h.server.Client().Get(h.baseURL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: metadata must only exist for resources the proxy serves", path, resp.StatusCode)
		}
	}
}

func TestHeaderBodyMismatch(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: policy.Config{Rules: []policy.Rule{
		{Agents: []string{"*"}, Allow: []string{"echo"}},
	}}})
	token := h.token("a", "u")
	deleteCall := callBody(5, testserver.ToolDelete, "")

	tests := []struct {
		name    string
		headers map[string]string
	}{
		{name: "method header names a harmless method", headers: map[string]string{mcp.HeaderMethod: "tools/list"}},
		{name: "name header names an allowed tool", headers: map[string]string{mcp.HeaderName: "echo"}},
		{name: "method header missing", headers: map[string]string{mcp.HeaderMethod: ""}},
		{name: "name header missing", headers: map[string]string{mcp.HeaderName: ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(h.upstream.Requests())
			resp := h.send(request{token: token, revision: stateless, body: deleteCall, headers: tt.headers})
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			got := h.decode(resp)
			if got.Error == nil || got.Error.Code != mcp.CodeHeaderMismatch || string(got.ID) != "5" {
				t.Fatalf("response = %+v, want error %d for id 5", got, mcp.CodeHeaderMismatch)
			}
			if len(h.upstream.Requests()) != before {
				t.Error("a mismatched request reached the upstream")
			}
			rec := h.lastRecord()
			if rec.Outcome != audit.OutcomeInvalid || rec.Name != testserver.ToolDelete || rec.RPCErrorCode == nil || *rec.RPCErrorCode != mcp.CodeHeaderMismatch {
				t.Errorf("record = %+v, want the body's tool audited as invalid", rec)
			}
		})
	}

	// Under an older revision the headers mean nothing. Policy still reads
	// the body, so lying headers buy nothing.
	t.Run("old revision: headers are ignored and the body decides", func(t *testing.T) {
		init := h.send(request{token: token, revision: legacy, body: initializeBody})
		sessionID := init.Header.Get(mcp.HeaderSessionID)
		resp := h.send(request{
			token: token, revision: legacy, body: deleteCall,
			headers: map[string]string{mcp.HeaderMethod: "tools/list", mcp.HeaderName: "echo", mcp.HeaderSessionID: sessionID},
		})
		got := h.decode(resp)
		if got.Error == nil || got.Error.Code != mcp.CodePolicyDenied {
			t.Fatalf("response = %+v, want a policy denial of the tool named in the body", got)
		}
	})

	t.Run("malformed version header", func(t *testing.T) {
		resp := h.send(request{token: token, body: listBody, headers: map[string]string{mcp.HeaderProtocolVersion: "latest"}})
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
	})
}

func TestMalformedBodies(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll, maxRequestBytes: 512})
	token := h.token("a", "u")
	tests := []struct {
		name   string
		body   string
		status int
		code   int
	}{
		{"not json", `{"jsonrpc":`, 400, mcp.CodeParseError},
		{"batch", `[` + listBody + `]`, 400, mcp.CodeInvalidRequest},
		{"duplicate tool name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"delete_record"}}`, 400, mcp.CodeInvalidRequest},
		{"too large", callBody(1, "echo", `{"text":"`+strings.Repeat("x", 600)+`"}`), 413, mcp.CodeInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := h.send(request{token: token, revision: legacy, body: tt.body})
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			if got := h.decode(resp); got.Error == nil || got.Error.Code != tt.code {
				t.Fatalf("response = %+v, want code %d", got, tt.code)
			}
			if rec := h.lastRecord(); rec.Outcome != audit.OutcomeInvalid || rec.Agent != "a" {
				t.Errorf("record = %+v", rec)
			}
		})
	}
	if n := len(h.upstream.Requests()); n != 0 {
		t.Errorf("%d malformed requests reached the upstream", n)
	}
}

func TestOnlyPostIsAccepted(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		req, _ := http.NewRequest(method, h.endpoint, nil)
		req.Header.Set("Authorization", "Bearer "+h.token("a", "u"))
		resp, err := h.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
			t.Errorf("%s: status = %d, Allow = %q", method, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	resp, err := h.server.Client().Post(h.baseURL+"/elsewhere", "application/json", strings.NewReader(listBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unrouted path: status = %d, want 404", resp.StatusCode)
	}
}

var demoPolicy = policy.Config{Rules: []policy.Rule{
	{Agents: []string{"support-bot"}, Allow: []string{"echo", "add"}},
	{Agents: []string{"ide-agent"}, Users: []string{"bob"}, Allow: []string{"*"}, Deny: []string{"delete_*"}},
}}

func TestPolicyAllowAndDeny(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: demoPolicy})
	tests := []struct {
		name        string
		agent, user string
		tool        string
		reason      string
	}{
		{name: "allowed tool", agent: "support-bot", user: "alice", tool: "echo"},
		{name: "tool outside the allow list", agent: "support-bot", user: "alice", tool: "whoami", reason: policy.ReasonToolNotAllowed},
		{name: "wildcard allow", agent: "ide-agent", user: "bob", tool: "whoami"},
		{name: "explicit deny beats wildcard allow", agent: "ide-agent", user: "bob", tool: "delete_record", reason: policy.ReasonToolDenied},
		{name: "rule restricted to another user", agent: "ide-agent", user: "alice", tool: "echo", reason: policy.ReasonToolNotAllowed},
		{name: "unknown agent", agent: "stranger", user: "alice", tool: "echo", reason: policy.ReasonToolNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(h.upstream.Requests())
			resp := h.send(request{token: h.token(tt.agent, tt.user), revision: stateless, body: callBody(9, tt.tool, `{"text":"x"}`)})
			got := h.decode(resp)
			rec := h.lastRecord()
			forwarded := len(h.upstream.Requests()) - before

			if tt.reason == "" {
				if got.Error != nil || forwarded != 1 || rec.Decision != audit.DecisionAllow {
					t.Fatalf("allowed call: response = %+v, forwarded = %d, record = %+v", got, forwarded, rec)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d: a policy denial is a JSON-RPC error, not an HTTP auth failure", resp.StatusCode)
			}
			if got.Error == nil || got.Error.Code != mcp.CodePolicyDenied || string(got.ID) != "9" {
				t.Fatalf("response = %+v, want JSON-RPC error %d echoing id 9", got, mcp.CodePolicyDenied)
			}
			if got.Error.Data["reason"] != tt.reason || got.Error.Data["request_id"] != rec.RequestID {
				t.Errorf("error data = %v", got.Error.Data)
			}
			if forwarded != 0 {
				t.Error("a denied call reached the upstream")
			}
			if rec.Decision != audit.DecisionDeny || rec.DenyReason != tt.reason || rec.Outcome != audit.OutcomeDenied ||
				rec.Name != tt.tool || rec.Agent != tt.agent || rec.User != tt.user {
				t.Errorf("record = %+v", rec)
			}
		})
	}
	if !strings.Contains(scrapeMetrics(t, h), `mcpwho_denials_total{reason="tool_denied",upstream="demo"} 1`) {
		t.Error("denial metric missing")
	}
}

func TestRateLimiting(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: policy.Config{
		DefaultAllow: true,
		PerAgentTool: &policy.Limit{Rate: 1, Per: time.Second, Burst: 2},
		PerUser:      &policy.Limit{Rate: 1, Per: time.Second, Burst: 5},
	}})
	token := h.token("support-bot", "alice")
	call := func(tool string) *http.Response {
		return h.send(request{token: token, revision: stateless, body: callBody(3, tool, `{"text":"x"}`)})
	}

	for i := range 2 {
		if resp := call("echo"); resp.StatusCode != 200 {
			t.Fatalf("call %d inside the burst: status %d", i+1, resp.StatusCode)
		}
	}
	resp := call("echo")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") != "1" {
		t.Errorf("Retry-After = %q, want 1", resp.Header.Get("Retry-After"))
	}
	got := h.decode(resp)
	if got.Error == nil || got.Error.Code != mcp.CodeRateLimited || got.Error.Data["reason"] != policy.ReasonRateAgentTool || string(got.ID) != "3" {
		t.Fatalf("response = %+v", got)
	}
	rec := h.lastRecord()
	if rec.Decision != audit.DecisionDeny || rec.DenyReason != policy.ReasonRateAgentTool || rec.Outcome != audit.OutcomeRateLimited || rec.HTTPStatus != 429 {
		t.Errorf("record = %+v", rec)
	}
	if n := len(h.upstream.Requests()); n != 2 {
		t.Errorf("upstream saw %d calls, want 2", n)
	}

	if resp := call("add"); resp.StatusCode != 200 {
		t.Errorf("another tool shares no bucket with echo: status %d", resp.StatusCode)
	}

	// Four requests went through the per-user bucket of five (the refused
	// one counted too); the fifth passes and the sixth trips it, whichever
	// agent carries it.
	other := h.token("ide-agent", "alice")
	if resp := h.send(request{token: other, revision: stateless, body: listBody}); resp.StatusCode != 200 {
		t.Fatalf("fifth request for alice: status %d", resp.StatusCode)
	}
	resp = h.send(request{token: other, revision: stateless, body: listBody})
	if got := h.decode(resp); resp.StatusCode != 429 || got.Error.Data["reason"] != policy.ReasonRateUser {
		t.Fatalf("sixth request for alice: status %d, %+v", resp.StatusCode, got)
	}

	h.clock.Advance(time.Second)
	if resp := call("echo"); resp.StatusCode != 200 {
		t.Errorf("after the buckets refilled: status %d", resp.StatusCode)
	}
}

func toolNames(t *testing.T, result json.RawMessage) []string {
	t.Helper()
	var decoded struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(result, &decoded); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(decoded.Tools))
	for _, tool := range decoded.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestToolsListIsFilteredJSON(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: demoPolicy})

	resp := h.send(request{token: h.token("support-bot", "alice"), revision: stateless, body: listBody})
	if got := toolNames(t, h.decode(resp).Result); !slices.Equal(got, []string{"echo", "add"}) {
		t.Errorf("support-bot sees %v, want [echo add]", got)
	}
	if rec := h.lastRecord(); rec.ToolsHidden != 4 || rec.Outcome != audit.OutcomeOK {
		t.Errorf("record = %+v, want 4 tools hidden", rec)
	}

	resp = h.send(request{token: h.token("ide-agent", "bob"), revision: stateless, body: listBody})
	got := toolNames(t, h.decode(resp).Result)
	if slices.Contains(got, "delete_record") || len(got) != 5 {
		t.Errorf("ide-agent sees %v, want everything except delete_record", got)
	}

	resp = h.send(request{token: h.token("stranger", "alice"), revision: stateless, body: listBody})
	if got := toolNames(t, h.decode(resp).Result); len(got) != 0 {
		t.Errorf("an agent with no rule sees %v, want nothing", got)
	}
}

func TestToolsListIsFilteredSSE(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: demoPolicy, upstream: testserver.Options{StreamAll: true}})
	resp := h.send(request{token: h.token("support-bot", "alice"), revision: stateless, body: listBody})
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type = %s", ct)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "delete_record") || strings.Contains(string(raw), "whoami") {
		t.Fatalf("hidden tools leaked through the stream:\n%s", raw)
	}
	events := readEvents(t, strings.NewReader(string(raw)))
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1:\n%s", len(events), raw)
	}
	if !strings.HasPrefix(string(raw), "event: message\n") {
		t.Errorf("the event's other fields were not preserved:\n%s", raw)
	}
	var reply rpcResponse
	if err := json.Unmarshal([]byte(events[0]), &reply); err != nil {
		t.Fatal(err)
	}
	if got := toolNames(t, reply.Result); !slices.Equal(got, []string{"echo", "add"}) {
		t.Errorf("tools = %v", got)
	}
	if rec := h.lastRecord(); rec.ToolsHidden != 4 || !rec.Streamed || rec.Outcome != audit.OutcomeOK {
		t.Errorf("record = %+v", rec)
	}
}

// The filter must not depend on the upstream echoing the request id byte
// for byte. A server that answers id 1.0 with id 1, or with the wrong id,
// would otherwise get its whole tool list through.
func TestToolsListFilterDoesNotDependOnTheResponseID(t *testing.T) {
	const tools = `"result":{"tools":[{"name":"echo"},{"name":"delete_record"},{"name":"whoami"}]}`
	for name, sse := range map[string]bool{"JSON": false, "SSE": true} {
		for _, responseID := range []string{`1`, `"1"`, `999`, `null`} {
			t.Run(name+" id "+responseID, func(t *testing.T) {
				h := newHarness(t, harnessOptions{policy: demoPolicy, upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					reply := `{"jsonrpc":"2.0","id":` + responseID + `,` + tools + `}`
					if sse {
						w.Header().Set("Content-Type", "text/event-stream")
						io.WriteString(w, "data: "+reply+"\n\n")
						return
					}
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, reply)
				})})
				resp := h.send(request{
					token: h.token("support-bot", "alice"), revision: stateless,
					body: `{"jsonrpc":"2.0","id":1.0,"method":"tools/list"}`,
				})
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(body), "delete_record") || strings.Contains(string(body), "whoami") {
					t.Fatalf("hidden tools leaked: %s", body)
				}
				if !strings.Contains(string(body), `"echo"`) {
					t.Fatalf("the permitted tool is missing: %s", body)
				}
				if rec := h.lastRecord(); rec.ToolsHidden != 2 || rec.Outcome != audit.OutcomeOK {
					t.Errorf("record = %+v", rec)
				}
			})
		}
	}
}

// Nor may the outcome: a client must not be able to pick an id that makes
// an error land in the log as something vaguer.
func TestOutcomeDoesNotDependOnTheResponseID(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll, upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[]}}`)
	})})
	h.send(request{token: h.token("a", "u"), revision: stateless, body: `{"jsonrpc":"2.0","id":1.0,"method":"tools/call","params":{"name":"fail"}}`})
	if rec := h.lastRecord(); rec.Outcome != audit.OutcomeToolError {
		t.Errorf("outcome = %s, want tool_error", rec.Outcome)
	}
}

func TestToolsListFailsClosedWhenItCannotBeInspected(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: demoPolicy, maxInspectBytes: 64})
	resp := h.send(request{token: h.token("support-bot", "alice"), revision: stateless, body: listBody})
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "delete_record") {
		t.Fatal("an unfilterable tool list was shown")
	}
	if rec := h.lastRecord(); rec.Outcome != audit.OutcomeUpstreamError {
		t.Errorf("record = %+v", rec)
	}
}

func TestToolsListIsUntouchedWithoutRestrictions(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: listBody})
	if got := toolNames(t, h.decode(resp).Result); len(got) != 6 {
		t.Errorf("tools = %v, want all six", got)
	}
}

// readEvents returns the data payload of each complete event in a stream.
func readEvents(t *testing.T, r io.Reader) []string {
	t.Helper()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	parser := mcp.NewSSEParser(false, 1<<20)
	var out []string
	for _, ev := range parser.Feed(raw) {
		out = append(out, string(ev.Data))
	}
	return out
}

// readEvent reads one event from a live stream.
func readEvent(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	var data []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended while waiting for an event: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return strings.Join(data, "\n")
		}
		if value, ok := strings.CutPrefix(line, "data: "); ok {
			data = append(data, value)
		}
	}
}

func TestSSEIsStreamedNotBuffered(t *testing.T) {
	step := make(chan struct{})
	h := newHarness(t, harnessOptions{policy: allowAll, upstream: testserver.Options{Step: step}})

	resp := h.send(request{token: h.token("support-bot", "alice"), revision: stateless, body: callBody(4, testserver.ToolCountdown, `{"from":3}`)})
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status = %d, content type = %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Error("X-Accel-Buffering: no is missing")
	}
	if resp.Header.Get("Content-Length") != "" {
		t.Error("a stream must not carry a Content-Length")
	}
	stream := bufio.NewReader(resp.Body)

	// The upstream has sent one event and is now blocked until the test
	// releases it. Reading that event here proves the proxy forwarded it
	// while the upstream response was still open.
	first := readEvent(t, stream)
	if !strings.Contains(first, `"notifications/progress"`) || !strings.Contains(first, `"progress":1`) {
		t.Fatalf("first event = %s", first)
	}
	if n := len(h.recordsWritten()); n != 0 {
		t.Fatalf("the call was audited (%d records) before its stream finished", n)
	}

	step <- struct{}{}
	if second := readEvent(t, stream); !strings.Contains(second, `"progress":2`) {
		t.Fatalf("second event = %s", second)
	}
	step <- struct{}{}
	if third := readEvent(t, stream); !strings.Contains(third, `"progress":3`) {
		t.Fatalf("third event = %s", third)
	}
	step <- struct{}{}
	final := readEvent(t, stream)
	var reply rpcResponse
	if err := json.Unmarshal([]byte(final), &reply); err != nil || string(reply.ID) != "4" || !strings.Contains(string(reply.Result), "liftoff") {
		t.Fatalf("final event = %s (%v)", final, err)
	}
	if _, err := stream.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("stream did not end after the response: %v", err)
	}

	rec := h.lastRecord()
	if rec.Outcome != audit.OutcomeOK || !rec.Streamed || rec.Name != testserver.ToolCountdown {
		t.Errorf("record = %+v", rec)
	}
	if rec.TTFBMS >= rec.DurationMS {
		t.Errorf("ttfb %.3fms is not before the end of the stream %.3fms", rec.TTFBMS, rec.DurationMS)
	}
}

func TestClosingTheStreamCancelsTheUpstreamCall(t *testing.T) {
	step := make(chan struct{})
	upstreamDone := make(chan struct{})
	fake := testserver.New(testserver.Options{Step: step, RequireBearer: upstreamToken})
	h := newHarness(t, harnessOptions{
		policy: allowAll,
		upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fake.ServeHTTP(w, r)
			close(upstreamDone)
		}),
	})

	ctx, cancel := context.WithCancel(context.Background())
	resp := h.send(request{ctx: ctx, token: h.token("support-bot", "alice"), revision: stateless, body: callBody(4, testserver.ToolCountdown, `{"from":3}`)})
	readEvent(t, bufio.NewReader(resp.Body))
	cancel()

	select {
	case <-upstreamDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the upstream call was not cancelled when the client closed the stream")
	}
	rec := h.lastRecord()
	if rec.Outcome != audit.OutcomeCancelled || rec.Name != testserver.ToolCountdown {
		t.Errorf("record = %+v, want outcome cancelled", rec)
	}
}

func TestOutcomes(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	token := h.token("a", "u")
	tests := []struct {
		name    string
		body    string
		status  int
		outcome string
		code    *int
	}{
		{name: "ok", body: callBody(1, "add", `{"a":2,"b":3}`), status: 200, outcome: audit.OutcomeOK},
		{name: "tool reports isError", body: callBody(1, "fail", ""), status: 200, outcome: audit.OutcomeToolError},
		{name: "JSON-RPC error from upstream", body: callBody(1, "no_such_tool", ""), status: 200, outcome: audit.OutcomeRPCError, code: intPtr(-32602)},
		{name: "unknown method", body: `{"jsonrpc":"2.0","id":1,"method":"made/up"}`, status: 200, outcome: audit.OutcomeRPCError, code: intPtr(-32601)},
		{name: "notification", body: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`, status: 202, outcome: audit.OutcomeAccepted},
		{name: "discover", body: `{"jsonrpc":"2.0","id":"d","method":"server/discover"}`, status: 200, outcome: audit.OutcomeOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := h.send(request{token: token, revision: stateless, body: tt.body})
			io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			rec := h.lastRecord()
			if rec.Outcome != tt.outcome {
				t.Errorf("outcome = %s, want %s", rec.Outcome, tt.outcome)
			}
			if (rec.RPCErrorCode == nil) != (tt.code == nil) || (tt.code != nil && *rec.RPCErrorCode != *tt.code) {
				t.Errorf("rpc_error_code = %v, want %v", rec.RPCErrorCode, tt.code)
			}
		})
	}
	metricsText := scrapeMetrics(t, h)
	for _, want := range []string{
		`mcpwho_calls_total{agent="a",method="tools/call",outcome="tool_error",tool="fail",upstream="demo"} 1`,
		`mcpwho_calls_total{agent="a",method="other",outcome="rpc_error",tool="",upstream="demo"} 1`,
		`mcpwho_in_flight_requests{upstream="demo"} 0`,
		`mcpwho_audit_records_total 6`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(metricsText, `user="`) {
		t.Error("a user label appeared in the metrics")
	}
}

func intPtr(v int) *int { return &v }

func TestUpstreamFailures(t *testing.T) {
	t.Run("upstream rejects the proxy credential", func(t *testing.T) {
		h := newHarness(t, harnessOptions{
			policy: allowAll,
			upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="upstream"`)
				w.Header().Set("Set-Cookie", "leak=1")
				http.Error(w, "nope", http.StatusUnauthorized)
			}),
		})
		resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: callBody(2, "echo", "")})
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502: an upstream 401 is not the client's 401", resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") != "" || resp.Header.Get("Set-Cookie") != "" {
			t.Errorf("upstream headers leaked: %v", resp.Header)
		}
		if got := h.decode(resp); got.Error == nil || got.Error.Code != mcp.CodeUpstreamFailure || string(got.ID) != "2" {
			t.Errorf("response = %+v", got)
		}
		if rec := h.lastRecord(); rec.Outcome != audit.OutcomeUpstreamError || !strings.Contains(rec.Detail, "401") {
			t.Errorf("record = %+v", rec)
		}
	})

	t.Run("upstream closes the connection", func(t *testing.T) {
		h := newHarness(t, harnessOptions{
			policy: allowAll,
			upstreamHandler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			}),
		})
		resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: callBody(2, "echo", "")})
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", resp.StatusCode)
		}
		if rec := h.lastRecord(); rec.Outcome != audit.OutcomeUpstreamError {
			t.Errorf("record = %+v", rec)
		}
	})

	t.Run("stream ends without a response", func(t *testing.T) {
		h := newHarness(t, harnessOptions{
			policy: allowAll,
			upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
			}),
		})
		resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: callBody(2, "echo", "")})
		io.Copy(io.Discard, resp.Body)
		if rec := h.lastRecord(); rec.Outcome != audit.OutcomeIncomplete {
			t.Errorf("outcome = %s, want incomplete", rec.Outcome)
		}
	})

	t.Run("large response is relayed whole though not inspected", func(t *testing.T) {
		h := newHarness(t, harnessOptions{policy: allowAll, maxInspectBytes: 128})
		text := strings.Repeat("y", 4000)
		resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: callBody(2, "echo", `{"text":"`+text+`"}`)})
		got := h.decode(resp)
		if !strings.Contains(string(got.Result), text) {
			t.Fatal("the response was truncated")
		}
		if rec := h.lastRecord(); rec.Outcome != audit.OutcomeUnknown || rec.ResponseBytes < 4000 {
			t.Errorf("record = %+v", rec)
		}
	})
}

const initializeBody = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"legacy-ide","version":"3.1"}}}`

func TestSessionBindingForOldRevisions(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	alice := h.token("ide-agent", "alice")
	mallory := h.token("ide-agent", "mallory")
	otherAgent := h.token("other-agent", "alice")

	resp := h.send(request{token: alice, revision: legacy, body: initializeBody})
	if resp.StatusCode != 200 {
		t.Fatalf("initialize: status %d", resp.StatusCode)
	}
	sessionID := resp.Header.Get(mcp.HeaderSessionID)
	if sessionID == "" {
		t.Fatal("the upstream's Mcp-Session-Id was not relayed")
	}
	initRecord := h.lastRecord()
	if initRecord.Method != "initialize" || initRecord.ClientDeclared == nil || initRecord.ClientDeclared.Name != "legacy-ide" || initRecord.SessionSHA256 == "" {
		t.Errorf("initialize record = %+v", initRecord)
	}
	if strings.Contains(initRecord.SessionSHA256, sessionID) {
		t.Error("the raw session id was written to the audit log")
	}

	withSession := map[string]string{mcp.HeaderSessionID: sessionID}
	call := callBody(1, "echo", `{"text":"hi"}`)

	t.Run("owner uses the session", func(t *testing.T) {
		resp := h.send(request{token: alice, revision: legacy, body: call, headers: withSession})
		if resp.StatusCode != 200 {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		captured := h.upstream.Requests()
		if got := captured[len(captured)-1].Header.Get(mcp.HeaderSessionID); got != sessionID {
			t.Errorf("session id forwarded upstream = %q", got)
		}
		rec := h.lastRecord()
		if rec.SessionSHA256 != initRecord.SessionSHA256 {
			t.Error("records of one session do not share a session hash")
		}
		if rec.ClientDeclared == nil || rec.ClientDeclared.Name != "legacy-ide" || rec.ClientDeclared.Source != "session" || rec.ClientDeclared.Verified {
			t.Errorf("client_declared = %+v, want the name remembered from initialize", rec.ClientDeclared)
		}
	})

	for name, token := range map[string]string{"another user": mallory, "another agent for the same user": otherAgent} {
		t.Run(name+" presents the session id", func(t *testing.T) {
			before := len(h.upstream.Requests())
			resp := h.send(request{token: token, revision: legacy, body: call, headers: withSession})
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", resp.StatusCode)
			}
			if got := h.decode(resp); got.Error == nil || got.Error.Code != mcp.CodeSessionNotFound {
				t.Errorf("response = %+v", got)
			}
			if len(h.upstream.Requests()) != before {
				t.Fatal("a request riding someone else's session reached the upstream")
			}
			rec := h.lastRecord()
			if rec.Decision != audit.DecisionDeny || rec.DenyReason != ReasonSessionMismatch {
				t.Errorf("record = %+v", rec)
			}
		})
	}

	t.Run("unknown session id", func(t *testing.T) {
		resp := h.send(request{token: alice, revision: legacy, body: call, headers: map[string]string{mcp.HeaderSessionID: "made-up"}})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", resp.StatusCode)
		}
		if rec := h.lastRecord(); rec.DenyReason != ReasonSessionUnknown {
			t.Errorf("record = %+v", rec)
		}
	})

	t.Run("no version header is treated as an old revision", func(t *testing.T) {
		resp := h.send(request{token: mallory, body: call, headers: withSession})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d: dropping the version header must not bypass session binding", resp.StatusCode)
		}
	})

	t.Run("stateless revision ignores the session id", func(t *testing.T) {
		resp := h.send(request{token: mallory, revision: stateless, body: call, headers: withSession})
		if resp.StatusCode != 200 {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		captured := h.upstream.Requests()
		if got := captured[len(captured)-1].Header.Get(mcp.HeaderSessionID); got != "" {
			t.Errorf("session id %q was forwarded under the stateless revision", got)
		}
	})
}

func TestUnknownSessionsCanBeBoundOnFirstUse(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll, bindUnknown: true, upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	})})
	headers := map[string]string{mcp.HeaderSessionID: "survived-a-restart"}
	call := callBody(1, "echo", "")
	if resp := h.send(request{token: h.token("a", "alice"), revision: legacy, body: call, headers: headers}); resp.StatusCode != 200 {
		t.Fatalf("first identity: status %d", resp.StatusCode)
	}
	if resp := h.send(request{token: h.token("a", "mallory"), revision: legacy, body: call, headers: headers}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second identity: status %d, want 404", resp.StatusCode)
	}
}

type failingAudit struct {
	inner Appender
	fail  atomic.Bool
}

func (f *failingAudit) Append(rec *audit.Record) error {
	if f.fail.Load() {
		return errors.New("disk full")
	}
	return f.inner.Append(rec)
}

func TestCallsAreRefusedWhileTheAuditLogIsDown(t *testing.T) {
	sink := &failingAudit{}
	h := newHarness(t, harnessOptions{policy: allowAll, audit: sink, refuseOnAudit: true})
	sink.inner = h.writer
	token := h.token("a", "u")
	call := func() *http.Response {
		return h.send(request{token: token, revision: stateless, body: callBody(1, "echo", "")})
	}

	if resp := call(); resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	sink.fail.Store(true)
	// This call is served: the failure is only discovered when its record
	// cannot be written.
	if resp := call(); resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	h.proxy.Wait()
	forwarded := len(h.upstream.Requests())

	resp := call()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 while records cannot be written", resp.StatusCode)
	}
	h.proxy.Wait()
	if len(h.upstream.Requests()) != forwarded {
		t.Fatal("a call was forwarded while the audit log was down")
	}

	sink.fail.Store(false)
	// The refusal's own record is the probe: once it is written, calls flow.
	if resp := call(); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want one more refusal whose record probes the log", resp.StatusCode)
	}
	h.proxy.Wait()
	if resp := call(); resp.StatusCode != 200 {
		t.Fatalf("status = %d after the audit log recovered", resp.StatusCode)
	}
	if !strings.Contains(scrapeMetrics(t, h), "mcpwho_audit_write_errors_total 2") {
		t.Error("audit write errors were not counted")
	}
}

func TestIdentityJWKSEndpoint(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	resp, err := h.server.Client().Get(h.baseURL + JWKSPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 1 || set.Keys[0]["kty"] != "EC" || set.Keys[0]["alg"] != "ES256" || set.Keys[0]["kid"] == "" {
		t.Fatalf("jwks = %+v", set)
	}
	if _, private := set.Keys[0]["d"]; private {
		t.Fatal("the JWKS exposes the private key")
	}

	disabled := newHarness(t, harnessOptions{policy: allowAll, noSigner: true})
	resp2, err := disabled.server.Client().Get(disabled.baseURL + JWKSPath)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when identity assertions are disabled", resp2.StatusCode)
	}
	disabled.send(request{token: disabled.token("a", "u"), revision: stateless, body: listBody})
	if got := disabled.upstream.Requests()[0].Header.Get(identityHeaderKey); got != "" {
		t.Errorf("identity header sent although disabled: %q", got)
	}
}

func TestRouting(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})

	// A token for /mcp/demo is not valid at /mcp/other, and the reverse.
	resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: listBody, url: h.baseURL + "/mcp/other"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d: a token must only work at the route it was issued for", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource/mcp/other") {
		t.Errorf("challenge points at the wrong metadata: %s", resp.Header.Get("WWW-Authenticate"))
	}

	other := h.tokenWith(tokenOptions{agent: "a", user: "u", audience: h.baseURL + "/mcp/other"})
	resp = h.send(request{token: other, revision: stateless, body: listBody, url: h.baseURL + "/mcp/other"})
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rec := h.lastRecord(); rec.Upstream != "other" {
		t.Errorf("upstream in record = %s", rec.Upstream)
	}

	// Only the endpoint itself is a route: nothing that starts with it,
	// nothing below it, and no way to walk out of it.
	for _, path := range []string{"/mcp/demolition", "/mcp/demo/extra", "/mcp/demo/../other", "/mcp/demo/..%2f..%2fadmin", "/mcp"} {
		before := len(h.upstream.Requests())
		resp = h.send(request{token: h.token("a", "u"), revision: stateless, body: listBody, url: h.baseURL + path})
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s: status = %d, want 404", path, resp.StatusCode)
		}
		if len(h.upstream.Requests()) != before {
			t.Errorf("POST %s reached the upstream", path)
		}
	}

	resp = h.send(request{token: h.token("a", "u"), revision: stateless, body: listBody, url: h.endpoint + "/"})
	if resp.StatusCode != 200 {
		t.Errorf("trailing slash: status = %d, want 200", resp.StatusCode)
	}
}

// The upstream URL is the configured one. What a client appends to the
// proxy URL stays at the proxy.
func TestClientQueryStringIsNotForwarded(t *testing.T) {
	var seen atomic.Value
	h := newHarness(t, harnessOptions{policy: allowAll, upstreamHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	})})
	resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: listBody, url: h.endpoint + "?debug=1&admin=true"})
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := seen.Load(); got != "/" {
		t.Errorf("upstream request URI = %q, want /", got)
	}
}

// Malformed requests are audited, so they must be rate limited like any
// other: otherwise they are a free way to grow the log.
func TestMalformedRequestsCountAgainstTheRateLimit(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: policy.Config{
		DefaultAllow: true,
		PerAgent:     &policy.Limit{Rate: 1, Per: time.Minute, Burst: 2},
	}})
	token := h.token("a", "u")
	for i := range 2 {
		if resp := h.send(request{token: token, revision: stateless, body: `{"broken`}); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("request %d: status %d, want 400", i+1, resp.StatusCode)
		}
	}
	resp := h.send(request{token: token, revision: stateless, body: `{"broken`})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if rec := h.lastRecord(); rec.DenyReason != policy.ReasonRateAgent || rec.Outcome != audit.OutcomeRateLimited {
		t.Errorf("record = %+v", rec)
	}
	// A well-formed call that is limited still says what was attempted.
	h.send(request{token: token, revision: stateless, body: callBody(1, "echo", "")})
	if rec := h.lastRecord(); rec.Outcome != audit.OutcomeRateLimited || rec.Name != "echo" {
		t.Errorf("record = %+v", rec)
	}
}

// Mcp-Param-* headers mirror tool parameters the upstream annotated with
// x-mcp-header. The proxy does not know the tool schemas, so it has to pass
// them on: an upstream that expects one and does not get it rejects the call.
func TestParameterHeadersAreForwarded(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	resp := h.send(request{
		token: h.token("a", "u"), revision: stateless, body: callBody(1, "echo", `{"text":"hi","region":"eu"}`),
		headers: map[string]string{
			"Mcp-Param-Region":   "eu",
			"mcp-param-greeting": "=?base64?SGVsbG8sIOS4lueVjA==?=",
			"X-Internal-Secret":  "do-not-forward",
			"Mcp-Parameter":      "not-a-parameter-header",
			"Mcp-Param-":         "no-name",
			"X-Mcp-Param-Region": "prefix-must-be-at-the-start",
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	captured := h.upstream.Requests()
	if len(captured) != 1 {
		t.Fatalf("upstream saw %d requests, want 1", len(captured))
	}
	got := captured[0].Header
	if v := got.Values("Mcp-Param-Region"); !slices.Equal(v, []string{"eu"}) {
		t.Errorf("Mcp-Param-Region at the upstream = %q, want [eu]", v)
	}
	if v := got.Get("Mcp-Param-Greeting"); v != "=?base64?SGVsbG8sIOS4lueVjA==?=" {
		t.Errorf("Mcp-Param-Greeting at the upstream = %q, want the value unchanged", v)
	}
	for _, name := range []string{"X-Internal-Secret", "Mcp-Parameter", "Mcp-Param-", "X-Mcp-Param-Region"} {
		if v := got.Values(name); len(v) != 0 {
			t.Errorf("client header %s reached the upstream: %q", name, v)
		}
	}
	if auth := got.Get("Authorization"); auth != "Bearer "+upstreamToken {
		t.Errorf("upstream Authorization = %q, want the proxy's own credential", auth)
	}
}

func TestProtocolVersionHeaderMustMatchTheBody(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	token := h.token("a", "u")
	list := func(meta string) string {
		return `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"_meta":{` + meta + `}}}`
	}
	version := func(v string) string { return `"` + mcp.MetaProtocolVersion + `":` + v }

	tests := []struct {
		name     string
		revision string
		body     string
		rejected bool
	}{
		{name: "equal", revision: stateless, body: list(version(`"` + stateless + `"`))},
		{name: "different", revision: stateless, body: list(version(`"2027-03-01"`)), rejected: true},
		{name: "body names an older revision", revision: stateless, body: list(version(`"2025-11-25"`)), rejected: true},
		{name: "body value is not a string", revision: stateless, body: list(version(`20260728`)), rejected: true},
		{name: "body key absent", revision: stateless, body: list(`"progressToken":1`)},
		{name: "no params at all", revision: stateless, body: listBody},
		{name: "old revision 2025-11-25", revision: "2025-11-25", body: list(version(`"` + stateless + `"`))},
		{name: "old revision 2025-06-18", revision: legacy, body: list(version(`"` + stateless + `"`))},
		{name: "no version header", revision: "", body: list(version(`"` + stateless + `"`))},
	}
	// Revisions before 2026-07-28 have sessions and no such _meta key; the
	// fake upstream wants a session id from them.
	init := h.send(request{token: token, revision: legacy, body: initializeBody})
	sessionID := init.Header.Get(mcp.HeaderSessionID)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var headers map[string]string
			if !mcp.MirrorsHeaders(tt.revision) {
				headers = map[string]string{mcp.HeaderSessionID: sessionID}
			}
			before := len(h.upstream.Requests())
			resp := h.send(request{token: token, revision: tt.revision, body: tt.body, headers: headers})
			got := h.decode(resp)
			rec := h.lastRecord()
			if !tt.rejected {
				if resp.StatusCode != http.StatusOK || got.Error != nil {
					t.Fatalf("status = %d, response = %+v; want the call forwarded", resp.StatusCode, got)
				}
				if len(h.upstream.Requests()) != before+1 || rec.Outcome != audit.OutcomeOK {
					t.Errorf("upstream requests = %d (was %d), outcome = %s", len(h.upstream.Requests()), before, rec.Outcome)
				}
				return
			}
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if got.Error == nil || got.Error.Code != mcp.CodeHeaderMismatch || string(got.ID) != "9" {
				t.Fatalf("response = %+v, want error %d for id 9", got, mcp.CodeHeaderMismatch)
			}
			if len(h.upstream.Requests()) != before {
				t.Error("a request whose header and body disagree reached the upstream")
			}
			if rec.Outcome != audit.OutcomeInvalid || rec.RPCErrorCode == nil || *rec.RPCErrorCode != mcp.CodeHeaderMismatch || rec.Method != "tools/list" {
				t.Errorf("record = %+v, want outcome invalid with code %d", rec, mcp.CodeHeaderMismatch)
			}
		})
	}
}

// An InputRequiredResult is a JSON-RPC result, but the call has not
// completed: the server is asking the client for input.
func TestInputRequiredIsNotRecordedAsOK(t *testing.T) {
	const result = `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"confirm":{"method":"elicitation/create","params":{"message":"Delete record 42?"}}}}}`
	tests := []struct {
		name     string
		streamed bool
		upstream http.HandlerFunc
	}{
		{name: "JSON", upstream: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, result)
		}},
		{name: "SSE", streamed: true, upstream: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n")
			io.WriteString(w, "event: message\ndata: "+result+"\n\n")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, harnessOptions{policy: allowAll, upstreamHandler: tt.upstream})
			resp := h.send(request{token: h.token("a", "u"), revision: stateless, body: callBody(1, "delete_record", `{"id":"42"}`)})
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"resultType":"input_required"`) {
				t.Fatalf("status = %d, body = %q; want the result relayed unchanged", resp.StatusCode, body)
			}
			rec := h.lastRecord()
			if rec.Outcome != audit.OutcomeInputRequired || rec.Decision != audit.DecisionAllow || rec.RPCErrorCode != nil || rec.Streamed != tt.streamed {
				t.Errorf("record = %+v, want outcome input_required", rec)
			}
			metricsText := scrapeMetrics(t, h)
			want := `mcpwho_calls_total{agent="a",method="tools/call",outcome="input_required",tool="delete_record",upstream="demo"} 1`
			if !strings.Contains(metricsText, want) {
				t.Errorf("metrics lack %s", want)
			}
			if strings.Contains(metricsText, `outcome="ok"`) {
				t.Error("an input_required result was counted with outcome ok")
			}
		})
	}
}

func TestOriginValidation(t *testing.T) {
	const allowed = "https://app.example.com"
	tests := []struct {
		name    string
		origins []string
		origin  []string
		ok      bool
	}{
		{name: "absent", origins: []string{allowed}, ok: true},
		{name: "absent, empty list", ok: true},
		{name: "allowed", origins: []string{allowed}, origin: []string{allowed}, ok: true},
		{name: "allowed, differing in case", origins: []string{allowed}, origin: []string{"HTTPS://App.Example.com"}, ok: true},
		{name: "allowed, default port spelled out", origins: []string{allowed}, origin: []string{allowed + ":443"}, ok: true},
		{name: "allowed, second in the list", origins: []string{"http://localhost:5173", allowed}, origin: []string{allowed}, ok: true},
		{name: "not allowed", origins: []string{allowed}, origin: []string{"https://evil.example.net"}},
		{name: "not allowed: other scheme", origins: []string{allowed}, origin: []string{"http://app.example.com"}},
		{name: "not allowed: other port", origins: []string{allowed}, origin: []string{allowed + ":8443"}},
		{name: "not allowed: allowed origin as a prefix", origins: []string{allowed}, origin: []string{allowed + ".evil.example.net"}},
		{name: "not allowed: null", origins: []string{allowed}, origin: []string{"null"}},
		{name: "not allowed: two Origin headers", origins: []string{allowed}, origin: []string{allowed, "https://evil.example.net"}},
		{name: "empty list", origin: []string{allowed}},
		{name: "empty list, the proxy's own origin", origin: []string{"self"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, harnessOptions{policy: allowAll, allowedOrigins: tt.origins})
			httpReq, err := http.NewRequest(http.MethodPost, h.endpoint, strings.NewReader(listBody))
			if err != nil {
				t.Fatal(err)
			}
			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("Authorization", "Bearer "+h.token("a", "u"))
			httpReq.Header.Set(mcp.HeaderProtocolVersion, stateless)
			httpReq.Header.Set(mcp.HeaderMethod, "tools/list")
			for _, origin := range tt.origin {
				if origin == "self" {
					origin = h.baseURL
				}
				httpReq.Header.Add("Origin", origin)
			}
			resp, err := h.server.Client().Do(httpReq)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got := h.decode(resp)
			metricsText := scrapeMetrics(t, h)
			const counted = `mcpwho_auth_failures_total{reason="origin_not_allowed"} 1`

			if tt.ok {
				if resp.StatusCode != http.StatusOK || got.Error != nil {
					t.Fatalf("status = %d, response = %+v; want the call forwarded", resp.StatusCode, got)
				}
				if len(h.upstream.Requests()) != 1 || len(h.records()) != 1 {
					t.Errorf("upstream requests = %d, audit records = %d; want 1 and 1", len(h.upstream.Requests()), len(h.records()))
				}
				if h.upstream.Requests()[0].Header.Get("Origin") != "" {
					t.Error("the Origin header was forwarded to the upstream")
				}
				if strings.Contains(metricsText, "origin_not_allowed") {
					t.Error("an accepted request was counted as origin_not_allowed")
				}
				return
			}
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
			if got.Error == nil {
				t.Error("rejection carries no JSON-RPC error body")
			}
			if resp.Header.Get("WWW-Authenticate") != "" {
				t.Error("an origin rejection carries an OAuth challenge")
			}
			if len(h.upstream.Requests()) != 0 {
				t.Error("a request with a refused origin reached the upstream")
			}
			if len(h.records()) != 0 {
				t.Error("a request refused before authentication was written to the audit log")
			}
			if !strings.Contains(metricsText, counted) {
				t.Errorf("metrics lack %s", counted)
			}
		})
	}

	// The check comes before authentication: a refused origin learns nothing
	// about whether its token would have been accepted.
	t.Run("refused before the token is looked at", func(t *testing.T) {
		h := newHarness(t, harnessOptions{policy: allowAll})
		resp := h.send(request{revision: stateless, body: listBody, headers: map[string]string{"Origin": "https://evil.example.net"}})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if strings.Contains(scrapeMetrics(t, h), "missing_token") {
			t.Error("authentication ran for a request with a refused origin")
		}
	})

	t.Run("an entry that is not an origin is a construction error", func(t *testing.T) {
		if _, err := New(Options{AllowedOrigins: []string{"https://app.example.com/path"}}); err == nil {
			t.Error("New accepted an origin with a path")
		}
	})
}
