package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/metrics"
	"github.com/gmaique/mcpwho/internal/policy"
	"github.com/gmaique/mcpwho/internal/session"
	"github.com/gmaique/mcpwho/internal/testserver"
)

// member is one upstream behind the aggregate under test: a fake MCP server
// with a spy in front that remembers what the proxy sent it.
type member struct {
	next http.Handler

	mu     sync.Mutex
	seen   []seenRequest
	broken int  // status to answer every request with, when not zero
	forget bool // answer 404 once to the next request that carries a session
}

type seenRequest struct {
	method  string
	name    string
	header  http.Header
	session string
}

func (m *member) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var parsed struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &parsed)

	m.mu.Lock()
	m.seen = append(m.seen, seenRequest{parsed.Method, parsed.Params.Name, r.Header.Clone(), r.Header.Get(mcp.HeaderSessionID)})
	broken := m.broken
	forget := m.forget && r.Header.Get(mcp.HeaderSessionID) != ""
	if forget {
		m.forget = false
	}
	m.mu.Unlock()

	switch {
	case broken != 0:
		http.Error(w, "broken", broken)
		return
	case forget:
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	// Some servers repeat the session id on every response.
	if id := r.Header.Get(mcp.HeaderSessionID); id != "" {
		w.Header().Set(mcp.HeaderSessionID, id)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	m.next.ServeHTTP(w, r)
}

func (m *member) requests(method string) []seenRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []seenRequest
	for _, s := range m.seen {
		if s.method == method {
			out = append(out, s)
		}
	}
	return out
}

func (m *member) set(change func(*member)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	change(m)
}

type aggregateOptions struct {
	policy policy.Config
	// handlers replaces the fake MCP server of a member.
	handlers map[string]http.Handler
	// credentials gives the member "alpha" a pool.
	credentials []Credential
}

type aggregateHarness struct {
	*harness
	alpha, beta *member
	sessions    map[string]string // token -> client session on the aggregate
}

// rpc sends a request inside the token's session on the aggregate, opening
// the session first if the token has none.
func (a *aggregateHarness) rpc(token, body string) *http.Response {
	a.t.Helper()
	if a.sessions == nil {
		a.sessions = map[string]string{}
	}
	sessionID, ok := a.sessions[token]
	if !ok {
		sessionID = a.initialize(token)
		a.sessions[token] = sessionID
	}
	return a.send(request{token: token, revision: "2025-06-18", body: body, headers: map[string]string{mcp.HeaderSessionID: sessionID}})
}

// work returns the audit records other than the client's own handshake.
func (a *aggregateHarness) work() []audit.Record {
	a.t.Helper()
	var out []audit.Record
	for _, r := range a.records() {
		if r.Method != mcp.MethodInitialize {
			out = append(out, r)
		}
	}
	return out
}

// newAggregateHarness serves two upstreams, alpha and beta, at their own
// addresses and together at /mcp. Requests go to the aggregate unless a
// test says otherwise.
func newAggregateHarness(t *testing.T, opts aggregateOptions) *aggregateHarness {
	t.Helper()
	h := &harness{t: t, clock: &fakeClock{now: time.Unix(1_800_000_000, 0)}}
	a := &aggregateHarness{harness: h}

	h.server = httptest.NewUnstartedServer(nil)
	h.baseURL = "http://" + h.server.Listener.Addr().String()
	h.endpoint = h.baseURL + "/mcp"
	h.resource = h.endpoint

	var routes []*Route
	for _, name := range []string{"alpha", "beta"} {
		var next http.Handler = testserver.New(testserver.Options{RequireBearer: upstreamToken})
		if custom, ok := opts.handlers[name]; ok {
			next = custom
		}
		spy := &member{next: next}
		srv := httptest.NewServer(spy)
		t.Cleanup(srv.Close)
		target, _ := url.Parse(srv.URL)
		headers := http.Header{"Authorization": {"Bearer " + upstreamToken}}
		var credentials []Credential
		if name == "alpha" {
			a.alpha = spy
			if credentials = opts.credentials; credentials != nil {
				headers = http.Header{}
			}
		} else {
			a.beta = spy
		}
		route, err := NewRoute(name, "/mcp/"+name, h.baseURL, target, headers, credentials, 0, nil, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, route)
	}
	all, err := NewAggregate("all", "/mcp", h.baseURL, routes, "", nil)
	if err != nil {
		t.Fatal(err)
	}

	validator, err := auth.NewValidator(auth.Options{
		Issuer:     testIssuer,
		StaticKeys: []auth.StaticKey{{ID: "dev", Algorithm: "HS256", Secret: testSecret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.New(opts.policy, h.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	h.auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	if h.writer, err = audit.Open(h.auditPath, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.writer.Close() })
	h.metrics = metrics.New(50, 50)
	h.proxy, err = New(Options{
		Routes:               append(routes, all),
		Validator:            validator,
		Policy:               engine,
		Audit:                h.writer,
		Metrics:              h.metrics,
		Sessions:             session.NewStore(time.Hour, 100, nil),
		AuthorizationServers: []string{testIssuer},
		AggregateTimeout:     2 * time.Second,
		ServerVersion:        "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	h.server.Config.Handler = h.proxy
	h.server.Start()
	t.Cleanup(h.server.Close)
	return a
}

func aggCall(id int, tool, arguments string) string {
	return `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments + `}}`
}

const aggList = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func sortedToolNames(t *testing.T, result json.RawMessage) []string {
	t.Helper()
	var parsed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		NextCursor string `json:"nextCursor"`
	}
	if err := json.Unmarshal(result, &parsed); err != nil {
		t.Fatalf("not a tool list: %s", result)
	}
	if parsed.NextCursor != "" {
		t.Errorf("an aggregate list is one page, got nextCursor %q", parsed.NextCursor)
	}
	var names []string
	for _, tool := range parsed.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

func resultText(t *testing.T, result json.RawMessage) string {
	t.Helper()
	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(result, &parsed); err != nil || len(parsed.Content) == 0 {
		t.Fatalf("not a tool result: %s", result)
	}
	return parsed.Content[0].Text
}

// initialize opens a client session on the aggregate and returns its id.
func (a *aggregateHarness) initialize(token string) string {
	a.t.Helper()
	resp := a.send(request{token: token, body: `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-client","version":"1"}}}`})
	out := a.decode(resp)
	if resp.StatusCode != http.StatusOK || out.Error != nil {
		a.t.Fatalf("initialize: status %d, %+v", resp.StatusCode, out.Error)
	}
	var result struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
	}
	_ = json.Unmarshal(out.Result, &result)
	if result.ProtocolVersion != "2025-06-18" {
		a.t.Errorf("protocolVersion = %q, want the one the client asked for", result.ProtocolVersion)
	}
	if _, ok := result.Capabilities["tools"]; !ok || len(result.Capabilities) != 1 {
		a.t.Errorf("capabilities = %v, want tools only", result.Capabilities)
	}
	id := resp.Header.Get(mcp.HeaderSessionID)
	if id == "" {
		a.t.Fatal("initialize returned no session id")
	}
	return id
}

func (a *aggregateHarness) inSession(token, sessionID, body string) (*http.Response, rpcResponse) {
	a.t.Helper()
	resp := a.send(request{token: token, revision: "2025-06-18", body: body, headers: map[string]string{mcp.HeaderSessionID: sessionID}})
	return resp, a.decode(resp)
}

func TestAggregateCallReachesTheMemberUnderItsOwnName(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll})
	token := a.token("ide", "alice")

	resp := a.rpc(token, aggCall(1, "alpha__echo", `{"text":"hi"}`))
	out := a.decode(resp)
	if resp.StatusCode != http.StatusOK || out.Error != nil {
		t.Fatalf("status %d, error %+v", resp.StatusCode, out.Error)
	}
	if got := resultText(t, out.Result); got != "hi" {
		t.Errorf("result = %q", got)
	}

	calls := a.alpha.requests(mcp.MethodToolsCall)
	if len(calls) != 1 || calls[0].name != "echo" {
		t.Fatalf("alpha received %+v, want one call named echo", calls)
	}
	if got := calls[0].header.Get("Authorization"); got != "Bearer "+upstreamToken {
		t.Errorf("the member did not receive the proxy's credential: %q", got)
	}
	if n := len(a.beta.requests(mcp.MethodToolsCall)); n != 0 {
		t.Errorf("beta received %d calls", n)
	}

	recs := a.work()
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1", len(recs))
	}
	if r := recs[0]; r.Upstream != "alpha" || r.Name != "echo" || r.Via != "all" || r.Outcome != audit.OutcomeOK || r.User != "alice" {
		t.Errorf("record = upstream %q name %q via %q outcome %q user %q", r.Upstream, r.Name, r.Via, r.Outcome, r.User)
	}
}

func TestAggregatePolicySeesTheMemberAndTheRealToolName(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: policy.Config{
		DefaultAllow: true,
		Rules: []policy.Rule{
			{Agents: []string{"*"}, Deny: []string{"delete_*"}},
			{Agents: []string{"*"}, Upstreams: []string{"beta"}, Deny: []string{"echo"}},
		},
	}})
	token := a.token("ide", "alice")

	for _, tool := range []string{"alpha__delete_record", "beta__echo"} {
		resp := a.rpc(token, aggCall(1, tool, `{}`))
		out := a.decode(resp)
		if out.Error == nil || out.Error.Code != mcp.CodePolicyDenied {
			t.Errorf("%s: want a policy denial, got status %d %+v %s", tool, resp.StatusCode, out.Error, out.Result)
		}
	}
	if n := len(a.alpha.requests(mcp.MethodToolsCall)) + len(a.beta.requests(mcp.MethodToolsCall)); n != 0 {
		t.Errorf("%d denied calls reached an upstream", n)
	}
	// The same tool name on the other member is a different tool.
	resp := a.rpc(token, aggCall(2, "alpha__echo", `{"text":"ok"}`))
	if out := a.decode(resp); out.Error != nil {
		t.Errorf("alpha__echo: %+v", out.Error)
	}

	recs := a.work()
	if recs[0].Upstream != "alpha" || recs[0].Name != "delete_record" || recs[0].DenyReason != policy.ReasonToolDenied {
		t.Errorf("first denial recorded as upstream %q name %q reason %q", recs[0].Upstream, recs[0].Name, recs[0].DenyReason)
	}
	if recs[1].Upstream != "beta" || recs[1].Name != "echo" {
		t.Errorf("second denial recorded as upstream %q name %q", recs[1].Upstream, recs[1].Name)
	}
}

func TestAggregateListMergesFiltersAndRenames(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: policy.Config{
		DefaultAllow: true,
		Rules: []policy.Rule{
			{Agents: []string{"*"}, Deny: []string{"delete_*"}},
			{Agents: []string{"*"}, Upstreams: []string{"beta"}, Deny: []string{"echo"}},
		},
	}})
	resp := a.rpc(a.token("ide", "alice"), aggList)
	out := a.decode(resp)
	if out.Error != nil {
		t.Fatalf("%+v", out.Error)
	}
	want := []string{
		"alpha__add", "alpha__countdown", "alpha__echo", "alpha__fail", "alpha__whoami",
		"beta__add", "beta__countdown", "beta__fail", "beta__whoami",
	}
	if got := sortedToolNames(t, out.Result); !slices.Equal(got, want) {
		t.Errorf("tools = %v\nwant    %v", got, want)
	}

	recs := a.work()
	if len(recs) != 3 {
		t.Fatalf("%d records, want one per member and one for the list", len(recs))
	}
	var whole *audit.Record
	legs := map[string]audit.Record{}
	for i, r := range recs {
		if r.Via == "" {
			whole = &recs[i]
		} else {
			legs[r.Upstream] = r
		}
	}
	if whole == nil || whole.Upstream != "all" || whole.ToolsHidden != 3 || whole.Outcome != audit.OutcomeOK {
		t.Errorf("list record = %+v", whole)
	}
	if legs["alpha"].ToolsHidden != 1 || legs["beta"].ToolsHidden != 2 || legs["beta"].Via != "all" || legs["beta"].User != "alice" {
		t.Errorf("member records = %+v", legs)
	}
	if !strings.Contains(legs["alpha"].Detail, whole.RequestID) {
		t.Errorf("member record does not point at the list it was part of: %q", legs["alpha"].Detail)
	}
}

func TestAggregateSessionOpensOneSessionPerMember(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll})
	token := a.token("ide", "alice")
	sessionID := a.initialize(token)
	if n := len(a.alpha.requests(mcp.MethodInitialize)) + len(a.beta.requests(mcp.MethodInitialize)); n != 0 {
		t.Fatalf("initialize reached %d upstreams before any of them was needed", n)
	}

	resp, out := a.inSession(token, sessionID, aggList)
	if out.Error != nil || len(sortedToolNames(t, out.Result)) != 12 {
		t.Fatalf("list in session: status %d %+v %s", resp.StatusCode, out.Error, out.Result)
	}
	for i := 1; i <= 2; i++ {
		resp, out = a.inSession(token, sessionID, aggCall(i, "alpha__echo", `{"text":"hi"}`))
		if out.Error != nil || resultText(t, out.Result) != "hi" {
			t.Fatalf("call %d: status %d %+v", i, resp.StatusCode, out.Error)
		}
		if got := resp.Header.Get(mcp.HeaderSessionID); got != "" {
			t.Errorf("the member's session id reached the client: %q", got)
		}
	}
	if _, out = a.inSession(token, sessionID, aggCall(3, "beta__add", `{"a":2,"b":3}`)); out.Error != nil || resultText(t, out.Result) != "5" {
		t.Fatalf("beta__add: %+v %s", out.Error, out.Result)
	}

	for name, m := range map[string]*member{"alpha": a.alpha, "beta": a.beta} {
		inits := m.requests(mcp.MethodInitialize)
		if len(inits) != 1 {
			t.Fatalf("%s: %d initialize requests, want 1", name, len(inits))
		}
		if len(m.requests("notifications/initialized")) != 1 {
			t.Errorf("%s: the handshake was not completed", name)
		}
		for _, call := range append(m.requests(mcp.MethodToolsCall), m.requests(mcp.MethodToolsList)...) {
			if call.session == "" || call.session == sessionID {
				t.Errorf("%s: call sent with session %q; want the session the proxy opened there", name, call.session)
			}
		}
	}

	// Another caller cannot use the session, and learns nothing about it.
	resp, out = a.inSession(a.token("ide", "mallory"), sessionID, aggCall(4, "alpha__echo", `{"text":"x"}`))
	if resp.StatusCode != http.StatusNotFound || out.Error == nil || out.Error.Code != mcp.CodeSessionNotFound {
		t.Errorf("foreign session: status %d %+v", resp.StatusCode, out.Error)
	}
	// And without a session there is nothing to call into.
	resp = a.send(request{token: token, revision: "2025-06-18", body: aggCall(5, "alpha__echo", `{"text":"x"}`)})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("call without a session: status %d", resp.StatusCode)
	}
	if n := len(a.alpha.requests(mcp.MethodToolsCall)); n != 2 {
		t.Errorf("alpha received %d calls, want 2", n)
	}
	for _, r := range a.records() {
		if r.Method == mcp.MethodInitialize && r.Via != "" {
			t.Errorf("the proxy's own handshake with %s is in the audit log", r.Upstream)
		}
	}
}

func TestAggregateReopensASessionTheMemberForgot(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll})
	token := a.token("ide", "alice")
	sessionID := a.initialize(token)
	if _, out := a.inSession(token, sessionID, aggCall(1, "alpha__echo", `{"text":"one"}`)); out.Error != nil {
		t.Fatal(out.Error)
	}
	a.alpha.set(func(m *member) { m.forget = true })
	resp, out := a.inSession(token, sessionID, aggCall(2, "alpha__echo", `{"text":"two"}`))
	if out.Error != nil || resultText(t, out.Result) != "two" {
		t.Fatalf("call after the member forgot the session: status %d %+v", resp.StatusCode, out.Error)
	}
	if n := len(a.alpha.requests(mcp.MethodInitialize)); n != 2 {
		t.Errorf("%d initialize requests on alpha, want 2", n)
	}
}

func TestAggregateSessionKeepsTheCredentialItOpenedWith(t *testing.T) {
	accounts := newAccounts()
	accounts.next = testserver.New(testserver.Options{RequireBearer: upstreamToken})
	a := newAggregateHarness(t, aggregateOptions{
		policy:   allowAll,
		handlers: map[string]http.Handler{"alpha": accounts},
		credentials: []Credential{
			{Name: "a", Headers: http.Header{"Authorization": {"Bearer key-a"}}},
			{Name: "b", Headers: http.Header{"Authorization": {"Bearer key-b"}}},
		},
	})
	token := a.token("ide", "alice")
	sessionID := a.initialize(token)
	for i := 1; i <= 4; i++ {
		if resp, out := a.inSession(token, sessionID, aggCall(i, "alpha__echo", `{"text":"x"}`)); out.Error != nil {
			t.Fatalf("call %d: status %d %+v", i, resp.StatusCode, out.Error)
		}
	}
	used := map[string]int{}
	for _, r := range a.records() {
		if r.Method == mcp.MethodToolsCall {
			used[r.Credential]++
		}
	}
	if len(used) != 1 || used["a"]+used["b"] != 4 {
		t.Errorf("credentials used inside one session: %v, want all four calls on one", used)
	}
	// A call sent with the other credential is refused by the upstream and
	// only succeeds because the proxy opens another session for it.
	if n := len(a.alpha.requests(mcp.MethodInitialize)); n != 1 {
		t.Errorf("%d sessions opened on the member, want 1", n)
	}
}

func TestAggregateSessionMovesToAnotherAccountWhenRateLimited(t *testing.T) {
	accounts := newAccounts()
	accounts.next = testserver.New(testserver.Options{RequireBearer: upstreamToken})
	a := newAggregateHarness(t, aggregateOptions{
		policy:   allowAll,
		handlers: map[string]http.Handler{"alpha": accounts},
		credentials: []Credential{
			{Name: "a", Headers: http.Header{"Authorization": {"Bearer key-a"}}},
			{Name: "b", Headers: http.Header{"Authorization": {"Bearer key-b"}}},
		},
	})
	token := a.token("ide", "alice")
	sessionID := a.initialize(token)
	if _, out := a.inSession(token, sessionID, aggCall(1, "alpha__echo", `{"text":"one"}`)); out.Error != nil {
		t.Fatal(out.Error)
	}
	first := a.lastRecord().Credential

	accounts.mu.Lock()
	accounts.limited[first] = "30"
	accounts.mu.Unlock()
	resp, out := a.inSession(token, sessionID, aggCall(2, "alpha__echo", `{"text":"two"}`))
	if resp.StatusCode != http.StatusOK || out.Error != nil || resultText(t, out.Result) != "two" {
		t.Fatalf("call while the session's account is rate limited: status %d %+v", resp.StatusCode, out.Error)
	}
	if second := a.lastRecord().Credential; second == first || second == "" {
		t.Errorf("credential after the rate limit = %q, the limited one was %q", second, first)
	}

	// With every account limited there is nowhere to move to, and the
	// client gets the upstream's own answer.
	accounts.mu.Lock()
	accounts.limited["a"], accounts.limited["b"] = "30", "30"
	accounts.mu.Unlock()
	resp = a.send(request{token: token, revision: "2025-06-18", body: aggCall(3, "alpha__echo", `{"text":"x"}`), headers: map[string]string{mcp.HeaderSessionID: sessionID}})
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "30" {
		t.Errorf("every account limited: status %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

func TestAggregateListLeavesOutAMemberThatFails(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll})
	token := a.token("ide", "alice")
	a.beta.set(func(m *member) { m.broken = http.StatusInternalServerError })

	resp := a.rpc(token, aggList)
	out := a.decode(resp)
	if out.Error != nil {
		t.Fatalf("status %d %+v", resp.StatusCode, out.Error)
	}
	for _, name := range sortedToolNames(t, out.Result) {
		if !strings.HasPrefix(name, "alpha__") {
			t.Errorf("unexpected tool %q", name)
		}
	}
	recs := a.work()
	whole := recs[len(recs)-1]
	if !strings.Contains(whole.Detail, "beta") || whole.Outcome != audit.OutcomeOK {
		t.Errorf("list record = outcome %q detail %q", whole.Outcome, whole.Detail)
	}

	a.alpha.set(func(m *member) { m.broken = http.StatusInternalServerError })
	resp = a.rpc(token, aggList)
	if out := a.decode(resp); resp.StatusCode != http.StatusBadGateway || out.Error == nil {
		t.Errorf("with every member down: status %d %+v", resp.StatusCode, out.Error)
	}
}

func TestAggregateListFollowsAMembersPages(t *testing.T) {
	pages := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		result := `{"tools":[{"name":"first","inputSchema":{"type":"object"}}],"nextCursor":"page-2"}`
		if req.Params.Cursor == "page-2" {
			result = `{"tools":[{"name":"second","inputSchema":{"type":"object"}}]}`
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":" + string(req.ID) + ",\"result\":" + result + "}\n\n"))
	})
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll, handlers: map[string]http.Handler{"beta": pages}})
	resp := a.rpc(a.token("ide", "alice"), aggList)
	out := a.decode(resp)
	if out.Error != nil {
		t.Fatalf("status %d %+v", resp.StatusCode, out.Error)
	}
	names := sortedToolNames(t, out.Result)
	if !slices.Contains(names, "beta__first") || !slices.Contains(names, "beta__second") {
		t.Errorf("tools = %v, want both pages of beta", names)
	}
}

func TestAggregateIsItsOwnResource(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll})
	forAggregate := a.token("ide", "alice")
	forAlpha := a.tokenWith(tokenOptions{agent: "ide", user: "alice", audience: a.baseURL + "/mcp/alpha"})

	resp := a.send(request{token: forAggregate, revision: stateless, url: a.baseURL + "/mcp/alpha", body: aggCall(1, "echo", `{"text":"x"}`)})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a token for the aggregate opened a member's own address: status %d", resp.StatusCode)
	}
	resp = a.send(request{token: forAlpha, revision: stateless, body: aggCall(1, "alpha__echo", `{"text":"x"}`)})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a token for one member opened the aggregate: status %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource/mcp\"") {
		t.Errorf("challenge does not point at the aggregate's metadata: %q", resp.Header.Get("WWW-Authenticate"))
	}

	meta, err := http.Get(a.baseURL + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Body.Close()
	var doc auth.ResourceMetadata
	if err := json.NewDecoder(meta.Body).Decode(&doc); err != nil || doc.Resource != a.baseURL+"/mcp" {
		t.Errorf("metadata = %+v, %v", doc, err)
	}
}

func TestAggregateAnswersTheHandshakeAndRefusesTheRest(t *testing.T) {
	a := newAggregateHarness(t, aggregateOptions{policy: allowAll})
	token := a.token("ide", "alice")
	send := func(body string) (*http.Response, rpcResponse) {
		resp := a.rpc(token, body)
		return resp, a.decode(resp)
	}

	// A client of a revision without sessions probes with server/discover.
	// The answer names only revisions that have them, which sends it to
	// initialize; anything else it asks in its own revision is refused.
	probe := a.send(request{token: token, revision: stateless, body: `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`})
	out := a.decode(probe)
	if out.Error != nil || !strings.Contains(string(out.Result), `"tools"`) || strings.Contains(string(out.Result), stateless) ||
		!strings.Contains(string(out.Result), "2025-11-25") {
		t.Errorf("server/discover: %+v %s", out.Error, out.Result)
	}
	refused := a.send(request{token: token, revision: stateless, body: aggList})
	out = a.decode(refused)
	if refused.StatusCode != http.StatusBadRequest || out.Error == nil || out.Error.Code != -32022 || out.Error.Data["requested"] != stateless {
		t.Errorf("a request in a revision without sessions: status %d %+v", refused.StatusCode, out.Error)
	}
	if _, out := send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`); out.Error != nil {
		t.Errorf("ping: %+v", out.Error)
	}
	if _, out := send(`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`); out.Error == nil || out.Error.Code != -32601 {
		t.Errorf("resources/list: %+v, want method not found", out.Error)
	}
	for _, tool := range []string{"gamma__echo", "echo", "alpha__", "alpha_echo"} {
		if _, out := send(aggCall(4, tool, `{}`)); out.Error == nil || out.Error.Code != -32602 {
			t.Errorf("%s: %+v, want unknown tool", tool, out.Error)
		}
	}
	resp := a.rpc(token, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("notification: status %d", resp.StatusCode)
	}
	if n := len(a.alpha.seen) + len(a.beta.seen); n != 0 {
		t.Errorf("%d of these requests reached an upstream", n)
	}
}

func TestNewAggregateRefusesAmbiguousNames(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:1")
	odd, err := NewRoute("a__b", "/mcp/odd", "http://proxy.example", target, nil, nil, 0, nil, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAggregate("all", "/mcp", "http://proxy.example", []*Route{odd}, "", nil); err == nil {
		t.Error("an upstream whose name contains the separator was accepted")
	}
	short, _ := NewRoute("a", "/mcp/a", "http://proxy.example", target, nil, nil, 0, nil, http.DefaultClient)
	long, _ := NewRoute("a_", "/mcp/a_", "http://proxy.example", target, nil, nil, 0, nil, http.DefaultClient)
	if _, err := NewAggregate("all", "/mcp", "http://proxy.example", []*Route{short, long}, "", nil); err == nil {
		t.Error("upstreams a and a_ were accepted, though both would publish a___x")
	}
	if _, err := NewAggregate("all", "/mcp", "http://proxy.example", nil, "", nil); err == nil {
		t.Error("an aggregate with no upstream was accepted")
	}
}
