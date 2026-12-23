package proxy

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/mcp"
)

// accounts stands in front of the fake MCP server as an upstream with
// several accounts: it counts the calls each one makes, answers 429 or 401
// to the ones a test marks, and lets the rest through.
type accounts struct {
	next http.Handler

	mu       sync.Mutex
	calls    map[string]int
	limited  map[string]string // account -> Retry-After value ("" for none)
	rejected map[string]bool
	sessions map[string]string // session id -> account that opened it
}

func newAccounts() *accounts {
	return &accounts{calls: map[string]int{}, limited: map[string]string{}, rejected: map[string]bool{}, sessions: map[string]string{}}
}

func (a *accounts) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	account := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer key-")
	a.mu.Lock()
	a.calls[account]++
	retry, limited := a.limited[account]
	rejected := a.rejected[account]
	owner, hasSession := a.sessions[r.Header.Get(mcp.HeaderSessionID)]
	a.mu.Unlock()

	switch {
	case rejected:
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	case limited:
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	case hasSession && owner != account:
		http.Error(w, "session belongs to another account", http.StatusNotFound)
		return
	}

	r.Header.Set("Authorization", "Bearer "+upstreamToken)
	rec := &sessionSpy{ResponseWriter: w}
	a.next.ServeHTTP(rec, r)
	if id := rec.Header().Get(mcp.HeaderSessionID); id != "" {
		a.mu.Lock()
		if _, known := a.sessions[id]; !known {
			a.sessions[id] = account
		}
		a.mu.Unlock()
	}
}

type sessionSpy struct{ http.ResponseWriter }

func (s *sessionSpy) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (a *accounts) count(account string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[account]
}

func (a *accounts) limit(account, retryAfter string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.limited[account] = retryAfter
}

func (a *accounts) unlimit(account string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.limited, account)
}

func pool(names ...string) []Credential {
	out := make([]Credential, 0, len(names))
	for _, name := range names {
		out = append(out, Credential{Name: name, Headers: http.Header{"Authorization": {"Bearer key-" + name}}})
	}
	return out
}

// poolHarness builds a proxy whose "demo" upstream has the named accounts.
func poolHarness(t *testing.T, opts harnessOptions, names ...string) (*harness, *accounts) {
	t.Helper()
	acc := newAccounts()
	opts.policy = allowAll
	opts.credentials = pool(names...)
	opts.upstreamHandler = acc
	h := newHarness(t, opts)
	acc.next = h.upstream
	return h, acc
}

func (h *harness) call(id int) *http.Response {
	return h.send(request{token: h.token("bot", "alice"), revision: stateless, body: callBody(id, "echo", `{"text":"hi"}`)})
}

// credentialMetric reads one series of the per-credential counter.
func (h *harness) credentialMetric(upstream, credential, result string) float64 {
	h.t.Helper()
	families, err := h.metrics.Registry().Gather()
	if err != nil {
		h.t.Fatal(err)
	}
	want := map[string]string{"upstream": upstream, "credential": credential, "result": result}
	for _, family := range families {
		if family.GetName() != "mcpwho_upstream_credential_requests_total" {
			continue
		}
		for _, metric := range family.GetMetric() {
			matches := 0
			for _, label := range metric.GetLabel() {
				if want[label.GetName()] == label.GetValue() {
					matches++
				}
			}
			if matches == len(want) {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func TestCallsRotateAmongCredentials(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{}, "a", "b", "c")
	for i := 1; i <= 9; i++ {
		if resp := h.call(i); resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d: status %d", i, resp.StatusCode)
		}
	}
	for _, name := range []string{"a", "b", "c"} {
		if got := acc.count(name); got != 3 {
			t.Errorf("account %s made %d calls, want 3", name, got)
		}
	}
	var used []string
	for _, rec := range h.records() {
		used = append(used, rec.Credential)
	}
	if got, want := strings.Join(used, ""), "abcabcabc"; got != want {
		t.Errorf("audit credentials = %q, want %q", got, want)
	}
}

func TestRateLimitedCredentialIsSetAsideAndTheCallRetried(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{cooldown: time.Minute}, "a", "b")
	acc.limit("a", "")

	resp := h.call(1)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want the call to succeed on the second credential", resp.StatusCode)
	}
	if out := h.decode(resp); out.Error != nil {
		t.Fatalf("unexpected error %+v", out.Error)
	}
	rec := h.lastRecord()
	if rec.Credential != "b" || rec.CredentialRetries != 1 || rec.Outcome != audit.OutcomeOK {
		t.Errorf("record credential=%q retries=%d outcome=%q", rec.Credential, rec.CredentialRetries, rec.Outcome)
	}

	// While "a" is set aside it is not even tried.
	for i := 2; i <= 5; i++ {
		h.call(i)
	}
	if got := acc.count("a"); got != 1 {
		t.Errorf("limited account was called %d times, want 1", got)
	}
	if got := acc.count("b"); got != 5 {
		t.Errorf("healthy account was called %d times, want 5", got)
	}

	// After the cooldown it takes its turn again.
	acc.unlimit("a")
	h.clock.Advance(time.Minute + time.Second)
	h.call(6)
	h.call(7)
	if got := acc.count("a"); got != 2 {
		t.Errorf("account back from cooldown was called %d times in total, want 2", got)
	}

	if got := h.credentialMetric("demo", "a", CredentialRateLimited); got != 1 {
		t.Errorf("rate_limited metric for a = %v, want 1", got)
	}
}

func TestRetryDoesNotSkipACredential(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{}, "a", "b", "c")
	acc.limit("a", "")
	// Call 1 is refused on a and lands on b; the next two must go to c and
	// then b, not skip c.
	for i := 1; i <= 3; i++ {
		h.call(i)
	}
	var used []string
	for _, rec := range h.records() {
		used = append(used, rec.Credential)
	}
	if got := strings.Join(used, ""); got != "bcb" {
		t.Errorf("credentials used = %q, want %q", got, "bcb")
	}
}

func TestRetryAfterSetsTheCooldown(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{cooldown: time.Minute}, "a", "b")
	acc.limit("a", "600")
	h.call(1)
	acc.unlimit("a")

	h.clock.Advance(5 * time.Minute)
	h.call(2)
	h.call(3)
	if got := acc.count("a"); got != 1 {
		t.Fatalf("account was used %d times before its Retry-After passed, want 1", got)
	}
	h.clock.Advance(6 * time.Minute)
	h.call(4)
	h.call(5)
	if got := acc.count("a"); got != 2 {
		t.Errorf("account was used %d times after its Retry-After passed, want 2", got)
	}
}

func TestAllCredentialsLimitedRelaysTheUpstream429(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{}, "a", "b")
	acc.limit("a", "30")
	acc.limit("b", "30")

	resp := h.call(1)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After = %q, want the upstream's", got)
	}
	if rec := h.lastRecord(); rec.CredentialRetries != 1 || rec.Outcome != audit.OutcomeUpstreamError {
		t.Errorf("record retries=%d outcome=%q", rec.CredentialRetries, rec.Outcome)
	}

	// With every account set aside, a new call still probes one of them
	// once, and only one.
	before := acc.count("a") + acc.count("b")
	h.call(2)
	if got := acc.count("a") + acc.count("b") - before; got != 1 {
		t.Errorf("a call made %d upstream attempts with every credential set aside, want 1", got)
	}
}

func TestRejectedCredentialIsSkippedAndNeverRelayed(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{}, "a", "b")
	acc.rejected["a"] = true

	if resp := h.call(1); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want success on the other credential", resp.StatusCode)
	}

	acc.rejected["b"] = true
	h.clock.Advance(2 * time.Minute)
	resp := h.call(2)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502 when every credential is rejected", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") != "" {
		t.Error("the upstream's challenge reached the client")
	}
}

func TestSessionStaysOnTheCredentialThatOpenedIt(t *testing.T) {
	h, acc := poolHarness(t, harnessOptions{}, "a", "b", "c")
	token := h.token("bot", "alice")

	init := h.send(request{token: token, revision: legacy,
		body: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`})
	if init.StatusCode != http.StatusOK {
		t.Fatalf("initialize: status %d", init.StatusCode)
	}
	sessionID := init.Header.Get(mcp.HeaderSessionID)
	if sessionID == "" {
		t.Fatal("no session id")
	}
	opened := h.lastRecord().Credential

	for i := 2; i <= 7; i++ {
		resp := h.send(request{token: token, revision: legacy, body: callBody(i, "echo", `{"text":"hi"}`),
			headers: map[string]string{mcp.HeaderSessionID: sessionID}})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d in the session: status %d", i, resp.StatusCode)
		}
		if got := h.lastRecord().Credential; got != opened {
			t.Fatalf("call %d used credential %q, the session was opened with %q", i, got, opened)
		}
	}

	// A limited account does not move its sessions to another one: the
	// upstream session would not exist there.
	acc.limit(opened, "")
	resp := h.send(request{token: token, revision: legacy, body: callBody(8, "echo", `{"text":"hi"}`),
		headers: map[string]string{mcp.HeaderSessionID: sessionID}})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("status %d, want the 429 relayed for a pinned session", resp.StatusCode)
	}
	if rec := h.lastRecord(); rec.Credential != opened || rec.CredentialRetries != 0 {
		t.Errorf("pinned call used %q with %d retries", rec.Credential, rec.CredentialRetries)
	}
}

func TestSingleUnnamedCredentialLeavesTheRecordUnchanged(t *testing.T) {
	h := newHarness(t, harnessOptions{policy: allowAll})
	h.call(1)
	if rec := h.lastRecord(); rec.Credential != "" || rec.CredentialRetries != 0 {
		t.Errorf("record credential=%q retries=%d, want none", rec.Credential, rec.CredentialRetries)
	}
}

func TestRetryAfterParsing(t *testing.T) {
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	cases := []struct {
		value string
		want  time.Duration
	}{
		{"", 0},
		{"120", 2 * time.Minute},
		{"0", 0},
		{"-5", 0},
		{"soon", 0},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{now.Add(-time.Hour).Format(http.TimeFormat), 0},
	}
	for _, tc := range cases {
		h := http.Header{}
		if tc.value != "" {
			h.Set("Retry-After", tc.value)
		}
		if got := retryAfter(h, now); got != tc.want {
			t.Errorf("retryAfter(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func TestCooldownIsCapped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := newCredentialPool(pool("a", "b"), time.Minute, func() time.Time { return now })
	p.setAside(0, 72*time.Hour)
	now = now.Add(maxCredentialCooldown + time.Second)
	if i, ok := p.pick(nil); !ok || i != 0 {
		t.Errorf("pick = %d, %v; want the credential back after the cap", i, ok)
	}
}
