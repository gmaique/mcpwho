package policy

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *fakeClock { return &fakeClock{now: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestCheckTool(t *testing.T) {
	rules := []Rule{
		{Agents: []string{"support-bot"}, Allow: []string{"search", "get_*"}, Deny: []string{"get_secret"}},
		{Agents: []string{"ops-*"}, Allow: []string{"*"}, Deny: []string{"delete_*"}},
		{Agents: []string{"ops-admin"}, Users: []string{"alice"}, Allow: []string{"restart"}},
		{Agents: []string{"reporter"}, Upstreams: []string{"warehouse"}, Allow: []string{"query"}},
		{Agents: []string{"*"}, Deny: []string{"drop_database"}},
	}
	tests := []struct {
		name                        string
		defaultAllow                bool
		agent, user, upstream, tool string
		allowed                     bool
		reason                      string
	}{
		{name: "allowed by exact name", agent: "support-bot", user: "u", tool: "search", allowed: true},
		{name: "allowed by glob", agent: "support-bot", user: "u", tool: "get_user", allowed: true},
		{name: "deny wins over allow in the same rule", agent: "support-bot", user: "u", tool: "get_secret", reason: ReasonToolDenied},
		{name: "not mentioned, default deny", agent: "support-bot", user: "u", tool: "send_email", reason: ReasonToolNotAllowed},
		{name: "not mentioned, default allow", defaultAllow: true, agent: "support-bot", user: "u", tool: "send_email", allowed: true},
		{name: "explicit deny beats default allow", defaultAllow: true, agent: "support-bot", user: "u", tool: "get_secret", reason: ReasonToolDenied},
		{name: "unknown agent, default deny", agent: "stranger", user: "u", tool: "search", reason: ReasonToolNotAllowed},
		{name: "agent glob", agent: "ops-deploy", user: "u", tool: "anything", allowed: true},
		{name: "agent glob deny", agent: "ops-deploy", user: "u", tool: "delete_cluster", reason: ReasonToolDenied},
		{name: "deny from one rule beats allow from another", agent: "ops-admin", user: "alice", tool: "delete_cluster", reason: ReasonToolDenied},
		{name: "rule for every agent", agent: "ops-deploy", user: "u", tool: "drop_database", reason: ReasonToolDenied},
		{name: "upstream-scoped rule applies there", agent: "reporter", user: "u", upstream: "warehouse", tool: "query", allowed: true},
		{name: "upstream-scoped rule does not apply elsewhere", agent: "reporter", user: "u", upstream: "crm", tool: "query", reason: ReasonToolNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := New(Config{DefaultAllow: tt.defaultAllow, Rules: rules}, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := e.CheckTool(tt.agent, tt.user, tt.upstream, tt.tool)
			if got.Allowed != tt.allowed || got.Reason != tt.reason {
				t.Errorf("got %+v, want allowed=%v reason=%q", got, tt.allowed, tt.reason)
			}
		})
	}
}

func TestPerUserRestriction(t *testing.T) {
	e, err := New(Config{Rules: []Rule{
		{Agents: []string{"hr-agent"}, Users: []string{"alice", "hr-*"}, Allow: []string{"read_salary"}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]bool{"alice": true, "hr-carol": true, "bob": false} {
		if got := e.CheckTool("hr-agent", user, "hr", "read_salary").Allowed; got != want {
			t.Errorf("user %s: allowed = %v, want %v", user, got, want)
		}
	}
}

func TestRulesByGroupAndByUserAlone(t *testing.T) {
	e, err := New(Config{
		Groups: map[string][]string{
			"sre":     {"alice@example.com", "bob@example.com"},
			"support": {"*@support.example.com"},
		},
		Rules: []Rule{
			{Groups: []string{"sre"}, Upstreams: []string{"metrics"}, Allow: []string{"*"}},
			{Groups: []string{"sre", "support"}, Allow: []string{"get_*", "list_*"}},
			{Users: []string{"carol@example.com"}, Allow: []string{"get_*"}},
			{Groups: []string{"sre"}, Users: []string{"bob@example.com"}, Deny: []string{"silence_alert"}},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		user, upstream, tool string
		want                 bool
	}{
		{"alice@example.com", "metrics", "silence_alert", true},
		{"bob@example.com", "metrics", "silence_alert", false},
		{"bob@example.com", "metrics", "query", true},
		{"alice@example.com", "tickets", "delete_ticket", false},
		{"alice@example.com", "tickets", "get_ticket", true},
		{"dan@support.example.com", "tickets", "list_tickets", true},
		{"dan@support.example.com", "metrics", "query", false},
		{"carol@example.com", "tickets", "get_ticket", true},
		{"carol@example.com", "tickets", "list_tickets", false},
		{"eve@example.org", "tickets", "get_ticket", false},
	}
	for _, tc := range tests {
		// The agent is whatever client the person signed in from; these
		// rules do not mention it, so it must not matter.
		for _, agent := range []string{"client-1", "client-2"} {
			if got := e.CheckTool(agent, tc.user, tc.upstream, tc.tool).Allowed; got != tc.want {
				t.Errorf("%s via %s: %s on %s allowed = %v, want %v", tc.user, agent, tc.tool, tc.upstream, got, tc.want)
			}
		}
	}
}

func TestNewRejectsBadRules(t *testing.T) {
	tests := map[string]Config{
		"no selector":      {Rules: []Rule{{Allow: []string{"*"}}}},
		"undefined group":  {Rules: []Rule{{Groups: []string{"sre"}, Allow: []string{"*"}}}},
		"empty group":      {Groups: map[string][]string{"sre": nil}},
		"unnamed group":    {Groups: map[string][]string{"": {"alice"}}},
		"empty member":     {Groups: map[string][]string{"sre": {""}}},
		"no allow or deny": {Rules: []Rule{{Agents: []string{"a"}}}},
		"empty pattern":    {Rules: []Rule{{Agents: []string{"a"}, Allow: []string{""}}}},
		"zero rate":        {PerAgent: &Limit{Rate: 0}},
		"negative rate":    {PerUser: &Limit{Rate: -1}},
	}
	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg, nil); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestRestrictsTools(t *testing.T) {
	open, _ := New(Config{DefaultAllow: true}, nil)
	if open.RestrictsTools() {
		t.Error("an allow-all policy without rules restricts nothing")
	}
	closed, _ := New(Config{}, nil)
	if !closed.RestrictsTools() {
		t.Error("default deny restricts")
	}
	ruled, _ := New(Config{DefaultAllow: true, Rules: []Rule{{Agents: []string{"*"}, Deny: []string{"x"}}}}, nil)
	if !ruled.RestrictsTools() {
		t.Error("a deny rule restricts")
	}
}

func TestLimiterTokenBucket(t *testing.T) {
	clock := newClock()
	l, err := NewLimiter(Limit{Rate: 2, Per: time.Second, Burst: 3}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}

	for i := range 3 {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatalf("request %d of the burst was refused", i+1)
		}
	}
	ok, retry := l.Allow("k")
	if ok {
		t.Fatal("request beyond the burst was allowed")
	}
	if retry != 500*time.Millisecond {
		t.Fatalf("retry after = %v, want 500ms at 2 tokens per second", retry)
	}

	if ok, _ := l.Allow("other"); !ok {
		t.Fatal("keys must not share a bucket")
	}

	clock.Advance(499 * time.Millisecond)
	if ok, _ := l.Allow("k"); ok {
		t.Fatal("allowed before a token was refilled")
	}
	clock.Advance(time.Millisecond)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("refused after a token was refilled")
	}

	// A long idle period refills to the burst and no further.
	clock.Advance(time.Hour)
	allowed := 0
	for range 10 {
		if ok, _ := l.Allow("k"); ok {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("allowed %d after a long pause, want the burst of 3", allowed)
	}
}

func TestLimiterDefaults(t *testing.T) {
	clock := newClock()
	l, err := NewLimiter(Limit{Rate: 60, Per: time.Minute}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	allowed := 0
	for range 100 {
		if ok, _ := l.Allow("k"); ok {
			allowed++
		}
	}
	if allowed != 60 {
		t.Fatalf("allowed %d, want the default burst of 60", allowed)
	}
	clock.Advance(time.Second)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("60 per minute must refill one token per second")
	}
}

func TestLimiterDropsIdleBuckets(t *testing.T) {
	clock := newClock()
	l, err := NewLimiter(Limit{Rate: 1, Per: time.Second, Burst: 2}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := range sweepThreshold + 100 {
		l.Allow(fmt.Sprintf("tool-%d", i))
	}
	if l.Len() < sweepThreshold {
		t.Fatalf("len = %d: buckets were dropped while still draining", l.Len())
	}
	clock.Advance(time.Minute)
	l.Allow("one-more")
	if got := l.Len(); got != 1 {
		t.Fatalf("len = %d after every bucket refilled, want 1", got)
	}
}

func TestEngineRateLimits(t *testing.T) {
	clock := newClock()
	e, err := New(Config{
		DefaultAllow: true,
		PerAgent:     &Limit{Rate: 1, Per: time.Second, Burst: 3},
		PerUser:      &Limit{Rate: 1, Per: time.Second, Burst: 2},
		PerAgentTool: &Limit{Rate: 1, Per: time.Second, Burst: 1},
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}

	// alice exhausts her own bucket through one agent...
	for range 2 {
		if d := e.CheckRequestRate("agent-a", "alice"); !d.Allowed {
			t.Fatalf("refused inside the burst: %+v", d)
		}
	}
	if d := e.CheckRequestRate("agent-a", "alice"); d.Allowed || d.Reason != ReasonRateUser || d.RetryAfter <= 0 {
		t.Fatalf("got %+v, want a per-user refusal with a retry hint", d)
	}
	// ...and stays limited when she switches agents.
	if d := e.CheckRequestRate("agent-b", "alice"); d.Reason != ReasonRateUser {
		t.Fatalf("got %+v, want the per-user limit to follow the user across agents", d)
	}
	// agent-a has spent its three tokens on alice, so bob is refused per agent.
	if d := e.CheckRequestRate("agent-a", "bob"); d.Reason != ReasonRateAgent {
		t.Fatalf("got %+v, want a per-agent refusal", d)
	}

	if d := e.CheckToolRate("agent-a", "up", "search"); !d.Allowed {
		t.Fatalf("first tool call refused: %+v", d)
	}
	if d := e.CheckToolRate("agent-a", "up", "search"); d.Reason != ReasonRateAgentTool {
		t.Fatalf("got %+v, want a per-agent-and-tool refusal", d)
	}
	if d := e.CheckToolRate("agent-a", "up", "fetch"); !d.Allowed {
		t.Fatal("another tool has its own bucket")
	}
	if d := e.CheckToolRate("agent-b", "up", "search"); !d.Allowed {
		t.Fatal("another agent has its own bucket")
	}

	clock.Advance(time.Second)
	if d := e.CheckToolRate("agent-a", "up", "search"); !d.Allowed {
		t.Fatal("refused after the bucket refilled")
	}
}

func TestLimiterIsSafeForConcurrentUse(t *testing.T) {
	clock := newClock()
	l, _ := NewLimiter(Limit{Rate: 1, Per: time.Hour, Burst: 100}, clock.Now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if ok, _ := l.Allow("k"); ok {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if allowed != 100 {
		t.Fatalf("allowed %d of 400 concurrent requests, want exactly the burst of 100", allowed)
	}
}
