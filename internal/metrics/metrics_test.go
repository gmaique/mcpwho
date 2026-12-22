package metrics

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	return rec.Body.String()
}

func TestCallMetrics(t *testing.T) {
	m := New(10, 10)
	m.Call("support-bot", "demo", "tools/call", "search", "ok", 20*time.Millisecond)
	m.Call("support-bot", "demo", "tools/call", "search", "ok", 30*time.Millisecond)
	m.Call("support-bot", "demo", "tools/list", "ignored", "ok", time.Millisecond)
	m.Call("support-bot", "demo", "made/up", "", "rpc_error", time.Millisecond)
	m.Denial("demo", "tool_denied")
	m.AuthFailure("expired")
	m.InFlight("demo", 1)
	m.AuditWritten(nil)
	m.AuditWritten(errors.New("disk full"))

	out := scrape(t, m)
	for _, want := range []string{
		`mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="ok",tool="search",upstream="demo"} 2`,
		`mcpwho_calls_total{agent="support-bot",method="tools/list",outcome="ok",tool="",upstream="demo"} 1`,
		`mcpwho_calls_total{agent="support-bot",method="other",outcome="rpc_error",tool="",upstream="demo"} 1`,
		`mcpwho_call_duration_seconds_count{method="tools/call",outcome="ok",upstream="demo"} 2`,
		`mcpwho_denials_total{reason="tool_denied",upstream="demo"} 1`,
		`mcpwho_auth_failures_total{reason="expired"} 1`,
		`mcpwho_in_flight_requests{upstream="demo"} 1`,
		`mcpwho_audit_records_total 1`,
		`mcpwho_audit_write_errors_total 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output lacks %s", want)
		}
	}
}

func TestNoUserLabel(t *testing.T) {
	m := New(10, 10)
	m.Call("support-bot", "demo", "tools/call", "search", "ok", time.Millisecond)
	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if !strings.HasPrefix(family.GetName(), "mcpwho_") {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "user" {
					t.Errorf("%s has a user label", family.GetName())
				}
			}
		}
	}
}

func TestLabelCardinalityIsCapped(t *testing.T) {
	m := New(2, 3)
	for i := range 50 {
		m.Call(fmt.Sprintf("agent-%d", i), "demo", "tools/call", fmt.Sprintf("tool-%d", i), "ok", time.Millisecond)
	}
	out := scrape(t, m)
	series := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "mcpwho_calls_total{") {
			series++
		}
	}
	// agent-0/tool-0, agent-1/tool-1, other/tool-2, other/other.
	if series != 4 {
		t.Fatalf("mcpwho_calls_total has %d series, want 4:\n%s", series, out)
	}
	if !strings.Contains(out, `mcpwho_calls_total{agent="other",method="tools/call",outcome="ok",tool="other",upstream="demo"} 47`) {
		t.Errorf("overflow series missing or miscounted")
	}
}
