// Package metrics exposes Prometheus metrics for the proxy.
//
// The end user is deliberately not a label anywhere: a deployment can have
// millions of users, and per-user questions are answered from the audit log.
// Agent and tool labels are capped as well, because tool names are chosen by
// callers.
package metrics

import (
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// OverflowLabel replaces label values beyond the configured cap.
const OverflowLabel = "other"

// Metrics holds the proxy's collectors.
type Metrics struct {
	registry *prometheus.Registry

	calls        *prometheus.CounterVec
	duration     *prometheus.HistogramVec
	denials      *prometheus.CounterVec
	authFailures *prometheus.CounterVec
	inFlight     *prometheus.GaugeVec
	auditRecords prometheus.Counter
	auditErrors  prometheus.Counter
	credentials  *prometheus.CounterVec

	agents *labelSet
	tools  *labelSet
}

// New returns Metrics registered on a private registry. maxAgents and
// maxTools bound the number of distinct values of those labels.
func New(maxAgents, maxTools int) *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcpwho_calls_total",
			Help: "MCP messages handled, by authenticated agent, upstream, method, tool and outcome.",
		}, []string{"agent", "upstream", "method", "tool", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "mcpwho_call_duration_seconds",
			Help:    "Time from receiving a message to finishing its response, streamed responses included.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120},
		}, []string{"upstream", "method", "outcome"}),
		denials: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcpwho_denials_total",
			Help: "Messages refused by policy, rate limiting or session binding, by reason.",
		}, []string{"upstream", "reason"}),
		authFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcpwho_auth_failures_total",
			Help: "Requests rejected before an identity was established, by reason.",
		}, []string{"reason"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "mcpwho_in_flight_requests",
			Help: "Requests currently being proxied, open SSE streams included.",
		}, []string{"upstream"}),
		auditRecords: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "mcpwho_audit_records_total",
			Help: "Records appended to the audit log.",
		}),
		auditErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "mcpwho_audit_write_errors_total",
			Help: "Audit records that could not be written.",
		}),
		credentials: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "mcpwho_upstream_credential_requests_total",
			Help: "Requests sent to an upstream, by the proxy credential used and how the upstream took it (ok, rate_limited, rejected).",
		}, []string{"upstream", "credential", "result"}),
		agents: newLabelSet(maxAgents),
		tools:  newLabelSet(maxTools),
	}
	m.registry.MustRegister(
		m.calls, m.duration, m.denials, m.authFailures, m.inFlight, m.auditRecords, m.auditErrors, m.credentials,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

// Handler serves the metrics in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// Registry exposes the underlying registry, for tests.
func (m *Metrics) Registry() *prometheus.Registry { return m.registry }

// Call records a finished message. tool is ignored unless method is
// tools/call.
func (m *Metrics) Call(agent, upstream, method, tool, outcome string, elapsed time.Duration) {
	if method != "tools/call" {
		tool = ""
	} else {
		tool = m.tools.label(tool)
	}
	method = knownMethod(method)
	m.calls.WithLabelValues(m.agents.label(agent), upstream, method, tool, outcome).Inc()
	m.duration.WithLabelValues(upstream, method, outcome).Observe(elapsed.Seconds())
}

// Denial records a refused message.
func (m *Metrics) Denial(upstream, reason string) {
	m.denials.WithLabelValues(upstream, reason).Inc()
}

// AuthFailure records a request rejected during authentication.
func (m *Metrics) AuthFailure(reason string) {
	m.authFailures.WithLabelValues(reason).Inc()
}

// InFlight adjusts the in-flight gauge for an upstream.
func (m *Metrics) InFlight(upstream string, delta float64) {
	m.inFlight.WithLabelValues(upstream).Add(delta)
}

// CredentialUse records one request sent to an upstream with one of the
// proxy's credentials. Credential names come from the configuration, so the
// label is bounded.
func (m *Metrics) CredentialUse(upstream, credential, result string) {
	if credential == "" {
		credential = "default"
	}
	m.credentials.WithLabelValues(upstream, credential, result).Inc()
}

// AuditWritten records the result of an audit append.
func (m *Metrics) AuditWritten(err error) {
	if err != nil {
		m.auditErrors.Inc()
		return
	}
	m.auditRecords.Inc()
}

// knownMethod keeps the method label to the protocol's own vocabulary. The
// method string comes from the request body, so anything unrecognized is
// folded into one value.
func knownMethod(method string) string {
	switch method {
	case "initialize", "ping", "server/discover",
		"tools/list", "tools/call",
		"resources/list", "resources/read", "resources/templates/list",
		"resources/subscribe", "resources/unsubscribe",
		"prompts/list", "prompts/get",
		"completion/complete", "logging/setLevel",
		"notifications/initialized", "notifications/cancelled",
		"notifications/progress", "notifications/roots/list_changed":
		return method
	case "":
		return "none"
	default:
		return OverflowLabel
	}
}

// labelSet admits the first max distinct values and maps the rest to
// OverflowLabel.
type labelSet struct {
	max  int
	mu   sync.Mutex
	seen map[string]struct{}
}

func newLabelSet(max int) *labelSet {
	if max <= 0 {
		max = 200
	}
	return &labelSet{max: max, seen: map[string]struct{}{}}
}

func (s *labelSet) label(value string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[value]; ok {
		return value
	}
	if len(s.seen) >= s.max {
		return OverflowLabel
	}
	s.seen[value] = struct{}{}
	return value
}
