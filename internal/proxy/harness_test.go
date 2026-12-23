package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/jwks"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/metrics"
	"github.com/gmaique/mcpwho/internal/policy"
	"github.com/gmaique/mcpwho/internal/session"
	"github.com/gmaique/mcpwho/internal/testserver"
)

const (
	testIssuer        = "https://idp.example.com"
	upstreamToken     = "upstream-credential-of-the-proxy"
	stateless         = mcp.RevisionStateless
	legacy            = "2025-06-18"
	identityHeaderKey = "X-Mcpwho-Identity"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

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

type harnessOptions struct {
	policy          policy.Config
	upstream        testserver.Options
	upstreamHandler http.Handler
	logArguments    bool
	requiredScopes  []string
	bindUnknown     bool
	maxRequestBytes int64
	maxInspectBytes int
	audit           Appender
	refuseOnAudit   bool
	noSigner        bool
	allowedOrigins  []string
	// credentials replaces the single upstream credential with a pool.
	credentials []Credential
	cooldown    time.Duration
}

type harness struct {
	t         *testing.T
	upstream  *testserver.Server
	proxy     *Proxy
	server    *httptest.Server
	baseURL   string
	endpoint  string
	resource  string
	auditPath string
	writer    *audit.Writer
	metrics   *metrics.Metrics
	signer    *identity.Signer
	clock     *fakeClock
}

func newHarness(t *testing.T, opts harnessOptions) *harness {
	t.Helper()
	h := &harness{t: t, clock: &fakeClock{now: time.Unix(1_800_000_000, 0)}}

	opts.upstream.RequireBearer = upstreamToken
	h.upstream = testserver.New(opts.upstream)
	var upstreamHandler http.Handler = h.upstream
	if opts.upstreamHandler != nil {
		upstreamHandler = opts.upstreamHandler
	}
	upstreamSrv := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstreamSrv.Close)

	h.server = httptest.NewUnstartedServer(nil)
	h.baseURL = "http://" + h.server.Listener.Addr().String()
	h.endpoint = h.baseURL + "/mcp/demo"
	h.resource = h.endpoint

	validator, err := auth.NewValidator(auth.Options{
		Issuer:     testIssuer,
		StaticKeys: []auth.StaticKey{{ID: "dev", Algorithm: "HS256", Secret: testSecret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.noSigner {
		h.signer, err = identity.NewSigner(nil, h.baseURL, time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	target, _ := url.Parse(upstreamSrv.URL)
	headers := http.Header{}
	if len(opts.credentials) == 0 {
		headers.Set("Authorization", "Bearer "+upstreamToken)
	}
	route, err := NewRoute("demo", "/mcp/demo", h.baseURL, target, headers, opts.credentials, opts.cooldown, nil, upstreamSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewRoute("other", "/mcp/other", h.baseURL, target, headers, opts.credentials, opts.cooldown, nil, upstreamSrv.Client())
	if err != nil {
		t.Fatal(err)
	}

	engine, err := policy.New(opts.policy, h.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	h.auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	h.writer, err = audit.Open(h.auditPath, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.writer.Close() })
	var sink Appender = h.writer
	if opts.audit != nil {
		sink = opts.audit
	}
	h.metrics = metrics.New(50, 50)

	// Cooldowns are tested against the fake clock. Other tests measure real
	// durations, so they keep the real one.
	var now func() time.Time
	if len(opts.credentials) > 0 {
		now = h.clock.Now
	}
	h.proxy, err = New(Options{
		Routes:               []*Route{route, other},
		Validator:            validator,
		Signer:               h.signer,
		Policy:               engine,
		Audit:                sink,
		RefuseOnAuditFailure: opts.refuseOnAudit,
		Metrics:              h.metrics,
		Sessions:             session.NewStore(time.Hour, 100, nil),
		Now:                  now,
		BindUnknownSessions:  opts.bindUnknown,
		AllowedOrigins:       opts.allowedOrigins,
		RequiredScopes:       opts.requiredScopes,
		AuthorizationServers: []string{testIssuer},
		ScopesSupported:      opts.requiredScopes,
		MaxRequestBytes:      opts.maxRequestBytes,
		MaxInspectBytes:      opts.maxInspectBytes,
		LogArgumentValues:    opts.logArguments,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.server.Config.Handler = h.proxy
	h.server.Start()
	t.Cleanup(h.server.Close)
	return h
}

var allowAll = policy.Config{DefaultAllow: true}

type tokenOptions struct {
	agent, user string
	audience    string
	scope       string
	expiresIn   time.Duration
	act         map[string]any
}

func (h *harness) token(agent, user string) string {
	return h.tokenWith(tokenOptions{agent: agent, user: user})
}

func (h *harness) tokenWith(o tokenOptions) string {
	h.t.Helper()
	if o.audience == "" {
		o.audience = h.resource
	}
	if o.expiresIn == 0 {
		o.expiresIn = 5 * time.Minute
	}
	claims := jwt.MapClaims{
		"iss": testIssuer, "aud": o.audience, "sub": o.user, "client_id": o.agent,
		"exp": time.Now().Add(o.expiresIn).Unix(), "jti": "jti-" + o.agent + "-" + o.user,
	}
	if o.scope != "" {
		claims["scope"] = o.scope
	}
	if o.act != nil {
		claims["act"] = o.act
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tok.Header["kid"] = "dev"
	signed, err := tok.SignedString(testSecret)
	if err != nil {
		h.t.Fatal(err)
	}
	return signed
}

// request describes one MCP call through the proxy. In the stateless
// revision the mirrored headers are derived from the body unless a test
// sets them itself.
type request struct {
	token    string
	revision string
	body     string
	headers  map[string]string
	url      string
	ctx      context.Context
}

func (h *harness) send(req request) *http.Response {
	h.t.Helper()
	if req.url == "" {
		req.url = h.endpoint
	}
	if req.ctx == nil {
		req.ctx = context.Background()
	}
	httpReq, err := http.NewRequestWithContext(req.ctx, http.MethodPost, req.url, bytes.NewReader([]byte(req.body)))
	if err != nil {
		h.t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	if req.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+req.token)
	}
	if req.revision != "" {
		httpReq.Header.Set(mcp.HeaderProtocolVersion, req.revision)
	}
	if mcp.MirrorsHeaders(req.revision) {
		var parsed struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal([]byte(req.body), &parsed)
		httpReq.Header.Set(mcp.HeaderMethod, parsed.Method)
		if parsed.Params.Name != "" {
			httpReq.Header.Set(mcp.HeaderName, parsed.Params.Name)
		}
	}
	for k, v := range req.headers {
		if v == "" {
			httpReq.Header.Del(k)
		} else {
			httpReq.Header.Set(k, v)
		}
	}
	resp, err := h.server.Client().Do(httpReq)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

type rpcResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

func (h *harness) decode(resp *http.Response) rpcResponse {
	h.t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	var out rpcResponse
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("response is not JSON-RPC (status %d): %q", resp.StatusCode, body)
	}
	return out
}

// records returns the audit log, after checking that it is a valid chain.
func (h *harness) records() []audit.Record {
	h.t.Helper()
	h.proxy.Wait()
	return h.recordsWritten()
}

// recordsWritten reads the log without waiting for requests in flight.
func (h *harness) recordsWritten() []audit.Record {
	h.t.Helper()
	file, err := os.Open(h.auditPath)
	if err != nil {
		h.t.Fatal(err)
	}
	defer file.Close()
	var out []audit.Record
	if _, err := audit.Verify(file, func(r audit.Record) { out = append(out, r) }); err != nil {
		h.t.Fatalf("audit log written by the proxy does not verify: %v", err)
	}
	return out
}

func (h *harness) lastRecord() audit.Record {
	h.t.Helper()
	records := h.records()
	if len(records) == 0 {
		h.t.Fatal("no audit record was written")
	}
	return records[len(records)-1]
}

func (h *harness) verifier() identity.Verifier {
	return identity.Verifier{
		Issuer:   h.baseURL,
		Audience: "demo",
		Lookup: func(ctx context.Context, kid string) (jwks.Key, error) {
			remote := jwks.NewRemote(h.baseURL+JWKSPath, jwks.RemoteOptions{Client: h.server.Client()})
			return remote.Lookup(ctx, kid)
		},
	}
}

func callBody(id int, tool, args string) string {
	if args == "" {
		args = "{}"
	}
	return `{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
