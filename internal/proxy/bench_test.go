package proxy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/auth"
	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/mcp"
	"github.com/gmaique/mcpwho/internal/metrics"
	"github.com/gmaique/mcpwho/internal/policy"
	"github.com/gmaique/mcpwho/internal/session"
)

// BenchmarkToolsCall measures what the proxy adds to one tools/call: the same
// request is sent straight to an upstream and through mcpwho in front of it,
// one at a time over a kept-alive loopback connection. The difference between
// the two is the proxy: an ES256 access token verified, policy and rate
// limits evaluated, an ES256 identity assertion signed, a second HTTP hop,
// the response inspected, and an audit record hashed and written to a file.
//
//	go test ./internal/proxy -run '^$' -bench ToolsCall -benchtime 5s
//
// It says nothing about load: there is one client and no concurrency.
func BenchmarkToolsCall(b *testing.B) {
	const (
		body  = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}`
		reply = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}],"isError":false,"resultType":"complete"}}`
	)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, reply)
	})
	upstreamSrv := httptest.NewServer(upstream)
	b.Cleanup(upstreamSrv.Close)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	validator, err := auth.NewValidator(auth.Options{
		Issuer:     testIssuer,
		StaticKeys: []auth.StaticKey{{ID: "bench", Algorithm: "ES256", Public: &key.PublicKey}},
	})
	if err != nil {
		b.Fatal(err)
	}

	server := httptest.NewUnstartedServer(nil)
	baseURL := "http://" + server.Listener.Addr().String()
	signer, err := identity.NewSigner(nil, baseURL, time.Minute, nil)
	if err != nil {
		b.Fatal(err)
	}
	target, _ := url.Parse(upstreamSrv.URL)
	headers := http.Header{"Authorization": {"Bearer " + upstreamToken}}
	route, err := NewRoute("demo", "/mcp/demo", baseURL, target, headers, nil, 0, nil, upstreamSrv.Client())
	if err != nil {
		b.Fatal(err)
	}
	// A policy with something to evaluate: a group, two rules and a limit
	// high enough never to refuse.
	engine, err := policy.New(policy.Config{
		Groups: map[string][]string{"staff": {"*@example.com"}},
		Rules: []policy.Rule{
			{Groups: []string{"staff"}, Allow: []string{"echo", "add", "search_*"}},
			{Agents: []string{"*"}, Deny: []string{"delete_*"}},
		},
		PerAgentTool: &policy.Limit{Rate: 1e9, Per: time.Second, Burst: 1e9},
	}, time.Now)
	if err != nil {
		b.Fatal(err)
	}
	writer, err := audit.Open(filepath.Join(b.TempDir(), "audit.jsonl"), false)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { writer.Close() })
	proxy, err := New(Options{
		Routes:               []*Route{route},
		Validator:            validator,
		Signer:               signer,
		Policy:               engine,
		Audit:                writer,
		Metrics:              metrics.New(50, 50),
		Sessions:             session.NewStore(time.Hour, 100, nil),
		AuthorizationServers: []string{testIssuer},
	})
	if err != nil {
		b.Fatal(err)
	}
	server.Config.Handler = proxy
	server.Start()
	b.Cleanup(server.Close)

	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": testIssuer, "aud": baseURL + "/mcp/demo", "sub": "ana@example.com", "client_id": "bench-client",
		"exp": time.Now().Add(time.Hour).Unix(), "jti": "bench",
	})
	tok.Header["kid"] = "bench"
	token, err := tok.SignedString(key)
	if err != nil {
		b.Fatal(err)
	}

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 4}}
	b.Cleanup(client.CloseIdleConnections)
	call := func(b *testing.B, endpoint, bearer string) {
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader([]byte(body)))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set(mcp.HeaderProtocolVersion, mcp.RevisionStateless)
		req.Header.Set(mcp.HeaderMethod, "tools/call")
		req.Header.Set(mcp.HeaderName, "echo")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !bytes.Equal(got, []byte(reply)) {
			b.Fatalf("status %d: %s", resp.StatusCode, got)
		}
	}

	b.Run("direct", func(b *testing.B) {
		for b.Loop() {
			call(b, upstreamSrv.URL, upstreamToken)
		}
	})
	b.Run("through_mcpwho", func(b *testing.B) {
		for b.Loop() {
			call(b, baseURL+"/mcp/demo", token)
		}
	})
}
