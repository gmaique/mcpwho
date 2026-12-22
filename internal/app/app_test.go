package app

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/audit"
	"github.com/gmaique/mcpwho/internal/config"
	"github.com/gmaique/mcpwho/internal/testserver"
)

const secret = "0123456789abcdef0123456789abcdef"

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func token(t *testing.T, audience string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": "https://idp.example.com", "aud": audience, "sub": "alice", "client_id": "support-bot",
		"exp": time.Now().Add(time.Minute).Unix(),
	})
	tok.Header["kid"] = "dev"
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready", url)
}

// A stream that outlives the grace period is cut at shutdown, and its audit
// record is on disk before Run returns.
func TestRunServesAndShutsDownGracefully(t *testing.T) {
	step := make(chan struct{})
	upstream := httptest.NewServer(testserver.New(testserver.Options{RequireBearer: "up", Step: step}))
	defer upstream.Close()

	listen, admin := freeAddr(t), freeAddr(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	doc := fmt.Sprintf(`
listen: %s
admin_listen: %s
public_url: http://%s
auth:
  issuer: https://idp.example.com
  static_keys:
    - {kid: dev, algorithm: HS256, secret: %s}
upstreams:
  - {name: demo, prefix: /mcp/demo, url: "%s", bearer_token: up}
audit:
  path: %s
server:
  shutdown_timeout: 200ms
  read_timeout: 100ms
`, listen, admin, listen, secret, upstream.URL, auditPath)
	cfg, err := config.Parse([]byte(doc), os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	ctx, shutdown := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitReady(t, "http://"+admin+"/healthz")

	// Metrics live on the admin listener only.
	resp, err := http.Get("http://" + listen + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("/metrics on the public listener: status %d, want 404 when admin_listen is set", resp.StatusCode)
	}

	endpoint := "http://" + listen + "/mcp/demo"
	post := func(body, method, name string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token(t, endpoint))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		if name != "" {
			req.Header.Set("Mcp-Name", name)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp = post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`, "tools/call", "echo")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte("hi")) {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}

	stream := post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"countdown","arguments":{"from":3}}}`, "tools/call", "countdown")
	defer stream.Body.Close()
	reader := bufio.NewReader(stream.Body)
	if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "event:") {
		t.Fatalf("first line of the stream = %q, %v", line, err)
	}

	// The stream must survive longer than the body read timeout: that
	// timeout bounds the request body, not the response.
	time.Sleep(300 * time.Millisecond)
	step <- struct{}{}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("stream was cut after the body read timeout: %v", err)
		}
		if strings.Contains(line, `"progress":2`) {
			break
		}
	}

	metrics, err := http.Get("http://" + admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(metrics.Body)
	metrics.Body.Close()
	for _, want := range []string{
		`mcpwho_calls_total{agent="support-bot",method="tools/call",outcome="ok",tool="echo",upstream="demo"} 1`,
		`mcpwho_in_flight_requests{upstream="demo"} 1`,
	} {
		if !strings.Contains(string(text), want) {
			t.Errorf("metrics lack %s", want)
		}
	}

	shutdown()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after shutdown")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	file, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var records []audit.Record
	if _, err := audit.Verify(file, func(r audit.Record) { records = append(records, r) }); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("audit log has %d records, want 2", len(records))
	}
	if cut := records[1]; cut.Name != "countdown" || cut.Outcome != audit.OutcomeCancelled || !cut.Streamed {
		t.Errorf("record of the stream cut at shutdown = %+v", cut)
	}
}

func TestNewReportsBrokenConfiguration(t *testing.T) {
	base := func(extra string) *config.Config {
		doc := fmt.Sprintf(`
public_url: http://127.0.0.1:1
auth:
  issuer: https://idp.example.com
  static_keys:
    - {kid: dev, algorithm: HS256, secret: %s}
upstreams:
  - {name: demo, prefix: /mcp/demo, url: "http://127.0.0.1:2/mcp"}
audit:
  path: %s
%s`, secret, filepath.Join(t.TempDir(), "audit.jsonl"), extra)
		cfg, err := config.Parse([]byte(doc), os.LookupEnv)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	log := slog.New(slog.DiscardHandler)

	t.Run("short HS256 secret", func(t *testing.T) {
		cfg := base("")
		cfg.Auth.StaticKeys[0].Secret = "short"
		if _, err := New(cfg, log); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("missing signing key file", func(t *testing.T) {
		if _, err := New(base("identity_header:\n  signing_key_file: /nonexistent/key.pem\n"), log); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("rule without agents", func(t *testing.T) {
		if _, err := New(base("policy:\n  rules:\n    - allow: [x]\n"), log); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("audit path is a directory", func(t *testing.T) {
		cfg := base("")
		cfg.Audit.Path = t.TempDir()
		if _, err := New(cfg, log); err == nil {
			t.Fatal("expected an error")
		}
	})
}
