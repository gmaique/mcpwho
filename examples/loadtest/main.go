// Command loadtest signs a number of people in to a running mcpwho and has
// each of them call a tool at a steady pace, then prints how long the calls
// took. Every person goes through the whole sign-in (client registration,
// the consent page, the identity provider, the token exchange) with its own
// cookies and its own e-mail address, so the per-person paths (policy, rate
// limits, sessions, audit) all see distinct identities.
//
// It only works against the stand-in identity provider of this repository
// (examples/fakeidp), whose sign-in form it fills in. See docs/load.md.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	redirectURI     = "http://127.0.0.1:1/callback" // never fetched: redirects are read, not followed
	sessionRevision = "2025-11-25"
)

type options struct {
	endpoint string
	users    int
	duration time.Duration
	interval time.Duration
	tool     string
	domain   string
	signers  int
}

func main() {
	var o options
	flag.StringVar(&o.endpoint, "url", "http://127.0.0.1:18080/mcp", "MCP address served by mcpwho")
	flag.IntVar(&o.users, "users", 100, "people signed in at once")
	flag.DurationVar(&o.duration, "duration", 30*time.Second, "how long they keep calling")
	flag.DurationVar(&o.interval, "interval", time.Second, "pause between one person's calls; 0 calls as fast as answers come")
	flag.StringVar(&o.tool, "tool", "demo__echo", "tool to call")
	flag.StringVar(&o.domain, "domain", "example.com", "domain of the e-mail addresses signed in")
	flag.IntVar(&o.signers, "sign-in-concurrency", 50, "sign-ins in flight at once")
	flag.Parse()
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "loadtest:", err)
		os.Exit(1)
	}
}

func run(o options) error {
	transport := &http.Transport{
		MaxIdleConns:        o.users + 100,
		MaxIdleConnsPerHost: o.users + 100,
		IdleConnTimeout:     2 * time.Minute,
	}
	meta, err := discover(transport, o.endpoint)
	if err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	clientID, err := register(transport, meta.Registration)
	if err != nil {
		return fmt.Errorf("client registration: %w", err)
	}

	people := make([]*person, o.users)
	signIns := make([]time.Duration, o.users)
	failures := newCounter()
	gate := make(chan struct{}, o.signers)
	var wg sync.WaitGroup
	signInStart := time.Now()
	for i := range people {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			email := fmt.Sprintf("load%05d@%s", i+1, o.domain)
			began := time.Now()
			p, err := signIn(transport, meta, clientID, o.endpoint, email)
			if err != nil {
				failures.add("sign-in: " + err.Error())
				return
			}
			if err := p.open(); err != nil {
				failures.add("initialize: " + err.Error())
				return
			}
			signIns[i] = time.Since(began)
			people[i] = p
		}(i)
	}
	wg.Wait()
	signInWall := time.Since(signInStart)

	var ready []*person
	var signInTimes []time.Duration
	for i, p := range people {
		if p != nil {
			ready = append(ready, p)
			signInTimes = append(signInTimes, signIns[i])
		}
	}
	fmt.Printf("signed in      %d of %d people in %s (%d at a time)\n", len(ready), o.users, signInWall.Round(time.Millisecond), o.signers)
	if len(signInTimes) > 0 {
		fmt.Printf("one sign-in    p50 %s  p99 %s  (registration reused; consent, provider, token, initialize)\n",
			ms(percentile(signInTimes, 0.50)), ms(percentile(signInTimes, 0.99)))
	}
	if len(ready) == 0 {
		failures.print()
		return errors.New("nobody could sign in")
	}

	ramp := o.interval
	if ramp <= 0 {
		ramp = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.duration)
	defer cancel()
	results := make([][]time.Duration, len(ready))
	callStart := time.Now()
	for i, p := range ready {
		wg.Add(1)
		go func(i int, p *person) {
			defer wg.Done()
			// Spread the first calls, so that people neither call on the
			// same tick nor open their connections in the same instant
			// (a burst of new connections overflows the listen queue and
			// measures the operating system, not the proxy).
			if !sleep(ctx, time.Duration(int64(ramp)*int64(i)/int64(len(ready)))) {
				return
			}
			for n := 0; ctx.Err() == nil; n++ {
				began := time.Now()
				err := p.call(ctx, o.tool, n)
				took := time.Since(began)
				if ctx.Err() != nil {
					return // cut off by the end of the run, not an answer
				}
				if err != nil {
					failures.add("call: " + err.Error())
				} else {
					results[i] = append(results[i], took)
				}
				if o.interval > 0 && !sleep(ctx, o.interval-took) {
					return
				}
			}
		}(i, p)
	}
	wg.Wait()
	wall := time.Since(callStart)

	var all []time.Duration
	for _, r := range results {
		all = append(all, r...)
	}
	failed := failures.total("call: ")
	fmt.Printf("calls          %d answered, %d failed, in %s: %.0f per second\n", len(all), failed, wall.Round(time.Millisecond), float64(len(all))/wall.Seconds())
	if len(all) > 0 {
		fmt.Printf("one call       p50 %s  p95 %s  p99 %s  max %s\n",
			ms(percentile(all, 0.50)), ms(percentile(all, 0.95)), ms(percentile(all, 0.99)), ms(percentile(all, 1)))
	}
	failures.print()
	return nil
}

// sleep waits for d, or returns false if the run ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type metadata struct {
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Registration  string `json:"registration_endpoint"`
}

// discover follows the same two documents an MCP client does: the protected
// resource metadata of the address, then the authorization server's.
func discover(rt http.RoundTripper, endpoint string) (metadata, error) {
	var meta metadata
	u, err := url.Parse(endpoint)
	if err != nil {
		return meta, err
	}
	client := &http.Client{Transport: rt, Timeout: 10 * time.Second}
	var resource struct {
		Servers []string `json:"authorization_servers"`
	}
	resourceURL := u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.Path
	if err := getJSON(client, resourceURL, &resource); err != nil {
		return meta, err
	}
	if len(resource.Servers) == 0 {
		return meta, fmt.Errorf("%s names no authorization server", resourceURL)
	}
	if err := getJSON(client, strings.TrimSuffix(resource.Servers[0], "/")+"/.well-known/oauth-authorization-server", &meta); err != nil {
		return meta, err
	}
	if meta.Authorization == "" || meta.Token == "" || meta.Registration == "" {
		return meta, errors.New("authorization server metadata is incomplete")
	}
	return meta, nil
}

func getJSON(client *http.Client, target string, into any) error {
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", target, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into)
}

func register(rt http.RoundTripper, endpoint string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"client_name":                "mcpwho load test",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	client := &http.Client{Transport: rt, Timeout: 10 * time.Second}
	resp, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil || out.ClientID == "" {
		return "", fmt.Errorf("status %d and no client_id", resp.StatusCode)
	}
	return out.ClientID, nil
}

// person is one signed-in identity with an open MCP session.
type person struct {
	client   *http.Client
	endpoint string
	token    string
	session  string
}

var (
	fieldID     = regexp.MustCompile(`name="id" value="([^"]+)"`)
	fieldCSRF   = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	fieldAction = regexp.MustCompile(`<form method="post" action="([^"]+)"`)
)

// signIn plays the browser: it opens the consent page, approves, fills in
// the stand-in provider's form, and exchanges the resulting code.
func signIn(rt http.RoundTripper, meta metadata, clientID, endpoint, email string) (*person, error) {
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{
		Transport: rt, Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	verifier := randomString()
	state := randomString()
	sum := sha256.Sum256([]byte(verifier))
	authorize := meta.Authorization + "?" + url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"state": {state}, "scope": {"mcp:call"}, "resource": {endpoint},
	}.Encode()

	status, page, _, err := fetch(browser, http.MethodGet, authorize, nil)
	if err != nil {
		return nil, err
	}
	id, csrf, action := fieldID.FindStringSubmatch(page), fieldCSRF.FindStringSubmatch(page), fieldAction.FindStringSubmatch(page)
	if status != http.StatusOK || id == nil || csrf == nil || action == nil {
		return nil, fmt.Errorf("consent page: status %d", status)
	}
	base, _ := url.Parse(meta.Authorization)
	consent, err := base.Parse(action[1])
	if err != nil {
		return nil, err
	}
	status, _, toProvider, err := fetch(browser, http.MethodPost, consent.String(), url.Values{"id": {id[1]}, "csrf": {csrf[1]}, "action": {"approve"}})
	if err != nil {
		return nil, err
	}
	if toProvider == nil {
		return nil, fmt.Errorf("approving: status %d and no redirect", status)
	}

	// The stand-in provider's form: the request's own parameters, the
	// address to sign in as and the organization it belongs to.
	q := toProvider.Query()
	form := url.Values{"email": {email}, "hd": {email[strings.LastIndex(email, "@")+1:]}}
	for _, name := range []string{"client_id", "redirect_uri", "state", "nonce"} {
		form.Set(name, q.Get(name))
	}
	providerForm := *toProvider
	providerForm.RawQuery = ""
	status, _, back, err := fetch(browser, http.MethodPost, providerForm.String(), form)
	if err != nil {
		return nil, err
	}
	if back == nil {
		return nil, fmt.Errorf("provider: status %d and no redirect", status)
	}
	status, _, toClient, err := fetch(browser, http.MethodGet, back.String(), nil)
	if err != nil {
		return nil, err
	}
	if toClient == nil || toClient.Query().Get("code") == "" || toClient.Query().Get("state") != state {
		return nil, fmt.Errorf("callback: status %d and no code", status)
	}

	status, body, _, err := fetch(browser, http.MethodPost, meta.Token, url.Values{
		"grant_type": {"authorization_code"}, "code": {toClient.Query().Get("code")}, "redirect_uri": {redirectURI},
		"client_id": {clientID}, "code_verifier": {verifier}, "resource": {endpoint},
	})
	if err != nil {
		return nil, err
	}
	var tokens struct {
		Access string `json:"access_token"`
	}
	if json.Unmarshal([]byte(body), &tokens) != nil || tokens.Access == "" {
		return nil, fmt.Errorf("token: status %d", status)
	}
	return &person{
		client:   &http.Client{Transport: rt, Timeout: 30 * time.Second},
		endpoint: endpoint,
		token:    tokens.Access,
	}, nil
}

// fetch makes one request without following redirects and returns the
// status, the body, and where the response redirects to, if anywhere.
func fetch(client *http.Client, method, target string, form url.Values) (int, string, *url.URL, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return 0, "", nil, err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, "", nil, err
	}
	var next *url.URL
	if location := resp.Header.Get("Location"); location != "" {
		if next, err = resp.Request.URL.Parse(location); err != nil {
			return 0, "", nil, err
		}
	}
	return resp.StatusCode, string(raw), next, nil
}

func randomString() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// open starts the MCP session the calls are made in.
func (p *person) open() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, session, err := p.rpc(ctx, 1, "initialize", map[string]any{
		"protocolVersion": sessionRevision,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcpwho-loadtest", "version": "1"},
	})
	if err != nil {
		return err
	}
	p.session = session
	_, _, err = p.rpc(ctx, nil, "notifications/initialized", nil)
	return err
}

func (p *person) call(ctx context.Context, tool string, n int) error {
	result, _, err := p.rpc(ctx, n+10, "tools/call", map[string]any{
		"name": tool, "arguments": map[string]any{"text": "hello"},
	})
	if err != nil {
		return err
	}
	var out struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(result, &out) == nil && out.IsError {
		return errors.New("the tool reported an error")
	}
	return nil
}

// rpc sends one JSON-RPC message and returns its result and the session id
// of the response, if it carries one. A nil id makes it a notification.
func (p *person) rpc(ctx context.Context, id any, method string, params any) (json.RawMessage, string, error) {
	message := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		message["id"] = id
	}
	if params != nil {
		message["params"] = params
	}
	body, _ := json.Marshal(message)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if p.session != "" {
		req.Header.Set("Mcp-Session-Id", p.session)
		req.Header.Set("MCP-Protocol-Version", sessionRevision)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, "", errors.New(transportError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", errors.New(transportError(err))
	}
	session := resp.Header.Get("Mcp-Session-Id")
	if id == nil {
		if resp.StatusCode >= 300 {
			return nil, session, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil, session, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, session, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// An answer is either a JSON document or an SSE stream whose last
	// data line is the JSON document.
	payload := raw
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		payload = nil
		for line := range bytes.SplitSeq(raw, []byte("\n")) {
			if rest, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				payload = bytes.TrimSpace(rest)
			}
		}
	}
	var answer struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		return nil, session, errors.New("unreadable answer")
	}
	if answer.Error != nil {
		return nil, session, fmt.Errorf("JSON-RPC %d %s", answer.Error.Code, answer.Error.Message)
	}
	return answer.Result, session, nil
}

// transportError reduces a network error to its kind, so that a thousand of
// them group into one line of the summary.
func transportError(err error) string {
	var netErr interface{ Timeout() bool }
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	text := err.Error()
	if i := strings.LastIndex(text, ": "); i >= 0 {
		text = text[i+2:]
	}
	return "network: " + text
}

type counter struct {
	mu     sync.Mutex
	counts map[string]int
}

func newCounter() *counter { return &counter{counts: map[string]int{}} }

func (c *counter) add(what string) {
	c.mu.Lock()
	c.counts[what]++
	c.mu.Unlock()
}

func (c *counter) total(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for what, count := range c.counts {
		if strings.HasPrefix(what, prefix) {
			n += count
		}
	}
	return n
}

func (c *counter) print() {
	c.mu.Lock()
	defer c.mu.Unlock()
	kinds := make([]string, 0, len(c.counts))
	for what := range c.counts {
		kinds = append(kinds, what)
	}
	sort.Strings(kinds)
	for _, what := range kinds {
		fmt.Printf("failure        %6d  %s\n", c.counts[what], what)
	}
}

func percentile(values []time.Duration, p float64) time.Duration {
	sorted := append([]time.Duration(nil), values...)
	slices.Sort(sorted)
	index := int(float64(len(sorted))*p+0.5) - 1
	return sorted[min(max(index, 0), len(sorted)-1)]
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}
