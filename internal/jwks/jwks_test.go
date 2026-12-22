package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustJWK(t *testing.T, kid string, pub any) JWK {
	t.Helper()
	jwk, err := FromPublicKey(kid, pub)
	if err != nil {
		t.Fatal(err)
	}
	return jwk
}

func TestParseRoundTrip(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(Set{Keys: []JWK{
		mustJWK(t, "r1", &rsaKey.PublicKey),
		mustJWK(t, "e1", &ecKey.PublicKey),
		{Kty: "OKP", Kid: "ed", Crv: "Ed25519", X: "AAAA"},
		{Kty: "EC", Kid: "p384", Crv: "P-384", X: "AAAA", Y: "AAAA"},
		func() JWK { j := mustJWK(t, "enc", &rsaKey.PublicKey); j.Use = "enc"; return j }(),
	}})
	if err != nil {
		t.Fatal(err)
	}

	keys, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d usable keys, want 2 (unsupported and encryption keys are skipped)", len(keys))
	}
	if got := keys[0].Public.(*rsa.PublicKey); !got.Equal(&rsaKey.PublicKey) || keys[0].Algorithm != "RS256" {
		t.Errorf("RSA key did not round-trip")
	}
	if got := keys[1].Public.(*ecdsa.PublicKey); !got.Equal(&ecKey.PublicKey) || keys[1].Algorithm != "ES256" {
		t.Errorf("EC key did not round-trip")
	}
}

// One unusable entry must not take the usable ones down with it.
func TestParseSkipsBrokenKeys(t *testing.T) {
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	goodJWK, _ := json.Marshal(mustJWK(t, "good", &good.PublicKey))
	broken := map[string]string{
		"small rsa modulus": `{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}`,
		"point off curve":   `{"kty":"EC","kid":"a","crv":"P-256","x":"AQ","y":"AQ"}`,
		"missing exponent":  `{"kty":"RSA","kid":"a","n":"AQAB"}`,
		"bad base64":        `{"kty":"EC","kid":"a","crv":"P-256","x":"***","y":"AQ"}`,
	}
	for name, jwk := range broken {
		t.Run(name, func(t *testing.T) {
			keys, err := Parse([]byte(`{"keys":[` + jwk + `,` + string(goodJWK) + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != 1 || keys[0].ID != "good" {
				t.Fatalf("keys = %+v, want only the good one", keys)
			}
		})
	}
	if _, err := Parse([]byte(`{`)); err == nil {
		t.Fatal("a document that is not JSON must be an error")
	}
}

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

func TestRemoteRefreshesOnUnknownKeyAndThrottles(t *testing.T) {
	first, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	second, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	var fetches atomic.Int32
	var mu sync.Mutex
	published := Set{Keys: []JWK{mustJWK(t, "k1", &first.PublicKey)}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(published)
	}))
	defer srv.Close()

	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	remote := NewRemote(srv.URL, RemoteOptions{
		Client: srv.Client(), CacheTTL: time.Hour, MinRefreshInterval: 30 * time.Second, Now: clock.Now,
	})
	ctx := context.Background()

	if _, err := remote.Lookup(ctx, "k1"); err != nil {
		t.Fatalf("lookup k1: %v", err)
	}
	if _, err := remote.Lookup(ctx, "k1"); err != nil {
		t.Fatalf("lookup k1 again: %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 (second lookup must be served from cache)", got)
	}

	// An unknown kid right after a fetch must not trigger another one.
	if _, err := remote.Lookup(ctx, "k2"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("lookup k2 = %v, want ErrKeyNotFound", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 (refresh is throttled)", got)
	}

	// The provider rotates: k2 appears.
	mu.Lock()
	published = Set{Keys: []JWK{mustJWK(t, "k1", &first.PublicKey), mustJWK(t, "k2", &second.PublicKey)}}
	mu.Unlock()

	clock.Advance(31 * time.Second)
	key, err := remote.Lookup(ctx, "k2")
	if err != nil {
		t.Fatalf("lookup k2 after rotation: %v", err)
	}
	if !key.Public.(*ecdsa.PublicKey).Equal(&second.PublicKey) {
		t.Fatal("k2 resolved to the wrong key")
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}

	// Made-up kids cannot force a fetch per request.
	for range 20 {
		_, _ = remote.Lookup(ctx, "made-up")
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2 after a burst of unknown kids", got)
	}

	clock.Advance(2 * time.Hour)
	if _, err := remote.Lookup(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	if got := fetches.Load(); got != 3 {
		t.Fatalf("fetches = %d, want 3 after the cache expired", got)
	}
}

func TestRemoteKeepsServingCachedKeysWhenProviderIsDown(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(Set{Keys: []JWK{mustJWK(t, "k1", &key.PublicKey)}})
	}))
	defer srv.Close()

	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	remote := NewRemote(srv.URL, RemoteOptions{Client: srv.Client(), CacheTTL: time.Minute, Now: clock.Now})
	if _, err := remote.Lookup(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	clock.Advance(time.Hour)
	if _, err := remote.Lookup(context.Background(), "k1"); err != nil {
		t.Fatalf("cached key must survive a failed refresh: %v", err)
	}
}

// With the provider down and the cache expired, lookups keep being answered
// from memory and only one fetch per interval is attempted.
func TestRemoteDoesNotRefetchOnEveryLookupWhenStale(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var down atomic.Bool
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		if down.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(Set{Keys: []JWK{mustJWK(t, "k1", &key.PublicKey)}})
	}))
	defer srv.Close()

	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	remote := NewRemote(srv.URL, RemoteOptions{
		Client: srv.Client(), CacheTTL: time.Minute, MinRefreshInterval: 30 * time.Second, Now: clock.Now,
	})
	ctx := context.Background()
	if _, err := remote.Lookup(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	clock.Advance(time.Hour)
	for range 20 {
		if _, err := remote.Lookup(ctx, "k1"); err != nil {
			t.Fatalf("cached key was not served: %v", err)
		}
		_, _ = remote.Lookup(ctx, "unknown")
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2 (the first load and one failed refresh)", got)
	}
	clock.Advance(31 * time.Second)
	_, _ = remote.Lookup(ctx, "k1")
	if got := fetches.Load(); got != 3 {
		t.Fatalf("fetches = %d, want 3 after the interval passed", got)
	}
}

// A provider that is down at startup is retried once per interval, not once
// per request.
func TestRemoteThrottlesTheFirstLoadToo(t *testing.T) {
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	clock := &fakeClock{now: time.Unix(1_800_000_000, 0)}
	remote := NewRemote(srv.URL, RemoteOptions{Client: srv.Client(), MinRefreshInterval: 30 * time.Second, Now: clock.Now})
	for range 10 {
		if _, err := remote.Lookup(context.Background(), "k1"); err == nil || errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("err = %v, want a keys-unavailable failure", err)
		}
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1", got)
	}
}

func TestRemoteFailsWithoutAnyKeys(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	remote := NewRemote(srv.URL, RemoteOptions{Client: srv.Client()})
	_, err := remote.Lookup(context.Background(), "k1")
	if err == nil || errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("err = %v, want a fetch failure distinct from ErrKeyNotFound", err)
	}
}
