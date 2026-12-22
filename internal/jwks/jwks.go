// Package jwks parses, serves and caches JSON Web Key Sets (RFC 7517) for
// the two key types mcpwho accepts: RSA and ECDSA P-256.
package jwks

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// Key is a verification key together with the algorithm it may be used with.
type Key struct {
	ID        string
	Algorithm string
	Public    crypto.PublicKey
}

// JWK is the wire form of a single key.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// Set is the wire form of a key set.
type Set struct {
	Keys []JWK `json:"keys"`
}

// ErrKeyNotFound is returned when no key matches the requested key id.
var ErrKeyNotFound = errors.New("jwks: key not found")

// Parse decodes a JWKS document. Keys of unsupported types, keys marked for
// encryption and keys that are malformed or too weak are skipped rather than
// failing the document: identity providers routinely publish keys a given
// consumer cannot use, and one bad entry must not lock out every token signed
// with the good ones.
func Parse(data []byte) ([]Key, error) {
	var set Set
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("jwks: decode: %w", err)
	}
	keys := make([]Key, 0, len(set.Keys))
	for _, jwk := range set.Keys {
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		key, ok, err := jwk.toKey()
		if err == nil && ok {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func (j JWK) toKey() (Key, bool, error) {
	switch j.Kty {
	case "RSA":
		n, err := decodeBigInt(j.N)
		if err != nil {
			return Key{}, false, fmt.Errorf("modulus: %w", err)
		}
		e, err := decodeBigInt(j.E)
		if err != nil {
			return Key{}, false, fmt.Errorf("exponent: %w", err)
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return Key{}, false, errors.New("exponent out of range")
		}
		if n.BitLen() < 2048 {
			return Key{}, false, fmt.Errorf("modulus of %d bits is too small", n.BitLen())
		}
		alg := j.Alg
		if alg == "" {
			alg = "RS256"
		}
		if alg != "RS256" {
			return Key{}, false, nil
		}
		return Key{ID: j.Kid, Algorithm: alg, Public: &rsa.PublicKey{N: n, E: int(e.Int64())}}, true, nil
	case "EC":
		if j.Crv != "P-256" {
			return Key{}, false, nil
		}
		if j.Alg != "" && j.Alg != "ES256" {
			return Key{}, false, nil
		}
		x, err := decodeBigInt(j.X)
		if err != nil {
			return Key{}, false, fmt.Errorf("x: %w", err)
		}
		y, err := decodeBigInt(j.Y)
		if err != nil {
			return Key{}, false, fmt.Errorf("y: %w", err)
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		if _, err := pub.ECDH(); err != nil {
			return Key{}, false, fmt.Errorf("point is not on P-256: %w", err)
		}
		return Key{ID: j.Kid, Algorithm: "ES256", Public: pub}, true, nil
	default:
		return Key{}, false, nil
	}
}

func decodeBigInt(s string) (*big.Int, error) {
	if s == "" {
		return nil, errors.New("missing value")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

// FromPublicKey builds the wire form of an RSA or ECDSA P-256 public key.
func FromPublicKey(kid string, pub crypto.PublicKey) (JWK, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return JWK{
			Kty: "RSA", Kid: kid, Use: "sig", Alg: "RS256",
			N: base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return JWK{}, errors.New("jwks: only P-256 ECDSA keys are supported")
		}
		size := 32
		return JWK{
			Kty: "EC", Kid: kid, Use: "sig", Alg: "ES256", Crv: "P-256",
			X: base64.RawURLEncoding.EncodeToString(k.X.FillBytes(make([]byte, size))),
			Y: base64.RawURLEncoding.EncodeToString(k.Y.FillBytes(make([]byte, size))),
		}, nil
	default:
		return JWK{}, fmt.Errorf("jwks: unsupported key type %T", pub)
	}
}

// KeyID derives a stable identifier from a public key: the first 16 hex
// characters of the SHA-256 of its PKIX encoding.
func KeyID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("jwks: encode public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8]), nil
}

// Remote is a key set fetched from a URL. It is refreshed when the cache
// expires and when a token names a key id that is not in the cache, which is
// how signing-key rotation at the identity provider is picked up. Fetches are
// throttled: at most one per MinRefreshInterval, whether triggered by an
// unknown key id (so made-up ids cannot flood the identity provider) or by an
// expired cache (so a provider outage does not turn every request into a
// fetch that waits for a timeout while usable keys are in memory).
type Remote struct {
	url         string
	client      *http.Client
	ttl         time.Duration
	minInterval time.Duration
	now         func() time.Time

	mu        sync.Mutex
	keys      map[string]Key
	ordered   []Key
	fetchedAt time.Time
	lastTry   time.Time
}

// RemoteOptions configures a Remote. Zero values select the defaults.
type RemoteOptions struct {
	Client             *http.Client
	CacheTTL           time.Duration
	MinRefreshInterval time.Duration
	Now                func() time.Time
}

const maxDocumentBytes = 1 << 20

// NewRemote returns a key set backed by url. Nothing is fetched until the
// first lookup.
func NewRemote(url string, opts RemoteOptions) *Remote {
	r := &Remote{
		url:         url,
		client:      opts.Client,
		ttl:         opts.CacheTTL,
		minInterval: opts.MinRefreshInterval,
		now:         opts.Now,
	}
	if r.client == nil {
		r.client = &http.Client{Timeout: 10 * time.Second}
	}
	if r.ttl <= 0 {
		r.ttl = 10 * time.Minute
	}
	if r.minInterval <= 0 {
		r.minInterval = 30 * time.Second
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r
}

// Lookup returns the key with the given id. An empty id is accepted only
// when the set holds exactly one key.
func (r *Remote) Lookup(ctx context.Context, kid string) (Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	mayFetch := r.lastTry.IsZero() || now.Sub(r.lastTry) >= r.minInterval
	if r.keys == nil || (now.Sub(r.fetchedAt) >= r.ttl && mayFetch) {
		if !mayFetch {
			return Key{}, fmt.Errorf("jwks: no keys loaded from %s; next attempt in %s", r.url, r.minInterval-now.Sub(r.lastTry))
		}
		if err := r.refreshLocked(ctx, now); err != nil && r.keys == nil {
			return Key{}, err
		}
		mayFetch = false
	}
	if key, ok := r.findLocked(kid); ok {
		return key, nil
	}
	if mayFetch {
		if err := r.refreshLocked(ctx, now); err != nil {
			return Key{}, fmt.Errorf("%w: %q (refresh failed: %v)", ErrKeyNotFound, kid, err)
		}
		if key, ok := r.findLocked(kid); ok {
			return key, nil
		}
	}
	return Key{}, fmt.Errorf("%w: %q", ErrKeyNotFound, kid)
}

func (r *Remote) findLocked(kid string) (Key, bool) {
	if kid == "" {
		if len(r.ordered) == 1 {
			return r.ordered[0], true
		}
		return Key{}, false
	}
	key, ok := r.keys[kid]
	return key, ok
}

func (r *Remote) refreshLocked(ctx context.Context, now time.Time) error {
	r.lastTry = now
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return fmt.Errorf("jwks: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks: fetch %s: %w", r.url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: fetch %s: unexpected status %d", r.url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return fmt.Errorf("jwks: read %s: %w", r.url, err)
	}
	if len(body) > maxDocumentBytes {
		return fmt.Errorf("jwks: document at %s exceeds %d bytes", r.url, maxDocumentBytes)
	}
	keys, err := Parse(body)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("jwks: document at %s holds no usable signing key", r.url)
	}
	byID := make(map[string]Key, len(keys))
	for _, k := range keys {
		byID[k.ID] = k
	}
	r.keys = byID
	r.ordered = keys
	r.fetchedAt = now
	return nil
}
