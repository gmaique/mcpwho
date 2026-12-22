package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/jwks"
)

// Assertion is what the proxy tells an upstream about one call. It is bound
// to that call (method, name, argument hash) and expires within seconds, so a
// captured assertion cannot be replayed for a different call or much later.
type Assertion struct {
	Identity   Identity
	Audience   string
	RequestID  string
	Method     string
	Name       string
	ArgsSHA256 string
}

type assertionClaims struct {
	jwt.RegisteredClaims
	Agent      string   `json:"agent"`
	ClientIss  string   `json:"client_iss"`
	Actors     []string `json:"act_chain,omitempty"`
	Method     string   `json:"mcp_method,omitempty"`
	Name       string   `json:"mcp_name,omitempty"`
	ArgsSHA256 string   `json:"mcp_args_sha256,omitempty"`
}

// Signer issues assertions with the proxy's ES256 key.
type Signer struct {
	key    *ecdsa.PrivateKey
	kid    string
	issuer string
	ttl    time.Duration
	now    func() time.Time
}

// NewSigner returns a Signer. A nil key generates an ephemeral one, which is
// fine for a single replica but means upstreams must re-fetch the JWKS after
// every restart.
func NewSigner(key *ecdsa.PrivateKey, issuer string, ttl time.Duration, now func() time.Time) (*Signer, error) {
	if key == nil {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("identity: generate signing key: %w", err)
		}
		key = generated
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("identity: signing key must be ECDSA P-256")
	}
	kid, err := jwks.KeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	if now == nil {
		now = time.Now
	}
	return &Signer{key: key, kid: kid, issuer: issuer, ttl: ttl, now: now}, nil
}

// LoadSigningKey reads a PEM-encoded ECDSA P-256 private key (SEC 1 or
// PKCS #8).
func LoadSigningKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: read signing key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("identity: %s holds no PEM block", path)
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("identity: parse signing key %s: %w", path, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: %s holds a %T, want an ECDSA key", path, parsed)
	}
	return key, nil
}

// Sign returns the compact JWT for a.
func (s *Signer) Sign(a Assertion) (string, error) {
	now := s.now()
	claims := assertionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.issuer,
			Subject:   a.Identity.User,
			Audience:  jwt.ClaimStrings{a.Audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.ttl)),
			ID:        a.RequestID,
		},
		Agent:      a.Identity.Agent,
		ClientIss:  a.Identity.Issuer,
		Actors:     a.Identity.Actors,
		Method:     a.Method,
		Name:       a.Name,
		ArgsSHA256: a.ArgsSHA256,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = s.kid
	signed, err := token.SignedString(s.key)
	if err != nil {
		return "", fmt.Errorf("identity: sign assertion: %w", err)
	}
	return signed, nil
}

// JWKS returns the public half of the signing key for upstreams to fetch.
func (s *Signer) JWKS() (jwks.Set, error) {
	jwk, err := jwks.FromPublicKey(s.kid, &s.key.PublicKey)
	if err != nil {
		return jwks.Set{}, err
	}
	return jwks.Set{Keys: []jwks.JWK{jwk}}, nil
}

// KeyLookup resolves a key id to a verification key.
type KeyLookup func(ctx context.Context, kid string) (jwks.Key, error)

// Verifier is the upstream side: it checks an assertion issued by a Signer.
type Verifier struct {
	Lookup   KeyLookup
	Issuer   string
	Audience string
	Now      func() time.Time
}

// Verify checks signature, issuer, audience and lifetime, and returns the
// asserted call.
func (v Verifier) Verify(ctx context.Context, token string) (Assertion, error) {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithExpirationRequired(),
		jwt.WithAudience(v.Audience),
	}
	if v.Issuer != "" {
		opts = append(opts, jwt.WithIssuer(v.Issuer))
	}
	if v.Now != nil {
		opts = append(opts, jwt.WithTimeFunc(v.Now))
	}
	var claims assertionClaims
	_, err := jwt.NewParser(opts...).ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, err := v.Lookup(ctx, kid)
		if err != nil {
			return nil, err
		}
		return key.Public, nil
	})
	if err != nil {
		return Assertion{}, fmt.Errorf("identity: verify assertion: %w", err)
	}
	return Assertion{
		Identity: Identity{
			Agent:  claims.Agent,
			User:   claims.Subject,
			Issuer: claims.ClientIss,
			Actors: claims.Actors,
		},
		Audience:   v.Audience,
		RequestID:  claims.ID,
		Method:     claims.Method,
		Name:       claims.Name,
		ArgsSHA256: claims.ArgsSHA256,
	}, nil
}
