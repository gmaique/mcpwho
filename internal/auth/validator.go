// Package auth makes mcpwho an OAuth 2.1 resource server: it validates JWT
// bearer tokens and produces the RFC 6750 / RFC 9728 responses MCP clients
// rely on to discover the authorization server.
package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/gmaique/mcpwho/internal/identity"
	"github.com/gmaique/mcpwho/internal/jwks"
)

// Reason classifies an authentication failure. Values are stable: they are
// used as a metric label.
type Reason string

const (
	ReasonMissingToken    Reason = "missing_token"
	ReasonMalformed       Reason = "malformed_token"
	ReasonBadSignature    Reason = "bad_signature"
	ReasonUnknownKey      Reason = "unknown_key"
	ReasonExpired         Reason = "expired"
	ReasonNotYetValid     Reason = "not_yet_valid"
	ReasonBadIssuer       Reason = "bad_issuer"
	ReasonBadAudience     Reason = "bad_audience"
	ReasonBadClaims       Reason = "bad_claims"
	ReasonKeysUnavailable Reason = "keys_unavailable"
	ReasonTokenInQuery    Reason = "token_in_query"
	ReasonScope           Reason = "insufficient_scope"
)

// Error is an authentication failure with its classification.
type Error struct {
	Reason Reason
	Err    error
}

func (e *Error) Error() string { return fmt.Sprintf("auth: %s: %v", e.Reason, e.Err) }
func (e *Error) Unwrap() error { return e.Err }

// StaticKey is a locally configured verification key. Secret is used for
// HS256, Public for RS256 and ES256.
type StaticKey struct {
	ID        string
	Algorithm string
	Secret    []byte
	Public    any
}

// Options configures a Validator.
type Options struct {
	Issuer     string
	Leeway     time.Duration
	Mapping    identity.ClaimMapping
	StaticKeys []StaticKey
	Remote     *jwks.Remote
	// RequiredType, when set, is the JWT "typ" header a token must carry
	// (compared without regard to case, as RFC 7515 asks). The proxy's own
	// tokens are "at+jwt" (RFC 9068); requiring it keeps any other JWT
	// signed under the same issuer name from being taken for an access
	// token.
	RequiredType string
	Now          func() time.Time
}

// Validator verifies bearer tokens and extracts the caller's identity.
type Validator struct {
	parser  *jwt.Parser
	typ     string
	mapping identity.ClaimMapping
	static  []StaticKey
	remote  *jwks.Remote
}

// NewValidator returns a Validator. The accepted signature algorithms are
// exactly those of the configured keys: a deployment that only trusts a JWKS
// never accepts an HMAC-signed token.
func NewValidator(opts Options) (*Validator, error) {
	if opts.Issuer == "" {
		return nil, errors.New("auth: issuer is required")
	}
	if len(opts.StaticKeys) == 0 && opts.Remote == nil {
		return nil, errors.New("auth: configure a JWKS URL or at least one static key")
	}
	methods := []string{}
	for _, k := range opts.StaticKeys {
		switch k.Algorithm {
		case "HS256":
			if len(k.Secret) < 32 {
				return nil, fmt.Errorf("auth: static key %q: HS256 secret must be at least 32 bytes", k.ID)
			}
		case "RS256", "ES256":
			if k.Public == nil {
				return nil, fmt.Errorf("auth: static key %q: public key is required for %s", k.ID, k.Algorithm)
			}
		default:
			return nil, fmt.Errorf("auth: static key %q: unsupported algorithm %q", k.ID, k.Algorithm)
		}
		if !slices.Contains(methods, k.Algorithm) {
			methods = append(methods, k.Algorithm)
		}
	}
	if opts.Remote != nil {
		for _, m := range []string{"RS256", "ES256"} {
			if !slices.Contains(methods, m) {
				methods = append(methods, m)
			}
		}
	}
	parserOpts := []jwt.ParserOption{
		jwt.WithValidMethods(methods),
		jwt.WithIssuer(opts.Issuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(opts.Leeway),
	}
	if opts.Now != nil {
		parserOpts = append(parserOpts, jwt.WithTimeFunc(opts.Now))
	}
	mapping := opts.Mapping
	if len(mapping.Agent) == 0 {
		mapping = identity.DefaultClaimMapping()
	}
	return &Validator{
		parser:  jwt.NewParser(parserOpts...),
		typ:     opts.RequiredType,
		mapping: mapping,
		static:  opts.StaticKeys,
		remote:  opts.Remote,
	}, nil
}

// Validate verifies token and requires its audience to include at least one
// of audiences (RFC 8707: the token must have been issued for this resource).
func (v *Validator) Validate(ctx context.Context, token string, audiences []string) (identity.Identity, error) {
	claims := jwt.MapClaims{}
	var keyErr *Error
	_, err := v.parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if v.typ != "" {
			if typ, _ := t.Header["typ"].(string); !strings.EqualFold(typ, v.typ) {
				keyErr = &Error{Reason: ReasonMalformed, Err: fmt.Errorf("token type is %q, want %q", typ, v.typ)}
				return nil, keyErr
			}
		}
		key, err := v.keyFor(ctx, t)
		if err != nil {
			errors.As(err, &keyErr)
			return nil, err
		}
		return key, nil
	})
	if err != nil {
		if keyErr != nil {
			return identity.Identity{}, keyErr
		}
		return identity.Identity{}, &Error{Reason: classify(err), Err: err}
	}

	aud, err := claims.GetAudience()
	if err != nil {
		return identity.Identity{}, &Error{Reason: ReasonBadAudience, Err: err}
	}
	if !slices.ContainsFunc(aud, func(a string) bool { return slices.Contains(audiences, a) }) {
		return identity.Identity{}, &Error{
			Reason: ReasonBadAudience,
			Err:    fmt.Errorf("token audience %v does not include this resource", []string(aud)),
		}
	}

	id, err := identity.FromClaims(claims, v.mapping)
	if err != nil {
		return identity.Identity{}, &Error{Reason: ReasonBadClaims, Err: err}
	}
	return id, nil
}

func (v *Validator) keyFor(ctx context.Context, t *jwt.Token) (any, error) {
	kid, _ := t.Header["kid"].(string)
	alg := t.Method.Alg()

	for _, k := range v.static {
		if k.ID != kid && !(kid == "" && len(v.static) == 1 && v.remote == nil) {
			continue
		}
		if k.Algorithm != alg {
			return nil, &Error{
				Reason: ReasonBadSignature,
				Err:    fmt.Errorf("key %q is pinned to %s, token uses %s", k.ID, k.Algorithm, alg),
			}
		}
		if k.Algorithm == "HS256" {
			return k.Secret, nil
		}
		return k.Public, nil
	}

	if v.remote == nil {
		return nil, &Error{Reason: ReasonUnknownKey, Err: fmt.Errorf("no key with id %q", kid)}
	}
	key, err := v.remote.Lookup(ctx, kid)
	if err != nil {
		if errors.Is(err, jwks.ErrKeyNotFound) {
			return nil, &Error{Reason: ReasonUnknownKey, Err: err}
		}
		return nil, &Error{Reason: ReasonKeysUnavailable, Err: err}
	}
	if key.Algorithm != alg {
		return nil, &Error{
			Reason: ReasonBadSignature,
			Err:    fmt.Errorf("key %q is for %s, token uses %s", key.ID, key.Algorithm, alg),
		}
	}
	return key.Public, nil
}

func classify(err error) Reason {
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return ReasonExpired
	case errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return ReasonNotYetValid
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return ReasonBadIssuer
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return ReasonBadAudience
	case errors.Is(err, jwt.ErrTokenRequiredClaimMissing), errors.Is(err, jwt.ErrTokenInvalidClaims):
		return ReasonBadClaims
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return ReasonBadSignature
	default:
		return ReasonMalformed
	}
}
