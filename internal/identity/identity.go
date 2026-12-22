// Package identity defines who is behind an MCP call and how that answer is
// derived from validated token claims.
package identity

import (
	"fmt"
	"strings"
)

// Identity is the authenticated answer to "who is calling". Every field comes
// from a token whose signature, issuer, audience and lifetime were verified.
type Identity struct {
	// Agent is the OAuth client the token was issued to.
	Agent string
	// User is the end user the agent acts for (the token subject).
	User string
	// Issuer is the authorization server that vouches for Agent and User.
	Issuer string
	// Actors is the RFC 8693 delegation chain, current actor first.
	Actors []string
	// Scopes are the scopes granted to the token.
	Scopes []string
	// TokenID is the jti claim, when the issuer sets one.
	TokenID string
}

// Key identifies the principal for session binding: two requests belong to
// the same principal only when issuer, agent and user all match.
func (id Identity) Key() string {
	return id.Issuer + "\x00" + id.Agent + "\x00" + id.User
}

// ClaimMapping names the claims an Identity is read from. Claim names may be
// dotted paths into nested objects, for example "act.sub".
type ClaimMapping struct {
	// Agent lists claims tried in order; the first non-empty string wins.
	Agent []string
	User  string
	Scope string
}

// DefaultClaimMapping follows RFC 9068 access tokens: client_id (or azp, as
// issued by OpenID Connect providers) for the agent and sub for the user.
func DefaultClaimMapping() ClaimMapping {
	return ClaimMapping{Agent: []string{"client_id", "azp"}, User: "sub", Scope: "scope"}
}

const maxActorDepth = 16

// FromClaims builds an Identity from validated claims.
func FromClaims(claims map[string]any, m ClaimMapping) (Identity, error) {
	id := Identity{}
	for _, name := range m.Agent {
		if v := lookupString(claims, name); v != "" {
			id.Agent = v
			break
		}
	}
	if id.Agent == "" {
		return Identity{}, fmt.Errorf("token carries none of the agent claims %v", m.Agent)
	}
	id.User = lookupString(claims, m.User)
	if id.User == "" {
		return Identity{}, fmt.Errorf("token carries no %q claim", m.User)
	}
	id.Issuer = lookupString(claims, "iss")
	id.TokenID = lookupString(claims, "jti")
	id.Scopes = scopes(lookup(claims, m.Scope))
	id.Actors = actors(claims["act"])
	return id, nil
}

func lookup(claims map[string]any, path string) any {
	if path == "" {
		return nil
	}
	if v, ok := claims[path]; ok {
		return v
	}
	var cur any = claims
	for _, part := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[part]
	}
	return cur
}

func lookupString(claims map[string]any, path string) string {
	s, _ := lookup(claims, path).(string)
	return s
}

// scopes accepts the RFC 8693 space-delimited string as well as the JSON
// array some providers issue under "scp".
func scopes(v any) []string {
	switch t := v.(type) {
	case string:
		return strings.Fields(t)
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// actors flattens the nested RFC 8693 "act" claim. The outermost actor is the
// party currently acting; nested ones are earlier links in the chain.
func actors(v any) []string {
	var out []string
	for depth := 0; depth < maxActorDepth; depth++ {
		obj, ok := v.(map[string]any)
		if !ok {
			break
		}
		name, _ := obj["sub"].(string)
		if name == "" {
			name, _ = obj["client_id"].(string)
		}
		if name != "" {
			out = append(out, name)
		}
		v = obj["act"]
	}
	return out
}

// HasScopes reports whether every required scope was granted, returning the
// missing ones otherwise.
func (id Identity) HasScopes(required []string) (missing []string) {
	granted := make(map[string]struct{}, len(id.Scopes))
	for _, s := range id.Scopes {
		granted[s] = struct{}{}
	}
	for _, s := range required {
		if _, ok := granted[s]; !ok {
			missing = append(missing, s)
		}
	}
	return missing
}
