package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// WellKnownPath is the RFC 9728 well-known prefix.
const WellKnownPath = "/.well-known/oauth-protected-resource"

// ResourceMetadata is the RFC 9728 protected resource metadata document.
type ResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name,omitempty"`
}

// MetadataURL returns where the metadata for resource is published. RFC 9728
// section 3.1 inserts the well-known segment between the host and the path
// of the resource identifier.
func MetadataURL(resource string) (string, error) {
	u, err := url.Parse(resource)
	if err != nil {
		return "", fmt.Errorf("auth: parse resource %q: %w", resource, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("auth: resource %q must be an absolute URL", resource)
	}
	path := strings.TrimSuffix(u.Path, "/")
	return u.Scheme + "://" + u.Host + WellKnownPath + path, nil
}

// BearerToken extracts the bearer token from the Authorization header. A
// token in the query string is refused outright, as OAuth 2.1 requires.
func BearerToken(r *http.Request) (string, error) {
	if r.URL.Query().Has("access_token") {
		return "", &Error{Reason: ReasonTokenInQuery, Err: errors.New("access tokens must not be sent in the query string")}
	}
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", &Error{Reason: ReasonMissingToken, Err: errors.New("no Authorization header")}
	}
	scheme, token, found := strings.Cut(header, " ")
	token = strings.TrimSpace(token)
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", &Error{Reason: ReasonMissingToken, Err: errors.New("Authorization header is not a bearer token")}
	}
	return token, nil
}

// Challenge describes a WWW-Authenticate response.
type Challenge struct {
	Status      int
	Code        string
	Description string
	Scope       string
}

// ChallengeFor maps an authentication failure to its HTTP status and
// RFC 6750 error code.
func ChallengeFor(err error) Challenge {
	var authErr *Error
	if !errors.As(err, &authErr) {
		return Challenge{Status: http.StatusUnauthorized, Code: "invalid_token", Description: "token validation failed"}
	}
	switch authErr.Reason {
	case ReasonMissingToken:
		return Challenge{Status: http.StatusUnauthorized}
	case ReasonTokenInQuery:
		return Challenge{Status: http.StatusBadRequest, Code: "invalid_request", Description: authErr.Err.Error()}
	case ReasonKeysUnavailable:
		return Challenge{Status: http.StatusServiceUnavailable, Description: "signing keys are temporarily unavailable"}
	case ReasonScope:
		return Challenge{Status: http.StatusForbidden, Code: "insufficient_scope", Description: authErr.Err.Error()}
	default:
		return Challenge{Status: http.StatusUnauthorized, Code: "invalid_token", Description: describe(authErr.Reason)}
	}
}

// describe returns a fixed sentence per reason so that validator internals
// (key ids, expected audiences) are not disclosed to unauthenticated callers.
func describe(r Reason) string {
	switch r {
	case ReasonExpired:
		return "the access token expired"
	case ReasonNotYetValid:
		return "the access token is not valid yet"
	case ReasonBadIssuer:
		return "the access token was issued by an untrusted issuer"
	case ReasonBadAudience:
		return "the access token was not issued for this resource"
	case ReasonBadClaims:
		return "the access token lacks a required claim"
	case ReasonBadSignature, ReasonUnknownKey:
		return "the access token signature could not be verified"
	default:
		return "the access token is malformed"
	}
}

// Header renders the WWW-Authenticate value. The resource_metadata parameter
// is always present so that a client can start discovery from any failure.
func (c Challenge) Header(metadataURL string) string {
	params := []string{}
	if c.Code != "" {
		params = append(params, "error="+quote(c.Code))
	}
	if c.Description != "" && c.Code != "" {
		params = append(params, "error_description="+quote(c.Description))
	}
	if c.Scope != "" {
		params = append(params, "scope="+quote(c.Scope))
	}
	params = append(params, "resource_metadata="+quote(metadataURL))
	return "Bearer " + strings.Join(params, ", ")
}

func quote(s string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(s) + `"`
}
