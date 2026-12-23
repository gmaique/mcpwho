package authserver

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// authCode is an authorization code issued by this server, kept under the
// SHA-256 of its value.
type authCode struct {
	clientID    string
	redirectURI string
	challenge   string
	resource    string
	scope       string
	email       string
	subject     string
	hd          string
	expires     time.Time
}

// usedCode remembers which refresh-token family a redeemed code created, so
// that a second presentation of the code can take those tokens back.
type usedCode struct {
	family  string
	expires time.Time
}

// refreshRecord is one refresh token, kept under the SHA-256 of its value.
// Records of one login share a family; a used record stays until the family
// expires because presenting it again is the signal that the token leaked.
type refreshRecord struct {
	Hash     string `json:"hash"`
	Family   string `json:"family"`
	ClientID string `json:"client_id"`
	Resource string `json:"resource"`
	Scope    string `json:"scope"`
	Email    string `json:"email"`
	Subject  string `json:"google_sub"`
	HD       string `json:"hd,omitempty"`
	// Expires is absolute for the family: set at login, never extended by
	// rotation, so a stolen token cannot be kept alive forever.
	Expires time.Time `json:"expires"`
	Used    bool      `json:"used,omitempty"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	RefreshToken string `json:"refresh_token"`
}

// grant is what an access token is issued for.
type grant struct {
	clientID string
	resource string
	scope    string
	email    string
	subject  string
	hd       string
}

type tokenFailure struct {
	code, description string
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "the request body is not a form of at most 64 KiB")
		return
	}
	// Only the body counts: parameters in the query string end up in access
	// logs, and codes and refresh tokens must not.
	form := r.PostForm
	var (
		g       grant
		refresh string
		fail    *tokenFailure
	)
	switch form.Get("grant_type") {
	case "authorization_code":
		g, refresh, fail = s.redeemCode(form.Get("code"), form.Get("client_id"), form.Get("redirect_uri"), form.Get("code_verifier"), form.Get("resource"))
	case "refresh_token":
		g, refresh, fail = s.rotateRefresh(form.Get("refresh_token"), form.Get("client_id"), form.Get("resource"), form.Get("scope"))
	case "":
		fail = &tokenFailure{"invalid_request", "grant_type is required"}
	default:
		fail = &tokenFailure{"unsupported_grant_type", "only authorization_code and refresh_token are supported"}
	}
	if fail != nil {
		oauthError(w, http.StatusBadRequest, fail.code, fail.description)
		return
	}
	access, err := s.signAccessToken(g)
	if err != nil {
		s.log.Error("sign access token", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "the access token could not be signed")
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  access,
		TokenType:    "Bearer",
		ExpiresIn:    int64(s.accessTTL / time.Second),
		Scope:        g.scope,
		RefreshToken: refresh,
	})
}

// redeemCode handles grant_type=authorization_code.
func (s *Server) redeemCode(code, clientID, redirectURI, verifier, resource string) (grant, string, *tokenFailure) {
	if code == "" || clientID == "" {
		return grant{}, "", &tokenFailure{"invalid_request", "code and client_id are required"}
	}
	hash := hashToken(code)
	now := s.now()

	s.mu.Lock()
	// Single use: the code is gone before any other check, so a request
	// that fails one of them cannot be retried with the same code.
	rec := s.codes[hash]
	delete(s.codes, hash)
	if rec == nil {
		revoked := false
		if used, ok := s.usedCodes[hash]; ok && now.Before(used.expires) {
			// Someone holds a code that was already redeemed. Whoever
			// redeemed it first may be the thief, so their tokens go too.
			revoked = s.revokeFamilyLocked(used.family)
		}
		s.mu.Unlock()
		if revoked {
			s.log.Warn("authorization code presented twice; refresh tokens revoked", "client_id", clientID)
			s.save()
		}
		return grant{}, "", &tokenFailure{"invalid_grant", "the authorization code is invalid, expired or already used"}
	}
	var fail *tokenFailure
	switch {
	case !now.Before(rec.expires):
		fail = &tokenFailure{"invalid_grant", "the authorization code is invalid, expired or already used"}
	case !equal(rec.clientID, clientID):
		fail = &tokenFailure{"invalid_grant", "the authorization code was issued to another client"}
	case rec.redirectURI != redirectURI:
		fail = &tokenFailure{"invalid_grant", "redirect_uri does not match the authorization request"}
	case resource != "" && s.resources[trimSlash(resource)] != rec.resource:
		fail = &tokenFailure{"invalid_target", "resource does not match the authorization request"}
	case !validChallenge(verifier):
		fail = &tokenFailure{"invalid_request", "code_verifier is required"}
	case !equal(pkceChallenge(verifier), rec.challenge):
		fail = &tokenFailure{"invalid_grant", "code_verifier does not match the code challenge"}
	}
	if fail != nil {
		s.mu.Unlock()
		return grant{}, "", fail
	}

	g := grant{clientID: rec.clientID, resource: rec.resource, scope: rec.scope, email: rec.email, subject: rec.subject, hd: rec.hd}
	family := randomToken(16)
	refresh := s.addRefreshLocked(g, family, now.Add(s.refreshTTL))
	s.sweepCodesLocked(now)
	s.usedCodes[hash] = usedCode{family: family, expires: rec.expires.Add(usedCodeRetention)}
	s.touchClientLocked(rec.clientID)
	s.mu.Unlock()
	s.save()
	return g, refresh, nil
}

// rotateRefresh handles grant_type=refresh_token.
func (s *Server) rotateRefresh(token, clientID, resource, scope string) (grant, string, *tokenFailure) {
	if token == "" || clientID == "" {
		return grant{}, "", &tokenFailure{"invalid_request", "refresh_token and client_id are required"}
	}
	hash := hashToken(token)
	now := s.now()
	invalid := &tokenFailure{"invalid_grant", "the refresh token is invalid, expired or revoked"}

	s.mu.Lock()
	rec := s.refresh[hash]
	switch {
	case rec == nil:
		s.mu.Unlock()
		return grant{}, "", invalid
	case !now.Before(rec.Expires):
		delete(s.refresh, hash)
		s.mu.Unlock()
		s.save()
		return grant{}, "", invalid
	case !equal(rec.ClientID, clientID):
		s.mu.Unlock()
		return grant{}, "", invalid
	case rec.Used:
		// Rotation makes every token single use. A second use means two
		// parties hold it, and there is no telling which one is legitimate.
		s.revokeFamilyLocked(rec.Family)
		s.mu.Unlock()
		s.log.Warn("refresh token reuse detected; family revoked", "email", rec.Email, "client_id", rec.ClientID)
		s.save()
		return grant{}, "", invalid
	case !s.admitted(rec.Email, rec.HD):
		// The allowlist is read again on every refresh, so removing an
		// entry takes effect within one access-token lifetime.
		s.revokeFamilyLocked(rec.Family)
		s.mu.Unlock()
		s.log.Info("refresh refused: account no longer on the allowlist", "email", rec.Email, "client_id", rec.ClientID)
		s.save()
		return grant{}, "", invalid
	}
	canonical, served := s.resources[trimSlash(rec.Resource)]
	if !served {
		s.revokeFamilyLocked(rec.Family)
		s.mu.Unlock()
		s.save()
		return grant{}, "", invalid
	}
	if resource != "" && s.resources[trimSlash(resource)] != canonical {
		s.mu.Unlock()
		return grant{}, "", &tokenFailure{"invalid_target", "resource does not match the original grant"}
	}
	// The grant never widens: scopes dropped from the configuration since
	// the login disappear, and the client may ask for fewer.
	var granted []string
	for _, sc := range strings.Fields(rec.Scope) {
		if slices.Contains(s.scopes, sc) {
			granted = append(granted, sc)
		}
	}
	effective := granted
	if requested := strings.Fields(scope); len(requested) > 0 {
		for _, sc := range requested {
			if !slices.Contains(granted, sc) {
				s.mu.Unlock()
				return grant{}, "", &tokenFailure{"invalid_scope", "the requested scope exceeds the original grant"}
			}
		}
		effective = requested
	}

	rec.Used = true
	g := grant{clientID: rec.ClientID, resource: canonical, scope: strings.Join(granted, " "), email: rec.Email, subject: rec.Subject, hd: rec.HD}
	refresh := s.addRefreshLocked(g, rec.Family, rec.Expires)
	s.touchClientLocked(rec.ClientID)
	s.mu.Unlock()
	s.save()
	g.scope = strings.Join(effective, " ")
	return g, refresh, nil
}

// addRefreshLocked stores a new refresh token for g and returns its value,
// which exists nowhere else on the server.
func (s *Server) addRefreshLocked(g grant, family string, expires time.Time) string {
	token := randomToken(32)
	hash := hashToken(token)
	s.refresh[hash] = &refreshRecord{
		Hash:     hash,
		Family:   family,
		ClientID: g.clientID,
		Resource: g.resource,
		Scope:    g.scope,
		Email:    g.email,
		Subject:  g.subject,
		HD:       g.hd,
		Expires:  expires,
	}
	return token
}

// revokeFamilyLocked removes every refresh token of a family and reports
// whether there was any.
func (s *Server) revokeFamilyLocked(family string) bool {
	removed := false
	for hash, rec := range s.refresh {
		if rec.Family == family {
			delete(s.refresh, hash)
			removed = true
		}
	}
	return removed
}

func (s *Server) sweepCodesLocked(now time.Time) {
	for hash, rec := range s.codes {
		if !now.Before(rec.expires) {
			delete(s.codes, hash)
		}
	}
	for hash, used := range s.usedCodes {
		if !now.Before(used.expires) {
			delete(s.usedCodes, hash)
		}
	}
}

// signAccessToken issues the JWT the resource server validates. The
// audience is a single string, the canonical resource URL: a token for one
// upstream is useless at another.
func (s *Server) signAccessToken(g grant) (string, error) {
	now := s.now()
	claims := jwt.MapClaims{
		"iss":        s.issuer,
		"aud":        g.resource,
		"sub":        g.email,
		"email":      g.email,
		"google_sub": g.subject,
		"client_id":  g.clientID,
		"scope":      g.scope,
		"jti":        randomToken(16),
		"iat":        now.Unix(),
		"exp":        now.Add(s.accessTTL).Unix(),
	}
	if g.hd != "" {
		claims["hd"] = g.hd
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = AccessTokenType
	token.Header["kid"] = s.kid
	signed, err := token.SignedString(s.key)
	if err != nil {
		return "", fmt.Errorf("authserver: sign access token: %w", err)
	}
	return signed, nil
}
