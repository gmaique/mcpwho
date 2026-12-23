package authserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	providerExchangeTimeout = 10 * time.Second
	maxProviderResponse     = 1 << 20
	// idTokenLeeway absorbs clock skew between this host and the provider;
	// without it a freshly issued ID token can look "issued in the future".
	idTokenLeeway = time.Minute
)

// providerIdentity is what the provider vouched for.
type providerIdentity struct {
	email   string // lower-cased
	subject string
	hd      string // lower-cased; empty for accounts outside a managed domain
}

// exchangeCode redeems the provider's authorization code and returns the
// raw ID token.
func (s *Server) exchangeCode(ctx context.Context, code, verifier string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, providerExchangeTimeout)
	defer cancel()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {s.issuer + pathCallback},
		"client_id":     {s.provider.ClientID},
		"client_secret": {s.provider.ClientSecret},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.provider.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.providerHTTP.Do(req)
	if err != nil {
		// url.Error would repeat the token URL, never the form body.
		return "", fmt.Errorf("call provider token endpoint: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponse+1))
	if err != nil {
		return "", fmt.Errorf("read provider token response: %w", err)
	}
	if len(body) > maxProviderResponse {
		return "", errors.New("provider token response exceeds 1 MiB")
	}
	var answer struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	decodeErr := json.Unmarshal(body, &answer)
	if resp.StatusCode != http.StatusOK {
		// Only the error code is reported: the body may echo the request.
		return "", fmt.Errorf("provider token endpoint answered %d (error %q)", resp.StatusCode, answer.Error)
	}
	if decodeErr != nil {
		return "", errors.New("provider token response is not JSON")
	}
	if answer.IDToken == "" {
		return "", errors.New("provider token response holds no id_token")
	}
	return answer.IDToken, nil
}

// verifyIDToken checks everything this server relies on in the provider's
// ID token. The token came over a direct TLS call, but it is verified as if
// it had not: the signature check is what ties it to the provider.
func (s *Server) verifyIDToken(ctx context.Context, raw, nonce string) (providerIdentity, error) {
	claims := jwt.MapClaims{}
	_, err := s.idTokens.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, err := s.providerKeys.Lookup(ctx, kid)
		if err != nil {
			return nil, err
		}
		// A key is good for one algorithm only, whatever the header says.
		if key.Algorithm != t.Method.Alg() {
			return nil, fmt.Errorf("key %q is for %s, token uses %s", key.ID, key.Algorithm, t.Method.Alg())
		}
		return key.Public, nil
	})
	if err != nil {
		return providerIdentity{}, fmt.Errorf("id token: %w", err)
	}

	iss, _ := claims["iss"].(string)
	if iss == "" || !slices.Contains(s.provider.Issuers, iss) {
		return providerIdentity{}, fmt.Errorf("id token: issuer %q is not accepted", iss)
	}
	aud, err := claims.GetAudience()
	if err != nil || !slices.Contains(aud, s.provider.ClientID) {
		return providerIdentity{}, errors.New("id token: audience does not include this client")
	}
	// OpenID Connect Core 3.1.3.7: with several audiences, or whenever azp
	// is present, the authorized party must be this client.
	azp, hasAzp := claims["azp"].(string)
	if (len(aud) > 1 || hasAzp) && azp != s.provider.ClientID {
		return providerIdentity{}, errors.New("id token: authorized party is not this client")
	}
	got, _ := claims["nonce"].(string)
	if nonce == "" || !equal(got, nonce) {
		return providerIdentity{}, errors.New("id token: nonce does not match the request")
	}
	subject, _ := claims["sub"].(string)
	if subject == "" {
		return providerIdentity{}, errors.New("id token: no subject")
	}
	email, _ := claims["email"].(string)
	email = normalize(email)
	if email == "" {
		return providerIdentity{}, errors.New("id token: no email")
	}
	// Providers disagree on the JSON type of this claim.
	switch verified := claims["email_verified"].(type) {
	case bool:
		if !verified {
			return providerIdentity{}, errors.New("id token: email is not verified")
		}
	case string:
		if verified != "true" {
			return providerIdentity{}, errors.New("id token: email is not verified")
		}
	default:
		return providerIdentity{}, errors.New("id token: email is not verified")
	}
	hd, _ := claims["hd"].(string)
	return providerIdentity{email: email, subject: subject, hd: normalize(hd)}, nil
}
