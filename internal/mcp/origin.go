package mcp

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// NormalizeOrigin returns the comparable form of a web origin: lowercase
// scheme and host, with the port left out when it is the scheme's default.
// It accepts only what a browser puts in an Origin header, scheme://host or
// scheme://host:port with an http or https scheme. Anything else is an
// error, including the literal "null" that browsers send for opaque origins.
func NormalizeOrigin(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty origin")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%q is not an origin", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%q is not an http(s) origin", raw)
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(raw, "#") {
		return "", fmt.Errorf("%q must be scheme://host[:port] and nothing else", raw)
	}
	host := strings.ToLower(u.Host)
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		host = strings.TrimSuffix(host, ":"+port)
	}
	if strings.HasSuffix(host, ":") {
		return "", fmt.Errorf("%q has an empty port", raw)
	}
	return scheme + "://" + host, nil
}
