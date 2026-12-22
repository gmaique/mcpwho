package mcp

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

var revisionPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// ValidRevision reports whether v has the shape of an MCP revision
// identifier.
func ValidRevision(v string) bool { return revisionPattern.MatchString(v) }

// MirrorsHeaders reports whether a revision obliges clients to mirror the
// method and name in HTTP headers, and servers to reject a mismatch.
// Revision identifiers are ISO dates, so they order lexically.
func MirrorsHeaders(revision string) bool {
	return ValidRevision(revision) && revision >= RevisionStateless
}

// HasSessions reports whether a revision uses initialize and Mcp-Session-Id.
// A request without a version header is treated as an old revision: that is
// the reading under which nothing is skipped, since policy works from the
// body either way and session binding stays on.
func HasSessions(revision string) bool { return !MirrorsHeaders(revision) }

// CheckHeaders verifies that the mirrored headers agree with the body. The
// body is the source of truth; a header that is missing where the revision
// requires it is reported the same way as one that disagrees. It is meant
// for revisions that mirror headers (see MirrorsHeaders); older ones have
// neither the headers nor the _meta key.
//
// MCP-Protocol-Version is compared with the protocolVersion key of
// params._meta only when the body carries that key. A body without it is
// malformed under 2026-07-28, but the specification addresses that rejection
// (-32602) to the server, which still receives the request and applies it;
// what an intermediary must not do is let a header and a body that disagree
// through, and that is what is refused here.
//
// Values are compared after trimming surrounding whitespace. Mcp-Name is decoded
// first when it uses the Base64 form the specification prescribes for values
// that are not plain ASCII.
func CheckHeaders(h http.Header, msg *Message) error {
	if msg.Kind == KindResponse {
		return nil
	}
	if msg.RevisionDeclared && strings.TrimSpace(h.Get(HeaderProtocolVersion)) != msg.Revision {
		return &Error{Code: CodeHeaderMismatch, Message: HeaderProtocolVersion + " header does not match the protocol version in the body _meta"}
	}
	if got := strings.TrimSpace(h.Get(HeaderMethod)); got != msg.Method {
		return mismatch(HeaderMethod, got, "method")
	}
	if !namedMethod(msg.Method) {
		return nil
	}
	got := strings.TrimSpace(h.Get(HeaderName))
	if decoded, ok := decodeName(got); !ok || decoded != msg.Name {
		return mismatch(HeaderName, got, "target")
	}
	return nil
}

const (
	base64Prefix = "=?base64?"
	base64Suffix = "?="
)

// decodeName returns the value an Mcp-Name header stands for. A value wrapped as
// =?base64?<data>?= carries the UTF-8 bytes of the name in Base64; the markers are
// lowercase and exact. Any other value stands for itself. ok is false when the
// wrapper is present but its content is not valid Base64.
func decodeName(value string) (string, bool) {
	if !strings.HasPrefix(value, base64Prefix) || !strings.HasSuffix(value, base64Suffix) ||
		len(value) < len(base64Prefix)+len(base64Suffix) {
		return value, true
	}
	encoded := value[len(base64Prefix) : len(value)-len(base64Suffix)]
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func namedMethod(method string) bool {
	return method == MethodToolsCall || method == MethodResRead || method == MethodPromptsGet
}

func mismatch(header, got, what string) *Error {
	if got == "" {
		return &Error{Code: CodeHeaderMismatch, Message: fmt.Sprintf("%s header is required and must match the body %s", header, what)}
	}
	return &Error{Code: CodeHeaderMismatch, Message: fmt.Sprintf("%s header does not match the body %s", header, what)}
}
