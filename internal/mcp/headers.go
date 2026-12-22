package mcp

import (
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
// requires it is reported the same way as one that disagrees.
//
// Values are compared byte for byte after trimming surrounding whitespace.
func CheckHeaders(h http.Header, msg *Message) error {
	if msg.Kind == KindResponse {
		return nil
	}
	if got := strings.TrimSpace(h.Get(HeaderMethod)); got != msg.Method {
		return mismatch(HeaderMethod, got, "method")
	}
	if !namedMethod(msg.Method) {
		return nil
	}
	if got := strings.TrimSpace(h.Get(HeaderName)); got != msg.Name {
		return mismatch(HeaderName, got, "target")
	}
	return nil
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
