// Package mcp reads the parts of the Model Context Protocol that matter for
// attribution: the JSON-RPC envelope, the mirrored HTTP headers introduced in
// revision 2026-07-28, and the response framing (JSON or SSE).
package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/gmaique/mcpwho/internal/canonjson"
)

const (
	// RevisionStateless is the first revision without sessions and with
	// mandatory header/body mirroring.
	RevisionStateless = "2026-07-28"

	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
	HeaderSessionID       = "Mcp-Session-Id"

	MetaClientInfo      = "io.modelcontextprotocol/clientInfo"
	MetaProtocolVersion = "io.modelcontextprotocol/protocolVersion"

	MethodInitialize = "initialize"
	MethodToolsCall  = "tools/call"
	MethodToolsList  = "tools/list"
	MethodResRead    = "resources/read"
	MethodPromptsGet = "prompts/get"
)

// JSON-RPC error codes. The first three are defined by JSON-RPC 2.0 and
// CodeHeaderMismatch by MCP 2026-07-28. The rest are mcpwho's own, taken from
// the range JSON-RPC reserves for implementation-defined server errors.
const (
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeHeaderMismatch  = -32020
	CodePolicyDenied    = -31040
	CodeRateLimited     = -31041
	CodeSessionNotFound = -31042
	CodeUpstreamFailure = -31043
)

// Kind is the JSON-RPC message type of a request body.
type Kind string

const (
	KindRequest      Kind = "request"
	KindNotification Kind = "notification"
	KindResponse     Kind = "response"
)

// ClientInfo is what a client says about itself. Nothing authenticates it.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Message is the attribution-relevant view of one JSON-RPC body.
type Message struct {
	Kind   Kind
	ID     json.RawMessage
	Method string
	// Name is the tool name, resource URI or prompt name, when the method
	// has one.
	Name string
	// ArgKeys are the top-level keys of params.arguments, sorted.
	ArgKeys []string
	// ArgsSHA256 is the hash of the canonical encoding of params.arguments.
	ArgsSHA256 string
	// Args is the raw params.arguments value.
	Args json.RawMessage
	// Client is the self-declared client info: params.clientInfo on
	// initialize, or the _meta entry in stateless revisions.
	Client      *ClientInfo
	TraceParent string
	// RevisionDeclared is set when params._meta carries the
	// io.modelcontextprotocol/protocolVersion key (revision 2026-07-28 and
	// later). Revision is its value, or empty when the value is not a string.
	RevisionDeclared bool
	Revision         string
}

// Error is a protocol-level rejection carrying the JSON-RPC code to answer
// with.
type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string { return e.Message }

func invalid(format string, args ...any) *Error {
	return &Error{Code: CodeInvalidRequest, Message: fmt.Sprintf(format, args...)}
}

// Parse decodes a request body.
//
// It is deliberately stricter than encoding/json. Policy is decided on what
// this function reads, and the upstream server parses the same bytes again
// with a different parser, so any input two parsers could read differently is
// refused: duplicate object keys anywhere in the document, and member names
// that differ from the expected ones only by case.
func Parse(body []byte) (*Message, error) {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 {
		return nil, &Error{Code: CodeParseError, Message: "empty request body"}
	}
	if trimmed[0] == '[' {
		return nil, invalid("JSON-RPC batches are not supported")
	}
	if err := checkDuplicateKeys(body); err != nil {
		return nil, err
	}
	top, err := object(body)
	if err != nil {
		return nil, &Error{Code: CodeParseError, Message: "request body is not a JSON object"}
	}
	if err := rejectCaseVariants(top, "jsonrpc", "id", "method", "params", "result", "error"); err != nil {
		return nil, err
	}

	var version string
	if err := json.Unmarshal(top["jsonrpc"], &version); err != nil || version != "2.0" {
		return nil, invalid(`"jsonrpc" must be "2.0"`)
	}

	msg := &Message{}
	rawID, hasID := top["id"]
	if hasID {
		if !validID(rawID) {
			return nil, invalid(`"id" must be a string or a number`)
		}
		msg.ID = compact(rawID)
	}

	rawMethod, hasMethod := top["method"]
	if !hasMethod {
		_, hasResult := top["result"]
		_, hasError := top["error"]
		if hasID && (hasResult != hasError) {
			msg.Kind = KindResponse
			return msg, nil
		}
		return nil, invalid(`message has no "method"`)
	}
	if err := json.Unmarshal(rawMethod, &msg.Method); err != nil || msg.Method == "" {
		return nil, invalid(`"method" must be a non-empty string`)
	}
	msg.Kind = KindNotification
	if hasID {
		msg.Kind = KindRequest
	}

	rawParams, hasParams := top["params"]
	if !hasParams || isNull(rawParams) {
		return msg, nil
	}
	params, err := object(rawParams)
	if err != nil {
		return nil, invalid(`"params" must be an object`)
	}
	if err := rejectCaseVariants(params, "name", "uri", "arguments", "_meta", "clientInfo"); err != nil {
		return nil, err
	}
	if err := msg.readTarget(params); err != nil {
		return nil, err
	}
	if err := msg.readArguments(params); err != nil {
		return nil, err
	}
	msg.readMeta(params)
	return msg, nil
}

func (m *Message) readTarget(params map[string]json.RawMessage) error {
	var field string
	switch m.Method {
	case MethodToolsCall, MethodPromptsGet:
		field = "name"
	case MethodResRead:
		field = "uri"
	default:
		return nil
	}
	raw, ok := params[field]
	if !ok {
		return invalid(`%s requires "params.%s"`, m.Method, field)
	}
	if err := json.Unmarshal(raw, &m.Name); err != nil || m.Name == "" {
		return invalid(`"params.%s" must be a non-empty string`, field)
	}
	return nil
}

func (m *Message) readArguments(params map[string]json.RawMessage) error {
	if m.Method != MethodToolsCall && m.Method != MethodPromptsGet {
		return nil
	}
	raw, ok := params["arguments"]
	if !ok || isNull(raw) {
		return nil
	}
	args, err := object(raw)
	if err != nil {
		return invalid(`"params.arguments" must be an object`)
	}
	m.ArgKeys = make([]string, 0, len(args))
	for k := range args {
		m.ArgKeys = append(m.ArgKeys, k)
	}
	sort.Strings(m.ArgKeys)
	canonical, err := canonjson.Normalize(raw)
	if err != nil {
		return invalid(`"params.arguments" is not valid JSON`)
	}
	sum := sha256.Sum256(canonical)
	m.ArgsSHA256 = hex.EncodeToString(sum[:])
	m.Args = canonical
	return nil
}

func (m *Message) readMeta(params map[string]json.RawMessage) {
	if m.Method == MethodInitialize {
		m.Client = clientInfo(params["clientInfo"])
	}
	meta, err := object(params["_meta"])
	if err != nil {
		return
	}
	if ci := clientInfo(meta[MetaClientInfo]); ci != nil {
		m.Client = ci
	}
	_ = json.Unmarshal(meta["traceparent"], &m.TraceParent)
	if raw, ok := meta[MetaProtocolVersion]; ok {
		m.RevisionDeclared = true
		_ = json.Unmarshal(raw, &m.Revision)
	}
}

const maxDeclaredLen = 256

func clientInfo(raw json.RawMessage) *ClientInfo {
	if len(raw) == 0 {
		return nil
	}
	fields, err := object(raw)
	if err != nil {
		return nil
	}
	var ci ClientInfo
	_ = json.Unmarshal(fields["name"], &ci.Name)
	_ = json.Unmarshal(fields["version"], &ci.Version)
	if ci.Name == "" {
		return nil
	}
	ci.Name = clip(ci.Name, maxDeclaredLen)
	ci.Version = clip(ci.Version, maxDeclaredLen)
	return &ci
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func object(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, errors.New("absent")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("not an object")
	}
	return obj, nil
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func validID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	c := trimmed[0]
	return c == '"' || c == '-' || (c >= '0' && c <= '9')
}

func compact(raw json.RawMessage) json.RawMessage {
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil {
		return raw
	}
	return out.Bytes()
}

func rejectCaseVariants(obj map[string]json.RawMessage, names ...string) error {
	for key := range obj {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return invalid("member %q differs from %q only by case", key, name)
			}
		}
	}
	return nil
}

// checkDuplicateKeys walks the whole document and fails on the first object
// that repeats a key.
func checkDuplicateKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := walkValue(dec, 0); err != nil {
		var protoErr *Error
		if errors.As(err, &protoErr) {
			return protoErr
		}
		return &Error{Code: CodeParseError, Message: "request body is not valid JSON"}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &Error{Code: CodeParseError, Message: "trailing data after the JSON-RPC message"}
	}
	return nil
}

const maxDepth = 64

func walkValue(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return invalid("JSON nesting exceeds %d levels", maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if _, dup := seen[key]; dup {
				return invalid("duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}
