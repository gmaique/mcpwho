// Package audit writes and checks the hash-chained call log.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gmaique/mcpwho/internal/canonjson"
)

// GenesisHash is the prev_hash of the first record in a log.
var GenesisHash = strings.Repeat("0", sha256.Size*2)

// Decisions and outcomes recorded for a call.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"

	OutcomeOK       = "ok"
	OutcomeAccepted = "accepted"
	// OutcomeInputRequired is a result whose resultType is "input_required":
	// the server asked the client for more input and the request has not
	// completed. It is neither a success nor a failure.
	OutcomeInputRequired = "input_required"
	OutcomeToolError     = "tool_error"
	OutcomeRPCError      = "rpc_error"
	OutcomeDenied        = "denied"
	OutcomeRateLimited   = "rate_limited"
	OutcomeInvalid       = "invalid"
	OutcomeUpstreamError = "upstream_error"
	OutcomeCancelled     = "cancelled"
	OutcomeIncomplete    = "incomplete"
	OutcomeUnknown       = "unknown"
)

// ClientDeclared is the client's unauthenticated self-description. Verified
// is always false; the field exists so that nobody reading a record mistakes
// this for an authenticated identity.
type ClientDeclared struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Verified bool   `json:"verified"`
	// Source is "request" when the client sent it with this call, or
	// "session" when it was remembered from the session's initialize.
	Source string `json:"source"`
}

// Record is one line of the audit log: one MCP message that reached the
// proxy with a valid token.
type Record struct {
	Seq       uint64 `json:"seq"`
	Time      string `json:"time"`
	RequestID string `json:"request_id"`
	Upstream  string `json:"upstream"`
	// Via names the aggregate endpoint the call arrived at, when it did not
	// arrive at the upstream's own address.
	Via string `json:"via,omitempty"`
	// Credential names the upstream credential the call was sent with, when
	// the upstream has a pool of named ones. It is a name, never a secret.
	Credential string `json:"credential,omitempty"`
	// CredentialRetries counts the credentials that were tried and refused
	// by the upstream (rate limited or rejected) before this one.
	CredentialRetries int             `json:"credential_retries,omitempty"`
	ProtocolVersion   string          `json:"protocol_version,omitempty"`
	Kind              string          `json:"kind,omitempty"`
	Method            string          `json:"method,omitempty"`
	Name              string          `json:"name,omitempty"`
	RPCID             string          `json:"rpc_id,omitempty"`
	Agent             string          `json:"agent"`
	User              string          `json:"user"`
	Issuer            string          `json:"issuer"`
	Actors            []string        `json:"actors,omitempty"`
	TokenID           string          `json:"token_id,omitempty"`
	ClientDeclared    *ClientDeclared `json:"client_declared,omitempty"`
	SessionSHA256     string          `json:"session_sha256,omitempty"`
	TraceID           string          `json:"trace_id,omitempty"`
	ArgKeys           []string        `json:"arg_keys,omitempty"`
	ArgsSHA256        string          `json:"args_sha256,omitempty"`
	Args              json.RawMessage `json:"args,omitempty"`
	Decision          string          `json:"decision"`
	DenyReason        string          `json:"deny_reason,omitempty"`
	Outcome           string          `json:"outcome"`
	HTTPStatus        int             `json:"http_status"`
	RPCErrorCode      *int            `json:"rpc_error_code,omitempty"`
	ResponseBytes     int64           `json:"response_bytes"`
	Streamed          bool            `json:"streamed,omitempty"`
	ToolsHidden       int             `json:"tools_hidden,omitempty"`
	Detail            string          `json:"detail,omitempty"`
	DurationMS        float64         `json:"duration_ms"`
	TTFBMS            float64         `json:"ttfb_ms"`
	PrevHash          string          `json:"prev_hash"`
	Hash              string          `json:"hash"`
}

// seal computes the record hash: SHA-256 over the canonical JSON of the
// record without its hash member. prev_hash is part of that JSON, which is
// what links each record to the one before it.
func (r *Record) seal() error {
	r.Hash = ""
	encoded, err := canonjson.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit: encode record: %w", err)
	}
	generic, err := canonjson.Decode(encoded)
	if err != nil {
		return err
	}
	hash, err := hashGeneric(generic)
	if err != nil {
		return err
	}
	r.Hash = hash
	return nil
}

// hashGeneric hashes a decoded record. Working on the generic form rather
// than on the Record struct keeps old logs verifiable after fields are added
// to the struct.
func hashGeneric(generic any) (string, error) {
	obj, ok := generic.(map[string]any)
	if !ok {
		return "", fmt.Errorf("audit: record is not a JSON object")
	}
	delete(obj, "hash")
	canonical, err := canonjson.MarshalGeneric(obj)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
