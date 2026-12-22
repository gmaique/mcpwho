package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Reply is the outcome carried by a JSON-RPC response.
type Reply struct {
	// ErrorCode is set when the response is a JSON-RPC error.
	ErrorCode *int
	// ToolError is set when a tool result reports isError.
	ToolError bool
	// InputRequired is set when the result is an InputRequiredResult
	// (resultType "input_required", revision 2026-07-28): the server is
	// asking the client for sampling, elicitation or roots, and the request
	// has not completed. The client is expected to send it again with the
	// answers.
	InputRequired bool
}

// ResultTypeInputRequired is the resultType of an InputRequiredResult.
const ResultTypeInputRequired = "input_required"

// ReadReply interprets data as a JSON-RPC response. It returns false when
// data is something else, such as a notification or a server-to-client
// request sharing the stream.
//
// The response id is deliberately not compared with the request id. One POST
// carries one request, so the response on its stream is the response to it;
// and a server that re-encodes the id (1.0 as 1, an escaped string as a plain
// one) must not thereby get its tool list past the filter or its error past
// the audit record.
func ReadReply(data []byte) (Reply, bool) {
	top, err := object(data)
	if err != nil {
		return Reply{}, false
	}
	if _, isRequest := top["method"]; isRequest {
		return Reply{}, false
	}
	if rawErr, ok := top["error"]; ok && !isNull(rawErr) {
		var rpcErr struct {
			Code int `json:"code"`
		}
		_ = json.Unmarshal(rawErr, &rpcErr)
		return Reply{ErrorCode: &rpcErr.Code}, true
	}
	rawResult, ok := top["result"]
	if !ok {
		return Reply{}, false
	}
	var result struct {
		IsError bool `json:"isError"`
	}
	_ = json.Unmarshal(rawResult, &result)
	reply := Reply{ToolError: result.IsError}
	// resultType is read by its exact name and separately, so that a value
	// of the wrong JSON type cannot affect how isError is read.
	if fields, err := object(rawResult); err == nil {
		var resultType string
		_ = json.Unmarshal(fields["resultType"], &resultType)
		reply.InputRequired = resultType == ResultTypeInputRequired
	}
	return reply, true
}

// FilterTools removes from a tools/list response every tool for which keep
// returns false. It returns the original bytes when nothing was removed, so
// an unfiltered response is forwarded exactly as the upstream wrote it.
func FilterTools(data []byte, keep func(name string) bool) ([]byte, int, error) {
	top, err := object(data)
	if err != nil {
		return nil, 0, fmt.Errorf("mcp: tools/list response is not a JSON object: %w", err)
	}
	rawResult, ok := top["result"]
	if !ok {
		return data, 0, nil
	}
	result, err := object(rawResult)
	if err != nil {
		return nil, 0, fmt.Errorf("mcp: tools/list result is not an object: %w", err)
	}
	rawTools, ok := result["tools"]
	if !ok {
		return data, 0, nil
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return nil, 0, fmt.Errorf("mcp: tools/list result.tools is not an array: %w", err)
	}
	kept := make([]json.RawMessage, 0, len(tools))
	for _, raw := range tools {
		tool, err := object(raw)
		if err != nil {
			return nil, 0, errors.New("mcp: tools/list entry is not an object")
		}
		var name string
		if err := json.Unmarshal(tool["name"], &name); err != nil {
			return nil, 0, errors.New("mcp: tools/list entry has no name")
		}
		if keep(name) {
			kept = append(kept, raw)
		}
	}
	removed := len(tools) - len(kept)
	if removed == 0 {
		return data, 0, nil
	}
	if result["tools"], err = json.Marshal(kept); err != nil {
		return nil, 0, fmt.Errorf("mcp: encode filtered tools: %w", err)
	}
	if top["result"], err = json.Marshal(result); err != nil {
		return nil, 0, fmt.Errorf("mcp: encode filtered result: %w", err)
	}
	out, err := json.Marshal(top)
	if err != nil {
		return nil, 0, fmt.Errorf("mcp: encode filtered response: %w", err)
	}
	return out, removed, nil
}

// ErrorBody renders a JSON-RPC error response. A nil id yields "id": null,
// which is what JSON-RPC prescribes when the request id is unknown.
func ErrorBody(id json.RawMessage, code int, message string, data map[string]any) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	rpcErr := map[string]any{"code": code, "message": message}
	if len(data) > 0 {
		rpcErr["data"] = data
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcErr})
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
	}
	return body
}
