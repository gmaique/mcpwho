package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// The functions in this file change messages on their way through an
// aggregate endpoint, where one address stands for several upstreams and a
// tool is published under a name the upstream does not know.

// RenameTarget returns body with params.name set to name. body must already
// have passed Parse, which is what guarantees that params has one "name"
// member and no variant of it.
func RenameTarget(body []byte, name string) ([]byte, error) {
	return editParams(body, func(params map[string]json.RawMessage) error {
		encoded, err := json.Marshal(name)
		if err != nil {
			return err
		}
		params["name"] = encoded
		return nil
	})
}

// WithCursor returns a tools/list body asking for the page at cursor, or for
// the first page when cursor is empty.
func WithCursor(body []byte, cursor string) ([]byte, error) {
	return editParams(body, func(params map[string]json.RawMessage) error {
		if cursor == "" {
			delete(params, "cursor")
			return nil
		}
		encoded, err := json.Marshal(cursor)
		if err != nil {
			return err
		}
		params["cursor"] = encoded
		return nil
	})
}

func editParams(body []byte, edit func(map[string]json.RawMessage) error) ([]byte, error) {
	top, err := object(body)
	if err != nil {
		return nil, fmt.Errorf("mcp: message is not a JSON object: %w", err)
	}
	params := map[string]json.RawMessage{}
	if raw, ok := top["params"]; ok && !isNull(raw) {
		if params, err = object(raw); err != nil {
			return nil, fmt.Errorf("mcp: params is not an object: %w", err)
		}
	}
	if err := edit(params); err != nil {
		return nil, err
	}
	if len(params) == 0 {
		delete(top, "params")
	} else if top["params"], err = json.Marshal(params); err != nil {
		return nil, err
	}
	return json.Marshal(top)
}

// ListedTools reads one page of a tools/list response: the tools as the
// server wrote them and the cursor of the next page, if any. A JSON-RPC
// error response is returned as an error.
func ListedTools(reply []byte) ([]json.RawMessage, string, error) {
	top, err := object(reply)
	if err != nil {
		return nil, "", fmt.Errorf("mcp: tools/list response is not a JSON object: %w", err)
	}
	if rawErr, ok := top["error"]; ok && !isNull(rawErr) {
		return nil, "", errors.New("mcp: tools/list answered with a JSON-RPC error")
	}
	result, err := object(top["result"])
	if err != nil {
		return nil, "", fmt.Errorf("mcp: tools/list result is not an object: %w", err)
	}
	var tools []json.RawMessage
	if raw, ok := result["tools"]; ok {
		if err := json.Unmarshal(raw, &tools); err != nil {
			return nil, "", fmt.Errorf("mcp: tools/list result.tools is not an array: %w", err)
		}
	}
	var next string
	if raw, ok := result["nextCursor"]; ok && !isNull(raw) {
		if err := json.Unmarshal(raw, &next); err != nil {
			return nil, "", errors.New("mcp: tools/list nextCursor is not a string")
		}
	}
	return tools, next, nil
}

// ToolName returns the name of one entry of a tools/list response.
func ToolName(tool json.RawMessage) (string, error) {
	fields, err := object(tool)
	if err != nil {
		return "", errors.New("mcp: tools/list entry is not an object")
	}
	var name string
	if err := json.Unmarshal(fields["name"], &name); err != nil || name == "" {
		return "", errors.New("mcp: tools/list entry has no name")
	}
	return name, nil
}

// RenameTool returns a tools/list entry published under another name.
func RenameTool(tool json.RawMessage, name string) (json.RawMessage, error) {
	fields, err := object(tool)
	if err != nil {
		return nil, errors.New("mcp: tools/list entry is not an object")
	}
	if fields["name"], err = json.Marshal(name); err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

// EncodeName renders a name as an Mcp-Name header value: as it is when it is
// printable ASCII without surrounding spaces, and in the Base64 form the
// specification prescribes otherwise.
func EncodeName(name string) string {
	plain := name != "" && name[0] != ' ' && name[len(name)-1] != ' '
	for i := 0; plain && i < len(name); i++ {
		plain = name[i] >= 0x20 && name[i] < 0x7f
	}
	if plain && !(len(name) >= len(base64Prefix) && name[:len(base64Prefix)] == base64Prefix) {
		return name
	}
	return base64Prefix + base64.StdEncoding.EncodeToString([]byte(name)) + base64Suffix
}
