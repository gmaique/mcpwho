package mcp

import (
	"encoding/json"
	"testing"
)

func TestRenameTargetChangesOnlyTheName(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"alpha__echo","arguments":{"text":"hi","n":1.50},"_meta":{"k":"v"}}}`)
	before, err := Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenameTarget(body, "echo")
	if err != nil {
		t.Fatal(err)
	}
	after, err := Parse(out)
	if err != nil {
		t.Fatalf("rewritten body does not parse: %v\n%s", err, out)
	}
	if after.Name != "echo" || after.Method != before.Method || string(after.ID) != string(before.ID) {
		t.Errorf("after = name %q method %q id %s", after.Name, after.Method, after.ID)
	}
	if after.ArgsSHA256 != before.ArgsSHA256 {
		t.Error("the arguments changed")
	}
}

func TestWithCursor(t *testing.T) {
	cursorOf := func(body []byte) (string, bool) {
		var parsed struct {
			Params map[string]json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		raw, ok := parsed.Params["cursor"]
		var cursor string
		_ = json.Unmarshal(raw, &cursor)
		return cursor, ok
	}
	bare := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	out, err := WithCursor(bare, "p2")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := cursorOf(out); got != "p2" {
		t.Errorf("cursor = %q", got)
	}
	theirs := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"from-client","_meta":{"a":1}}}`)
	if out, err = WithCursor(theirs, ""); err != nil {
		t.Fatal(err)
	}
	if _, has := cursorOf(out); has {
		t.Errorf("the client's cursor was sent on: %s", out)
	}
}

func TestListedTools(t *testing.T) {
	tools, next, err := ListedTools([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","inputSchema":{}}],"nextCursor":"n"}}`))
	if err != nil || len(tools) != 1 || next != "n" {
		t.Fatalf("tools %d next %q err %v", len(tools), next, err)
	}
	renamed, err := RenameTool(tools[0], "x__a")
	if err != nil {
		t.Fatal(err)
	}
	if name, _ := ToolName(renamed); name != "x__a" {
		t.Errorf("renamed to %q", name)
	}
	if _, _, err := ListedTools([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"no"}}`)); err == nil {
		t.Error("an error response was read as a tool list")
	}
	if _, err := ToolName(json.RawMessage(`{"title":"nameless"}`)); err == nil {
		t.Error("a tool without a name was accepted")
	}
}

func TestEncodeNameIsReadBackByTheHeaderCheck(t *testing.T) {
	for _, name := range []string{"echo", "get issue", "ação", " padded ", "=?base64?x?="} {
		decoded, ok := decodeName(EncodeName(name))
		if !ok || decoded != name {
			t.Errorf("%q encoded as %q decodes to %q, %v", name, EncodeName(name), decoded, ok)
		}
	}
	if EncodeName("echo") != "echo" {
		t.Error("a plain name was wrapped")
	}
}
