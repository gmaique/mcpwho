package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		body string
		want Message
		code int
	}{
		{
			name: "tools/call",
			body: `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"x","limit":5}}}`,
			want: Message{Kind: KindRequest, ID: json.RawMessage("7"), Method: "tools/call", Name: "search", ArgKeys: []string{"limit", "q"}},
		},
		{
			name: "string id, no arguments",
			body: `{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":{"name":"now"}}`,
			want: Message{Kind: KindRequest, ID: json.RawMessage(`"a-1"`), Method: "tools/call", Name: "now"},
		},
		{
			name: "resources/read uses the uri",
			body: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/hosts"}}`,
			want: Message{Kind: KindRequest, ID: json.RawMessage("1"), Method: "resources/read", Name: "file:///etc/hosts"},
		},
		{
			name: "prompts/get",
			body: `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"review","arguments":{"lang":"go"}}}`,
			want: Message{Kind: KindRequest, ID: json.RawMessage("1"), Method: "prompts/get", Name: "review", ArgKeys: []string{"lang"}},
		},
		{
			name: "notification",
			body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			want: Message{Kind: KindNotification, Method: "notifications/initialized"},
		},
		{
			name: "client response to a server request",
			body: `{"jsonrpc":"2.0","id":3,"result":{}}`,
			want: Message{Kind: KindResponse, ID: json.RawMessage("3")},
		},
		{
			name: "initialize carries clientInfo in params",
			body: `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"ide","version":"1.2"}}}`,
			want: Message{Kind: KindRequest, ID: json.RawMessage("0"), Method: "initialize", Client: &ClientInfo{Name: "ide", Version: "1.2"}},
		},
		{
			name: "stateless revision carries clientInfo in _meta",
			body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{` +
				`"io.modelcontextprotocol/clientInfo":{"name":"ide","version":"2.0"},` +
				`"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
				`"traceparent":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"}}}`,
			want: Message{
				Kind: KindRequest, ID: json.RawMessage("1"), Method: "tools/list",
				Client:           &ClientInfo{Name: "ide", Version: "2.0"},
				TraceParent:      "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
				RevisionDeclared: true, Revision: "2026-07-28",
			},
		},
		{name: "empty", body: ``, code: CodeParseError},
		{name: "not json", body: `{"jsonrpc":`, code: CodeParseError},
		{name: "trailing document", body: `{"jsonrpc":"2.0","method":"ping","id":1}{"x":1}`, code: CodeParseError},
		{name: "batch", body: `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, code: CodeInvalidRequest},
		{name: "wrong jsonrpc version", body: `{"jsonrpc":"1.0","id":1,"method":"ping"}`, code: CodeInvalidRequest},
		{name: "null id", body: `{"jsonrpc":"2.0","id":null,"method":"ping"}`, code: CodeInvalidRequest},
		{name: "object id", body: `{"jsonrpc":"2.0","id":{},"method":"ping"}`, code: CodeInvalidRequest},
		{name: "no method and no result", body: `{"jsonrpc":"2.0","id":1}`, code: CodeInvalidRequest},
		{name: "method is not a string", body: `{"jsonrpc":"2.0","id":1,"method":5}`, code: CodeInvalidRequest},
		{name: "params is an array", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["search"]}`, code: CodeInvalidRequest},
		{name: "tools/call without name", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, code: CodeInvalidRequest},
		{name: "arguments is not an object", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":[1]}}`, code: CodeInvalidRequest},

		// Inputs two JSON parsers could read differently. Whichever reading
		// the upstream picks, the proxy must not have authorized another.
		{name: "duplicate method", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"x"}}`, code: CodeInvalidRequest},
		{name: "duplicate tool name", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","name":"delete"}}`, code: CodeInvalidRequest},
		{name: "duplicate key written with an escape", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","n\u0061me":"delete"}}`, code: CodeInvalidRequest},
		{name: "duplicate key inside arguments", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":1,"a":2}}}`, code: CodeInvalidRequest},
		{name: "case variant of method", body: `{"jsonrpc":"2.0","id":1,"Method":"tools/call","method":"tools/list"}`, code: CodeInvalidRequest},
		{name: "case variant of name", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","Name":"delete"}}`, code: CodeInvalidRequest},
		{name: "nesting bomb", body: `{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}}`, code: CodeInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse([]byte(tt.body))
			if tt.code != 0 {
				var protoErr *Error
				if !errors.As(err, &protoErr) {
					t.Fatalf("err = %v, want *mcp.Error", err)
				}
				if protoErr.Code != tt.code {
					t.Fatalf("code = %d (%s), want %d", protoErr.Code, protoErr.Message, tt.code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got.ArgKeys) > 0 && len(got.ArgsSHA256) != 64 {
				t.Errorf("ArgsSHA256 = %q, want 64 hex characters", got.ArgsSHA256)
			}
			got.ArgsSHA256, got.Args = "", nil
			if !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", *got, tt.want)
			}
		})
	}
}

func TestArgumentHashIgnoresKeyOrderAndWhitespace(t *testing.T) {
	a, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"a":1,"b":{"x":"<y>","z":[1,2.50]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{ "b":{"z":[1, 2.50],"x":"<y>"}, "a":1 },"name":"t"}}`))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t","arguments":{"a":2,"b":{"x":"<y>","z":[1,2.50]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if a.ArgsSHA256 != b.ArgsSHA256 {
		t.Error("equal arguments hashed differently")
	}
	if a.ArgsSHA256 == c.ArgsSHA256 {
		t.Error("different arguments hashed equally")
	}
	if want := `{"a":1,"b":{"x":"<y>","z":[1,2.50]}}`; string(a.Args) != want {
		t.Errorf("canonical arguments = %s, want %s", a.Args, want)
	}
}

func TestDeclaredClientInfoIsClipped(t *testing.T) {
	long := strings.Repeat("a", 5000)
	msg, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"` + long + `"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Client.Name) != maxDeclaredLen {
		t.Fatalf("declared name is %d bytes, want it clipped to %d", len(msg.Client.Name), maxDeclaredLen)
	}
}

func TestRevisions(t *testing.T) {
	tests := []struct {
		revision string
		valid    bool
		mirrors  bool
	}{
		{"2026-07-28", true, true},
		{"2027-01-15", true, true},
		{"2025-11-25", true, false},
		{"2025-06-18", true, false},
		{"", false, false},
		{"latest", false, false},
		{"2026-07-28; DROP", false, false},
	}
	for _, tt := range tests {
		if got := ValidRevision(tt.revision); got != tt.valid {
			t.Errorf("ValidRevision(%q) = %v", tt.revision, got)
		}
		if got := MirrorsHeaders(tt.revision); got != tt.mirrors {
			t.Errorf("MirrorsHeaders(%q) = %v", tt.revision, got)
		}
		if got := HasSessions(tt.revision); got == tt.mirrors {
			t.Errorf("HasSessions(%q) = %v", tt.revision, got)
		}
	}
}

func versioned(revision string) *Message {
	return &Message{Kind: KindRequest, Method: "tools/list", RevisionDeclared: true, Revision: revision}
}

func TestParseReadsTheDeclaredProtocolVersion(t *testing.T) {
	tests := []struct {
		name     string
		params   string
		declared bool
		revision string
	}{
		{name: "string", params: `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`, declared: true, revision: "2026-07-28"},
		{name: "number", params: `{"_meta":{"io.modelcontextprotocol/protocolVersion":20260728}}`, declared: true},
		{name: "null", params: `{"_meta":{"io.modelcontextprotocol/protocolVersion":null}}`, declared: true},
		{name: "key absent", params: `{"_meta":{"progressToken":1}}`},
		{name: "no _meta", params: `{}`},
		{name: "old revision field outside _meta", params: `{"protocolVersion":"2025-06-18"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":` + tt.params + `}`))
			if err != nil {
				t.Fatal(err)
			}
			if msg.RevisionDeclared != tt.declared || msg.Revision != tt.revision {
				t.Errorf("declared = %v, revision = %q; want %v, %q", msg.RevisionDeclared, msg.Revision, tt.declared, tt.revision)
			}
		})
	}
}

func TestNormalizeOrigin(t *testing.T) {
	valid := map[string]string{
		"https://app.example.com":      "https://app.example.com",
		"HTTPS://App.Example.COM":      "https://app.example.com",
		"https://app.example.com:443":  "https://app.example.com",
		"http://app.example.com:80":    "http://app.example.com",
		"https://app.example.com:8443": "https://app.example.com:8443",
		"http://localhost:5173":        "http://localhost:5173",
		"http://[::1]:5173":            "http://[::1]:5173",
	}
	for in, want := range valid {
		if got, err := NormalizeOrigin(in); err != nil || got != want {
			t.Errorf("NormalizeOrigin(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "null", "*", "app.example.com", "https://", "ftp://app.example.com", "https://app.example.com/",
		"https://app.example.com/path", "https://app.example.com?x=1", "https://app.example.com#f",
		"https://user@app.example.com", "https://app.example.com:", "https://a.example.com, https://b.example.com",
	} {
		if got, err := NormalizeOrigin(in); err == nil {
			t.Errorf("NormalizeOrigin(%q) = %q, want an error", in, got)
		}
	}
}

func TestCheckHeaders(t *testing.T) {
	call := &Message{Kind: KindRequest, Method: "tools/call", Name: "search"}
	list := &Message{Kind: KindRequest, Method: "tools/list"}
	read := &Message{Kind: KindRequest, Method: "resources/read", Name: "file:///a b"}
	tests := []struct {
		name    string
		msg     *Message
		headers map[string]string
		wantErr bool
	}{
		{name: "matching", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "search"}},
		{name: "surrounding whitespace", msg: call, headers: map[string]string{HeaderMethod: " tools/call ", HeaderName: "search"}},
		{name: "method without name needs no Mcp-Name", msg: list, headers: map[string]string{HeaderMethod: "tools/list"}},
		{name: "resource uri", msg: read, headers: map[string]string{HeaderMethod: "resources/read", HeaderName: "file:///a b"}},
		{name: "non-ASCII name in the Base64 form", msg: &Message{Kind: KindRequest, Method: "tools/call", Name: "búsqueda"},
			headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "=?base64?YsO6c3F1ZWRh?="}},
		{name: "ASCII name sent in the Base64 form", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "=?base64?c2VhcmNo?="}},
		{name: "Base64 form naming another tool", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "=?base64?ZGVsZXRl?="}, wantErr: true},
		{name: "Base64 form with invalid content", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "=?base64?%%%?="}, wantErr: true},
		{name: "uppercase marker is not the Base64 form", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "=?BASE64?c2VhcmNo?="}, wantErr: true},
		{name: "method differs", msg: call, headers: map[string]string{HeaderMethod: "tools/list", HeaderName: "search"}, wantErr: true},
		{name: "name differs", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "delete"}, wantErr: true},
		{name: "name differs by case", msg: call, headers: map[string]string{HeaderMethod: "tools/call", HeaderName: "Search"}, wantErr: true},
		{name: "method missing", msg: call, headers: map[string]string{HeaderName: "search"}, wantErr: true},
		{name: "name missing", msg: call, headers: map[string]string{HeaderMethod: "tools/call"}, wantErr: true},
		{name: "client response carries no method", msg: &Message{Kind: KindResponse}},
		{name: "protocol version equal", msg: versioned(RevisionStateless),
			headers: map[string]string{HeaderProtocolVersion: RevisionStateless, HeaderMethod: "tools/list"}},
		{name: "protocol version equal after trimming the header", msg: versioned(RevisionStateless),
			headers: map[string]string{HeaderProtocolVersion: " " + RevisionStateless + " ", HeaderMethod: "tools/list"}},
		{name: "protocol version differs", msg: versioned("2027-01-01"),
			headers: map[string]string{HeaderProtocolVersion: RevisionStateless, HeaderMethod: "tools/list"}, wantErr: true},
		{name: "protocol version in the body is not a string", msg: &Message{Kind: KindRequest, Method: "tools/list", RevisionDeclared: true},
			headers: map[string]string{HeaderProtocolVersion: RevisionStateless, HeaderMethod: "tools/list"}, wantErr: true},
		{name: "protocol version in the body, header missing", msg: versioned(RevisionStateless),
			headers: map[string]string{HeaderMethod: "tools/list"}, wantErr: true},
		{name: "protocol version absent from the body", msg: list,
			headers: map[string]string{HeaderProtocolVersion: RevisionStateless, HeaderMethod: "tools/list"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tt.headers {
				h.Set(k, v)
			}
			err := CheckHeaders(h, tt.msg)
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var protoErr *Error
			if !errors.As(err, &protoErr) || protoErr.Code != CodeHeaderMismatch {
				t.Fatalf("err = %v, want code %d", err, CodeHeaderMismatch)
			}
		})
	}
}

func TestSSEParser(t *testing.T) {
	tests := []struct {
		name   string
		stream string
		want   []string
	}{
		{name: "LF", stream: "event: message\ndata: one\n\ndata: two\n\n", want: []string{"one", "two"}},
		{name: "CRLF", stream: "event: message\r\ndata: one\r\n\r\ndata: two\r\n\r\n", want: []string{"one", "two"}},
		{name: "CR", stream: "data: one\r\rdata: two\r\r", want: []string{"one", "two"}},
		{name: "multi-line data", stream: "data: {\ndata: \"a\":1}\n\n", want: []string{"{\n\"a\":1}"}},
		{name: "no space after colon", stream: "data:one\n\n", want: []string{"one"}},
		{name: "comments and ids are not data", stream: ": keepalive\n\nid: 5\ndata: one\nretry: 10\n\n", want: []string{"one"}},
		{name: "field that merely starts with data", stream: "database: x\ndata: one\n\n", want: []string{"one"}},
		{name: "unterminated event is not dispatched", stream: "data: one\n\ndata: two\n", want: []string{"one"}},
	}
	for _, tt := range tests {
		// Every way of cutting the stream into chunks must give the same events.
		for _, size := range []int{1, 2, 3, 7, len(tt.stream)} {
			t.Run(tt.name, func(t *testing.T) {
				p := NewSSEParser(true, 1<<20)
				var got []string
				var raw bytes.Buffer
				for rest := []byte(tt.stream); len(rest) > 0; {
					n := min(size, len(rest))
					for _, ev := range p.Feed(rest[:n]) {
						raw.Write(ev.Raw)
						if ev.Data != nil {
							got = append(got, string(ev.Data))
						}
					}
					rest = rest[n:]
				}
				if !reflect.DeepEqual(got, tt.want) {
					t.Errorf("chunk size %d: events = %q, want %q", size, got, tt.want)
				}
				raw.Write(p.Rest())
				if raw.String() != tt.stream {
					t.Errorf("chunk size %d: raw bytes were not preserved:\n got %q\nwant %q", size, raw.String(), tt.stream)
				}
			})
		}
	}
}

func TestSSEParserBoundsInspection(t *testing.T) {
	p := NewSSEParser(false, 16)
	events := p.Feed([]byte("data: " + strings.Repeat("x", 100) + "\n\ndata: ok\n\n"))
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	if !events[0].Oversized {
		t.Error("first event should be flagged oversized")
	}
	if events[1].Oversized || string(events[1].Data) != "ok" {
		t.Errorf("second event = %+v, want data ok", events[1])
	}
	if p.Pending() != 0 {
		t.Errorf("a parser that does not keep raw bytes buffered %d", p.Pending())
	}
}

func TestReadReply(t *testing.T) {
	tests := []struct {
		name      string
		data      string
		matched   bool
		code      *int
		toolError bool
		input     bool
	}{
		{name: "input required", data: `{"jsonrpc":"2.0","id":7,"result":{"resultType":"input_required","inputRequests":{}}}`, matched: true, input: true},
		{name: "complete", data: `{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete","content":[]}}`, matched: true},
		{name: "complete with a tool error", data: `{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete","isError":true}}`, matched: true, toolError: true},
		{name: "resultType of the wrong type does not hide a tool error", data: `{"jsonrpc":"2.0","id":7,"result":{"resultType":7,"isError":true}}`, matched: true, toolError: true},
		{name: "resultType differing by case is not input required", data: `{"jsonrpc":"2.0","id":7,"result":{"resultType":"Input_Required"}}`, matched: true},
		{name: "input_required inside content is not the result type", data: `{"jsonrpc":"2.0","id":7,"result":{"content":[{"resultType":"input_required"}]}}`, matched: true},
		{name: "result", data: `{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`, matched: true},
		{name: "result with spaces around id", data: `{"jsonrpc":"2.0","id": 7 ,"result":{}}`, matched: true},
		{name: "tool error", data: `{"jsonrpc":"2.0","id":7,"result":{"isError":true,"content":[]}}`, matched: true, toolError: true},
		{name: "rpc error", data: `{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"bad"}}`, matched: true, code: ptr(-32602)},
		{name: "id re-encoded by the server still counts", data: `{"jsonrpc":"2.0","id":7.0,"result":{"isError":true}}`, matched: true, toolError: true},
		{name: "null id on an error", data: `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"bad"}}`, matched: true, code: ptr(-32700)},
		{name: "neither result nor error", data: `{"jsonrpc":"2.0","id":7}`},
		{name: "progress notification", data: `{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`},
		{name: "server request reusing the id", data: `{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage"}`},
		{name: "not json", data: `ping`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply, ok := ReadReply([]byte(tt.data))
			if ok != tt.matched {
				t.Fatalf("matched = %v, want %v", ok, tt.matched)
			}
			if !reflect.DeepEqual(reply.ErrorCode, tt.code) || reply.ToolError != tt.toolError || reply.InputRequired != tt.input {
				t.Errorf("reply = %+v", reply)
			}
		})
	}
}

func ptr(v int) *int { return &v }

func TestFilterTools(t *testing.T) {
	const response = `{"jsonrpc":"2.0","id":1,"result":{"tools":[` +
		`{"name":"search","description":"a < b"},{"name":"delete_record"},{"name":"get_user"}],"nextCursor":"c1"}}`
	keep := func(name string) bool { return name != "delete_record" }

	out, removed, err := FilterTools([]byte(response), keep)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	var decoded struct {
		ID     int `json:"id"`
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("filtered output is not JSON: %v", err)
	}
	if len(decoded.Result.Tools) != 2 || decoded.Result.Tools[0].Name != "search" || decoded.Result.Tools[1].Name != "get_user" {
		t.Errorf("tools = %+v", decoded.Result.Tools)
	}
	if decoded.ID != 1 || decoded.Result.NextCursor != "c1" || decoded.Result.Tools[0].Description != "a < b" {
		t.Errorf("other members were not preserved: %s", out)
	}

	t.Run("nothing removed returns the original bytes", func(t *testing.T) {
		out, removed, err := FilterTools([]byte(response), func(string) bool { return true })
		if err != nil || removed != 0 || string(out) != response {
			t.Fatalf("out = %s, removed = %d, err = %v", out, removed, err)
		}
	})
	t.Run("error responses pass through", func(t *testing.T) {
		const rpcErr = `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}`
		out, removed, err := FilterTools([]byte(rpcErr), keep)
		if err != nil || removed != 0 || string(out) != rpcErr {
			t.Fatalf("out = %s, removed = %d, err = %v", out, removed, err)
		}
	})
	t.Run("unreadable tool list is an error, not a pass", func(t *testing.T) {
		for _, bad := range []string{
			`not json`,
			`{"result":{"tools":"all"}}`,
			`{"result":{"tools":[{"description":"nameless"}]}}`,
			`{"result":{"tools":["search"]}}`,
		} {
			if _, _, err := FilterTools([]byte(bad), keep); err == nil {
				t.Errorf("FilterTools(%s) succeeded", bad)
			}
		}
	})
}

func TestErrorBody(t *testing.T) {
	got := string(ErrorBody(json.RawMessage(`"a"`), CodePolicyDenied, "no", map[string]any{"reason": "tool_denied"}))
	want := `{"error":{"code":-31040,"data":{"reason":"tool_denied"},"message":"no"},"id":"a","jsonrpc":"2.0"}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := string(ErrorBody(nil, CodeParseError, "bad", nil)); !strings.Contains(got, `"id":null`) {
		t.Errorf("a response to an unknown request must carry a null id: %s", got)
	}
}
