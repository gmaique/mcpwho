package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sample(i int) *Record {
	return &Record{
		Time:       time.Unix(1_800_000_000+int64(i), 0).UTC().Format(time.RFC3339Nano),
		RequestID:  fmt.Sprintf("req-%d", i),
		Upstream:   "demo",
		Kind:       "request",
		Method:     "tools/call",
		Name:       "search",
		Agent:      "support-bot",
		User:       "alice",
		Issuer:     "https://idp.example.com",
		ArgKeys:    []string{"q"},
		ArgsSHA256: strings.Repeat("a", 64),
		Decision:   DecisionAllow,
		Outcome:    OutcomeOK,
		HTTPStatus: 200,
		DurationMS: 12.345,
		TTFBMS:     3.21,
	}
}

func writeLog(t *testing.T, n int) (string, [][]byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := w.Append(sample(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	return path, lines[:len(lines)-1]
}

func verifyBytes(data []byte) (Summary, error) {
	return Verify(bytes.NewReader(data), nil)
}

func chainLine(t *testing.T, err error) int {
	t.Helper()
	var chainErr *ChainError
	if !errors.As(err, &chainErr) {
		t.Fatalf("err = %v, want *ChainError", err)
	}
	return chainErr.Line
}

func TestChainVerifies(t *testing.T) {
	path, lines := writeLog(t, 5)
	if len(lines) != 5 {
		t.Fatalf("lines = %d, want 5", len(lines))
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	var seen []Record
	summary, err := Verify(file, func(r Record) { seen = append(seen, r) })
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 5 || len(seen) != 5 {
		t.Fatalf("records = %d, visited = %d", summary.Records, len(seen))
	}
	if seen[0].PrevHash != GenesisHash {
		t.Errorf("first prev_hash = %s, want the genesis hash", seen[0].PrevHash)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i].PrevHash != seen[i-1].Hash {
			t.Errorf("record %d is not linked to record %d", i+1, i)
		}
		if seen[i].Seq != uint64(i+1) {
			t.Errorf("seq = %d, want %d", seen[i].Seq, i+1)
		}
	}
	if summary.HeadHash != seen[4].Hash {
		t.Error("summary head is not the last record's hash")
	}
}

func TestVerifyDetectsModifiedRecord(t *testing.T) {
	_, lines := writeLog(t, 5)

	tests := map[string]func([]byte) []byte{
		"user rewritten": func(l []byte) []byte {
			return bytes.Replace(l, []byte(`"user":"alice"`), []byte(`"user":"mallory"`), 1)
		},
		"tool rewritten": func(l []byte) []byte {
			return bytes.Replace(l, []byte(`"name":"search"`), []byte(`"name":"delete"`), 1)
		},
		"outcome rewritten": func(l []byte) []byte {
			return bytes.Replace(l, []byte(`"outcome":"ok"`), []byte(`"outcome":"denied"`), 1)
		},
		"field added": func(l []byte) []byte { return bytes.Replace(l, []byte(`{"seq"`), []byte(`{"note":"x","seq"`), 1) },
		"field removed": func(l []byte) []byte {
			return bytes.Replace(l, []byte(`"arg_keys":["q"],`), nil, 1)
		},
		"number reformatted": func(l []byte) []byte {
			return bytes.Replace(l, []byte(`"duration_ms":12.345`), []byte(`"duration_ms":12.3450`), 1)
		},
	}
	for name, tamper := range tests {
		t.Run(name, func(t *testing.T) {
			tampered := make([][]byte, len(lines))
			copy(tampered, lines)
			tampered[2] = tamper(lines[2])
			if bytes.Equal(tampered[2], lines[2]) {
				t.Fatal("test bug: the tampering changed nothing")
			}
			summary, err := verifyBytes(bytes.Join(tampered, nil))
			if line := chainLine(t, err); line != 3 {
				t.Fatalf("break reported at line %d, want 3", line)
			}
			if summary.Records != 2 {
				t.Errorf("valid records before the break = %d, want 2", summary.Records)
			}
		})
	}
}

// Recomputing the hash of an edited record is not enough: the next record
// still names the old hash.
func TestVerifyDetectsModifiedRecordWithRecomputedHash(t *testing.T) {
	_, lines := writeLog(t, 5)
	var rec Record
	if err := json.Unmarshal(lines[2], &rec); err != nil {
		t.Fatal(err)
	}
	rec.User = "mallory"
	if err := rec.seal(); err != nil {
		t.Fatal(err)
	}
	forged, _ := json.Marshal(rec)
	lines[2] = append(forged, '\n')

	_, err := verifyBytes(bytes.Join(lines, nil))
	if line := chainLine(t, err); line != 4 {
		t.Fatalf("break reported at line %d, want 4 (the record after the forged one)", line)
	}
}

func TestVerifyDetectsDeletedRecord(t *testing.T) {
	_, lines := writeLog(t, 5)

	t.Run("from the middle", func(t *testing.T) {
		thinned := append(append([][]byte{}, lines[:2]...), lines[3:]...)
		_, err := verifyBytes(bytes.Join(thinned, nil))
		if line := chainLine(t, err); line != 3 {
			t.Fatalf("break reported at line %d, want 3", line)
		}
	})
	t.Run("from the start", func(t *testing.T) {
		_, err := verifyBytes(bytes.Join(lines[1:], nil))
		if line := chainLine(t, err); line != 1 {
			t.Fatalf("break reported at line %d, want 1", line)
		}
	})
	t.Run("reordered", func(t *testing.T) {
		swapped := [][]byte{lines[0], lines[2], lines[1], lines[3], lines[4]}
		_, err := verifyBytes(bytes.Join(swapped, nil))
		if line := chainLine(t, err); line != 2 {
			t.Fatalf("break reported at line %d, want 2", line)
		}
	})
	t.Run("duplicated", func(t *testing.T) {
		doubled := [][]byte{lines[0], lines[1], lines[1], lines[2]}
		_, err := verifyBytes(bytes.Join(doubled, nil))
		if line := chainLine(t, err); line != 3 {
			t.Fatalf("break reported at line %d, want 3", line)
		}
	})
	// The documented limit: a chain cut at the end is still a valid chain.
	// Only a head recorded elsewhere reveals the cut.
	t.Run("from the end is only visible against an anchored head", func(t *testing.T) {
		full, err := verifyBytes(bytes.Join(lines, nil))
		if err != nil {
			t.Fatal(err)
		}
		cut, err := verifyBytes(bytes.Join(lines[:3], nil))
		if err != nil {
			t.Fatalf("a truncated chain is expected to verify on its own: %v", err)
		}
		if cut.HeadHash == full.HeadHash || cut.Records != 3 {
			t.Fatalf("truncation must change the summary: %+v vs %+v", cut, full)
		}
	})
	t.Run("half-written last record", func(t *testing.T) {
		data := bytes.Join(lines, nil)
		_, err := verifyBytes(data[:len(data)-20])
		if line := chainLine(t, err); line != 5 {
			t.Fatalf("break reported at line %d, want 5", line)
		}
	})
}

func TestVerifyEmptyLog(t *testing.T) {
	summary, err := verifyBytes(nil)
	if err != nil || summary.Records != 0 || summary.HeadHash != GenesisHash {
		t.Fatalf("summary = %+v, err = %v", summary, err)
	}
}

// Records written by a newer version, with fields this version's Record
// struct does not know, must still verify: the hash is computed over the
// JSON as written, not over the struct.
func TestVerifyAcceptsUnknownFields(t *testing.T) {
	rec := map[string]any{
		"seq": 1, "time": "2027-01-01T00:00:00Z", "agent": "a", "user": "u",
		"future_field": map[string]any{"z": 1, "a": []any{1.50, "x"}},
		"prev_hash":    GenesisHash,
	}
	hash, err := hashGeneric(mustGeneric(t, rec))
	if err != nil {
		t.Fatal(err)
	}
	rec["hash"] = hash
	line, _ := json.Marshal(rec)
	if _, err := verifyBytes(append(line, '\n')); err != nil {
		t.Fatalf("record with an unknown field failed verification: %v", err)
	}
}

func mustGeneric(t *testing.T, v any) any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOpenResumesChain(t *testing.T) {
	path, _ := writeLog(t, 3)

	w, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if seq, _ := w.Head(); seq != 3 {
		t.Fatalf("resumed at seq %d, want 3", seq)
	}
	for i := 3; i < 6; i++ {
		if err := w.Append(sample(i)); err != nil {
			t.Fatal(err)
		}
	}
	seq, head := w.Head()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(path)
	summary, err := verifyBytes(data)
	if err != nil {
		t.Fatalf("chain broken across a restart: %v", err)
	}
	if summary.Records != 6 || seq != 6 || summary.HeadHash != head {
		t.Fatalf("summary = %+v, head = %d %s", summary, seq, head)
	}
}

func TestOpenRefusesDamagedTail(t *testing.T) {
	path, _ := writeLog(t, 3)
	data, _ := os.ReadFile(path)

	t.Run("truncated record", func(t *testing.T) {
		damaged := filepath.Join(t.TempDir(), "a.jsonl")
		if err := os.WriteFile(damaged, data[:len(data)-10], 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(damaged, false); err == nil {
			t.Fatal("Open appended to a log whose last record is cut off")
		}
	})
	t.Run("not a record", func(t *testing.T) {
		damaged := filepath.Join(t.TempDir(), "b.jsonl")
		if err := os.WriteFile(damaged, []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(damaged, false); err == nil {
			t.Fatal("Open accepted a file that is not an audit log")
		}
	})
}

func TestConcurrentAppendsFormOneChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				if err := w.Append(sample(g*100 + i)); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	summary, err := verifyBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 200 {
		t.Fatalf("records = %d, want 200", summary.Records)
	}
}

func TestRecordKeepsHTMLCharactersReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	rec := sample(0)
	rec.Name = "file:///a?b=1&c=<d>"
	if err := w.Append(rec); err != nil {
		t.Fatal(err)
	}
	w.Close()
	data, _ := os.ReadFile(path)
	if !bytes.Contains(data, []byte(`"name":"file:///a?b=1&c=<d>"`)) {
		t.Errorf("record was HTML-escaped: %s", data)
	}
	if _, err := verifyBytes(data); err != nil {
		t.Fatal(err)
	}
}

func TestReport(t *testing.T) {
	records := []Record{}
	add := func(agent, user, method, name, decision, reason, outcome string, ms float64, at int64) {
		records = append(records, Record{
			Time:  time.Unix(at, 0).UTC().Format(time.RFC3339Nano),
			Agent: agent, User: user, Upstream: "demo", Kind: "request", Method: method, Name: name,
			Decision: decision, DenyReason: reason, Outcome: outcome, DurationMS: ms,
		})
	}
	const t0 = 1_800_000_000
	for i := range 20 {
		outcome := OutcomeOK
		if i >= 18 {
			outcome = OutcomeToolError
		}
		add("support-bot", "alice", "tools/call", "search", DecisionAllow, "", outcome, float64(i+1), t0+int64(i))
	}
	add("support-bot", "alice", "tools/call", "delete_record", DecisionDeny, "tool_denied", OutcomeDenied, 0.2, t0+30)
	add("support-bot", "alice", "tools/call", "delete_record", DecisionDeny, "tool_denied", OutcomeDenied, 0.2, t0+31)
	add("support-bot", "bob", "tools/list", "", DecisionAllow, "", OutcomeOK, 5, t0+40)
	add("ide-agent", "bob", "tools/call", "search", DecisionAllow, "", OutcomeRPCError, 7, t0+50)
	add("ide-agent", "bob", "tools/call", "search", DecisionDeny, "rate_limit_agent", OutcomeRateLimited, 0.1, t0+51)

	render := func(f Filter) string {
		r := NewReport(f)
		for _, rec := range records {
			r.Add(rec)
		}
		var out bytes.Buffer
		if err := r.Write(&out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	t.Run("everything", func(t *testing.T) {
		got := render(Filter{})
		want := strings.TrimLeft(`
records: 25   from 2027-01-15T08:00:00Z to 2027-01-15T08:00:51Z

AGENT        USER   UPSTREAM  METHOD      NAME           CALLS  ERRORS  DENIED  ERR%   P50_MS  P95_MS
ide-agent    bob    demo      tools/call  search         2      1       1       100.0  7.0     7.0
support-bot  alice  demo      tools/call  delete_record  2      0       2       -      -       -
support-bot  alice  demo      tools/call  search         20     2       0       10.0   10.0    19.0
support-bot  bob    demo      tools/list  -              1      0       0       0.0    5.0     5.0

denials
AGENT        USER   REASON            COUNT
ide-agent    bob    rate_limit_agent  1
support-bot  alice  tool_denied       2
`, "\n")
		if got != want {
			t.Errorf("report\n got:\n%s\nwant:\n%s", got, want)
		}
	})
	// input_required round trips get their own column, and are neither
	// errors, nor part of the error rate, nor of the percentiles.
	t.Run("input required", func(t *testing.T) {
		saved := records
		defer func() { records = saved }()
		records = nil
		add("ide-agent", "bob", "tools/call", "deploy", DecisionAllow, "", OutcomeInputRequired, 900, t0)
		add("ide-agent", "bob", "tools/call", "deploy", DecisionAllow, "", OutcomeOK, 40, t0+1)
		add("ide-agent", "bob", "tools/call", "ask", DecisionAllow, "", OutcomeInputRequired, 3, t0+2)
		add("ide-agent", "bob", "tools/call", "search", DecisionAllow, "", OutcomeToolError, 7, t0+3)
		got := render(Filter{})
		want := strings.TrimLeft(`
records: 4   from 2027-01-15T08:00:00Z to 2027-01-15T08:00:03Z

AGENT      USER  UPSTREAM  METHOD      NAME    CALLS  ERRORS  DENIED  INPUT_REQ  ERR%   P50_MS  P95_MS
ide-agent  bob   demo      tools/call  ask     1      0       0       1          -      -       -
ide-agent  bob   demo      tools/call  deploy  2      0       0       1          0.0    40.0    40.0
ide-agent  bob   demo      tools/call  search  1      1       0       0          100.0  7.0     7.0
`, "\n")
		if got != want {
			t.Errorf("report\n got:\n%s\nwant:\n%s", got, want)
		}
	})
	t.Run("by agent", func(t *testing.T) {
		got := render(Filter{Agent: "ide-*"})
		if !strings.Contains(got, "records: 2 ") || strings.Contains(got, "support-bot") {
			t.Errorf("agent filter leaked other agents:\n%s", got)
		}
	})
	t.Run("by user", func(t *testing.T) {
		got := render(Filter{User: "bob"})
		if !strings.Contains(got, "records: 3 ") || strings.Contains(got, "alice") {
			t.Errorf("user filter leaked other users:\n%s", got)
		}
	})
	t.Run("by tool", func(t *testing.T) {
		got := render(Filter{Tool: "delete_*"})
		if !strings.Contains(got, "records: 2 ") || strings.Contains(got, "tools/list") {
			t.Errorf("tool filter:\n%s", got)
		}
	})
	t.Run("since", func(t *testing.T) {
		got := render(Filter{Since: time.Unix(t0+40, 0)})
		if !strings.Contains(got, "records: 3 ") {
			t.Errorf("since filter:\n%s", got)
		}
	})
	t.Run("nothing matches", func(t *testing.T) {
		if got := render(Filter{Agent: "nobody"}); got != "no records match\n" {
			t.Errorf("got %q", got)
		}
	})
}

func TestPercentileNearestRank(t *testing.T) {
	values := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	for p, want := range map[float64]float64{50: 5, 95: 10, 90: 9, 100: 10, 1: 1} {
		if got := percentile(values, p); got != want {
			t.Errorf("p%v = %v, want %v", p, got, want)
		}
	}
}

func TestReportCredentials(t *testing.T) {
	r := NewReport(Filter{})
	at := time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339Nano)
	add := func(upstream, credential string, retries int) {
		r.Add(Record{
			Time: at, Agent: "client-1", User: "alice@example.com", Upstream: upstream, Kind: "request",
			Method: "tools/call", Name: "query", Decision: DecisionAllow, Outcome: OutcomeOK, DurationMS: 1,
			Credential: credential, CredentialRetries: retries,
		})
	}
	add("metrics", "account-a", 0)
	add("metrics", "account-b", 0)
	add("metrics", "account-b", 1)
	add("metrics", "account-b", 1)
	// An upstream with one unnamed credential is not in the table.
	add("grafana", "", 0)

	var out bytes.Buffer
	if err := r.Write(&out); err != nil {
		t.Fatal(err)
	}
	want := `
upstream credentials
UPSTREAM  CREDENTIAL  CALLS  AFTER_RETRY
metrics   account-a   1      0
metrics   account-b   3      2
`
	if !strings.HasSuffix(out.String(), want) {
		t.Errorf("report does not end with the credential table:\n%s", out.String())
	}

	// Without pooled upstreams the report keeps its old form.
	plain := NewReport(Filter{})
	plain.Add(Record{Time: at, Agent: "a", User: "u", Upstream: "grafana", Kind: "request", Method: "tools/list", Decision: DecisionAllow, Outcome: OutcomeOK})
	out.Reset()
	if err := plain.Write(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "upstream credentials") {
		t.Errorf("credential table printed without pooled upstreams:\n%s", out.String())
	}
}
