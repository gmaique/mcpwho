package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/gmaique/mcpwho/internal/canonjson"
)

// ChainError reports the first place where a log stops being a valid chain.
type ChainError struct {
	Line   int
	Reason string
}

func (e *ChainError) Error() string {
	return fmt.Sprintf("audit: chain broken at line %d: %s", e.Line, e.Reason)
}

// Summary describes a verified log.
type Summary struct {
	Records  uint64
	HeadHash string
}

// Verify reads a log and checks that every record hashes to its stored hash,
// names the previous record's hash, and carries the next sequence number.
// visit, when not nil, receives each record after it passed.
//
// A log that passes was not edited, reordered or thinned out in the middle.
// Verify cannot tell whether records were removed from the end: compare the
// returned summary with a head recorded elsewhere for that.
func Verify(r io.Reader, visit func(Record)) (Summary, error) {
	reader := bufio.NewReaderSize(r, 1<<16)
	summary := Summary{HeadHash: GenesisHash}
	for line := 1; ; line++ {
		raw, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(bytes.TrimSpace(raw)) > 0 {
				return summary, &ChainError{Line: line, Reason: "record is not terminated by a newline (truncated write?)"}
			}
			return summary, nil
		}
		if err != nil {
			return summary, fmt.Errorf("audit: read line %d: %w", line, err)
		}
		rec, err := verifyLine(raw, summary)
		if err != nil {
			return summary, &ChainError{Line: line, Reason: err.Error()}
		}
		summary.Records = rec.Seq
		summary.HeadHash = rec.Hash
		if visit != nil {
			visit(rec)
		}
	}
}

func verifyLine(raw []byte, prev Summary) (Record, error) {
	generic, err := canonjson.Decode(raw)
	if err != nil {
		return Record{}, errors.New("not a JSON document")
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Record{}, fmt.Errorf("not an audit record: %v", err)
	}
	want, err := hashGeneric(generic)
	if err != nil {
		return Record{}, err
	}
	if rec.Hash != want {
		return Record{}, errors.New("content does not match its hash (record was modified)")
	}
	if rec.PrevHash != prev.HeadHash {
		return Record{}, errors.New("prev_hash does not match the preceding record (records were removed, inserted or reordered)")
	}
	if rec.Seq != prev.Records+1 {
		return Record{}, fmt.Errorf("seq is %d, want %d", rec.Seq, prev.Records+1)
	}
	return rec, nil
}
