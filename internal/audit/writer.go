package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// Writer appends sealed records to a JSONL file. Appends are serialized, so
// the order of lines is the order of the chain.
type Writer struct {
	mu   sync.Mutex
	file *os.File
	sync bool
	seq  uint64
	prev string
}

// tailWindow bounds how far back Open looks for the last record.
const tailWindow = 8 << 20

// Open opens or creates the log at path and resumes the chain from its last
// record. With sync set, every append is followed by fsync.
func Open(path string, sync bool) (*Writer, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	w := &Writer{file: file, sync: sync, prev: GenesisHash}
	if err := w.resume(); err != nil {
		file.Close()
		return nil, fmt.Errorf("audit: resume %s: %w", path, err)
	}
	return w, nil
}

func (w *Writer) resume() error {
	info, err := w.file.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if size == 0 {
		return nil
	}
	start := max(size-tailWindow, 0)
	tail := make([]byte, size-start)
	if _, err := w.file.ReadAt(tail, start); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if tail[len(tail)-1] != '\n' {
		return errors.New("last record is truncated; inspect the file with 'mcpwho audit verify' before reusing it")
	}
	tail = tail[:len(tail)-1]
	if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	} else if start > 0 {
		return errors.New("last record is larger than the resume window")
	}
	var last struct {
		Seq  uint64 `json:"seq"`
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(tail, &last); err != nil {
		return fmt.Errorf("last record is not valid JSON: %w", err)
	}
	if last.Seq == 0 || len(last.Hash) != len(GenesisHash) {
		return errors.New("last record has no usable seq and hash")
	}
	w.seq, w.prev = last.Seq, last.Hash
	return nil
}

// Append assigns the next sequence number, links the record to the chain and
// writes it. The record is updated in place with seq, prev_hash and hash.
func (w *Writer) Append(rec *Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	rec.Seq = w.seq + 1
	rec.PrevHash = w.prev
	if err := rec.seal(); err != nil {
		return err
	}
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return fmt.Errorf("audit: encode record: %w", err)
	}
	if _, err := w.file.Write(line.Bytes()); err != nil {
		return fmt.Errorf("audit: write record: %w", err)
	}
	if w.sync {
		if err := w.file.Sync(); err != nil {
			return fmt.Errorf("audit: sync: %w", err)
		}
	}
	w.seq, w.prev = rec.Seq, rec.Hash
	return nil
}

// Head returns the sequence number and hash of the last record written.
// Publishing this pair somewhere the proxy host cannot rewrite is what turns
// tamper evidence for the middle of the log into tamper evidence for its end.
func (w *Writer) Head() (uint64, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seq, w.prev
}

// Close flushes and closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.file.Sync(); err != nil {
		w.file.Close()
		return fmt.Errorf("audit: sync: %w", err)
	}
	return w.file.Close()
}
