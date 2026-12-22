// Package canonjson produces a canonical JSON encoding: object keys sorted,
// no insignificant whitespace, no HTML escaping, and number literals kept
// exactly as written. Two documents that differ only in key order or
// whitespace encode to the same bytes, which is what hashing needs.
package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Marshal encodes v canonically. v is first encoded with encoding/json and
// then normalized, so struct tags apply as usual.
func Marshal(v any) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("canonjson: encode: %w", err)
	}
	return Normalize(raw.Bytes())
}

// Normalize re-encodes a JSON document canonically.
func Normalize(data []byte) ([]byte, error) {
	generic, err := Decode(data)
	if err != nil {
		return nil, err
	}
	return encode(generic)
}

// Decode parses a single JSON document into generic values, keeping numbers
// as json.Number so that re-encoding does not alter them.
func Decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("canonjson: decode: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("canonjson: trailing data after JSON document")
	}
	return generic, nil
}

// MarshalGeneric encodes values produced by Decode.
func MarshalGeneric(v any) ([]byte, error) { return encode(v) }

func encode(v any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	// encoding/json sorts map keys, which is the only ordering freedom left
	// once the document is held as generic maps and slices.
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("canonjson: encode: %w", err)
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}
