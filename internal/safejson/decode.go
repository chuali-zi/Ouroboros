// Package safejson handles bounded JSON documents with a closed schema.
package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Decode rejects duplicate names, trailing values and unknown fields. Callers
// bound the input before reading it. Values are never returned in public errors.
func Decode(b []byte, dst any) error {
	if !utf8.Valid(b) {
		return errors.New("invalid UTF-8")
	}
	b = bytes.Trim(b, " \r\n\t")
	if len(b) == 0 || b[0] != '{' {
		return errors.New("expected JSON object")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := walk(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}
func walk(d *json.Decoder, depth int) error {
	if depth > 12 {
		return errors.New("JSON nesting too deep")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	switch tok {
	case nil:
		return errors.New("null is not supported")
	case json.Delim('{'):
		names := map[string]bool{}
		for d.More() {
			t, e := d.Token()
			if e != nil {
				return e
			}
			name, ok := t.(string)
			if !ok {
				return errors.New("expected key")
			}
			if !field(name) || names[name] {
				return errors.New("invalid or duplicate field")
			}
			names[name] = true
			if e = walk(d, depth+1); e != nil {
				return e
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := walk(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

// Restrict keys to the actual spelling of this schema. Go's default
// case-insensitive field lookup also recognizes Unicode folds.
func field(k string) bool {
	if k == "" {
		return false
	}
	for _, c := range k {
		if c != '_' && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}
