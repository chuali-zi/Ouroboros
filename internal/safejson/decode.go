// Package safejson handles bounded JSON documents with a closed schema.
package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Decode rejects duplicate names, trailing values and unknown fields. Callers
// bound the input before reading it. Values are never returned in public errors.
func Decode(b []byte, dst any) error {
	if !utf8.Valid(b) {
		return errors.New("invalid UTF-8")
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
			if name != strings.ToLower(name) || names[name] {
				return fmt.Errorf("invalid or duplicate field %q", name)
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
