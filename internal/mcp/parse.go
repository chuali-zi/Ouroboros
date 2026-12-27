package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MCP field names are case-sensitive, include camelCase and may use "/"
// in metadata. Do not bind them to Go structs with case-folding defaults.
type object map[string]any

func (o object) only(keys ...string) bool {
each:
	for k := range o {
		for _, v := range keys {
			if k == v {
				continue each
			}
		}
		return false
	}
	return true
}

func (o object) text(k string) string {
	v, _ := o[k].(string)
	return v
}

func (o object) optionalObject(k string) (object, bool) {
	x, ok := o[k]
	if !ok {
		return object{}, true
	}
	y, ok := x.(object)
	return y, ok
}

func (o object) positive(key string) (int, bool) {
	number, ok := o[key].(json.Number)
	if !ok {
		return 0, false
	}
	return exactPositive(string(number))
}

// JSON Schema accepts 1.0 and 10e-1 as integers. Parse the decimal digits
// of a validated json.Number directly: converting via float64 would also
// accept a nearby non-integer. Keep the exponent bounded, never expand it.
func exactPositive(s string) (int, bool) {
	if s == "" || s[0] == '-' {
		return 0, false
	}
	var shift int64
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp, err := strconv.ParseInt(s[i+1:], 10, 32)
		if err != nil {
			return 0, false
		}
		s, shift = s[:i], exp
	}
	if i := strings.IndexByte(s, '.'); i >= 0 {
		shift -= int64(len(s) - i - 1)
		s = s[:i] + s[i+1:]
	}
	s = strings.TrimLeft(s, "0")
	digits := strings.TrimRight(s, "0")
	shift += int64(len(s) - len(digits))
	if digits == "" || shift < 0 || int64(len(digits))+shift > 10 {
		return 0, false
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	for ; shift > 0; shift-- {
		n *= 10
	}
	if n < 1 || n > 2147483647 {
		return 0, false
	}
	return int(n), true
}

// Decode only one bounded message at a time. Even ignored client metadata
// cannot hide another copy of a field. Data leaves scope after the reply.
func decode(line []byte) (object, int) {
	if !utf8.Valid(line) || !json.Valid(line) {
		return nil, -32700
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	t, ok := value(d, 0)
	if !ok {
		return nil, -32600
	}
	o, ok := t.(object)
	if _, err := d.Token(); !ok || err != io.EOF {
		return nil, -32600
	}
	return o, 0
}

func value(d *json.Decoder, depth int) (any, bool) {
	if depth > 12 {
		return nil, false
	}
	v, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch v {
	case json.Delim('{'):
		out := object{}
		for d.More() {
			key, e := d.Token()
			k, ok := key.(string)
			if e != nil || !ok {
				return nil, false
			}
			if _, used := out[k]; used {
				return nil, false
			}
			item, ok := value(d, depth+1)
			if !ok {
				return nil, false
			}
			out[k] = item
		}
		end, e := d.Token()
		return out, e == nil && end == json.Delim('}')
	case json.Delim('['):
		// No supported method consumes arrays. Arrays in metadata are
		// valid but only their form needs checking.
		for d.More() {
			if _, ok := value(d, depth+1); !ok {
				return nil, false
			}
		}
		end, e := d.Token()
		return json.Delim('['), e == nil && end == json.Delim(']')
	default:
		return v, true
	}
}

func validID(id any) bool {
	switch v := id.(type) {
	case string:
		// Avoid replaying ambiguously decoded surrogate pairs. Only the
		// JSON-RPC request ID is echoed. No client info or free text.
		return len(v) <= 256 && !strings.ContainsRune(v, utf8.RuneError)
	case json.Number:
		_, err := v.Int64()
		return err == nil
	}
	return false
}
