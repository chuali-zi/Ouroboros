package safejson

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

type doc struct {
	Decision string `json:"decision"`
	Revision int    `json:"revision"`
	Extra    *doc   `json:"extra,omitempty"`
}

func TestObjectOnly(t *testing.T) {
	for _, s := range []string{"", " ", "null", "[]", "\x00", "{\"decision\":\"\xff\"}", `{"decision":"a","deci\u0073ion":"b"}`, `{"deciſion":"a"}`, `{"decision":null}`, `{}{}`, `{"extra":{"Bad":1}}`, `{"extra":{"decision":"1","decision":"2"}}`, `{"extra":{"unknown":0}}`, `{"revision":0.5}`, strings.Repeat(`{"extra":`, 13) + "{}" + strings.Repeat("}", 13)} {
		var x doc
		if err := Decode([]byte(s), &x); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	for _, s := range []string{`{"decision":"需复测","revision":2}`, `{"extra":{"revision":1}}`, "\n {}\t"} {
		var x doc
		if err := Decode([]byte(s), &x); err != nil {
			t.Fatal(err)
		}
	}
}
func FuzzDecodeReview(f *testing.F) {
	for _, d := range []string{`{"decision":"recheck","revision":1}`, `{"extra":{"revision":2}}`, `{"decision":3, "decision":4}`, "[]", "null"} {
		f.Add([]byte(d))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 2048 {
			return
		}
		var x doc
		if Decode(b, &x) != nil {
			return
		}
		if !json.Valid(b) || !utf8.Valid(b) {
			t.Fatal("invalid JSON accepted")
		}
		out, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		var y doc
		if err := Decode(out, &y); err != nil {
			t.Fatal("round trip", err)
		}
	})
}
