package desk

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/intake"
)

func mappingExercise(t *testing.T) (*Desk, []byte, []byte) {
	t.Helper()
	data, err := Load(os.DirFS("../../../examples"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(data)
	if err != nil {
		t.Fatal(err)
	}
	csv, book := d.Example("codes"), d.Example("mapping")
	if len(data) != Examples || !bytes.Equal(csv, data[6]) || !bytes.Equal(book, data[7]) {
		t.Fatal("incorrect pinned mapping exercise")
	}
	return d, csv, book
}

func TestMappingExercise(t *testing.T) {
	d, csv, book := mappingExercise(t)
	for _, key := range []string{"codes", "mapping"} {
		cloned := d.Example(key)
		cloned[0]++
		if bytes.Equal(cloned, d.Example(key)) {
			t.Fatal("example changed the desk")
		}
	}
	for _, key := range []string{"", "time", "upload", "index.json", "mine-mapping.json"} {
		if d.Example(key) != nil {
			t.Fatal("unexpected example")
		}
	}
	// No column, identifier, station or local code controls the result
	// when the business categories and order membership stay the same.
	replace := strings.NewReplacer(
		"动作码", "本地流程字段", "甲", "虚构西站", "乙", "虚构东站",
		"DEMO-", "CASEPRIVATE-", "B32", "本地运输代号", "H7", "原设备代号",
	)
	private := []byte(replace.Replace(string(csv)))
	dictionary := []byte(replace.Replace(string(book)))
	for _, v := range []int{1, 2, 9999} {
		want, err := d.Compare("none", nil, "sequence", nil, v, false)
		if err != nil || !want.Exportable || want.Source != "events" {
			t.Fatal("standard event baseline", err)
		}
		z := d.ZIP()
		path, err := d.Preview(1)
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.Compare("none", nil, "codes", nil, v, false)
		if err != nil || !reflect.DeepEqual(got, want) || !bytes.Equal(z, d.ZIP()) {
			t.Fatal("encoded demo differs", err)
		}
		got, err = d.CompareMapped("none", nil, private, dictionary, v)
		if err != nil || !reflect.DeepEqual(got, want) || !bytes.Equal(z, d.ZIP()) {
			t.Fatal("custom mapping changed export", err)
		}
		repeated, err := d.Preview(1)
		if err != nil || !reflect.DeepEqual(repeated, path) {
			t.Fatal("handover changed", err)
		}
		if !bytes.Equal(d.Example("codes"), csv) || !bytes.Equal(d.Example("mapping"), book) {
			t.Fatal("private inputs appeared in example downloads")
		}
		got, err = d.CompareMapped("zip", z, private, dictionary, 0)
		if err != nil || got.Status != "same" || !bytes.Equal(z, d.ZIP()) {
			t.Fatal("baseline mismatch", err)
		}
	}
}

func TestMappedInputLifetime(t *testing.T) {
	d, csv, book := mappingExercise(t)
	padded := append(bytes.Clone(book), bytes.Repeat([]byte(" "), intake.MaxMapping-len(book))...)
	for _, tc := range []struct {
		raw, mapping []byte
	}{
		{csv, nil}, {csv, []byte{}}, {csv, append(padded, ' ')},
		{nil, book}, {csv, []byte("{}")}, {csv, csv},
		{bytes.Replace(csv, []byte("B32"), []byte("PRIVATE-UNKNOWN"), 1), book},
		{bytes.ReplaceAll(csv, []byte("DEMO-02"), []byte("NaN")), book},
		{bytes.ReplaceAll(csv, []byte("甲"), []byte("NaN")), book},
		{csv, bytes.Replace(book, []byte("partitioned"), []byte("global"), 1)},
		{csv, bytes.Replace(book, []byte("动作码"), []byte("PRIVATE-COLUMN"), 1)},
	} {
		if _, err := d.CompareMapped("none", nil, csv, padded, 0); err != nil || len(d.ZIP()) == 0 {
			t.Fatal("expected a valid download before the failed replacement", err)
		}
		r, err := d.CompareMapped("none", nil, tc.raw, tc.mapping, 0)
		if err == nil || strings.Contains(err.Error(), "PRIVATE-") || r.Exportable || len(d.ZIP()) != 0 {
			t.Fatal("invalid import exposed a result")
		}
		if _, err := d.Preview(1); !errors.Is(err, ErrPreview) {
			t.Fatal("failed replacement retained the previous demonstration")
		}
	}
	for _, kind := range []string{"mapping", "codes"} {
		if _, err := d.Compare("none", nil, kind, book, 0, false); err == nil {
			t.Fatal("built-in exercise accepted replacement input")
		}
	}
	if _, err := d.Compare("none", nil, "mapping", nil, 0, false); !errors.Is(err, ErrInput) {
		t.Fatal("codebook treated as a sample")
	}
	r, err := d.CompareMapped("demo", nil, csv, book, 0)
	if err != nil || r.Status != "review" || r.Exportable || len(d.ZIP()) != 0 {
		t.Fatal("a different baseline must still put the batch on hold", err)
	}
}
