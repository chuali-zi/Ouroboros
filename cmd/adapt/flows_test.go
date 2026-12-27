package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

func TestGroupedDirectory(t *testing.T) {
	data, e := os.ReadFile("../../examples/adapt/mine-branches.csv")
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(t.TempDir(), "flows")
	call := func(args ...string) ([]byte, error) {
		var buf bytes.Buffer
		err := run(args, bytes.NewReader(data), &buf)
		return buf.Bytes(), err
	}
	if b, e := call("-out", "-"); e != adapt.ErrMultiple || len(b) > 0 {
		t.Fatal("silent selection", e)
	}
	if b, e := call("-scope", "3", "-out", "-"); e != adapt.ErrScope || len(b) > 0 {
		t.Fatal("missing scope", e)
	}
	if _, e = call("-out", dir); e != nil {
		t.Fatal(e)
	}
	if _, e = call("-out", dir); e != errWrite {
		t.Fatal("overwrote grouped output")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "index.json"))
	if e != nil {
		t.Fatal(e)
	}
	idx, e := call("-preview")
	if e != nil || !bytes.Equal(raw, idx) {
		t.Fatal("CLI preview differs", e)
	}
	var rows struct{ Flows []adapt.Flow }
	if json.Unmarshal(raw, &rows) != nil || len(rows.Flows) != 2 {
		t.Fatal("manifest")
	}
	for i, f := range rows.Flows {
		k := strconv.Itoa(i + 1)
		if f.Index != i+1 || f.Directory != "flow-0"+k {
			t.Fatal(f)
		}
		for _, p := range []struct {
			name string
			flag []string
		}{
			{"scenario.json", []string{"-out", "-"}}, {"review.json", []string{"-preview"}},
		} {
			expected, e := os.ReadFile(filepath.Join(dir, f.Directory, p.name))
			if e != nil {
				t.Fatal(e)
			}
			body, e := call(append([]string{"-scope", k}, p.flag...)...)
			if e != nil || !bytes.Equal(body, expected) {
				t.Fatal("selection differs", e)
			}
		}
	}
}
