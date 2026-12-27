package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReadback(t *testing.T) {
	raw, e := os.ReadFile("../../results/rounds-v6.jsonl")
	if e != nil {
		t.Fatal(e)
	}
	d, e := decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	md, e := os.ReadFile("../../results/rounds-v6.md")
	if e != nil || string(md) != d.summary(raw) {
		t.Fatal("summary mismatch", e)
	}
	for _, r := range d.rows {
		for j, s := range r.Cycles {
			known := d.rows[1].Cycles[j]
			for i := 1; i < 6; i += 2 {
				if s[i] != known[i] {
					t.Fatalf("non-matching bytes, round %d", j+1)
				}
			}
		}
	}
	for _, bad := range [][]byte{
		raw[:len(raw)-1],
		append(slices.Clone(raw), '\n'),
		bytes.Replace(raw, []byte("rounds-v1"), []byte("rounds-v2"), 1),
		bytes.Replace(raw, []byte("ScenarioSHA256"), []byte("ProductSHA256"), 1),
		bytes.Replace(raw, []byte("[["), []byte("[[1,2,"), 1),
		bytes.Replace(raw, []byte("{"), []byte("{ "), 1),
	} {
		if _, e = decode(bad); e == nil {
			t.Fatal("accepted malformed recording")
		}
	}
	for _, bad := range []func(*dataset){
		func(x *dataset) { x.rows[0].Index = 0 },
		func(x *dataset) { x.rows[0].Stop = "accepted" },
		func(x *dataset) { x.rows[2].Index = 1 },
		func(x *dataset) { x.rows[2].Steps-- },
		func(x *dataset) { x.rows[9].SuccessBytes-- },
		func(x *dataset) { x.rows[4].Cycles = x.rows[4].Cycles[:2] },
		func(x *dataset) { x.rows[41].Cycles[2][3]++ },
		func(x *dataset) { x.rows[1].Cycles[0][2] = 0 },
		func(x *dataset) { x.rows[runs+1].SuccessBytes = 1 },
		func(x *dataset) { x.ScenarioSHA256 = x.ProductSHA256 },
	} {
		copy := d
		copy.rows = slices.Clone(d.rows)
		for i := range copy.rows {
			copy.rows[i].Cycles = slices.Clone(copy.rows[i].Cycles)
		}
		bad(&copy)
		if copy.validate() == nil {
			t.Fatal("accepted inconsistent row")
		}
	}
	f := filepath.Join(t.TempDir(), "new.jsonl")
	if save(f, raw) != nil || save(f, nil) == nil {
		t.Fatal("no overwrite required")
	}
	if b, e := os.ReadFile(f); e != nil || !bytes.Equal(b, raw) {
		t.Fatal("file changed")
	}
}

func TestRank(t *testing.T) {
	data := make([]int64, 101)
	for i := range data {
		data[i] = int64(1000 * i)
	}
	if quantile(data, 50) != 50 || quantile(data[:100], 95) != 94 || quantile(data, 99) != 99 {
		t.Fatal("quantile must use the nearest rank")
	}
}
