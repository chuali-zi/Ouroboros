package main

import (
	"bytes"
	"encoding/csv"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestIdentitySubstitution(t *testing.T) {
	for _, pair := range [][2]fixture{fixtures, branches, loads} {
		for _, f := range pair {
			src, e := os.ReadFile("../../../examples/adapt/" + f.file)
			if e != nil || sum(src) != f.input {
				t.Fatal(e)
			}
			if !bytes.Equal(src, change(src, 0)) {
				t.Fatal("initial sample changed")
			}
			a, b := change(src, 1), change(src, 2)
			if bytes.Equal(a, b) || bytes.Equal(a, src) || !bytes.Contains(a, []byte("SYNTHETIC-1-")) {
				t.Fatal("replacement did not change private labels")
			}
			if strings.Count(string(a), "\n") != strings.Count(string(src), "\n") {
				t.Fatal("row count changed")
			}
		}
	}
}
func TestPinnedDimensions(t *testing.T) {
	for _, f := range append(append(fixtures[:], branches[:]...), loads[:]...) {
		if len(f.steps)*2*24 != f.roots || len(f.output) != 64 || f.rounds*f.per > 12 {
			t.Fatal("fixture dimensions", f.file)
		}
	}
}

func TestSiteControlDiffersOnlyByPartition(t *testing.T) {
	for _, f := range []fixture{branches[0], loads[0]} {
		src, e := os.ReadFile("../../../examples/adapt/" + f.file)
		if e != nil || sum(src) != f.input {
			t.Fatal(e)
		}
		for _, trial := range []int{0, 1, 2880} {
			x, e := renumber(change(src, trial), trial, true)
			if e != nil {
				t.Fatal(e)
			}
			y, e := renumber(change(src, trial), trial, false)
			if e != nil {
				t.Fatal(e)
			}
			full, err := csv.NewReader(bytes.NewReader(x)).ReadAll()
			reduced, e := csv.NewReader(bytes.NewReader(y)).ReadAll()
			if e != nil || err != nil || len(full) != len(reduced) {
				t.Fatal(err, e)
			}
			distinct, labels := map[string]bool{}, map[string]bool{}
			for i, row := range full {
				if !slices.Equal(row[:len(row)-1], reduced[i]) {
					t.Fatal("control changed other fields")
				}
				if i == 0 {
					continue
				}
				distinct[row[2]] = true
				labels[row[2]+"@"+row[len(row)-1]] = true
			}
			if len(distinct) != 6 || len(labels) != 9 {
				t.Fatal("expected three reused numbers")
			}
		}
	}
}

func TestGuardInputs(t *testing.T) {
	a, b := guardInputs(1), guardInputs(200)
	for i := range a {
		if a[i].reason == "" || b[i].reason != a[i].reason || !strings.Contains(a[i].input, "CONTROL-1") || strings.ReplaceAll(a[i].input, "CONTROL-1", "CONTROL-200") != b[i].input {
			t.Fatalf("bad control %d", i+1)
		}
	}
}
