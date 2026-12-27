package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestIdentitySubstitution(t *testing.T) {
	for _, pair := range [][2]fixture{fixtures, branches} {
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
	for _, f := range append(fixtures[:], branches[:]...) {
		if len(f.steps)*2*24 != f.roots || len(f.output) != 64 || f.rounds*f.per > 12 {
			t.Fatal("fixture dimensions", f.file)
		}
	}
}
