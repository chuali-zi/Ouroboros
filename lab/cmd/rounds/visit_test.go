package main

import (
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

func TestFixture(t *testing.T) {
	for k := range depth + 1 {
		v := harness.Inventory{Source: root, Reference: ref, Hop: 33, Round: k, Listed: 69, Counted: 5 + k, Pending: 64 - k, Gained: min(k, 1)}
		if !inventory(&v, k) || inventory(&v, k+1) || inventory(nil, k) {
			t.Fatal(k)
		}
		v.Counted++
		if inventory(&v, k) {
			t.Fatal("bad count", k)
		}
	}
	for i, p := range plans {
		if p.requests() != []int{82, 212, 212}[i] || p.requests() > p.steps || p.writes != p.rounds+1 {
			t.Fatal(p)
		}
	}
}
