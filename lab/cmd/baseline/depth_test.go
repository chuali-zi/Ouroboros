package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDepthBoundaries(t *testing.T) {
	s, e := read("../../scenarios/archive-one.json", "test", false)
	if e != nil {
		t.Fatal(e)
	}
	// One catalog page, already complete, reaching the ceiling exactly,
	// reaching it one round too early and exhausting the write budget.
	s.Stages = s.Stages[:2]
	s.Cycles = 1
	s.Inventory.Max = 64
	r := run{spec: s}
	for i, gap := range []int{0, 1, 12, 13} {
		d := min(gap, 12)
		x := trace{Index: i + 1, Policy: check, Initial: gap, Residual: gap - d, End: "accepted", Issued: d, Reviews: d + 1, Steps: 2 + 3*(d+1), BodyBytes: 123}
		if gap > d {
			x.End = "round_limit"
		}
		x.mark("first_write", point{step: 4})
		if d > 1 {
			x.mark("repeat_order", point{step: 7})
		}
		if d > 0 {
			x.mark("handover_return", point{step: x.Steps})
		}
		r.paths = append(r.paths, x)
	}
	p, e := measureDepth(r)
	if e != nil || p.needed != 13 || p.actual != 12 || p.left != 1 || p.roundLimit != 1 || p.orders != 25 || p.body != 492 || p.accepted != 3 {
		t.Fatalf("%+v %v", p, e)
	}
	if !strings.Contains(depthText([]depthProfile{p}, ""), "| 12 | 2 |") {
		t.Fatal("missing cumulative row")
	}
	r.Followup.Rounds = 64
	r.paths[3] = trace{Index: 4, Policy: check, Initial: 25, Issued: 23, Reviews: 24, Residual: 2, Steps: 74, End: "write_limit", BodyBytes: 200}
	x := &r.paths[3]
	x.mark("first_write", point{step: 4})
	x.mark("repeat_order", point{step: 7})
	x.mark("handover_return", point{step: x.Steps})
	if p, e = measureDepth(r); e != nil || p.writeLimit != 1 || p.left != 2 || p.actual != 23 || !strings.Contains(depthText([]depthProfile{p}, ""), "| 23 | 1 |") {
		t.Fatalf("%v %v", p, e)
	}
	r.paths[3].Residual--
	if _, e = measureDepth(r); e == nil {
		t.Fatal("unverified residual")
	}
	r.paths = r.paths[:3]
	if _, e = measureDepth(r); e == nil {
		t.Fatal("missing root")
	}
	r.readOnly = true
	if _, e = measureDepth(r); e == nil {
		t.Fatal("read-only")
	}
}
func TestMatchedArchive(t *testing.T) {
	a, b := "../../scenarios/archive-one.json", "../../scenarios/archive-three.json"
	if e := checkArchiveFiles(a, b); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(b)
	if e != nil {
		t.Fatal(e)
	}
	altered := filepath.Join(t.TempDir(), "different.json")
	if e = os.WriteFile(altered, []byte(strings.Replace(string(raw), "18,", "19,", 1)), 0600); e != nil {
		t.Fatal(e)
	}
	if checkArchiveFiles(a, altered) == nil {
		t.Fatal("changed seed accepted")
	}
	first := depthProfile{per: 1, cap: 12, accepted: 192, actual: 12, requests: 41 * 192, orders: 12 * 192, initial: 12 * 192, body: 45000 * 192}
	other := depthProfile{per: 3, cap: 12, accepted: 192, actual: 4, requests: 17 * 192, orders: 4 * 192, initial: 12 * 192, body: 18000 * 192}
	for i := 1; i <= 192; i++ {
		first.roots = append(first.roots, trace{Index: i, Initial: 12, Steps: 41, Issued: 12})
		other.roots = append(other.roots, trace{Index: i, Initial: 12, Steps: 17, Issued: 4})
	}
	if text, e := archiveDelta(first, other); e != nil || !strings.Contains(text, "3375.0 字节") {
		t.Fatalf("%v %s", e, text)
	}
	other.roots[1].Initial--
	if _, e := archiveDelta(first, other); e == nil {
		t.Fatal("different initial state accepted")
	}
}
