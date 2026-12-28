package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func fixture() ([]point, map[string]*group) {
	start := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	init := point{Phase: "start", Begin: start, Time: start, Target: 2000, Tick: 1000, Adapter: strings.Repeat("8", 64), Product: strings.Repeat("9", 64), Rejected: 1}
	refs := map[string]*group{}
	for i, word := range []string{"a", "b"} {
		key := strings.Repeat(word, 16)
		refs[key] = &group{word, key, []item{{0, 0}, {3, 2}}}
		init.Two[i] = counts{Hash: strings.Repeat(word, 64), Imports: 1}
	}
	rows := []point{init, init, init, init}
	for i, ms := range []int64{0, 10, 2002, 8005} {
		r := &rows[i]
		r.Time = start.Add(time.Duration(ms) * time.Millisecond)
		r.Elapsed = ms
		r.Rejected = i + 1
		r.Phase = []string{"start", "running", "drain", "done"}[i]
		for n, m := range r.Two {
			if i == 1 {
				r.Two[n] = counts{Hash: m.Hash, Roots: 1, Imports: 2, Pairs: 1, Steps: 11, Bytes: 8500, Writes: 1, Replays: 1, Missing: 1, Active: 2}
			}
			if i >= 2 {
				r.Two[n] = counts{Hash: m.Hash, Roots: 2, Imports: 3, Pairs: 2, WithGap: 1, Changed: 3, Steps: 34, Bytes: 33000, Orders: 2, Writes: 4, Replays: 4, Missing: 6, Active: 4}
				if i == 3 {
					r.Two[n].Active = 0
					r.Two[n].Released = 4
				}
			}
		}
	}
	return rows, refs
}

func data(p []point) []byte {
	var b bytes.Buffer
	for _, x := range p {
		if json.NewEncoder(&b).Encode(x) != nil {
			panic("encode")
		}
	}
	return b.Bytes()
}

func TestCheckpoints(t *testing.T) {
	rows, base := fixture()
	ok, e := read(data(rows), base, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = report(&bytes.Buffer{}, []result{ok}, false, ""); e != nil {
		t.Fatal(e)
	}
	if _, e := read(data(rows[:2]), base, true); e != nil {
		t.Fatal("partial", e)
	}
	if _, e := read(data(rows[:3]), base, false); e == nil {
		t.Fatal("accepted unfinished run")
	}
	for i, edit := range []func([]point){
		func(r []point) { r[2].Two[0].Changed-- },
		func(r []point) { r[2].Two[1].Orders++ },
		func(r []point) { r[2].Two[0].Writes++ },
		func(r []point) { r[3].Two[0].Active = 1; r[3].Two[0].Released-- },
		func(r []point) { r[2].Two[0].Steps++ },
		func(r []point) { r[1].Two[1].Hash = r[1].Two[0].Hash },
		func(r []point) { r[2].Two[0].Missing-- },
		func(r []point) { r[1].Two[0].Bytes = 0 },
		func(r []point) { r[2].Elapsed = 1999 },
		func(r []point) { r[1].Adapter = r[1].Product },
		func(r []point) { r[2].Phase = "done" },
		func(r []point) { r[2].Rejected-- },
		func(r []point) { r[3].Two[1].Replays-- },
		func(r []point) { r[3].Two[1].Bytes++ },
	} {
		tmp := append([]point(nil), rows...)
		edit(tmp)
		if _, e := read(data(tmp), base, false); e == nil {
			t.Fatal("accepted edit", i)
		}
	}
	if _, e = read(bytes.Replace(data(rows), []byte(`"active":2`), []byte(`"active":2,"active":2`), 1), base, false); e == nil {
		t.Fatal("duplicate key")
	}
}

func TestPageAccounting(t *testing.T) {
	g := group{rows: make([]item, 7)}
	n := expected(&g, 16)
	if n.Steps != 16*11+4 || n.Roots != 7 || n.Writes != 16 || n.Imports != 17 {
		t.Fatal(n)
	}
}

func TestQualificationControl(t *testing.T) {
	rows, base := fixture()
	for i := range rows {
		rows[i].Ambiguous = i + 1
	}
	if _, e := read(data(rows), base, false); e != nil {
		t.Fatal(e)
	}
	for j := range rows {
		x := append([]point(nil), rows...)
		x[j].Ambiguous--
		if _, e := read(data(x), base, false); e == nil {
			t.Fatalf("lost site test at %d", j)
		}
	}
	rows[0].Ambiguous = 2
	if _, e := read(data(rows), base, false); e == nil {
		t.Fatal("wrong first count")
	}
}

func TestDocumentGuards(t *testing.T) {
	rows, base := fixture()
	for i := range rows {
		rows[i].GuardSets = i + 1
	}
	if _, e := read(data(rows), base, false); e != nil {
		t.Fatal(e)
	}
	for j := range rows {
		x := append([]point(nil), rows...)
		x[j].GuardSets--
		if _, e := read(data(x), base, false); e == nil {
			t.Fatalf("lost guard set at %d", j)
		}
	}
	rows[0].GuardSets = 2
	if _, e := read(data(rows), base, false); e == nil {
		t.Fatal("wrong first count")
	}
}
