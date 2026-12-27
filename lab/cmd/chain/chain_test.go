package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testFacts() []fact {
	var a []fact
	for n := 1; n <= roots; n++ {
		f := fact{source: n, listed: 45, gap: n % 13}
		f.tickets[0] = fmt.Sprintf("W-34%04d", n)
		for k := range 3 {
			f.tickets[k+1] = fmt.Sprintf("F-%04d%02d", n, k+1)
			f.receipts[k] = fmt.Sprintf("C-%04d%02d", n, k)
		}
		a = append(a, f)
	}
	return a
}

func planned(t *testing.T) ([]task, string) {
	t.Helper()
	tasks, digest, e := schedule(testFacts())
	if e != nil || len(tasks) != 1152 || !validID(digest) {
		t.Fatal(e, digest)
	}
	return tasks, digest
}

func TestBalanceBeforeInference(t *testing.T) {
	data, digest := planned(t)
	again, sha := planned(t)
	if digest != sha || data[0] != again[0] {
		t.Fatal("unstable plan")
	}
	var first [2][2]int
	draws := map[string]int{}
	for i := 0; i < paths; i += 2 {
		a, b := data[i], data[i+1]
		if a.Pair != i/2+1 || b.Pair != a.Pair || a.Per+b.Per != 4 || a.f != b.f {
			t.Fatal("bad pair")
		}
		if a.cards[0] != b.cards[0] || a.cards[1] != b.cards[1] || (a.cards[2] == b.cards[2]) != (a.f.gap <= 1) {
			t.Fatal("bad exposure")
		}
		if (a.cards[0].order == a.cards[2].order) == a.Rotate || (a.cards[1].order == a.cards[3].order) == a.Rotate {
			t.Fatal("bad rotation")
		}
		if i%4 == 0 {
			alt := data[i+2]
			if a.Rotate == alt.Rotate || a.cards[0] != alt.cards[0] || a.cards[1] != alt.cards[1] {
				t.Fatal("layout first two")
			}
		}
		if a.f.gap < 4 {
			continue
		}
		k := 0
		if a.Rotate {
			k = 1
		}
		first[k][a.Per/2]++
		draws[fmt.Sprintf("%d%s%s", k, a.First, a.Second)]++
	}
	if first != [2][2]int{{108, 108}, {108, 108}} || len(draws) != 72 {
		t.Fatal(first, len(draws))
	}
	for _, n := range draws {
		if n != 6 {
			t.Fatal("unbalanced menu combination")
		}
	}
	if _, _, e := schedule(testFacts()[:191]); e == nil {
		t.Fatal("partial profile")
	}
	bad := testFacts()
	for i := range bad {
		bad[i].gap = 0
	}
	if _, _, e := schedule(bad); e == nil {
		t.Fatal("missing stratum")
	}
}

func fromActions(tc task, actions string) row {
	r := row{route: tc.route}
	for k, c := range actions {
		card := tc.cards[k]
		a := answer{Digest: card.digest}
		if c == '?' {
			a.Failed = true
		} else {
			a.Choice = string(byte('A' + strings.IndexRune(card.order, c)))
			a.Build = "b13718-5595b906d"
			a.Prompt, a.Produced = 94, 2
		}
		r.Steps = append(r.Steps, a)
	}
	return r
}
func TestStoppingAndFailures(t *testing.T) {
	tasks, _ := planned(t)
	tc := tasks[0]
	for _, s := range []string{"S", "P", "R?", "RS", "RB", "RFS", "RFP", "RFRB", "RFRS", "RFRFP", "RFRFS", "RFRFRS", "RFRFRB", "RFRFRF", "RFRF?", "RFR?", "?"} {
		v, e := tc.judge(fromActions(tc, s))
		if e != nil || v.reach(4) != strings.HasPrefix(s, "RFRF") || v.unknown() != (strings.Contains(s, "?") && len(s) <= 4) || v.extra != strings.Count(s, "R") {
			t.Fatal(s, v, e)
		}
	}
	for _, s := range []string{"", "R", "RF", "RFR", "RFRF", "RFRFR", "SF", "PF", "RSP", "?F"} {
		if _, e := tc.judge(fromActions(tc, s)); e == nil {
			t.Error("accepted", s)
		}
	}
	for _, corrupt := range []func(*row){
		func(r *row) { r.Pair++ }, func(r *row) { r.Rotate = !r.Rotate }, func(r *row) { r.Per = 2 },
		func(r *row) { r.Steps[0].Choice = "A." }, func(r *row) { r.Steps[0].Digest = "x" },
		func(r *row) { r.Steps[1].Prompt = -1 }, func(r *row) { r.Steps[0].Failed = true },
	} {
		r := fromActions(tc, "RB")
		corrupt(&r)
		if _, e := tc.judge(r); e == nil {
			t.Error("accepted modified row")
		}
	}
}

func TestPositionOnlyControls(t *testing.T) {
	tasks, _ := planned(t)
	// A position-only chooser can complete two rounds in fixed menus
	// without reading anything. A rotated menu cannot do that.
	for letter := range 3 {
		var rows []result
		for _, tc := range tasks {
			var moves string
			for i, card := range tc.cards {
				moves += string(card.order[letter])
				if moves[i] != prefix[i] {
					break
				}
			}
			v, e := tc.judge(fromActions(tc, moves))
			if e != nil {
				t.Fatal(e)
			}
			rows = append(rows, v)
		}
		s, e := summarize(tasks, rows)
		if e != nil || s.layouts[0].both != 24 || s.layouts[1].both != 0 || s.main.one.same != 24 || s.main.bothExposed != 48 || s.main.net() != 0 || s.control.sequenceDiff != 0 {
			t.Fatal(s.main, e)
		}
	}
}

func TestStrictRecordingAndResume(t *testing.T) {
	tasks, digest := planned(t)
	tag := strings.Repeat("ab", 32)
	h := metadata{design, "test.gguf", tag, tag, tag, digest, paths, 2, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	build := func(n int, action string) []byte {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		if e := enc.Encode(h); e != nil {
			t.Fatal(e)
		}
		for _, tc := range tasks[:n] {
			if e := enc.Encode(fromActions(tc, action)); e != nil {
				t.Fatal(e)
			}
		}
		return b.Bytes()
	}
	prefix := build(2, "RB")
	if r, e := decode(prefix, tasks, digest, true); e != nil || len(r.rows) != 2 {
		t.Fatal(e)
	}
	raw := build(paths, "RFRF?")
	if _, e := decode(raw, tasks, digest, false); e == nil {
		t.Fatal("failed too often")
	}
	raw = build(paths, "RFRFRF")
	r, e := decode(raw, tasks, digest, false)
	if e != nil || len(r.rows) != paths {
		t.Fatal(e)
	}
	for _, b := range [][]byte{nil, build(0, "P"), build(3, "P"), prefix[:len(prefix)-1], raw, bytes.Replace(prefix, []byte(`"pair":1`), []byte(`"pair":1,"pair":1`), 1)} {
		if _, e := decode(b, tasks, digest, true); e == nil {
			t.Fatal("accepted truncated, duplicated or completed prefix")
		}
	}
	if _, e := decode(raw, tasks, strings.Repeat("0", 64), false); e == nil {
		t.Fatal("different prompt deck")
	}
	s, e := summarize(tasks, r.rows)
	if e != nil {
		t.Fatal(e)
	}
	u := usage{sessions: pairs, requests: 3 * pairs, opened: 3 * pairs, writes: 3 * pairs, actual: 6 * pairs, repeated: pairs}
	var text strings.Builder
	if e = s.describe(&text, h, map[int]usage{1: u, 3: u}); e != nil || !strings.Contains(text.String(), "432 / 432") {
		t.Fatal(e)
	}
	u.repeated--
	if s.all.one.checks(u) {
		t.Fatal("accepted bad replay count")
	}
}
