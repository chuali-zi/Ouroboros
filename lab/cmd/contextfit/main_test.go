package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const knownDeck = "d20d9f3bbefa7eeae3776402888333070d213d4a98b00a5344392fc5db6189a9"

func testDeck(t *testing.T) []question {
	t.Helper()
	labels := map[string]string{unknown: unknownLabel}
	for _, s := range topics {
		labels[s.id] = s.option
	}
	qs, h, e := deck(labels)
	if e != nil || h != knownDeck {
		t.Fatal("changed schedule", e, h)
	}
	labels["P"] = "PRIVATE"
	if _, _, e = deck(labels); e == nil {
		t.Fatal("accepted changed label")
	}
	return qs
}
func makeRecord(qs []question, letter string) recording {
	t := recording{head: header{design, models[0].name, models[0].hash, runtimeID, adapterID, knownDeck, total, 2, time.Unix(12345, 0).UTC()}}
	for i, q := range qs {
		a := letter
		if letter == "" {
			a = q.correct()
		}
		t.rows = append(t.rows, row{i + 1, sha([]byte(q.Body)), offline.Inference{Choice: a, Prompt: 88, Produced: 2, Build: build}, false})
	}
	return t
}
func TestBalanceAndReversal(t *testing.T) {
	qs := testDeck(t)
	seen := map[string]bool{}
	for _, q := range qs {
		if seen[q.Body] || q.answer(q.correct()) != q.Target {
			t.Fatal("duplicate or wrong key")
		}
		seen[q.Body] = true
	}
	perfect := makeRecord(qs, "")
	s, e := analyze(qs, perfect)
	if e != nil || s.reverse.both != 12 || s.mine["PT"].both != 24 || s.all[1].correct != 240 || s.all[2].abstain != 60 {
		t.Fatal("oracle", s, e)
	}
	for _, x := range "ABC" {
		v, e := analyze(qs, makeRecord(qs, string(x)))
		if e != nil || v.reverse.both != 0 || v.mine["PT"].both != 8 || v.mine["PT"].left+v.mine["PT"].right != 0 || v.all[0].correct != 40 || v.all[1].correct != 80 || v.all[2].correct != 20 {
			t.Fatal("position bias", v, e)
		}
	}
	for i, q := range qs {
		if q.Pair == "PT" && q.Target == "P" && q.Cue == 1 {
			perfect.rows[i].Choice = string("ABC"[bytes.IndexByte([]byte(q.Menu), 'X')])
		}
	}
	v, e := analyze(qs, perfect)
	if e != nil || v.reverse.both != 6 || v.mine["PT"].right != 6 || v.mine["P"].a.abstain != 6 || v.mine["T"].b.correct != 12 {
		t.Fatal(v, e)
	}
}
func TestDetectChanges(t *testing.T) {
	qs := testDeck(t)
	r := makeRecord(qs, "")
	marshal := func(r recording) []byte {
		var b bytes.Buffer
		w := json.NewEncoder(&b)
		w.Encode(r.head)
		for _, v := range r.rows {
			w.Encode(v)
		}
		return b.Bytes()
	}
	expect := func(raw []byte, partial, ok bool) {
		t.Helper()
		_, e := decode(raw, qs, knownDeck, partial)
		if (e == nil) != ok {
			t.Fatal(e, ok)
		}
	}
	good := marshal(r)
	expect(good, false, true)
	expect(good[:len(good)-1], false, false)
	expect(good, true, false)
	for _, transform := range []func(*recording){
		func(r *recording) { r.head.Deck = "invalid" },
		func(r *recording) { r.rows[8].ID = 9 + 1 },
		func(r *recording) { r.rows[7].Digest = r.rows[0].Digest },
		func(r *recording) { r.rows[5].Choice = "D" },
		func(r *recording) { r.rows[1].Prompt = 0 },
		func(r *recording) { r.rows[2].Produced = 6 },
		func(r *recording) { r.rows[3].Failed = true },
		func(r *recording) { r.head.Model = models[2].name },
		func(r *recording) { r.head.Adapter = "unknown" },
	} {
		x := makeRecord(qs, "")
		transform(&x)
		expect(marshal(x), false, false)
	}
	for i := 0; i < 3; i++ {
		r.rows[i].Failed = true
		r.rows[i].Inference = offline.Inference{}
		expect(marshal(r), false, i < 2)
	}
	r = makeRecord(qs, "")
	r.rows = r.rows[:20]
	expect(marshal(r), true, true)
	expect(marshal(r), false, false)
}
