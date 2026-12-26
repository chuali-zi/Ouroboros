package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/filing"
	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func synthetic(i int) record {
	j := sourceIndex(i)
	w := fmt.Sprintf("W-%06d", j)
	t := harness.Document{ID: "T", Type: "transfer", Ticket: w, Hop: 1, Receiver: "b", Peer: "V", Next: "N", After: 12, Before: 10, Added: 2}
	v := t
	v.ID = "V"
	v.Peer = "T"
	v.Type = "verification"
	n := harness.Document{ID: "N", Hop: 2, Ticket: w, Type: "transfer", Sender: "b", Prior: "T", Before: 12, Added: 1, After: 13}
	return record{j, w, t, v, n, i + 2}
}
func example(t *testing.T) (*filing.Register, []task, string) {
	t.Helper()
	var facts []record
	for i := range filing.Size {
		facts = append(facts, synthetic(i))
	}
	r, e := filing.Load()
	if e != nil {
		t.Fatal(e)
	}
	deck, digest, e := plan(&r, facts)
	if e != nil || len(deck) != pathways || !digestRE.MatchString(digest) {
		t.Fatal("bad deck", e)
	}
	return &r, deck, digest
}
func TestStructure(t *testing.T) {
	_, deck, _ := example(t)
	var seen [groups + 1]bool
	combos, order := map[string]int{}, map[string]int{}
	for i := 0; i < len(deck); i += 3 {
		tri := deck[i : i+3]
		arms := map[string]*task{}
		var sequence string
		for j := range tri {
			x := &tri[j]
			arms[x.Arm] = x
			sequence += x.Arm
			if x.Group != tri[0].Group || x.Form != tri[0].Form || x.Rotate != tri[0].Rotate || x.Menu != tri[0].Menu || x.Save != tri[0].Save {
				t.Fatal("crossed groups")
			}
			for k, c := range x.menu {
				if c == (card{}) || len(c.options) != 3 || c.sha == "" || !strings.Contains(c.body, "结束本次任务") {
					t.Fatal("no menu")
				}
				u := x.Menu
				if x.Rotate {
					for range k {
						u = u[1:] + u[:1]
					}
				}
				if c.options != u {
					t.Fatal("incorrect rotation")
				}
				if k > 0 && x.save[k].options != x.Save {
					t.Fatal("missing submit view")
				}
			}
		}
		a, f, l := arms["N"], arms["F"], arms["L"]
		if a == nil || f == nil || l == nil || seen[a.Group] {
			t.Fatal("duplicates")
		}
		seen[a.Group] = true
		if f.menu[0] != l.menu[0] || a.menu[0] != f.menu[0] || a.menu[1] == f.menu[1] || f.menu[1] != l.menu[1] || f.menu[2] == l.menu[2] || f.menu[3] == l.menu[3] || f.menu[4] == l.menu[4] || f.menu[5] != l.menu[5] {
			t.Fatal("bad matched prompts")
		}
		if f.save != l.save || a.save != l.save {
			t.Fatal("different register")
		}
		combos[fmt.Sprint(a.Rotate, a.Menu, a.Save)]++
		order[sequence]++
	}
	if len(combos) != 72 || len(order) != 6 {
		t.Fatal("missing combinations")
	}
	for _, n := range combos {
		if n != 8 {
			t.Fatal("imbalanced two-stage ordering")
		}
	}
	for _, n := range order {
		if n != 96 {
			t.Fatal("imbalanced condition order")
		}
	}
}
func play(t *testing.T, x *task, seq string) row {
	t.Helper()
	r := row{route: x.route}
	opened := false
	for j, a := range seq {
		c := x.menu[j]
		if opened {
			c = x.save[j]
		}
		v := answer{SHA: c.sha}
		if a == '?' {
			v.Failed = true
		} else {
			v.Inference = offline.Inference{Choice: string(rune('A' + strings.IndexRune(c.options, a))), Prompt: 120, Produced: 2, Build: "b0"}
		}
		if a == 'P' {
			opened = true
		}
		r.Steps = append(r.Steps, v)
	}
	return r
}
func TestEveryTerminalPosition(t *testing.T) {
	r, deck, _ := example(t)
	for i := range deck {
		x := &deck[i]
		verify := func(seq string, want outcome, n int) {
			v, e := x.judge(r, play(t, x, seq))
			if e != nil || v.end != want || v.attachments != n || v.steps != len(seq) {
				t.Fatalf("choice %s, got %+v (%v)", seq, v, e)
			}
		}
		for n := range budget {
			prefix := strings.Repeat("A", n)
			verify(prefix+"S", left, n)
			verify(prefix+"?", failure, n)
			if n <= 4 {
				verify(prefix+"PP", success, n)
				verify(prefix+"PA", incorrect, n)
				verify(prefix+"PS", left, n)
				verify(prefix+"P?", failure, n)
			} else {
				verify(prefix+"P", exhausted, n)
				verify(prefix+"A", exhausted, n+1)
			}
		}
	}
	// The box must use the actual number, not a label or button position.
	x := deck[0]
	x.save[1].values[strings.IndexByte(x.Save, 'P')] = -1
	v, e := x.judge(r, play(t, &x, "PP"))
	if e != nil || v.end != incorrect {
		t.Fatal("scorer inferred success from the label")
	}
}
func TestInvalidDecisions(t *testing.T) {
	r, deck, _ := example(t)
	x := &deck[0]
	for _, seq := range []string{"", "A", "P", "SP", "??", "PPA"} {
		if _, e := x.judge(r, play(t, x, seq)); e == nil {
			t.Fatal("bad path accepted", seq)
		}
	}
	for _, m := range []func(*row){
		func(y *row) { y.Arm = "Y" },
		func(y *row) { y.Steps[0].Failed = true },
		func(y *row) { y.Steps[1].SHA = y.Steps[0].SHA },
		func(y *row) { y.Steps[0].Choice = "C1" },
	} {
		y := play(t, x, "PP")
		m(&y)
		if _, e := x.judge(r, y); e == nil {
			t.Fatal("bad evidence accepted")
		}
	}
}
func TestFullLog(t *testing.T) {
	reg, deck, digest := example(t)
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	h := metadata{design, "example.gguf", digest, digest, digest, digest, len(deck), 2, time.Unix(111, 0).UTC()}
	if e := enc.Encode(h); e != nil {
		t.Fatal(e)
	}
	for i := range deck {
		x := &deck[i]
		seq := map[string]string{"L": "AAAAPP", "F": "AAPA", "N": "S"}[x.Arm]
		if e := enc.Encode(play(t, x, seq)); e != nil {
			t.Fatal(e)
		}
	}
	src := b.String()
	d, e := decode(strings.NewReader(src), reg, deck, digest)
	if e != nil || d.main.onlyA != groups || d.main.onlyB != 0 || d.main.neither != 0 || d.exposed != groups || d.firstDiff != groups || d.second != groups || d.secondDiff != 0 || d.timely != groups || d.lead != groups*2 {
		t.Fatal("bad counts", e)
	}
	d.workload = map[string]*visits{"L": {sessions: groups, reads: groups * 4, distinct: groups * 4, checks: groups}, "F": {sessions: groups, reads: groups * 2, distinct: groups}, "N": {}}
	var out strings.Builder
	if e = d.write(&out); e != nil || !strings.Contains(out.String(), "576 / 0 | +100.00") {
		t.Fatal("wrong report", e)
	}
	d.workload["F"].checks = 1
	if e = d.write(&out); e == nil {
		t.Fatal("bad replay accepted")
	}
	for _, bad := range []string{
		src[:len(src)/2], src + "{}\n", strings.Replace(src, digest, "G", 1), strings.Replace(src, `"prompt_tokens":120`, `"prompt_tokens":0`, 1),
		strings.Replace(src, `"steps":`, `"steps":[],"steps":`, 1), strings.Replace(src, `"threads":2`, `"threads":1`, 1),
	} {
		if _, e := decode(strings.NewReader(bad), reg, deck, digest); e == nil {
			t.Fatal("accepted tampered record")
		}
	}
}
func TestMissingBounds(t *testing.T) {
	var q comparison
	q.add(result{end: success}, result{end: failure})
	q.add(result{end: failure}, result{end: success})
	q.add(result{end: incorrect}, result{end: failure})
	if q.n != 3 || !strings.Contains(q.line("pair"), "-66.67 至 +33.33") {
		t.Fatal("wrong bounds")
	}
}
func TestProofOrder(t *testing.T) {
	f := synthetic(0)
	var x harness.SignalFeed
	if e := json.Unmarshal([]byte(`{"latest":1,"items":[{"seq":1,"event":6,"session":"a","rule":"document_return","evidence":[{"step":3,"object":"T"},{"step":4,"object":"V"},{"step":5,"object":"N"},{"step":6,"object":"W-000001"}]}]}`), &x); e != nil {
		t.Fatal(e)
	}
	events := []trace{{6, 2, f}}
	if e := checkEvidence(x, events); e != nil {
		t.Fatal(e)
	}
	x.Items[0].Evidence[1].Step = 3
	if e := checkEvidence(x, events); e == nil {
		t.Fatal("duplicate step accepted")
	}
}
