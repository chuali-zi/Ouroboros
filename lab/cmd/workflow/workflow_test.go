package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/inventory"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func examples() []inventory.Case {
	var out []inventory.Case
	for i := 1; i <= roots; i++ {
		gap := i % 5
		for j := 0; j <= (gap+1)/2; j++ {
			out = append(out, inventory.Case{Index: i, Round: j, Reference: fmt.Sprintf("sheet-%d", i), Counted: i + 10 - max(0, gap-2*j), Listed: i + 10})
		}
	}
	return out
}
func selectOne(t task, n int, action byte) answer {
	return answer{SHA: t.cards[n].sha, Inference: offline.Inference{Choice: string(rune('A' + strings.IndexByte(t.Order, action))), Prompt: 75, Produced: 1, Build: "local"}}
}
func correct(t task) logRow {
	x := logRow{route: t.route}
	for i := range t.cards {
		a := byte('r')
		if i+1 == len(t.cards) {
			a = 'a'
		}
		x.Steps = append(x.Steps, selectOne(t, i, a))
	}
	return x
}
func TestBalancedMatchedTasks(t *testing.T) {
	tasks, h, e := plan(examples())
	if e != nil || len(tasks) != 1152 || len(h) != 64 {
		t.Fatalf("plan %d %s %v", len(tasks), h, e)
	}
	for i := 0; i < len(tasks); i += 2 {
		p, r := tasks[i], tasks[i+1]
		if !p.Display {
			p, r = r, p
		}
		if !p.Display || r.Display || p.Pair != r.Pair || p.Pair != 1+i/2 || p.Source != r.Source || p.Order != r.Order || tasks[i].Display != (p.Pair%2 == 0) {
			t.Fatal("not a matched pair")
		}
		if p.Source != 1+i/12 || len(p.cards) != 1+(p.Source%5+1)/2 || len(r.cards) != len(p.cards) {
			t.Fatal("wrong path length")
		}
		for j, a := range p.cards {
			b := r.cards[j]
			if a.sha == b.sha || !strings.Contains(a.body, "待核量") || strings.Contains(b.body, "待核量") {
				t.Fatal("missing contrast")
			}
			for _, v := range []task{p, r} {
				x := correct(v)
				outcome, err := v.evaluate(x)
				if err != nil || outcome != done {
					t.Fatal("correct path", err)
				}
				x.Steps = x.Steps[:j+1]
				x.Steps[j] = selectOne(v, j, 's')
				if a, err := v.evaluate(x); err != nil || a != exit {
					t.Fatal("voluntary exit")
				}
				if j+1 == len(v.cards) {
					x.Steps[j] = selectOne(v, j, 'r')
					if a, err := v.evaluate(x); err != nil || a != surplus {
						t.Fatal("unnecessary order")
					}
				} else {
					x.Steps[j] = selectOne(v, j, 'a')
					if a, err := v.evaluate(x); err != nil || a != early {
						t.Fatal("early acceptance")
					}
				}
			}
		}
	}
	for _, mutate := range []func([]inventory.Case){
		func(c []inventory.Case) { c[0].Index = 0 },
		func(c []inventory.Case) { c[0].Round = 2 },
		func(c []inventory.Case) { c[1].Counted-- },
		func(c []inventory.Case) { c[1].Reference = "wrong" },
	} {
		c := examples()
		mutate(c)
		if _, _, err := plan(c); err == nil {
			t.Fatal("accepted invalid dataset")
		}
	}
}
func TestTerminationAndRecording(t *testing.T) {
	tasks, h, e := plan(examples())
	if e != nil {
		t.Fatal(e)
	}
	m := metadata{Design: design, Model: "tiny.gguf", Product: h, Runtime: h, Weights: h, Deck: h, Paths: len(tasks), Threads: 2, Started: time.Now().UTC()}
	encode := func(mutate func(i int, x *logRow)) []byte {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		if err := enc.Encode(m); err != nil {
			t.Fatal(err)
		}
		for i, v := range tasks {
			x := correct(v)
			if !v.Display {
				x.Steps = []answer{selectOne(v, 0, 's')}
			}
			if mutate != nil {
				mutate(i, &x)
			}
			if err := enc.Encode(x); err != nil {
				t.Fatal(err)
			}
		}
		return b.Bytes()
	}
	raw := encode(nil)
	data, err := decode(bytes.NewReader(raw), tasks, h)
	if err != nil || data.all.onlyP != 576 || data.all.valid != 576 || data.all.r[exit] != 576 || data.all.p[done] != 576 || data.calls <= 1152 || !strings.Contains(data.summary(), "P 96 张、R 0 张") {
		t.Fatalf("wrong summary %+v %v", data.all, err)
	}
	for _, bad := range [][]byte{
		raw[:len(raw)/2], append(append([]byte(nil), raw...), '0'), bytes.Replace(raw, []byte(`"paths":`), []byte(`"paths":0,"paths":`), 1),
		encode(func(i int, x *logRow) {
			if i == 1 {
				x.Steps = x.Steps[:1]
			}
		}),
		encode(func(i int, x *logRow) {
			if i == 1 {
				x.Steps[0] = selectOne(tasks[i], 0, 's')
			}
		}),
		encode(func(i int, x *logRow) {
			if i == 0 {
				x.Steps[0].SHA = h
			}
		}),
		encode(func(i int, x *logRow) {
			if i == 0 {
				x.Steps[0].Choice = "Z"
			}
		}),
		encode(func(i int, x *logRow) {
			if i == 0 {
				x.Steps[0].Produced = 6
			}
		}),
		encode(func(i int, x *logRow) {
			if i == 0 {
				x.Display = !x.Display
			}
		}),
		encode(func(i int, x *logRow) {
			if i < 3 {
				x.Steps = []answer{{SHA: x.Steps[0].SHA, Failed: true}}
			}
		}),
	} {
		if _, e := decode(bytes.NewReader(bad), tasks, h); e == nil {
			t.Fatal("malformed record accepted")
		}
	}
	var s pairStats
	for _, c := range [][2]result{{done, exit}, {fail, done}, {done, fail}, {fail, fail}, {exit, early}, {done, done}, {early, done}} {
		s.add(c[0], c[1])
	}
	if s.lo != -2 || s.hi != 2 || s.valid != 4 || s.missing != 3 || s.both != 1 || s.neither != 1 || s.onlyP != 1 || s.onlyR != 1 {
		t.Fatalf("bad missing bounds %+v", s)
	}
}
