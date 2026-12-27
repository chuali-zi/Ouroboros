package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Only the local reference sees this tiny hand-calculated example.
func example() scenario {
	return scenario{seed: 2, plan: plan{Lines: []string{"A", "B"}, Stages: make([]stage, 3), Max: 4, Per: 1}}
}

func TestPairedAccounting(t *testing.T) {
	p := example()
	x := paired{per: 1, stages: 3}
	for n := range x.arms {
		s := begin(p, 64)
		other := s.job(1)
		b := s.pair(2, n)
		x.arms[n] = b
		if b.first.Total != 3 || b.second.Total != []int{1, 2, 2}[n] || b.third.Total != 2 || b.dropped != n ||
			b.moves != []int{12, 20, 25}[n] || b.added != []int{12, 19, 23}[n] ||
			b.second.ID != 4 || b.third.ID != 6 || b.third.Source != 4 || s.job(1) != other {
			t.Fatalf("unexpected workloads, IDs or sibling changed: %+v", b)
		}
	}
	if err := x.check(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*block){
		func(b *block) { b.second.Total++ },
		func(b *block) { b.third.Carried = true },
		func(b *block) { b.dropped-- },
		func(b *block) { b.moves-- },
		func(b *block) { b.added++ },
	} {
		bad := x
		mutate(&bad.arms[2])
		if bad.check() == nil {
			t.Fatal("accepted incorrect paired accounting")
		}
	}
}

func TestWindowAcrossTermination(t *testing.T) {
	for _, limit := range []int{9, 16} {
		s := boundary(example(), limit)
		if s.job(1).ID <= 1 || s.job(2).ID != 2 || len(s.history) != 9 || s.returns != 1 {
			t.Fatal("control did not archive")
		}
		commands := strings.Split(strings.TrimSuffix(s.input.String(), "\n"), "\n")
		reads := []string{}
		for i, cmd := range commands {
			var r reply
			if err := json.Unmarshal(s.want[i], &r); err != nil {
				t.Fatal(err)
			}
			if cmd == "read 1" {
				reads = append(reads, r.Status)
			}
			if r.Status == "replayed" {
				if r.Receipt == nil || *r.Receipt != s.history[r.Receipt.Step-1] {
					t.Fatal("lost immutable receipt")
				}
				if r.View.Step >= 8 && r.Receipt.Step == 1 && r.View.Jobs[0].ID == r.Receipt.After.ID {
					t.Fatal("replay rewound job")
				}
			}
		}
		if strings.Join(reads, "/") != "missing/ok/expired/expired" || s.phase != map[int]string{9: "exhausted", 16: "stopped"}[limit] {
			t.Fatal("wrong window or terminal phase", reads, s.phase)
		}
	}
}

func TestExplicitJSONFields(t *testing.T) {
	want := []byte(`{"checked":0,"carried":false}`)
	if !sameReply([]byte(`{"carried":false, "checked":0}`), want) {
		t.Fatal("order mattered")
	}
	for _, bad := range []string{`{}`, `{"checked":0}`, `{"carried":false}`, `{"checked":1,"carried":false}`, `{"checked":0,"carried":false,"x":0}`, `null`, ""} {
		if sameReply([]byte(bad), want) {
			t.Fatal("accepted", bad)
		}
	}
}

func TestProjectionAndPeriod(t *testing.T) {
	p := example()
	s := longScript(p, 0)
	for _, b := range s.want {
		s.size = append(s.size, len(b)+1)
	}
	x, err := measure(s)
	if err != nil {
		t.Fatal(err)
	}
	if period(p) != 36 || !periodic(p, x.trace) || x.late != 0 || x.firstRepeat != 41 || x.firstSeen != 5 {
		t.Fatal("incorrect cycle", period(p), x.late, x.firstRepeat, x.firstSeen)
	}
	if x.bytes != len(bytes.Join(s.want[1:steps+1], nil))+steps {
		t.Fatal("wire length includes non-decision replies")
	}
	a, b := []trajectory{x, x, x}, []trajectory{x, x, x}
	if !sameTraces(a, b) {
		t.Fatal("same trace treated as different")
	}
	b[2].trace = append([]extended(nil), x.trace...)
	b[2].trace[steps].flags[1][1] = true
	if sameTraces(a, b) || periodic(p, b[2].trace) {
		t.Fatal("last-position flag change went undetected")
	}
	// A larger counter and a different ID alone should not count as novelty.
	var left, right extended
	left.set(job{Slot: 1, ID: 1, Stage: 1, Total: 1, Returns: 1})
	right.set(job{Slot: 1, ID: 21, Source: 19, Stage: 1, Total: 1, Returns: 8})
	if left != right {
		t.Fatal("identifier or cumulative count retained")
	}
}

func TestStoredPairedEvidence(t *testing.T) {
	raw, err := os.ReadFile("../../results/rotcheck.csv")
	if err != nil {
		t.Fatal(err)
	}
	md, err := os.ReadFile("../../results/rotcheck.md")
	if err != nil || !bytes.Contains(md, []byte(digest(raw))) {
		t.Fatal("missing paired table digest")
	}
	data, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(data) != 185 || len(data[0]) != 22 {
		t.Fatal("wrong shape", err)
	}
	profiles := map[string]string{}
	for _, f := range fixtures {
		if len(f.profile) != 64 || len(f.source) != 64 {
			t.Fatal("incomplete pin")
		}
		profiles[f.label] = f.profile[:16]
	}
	slots := map[string]int{}
	for _, r := range data[1:] {
		at := func(i int) int {
			n, e := strconv.Atoi(r[i])
			if e != nil {
				t.Fatal(e)
			}
			return n
		}
		key := r[1] + "/" + r[2]
		slots[key]++
		if profiles[r[0]] != r[1] || slots[key] != at(4) || at(12) != at(11)+1 || at(13) != at(12) ||
			at(10)-at(7) != at(14)-at(10) || at(20)-at(19) != at(5)+at(8)+at(9) || at(21)-at(20) != at(8)+at(9) {
			t.Fatal("unexpected paired row", r)
		}
	}
	if len(slots) != 24 || len(profiles) != 10 {
		t.Fatal("coverage changed")
	}
}
