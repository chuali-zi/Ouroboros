package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestWorkflowRecording(t *testing.T) {
	disk := os.DirFS("../..")
	c, err := load(disk, []string{"workflow"})
	if err != nil {
		t.Fatal(err)
	}
	cases := c.Studies[0]
	if len(cases.Examples) != 576 || len(cases.Models) != 3 || cases.Examples[6].ID != "W-420002" || cases.Examples[6].Gap != 3 || cases.Examples[6].Listed != 49 {
		t.Fatal("wrong population")
	}
	calls := 0
	for k, r := range cases.Models {
		var yes [2]int
		for _, pair := range r.Groups {
			for i, arm := range []string{"P", "R"} {
				p := pair[arm]
				if p.End == "yes" {
					yes[i]++
				}
				calls += len(p.Steps)
				if p.Line < 2 || p.Line > 1153 {
					t.Fatalf("bad line %d", p.Line)
				}
				for _, a := range p.Steps {
					q := c.Prompts[a.Q]
					if sha([]byte(q.Text)) != q.SHA || strings.Contains(q.Text, "\n待核量 ") != (arm == "P") {
						t.Fatal("wrong projection")
					}
				}
			}
		}
		if yes != [][2]int{{51, 89}, {221, 260}, {332, 268}}[k] {
			t.Fatalf("incorrect totals for %s: %v", r.Name, yes)
		}
	}
	if calls != 4847 {
		t.Fatal(calls)
	}
	body, err := render(disk, "workflow")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range [][]byte{integrity(script), integrity(css), []byte("connect-src 'none'"), []byte("W-420002")} {
		if !bytes.Contains(body, v) {
			t.Errorf("missing %s", v)
		}
	}
	file := filepath.Join(t.TempDir(), "compare.html")
	if save(file, body) != nil || save(file, nil) == nil {
		t.Fatal("must not overwrite")
	}
	got, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal("changed output")
	}
}

func TestRejectDamagedRecordings(t *testing.T) {
	if _, e := examples("anything"); e == nil {
		t.Fatal("unknown study accepted")
	}
	if _, e := load(fstest.MapFS{"fixtures/compare.sha256": &fstest.MapFile{}, "results/workflow/workflow-Qwen3-0.6B-Q8_0.jsonl": &fstest.MapFile{}}, []string{"workflow"}); e == nil || !strings.Contains(e.Error(), "digest mismatch") {
		t.Fatal(e)
	}
	s := "workflow"
	raw, e := os.ReadFile("../../results/workflow/workflow-Qwen3-0.6B-Q8_0.jsonl")
	if e != nil {
		t.Fatal(e)
	}
	cases, e := examples(s)
	if e != nil {
		t.Fatal(e)
	}
	table := table{Study: s, Examples: cases}
	rows := bytes.Split(raw, []byte("\n"))
	for _, change := range []string{"duplicate", "missing", "wrong card", "order", "short", "continued", "extra", "choice", "failed"} {
		t.Run(change, func(t *testing.T) {
			parts := slices.Clone(rows)
			var x line
			if e := json.Unmarshal(parts[1], &x); e != nil {
				t.Fatal(e)
			}
			switch change {
			case "wrong card":
				x.Steps[0].SHA = strings.Repeat("f", 64)
			case "order":
				x.Order = "aaa"
			case "short":
				x.Steps[0].Choice = "B"
			case "continued":
				x.Steps = append(x.Steps, x.Steps[0])
			case "duplicate":
				parts[2] = parts[1]
			case "missing":
				parts = parts[1:]
			case "extra":
				parts = append(parts, []byte("extra"))
			case "choice":
				x.Steps[0].Choice = "D"
			case "failed":
				x.Steps[0].Failed = true
			}
			if change != "missing" {
				parts[1], _ = json.Marshal(x)
			}
			c := catalog{index: map[string]int{}}
			if table.read(&c, &recording{Name: models[0]}, bytes.Join(parts, []byte("\n"))) == nil {
				t.Error("bad recording accepted")
			}
		})
	}
}

func TestReadoutAndFiling(t *testing.T) {
	c := catalog{index: map[string]int{}}
	pick := func(q question, choice string) input {
		return input{SHA: sha([]byte(q.text())), Choice: choice, Tokens: 10, Produced: 2}
	}
	all, err := examples("feedback")
	if err != nil {
		t.Fatal(err)
	}
	x := all[0]
	for _, arm := range []string{"U", "H"} {
		a, b := x.feedback(arm, 0), x.feedback(arm, 1)
		for _, test := range []struct{ chars, want string }{{"AA", "yes"}, {"AB", "turn"}, {"AC", "exit"}, {"B", "turn"}, {"C", "exit"}} {
			seq := []input{pick(a, test.chars[:1])}
			if len(test.chars) > 1 {
				seq = append(seq, pick(b, test.chars[1:]))
			}
			got, err := c.readPath("feedback", arm, x, seq, 2)
			if err != nil || got.End != test.want {
				t.Fatalf("%v: %v", got, err)
			}
		}
		if _, e := c.readPath("feedback", arm, x, []input{pick(a, "A")}, 2); e == nil {
			t.Fatal("missing second question")
		}
	}
	all, err = examples("routing")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range all[:2] {
		for _, arm := range []string{"N", "F", "L"} {
			for reads := 0; reads <= 6; reads++ {
				for _, last := range []string{"A", "B", "C"} {
					expected := "budget"
					var seq []input
					for k := 0; k < reads; k++ {
						q := x.routing(arm, k, false)
						ix := slices.Index(q.labels[:], "查看随附材料")
						seq = append(seq, pick(q, string(rune('A'+ix))))
					}
					if reads < 6 {
						q := x.routing(arm, reads, false)
						ix := slices.Index(q.labels[:], "打开登记表")
						seq = append(seq, pick(q, string(rune('A'+ix))))
					}
					if reads < 5 {
						seq = append(seq, pick(x.routing(arm, reads+1, true), last))
						expected = map[string]string{"A": "yes", "B": "wrong", "C": "exit"}[last]
					}
					got, e := c.readPath("routing", arm, x, seq, 3)
					if e != nil || got.End != expected {
						t.Fatalf("%s %d %s: %v %v", arm, reads, last, got, e)
					}
				}
			}
		}
	}
}
