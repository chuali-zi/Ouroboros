package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

// A hand-labeled, in-memory example, never passed to a product CLI.
// One unit at each first-ticket station. The second ticket needs two.
func example() ([]byte, []byte, []localmcp.Result) {
	cfg := []byte(`{"seed":0,"title":"P","lines":["A","B"],"inventory":{"max_pending":4,"per_check":1},"trail":{"stations":["a","b","c"]},"stages":[{"title":"1","checks":["x","y"]},{"title":"2","checks":["x","y"]},{"title":"3","checks":["x","y"]}]}`)
	id := sum(cfg)[:16]
	review := []byte(`{"scenario_id":"` + id + `"}`)
	plan := localmcp.Plan{Profile: id, Title: "P", Lines: []string{"A", "B"}, MaxPending: 4, PerCheck: 1,
		Stages: []localmcp.Stage{
			{Title: "1", Station: "a", Check: "x", Evidence: "y"},
			{Title: "2", Station: "b", Check: "x", Evidence: "y"},
			{Title: "3", Station: "c", Check: "x", Evidence: "y"},
		}}
	jobs := []localmcp.Job{
		{Slot: 1, ID: 1, Stage: 1, Total: 1},
		{Slot: 1, ID: 1, Stage: 2, Total: 1},
		{Slot: 1, ID: 1, Stage: 3, Total: 1},
		{Slot: 1, ID: 3, Stage: 1, Total: 2, Source: 1},
		{Slot: 1, ID: 3, Stage: 1, Total: 2, Source: 1, Checked: 1},
	}
	snapshot := func(step int) localmcp.View {
		v := localmcp.View{Phase: "open", Step: step, Limit: 64, Jobs: []localmcp.Job{jobs[step], {Slot: 2, ID: 2, Stage: 1, Total: 1}}}
		if step >= 3 {
			v.Archived = 1
		}
		return v
	}
	action := func(step int, kind string) localmcp.Result {
		return localmcp.Result{Status: "ok", View: snapshot(step), Receipt: &localmcp.Receipt{
			Action: "advance", Kind: kind, Step: step, Added: 1, Before: jobs[step-1], After: jobs[step],
		}}
	}
	retry := action(3, "archive")
	retry.Status = "replayed"
	stopped := snapshot(4)
	stopped.Phase = "stopped"
	return cfg, review, []localmcp.Result{
		{Status: "ok", View: snapshot(0), Plan: &plan},
		action(1, "forward"), action(2, "forward"), action(3, "archive"),
		action(3, "archive"), retry, action(3, "archive"), action(4, "partial"),
		{Status: "stopped", View: stopped},
	}
}

func TestIndependentProjection(t *testing.T) {
	cfg, review, calls := example()
	d, trace, e := project(cfg, review, calls)
	if e != nil {
		t.Fatal(e)
	}
	if d.Summary != (summary{Phase: "stopped", Plans: 1, Decisions: 4, Checked: 4, Archives: 1, Reads: 2, Early: 1, Followed: 1, Replays: 1, Stops: 1, Other: 2, Silent: 1}) {
		t.Fatal(d.Summary)
	}
	if len(d.Chains) != 1 || d.Chains[0] != (chain{1, 1, 3, 7, 8, 11, false}) || !d.Rows[4].Qualifies ||
		d.Rows[5].Qualifies || d.Rows[6].Qualifies || !d.Rows[7].Closes || d.Rows[4].Added != 0 || d.Rows[4].NextJob != 0 {
		t.Fatal(d.Chains, d.Rows)
	}
	lines := bytes.Split(trace, []byte{'\n'})
	if len(lines) != 15 || len(lines[14]) != 0 || d.Footer.Lines != 12 {
		t.Fatal("wire framing")
	}
	expected := []string{
		`{"event":"rpc"}`, `{"event":"silent"}`, `{"event":"rpc"}`, `{"event":"plan"}`,
		`{"event":"advance","step":1,"slot":1}`, `{"event":"advance","step":2,"slot":1}`,
		`{"event":"advance","step":3,"slot":1}`, `{"event":"receipt","step":3}`,
		`{"event":"replay","step":3}`, `{"event":"receipt","step":3}`,
		`{"event":"advance","step":4,"slot":1}`, `{"event":"stop"}`,
	}
	for i, line := range expected {
		if string(lines[i+1]) != line {
			t.Fatal(i, string(lines[i+1]))
		}
	}
	if sum(append(bytes.Join(lines[:13], []byte{'\n'}), '\n')) != d.Footer.SHA || d.Footer.SHA == sum(trace) {
		t.Fatal("seal or full hash")
	}
	b, e := json.Marshal(Info{Digest: "a", Bytes: 3, Early: 2, Followed: 1})
	if e != nil || string(b) != `{"trace_sha256":"a","trace_bytes":3,"early":2,"followed":1}` {
		t.Fatal(string(b), e)
	}
}

func TestProjectionRejectsInconsistentCalls(t *testing.T) {
	for i, mutate := range []func([]localmcp.Result){
		func(v []localmcp.Result) { v[0].Plan = nil },
		func(v []localmcp.Result) { v[0].Plan.Stages[1].Station = "other" },
		func(v []localmcp.Result) { v[0].View.Limit = 63 },
		func(v []localmcp.Result) { v[1].Receipt.Before.ID++ },
		func(v []localmcp.Result) { v[2].Receipt.Added++ },
		func(v []localmcp.Result) { v[3].Receipt.After.Carried = true },
		func(v []localmcp.Result) { v[4].View.Jobs[1].Checked++ },
		func(v []localmcp.Result) { v[5].Receipt.Kind = "partial" },
		func(v []localmcp.Result) { v[6].Status = "invalid" },
		func(v []localmcp.Result) { v[7].View.Step++ },
		func(v []localmcp.Result) { v[8].Status = "exhausted" },
	} {
		cfg, review, calls := example()
		mutate(calls)
		if _, _, e := project(cfg, review, calls); e == nil {
			t.Fatal("alteration went undetected", i)
		}
	}
	cfg, review, calls := example()
	if _, _, e := project(cfg, review, append(calls, calls[8])); e == nil {
		t.Fatal("ambiguous repeated stop")
	}
	if _, _, e := project(cfg, review, nil); e == nil {
		t.Fatal("empty calls")
	}
	if _, _, e := project(cfg, []byte("{}"), calls); e == nil {
		t.Fatal("unpaired review")
	}
}

func TestBoundedReadAndCancellation(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "evidence")
	if e := os.WriteFile(f, []byte("12345"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := read(f, 4); e == nil {
		t.Fatal("oversized file accepted")
	}
	if _, e := read(tmp, 8); e == nil {
		t.Fatal("directory accepted")
	}
	link := filepath.Join(tmp, "alias")
	if e := os.Symlink(f, link); e == nil {
		if _, e = read(link, 5); e == nil {
			t.Fatal("symlink accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Check(ctx, f, f, f, tmp, nil); e != context.Canceled {
		t.Fatal(e)
	}
}

func TestDistinctSuccessorsAndInterleavedReads(t *testing.T) {
	// A retry on one group and a duplicate read on another cannot create
	// additional chains. The second archive resumes first.
	d := report{Rows: []row{
		{Line: 11, Event: "advance", Step: 7, Kind: "archive", Job: 1, Slot: 1, NextJob: 3},
		{Line: 12, Event: "receipt", Step: 7, Slot: 1},
		{Line: 13, Event: "replay", Step: 7, Slot: 1},
		{Line: 14, Event: "advance", Step: 9, Kind: "archive", Job: 2, Slot: 2, NextJob: 4, Carried: true},
		{Line: 15, Event: "receipt", Step: 9, Slot: 2},
		{Line: 16, Event: "receipt", Step: 7, Slot: 1},
		{Line: 17, Event: "advance", Step: 10, Job: 4, Slot: 2},
		{Line: 18, Event: "advance", Step: 11, Job: 3, Slot: 1},
	}}
	d.links()
	if d.Summary.Early != 2 || d.Summary.Followed != 2 || len(d.Chains) != 2 ||
		d.Chains[0] != (chain{2, 2, 4, 14, 15, 17, true}) || d.Chains[1] != (chain{1, 1, 3, 11, 12, 18, false}) {
		t.Fatal(d.Summary, d.Chains)
	}
}

func TestControlledUpperLimit(t *testing.T) {
	cfg, review, _ := example()
	l, e := initial(cfg, review)
	if e != nil {
		t.Fatal(e)
	}
	for n := 1; n < 64; n++ {
		if _, ok := l.decision(1, "advance"); !ok {
			t.Fatal(n)
		}
	}
	if _, ok := l.decision(1, "advance"); ok {
		t.Fatal("accepted ambiguous exhausted session")
	}
}
