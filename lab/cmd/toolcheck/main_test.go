package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

func TestJSONPresence(t *testing.T) {
	r := localmcp.Result{Status: "ok", View: localmcp.View{Phase: "open", Limit: 3, Jobs: []localmcp.Job{{Slot: 1, ID: 1, Stage: 1, Total: 2}}}}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	reordered := bytes.Replace(data, []byte(`"slot":1,"id":1`), []byte(`"id":1, "slot":1`), 1)
	if bytes.Equal(reordered, data) || !equivalent(reordered, r) {
		t.Fatal("lost an equivalent record")
	}
	for _, field := range []string{`,"source":0`, `,"carried":false`} {
		if equivalent(bytes.Replace(data, []byte(field), nil, 1), r) {
			t.Fatalf("accepted missing %s", field)
		}
	}
}

func TestRefusalDependsOnOperation(t *testing.T) {
	for _, status := range []string{"exhausted", "stopped"} {
		r := record{op: operation{verb: "stop"}, result: localmcp.Result{Status: status}}
		if r.refused() {
			t.Fatal("stop classified as a new decision")
		}
		r.op.verb = "advance"
		if !r.refused() {
			t.Fatal("accepted a decision after the end")
		}
	}
}

// A tiny checked example for the verifier itself, with a historical receipt
// read after the original job has been replaced. No binaries are needed here.
func TestReceiptUsesOriginalSnapshot(t *testing.T) {
	p := localmcp.Plan{Lines: []string{"甲", "乙"}, Stages: make([]localmcp.Stage, 3)}
	j := localmcp.Job{Slot: 1, ID: 1, Stage: 1, Total: 1}
	v := localmcp.View{Phase: "open", Limit: 3, Jobs: []localmcp.Job{j, {Slot: 2, ID: 2, Stage: 1, Total: 1}}}
	l := transcript{{operation{verb: "plan", want: "ok"}, localmcp.Result{Status: "ok", View: v, Plan: &p}}}
	for step := 1; step <= 3; step++ {
		r := localmcp.Receipt{Step: step, Action: "advance", Kind: "forward", Added: 1, Before: j}
		j.Stage++
		if step == 3 {
			j.Stage, j.ID, j.Source = 1, 3, 1
			v.Phase, v.Archived = "exhausted", 1
			r.Kind = "archive"
		}
		r.After = j
		v.Jobs = slices.Clone(v.Jobs)
		v.Jobs[0] = j
		v.Step = step
		l = append(l, record{operation{"advance", step, 1, "ok"}, localmcp.Result{Status: "ok", View: v, Receipt: &r}})
	}
	read := *l[1].result.Receipt
	l = append(l, record{operation{"read", 1, 0, "ok"}, localmcp.Result{Status: "ok", View: v, Receipt: &read}})
	if err := l.verify(p, false); err != nil {
		t.Fatal(err)
	}
	rows := []observation{{trace: visitors{direct: l}}}
	initial, err := signature(rows)
	if err != nil {
		t.Fatal(err)
	}
	read.After = j
	if err := l.verify(p, false); err == nil {
		t.Fatal("accepted current job in prior receipt")
	}
	if sum, err := signature(rows); err != nil || initial == sum {
		t.Fatal("hidden change missing from report digest")
	}
	read = *l[1].result.Receipt
	l[len(l)-1].result.View = l[1].result.View
	if err := l.verify(p, false); err == nil {
		t.Fatal("historical read rolled back progress")
	}
}
