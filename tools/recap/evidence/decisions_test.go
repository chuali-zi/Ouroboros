package evidence

import (
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

func TestCountsOnlyRetainedDecisions(t *testing.T) {
	in := sample(t)
	r, e := Read(encoded(t, in))
	want := Decisions{Reviews: 5, Replays: 1, AcceptedClear: 1, AcceptedPending: 1, IssuedPending: 3}
	if e != nil || r.Decisions != want || !strings.Contains(r.Text(), "5 笔新登记") {
		t.Fatal("wrong totals", r.Decisions, e)
	}
	s := &in.Snapshot
	s.Limits.Events = 16
	s.Overwritten = uint64(len(s.Events) - 16)
	s.Events = s.Events[s.Overwritten:]
	r, e = Read(encoded(t, in))
	if e != nil || r.Decisions.Reviews == int(r.Reviews) || r.Decisions.Reviews == 0 {
		t.Fatal("retained and cumulative counted together", e)
	}
	for i := range s.Events {
		x := &s.Events[i]
		if x.Outcome == "review" && x.Issued != "" {
			x.AcceptedPending = true
			if _, e = Read(encoded(t, in)); e == nil {
				t.Fatal("issuance labeled as acceptance")
			}
			return
		}
	}
	t.Fatal("expected an issued order in the suffix")
}

func TestNoMissingPendingLabel(t *testing.T) {
	in := sample(t)
	for i := range in.Snapshot.Events {
		e := &in.Snapshot.Events[i]
		if e.AcceptedPending {
			e.AcceptedPending = false
			if _, err := Read(encoded(t, in)); err == nil {
				t.Fatal("accepted a missing pending marker")
			}
			return
		}
	}
	t.Fatal("no early acceptance found")
}

func TestReviewClasses(t *testing.T) {
	var d Decisions
	base := engine.Event{Kind: "review", Outcome: "review", Related: "R", Listed: 7, Object: "W"}
	v := base
	v.Root = "W"
	v.Issued = "F"
	if e := d.add(&v, 1); e != nil {
		t.Fatal(e)
	}
	v.Issued = ""
	v.Stop = "write_limit"
	if e := d.add(&v, 1); e != nil {
		t.Fatal(e)
	}
	v.Object = "F"
	v.Round = 1
	v.Pending = 1
	v.Stop = "round_limit"
	if e := d.add(&v, 1); e != nil {
		t.Fatal(e)
	}
	v.Stop = "accepted"
	v.AcceptedPending = true
	if e := d.add(&v, 1); e != nil {
		t.Fatal(e)
	}
	v = base
	v.Listed = 0
	if e := d.add(&v, 0); e != nil {
		t.Fatal(e)
	}
	if d != (Decisions{Reviews: 5, IssuedClear: 1, Stopped: 2, AcceptedPending: 1, NoCounts: 1}) {
		t.Fatalf("%+v", d)
	}
	for _, change := range []func(*engine.Event){
		func(x *engine.Event) { x.Pending = 1 },
		func(x *engine.Event) { x.AcceptedPending = true },
		func(x *engine.Event) { x.Round = 2 },
		func(x *engine.Event) { x.Issued = "F" },
		func(x *engine.Event) { x.Stop = "unknown" },
		func(x *engine.Event) { x.Stop = "accepted"; x.Root = "W" },
		func(x *engine.Event) { x.Stop = "round_limit"; x.Root = "W" },
		func(x *engine.Event) { x.Round = 1; x.Stop = "write_limit"; x.Root = "W" },
		func(x *engine.Event) { x.Outcome = "replay" },
	} {
		v = base
		change(&v)
		if e := d.add(&v, 1); e == nil {
			t.Fatal("invalid decision", v)
		}
	}
	if e := d.add(&base, 0); e == nil {
		t.Fatal("inventory without series")
	}
}
