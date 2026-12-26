package engine

import (
	"encoding/json"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"strings"
	"testing"
	"time"
)

func TestEvidenceAcrossEventRotation(t *testing.T) {
	now := time.Unix(100, 0)
	l := Defaults()
	l.Events = 16
	s, k, r := fixture(t, l, func() time.Time { return now })
	r.Decision = "recheck"
	first := read(t, s, k, r).Record
	read(t, s, k, r)
	read(t, s, k, scene.Request{Kind: scene.Ticket, ID: first.Followup})
	now = now.Add(70 * time.Millisecond)
	child := read(t, s, k, scene.Request{Kind: scene.Review, ID: first.Followup, Decision: "recheck", Key: "new-trial-001", Revision: 2}).Record
	for i := 0; i < 25; i++ {
		read(t, s, k, queue)
	}
	read(t, s, k, scene.Request{Kind: scene.Receipt, ID: first.ID})
	read(t, s, k, scene.Request{Kind: scene.Ticket, ID: child.Followup})
	read(t, s, k, scene.Request{Kind: scene.Receipt, ID: child.ID})
	for _, base := range []string{"D-0001I", "D-0002I"} {
		x := read(t, s, k, doc(base+"01T")).Sheet
		read(t, s, k, doc(x.Peer))
		read(t, s, k, doc(x.Next))
		read(t, s, k, scene.Request{Kind: scene.Ticket, ID: x.Ticket})
	}
	snap := s.Snapshot()
	f := snap.Signals
	if snap.Total.Checks != 2 || snap.Total.Loops != 2 || f.Latest != 4 || len(f.Items) != 4 || snap.Overwritten < 16 {
		t.Fatal(snap.Total)
	}
	for i, rule := range []string{FirstWrite, FirstSeries, FirstClosure, FirstReadback} {
		sig := f.Items[i]
		if sig.Rule != rule || len(sig.Evidence) != i+1 || sig.Session != snap.Active[0].ID || sig.Seq != uint64(i+1) || sig.Event != uint64(sig.Evidence[i].Step) {
			t.Fatalf("bad evidence %+v", sig)
		}
		if i != 0 && sig.ElapsedMS != 70 {
			t.Fatal("wrong time")
		}
		for j, v := range sig.Evidence {
			if v.Object == "" || j > 0 && v.Step <= sig.Evidence[j-1].Step {
				t.Fatal("incorrect order")
			}
		}
	}
	if f.Items[2].Evidence[0].Step != 2 || f.Items[2].Evidence[1].Step != 4 || f.Items[2].Evidence[2].Step != 31 {
		t.Fatal("handoff started outside window")
	}
	f.Items[0].Evidence[0].Object = "modified"
	if s.SignalsAfter(0).Items[0].Evidence[0].Object != r.ID {
		t.Fatal("export aliases history")
	}
	raw, _ := json.Marshal(s.SignalsAfter(0))
	for _, bad := range []string{k, r.Key, "new-trial-001", "127.0.0.1"} {
		if strings.Contains(string(raw), bad) {
			t.Fatal("unexpected sensitive detail")
		}
	}
}
func TestSignalsRingGapAndReset(t *testing.T) {
	now := time.Unix(100, 0)
	l := Defaults()
	l.Events = 16
	l.IdleSeconds = 1
	s, k, r := fixture(t, l, func() time.Time { return now })
	for i := 0; i < SignalLimit+5; i++ {
		if i > 0 {
			now = now.Add(time.Second)
			s.Sweep()
			k = s.Do("", queue, encode).Cookie
		}
		read(t, s, k, r)
	}
	a := s.SignalsAfter(0)
	if a.Missing != 5 || a.Latest != SignalLimit+5 || len(a.Items) != SignalLimit || a.Items[0].Seq != 6 || a.Reset {
		t.Fatal("wrong window")
	}
	b := s.SignalsAfter(3)
	if b.Missing != 2 || b.Items[0].Seq != 6 {
		t.Fatal("incorrect gap")
	}
	c := s.SignalsAfter(a.Latest - 1)
	if len(c.Items) != 1 || c.Items[0].Seq != a.Latest || c.Missing != 0 || c.Reset {
		t.Fatal("wrong cursor")
	}
	d := s.SignalsAfter(a.Latest)
	if len(d.Items) != 0 || d.Reset || d.Missing != 0 {
		t.Fatal("no change")
	}
	e := s.SignalsAfter(^uint64(0))
	if !e.Reset || e.Latest != a.Latest || e.Missing != a.Missing {
		t.Fatal("stale cursor")
	}
}
