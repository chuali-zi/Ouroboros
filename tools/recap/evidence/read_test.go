package evidence

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
)

func sample(t *testing.T) Export {
	t.Helper()
	demo, e := replay.Build()
	if e != nil {
		t.Fatal(e)
	}
	return Export{Mode: "demo", Snapshot: demo.Frames[len(demo.Frames)-1]}
}
func encoded(t *testing.T, in Export) []byte {
	t.Helper()
	b, e := json.Marshal(in)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestEveryDemoFrame(t *testing.T) {
	demo, e := replay.Build()
	if e != nil {
		t.Fatal(e)
	}
	for i, s := range demo.Frames {
		r, e := Read(encoded(t, Export{Mode: "demo", Snapshot: s}))
		if e != nil || r.Complete != len(s.Signals.Items) || r.Partial+r.Missing != 0 || r.Steps != uint64(i+1) {
			t.Fatalf("frame %d %v %+v", i+1, e, r)
		}
	}
}

func TestRetainedSuffix(t *testing.T) {
	in := sample(t)
	s := &in.Snapshot
	s.Limits.Events = 16
	s.Overwritten = uint64(len(s.Events) - 16)
	s.Events = s.Events[len(s.Events)-16:]
	r, e := Read(encoded(t, in))
	if e != nil || r.Missing == 0 || r.Partial == 0 || r.Complete == 0 {
		t.Fatalf("coverage %v %+v", e, r)
	}
}

func TestRejectMismatchAndNeverEcho(t *testing.T) {
	for _, change := range []func(*engine.Snapshot){
		func(s *engine.Snapshot) { s.Events[1].Seq++ },
		func(s *engine.Snapshot) { s.Events[4].Step++ },
		func(s *engine.Snapshot) { s.Events[0].Bytes++ },
		func(s *engine.Snapshot) { s.Signals.Items[0].Evidence[0].Object = "changed" },
		func(s *engine.Snapshot) { s.Signals.Items[0].Event++ },
		func(s *engine.Snapshot) { s.Signals.Items[0].Rule = "unspecified" },
		func(s *engine.Snapshot) { s.Signals.Items[0].Evidence = nil },
		func(s *engine.Snapshot) { s.Signals.Latest++ },
		func(s *engine.Snapshot) { s.Signals.Missing++ },
		func(s *engine.Snapshot) { s.Total.Steps++ },
		func(s *engine.Snapshot) { s.Total.Reviews++ },
		func(s *engine.Snapshot) { s.Total.Bytes = 1 << 55 },
		func(s *engine.Snapshot) { s.Overwritten++ },
		func(s *engine.Snapshot) { s.Active = nil },
		func(s *engine.Snapshot) { s.Active[0].Steps++ },
		func(s *engine.Snapshot) { s.Active[0].ID = s.Active[1].ID },
		func(s *engine.Snapshot) { s.Active[0].State = "expired" },
	} {
		x := sample(t)
		change(&x.Snapshot)
		if _, err := Read(encoded(t, x)); err == nil {
			t.Fatal("retained an inconsistent export")
		}
	}
	x := sample(t)
	x.Snapshot.Title = "private sample secret"
	s := Encode(string(encoded(t, x)))
	for _, word := range []string{"DEMO-", "W-420002", "private sample secret", "2026-12-26", x.Snapshot.Profile, x.Snapshot.Version, "Error"} {
		if strings.Contains(s, word) {
			t.Fatalf("unexpected free text or identifiers %q", word)
		}
	}
	for _, input := range []string{"", strings.Repeat(" ", MaxSize+1), `{"mode":"demo","mode":"live"}`, `{"secret_imported_value":1}`, "[]", "null", "{}"} {
		out := Encode(input)
		if !strings.Contains(out, `"Error"`) || strings.Contains(out, "secret_imported_value") || strings.Contains(out, "Summary") {
			t.Fatal("bad input response")
		}
	}
}

func TestExpiryIsNotAnotherVisit(t *testing.T) {
	x := sample(t)
	s := &x.Snapshot
	m := s.Active[0]
	s.Active = s.Active[1:]
	s.Total.Expired++
	m.State = "expired"
	s.Recent = append(s.Recent, m)
	s.Events = append(s.Events, engine.Event{At: s.At, Kind: "session", Outcome: "expired", Session: m.ID, Step: m.Steps, Revision: m.Revision, Seq: uint64(len(s.Events) + 1)})
	r, err := Read(encoded(t, x))
	if err != nil || r.Events != 30 || r.Steps != 29 || r.Expired != 1 {
		t.Fatalf("%v %+v", err, r)
	}
	s.Events[29].Step++
	if _, err = Read(encoded(t, x)); err == nil {
		t.Fatal("invalid expiry count")
	}
}

func FuzzExport(f *testing.F) {
	f.Add([]byte(`{"mode":"live","snapshot":{}}`))
	f.Add([]byte(`{"mode":"demo","mode":"live"}`))
	demo, err := replay.Build()
	if err != nil {
		f.Fatal(err)
	}
	b, _ := json.Marshal(Export{Mode: "demo", Snapshot: demo.Frames[len(demo.Frames)-1]})
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		r, e := Read(b)
		if e == nil {
			if r.Complete+r.Partial+r.Missing != len(r.Findings) || r.Distinct > len(r.Findings) {
				t.Fatal("bad evidence counts")
			}
			if strings.Contains(r.Text(), "DEMO-") {
				t.Fatal("identifier exposed")
			}
		}
	})
}
