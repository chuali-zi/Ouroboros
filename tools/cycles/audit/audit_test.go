package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

func snapshot(t *testing.T) engine.Snapshot {
	t.Helper()
	demo, e := replay.Build()
	if e != nil {
		t.Fatal(e)
	}
	return demo.Frames[len(demo.Frames)-1]
}

func bytesOf(t *testing.T, s engine.Snapshot, mode string) []byte {
	t.Helper()
	b, e := json.Marshal(evidence.Export{Mode: mode, Snapshot: s})
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestDemo(t *testing.T) {
	sample, e := replay.Build()
	if e != nil {
		t.Fatal(e)
	}
	var r Report
	for i, s := range sample.Frames {
		r, e = Read(bytesOf(t, s, "demo"), config.Workshop)
		if e != nil {
			t.Fatalf("frame %d: %v", i+1, e)
		}
		if uint64(r.Reviews) != s.Total.Reviews || uint64(r.Issued) != s.Total.Issued || uint64(r.Replays) != s.Total.Replays || r.Longest != s.Total.Longest {
			t.Fatal(i, r)
		}
	}
	if r.Sessions != 3 || r.Complete != 3 || r.Partial != 0 || len(r.Chains) != 3 || r.Issued != 3 || r.Opened != 2 || r.Both != 2 || r.Reviewed != 2 || r.Replays != 1 || r.Clear != 1 || r.Pending != 1 || r.Early != 1 || r.ChangedOpened != 2 {
		t.Fatal(r)
	}
	third := r.Chains[2]
	if third.Session != 3 || third.Listed != 49 || third.State != Clear || third.Steps[0].Counted != 46 || third.Steps[1].Gained != 2 || third.Steps[2].Gained != 1 || third.Steps[1].Opened >= third.Steps[1].Reviewed {
		t.Fatal(third)
	}
	for _, s := range []string{"DEMO", "2026", "临川", "W-", "F-", "workshop", "中心"} {
		if strings.Contains(r.Text(), s) {
			t.Fatal("private text in report", s)
		}
	}
}

func TestTruncatedSessions(t *testing.T) {
	s := snapshot(t)
	for _, n := range []int{24, 16} {
		short := s
		short.Limits.Events = n
		short.Overwritten = uint64(len(s.Events) - n)
		short.Events = s.Events[short.Overwritten:]
		r, e := Read(bytesOf(t, short, "demo"), config.Workshop)
		if e != nil || r.TotalIssued != 3 || r.Dropped != short.Overwritten {
			t.Fatal(r, e)
		}
		if n == 24 && (r.Complete != 1 || r.Partial != 2 || r.Issued != 2 || r.Reviews != 3 || r.Chains[0].Session != 3) {
			t.Fatal(r)
		}
		if n == 16 && (r.Complete != 0 || r.Partial != 3 || r.Issued != 0 || r.Reviews != 0) {
			t.Fatal(r)
		}
	}
}

func TestRejectWrongRulesAndInconsistentEvidence(t *testing.T) {
	s := snapshot(t)
	b := bytesOf(t, s, "demo")
	if _, e := Read(b, append([]byte(" "), config.Workshop...)); !errors.Is(e, ErrProfile) {
		t.Fatal(e)
	}
	if _, e := Read([]byte(`{"mode":"demo","mode":"demo"}`), config.Workshop); e == nil {
		t.Fatal("invalid envelope")
	}
	for name, alter := range map[string]func(*engine.Snapshot){
		"listed":             func(s *engine.Snapshot) { s.Events[8].Listed++ },
		"pending":            func(s *engine.Snapshot) { s.Events[8].Pending-- },
		"receipt":            func(s *engine.Snapshot) { s.Events[8].Related = "R-000000" },
		"replay":             func(s *engine.Snapshot) { s.Events[9].Related = "R-000000" },
		"parent":             func(s *engine.Snapshot) { s.Events[8].Issued = "F-000201" },
		"phantom":            func(s *engine.Snapshot) { s.Events[1].Object = "F-000201" },
		"revision":           func(s *engine.Snapshot) { s.Events[8].Revision++ },
		"fake read":          func(s *engine.Snapshot) { s.Events[0].Kind = "other" },
		"source":             func(s *engine.Snapshot) { s.Title += " " },
		"terminal":           func(s *engine.Snapshot) { s.Events[25].Terminal = false },
		"injected":           func(s *engine.Snapshot) { s.Events[0].Issued = "F-000201" },
		"unrelated":          func(s *engine.Snapshot) { s.Events[1].Related = "junk" },
		"wrong totals":       func(s *engine.Snapshot) { s.Total.Issued++ },
		"summary":            func(s *engine.Snapshot) { s.Active[0].Issued++ },
		"impossible longest": func(s *engine.Snapshot) { s.Total.Longest = 64 },
		"huge longest":       func(s *engine.Snapshot) { s.Total.Issued = 1 << 60 },
	} {
		t.Run(name, func(t *testing.T) {
			v := s
			v.Events = append([]engine.Event{}, s.Events...)
			v.Active = append([]engine.Summary{}, s.Active...)
			alter(&v)
			if _, e := Read(bytesOf(t, v, "demo"), config.Workshop); e == nil {
				t.Fatal("inconsistent snapshot accepted")
			}
		})
	}
}

// Run through the production store. A direct review needs no detail request.
type guest struct {
	t      *testing.T
	store  *engine.Store
	cookie string
}

func (g *guest) do(req scene.Request) scene.View {
	g.t.Helper()
	var v scene.View
	resp := g.store.Do(g.cookie, req, func(x scene.View) ([]byte, error) { v = x; return json.Marshal(x) })
	if resp.Status != 200 {
		g.t.Fatal(req, resp.Status)
	}
	if resp.Cookie != "" {
		g.cookie = resp.Cookie
	}
	return v
}
func (g *guest) review(id string, rev int, choice string) scene.View {
	return g.do(scene.Request{Kind: scene.Review, ID: id, Revision: rev, Key: fmt.Sprintf("test-case-%d", rev), Decision: choice})
}
func (g *guest) start() string {
	return g.do(scene.Request{Kind: scene.Queue, Page: 1}).Listing.Items[1].ID
}
func newStore(t *testing.T, l engine.Limits, now *time.Time, profile []byte) *engine.Store {
	t.Helper()
	w, err := scene.Compile(profile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := engine.New(w, l, func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestInterleavedIsolationAndLimits(t *testing.T) {
	now := time.Now()
	l := engine.Defaults()
	l.Writes = 4
	store := newStore(t, l, &now, config.Workshop)
	a, b := guest{t: t, store: store}, guest{t: t, store: store}
	root := a.start()
	if b.start() != root {
		t.Fatal("different roots")
	}
	f1 := a.review(root, 1, "recheck").Record.Followup
	b.review(root, 1, "recheck")
	f2 := a.review(f1, 2, "recheck").Record.Followup
	a.review(root, 1, "recheck") // old receipt, latest ledger revision
	b.do(scene.Request{Kind: scene.Ticket, ID: f1})
	b.do(scene.Request{Kind: scene.Ticket, ID: f1})
	a.do(scene.Request{Kind: scene.Ticket, ID: f2})
	f3 := a.review(f2, 3, "recheck").Record.Followup
	a.review(f3, 4, "recheck")
	a.do(scene.Request{Kind: scene.Ticket, ID: f3}) // after submission
	a.do(scene.Request{Kind: scene.Followups, Page: 1})
	resp := store.Do(b.cookie, scene.Request{Kind: scene.Ticket, ID: f3}, nil)
	if resp.Status != 404 {
		t.Fatal("unexpected read")
	}
	now = now.Add(time.Hour)
	store.Sweep()
	snap := store.Snapshot()
	r, e := Read(bytesOf(t, snap, "live"), config.Workshop)
	if e != nil || len(r.Chains) != 2 || r.Chains[0].State != WriteLimit || r.Stopped != 1 || r.Pending != 1 || r.Issued != 4 || r.Changed != 3 || r.Increase != 5 || r.Opened != 3 || r.Both != 2 || r.Reviewed != 3 || r.ChangedOpened != 2 || r.Replays != 1 {
		t.Fatal(r, e)
	}
	x := r.Chains[0].Steps
	if x[1].Opened != 0 || x[2].Opened == 0 || x[3].Opened <= x[3].Reviewed || x[3].Gained != 0 {
		t.Fatal(x)
	}
	out, _ := json.Marshal(r)
	for _, m := range snap.Recent {
		if strings.Contains(string(out)+r.Text(), m.ID) {
			t.Fatal("session id disclosed")
		}
	}
}

func TestRoundLimitAndLostSessions(t *testing.T) {
	now := time.Now()
	l := engine.Defaults()
	l.Events = 16
	store := newStore(t, l, &now, config.Workshop)
	a := guest{t: t, store: store}
	id := a.start()
	for n := 1; n <= 13; n++ {
		id = a.review(id, n, "recheck").Record.Followup
	}
	r, e := Read(bytesOf(t, store.Snapshot(), "live"), config.Workshop)
	if e != nil || r.Chains[0].State != RoundLimit || r.Issued != 12 || r.Reviewed != 12 || r.Changed != 2 || r.Opened != 0 || r.Increase != 3 || r.Longest != 12 {
		t.Fatal(r, e)
	}
	now = now.Add(time.Hour)
	store.Sweep()
	b := guest{t: t, store: store}
	for n := 0; n < 16; n++ {
		b.start()
	}
	r, e = Read(bytesOf(t, store.Snapshot(), "live"), config.Workshop)
	if e != nil || r.Sessions != 2 || r.Complete != 1 || r.Partial != 0 || r.TotalIssued != 12 || r.Issued != 0 || len(r.Chains) != 0 || !strings.Contains(r.Text(), "1 个没有保留请求") {
		t.Fatal(r, e)
	}
}

func TestNoInventory(t *testing.T) {
	var p scene.Profile
	if e := json.Unmarshal(config.Workshop, &p); e != nil {
		t.Fatal(e)
	}
	p.Inventory = nil
	raw, _ := json.Marshal(p)
	now := time.Now()
	s := newStore(t, engine.Defaults(), &now, raw)
	if _, e := Read(bytesOf(t, s.Snapshot(), "live"), raw); !errors.Is(e, ErrNoCounts) {
		t.Fatal(e)
	}
}
