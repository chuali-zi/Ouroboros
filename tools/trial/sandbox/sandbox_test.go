package sandbox

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

func preset(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("..", "..", "..", "config", name+".json"))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func open(t *testing.T) *Room {
	t.Helper()
	r, e := New(preset(t, "workshop"), 2, false, time.Now)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func act(t *testing.T, r *Room, op, id string) Screen {
	t.Helper()
	if e := r.Act(Input{Action: op, ID: id, Page: 1}); e != nil {
		t.Fatal(e)
	}
	return r.Screen()
}

func TestTwoIndependentGuests(t *testing.T) {
	r := open(t)
	a := r.Screen()
	const root = "W-420002"
	if a.View.ID != root || a.View.Inventory.Counted != 46 || a.Guests[0].Steps != 2 || a.Guests[1].State != "unused" {
		t.Fatalf("bad start %+v", a)
	}
	first := act(t, r, "recheck", root)
	if first.View.Record.Followup != "F-000201" || len(first.Signals) != 1 || !first.CanReplay {
		t.Fatal("missing child")
	}
	if e := r.Act(Input{Action: "recheck", ID: root}); e == nil {
		t.Fatal("double click")
	}
	duplicate := act(t, r, "retry", "")
	if !duplicate.Replay || !reflect.DeepEqual(duplicate.View, first.View) || duplicate.Guests[0].Reviews != 1 || duplicate.Guests[0].Replays != 1 {
		t.Fatal("duplicate submission")
	}
	b := act(t, r, "b", "")
	if !reflect.DeepEqual(a.View, b.View) || b.CanReplay || b.Guests[1].Steps != 2 || b.Actor != 1 {
		t.Fatal("mixed workspaces")
	}
	missing := act(t, r, "open", first.View.Record.Followup)
	if missing.Status != 404 || missing.View.ID != root || len(missing.Signals) != 0 {
		t.Fatal("child crossed sessions")
	}
	b = act(t, r, "accepted", root)
	if !b.Last[0].Pending || b.View.Record.Followup != "" {
		t.Fatal("early acceptance lost")
	}
	a = act(t, r, "a", "")
	if a.View.ID != first.View.ID || a.Guests[0].Steps != duplicate.Guests[0].Steps {
		t.Fatal("extra action on return")
	}
	child := act(t, r, "open", first.View.Record.Followup)
	if child.View.Inventory.Counted != 48 {
		t.Fatal("count")
	}
	second := act(t, r, "recheck", child.View.ID)
	child = act(t, r, "open", second.View.Record.Followup)
	if child.View.Inventory.Counted != 49 || second.View.Record.Followup != "F-000202" {
		t.Fatal("second count")
	}
	act(t, r, "accepted", child.View.ID)
	a = act(t, r, "open", root)
	if a.View.Detail.Series != "accepted" || a.View.Inventory.Counted != 46 || a.View.CurrentInventory.Counted != 49 || a.Guests[0].Issued != 2 || len(a.Signals) != 3 {
		t.Fatal("missing return")
	}
	d := act(t, r, "open", a.View.Detail.Archive)
	act(t, r, "open", d.View.Sheet.Peer)
	act(t, r, "open", d.View.Sheet.Next)
	a = act(t, r, "open", root)
	if len(a.Signals) != 4 || a.Guests[0].Checks != 1 || a.Guests[0].Loops != 1 {
		t.Fatal("wrong signals")
	}
	out, e := r.Export()
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{"desk_sid", r.clients[0].session, r.clients[1].session, r.clients[0].cookie.Value, r.clients[1].cookie.Value, "trial-form-"} {
		if secret == "" || bytes.Contains(out, []byte(secret)) {
			t.Fatal("private values exposed")
		}
	}
	report, e := evidence.Read(out)
	if e != nil || !report.Trial || report.Demo || report.PendingAccepts != 1 || report.Complete != 5 || !strings.Contains(report.Text(), "离线交互体验") {
		t.Fatal("cannot review export", e)
	}
}

func TestReadOnlyAndExpiration(t *testing.T) {
	now := time.Date(2026, 12, 26, 4, 0, 0, 0, time.UTC)
	r, e := New(preset(t, "reading-room"), 1, true, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	x := r.Screen()
	if x.View.Detail.CanReview || x.Limits.Writes != 0 || x.View.Inventory != nil || x.Depth != 3 {
		t.Fatal("bad read only state")
	}
	if e := r.Act(Input{Action: "accepted", ID: x.View.ID}); e == nil {
		t.Fatal("readonly write")
	}
	now = now.Add(11 * time.Minute)
	if r.Screen().Guests[0].State != "expired" {
		t.Fatal("expected expiry")
	}
	expired := act(t, r, "queue", "")
	if expired.Status != 410 {
		t.Fatal("expected 410", expired.Status)
	}
	if _, e := r.Export(); e != nil {
		t.Fatal(e)
	}
}

func TestOnlySyntheticOperations(t *testing.T) {
	r := open(t)
	for _, raw := range []string{"{}", `{"action":"open","id":"sample"}`, `{"action":"other"}`, `{"action":"retry"}`, `{"action":"open","action":"a"}`, `{"action":"queue","page":172}`, `{"action":"accepted","id":"W-000000"}`, strings.Repeat(" ", 257)} {
		if _, e := r.Apply(raw); e == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if r.Screen().Guests[0].Steps != 2 {
		t.Fatal("unexpected step")
	}
	if _, e := New([]byte("{}"), 1, false, time.Now); e == nil {
		t.Fatal("bad profile")
	}
}

func TestOnlyBTriggersSignal(t *testing.T) {
	r := open(t)
	b := act(t, r, "b", "")
	act(t, r, "accepted", b.View.ID)
	buf, e := r.Export()
	if e != nil {
		t.Fatal(e)
	}
	v, e := evidence.Read(buf)
	if e != nil || !v.Trial || v.Distinct != 1 || v.Complete != 1 || len(v.Findings) != 1 || v.Findings[0].Session != 2 {
		t.Fatalf("lost B label %+v %v", v, e)
	}
	if strings.Contains(v.Text(), "TRIAL-") || strings.Contains(v.Text(), "访客 B") {
		t.Fatal("a label leaked to the summary")
	}
	changed := bytes.ReplaceAll(buf, []byte("TRIAL-B"), []byte("TRIAL-C"))
	if _, e := evidence.Read(changed); e == nil {
		t.Fatal("unexpected third trial label accepted")
	}
}

func TestIndependentTrialLimits(t *testing.T) {
	r := open(t)
	initial := r.Screen()
	for i := initial.Guests[0].Steps; i < initial.Limits.Steps; i++ {
		if e := r.Act(Input{Action: "queue", Page: 1}); e != nil {
			t.Fatal(e)
		}
	}
	end := r.Screen()
	if end.Guests[0].Active || end.Guests[0].State != "limited" || end.Guests[0].Steps != initial.Limits.Steps {
		t.Fatalf("limit lost %+v", end.Guests)
	}
	if _, e := r.Export(); e != nil {
		t.Fatal(e)
	}
	other := act(t, r, "b", "")
	if !other.Guests[1].Active || other.Guests[1].Steps != 2 || other.View.ID != initial.View.ID {
		t.Fatalf("lost B %+v", other.Guests)
	}
	if _, e := r.Export(); e != nil {
		t.Fatal(e)
	}
}

func TestObservatoryStopsWithPendingCount(t *testing.T) {
	r, e := New(preset(t, "observatory"), 1, false, time.Now)
	if e != nil {
		t.Fatal(e)
	}
	x := r.Screen()
	root := x.View.ID
	for n := 0; n <= 3; n++ {
		inv := x.View.Inventory
		if inv == nil || inv.Listed != 13 || inv.Counted != 9+n || inv.Round != n {
			t.Fatal("wrong progress", inv)
		}
		x = act(t, r, "recheck", x.View.ID)
		if n < 3 {
			x = act(t, r, "open", x.View.Record.Followup)
		}
	}
	if x.View.Record.Stop != "round_limit" || x.View.Record.Followup != "" {
		t.Fatal("unexpected followup")
	}
	x = act(t, r, "open", root)
	if x.View.Inventory.Pending != 4 || x.View.CurrentInventory.Pending != 1 || x.Guests[0].Issued != 3 {
		t.Fatal("incorrect projection")
	}
	b, e := r.Export()
	if e != nil {
		t.Fatal(e)
	}
	v, e := evidence.Read(b)
	if e != nil || v.PendingAccepts != 0 || v.Reviews != 4 {
		t.Fatal("lost stop", e)
	}
}
