package scene_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"reflect"
	"testing"
)

func prepare(t testing.TB, w *scene.World, l *scene.Ledger, req scene.Request, max int) scene.Result {
	t.Helper()
	r, err := w.Prepare(l, req, max)
	if err != nil {
		t.Fatalf("prepare %+v: %v", req, err)
	}
	return r
}
func miss(t testing.TB, w *scene.World, l *scene.Ledger, k scene.Kind, id string) {
	t.Helper()
	_, e := w.Prepare(l, scene.Request{Kind: k, ID: id, Page: 1}, 30)
	if !errors.Is(e, scene.ErrNotFound) {
		t.Fatalf("expected unknown %s %s, got %v", k, id, e)
	}
}
func TestAllOriginsGenerateBoundedSeries(t *testing.T) {
	w := load(t)
	if w.Rounds() != 12 {
		t.Fatal("default maximum")
	}
	const budget = 24
	var fresh scene.Ledger
	var count int
	for page := 1; page <= w.Pages(); page++ {
		q := prepare(t, w, &fresh, scene.Request{Kind: scene.Queue, Page: page}, budget)
		for _, source := range q.View.Listing.Items {
			var l scene.Ledger
			miss(t, w, &l, scene.Followups, "")
			parent := source.ID
			var history []scene.Result
			var requests []scene.Request
			for n := 0; n <= w.Rounds(); n++ {
				x := scene.Request{Kind: scene.Review, ID: parent, Decision: "recheck", Revision: l.Revision(), Key: fmt.Sprintf("visit-%04d", n)}
				r := prepare(t, w, &l, x, budget)
				requests = append(requests, x)
				history = append(history, r)
				rec := r.View.Record
				miss(t, w, &l, scene.Receipt, rec.ID)
				if rec.Root != source.ID || rec.Ticket != parent || rec.Round != n || rec.Batch != source.Batch || rec.Revision != n+2 || r.Replay {
					t.Fatal("lineage")
				}
				if n < w.Rounds() {
					if rec.Followup == "" || rec.Stop != "" {
						t.Fatal("early stop")
					}
					miss(t, w, &l, scene.Ticket, rec.Followup)
					miss(t, w, &l, scene.Review, rec.Followup)
				} else if rec.Followup != "" || rec.Stop != "round_limit" {
					t.Fatal("depth exceeded")
				}
				l.Publish(r.Change)
				if got := get(t, w, &l, scene.Receipt, rec.ID); *got.Record != *rec {
					t.Fatal("unstable")
				}
				miss(t, w, &fresh, scene.Receipt, rec.ID)
				if rec.Followup == "" {
					break
				}
				miss(t, w, &fresh, scene.Ticket, rec.Followup)
				t1 := get(t, w, &l, scene.Ticket, rec.Followup).Detail
				if t1.Handover == nil || *t1.Handover != *rec || t1.Prior != parent || t1.State != "pending" || t1.Round != n+1 || t1.Asset != source.Asset || t1.Root != source.ID || t1.Incoming != rec.ID {
					t.Fatal("child")
				}
				root := get(t, w, &l, scene.Ticket, source.ID).Detail
				if root.Current != rec.Followup || root.Series != "pending" || root.State != "recheck" {
					t.Fatal("root feedback")
				}
				count++
				parent = rec.Followup
			}
			root := get(t, w, &l, scene.Ticket, source.ID).Detail
			if root.Series != "round_limit" || root.Current != parent || l.Writes() != 13 {
				t.Fatal("terminal outcome")
			}
			for i, r := range history {
				replay := prepare(t, w, &l, requests[i], budget)
				if !replay.Replay || replay.Change != nil || !reflect.DeepEqual(r.View, replay.View) {
					t.Fatal("replay changed")
				}
			}
			for n := 1; n <= 2; n++ {
				q := prepare(t, w, &l, scene.Request{Kind: scene.Followups, Page: n}, budget).View.Listing
				if !q.Followups || q.Total != 12 || q.Pages != 2 || len(q.Items) != 6 {
					t.Fatal("wrong pagination")
				}
				for j, v := range q.Items {
					if v.ID != history[(n-1)*6+j].View.Record.Followup || v.State != "recheck" {
						t.Fatal("wrong list order")
					}
				}
			}
		}
	}
	if count != 192*12 || fresh.Writes() != 0 {
		t.Fatal(count)
	}
}
func TestSeriesTerminalEffectsAndQuotas(t *testing.T) {
	w := load(t)
	for _, max := range []int{1, 2, 3, 8} {
		var l scene.Ledger
		source := get(t, w, &l, scene.Queue, "").Listing.Items[1]
		x := scene.Request{Kind: scene.Review, ID: source.ID, Decision: "recheck", Revision: 1, Key: "first-request"}
		a := prepare(t, w, &l, x, max)
		l.Publish(a.Change)
		if max == 1 {
			if a.View.Record.Followup != "" || a.View.Record.Stop != "write_limit" {
				t.Fatal("phantom work")
			}
			miss(t, w, &l, scene.Followups, "")
			continue
		}
		y := scene.Request{Kind: scene.Review, ID: a.View.Record.Followup, Decision: "accepted", Revision: 2, Key: x.Key}
		if _, e := w.Prepare(&l, y, max); !errors.Is(e, scene.ErrConflict) {
			t.Fatal("cross-kind replay")
		}
		y.Key = "close-request"
		b := prepare(t, w, &l, y, max)
		l.Publish(b.Change)
		item := get(t, w, &l, scene.Queue, "").Listing.Items[1]
		if item.Current != y.ID || item.State != "recheck" || item.Series != "accepted" || b.View.Record.Followup != "" || b.View.Record.Stop != "accepted" {
			t.Fatal("closure")
		}
		miss(t, w, &l, scene.Ticket, "F-000202")
		miss(t, w, &l, scene.Receipt, "C-000202")
		miss(t, w, &l, scene.Ticket, b.View.Record.ID)
		miss(t, w, &l, scene.Receipt, y.ID)
		miss(t, w, &l, scene.Batch, y.ID)
		miss(t, w, &l, scene.Ticket, "F-+00201")
	}
}
func TestOptionalFeaturesAndBounds(t *testing.T) {
	var p scene.Profile
	if e := json.Unmarshal(config.Workshop, &p); e != nil {
		t.Fatal(e)
	}
	compile := func() (*scene.World, error) {
		b, e := json.Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		return scene.Compile(b)
	}
	p.Followup.Rounds = 65
	if _, e := compile(); e == nil {
		t.Fatal("round limit")
	}
	p.Followup.Rounds = 64
	p.Cycles = 128
	p.Trail.Depth = 64
	w, e := compile()
	if e != nil {
		t.Fatal(e)
	}
	var l scene.Ledger
	last := prepare(t, w, &l, scene.Request{Kind: scene.Queue, Page: w.Pages()}, 256).View.Listing.Items
	x := last[len(last)-1].ID
	for n := 0; n < 65; n++ {
		r := prepare(t, w, &l, scene.Request{Kind: scene.Review, ID: x, Decision: "recheck", Revision: l.Revision(), Key: fmt.Sprintf("terminal-%02d", n)}, 256)
		l.Publish(r.Change)
		if n == 63 && r.View.Record.Followup != "F-102464" {
			t.Fatal("largest index")
		}
		x = r.View.Record.Followup
	}
	if x != "" {
		t.Fatal("no end")
	}
	p.Followup = nil
	p.Trail = nil
	p.Inventory = nil
	w, e = compile()
	if e != nil {
		t.Fatal(e)
	}
	var old scene.Ledger
	item := get(t, w, &old, scene.Queue, "").Listing.Items[0]
	result := prepare(t, w, &old, scene.Request{Kind: scene.Review, ID: item.ID, Decision: "recheck", Revision: 1, Key: "old-profile"}, 3)
	if w.Rounds() != 0 || w.Depth() != 0 || result.View.Record.Archive != "" || result.View.Record.Followup != "" {
		t.Fatal("legacy")
	}
}
