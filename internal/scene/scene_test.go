package scene_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func load(t testing.TB) *scene.World {
	t.Helper()
	w, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	return w
}
func get(t *testing.T, w *scene.World, l *scene.Ledger, k scene.Kind, id string) scene.View {
	t.Helper()
	r, e := w.Prepare(l, scene.Request{Kind: k, ID: id, Page: 1}, 8)
	if e != nil {
		t.Fatal(e)
	}
	return r.View
}
func TestEveryReferenceAndBoundary(t *testing.T) {
	w := load(t)
	if w.Count() != 96 || w.StageCount() != 4 || w.Pages() != 32 {
		t.Fatal("profile dimensions")
	}
	var l scene.Ledger
	ids := map[string]bool{}
	for n := 1; n <= w.Pages(); n++ {
		r, e := w.Prepare(&l, scene.Request{Kind: scene.Queue, Page: n}, 8)
		if e != nil {
			t.Fatal(e)
		}
		for _, item := range r.View.Listing.Items {
			if ids[item.ID] {
				t.Fatal(item.ID)
			}
			ids[item.ID] = true
			a := get(t, w, &l, scene.Ticket, item.ID).Detail
			b := get(t, w, &l, scene.Batch, a.Batch).Group
			loc, _ := w.Ref(item.ID)
			if a.Item != item || b.Items[loc.Lane] != item || b.Asset != item.Asset || b.Stage != item.Stage {
				t.Fatal("list and detail disagree", item)
			}
			if a.Next != "" {
				next := get(t, w, &l, scene.Ticket, a.Next).Detail
				if next.Prior != a.ID || b.Next != next.Batch {
					t.Fatal("bad inverse", a)
				}
			} else if loc.Batch != w.Count()-1 {
				t.Fatal("early end")
			}
		}
	}
	if len(ids) != 192 || l.Writes() != 0 {
		t.Fatal(len(ids))
	}
}
func TestLedgerAndIsolation(t *testing.T) {
	w := load(t)
	var l, other scene.Ledger
	prior := get(t, w, &l, scene.Queue, "").Listing.Items[0]
	req := scene.Request{Kind: scene.Review, ID: prior.ID, Revision: 1, Decision: "recheck", Key: "review-0001"}
	staged, e := w.Prepare(&l, req, 2)
	if e != nil || l.Revision() != 1 {
		t.Fatal(e)
	}
	rec := staged.View.Record
	if _, err := w.Prepare(&l, scene.Request{Kind: scene.Receipt, ID: rec.ID}, 2); !errors.Is(err, scene.ErrNotFound) {
		t.Fatal("leaked before publication")
	}
	l.Publish(staged.Change)
	if get(t, w, &l, scene.Queue, "").Listing.Items[0].Receipt != rec.ID || get(t, w, &l, scene.Batch, prior.Batch).Group.Items[0].Receipt != rec.ID {
		t.Fatal("missing receipt")
	}
	if d := get(t, w, &l, scene.Ticket, rec.Next).Detail; d.Incoming != rec.ID || *d.Handover != *rec {
		t.Fatal("no handover")
	}
	if get(t, w, &other, scene.Ticket, prior.ID).Detail.Item != prior {
		t.Fatal("cross session change")
	}
	if _, e = w.Prepare(&other, scene.Request{Kind: scene.Receipt, ID: rec.ID}, 2); !errors.Is(e, scene.ErrNotFound) {
		t.Fatal("cross session receipt")
	}
	req2 := req
	req2.ID = rec.Next
	req2.Key = "review-0002"
	req2.Revision = 2
	second, e := w.Prepare(&l, req2, 2)
	if e != nil {
		t.Fatal(e)
	}
	l.Publish(second.Change)
	replay, e := w.Prepare(&l, req, 2)
	if e != nil || !replay.Replay || !reflect.DeepEqual(staged.View, replay.View) || replay.Change != nil {
		t.Fatal("non-idempotent replay")
	}
	req.Decision = "accepted"
	if _, e = w.Prepare(&l, req, 2); !errors.Is(e, scene.ErrConflict) {
		t.Fatal("key conflict")
	}
	if _, e = w.Prepare(&l, scene.Request{Kind: scene.Review, ID: second.View.Record.Next, Key: "review-0003", Revision: 3, Decision: "accepted"}, 2); !errors.Is(e, scene.ErrWriteLimit) {
		t.Fatal("missing write cap")
	}
}
func TestCompileAndReplay(t *testing.T) {
	w, w2 := load(t), load(t)
	if !reflect.DeepEqual(get(t, w, new(scene.Ledger), scene.Queue, ""), get(t, w2, new(scene.Ledger), scene.Queue, "")) {
		t.Fatal("different read on fresh compile")
	}
	raw := string(config.Workshop)
	for _, b := range []string{raw + "{}", strings.Replace(raw, "{", `{"seed":0,`, 1), strings.Replace(raw, "24,", "1000000,", 1), strings.Replace(raw, `"seed"`, `"Seed"`, 1), strings.Replace(raw, `"site"`, `"remote"`, 1), strings.Replace(raw, "归档交接", "独立复测", 1), strings.Replace(raw, "台架校准", "<b>", 1)} {
		if _, e := scene.Compile([]byte(b)); e == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
	var p scene.Profile
	if e := json.Unmarshal(config.Workshop, &p); e != nil {
		t.Fatal(e)
	}
	p.Cycles = 1
	p.Stages = p.Stages[:2]
	data, _ := json.Marshal(p)
	small, e := scene.Compile(data)
	if e != nil || small.Pages() != 1 || small.Count() != 2 {
		t.Fatal(e)
	}
}
