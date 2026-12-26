package scene_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestInventoryAllIssuedRounds(t *testing.T) {
	w := load(t)
	var empty scene.Ledger
	active := map[int]int{}
	for page := 1; page <= w.Pages(); page++ {
		q := prepare(t, w, &empty, scene.Request{Kind: scene.Queue, Page: page}, 24).View
		if q.Inventory != nil || q.CurrentInventory != nil {
			t.Fatal("list leakage")
		}
		for _, entry := range q.Listing.Items {
			var l scene.Ledger
			initial := get(t, w, &l, scene.Ticket, entry.ID)
			base := initial.Inventory
			if base == nil || base.Source != entry.ID || base.Round != 0 || base.Gained != 0 || base.Pending < 0 || base.Pending > 4 || base.Counted < 0 || base.Counted+base.Pending != base.Listed || initial.CurrentInventory != nil {
				t.Fatal("bad initial reconciliation", entry.ID)
			}
			active[base.Pending]++
			ref := get(t, w, &l, scene.Document, base.Reference).Sheet
			if ref == nil || ref.Type != "transfer" || ref.Subject != "随单资料" || ref.After != base.Listed || ref.Ticket != entry.ID || ref.Hop != base.Hop {
				t.Fatal("wrong source document", entry.ID)
			}
			id := entry.ID
			last := base.Counted
			var history []scene.Request
			for n := 0; n <= w.Rounds(); n++ {
				v := get(t, w, &l, scene.Ticket, id)
				x := v.Inventory
				if x == nil || x.Source != entry.ID || x.Reference != base.Reference || x.Listed != base.Listed || x.Round != n || x.Gained != x.Counted-last || x.Counted+x.Pending != x.Listed || x.Pending != max(0, base.Pending-2*n) || v.CurrentInventory != nil {
					t.Fatal("inconsistent inventory", id, n, x)
				}
				req := scene.Request{Kind: scene.Review, ID: id, Decision: "recheck", Revision: n + 1, Key: fmt.Sprintf("inventory-%02d", n)}
				res := prepare(t, w, &l, req, 24)
				if !reflect.DeepEqual(res.View.Inventory, x) || res.View.CurrentInventory != nil {
					t.Fatal("decision changed facts")
				}
				l.Publish(res.Change)
				original := get(t, w, &l, scene.Ticket, entry.ID)
				if !reflect.DeepEqual(original.Inventory, base) || original.CurrentInventory == nil || original.CurrentInventory.Round != min(w.Rounds(), n+1) {
					t.Fatal("historical and current values diverged incorrectly")
				}
				if next := res.View.Record.Followup; next != "" {
					fresh := get(t, w, &l, scene.Ticket, next)
					if !reflect.DeepEqual(original.CurrentInventory, fresh.Inventory) {
						t.Fatal("current projection invalid")
					}
				}
				history = append(history, req)
				last, id = x.Counted, res.View.Record.Followup
			}
			for _, r := range history {
				replay := prepare(t, w, &l, r, 24)
				now := get(t, w, &l, scene.Receipt, replay.View.ID)
				if !replay.Replay || !reflect.DeepEqual(replay.View, now) || now.Inventory == nil || now.Inventory.Round != r.Revision-1 || now.CurrentInventory != nil {
					t.Fatal("replay drift")
				}
			}
			if !reflect.DeepEqual(initial, get(t, w, &empty, scene.Ticket, entry.ID)) {
				t.Fatal("other workspace changed")
			}
		}
	}
	if len(active) != 5 {
		t.Fatal(active)
	}
	t.Log("initial pending counts", active)
}

func TestInventoryRules(t *testing.T) {
	var p scene.Profile
	if err := json.Unmarshal(config.Workshop, &p); err != nil {
		t.Fatal(err)
	}
	compile := func(t *testing.T, profile scene.Profile, want bool) *scene.World {
		t.Helper()
		raw, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		w, err := scene.Compile(raw)
		if (err == nil) != want {
			t.Fatal("invalid rules result", err)
		}
		return w
	}
	for _, rule := range []scene.InventoryRules{{MaxPending: 0, PerCheck: 1}, {MaxPending: 4, PerCheck: 0}, {MaxPending: 65, PerCheck: 1}, {MaxPending: 2, PerCheck: 3}} {
		p.Inventory = &rule
		compile(t, p, false)
	}
	p.Inventory = &scene.InventoryRules{MaxPending: 64, PerCheck: 1}
	p.Trail.Depth = 2
	w := compile(t, p, true)
	var l scene.Ledger
	for page := 1; page <= w.Pages(); page++ {
		q := prepare(t, w, &l, scene.Request{Kind: scene.Queue, Page: page}, 24).View
		for _, it := range q.Listing.Items {
			x := get(t, w, &l, scene.Ticket, it.ID).Inventory
			if x == nil || x.Counted < 0 || x.Pending > x.Listed || x.Hop > 2 {
				t.Fatal("quantity underflow")
			}
		}
	}
	noF := p
	noF.Followup = nil
	compile(t, noF, false)
	noT := p
	noT.Trail = nil
	compile(t, noT, false)
	p.Inventory = nil
	w = compile(t, p, true)
	id := get(t, w, &l, scene.Queue, "").Listing.Items[0].ID
	if get(t, w, &l, scene.Ticket, id).Inventory != nil {
		t.Fatal("disabled inventory")
	}
}
