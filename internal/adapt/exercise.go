package adapt

import (
	"errors"
	"strconv"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// exercise follows the real ledger until an explicit acceptance. It checks
// historical receipts, idempotency and a second clean view without starting
// a listener. No transient identity is exported.
func exercise(w *scene.World, delta int) (Example, bool, error) {
	var a, b scene.Ledger
	failure := func() (Example, bool, error) { return Example{}, false, ErrInternal }
	queue, err := w.Prepare(&a, scene.Request{Kind: scene.Queue, Page: 1}, 24)
	if err != nil || queue.View.Listing == nil || len(queue.View.Listing.Items) == 0 {
		return failure()
	}
	first := queue.View.Listing.Items[0]
	ex := Example{Ticket: first.ID, Asset: first.Asset}
	id := first.ID
	var initial scene.Inventory
	var historical scene.Record
	for n := 0; n <= w.Rounds(); n++ {
		x, err := w.Prepare(&a, scene.Request{Kind: scene.Ticket, ID: id}, 24)
		inv := x.View.Inventory
		if err != nil || inv == nil || inv.Source != first.ID || inv.Round != n || x.View.Detail == nil || x.View.Detail.Asset != first.Asset || !x.View.Detail.CanReview {
			return failure()
		}
		if n == 0 {
			if inv.Pending <= delta {
				return Example{}, true, nil
			}
			initial = *inv
			ex.Listed = inv.Listed
		} else if inv.Reference != initial.Reference || inv.Gained != min(delta, initial.Listed-ex.Counts[n-1]) || inv.Counted != ex.Counts[n-1]+inv.Gained {
			return failure()
		}
		if inv.Listed != initial.Listed || inv.Pending != inv.Listed-inv.Counted {
			return failure()
		}
		doc, e := w.Prepare(&a, scene.Request{Kind: scene.Document, ID: inv.Reference}, 24)
		if e != nil || doc.View.Sheet == nil || doc.View.Sheet.After != inv.Listed || doc.View.Sheet.Ticket != first.ID {
			return failure()
		}
		ex.Counts = append(ex.Counts, inv.Counted)
		decision := "recheck"
		if inv.Pending == 0 {
			decision = "accepted"
		}
		op := scene.Request{Kind: scene.Review, ID: id, Revision: x.View.Revision, Decision: decision, Key: "adapt-sample-" + strconv.Itoa(n)}
		result, e := w.Prepare(&a, op, 24)
		rec := result.View.Record
		if e != nil || rec == nil || rec.Ticket != id || result.Change == nil || rec.Decision != decision {
			return failure()
		}
		a.Publish(result.Change)
		repeat, e := w.Prepare(&a, op, 24)
		if e != nil || repeat.Change != nil || !repeat.Replay || repeat.View.Record == nil || *repeat.View.Record != *rec {
			return failure()
		}
		if n == 0 {
			historical = *rec
		}
		if decision == "accepted" {
			if rec.Followup != "" || rec.Stop != "accepted" || len(ex.Children) < 2 {
				return failure()
			}
			break
		}
		if rec.Followup == "" || n == w.Rounds() {
			return failure()
		}
		id = rec.Followup
		ex.Children = append(ex.Children, id)
		if _, err = w.Prepare(&b, scene.Request{Kind: scene.Ticket, ID: id}, 24); !errors.Is(err, scene.ErrNotFound) {
			return failure()
		}
	}
	a0, e := w.Prepare(&a, scene.Request{Kind: scene.Ticket, ID: ex.Ticket}, 24)
	if e != nil || a0.View.CurrentInventory == nil || a0.View.CurrentInventory.Pending != 0 || a0.View.Detail == nil || a0.View.Detail.Series != "accepted" {
		return failure()
	}
	ack, e := w.Prepare(&a, scene.Request{Kind: scene.Receipt, ID: historical.ID}, 24)
	if e != nil || ack.View.Record == nil || *ack.View.Record != historical {
		return failure()
	}
	b0, e := w.Prepare(&b, scene.Request{Kind: scene.Ticket, ID: ex.Ticket}, 24)
	if e != nil || b0.View.CurrentInventory != nil || b0.View.Inventory == nil || *b0.View.Inventory != initial || b.Writes() != 0 {
		return failure()
	}
	return ex, false, nil
}

// A category in the profile must also be discoverable in the visitor's
// queue. Lines for a supported category are emitted in pairs. Groups A and
// B are synthetic labels, so either counts. The single-category case is
// already witnessed by exercise, and defaults do not assert observations.
func represented(w *scene.World, lines []string) (bool, error) {
	if len(lines) <= 2 {
		return true, nil
	}
	if len(lines)%2 != 0 || len(lines) > 2*maxAssets {
		return false, ErrInternal
	}
	masks := make(map[string]uint16, len(lines))
	for i, s := range lines {
		masks[s] = 1 << (i / 2)
	}
	missing := uint16(1<<(len(lines)/2) - 1)
	var ledger scene.Ledger
	for page := 1; page <= w.Pages(); page++ {
		r, e := w.Prepare(&ledger, scene.Request{Kind: scene.Queue, Page: page}, 24)
		if e != nil || r.View.Listing == nil {
			return false, ErrInternal
		}
		for _, item := range r.View.Listing.Items {
			missing &^= masks[item.Asset]
		}
		if missing == 0 {
			return true, nil
		}
	}
	return false, nil
}
