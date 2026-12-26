package engine

import (
	"errors"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"sync"
	"testing"
)

func TestReviewChainRollbackAndRetries(t *testing.T) {
	s, k, r := fixture(t, Defaults(), nil)
	r.Decision = "recheck"
	blocked := s.Do(k, r, func(v scene.View) ([]byte, error) { return nil, errors.New("test") })
	if blocked.Status != 500 || s.Snapshot().Total.Issued != 0 {
		t.Fatal("partial commit")
	}
	if x := s.Do(k, scene.Request{Kind: scene.Followups, Page: 1}, encode); x.Status != 404 {
		t.Fatal("uncommitted ticket visible")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if x := s.Do(k, r, encode); x.Status != 200 {
				t.Error(x.Status)
			}
		}()
	}
	wg.Wait()
	queue := read(t, s, k, scene.Request{Kind: scene.Followups, Page: 1})
	if queue.Listing.Total != 1 {
		t.Fatal("retry issued work")
	}
	id := queue.Listing.Items[0].ID
	read(t, s, k, scene.Request{Kind: scene.Ticket, ID: id})
	y := read(t, s, k, scene.Request{Kind: scene.Review, ID: id, Revision: 2, Key: "second-code", Decision: "recheck"})
	read(t, s, k, scene.Request{Kind: scene.Ticket, ID: y.Record.Followup})
	end := read(t, s, k, scene.Request{Kind: scene.Review, ID: y.Record.Followup, Revision: 3, Key: "third-key", Decision: "accepted"})
	if end.Record.Stop != "accepted" {
		t.Fatal("resolution")
	}
	ss := s.Snapshot()
	if ss.Total.Loops != 0 || ss.Total.Handoffs != 2 || ss.Total.Issued != 2 || ss.Total.Longest != 2 || ss.Total.Resolved != 1 || ss.Total.Halted != 0 || ss.Total.Replays != 15 || !ss.Events[len(ss.Events)-1].Terminal {
		t.Fatal(ss.Total)
	}
	read(t, s, k, scene.Request{Kind: scene.Ticket, ID: id})
	root := read(t, s, k, scene.Request{Kind: scene.Ticket, ID: r.ID})
	if root.Detail.Series != "accepted" || s.Snapshot().Total.Loops != 2 {
		t.Fatal("incorrect feedback")
	}
}
func TestFollowupDoesNotDoubleCountParallelHandoffs(t *testing.T) {
	l := Defaults()
	l.Writes = 2
	s, k, r := fixture(t, l, nil)
	r.Decision = "recheck"
	rec := read(t, s, k, r).Record
	for _, id := range []string{rec.Next, rec.Followup, r.ID, rec.Followup, r.ID} {
		read(t, s, k, scene.Request{Kind: scene.Ticket, ID: id})
	}
	read(t, s, k, scene.Request{Kind: scene.Review, ID: rec.Followup, Decision: "recheck", Revision: 2, Key: "recheck-second"})
	m := s.Snapshot().Total
	if m.Issued != 1 || m.Longest != 1 || m.Handoffs != 1 || m.Loops != 1 || m.Resolved != 0 || m.Halted != 1 {
		t.Fatal(m)
	}
}

func TestInventoryOnlyOnCommittedReview(t *testing.T) {
	s, k, r := fixture(t, Defaults(), nil)
	r.Decision = "accepted"
	x := read(t, s, k, r)
	read(t, s, k, r)
	if x.Inventory == nil || x.Inventory.Pending == 0 {
		t.Fatal("test needs pending quantities")
	}
	snap := s.Snapshot()
	if len(snap.Events) != 3 {
		t.Fatal(len(snap.Events))
	}
	a, b := snap.Events[1], snap.Events[2]
	if a.Listed != x.Inventory.Listed || a.Pending != x.Inventory.Pending || !a.AcceptedPending || b.Outcome != "replay" || b.Listed != 0 || b.Pending != 0 || b.AcceptedPending {
		t.Fatal("review projection", a, b)
	}
}
