package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

// A complete cycle of thirteen cases includes one voluntary stop at each
// possible depth (1..12) and one hard stop. The other visitor sees none of it.
func (t *trial) checkSeries(ctx context.Context, a, b *harness.Client, root harness.Receipt, revision, issued int) error {
	const maxRounds = 12
	rounds := t.rep.Pairs % (maxRounds + 1)
	stop := "accepted"
	if rounds == 0 {
		rounds = maxRounds
		stop = "round_limit"
	}
	t.expectedLongest = max(t.expectedLongest, uint64(rounds))
	if x, e := b.Followups(ctx, 1, 404); e != nil || x.Error != "unknown" {
		return errors.New("other session has followup list")
	}
	t.expectedMissing++
	if x, e := b.Expect(ctx, root.Followup, 404); e != nil || x.Error != "unknown" {
		return errors.New("other session has first followup")
	}
	t.expectedMissing++
	previous := root
	for n := 1; n <= rounds; n++ {
		cur, e := a.Get(ctx, previous.Followup)
		if e != nil {
			return e
		}
		x := cur.Ticket
		if x == nil || x.Root != root.Ticket || x.Batch != root.Batch || x.Round != n || x.Prior != previous.Ticket || x.Incoming != previous.ID || x.Handover == nil || *x.Handover != previous || !x.CanReview || cur.Revision != revision || x.State != "pending" {
			return errors.New("invalid generated followup")
		}
		back, e := a.Get(ctx, previous.ID)
		if e != nil {
			return e
		}
		if back.Receipt == nil || *back.Receipt != previous {
			return errors.New("previous receipt changed")
		}
		if n > 1 || root.Next == "" {
			t.expectedLoops++
		}
		action := "recheck"
		if n == rounds && stop == "accepted" {
			action = "accepted"
		}
		key := fmt.Sprintf("chain-%04d-%d", t.rep.Pairs, n)
		outcome, e := a.Review(ctx, x.ID, revision, action, key, 200)
		if e != nil {
			return e
		}
		replay, e := a.Review(ctx, x.ID, revision, action, key, 200)
		if e != nil {
			return e
		}
		revision++
		d := outcome.Receipt
		if d == nil || replay.Receipt == nil || *d != *replay.Receipt || d.Revision != revision || d.Root != root.Ticket || d.Ticket != x.ID || d.Round != n || d.Decision != action {
			return errors.New("wrong followup receipt or retry")
		}
		t.expectedWrites++
		if n == rounds {
			if d.Followup != "" || d.Stop != stop {
				return errors.New("missing termination")
			}
			if d.Stop == "accepted" {
				t.expectedResolved++
			} else {
				t.expectedHalted++
			}
		} else {
			if d.Followup == "" || d.Stop != "" {
				return errors.New("early termination")
			}
			issued++
			t.expectedIssued++
		}
		previous = *d
	}
	if x, e := b.Expect(ctx, previous.ID, 404); e != nil || x.Error != "unknown" {
		return errors.New("foreign receipt visible")
	}
	t.expectedMissing++
	source, e := a.Get(ctx, root.Ticket)
	if e != nil {
		return e
	}
	if source.Ticket == nil || source.Ticket.State != "recheck" || source.Ticket.Series != stop || source.Ticket.Current != previous.Ticket || source.Ticket.Followup != root.Followup {
		return errors.New("incorrect feedback")
	}
	batch, e := a.Get(ctx, root.Batch)
	if e != nil {
		return e
	}
	if batch.Batch == nil {
		return errors.New("bad batch")
	}
	found := false
	for _, x := range batch.Batch.Items {
		if x.ID == root.Ticket && x.Current == previous.Ticket && x.Series == stop {
			found = true
		}
	}
	if !found {
		return errors.New("inconsistent batch feedback")
	}
	seen := map[string]bool{}
	count := 0
	for page := 1; page <= (issued+5)/6; page++ {
		v, e := a.Followups(ctx, page, 200)
		if e != nil {
			return e
		}
		if v.Queue == nil || v.Queue.Total != issued || v.Queue.Pages != (issued+5)/6 || v.Queue.Page != page || v.Revision != revision {
			return errors.New("wrong followup pagination")
		}
		for _, x := range v.Queue.Items {
			if seen[x.ID] {
				return errors.New("duplicate followup in pagination")
			}
			seen[x.ID] = true
			if x.Root == root.Ticket {
				count++
				if x.Round != count {
					return errors.New("history not in issue order")
				}
			}
		}
	}
	if len(seen) != issued || count != rounds || !seen[previous.Ticket] {
		return errors.New("incomplete followup history")
	}
	return nil
}
