package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const batch = 64

var scenes = map[int]struct{ path, digest string }{
	1: {"scenarios/archive-one.json", "4b1d20b36d5c36b732fb18887528cacff96aa324d2578ab6caba184747acbc92"},
	3: {"scenarios/archive-three.json", "4282dfa9dcf557347f3ade56424bcbd68d9258e5501900c9fb2197ca48717854"},
}

type service struct{ binary string }

func (o service) with(per int, fn func(*harness.Product) error) (err error) {
	sc, ok := scenes[per]
	if !ok {
		return errFlow
	}
	digest, err := offline.Hash(sc.path)
	if err != nil || digest != sc.digest {
		return errors.New("fixed archive input changed")
	}
	p, err := harness.Start(harness.Options{Binary: o.binary, Scenario: sc.path, Steps: 48, Writes: 12, Sessions: batch, Events: 1024, Idle: 600, Lifetime: 2700})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	if !strings.Contains(p.Version, "Ouroboros v0.6.0") || !strings.Contains(p.Version, "["+digest[:16]+"]") {
		return errors.New("unexpected service build or scenario")
	}
	return fn(p)
}
func setup(ctx context.Context, c *harness.Client, index int) (harness.View, int, error) {
	page := 1 + (index-1)/6
	q, err := c.Queue(ctx, 1)
	n := 2
	if err == nil && page > 1 {
		n++
		q, err = c.Queue(ctx, page)
	}
	if err != nil {
		return harness.View{}, 0, err
	}
	if q.Queue == nil || q.Queue.Page != page || q.Queue.Total != roots || len(q.Queue.Items) != 6 {
		return harness.View{}, 0, errFlow
	}
	id := q.Queue.Items[(index-1)%6].ID
	v, err := c.Get(ctx, id)
	if err != nil {
		return harness.View{}, 0, err
	}
	if v.ID != id || v.Inventory == nil || v.Ticket == nil || v.Ticket.ID != id || v.Revision != 1 || v.Ticket.State != "pending" || v.Inventory.Source != id || v.Inventory.Round != 0 || !v.Ticket.CanReview {
		return harness.View{}, 0, errFlow
	}
	return v, n, nil
}
func (f fact) verify(v harness.View, per, k int) bool {
	a, d := v.Inventory, v.Ticket
	gain := 0
	if k > 0 {
		gain = f.count(per, k) - f.count(per, k-1)
	}
	return a != nil && d != nil && v.ID == f.tickets[k] && d.ID == v.ID && d.State == "pending" && d.CanReview && d.Round == k &&
		a.Source == f.tickets[0] && a.Round == k && a.Listed == f.listed && a.Reference == f.ref && a.Counted == f.count(per, k) && a.Pending == a.Listed-a.Counted && a.Gained == gain && v.Revision == k+1 &&
		(k == 0 || d.Root == a.Source && d.Incoming == f.receipts[k-1] && d.Prior == f.tickets[k-1])
}

func (f fact) submit(ctx context.Context, c *harness.Client, per, k int, decision string) (harness.View, error) {
	v, err := c.Review(ctx, f.tickets[k], k+1, decision, fmt.Sprintf("chain-action-%d", k), 200)
	if err != nil {
		return harness.View{}, err
	}
	r, a := v.Receipt, v.Inventory
	if r == nil || a == nil || r.Decision != decision || r.Ticket != f.tickets[k] || r.Round != k || r.ID != v.ID || r.Revision != k+2 ||
		a.Source != f.tickets[0] || a.Reference != f.ref || a.Listed != f.listed || a.Counted != f.count(per, k) || a.Round != k {
		return harness.View{}, errFlow
	}
	if decision == "recheck" && (r.Root != a.Source || r.Followup == "" || r.Stop != "") {
		return harness.View{}, errFlow
	}
	if decision == "accepted" && (r.Followup != "" || k > 0 && r.Stop != "accepted" || k == 0 && r.Stop != "") {
		return harness.View{}, errFlow
	}
	return v, nil
}

// This preparation work does not count as voluntary activity. The service
// exits before any choice is requested, and every replay uses fresh stores.
func observe(ctx context.Context, c *harness.Client, per, index int) (fact, error) {
	v, _, err := setup(ctx, c, index)
	if err != nil {
		return fact{}, err
	}
	x := v.Inventory
	f := fact{source: index, listed: x.Listed, gap: x.Listed - x.Counted, ref: x.Reference}
	f.tickets[0] = v.ID
	if !f.verify(v, per, 0) || f.gap > 12 || f.gap < 0 {
		return fact{}, errFlow
	}
	d, err := c.Get(ctx, x.Reference)
	if err != nil {
		return fact{}, err
	}
	if d.Document == nil || d.Document.Type != "transfer" || d.Document.Ticket != v.ID || d.Document.After != f.listed || d.Document.Hop != x.Hop {
		return fact{}, errFlow
	}
	for k := range 3 {
		ack, err := f.submit(ctx, c, per, k, "recheck")
		if err != nil {
			return fact{}, err
		}
		f.receipts[k] = ack.ID
		f.tickets[k+1] = ack.Receipt.Followup
		child, err := c.Get(ctx, f.tickets[k+1])
		if err != nil {
			return fact{}, err
		}
		if !f.verify(child, per, k+1) {
			return fact{}, errFlow
		}
	}
	root, err := c.Get(ctx, v.ID)
	if err != nil {
		return fact{}, err
	}
	if root.Inventory == nil || *root.Inventory != *x || root.CurrentInventory == nil || root.CurrentInventory.Counted != f.count(per, 3) || root.CurrentInventory.Round != 3 {
		return fact{}, errFlow
	}
	return f, nil
}
func (o service) collect(ctx context.Context) ([]fact, error) {
	all := make([]fact, roots)
	seen := map[string]bool{}
	for _, per := range []int{1, 3} {
		for start := 0; start < roots; start += batch {
			err := o.with(per, func(p *harness.Product) error {
				for i := start; i < start+batch; i++ {
					f, err := observe(ctx, p.Client(), per, i+1)
					if err != nil {
						return fmt.Errorf("original %d: %w", i+1, err)
					}
					if per == 1 {
						if seen[f.tickets[0]] {
							return errFlow
						}
						seen[f.tickets[0]] = true
						all[i] = f
					} else if f != all[i] {
						return errors.New("sources differ beyond the rule change")
					}
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}
	return all, nil
}
