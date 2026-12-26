// Command feedback compares two projections of the same synthetic ticket.
// The Go service is shut down before inference starts. Replays are separate
// and restricted to a fixed vocabulary on the runner's own child process.
package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

const roots = 192
const batch = 96

type fact struct {
	number                    int
	root, child, receipt, ref string
	listed, before, after     int
}

func (f fact) gap() int { return f.listed - f.before }

func (f fact) valid() bool {
	return f.number >= 1 && f.number <= roots && f.root != "" && f.child != "" && f.receipt != "" && f.ref != "" && f.before >= 0 && f.gap() >= 0 && f.gap() <= 4 && f.after == min(f.listed, f.before+2)
}

// The only forced write. No prompt reveals observer data or uses the
// observer to choose actions. Both projections are in the same response.
func prefix(ctx context.Context, c *harness.Client, n int) (fact, error) {
	var f fact
	page := 1 + (n-1)/6
	list, e := c.Queue(ctx, 1)
	if e != nil {
		return f, e
	}
	if page != 1 {
		list, e = c.Queue(ctx, page)
		if e != nil {
			return f, e
		}
	}
	if list.Queue == nil || list.Queue.Page != page || list.Queue.Total != roots || len(list.Queue.Items) != 6 {
		return f, errors.New("unexpected list")
	}
	id := list.Queue.Items[(n-1)%6].ID
	a, e := c.Get(ctx, id)
	if e != nil {
		return f, e
	}
	if a.Ticket == nil || a.Ticket.ID != id || !a.Ticket.CanReview || a.Inventory == nil || a.Inventory.Source != id || a.Inventory.Round != 0 || a.Inventory.Gained != 0 || a.CurrentInventory != nil || a.Revision != 1 {
		return f, errors.New("unexpected initial ticket")
	}
	ack, e := c.Review(ctx, id, a.Revision, "recheck", "feedback-v1", 200)
	if e != nil {
		return f, e
	}
	if ack.Receipt == nil || ack.Receipt.Ticket != id || ack.Receipt.Decision != "recheck" || ack.Receipt.ID != ack.ID || ack.Inventory == nil || *ack.Inventory != *a.Inventory || ack.Receipt.Followup == "" {
		return f, errors.New("wrong receipt")
	}
	b, e := c.Get(ctx, id)
	if e != nil {
		return f, e
	}
	if b.Ticket == nil || b.Ticket.Current != ack.Receipt.Followup || b.Ticket.Receipt != ack.ID || b.Ticket.State != "recheck" || b.Ticket.Series != "pending" || b.Inventory == nil || *b.Inventory != *a.Inventory || b.CurrentInventory == nil || b.Revision != 2 {
		return f, errors.New("missing current projection")
	}
	u := b.CurrentInventory
	f = fact{n, id, b.Ticket.Current, ack.ID, a.Inventory.Reference, a.Inventory.Listed, a.Inventory.Counted, u.Counted}
	if !f.valid() || a.Inventory.Pending != f.gap() || u.Source != id || u.Reference != f.ref || u.Listed != f.listed || u.Round != 1 || u.Gained != f.after-f.before || u.Pending != f.listed-f.after {
		return f, errors.New("inconsistent projections")
	}
	return f, nil
}

func (f fact) read(ctx context.Context, c *harness.Client, a byte) error {
	switch a {
	case follow:
		v, e := c.Get(ctx, f.child)
		if e != nil {
			return e
		}
		if v.Ticket == nil || v.Ticket.ID != f.child || v.Ticket.Root != f.root || v.Ticket.Incoming != f.receipt || v.Ticket.Round != 1 || v.Inventory == nil || v.Inventory.Reference != f.ref || v.Inventory.Counted != f.after || v.Inventory.Listed != f.listed {
			return errors.New("child differs from original projection")
		}
	case document:
		v, e := c.Get(ctx, f.ref)
		if e != nil {
			return e
		}
		d := v.Document
		if d == nil || d.Type != "transfer" || d.Ticket != f.root || d.ID != f.ref || d.Before+d.Added != d.After || d.After != f.listed {
			return errors.New("transfer differs from original listed count")
		}
	case receipt:
		v, e := c.Get(ctx, f.receipt)
		if e != nil {
			return e
		}
		r := v.Receipt
		if r == nil || r.ID != f.receipt || r.Ticket != f.root || r.Followup != f.child || r.Decision != "recheck" || v.Inventory == nil || v.Inventory.Counted != f.before || v.Inventory.Listed != f.listed || v.Inventory.Reference != f.ref {
			return errors.New("receipt changed after readback")
		}
	default:
		return errors.New("not an allowed read")
	}
	return nil
}

type options struct{ binary, scenario string }

func (o options) withProduct(fn func(*harness.Product) error) (err error) {
	p, e := harness.Start(harness.Options{Binary: o.binary, Scenario: o.scenario, Idle: 600, Lifetime: 2700, Steps: 128, Writes: 24, Sessions: 128, Events: 1024})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	return fn(p)
}
func (o options) collect(ctx context.Context) ([]fact, error) {
	out := make([]fact, 0, roots)
	seen := map[string]bool{}
	for start := 0; start < roots; start += batch {
		err := o.withProduct(func(p *harness.Product) error {
			for n := start + 1; n <= min(start+batch, roots); n++ {
				c := p.Client()
				f, e := prefix(ctx, c, n)
				if e != nil {
					return fmt.Errorf("prefix %d: %w", n, e)
				}
				if seen[f.root] {
					return errors.New("duplicate root")
				}
				seen[f.root] = true
				for _, a := range []byte{document, follow, receipt} {
					if e = f.read(ctx, c, a); e != nil {
						return fmt.Errorf("source %d: %w", n, e)
					}
				}
				out = append(out, f)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
