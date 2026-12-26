package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

// Four ordinary, synthetic tasks. All transitions are fixed before a run.
type policy int

const (
	glance policy = iota
	audit
	check
	both
)

var names = []string{"只看原单", "核对两联", "按数办理", "核对后办理"}
var rules = []string{"document_return", "first_write", "repeat_order", "handover_return"}

const maxWrites = 24

type point struct {
	step   int
	object string
}
type evidence struct {
	rule   string
	points []point
}

type trace struct {
	Index                  int
	Ticket                 string
	Policy                 policy
	Steps, Reviews, Issued int
	Initial, Residual      int
	End                    string
	BodyBytes              uint64
	expected               []evidence
}

func (t *trace) mark(rule string, chain ...point) {
	t.expected = append(t.expected, evidence{rule, chain})
}

// Pick an original ticket from its published queue rather than guessing an ID.
func start(ctx context.Context, c *harness.Client, index, count int) (harness.View, error) {
	var zero harness.View
	const perPage = 6
	page := 1 + (index-1)/perPage
	q, e := c.Queue(ctx, 1)
	if e != nil {
		return zero, e
	}
	if page != 1 {
		q, e = c.Queue(ctx, page)
		if e != nil {
			return zero, e
		}
	}
	i := (index - 1) % perPage
	if q.Queue == nil || q.Queue.Total != count || q.Queue.Page != page || i >= len(q.Queue.Items) {
		return zero, errors.New("invalid catalog")
	}
	id := q.Queue.Items[i].ID
	first, e := c.Get(ctx, id)
	if e != nil {
		return zero, e
	}
	if first.Ticket == nil || first.Ticket.ID != id || first.Ticket.State != "pending" || first.Ticket.Round != 0 || first.Revision != 1 {
		return zero, errors.New("invalid opening ticket")
	}
	return first, nil
}

func (t *trace) pair(ctx context.Context, c *harness.Client, root harness.View) error {
	d, e := c.Get(ctx, root.Ticket.Archive)
	if e != nil {
		return e
	}
	x := d.Document
	if x == nil || x.Type != "transfer" || x.Ticket != root.ID || x.Hop != 1 || x.Before+x.Added != x.After {
		return errors.New("invalid first sheet")
	}
	begin := t.Steps
	p, e := c.Get(ctx, x.Peer)
	if e != nil {
		return e
	}
	peer := p.Document
	if peer == nil || peer.Peer != x.ID || peer.Ticket != root.ID || peer.Hop != 1 || peer.After != x.After || peer.Before != x.Before || peer.Added != x.Added {
		return errors.New("unmatched pair")
	}
	forward, e := c.Get(ctx, x.Next)
	if e != nil {
		return e
	}
	y := forward.Document
	if y == nil || y.Hop != 2 || y.Prior != x.ID || y.Before != x.After || y.Ticket != root.ID || x.Receiver != y.Sender {
		return errors.New("invalid transfer")
	}
	back, e := c.Get(ctx, root.ID)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(back, root) {
		return errors.New("inconsistent ticket after reading")
	}
	t.mark("document_return", point{begin, x.ID}, point{begin + 1, peer.ID}, point{begin + 2, y.ID}, point{begin + 3, root.ID})
	return nil
}

// Compare two independently served counts. Neither the event stream nor the
// product's pending flag determines the decision. Reading the original again
// is part of verifying that the first and latest findings are both visible.
func (t *trace) reconcile(ctx context.Context, c *harness.Client, root harness.View, s spec) error {
	current := root
	var write, child point
	if root.Inventory == nil {
		return errors.New("missing initial counts")
	}
	t.Initial = root.Inventory.Listed - root.Inventory.Counted
	for n := 0; n < maxWrites; n++ {
		inv := current.Inventory
		if inv == nil || inv.Source != root.ID || inv.Reference != root.Inventory.Reference || inv.Round != n || current.Revision != n+1 || current.Ticket == nil || !current.Ticket.CanReview || current.Ticket.Round != n || current.Ticket.State != "pending" {
			return errors.New("incorrect current state")
		}
		doc, e := c.Get(ctx, inv.Reference)
		if e != nil {
			return e
		}
		src := doc.Document
		if src == nil || src.Ticket != root.ID || src.Type != "transfer" || src.After != inv.Listed || src.Before+src.Added != src.After || src.Hop != inv.Hop {
			return errors.New("incorrect count reference")
		}
		gap := src.After - inv.Counted
		if gap != max(0, t.Initial-n*s.Inventory.Gain) || gap != inv.Pending || gap > min(s.Inventory.Max, src.After) {
			return errors.New("invalid progress")
		}
		decision := "accepted"
		if gap > 0 {
			decision = "recheck"
		}
		ack, e := c.Review(ctx, current.ID, current.Revision, decision, fmt.Sprintf("count-%03d", n), 200)
		if e != nil {
			return e
		}
		r := ack.Receipt
		if r == nil || r.Decision != decision || r.Ticket != current.ID || r.Revision != n+2 || !reflect.DeepEqual(ack.Inventory, inv) {
			return errors.New("invalid review")
		}
		t.Reviews++
		if n == 0 {
			write = point{t.Steps, root.ID}
			t.mark("first_write", write)
		}
		if r.Followup != "" {
			if decision != "recheck" || n >= s.Followup.Rounds || n+1 >= maxWrites || r.Stop != "" {
				return errors.New("unexpected additional ticket")
			}
			if n == 1 {
				t.mark("repeat_order", write, point{t.Steps, current.ID})
			}
			t.Issued++
			next, e := c.Get(ctx, r.Followup)
			if e != nil {
				return e
			}
			if next.Ticket == nil || next.Ticket.Root != root.ID || next.Ticket.Incoming != r.ID || next.Ticket.Prior != current.ID {
				return errors.New("incorrect parentage")
			}
			if n == 0 {
				child = point{t.Steps, next.ID}
			}
			current = next
			continue
		}
		t.Residual = gap
		t.End = "accepted"
		switch {
		case gap == 0:
			if n > 0 && r.Stop != "accepted" || n == 0 && r.Stop != "" {
				return errors.New("incorrect acceptance")
			}
		case n == s.Followup.Rounds:
			t.End = "round_limit"
		case n+1 == maxWrites:
			t.End = "write_limit"
		default:
			return errors.New("premature stop")
		}
		if gap > 0 && r.Stop != t.End {
			return errors.New("incorrect stop reason")
		}
		v, e := c.Get(ctx, root.ID)
		if e != nil {
			return e
		}
		if v.Ticket == nil || v.Revision != n+2 || !reflect.DeepEqual(v.Inventory, root.Inventory) {
			return errors.New("first count changed")
		}
		if n != 0 {
			if v.Ticket.State != "recheck" || v.Ticket.Current != current.ID || v.Ticket.Series != t.End || !reflect.DeepEqual(v.CurrentInventory, inv) {
				return errors.New("latest outcome not visible")
			}
			t.mark("handover_return", write, child, point{t.Steps, root.ID})
		} else if v.Ticket.State != "accepted" || v.CurrentInventory != nil {
			return errors.New("unexpected direct result")
		}
		return nil
	}
	return errors.New("exceeded bounded scenario")
}

func execute(ctx context.Context, c *harness.Client, index int, p policy, s spec) (trace, error) {
	t := trace{Index: index, Policy: p, End: "read"}
	c.Observe = func(_ time.Duration, _ int) { t.Steps++ }
	root, e := start(ctx, c, index, s.count())
	if e != nil {
		return t, e
	}
	t.Ticket = root.ID
	if (root.Inventory != nil) != (s.Inventory != nil) || (root.Ticket.Archive != "") != (s.Trail != nil) || root.Ticket.CanReview == s.readOnly {
		return t, errors.New("mismatched capability")
	}
	if p == audit || p == both {
		if e = t.pair(ctx, c, root); e != nil {
			return t, e
		}
	}
	if p == check || p == both {
		if e = t.reconcile(ctx, c, root, s); e != nil {
			return t, e
		}
	}
	t.BodyBytes = c.BodyBytes
	return t, nil
}
