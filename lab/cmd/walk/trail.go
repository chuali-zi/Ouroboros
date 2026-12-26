package main

import (
	"context"
	"errors"
	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

// Check the receipt branch and the other visitor's original trail through
// independent public reads. Never follow an arbitrary returned URL.
func (t *trial) checkTrail(ctx context.Context, c *harness.Client, source harness.Item, receipt, ref string, full bool) error {
	root := source.ID
	revision := 1
	if receipt != "" {
		root = receipt
		revision = 2
	}
	var last *harness.Document
	for hop := 1; hop <= 64; hop++ {
		x, err := c.Get(ctx, ref)
		if err != nil {
			return err
		}
		d := x.Document
		if d == nil || d.Type != "transfer" || d.Ticket != source.ID || d.Receipt != receipt || d.Asset != source.Asset || d.Batch != source.Batch || d.Hop != hop || d.Before+d.Added != d.After || d.Added < 1 || d.Added > 3 || x.Revision != revision || d.Output == "" || d.Sender == d.Receiver {
			return errors.New("transfer facts changed")
		}
		if last == nil {
			if d.Input != root || d.Prior != "" || d.Next == "" {
				return errors.New("incorrect initial reference")
			}
		} else if last.After != d.Before || last.Receiver != d.Sender || d.Prior != last.ID || d.Input != last.Output || last.Subject != d.Subject {
			return errors.New("discontinuous handover")
		}
		t.expectedDocs++
		if hop == 1 || full {
			p, err := c.Get(ctx, d.Peer)
			if err != nil {
				return err
			}
			if p.Document == nil || p.Document.Type != "verification" || p.Document.Peer != d.ID || p.Revision != revision {
				return errors.New("bad peer")
			}
			peer := *p.Document
			peer.ID, peer.Type, peer.Peer = d.ID, d.Type, d.Peer
			if peer != *d {
				return errors.New("inconsistent peer")
			}
			t.expectedDocs++
		}
		if d.Next == "" || (!full && hop == 2) {
			break
		}
		if hop == 64 {
			return errors.New("unbounded handover")
		}
		ref = d.Next
		last = d
	}
	for i := 0; i < 2; i++ {
		v, e := c.Get(ctx, source.ID)
		if e != nil {
			return e
		}
		if v.Ticket == nil || v.Ticket.Receipt != receipt || v.Revision != revision || v.Ticket.Archive != source.Archive {
			return errors.New("source changed after document read")
		}
	}
	t.expectedChecks++
	return nil
}
