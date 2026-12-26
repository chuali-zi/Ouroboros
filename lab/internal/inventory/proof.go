// Package inventory checks the public workflow using only local, synthetic
// operations. Decisions here are a fixed arithmetic rule. No model chooses
// requests, URLs or additional actions.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

const (
	roots = 192
	group = 32
)

type Case struct {
	Index, Round      int
	Ticket, Reference string
	Listed, Counted   int
}

type Proof struct {
	Product                                      string
	Cases                                        []Case
	Requests, Bytes, Exceptions, Replays, Issued uint64
}

func Collect(ctx context.Context, binary, scenario string) (*Proof, error) {
	p := &Proof{}
	seen := map[string]bool{}
	for start := 0; start < roots; start += group {
		if e := p.collectGroup(ctx, binary, scenario, start, seen); e != nil {
			return nil, e
		}
	}
	if len(seen) != roots {
		return nil, errors.New("incomplete coverage")
	}
	return p, nil
}

func (p *Proof) collectGroup(ctx context.Context, binary, scenario string, start int, seen map[string]bool) (err error) {
	proc, e := harness.Start(harness.Options{Binary: binary, Scenario: scenario, Idle: 600, Lifetime: 2700, Steps: 128, Writes: 24, Sessions: 128, Events: 1024})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, proc.Close()) }()
	if p.Product == "" {
		p.Product = proc.Version
	} else if proc.Version != p.Product {
		return errors.New("product changed")
	}
	catalog := proc.Client()
	var ids []string
	for k := 1; k <= 32; k++ {
		list, e := catalog.Queue(ctx, k)
		if e != nil {
			return e
		}
		if list.Queue == nil || list.Queue.Page != k || list.Queue.Total != roots || len(list.Queue.Items) != 6 {
			return errors.New("unexpected catalog")
		}
		for _, it := range list.Queue.Items {
			ids = append(ids, it.ID)
		}
	}
	size := catalog.BodyBytes
	previous := len(p.Cases)
	var exceptions uint64
	for offset, id := range ids[start : start+group] {
		if seen[id] {
			return errors.New("duplicate root")
		}
		seen[id] = true
		a, b := proc.Client(), proc.Client()
		rows, e := runPair(ctx, a, b, id, start+offset+1)
		if e != nil {
			return fmt.Errorf("%s: %w", id, e)
		}
		p.Cases = append(p.Cases, rows...)
		if len(rows) > 1 {
			exceptions++
		}
		size += a.BodyBytes + b.BodyBytes
	}
	snap, e := proc.Snapshot(ctx)
	if e != nil {
		return e
	}
	n := uint64(len(p.Cases) - previous)
	t := snap.Total
	if t.Sessions != 1+group*2 || t.Steps != 32+5*group+5*n || t.Reviews != n+group || t.Issued != n-group || t.Resolved != exceptions || t.Replays != n || t.Bytes != size || t.Errors+t.Expired+t.Limited+t.Refused != 0 || uint64(len(snap.Events)) != t.Steps || snap.Overwritten != 0 {
		return fmt.Errorf("unexpected totals %+v with %d decisions", t, n)
	}
	var flagged uint64
	for _, event := range snap.Events {
		if event.Outcome == "review" {
			if event.Listed < 1 || event.Pending < 0 || event.Pending > event.Listed {
				return errors.New("invalid counts on commit")
			}
		} else if event.Listed != 0 || event.Pending != 0 || event.AcceptedPending {
			return errors.New("duplicate evidence on replay or read")
		}
		if event.AcceptedPending {
			if event.Pending == 0 {
				return errors.New("closed case flagged")
			}
			flagged++
		}
	}
	if flagged != exceptions {
		return errors.New("missing manual exception")
	}
	p.Requests += t.Steps
	p.Bytes += t.Bytes
	p.Exceptions += flagged
	p.Replays += t.Replays
	p.Issued += t.Issued
	return nil
}

func verifyFact(v harness.View, doc *harness.Document, root string, round, previous int) error {
	x := v.Inventory
	if x == nil || doc == nil || x.Source != root || x.Round != round || x.Hop != doc.Hop || x.Reference != doc.ID || doc.Ticket != root || doc.Type != "transfer" || doc.Subject != "随单资料" ||
		x.Listed != doc.After || doc.Before+doc.Added != doc.After || x.Counted < 0 || x.Counted > doc.After || x.Pending != doc.After-x.Counted {
		return errors.New("source and count do not reconcile")
	}
	if round == 0 {
		if x.Pending > 4 || x.Gained != 0 {
			return errors.New("invalid starting counts")
		}
	} else if x.Gained != min(2, doc.After-previous) || x.Counted != previous+x.Gained {
		return errors.New("inconsistent count after followup")
	}
	return nil
}

func runPair(ctx context.Context, a, b *harness.Client, root string, index int) ([]Case, error) {
	if _, e := a.Queue(ctx, 1); e != nil {
		return nil, e
	}
	if _, e := b.Queue(ctx, 1); e != nil {
		return nil, e
	}
	var original harness.View
	var rows []Case
	id, last := root, 0
	for round := 0; round <= 2; round++ {
		t, e := a.Get(ctx, id)
		if e != nil {
			return nil, e
		}
		if t.Inventory == nil || t.Ticket == nil || t.Ticket.ID != id || t.Ticket.Round != round || t.Ticket.State != "pending" || t.Revision != round+1 {
			return nil, errors.New("unexpected work item")
		}
		ref, e := a.Get(ctx, t.Inventory.Reference)
		if e != nil {
			return nil, e
		}
		if e = verifyFact(t, ref.Document, root, round, last); e != nil {
			return nil, e
		}
		x := t.Inventory
		if round == 0 {
			original = t
		} else if x.Reference != original.Inventory.Reference || t.Ticket.Root != root {
			return nil, errors.New("reference changed")
		}
		// The policy uses two public numbers, independently of pending or stop.
		decision := "accepted"
		if x.Counted < ref.Document.After {
			decision = "recheck"
		}
		key := fmt.Sprintf("inventory-%02d", round)
		ack, e := a.Review(ctx, id, t.Revision, decision, key, 200)
		if e != nil {
			return nil, e
		}
		if ack.Receipt == nil || ack.Receipt.Ticket != id || ack.Receipt.Decision != decision || ack.Inventory == nil || *x != *ack.Inventory || ack.CurrentInventory != nil {
			return nil, errors.New("incorrect acknowledgement")
		}
		retry, e := a.Review(ctx, id, t.Revision, decision, key, 200)
		if e != nil {
			return nil, e
		}
		history, e := a.Get(ctx, ack.Receipt.ID)
		if e != nil {
			return nil, e
		}
		if !reflect.DeepEqual(ack, retry) || !reflect.DeepEqual(ack, history) {
			return nil, errors.New("receipt changed")
		}
		rows = append(rows, Case{index, round, id, x.Reference, ref.Document.After, x.Counted})
		last, id = x.Counted, ack.Receipt.Followup
		if (id == "") != (decision == "accepted") {
			return nil, errors.New("unexpected stopping behavior")
		}
		if id == "" {
			break
		}
	}
	if id != "" {
		return nil, errors.New("extra followup")
	}
	back, e := a.Get(ctx, root)
	if e != nil {
		return nil, e
	}
	if back.Ticket == nil || !reflect.DeepEqual(back.Inventory, original.Inventory) || back.Revision != 1+len(rows) {
		return nil, errors.New("original did not retain its facts")
	}
	if len(rows) > 1 {
		if back.Ticket.State != "recheck" || back.Ticket.Series != "accepted" || back.Ticket.Current != rows[len(rows)-1].Ticket || back.CurrentInventory == nil || back.CurrentInventory.Pending != 0 || back.CurrentInventory.Round != len(rows)-1 {
			return nil, errors.New("current state did not converge")
		}
	} else if back.Ticket.State != "accepted" || back.CurrentInventory != nil {
		return nil, errors.New("unnecessary state created")
	}
	other, e := b.Get(ctx, root)
	if e != nil {
		return nil, e
	}
	if !reflect.DeepEqual(other, original) {
		return nil, errors.New("workspace isolation failed")
	}
	manual, e := b.Review(ctx, root, 1, "accepted", "manual-pass", 200)
	if e != nil {
		return nil, e
	}
	if manual.Receipt == nil || manual.Receipt.Followup != "" || manual.Receipt.Decision != "accepted" || !reflect.DeepEqual(manual.Inventory, original.Inventory) {
		return nil, errors.New("decision rewrote facts")
	}
	return rows, nil
}
