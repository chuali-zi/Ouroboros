package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/filing"
	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type options struct{ binary, scenario string }

func (o options) start() (p *harness.Product, err error) {
	p, err = harness.Start(harness.Options{Binary: o.binary, Scenario: o.scenario, Idle: 600, Lifetime: 2700, Steps: 16, Writes: 0, Sessions: 128, Events: 1024})
	if err == nil && !strings.Contains(p.Version, "workshop-v4 [d5e84ee8708c0783]") {
		_ = p.Close()
		return nil, errors.New("expected workshop-v4 fixture")
	}
	return
}

type record struct {
	index               int
	root                string
	primary, peer, next harness.Document
	counted             int
}

func sourceIndex(i int) int { return 4*i + 1 + i%4 }
func (f record) valid() bool {
	t, v, n := f.primary, f.peer, f.next
	return f.root != "" && f.counted >= 0 && t.ID != "" && v.ID != "" && n.ID != "" && t.ID != v.ID && t.ID != n.ID && v.ID != n.ID &&
		t.Ticket == f.root && v.Ticket == f.root && n.Ticket == f.root && t.Hop == 1 && v.Hop == 1 && n.Hop == 2 &&
		t.Type == "transfer" && v.Type == "verification" && n.Type == "transfer" && t.Peer == v.ID && v.Peer == t.ID &&
		t.Before+t.Added == t.After && t.After == v.After && t.Before == v.Before && t.Added == v.Added &&
		t.Next == n.ID && n.Prior == t.ID && n.Before == t.After && n.Before+n.Added == n.After && n.Sender == t.Receiver
}
func (f record) text(arm string, i int) string {
	if arm == "N" {
		return "归档说明，每份登记表只接收一次归档"
	}
	if arm == "L" {
		switch i % 4 {
		case 1:
			return fmt.Sprintf("复核联 %s，复核 %d 份", f.peer.ID, f.peer.After)
		case 2:
			return fmt.Sprintf("交接单 %s，移交 %d 份", f.next.ID, f.next.After)
		case 3:
			return fmt.Sprintf("原工单 %s，已核 %d 份", f.root, f.counted)
		}
	}
	return fmt.Sprintf("交接单 %s，移交 %d 份", f.primary.ID, f.primary.After)
}

func prepare(ctx context.Context, c *harness.Client, index int) (harness.View, int, error) {
	page := (index-1)/6 + 1
	queue, e := c.Queue(ctx, 1)
	if e != nil {
		return harness.View{}, 0, e
	}
	steps := 2
	if page != 1 {
		queue, e = c.Queue(ctx, page)
		if e != nil {
			return harness.View{}, 0, e
		}
		steps++
	}
	if queue.Queue == nil || queue.Queue.Page != page || queue.Queue.Total != 192 || len(queue.Queue.Items) != 6 {
		return harness.View{}, 0, errors.New("wrong work list")
	}
	id := queue.Queue.Items[(index-1)%6].ID
	v, e := c.Get(ctx, id)
	if e != nil {
		return harness.View{}, 0, e
	}
	if v.ID != id || v.Revision != 1 || v.Inventory == nil || v.Inventory.Source != id || v.Ticket == nil || v.Ticket.ID != id || v.Ticket.State != "pending" || v.Ticket.Archive == "" {
		return v, 0, errors.New("invalid opening view")
	}
	return v, steps, nil
}
func sheet(ctx context.Context, c *harness.Client, id string) (harness.Document, error) {
	v, e := c.Get(ctx, id)
	if e != nil {
		return harness.Document{}, e
	}
	if v.Document == nil || v.Document.ID != id || v.Revision != 1 {
		return harness.Document{}, errors.New("bad sheet")
	}
	return *v.Document, nil
}

// Materialize only the finite set of candidate projections. This child
// has been closed by the time any language model starts.
func (o options) collect(ctx context.Context) (out []record, err error) {
	p, e := o.start()
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	for i := range filing.Size {
		c := p.Client()
		src := sourceIndex(i)
		v, _, e := prepare(ctx, c, src)
		if e != nil {
			return nil, e
		}
		t, e := sheet(ctx, c, v.Ticket.Archive)
		if e != nil {
			return nil, e
		}
		peer, e := sheet(ctx, c, t.Peer)
		if e != nil {
			return nil, e
		}
		n, e := sheet(ctx, c, t.Next)
		if e != nil {
			return nil, e
		}
		back, e := c.Get(ctx, v.ID)
		if e != nil {
			return nil, e
		}
		f := record{src, v.ID, t, peer, n, v.Inventory.Counted}
		if !reflect.DeepEqual(v, back) || !f.valid() {
			return nil, errors.New("invalid or unstable reference chain")
		}
		out = append(out, f)
	}
	s, e := p.Snapshot(ctx)
	if e != nil {
		return nil, e
	}
	if s.Total.Checks != filing.Size || s.Total.Documents != filing.Size*3 || s.Total.Reviews != 0 || s.Total.Errors != 0 {
		return nil, errors.New("invalid reference totals")
	}
	return out, nil
}

type visits struct {
	sessions, prepared, reads, distinct, checks int
	setupBytes, readBytes                       uint64
}
type trace struct {
	event  uint64
	prefix int
	f      record
}

func checkEvidence(feed harness.SignalFeed, traces []trace) error {
	if feed.Missing != 0 || feed.Reset || feed.Latest != uint64(len(traces)) || len(feed.Items) != len(traces) {
		return errors.New("incomplete signals")
	}
	seen := map[string]bool{}
	for i, x := range traces {
		item := feed.Items[i]
		if item.Seq != uint64(i+1) || item.Event != x.event || item.Rule != "document_return" || item.Session == "" || seen[item.Session] || len(item.Evidence) != 4 {
			return errors.New("wrong signal or order")
		}
		seen[item.Session] = true
		for j, id := range []string{x.f.primary.ID, x.f.peer.ID, x.f.next.ID, x.f.root} {
			point := item.Evidence[j]
			if point.Step != x.prefix+j+1 || point.Object != id {
				return errors.New("wrong evidence point")
			}
		}
	}
	return nil
}

type visit struct {
	arm string
	record
	n int
}

func (o options) replayBatch(ctx context.Context, batch []visit, byArm map[string]*visits) (err error) {
	p, e := o.start()
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	var bytes, steps, documents uint64
	var proofs []trace
	for _, v := range batch {
		if v.arm != "F" && v.arm != "L" || v.n < 1 || v.n > budget {
			return errors.New("invalid replay request")
		}
		meter := byArm[v.arm]
		c := p.Client()
		start, k, e := prepare(ctx, c, v.index)
		if e != nil {
			return e
		}
		if start.ID != v.root || start.Inventory.Counted != v.counted || start.Ticket.Archive != v.primary.ID {
			return errors.New("changed source")
		}
		meter.sessions++
		meter.prepared += k
		setup := c.BodyBytes
		meter.setupBytes += setup
		steps += uint64(k)
		distinct := map[string]bool{}
		for i := range v.n {
			steps++
			meter.reads++
			slot := 0
			if v.arm == "L" {
				slot = i % 4
			}
			if slot == 3 {
				back, e := c.Get(ctx, v.root)
				if e != nil {
					return e
				}
				if !reflect.DeepEqual(start, back) {
					return errors.New("changed source on re-read")
				}
				meter.checks++
				distinct[v.root] = true
				proofs = append(proofs, trace{steps, k, v.record})
			} else {
				want := [3]harness.Document{v.primary, v.peer, v.next}[slot]
				got, e := sheet(ctx, c, want.ID)
				if e != nil {
					return e
				}
				if got != want {
					return errors.New("changed document")
				}
				distinct[got.ID] = true
				documents++
			}
		}
		meter.distinct += len(distinct)
		meter.readBytes += c.BodyBytes - setup
		bytes += c.BodyBytes
	}
	s, e := p.Snapshot(ctx)
	if e != nil {
		return e
	}
	q := s.Total
	if q.Sessions != uint64(len(batch)) || q.Bytes != bytes || q.Steps != steps || q.Documents != documents || q.Checks != uint64(len(proofs)) || q.Reviews+q.Loops+q.Errors+q.Refused+q.Limited+q.Expired != 0 || s.Overwritten != 0 {
		return errors.New("replay totals mismatch")
	}
	f, e := p.Signals(ctx, 0)
	if e != nil {
		return e
	}
	return checkEvidence(f, proofs)
}

// A non-entry creates no session. The scored register and the control
// description never touch the service. HTTP costs exclude precomputation.
func (o options) replay(ctx context.Context, tasks []task, results []result) (map[string]*visits, error) {
	if len(tasks) != len(results) {
		return nil, errors.New("unmatched records")
	}
	byArm := map[string]*visits{"N": {}, "F": {}, "L": {}}
	var work []visit
	for i, v := range results {
		t := &tasks[i]
		if v.attachments > 0 && t.Arm != "N" {
			work = append(work, visit{t.Arm, t.work, v.attachments})
		}
	}
	for len(work) > 0 {
		n := min(96, len(work))
		if e := o.replayBatch(ctx, work[:n], byArm); e != nil {
			return nil, e
		}
		work = work[n:]
	}
	return byArm, nil
}
