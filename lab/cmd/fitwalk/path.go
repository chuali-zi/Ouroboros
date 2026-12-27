package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type measures struct {
	Profile        string `json:"profile"`
	Roots          int    `json:"roots"`
	Imports        int    `json:"imports"`
	Pairs          int    `json:"pairs"`
	StartedPending int    `json:"started_pending"`
	Reconciled     int    `json:"reconciled"`
	Steps          uint64 `json:"steps"`
	Bytes          uint64 `json:"success_bytes"`
	Issued         uint64 `json:"issued"`
	Reviews        uint64 `json:"reviews"`
	Replayed       uint64 `json:"replayed"`
	Hidden         uint64 `json:"expected_404"`
	Released       uint64 `json:"released"`
	Active         int    `json:"active"`
}

type instance struct {
	partition bool
	p         *harness.Product
	spec      fixture
	source    []byte
	m         measures
}

func (s *instance) first(ctx context.Context, c *harness.Client, i int) (harness.View, error) {
	list, e := c.Queue(ctx, 1)
	if e != nil {
		return list, e
	}
	if i >= 6 {
		list, e = c.Queue(ctx, i/6+1)
	}
	if e != nil || list.Queue == nil || list.Queue.Total != s.spec.roots || i%6 >= len(list.Queue.Items) {
		return list, errors.New("queue mismatch")
	}
	item := list.Queue.Items[i%6]
	if item.Stage != s.spec.steps[(i/2)%len(s.spec.steps)] || !strings.HasPrefix(item.Asset, s.spec.asset) || item.State != "pending" {
		return list, errors.New("object or stage mismatch")
	}
	return c.Get(ctx, item.ID)
}

func (s *instance) pair(ctx context.Context) error {
	m := &s.m
	pos := m.Pairs % s.spec.roots
	a, b := s.p.Client(), s.p.Client()
	count := func(_ time.Duration, _ int) { m.Steps++ }
	a.Observe = count
	b.Observe = count
	x, e := s.first(ctx, a, pos)
	if e != nil {
		return e
	}
	y, e := s.first(ctx, b, pos)
	if e != nil {
		return e
	}
	if x.Ticket == nil || y.Ticket == nil || x.Inventory == nil || y.Inventory == nil || *x.Inventory != *y.Inventory || x.ID != y.ID || x.ID != x.Inventory.Source || x.Inventory.Round != 0 || x.Revision != 1 || y.Revision != 1 {
		return errors.New("different initial work orders")
	}
	root := x.ID
	first := *x.Inventory
	needed := (first.Pending + s.spec.per - 1) / s.spec.per
	if needed < 0 || needed > s.spec.rounds {
		return errors.New("bad initial gap")
	}
	if first.Pending > 0 {
		m.StartedPending++
	}
	var original harness.Receipt
	for n := 0; n <= needed; n++ {
		inv := x.Inventory
		pending := max(0, first.Pending-n*s.spec.per)
		if x.Ticket == nil || inv == nil || inv.Source != root || inv.Round != n || inv.Pending != pending || inv.Listed != first.Listed || inv.Counted != inv.Listed-pending || inv.Reference != first.Reference || x.Revision != n+1 || !x.Ticket.CanReview {
			return errors.New("unexpected progress")
		}
		doc, e := a.Get(ctx, inv.Reference)
		if e != nil {
			return e
		}
		d := doc.Document
		if d == nil || d.After != inv.Listed || d.After != d.Before+d.Added || d.Ticket != root || d.Asset != x.Ticket.Asset {
			return errors.New("attachment document mismatch")
		}
		decision := "recheck"
		if pending == 0 {
			decision = "accepted"
		}
		key := fmt.Sprintf("test-move-%02d", n)
		post, e := a.Review(ctx, x.ID, x.Revision, decision, key, 200)
		if e != nil {
			return e
		}
		retry, e := a.Review(ctx, x.ID, x.Revision, decision, key, 200)
		if e != nil {
			return e
		}
		r := post.Receipt
		series, stop := root, "accepted"
		if needed == 0 {
			series, stop = "", ""
		}
		if r == nil || retry.Receipt == nil || *retry.Receipt != *r || r.Root != series || r.Ticket != x.ID || r.Decision != decision || r.Round != n {
			return errors.New("bad receipt or retry")
		}
		if n == 0 {
			original = *r
		}
		m.Reviews++
		m.Replayed++
		other, e := b.Expect(ctx, r.ID, 404)
		if e != nil || other.Error != "unknown" {
			return errors.New("unexpected inter-session receipt access")
		}
		m.Hidden++
		if pending == 0 {
			if r.Stop != stop || r.Followup != "" {
				return errors.New("expected closure")
			}
			break
		}
		if r.Followup == "" || r.Stop != "" {
			return errors.New("missing followup")
		}
		other, e = b.Expect(ctx, r.Followup, 404)
		if e != nil || other.Error != "unknown" {
			return errors.New("unexpected inter-session ticket access")
		}
		m.Hidden++
		x, e = a.Get(ctx, r.Followup)
		if e != nil {
			return e
		}
		if x.Ticket == nil || x.Ticket.Prior != r.Ticket || x.Ticket.Incoming != r.ID || x.Inventory == nil || x.Inventory.Gained != min(s.spec.per, pending) {
			return errors.New("invalid handover")
		}
		m.Issued++
	}
	after, e := a.Get(ctx, root)
	if e != nil {
		return e
	}
	if after.Ticket == nil || (needed > 0 && after.Ticket.Series != "accepted") || (needed == 0 && (after.Ticket.State != "accepted" || after.Ticket.Series != "" || after.CurrentInventory != nil)) || after.Inventory == nil || *after.Inventory != first || needed > 0 && (after.CurrentInventory == nil || after.CurrentInventory.Pending != 0) {
		return errors.New("missing readback")
	}
	old, e := a.Get(ctx, original.ID)
	if e != nil || old.Receipt == nil || *old.Receipt != original {
		return errors.New("first receipt changed")
	}
	clean, e := b.Get(ctx, root)
	if e != nil || clean.Inventory == nil || *clean.Inventory != first || clean.Revision != 1 || clean.Ticket == nil || clean.Ticket.State != "pending" || clean.CurrentInventory != nil {
		return errors.New("other visitor changed")
	}
	m.Bytes += a.BodyBytes + b.BodyBytes
	m.Reconciled += first.Pending
	m.Pairs++
	m.Roots = min(m.Pairs, s.spec.roots)
	return nil
}

func (s *instance) verify(ctx context.Context) error {
	x, e := s.p.Snapshot(ctx)
	if e != nil {
		return e
	}
	t, m := x.Total, &s.m
	m.Active, m.Released = len(x.Active), t.Expired
	if t.Sessions != uint64(2*m.Pairs) || t.Expired+uint64(m.Active) != t.Sessions || t.Steps != m.Steps || t.Errors != m.Hidden || t.Issued != m.Issued || t.Reviews != m.Reviews || t.Replays != m.Replayed || t.Bytes != m.Bytes || t.Limited+t.Refused != 0 {
		return fmt.Errorf("service counters differ at pair %d", m.Pairs)
	}
	return nil
}
