// Command rounds checks the body size and local elapsed time of a fixed
// sequence of synthetic decisions. It has no URL or model input.
package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	scenario     = "scenarios/archive-deep.json"
	scenarioHash = "0e17f2857ced15ea981970143e41ad016c9214f466f7ce4a682f865c7863e16c"
	root         = "W-760001"
	receipt      = "R-410001"
	ref          = "D-0001I33T"
	listed       = 69
	depth        = 64
	runs         = 128
	block        = 32
)

var errState = errors.New("inconsistent scenario, history or accounting")

type plan struct {
	stop                  string
	steps, writes, rounds int
}

var plans = []plan{
	{"write_limit", 128, 24, 23},
	{"accepted", 256, 65, 64},
	{"round_limit", 256, 65, 64},
}

// Setup: queue, hidden ticket, original and two transfer sheets.
// Teardown: decision, original, old receipt, old-key replay and all list pages.
func (p plan) requests() int { return 5 + 3*p.rounds + 4 + (p.rounds+5)/6 }

func ticket(k int) string {
	if k == 0 {
		return root
	}
	return fmt.Sprintf("F-0001%02d", k)
}
func slip(k int) string {
	if k == 0 {
		return receipt
	}
	return fmt.Sprintf("C-0001%02d", k)
}
func inventory(v *harness.Inventory, k int) bool {
	if k < 0 || k > depth {
		return false
	}
	want := harness.Inventory{Source: root, Reference: ref, Hop: 33, Round: k, Listed: listed, Counted: listed - depth + k, Pending: depth - k, Gained: min(k, 1)}
	return v != nil && *v == want
}

func setup(ctx context.Context, c *harness.Client) error {
	first, e := c.Queue(ctx, 1)
	if e != nil {
		return e
	}
	if first.Queue == nil || first.Queue.Total != 192 || first.Queue.Items[0].ID != root || first.Revision != 1 {
		return errState
	}
	if hidden, e := c.Expect(ctx, ticket(1), 404); e != nil || hidden.Error != "unknown" {
		return errState
	}
	initial, e := c.Get(ctx, root)
	if e != nil {
		return e
	}
	if !inventory(initial.Inventory, 0) || initial.CurrentInventory != nil || initial.Ticket == nil || !initial.Ticket.CanReview || initial.Revision != 1 || initial.Ticket.Current != "" {
		return errState
	}
	doc, e := c.Get(ctx, ref)
	if e != nil {
		return e
	}
	if doc.Document.Ticket != root || doc.Document.Hop != 33 || doc.Document.After != listed || doc.Document.Peer != "D-0001I33V" {
		return errState
	}
	peer, e := c.Get(ctx, doc.Document.Peer)
	if e != nil {
		return e
	}
	if peer.Document.Peer != ref || peer.Document.After != listed || peer.Document.Before != doc.Document.Before || peer.Document.Added != doc.Document.Added {
		return errState
	}
	return nil
}

func confirm(ctx context.Context, c *harness.Client, k int, state string, revision int) error {
	v, e := c.Get(ctx, root)
	if e != nil {
		return e
	}
	t := v.Ticket
	if v.Revision != revision || !inventory(v.Inventory, 0) || !inventory(v.CurrentInventory, k) || t.State != "recheck" || t.Receipt != receipt || t.Series != state || t.Current != ticket(k) || t.Followup != ticket(1) {
		return errState
	}
	return nil
}
func post(ctx context.Context, c *harness.Client, k int, stop string) (harness.View, error) {
	action := "recheck"
	if stop == "accepted" {
		action = "accepted"
	}
	v, e := c.Review(ctx, ticket(k), k+1, action, fmt.Sprintf("audit-key-%03d", k), 200)
	if e != nil {
		return v, e
	}
	r := v.Receipt
	next := ""
	if stop == "" {
		next = ticket(k + 1)
	}
	if r.Root != root || r.ID != slip(k) || r.Decision != action || r.Stop != stop || r.Followup != next || r.Ticket != ticket(k) || r.Round != k || v.Revision != k+2 || r.Revision != v.Revision || !inventory(v.Inventory, k) {
		return v, errState
	}
	return v, nil
}

func history(ctx context.Context, c *harness.Client, p plan, first harness.View) error {
	k := p.rounds
	if _, e := post(ctx, c, k, p.stop); e != nil {
		return e
	}
	if e := confirm(ctx, c, k, p.stop, k+2); e != nil {
		return e
	}
	back, e := c.Get(ctx, receipt)
	if e != nil {
		return e
	}
	again, e := post(ctx, c, 0, "")
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(back, first) || !reflect.DeepEqual(again, first) {
		return errState
	}
	pages := (k + 5) / 6
	for i := 1; i <= pages; i++ {
		list, e := c.Followups(ctx, i, 200)
		if e != nil {
			return e
		}
		q := list.Queue
		if q == nil || q.Page != i || q.Total != k || q.Pages != pages || len(q.Items) != min(6, k-(i-1)*6) || list.Revision != k+2 {
			return errState
		}
		for j, y := range q.Items {
			n := 6*(i-1) + j + 1
			next, state := "", "recheck"
			if n < k {
				next = ticket(n + 1)
			} else if p.stop == "accepted" {
				state = "accepted"
			}
			if y.ID != ticket(n) || y.Root != root || y.Round != n || y.State != state || y.Incoming != slip(n-1) || y.Receipt != slip(n) || y.Followup != next {
				return errState
			}
		}
	}
	return nil
}

// Each sample is one triplet: elapsed nanoseconds, then body bytes, for
// the write, the direct opening and the original read, in that order.
type sample [6]int64
type path struct {
	Stop         string
	Index        int
	Steps        int
	SuccessBytes uint64
	Cycles       []sample
}

func visit(ctx context.Context, c *harness.Client, p plan, index int) (path, error) {
	r := path{Stop: p.stop, Index: index}
	var all [][2]int64
	c.Observe = func(d time.Duration, b int) { all = append(all, [2]int64{int64(d), int64(b)}) }
	if e := setup(ctx, c); e != nil {
		return r, fmt.Errorf("setup: %w", e)
	}
	var first harness.View
	for k := 1; k <= p.rounds; k++ {
		start := len(all)
		v, e := post(ctx, c, k-1, "")
		if e != nil {
			return r, fmt.Errorf("dispatch %d: %w", k, e)
		}
		if k == 1 {
			first = v
		}
		cur, e := c.Get(ctx, v.Receipt.Followup)
		if e != nil {
			return r, e
		}
		t := cur.Ticket
		if !inventory(cur.Inventory, k) || cur.Revision != k+1 || t.State != "pending" || t.Round != k || !t.CanReview || t.Root != root || t.Prior != ticket(k-1) || t.Incoming != v.ID || t.Handover == nil || *t.Handover != *v.Receipt {
			return r, fmt.Errorf("opened %d: %w", k, errState)
		}
		if e = confirm(ctx, c, k, "pending", k+1); e != nil {
			return r, fmt.Errorf("confirm %d: %w", k, e)
		}
		if len(all) != start+3 {
			return r, errState
		}
		var s sample
		for j, measure := range all[start:] {
			s[j*2], s[j*2+1] = measure[0], measure[1]
		}
		r.Cycles = append(r.Cycles, s)
	}
	if e := history(ctx, c, p, first); e != nil {
		return r, fmt.Errorf("history: %w", e)
	}
	r.Steps, r.SuccessBytes = len(all), c.BodyBytes
	return r, nil
}

func batch(ctx context.Context, binary string, p plan, offset, count int) (out []path, err error) {
	digest, e := offline.Hash(scenario)
	if e != nil || digest != scenarioHash {
		return nil, errors.New("archive-deep scenario changed")
	}
	s, e := harness.Start(harness.Options{Binary: binary, Scenario: scenario, Idle: 600, Lifetime: 2700, Steps: p.steps, Writes: p.writes, Sessions: 128, Events: 1024})
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if !strings.HasPrefix(s.Version, "Ouroboros v0.6.0 · archive-deep-v1 ["+digest[:16]+"]") {
		return nil, errState
	}
	var sum uint64
	for i := range count {
		r, e := visit(ctx, s.Client(), p, offset+i+1)
		if e != nil {
			return nil, fmt.Errorf("%s case %d: %w", p.stop, i+1, e)
		}
		sum += r.SuccessBytes
		out = append(out, r)
	}
	v, e := s.Snapshot(ctx)
	if e != nil {
		return nil, e
	}
	t, n := v.Total, uint64(count)
	resolved := uint64(0)
	if p.stop == "accepted" {
		resolved = n
	}
	if t.Reviews != n*uint64(p.writes) || t.Replays != n || t.Bytes != sum || t.Errors != n || t.Steps != n*uint64(p.requests()) || t.Issued != n*uint64(p.rounds) || t.Longest != uint64(p.rounds) || t.Halted != n-resolved || t.Resolved != resolved || t.Sessions != n || len(v.Active) != count || t.Refused+t.Limited+t.Expired != 0 || v.Overwritten+uint64(len(v.Events)) != t.Steps {
		return nil, fmt.Errorf("accounting: %w", errState)
	}
	feed, e := s.Signals(ctx, 0)
	if e != nil {
		return nil, e
	}
	if feed.Latest != uint64(len(feed.Items)) || feed.Missing != 0 || feed.Reset {
		return nil, errState
	}
	seen := map[string]bool{}
	for _, sig := range feed.Items {
		if sig.Rule != "repeat_order" {
			continue
		}
		if sig.Session == "" || seen[sig.Session] || len(sig.Evidence) != 2 || sig.Evidence[0].Step != 6 || sig.Evidence[0].Object != root || sig.Evidence[1].Step != 9 || sig.Evidence[1].Object != ticket(1) {
			return nil, errState
		}
		seen[sig.Session] = true
	}
	if len(seen) != count {
		return nil, errState
	}
	return out, nil
}
