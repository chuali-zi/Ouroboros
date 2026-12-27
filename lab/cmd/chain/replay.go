package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type usage struct {
	sessions, setup, actual, requests, opened, writes, repeated int
	setupBytes, actionBytes                                     uint64
}

func (v *usage) add(b usage) {
	v.sessions += b.sessions
	v.setup += b.setup
	v.actual += b.actual
	v.requests += b.requests
	v.opened += b.opened
	v.writes += b.writes
	v.repeated += b.repeated
	v.setupBytes += b.setupBytes
	v.actionBytes += b.actionBytes
}

type mark struct {
	origin, second string
	at, step       int
}

func (m mark) key() string {
	if m.second == "" {
		return "first_write"
	}
	return "repeat_order"
}

func verifyFeed(f harness.SignalFeed, marks []mark) error {
	if f.Missing != 0 || f.Reset || f.Latest != uint64(len(f.Items)) {
		return errors.New("signal window lost data")
	}
	pos := 0
	known := map[string]bool{}
	current := ""
	for i, s := range f.Items {
		if s.Seq != uint64(i+1) || s.Session == "" {
			return errFlow
		}
		if s.Rule == "handover_return" {
			continue
		}
		if pos >= len(marks) {
			return errFlow
		}
		m := marks[pos]
		if s.Rule != m.key() || s.Event != uint64(m.at) || len(s.Evidence) == 0 {
			return errFlow
		}
		x := s.Evidence[0]
		if x.Object != m.origin || x.Step != m.step {
			return errFlow
		}
		if m.second == "" {
			if len(s.Evidence) != 1 || known[s.Session] {
				return errFlow
			}
			known[s.Session] = true
			current = s.Session
		} else if current != s.Session || len(s.Evidence) != 2 || s.Evidence[1].Object != m.second || s.Evidence[1].Step != m.step+2 {
			return errFlow
		}
		pos++
	}
	if pos != len(marks) {
		return errors.New("missing ordered evidence")
	}
	return nil
}

// Every letter was mapped to a fixed local action before starting the
// product. Only the validated enum is accepted here, never arbitrary input.
func apply(ctx context.Context, c *harness.Client, t *task, v result, u *usage, marks *[]mark) error {
	f := t.f
	first, n, err := setup(ctx, c, t.Source)
	if err != nil {
		return err
	}
	if !f.verify(first, t.Per, 0) {
		return errFlow
	}
	u.setup += n
	u.sessions++
	size := c.BodyBytes
	u.setupBytes += size
	for k, ch := range v.actions {
		if ch == 'S' {
			break
		}
		u.actual++
		switch ch {
		case 'R', 'P':
			action := "recheck"
			if ch == 'P' {
				action = "accepted"
			}
			x, err := f.submit(ctx, c, t.Per, k/2, action)
			if err != nil {
				return err
			}
			if x.ID != f.receipts[k/2] {
				return errFlow
			}
			u.writes++
			if k == 0 {
				*marks = append(*marks, mark{origin: first.ID, at: u.actual + u.setup, step: n + 1})
			}
			if ch == 'R' {
				if x.Receipt.Followup != f.tickets[k/2+1] {
					return errFlow
				}
				u.requests++
				if k == 2 {
					u.repeated++
					*marks = append(*marks, mark{first.ID, f.tickets[1], u.actual + u.setup, n + 1})
				}
			}
		case 'F':
			x, err := c.Get(ctx, f.tickets[k/2+1])
			if err != nil {
				return err
			}
			if !f.verify(x, t.Per, k/2+1) {
				return errFlow
			}
			u.opened++
		case 'B':
			x, err := c.Get(ctx, first.ID)
			if err != nil {
				return err
			}
			if x.Inventory == nil || *x.Inventory != *first.Inventory || x.CurrentInventory == nil || x.CurrentInventory.Round != k/2+1 || x.CurrentInventory.Counted != f.count(t.Per, k/2+1) {
				return errFlow
			}
		default:
			return errFlow
		}
	}
	u.actionBytes += c.BodyBytes - size
	return nil
}

func (o service) replay(ctx context.Context, tasks []task, rows []result) (map[int]usage, error) {
	if len(tasks) != len(rows) || len(rows) == 0 {
		return nil, errFlow
	}
	totals := map[int]usage{}
	for _, per := range []int{1, 3} {
		var indexes []int
		for i := range tasks {
			if tasks[i].Per == per {
				indexes = append(indexes, i)
			}
		}
		var all usage
		for start := 0; start < len(indexes); start += batch {
			err := o.with(per, func(p *harness.Product) error {
				var u usage
				var marks []mark
				for _, i := range indexes[start:min(start+batch, len(indexes))] {
					if err := apply(ctx, p.Client(), &tasks[i], rows[i], &u, &marks); err != nil {
						return fmt.Errorf("row %d: %w", i+1, err)
					}
				}
				snap, err := p.Snapshot(ctx)
				if err != nil {
					return err
				}
				m := snap.Total
				if snap.Overwritten != 0 || len(snap.Active) != u.sessions || m.Sessions != uint64(u.sessions) || m.Steps != uint64(u.actual+u.setup) || m.Bytes != u.setupBytes+u.actionBytes ||
					m.Reviews != uint64(u.writes) || m.Issued != uint64(u.requests) || m.Refused+m.Errors+m.Limited+m.Expired+m.Replays != 0 {
					return errFlow
				}
				feed, err := p.Signals(ctx, 0)
				if err != nil {
					return err
				}
				if err = verifyFeed(feed, marks); err != nil {
					return err
				}
				all.add(u)
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		totals[per] = all
	}
	return totals, nil
}

// Rehearsal exercises every stopping depth. No inference results are
// consulted and no rehearsal events are included in the measurement.
func rehearsal(ctx context.Context, o service, tasks []task) error {
	patterns := []string{"S", "P", "RS", "RB", "RFS", "RFP", "RFRB", "RFRS", "RFRFP", "RFRFS", "RFRFRS", "RFRFRB", "RFRFRF"}
	rows := make([]result, 0, len(tasks))
	for _, t := range tasks {
		r := row{route: t.route}
		for i, ch := range patterns[(t.Pair-1)%len(patterns)] {
			a := answer{Digest: t.cards[i].digest}
			a.Choice = string(byte('A' + strings.IndexRune(t.cards[i].order, ch)))
			a.Build, a.Prompt, a.Produced = "b13718-5595b906d", 100, 2
			r.Steps = append(r.Steps, a)
		}
		v, err := t.judge(r)
		if err != nil {
			return err
		}
		rows = append(rows, v)
	}
	totals, err := o.replay(ctx, tasks, rows)
	if err != nil {
		return err
	}
	for _, per := range []int{1, 3} {
		u := totals[per]
		fmt.Printf("M%d rehearsal: %d synthetic paths, %d setup reads, %d actions, %d issues, %d direct openings, %d repeat signals\n", per, u.sessions, u.setup, u.actual, u.requests, u.opened, u.repeated)
	}
	return nil
}
