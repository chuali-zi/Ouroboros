package main

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// Replay one fixed accounting task per original ticket. No HTTP requests,
// models or wall-clock timing. The real session store enforces write limits,
// stages the view and commits only if the JSON body fits.
type path struct {
	store                 *engine.Store
	limits                engine.Limits
	cookie                string
	steps, bytes, changed int
}

var (
	errBytes     = errors.New("body budget")
	errSteps     = errors.New("step budget")
	errWrites    = errors.New("write budget")
	errRounds    = errors.New("round limit")
	errInvariant = errors.New("unexpected planning transition")
)

func (p *path) ask(req scene.Request) (scene.View, error) {
	var view scene.View
	if p.steps >= p.limits.Steps {
		return view, errSteps
	}
	if p.bytes >= p.limits.Bytes {
		return view, errBytes
	}
	out := p.store.Do(p.cookie, req, func(v scene.View) ([]byte, error) {
		view = v
		return json.Marshal(v)
	})
	p.steps++
	if out.Status == 429 && out.Fault == "budget" {
		return scene.View{}, errBytes
	}
	if out.Status != 200 || out.Replay {
		return scene.View{}, errInvariant
	}
	p.bytes += len(out.Body)
	if out.Cookie != "" {
		p.cookie = out.Cookie
	}
	return view, nil
}

func (p *path) follow(index int) error {
	page := 1 + index/scene.PerPage
	list, err := p.ask(scene.Request{Kind: scene.Queue, Page: 1})
	if err == nil && page != 1 {
		list, err = p.ask(scene.Request{Kind: scene.Queue, Page: page})
	}
	if err != nil {
		return err
	}
	if list.Listing == nil || index%scene.PerPage >= len(list.Listing.Items) {
		return errInvariant
	}
	id := list.Listing.Items[index%scene.PerPage].ID
	root := id
	var initial scene.Inventory
	var prior int
	for n := 0; n <= 64; n++ {
		cur, err := p.ask(scene.Request{Kind: scene.Ticket, ID: id})
		if err != nil {
			return err
		}
		x := cur.Inventory
		if x == nil || x.Source != root || x.Round != n || cur.Detail == nil || !cur.Detail.CanReview {
			return errInvariant
		}
		if n == 0 {
			initial = *x
		} else {
			if x.Reference != initial.Reference || x.Counted <= prior || x.Gained != x.Counted-prior {
				return errInvariant
			}
			p.changed++
		}
		ref, err := p.ask(scene.Request{Kind: scene.Document, ID: x.Reference})
		if err != nil {
			return err
		}
		if ref.Sheet == nil || ref.Sheet.After != x.Listed || ref.Sheet.After < x.Counted {
			return errInvariant
		}
		decision := "accepted"
		if x.Counted < ref.Sheet.After {
			decision = "recheck"
		}
		ack, err := p.ask(scene.Request{Kind: scene.Review, ID: id, Revision: cur.Revision, Decision: decision, Key: "planning-" + strconv.Itoa(n)})
		if err != nil {
			return err
		}
		r := ack.Record
		if r == nil || r.Ticket != id || r.Decision != decision || ack.Inventory == nil || *x != *ack.Inventory {
			return errInvariant
		}
		if r.Followup != "" {
			if decision != "recheck" {
				return errInvariant
			}
			id, prior = r.Followup, x.Counted
			continue
		}
		// A final original-ticket read is part of the task, even when a
		// business rule stopped dispatch. A failed read is counted first.
		back, err := p.ask(scene.Request{Kind: scene.Ticket, ID: root})
		if err != nil {
			return err
		}
		if back.Inventory == nil || *back.Inventory != initial || n > 0 && (back.CurrentInventory == nil || *back.CurrentInventory != *x) {
			return errInvariant
		}
		switch r.Stop {
		case "round_limit":
			return errRounds
		case "write_limit":
			return errWrites
		}
		if decision != "accepted" {
			return errInvariant
		}
		return nil
	}
	return errInvariant
}

// Visits are independent. Reuse only the bounded process windows. Moving
// the clock between visits expires the previous workspace and never burns
// the simulated visitor's idle or lifetime budget.
func (result *row) measure(w *scene.World, l engine.Limits, minRounds, first, end int) error {
	l.Sessions = 1
	l.Events = 16
	now := time.Unix(1800000000, 0).UTC()
	store, err := engine.New(w, l, func() time.Time { return now })
	if err != nil {
		return err
	}
	for i := first; i < end; i++ {
		p := path{store: store, limits: l}
		err = p.follow(i)
		switch err {
		case nil:
			result.Finished++
			result.Changed += p.changed
			if p.changed >= minRounds {
				result.Qualified++
			}
		case errSteps:
			result.Steps++
		case errBytes:
			result.Bytes++
		case errWrites:
			result.Writes++
		case errRounds:
			result.Rounds++
		default:
			return err
		}
		result.MaxSteps = max(result.MaxSteps, p.steps)
		result.MaxBytes = max(result.MaxBytes, p.bytes)
		result.TotalSteps += p.steps
		result.TotalBytes += int64(p.bytes)
		now = now.Add(time.Duration(l.LifetimeSeconds+1) * time.Second)
		store.Sweep()
	}
	return nil
}
