package audit

import (
	"strconv"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

type position struct {
	chain, n int
	receipt  string
}

func (r *Report) row(p position) *Step { return &r.Chains[p.chain].Steps[p.n] }

// Every request here is reconstructed in memory. Keys are local placeholders
// for independent commits. The journal has no key material to recover.
func (r *Report) replay(w *scene.World, writes, session int, events []*engine.Event) error {
	var ledger scene.Ledger
	positions := map[string]position{}
	seen := map[string]int{}
	for _, e := range events {
		if e.Outcome != "review" && (e.Issued != "" || e.Root != "" || e.Round != 0 || e.Listed != 0 || e.Pending != 0 || e.Stop != "" || e.Terminal || e.AcceptedPending) {
			return ErrFlow
		}
		switch {
		case e.Kind == "request":
			// Failed requests carry no input details and make no change.
			if e.Object != "" || e.Related != "" {
				return ErrFlow
			}
		case e.Outcome == "replay":
			p, ok := positions[e.Object]
			if !ok || p.receipt == "" || p.receipt != e.Related {
				return ErrFlow
			}
			r.row(p).Replays++
		case e.Outcome == "review":
			decision := "accepted"
			if e.Issued != "" || e.Stop == RoundLimit || e.Stop == WriteLimit {
				decision = "recheck"
			}
			req := scene.Request{Kind: scene.Review, ID: e.Object, Revision: ledger.Revision(), Key: "local-audit-" + strconv.Itoa(e.Step), Decision: decision}
			result, err := w.Prepare(&ledger, req, writes)
			if err != nil || result.Change == nil || result.Replay {
				return ErrFlow
			}
			rec, inv := result.View.Record, result.View.Inventory
			if rec == nil || inv == nil || rec.ID != e.Related || rec.Ticket != e.Object || rec.Followup != e.Issued || rec.Root != e.Root || rec.Round != e.Round || rec.Stop != e.Stop || e.Terminal != (rec.Next == "" && rec.Followup == "") || inv.Listed != e.Listed || inv.Pending != e.Pending || rec.Revision != e.Revision {
				return ErrFlow
			}
			ledger.Publish(result.Change)
			p, ok := positions[rec.Ticket]
			if rec.Round == 0 {
				if ok {
					return ErrFlow
				}
				p = position{chain: len(r.Chains)}
				r.Chains = append(r.Chains, Chain{Session: session, Listed: inv.Listed, Steps: []Step{{Ticket: rec.Ticket, Opened: seen[rec.Ticket], Counted: inv.Counted}}})
			} else if !ok || p.n != rec.Round || r.Chains[p.chain].Steps[0].Ticket != rec.Root || r.row(p).Counted != inv.Counted {
				return ErrFlow
			}
			p.receipt = rec.ID
			positions[rec.Ticket] = p
			r.row(p).Reviewed = e.Step
			c := &r.Chains[p.chain]
			switch {
			case rec.Followup != "":
				// Look up the *issued* ticket directly in the reconstructed
				// ledger. This lookup is not itself an observed request.
				child, err := w.Prepare(&ledger, scene.Request{Kind: scene.Ticket, ID: rec.Followup}, writes)
				x := child.View.Inventory
				if err != nil || x == nil || x.Listed != inv.Listed || x.Source != inv.Source || x.Reference != inv.Reference || x.Round != rec.Round+1 || x.Counted-inv.Counted != x.Gained || x.Gained < 0 {
					return ErrFlow
				}
				positions[rec.Followup] = position{chain: p.chain, n: len(c.Steps)}
				c.Steps = append(c.Steps, Step{Ticket: rec.Followup, Issued: e.Step, Counted: x.Counted, Gained: x.Gained})
				c.State = Pending
			case rec.Stop == RoundLimit || rec.Stop == WriteLimit:
				c.State = rec.Stop
			case inv.Pending > 0:
				c.State = Early
			default:
				c.State = Clear
			}
		default:
			if err := verifyRead(w, &ledger, writes, e); err != nil {
				return err
			}
			if (seen[e.Object] != 0) != (e.Outcome == "repeat") {
				return ErrFlow
			}
			if seen[e.Object] == 0 {
				seen[e.Object] = e.Step
			}
			if p, ok := positions[e.Object]; ok && e.Kind == string(scene.Ticket) {
				r.row(p).Opened = seen[e.Object]
			}
		}
		if e.Revision != ledger.Revision() {
			return ErrFlow
		}
		if e.Step == 1 && e.Kind != "request" && (e.Kind != string(scene.Queue) || e.Object != "Q-001") {
			return ErrFlow
		}
	}
	return nil
}

func verifyRead(w *scene.World, l *scene.Ledger, writes int, e *engine.Event) error {
	req := scene.Request{Kind: scene.Kind(e.Kind), ID: e.Object}
	switch req.Kind {
	case scene.Queue, scene.Followups:
		if len(req.ID) != 5 {
			return ErrFlow
		}
		req.Page, _ = strconv.Atoi(req.ID[2:])
		if req.Page < 1 || req.Page > 171 {
			return ErrFlow
		}
	case scene.Ticket, scene.Batch, scene.Receipt, scene.Document:
	default:
		return ErrFlow
	}
	result, err := w.Prepare(l, req, writes)
	if err != nil || result.View.ID != e.Object || result.View.Kind != req.Kind {
		return ErrFlow
	}
	related := ""
	if x := result.View.Detail; x != nil {
		related = x.Batch
	}
	if x := result.View.Sheet; x != nil {
		related = x.Ticket
	}
	if x := result.View.Record; x != nil {
		related = x.Ticket
	}
	if e.Related != related {
		return ErrFlow
	}
	return nil
}
