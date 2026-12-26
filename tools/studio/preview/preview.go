// Package preview builds a short-lived synthetic ledger from explicit UI
// choices. It shares the service's scene compiler. It has no HTTP client,
// listening socket, clock, storage or access to any live visit.
package preview

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

type Step struct {
	Item      *scene.Detail
	Inventory *scene.Inventory
	Receipt   *scene.Record
}

// Forecast counts the additional rounds needed to clear today's measured gap.
// Reserve one final write for the decision itself. This estimate only covers
// a fresh preview ledger and never decides whether to issue a real ticket.
type Forecast struct {
	Needed, Available, Residual int
}

type Result struct {
	Forecast                                          *Forecast
	Digest                                            string
	Batches, Tickets, Pages, Depth, Documents, Rounds int
	Index, Station, MaxWrites                         int
	Sheet, Peer                                       *scene.Sheet
	Steps                                             []Step
	Root                                              *scene.Detail
	Latest                                            *scene.Inventory
	Active                                            bool
}

func Preview(raw []byte, index, station int, history string, readOnly bool) (Result, error) {
	var x Result
	limit := engine.Defaults().Writes
	if readOnly {
		limit = 0
	}
	if len(history) > limit {
		return x, errors.New("invalid preview history")
	}
	w, err := scene.Compile(raw)
	if err != nil {
		return x, err
	}
	x.Digest = w.ID()
	x.Batches, x.Tickets, x.Pages, x.Depth, x.Rounds = w.Count(), w.Count()*scene.Lanes, w.Pages(), w.Depth(), w.Rounds()
	x.Documents = x.Tickets * x.Depth * 2
	x.Index = max(1, min(index, x.Tickets))
	x.Station = min(max(1, station), x.Depth)
	x.MaxWrites = limit
	var l scene.Ledger
	get := func(kind scene.Kind, id string) (scene.View, error) {
		v, e := w.Prepare(&l, scene.Request{Kind: kind, ID: id}, limit)
		return v.View, e
	}
	first, e := w.Prepare(&l, scene.Request{Kind: scene.Queue, Page: 1 + (x.Index-1)/scene.PerPage}, limit)
	if e != nil {
		return x, e
	}
	root := first.View.Listing.Items[(x.Index-1)%scene.PerPage].ID
	id := root
	for n := 0; ; n++ {
		v, e := get(scene.Ticket, id)
		if e != nil {
			return x, e
		}
		step := Step{Item: v.Detail, Inventory: v.Inventory}
		if n == len(history) {
			x.Steps = append(x.Steps, step)
			x.Active = step.Item.CanReview
			break
		}
		decision := ""
		switch history[n] {
		case 'a':
			decision = "accepted"
		case 'r':
			decision = "recheck"
		default:
			return x, errors.New("invalid decision")
		}
		req := scene.Request{Kind: scene.Review, ID: id, Decision: decision, Key: fmt.Sprintf("preview-%02d", n), Revision: l.Revision()}
		next, e := w.Prepare(&l, req, limit)
		if e != nil {
			return x, e
		}
		l.Publish(next.Change)
		step.Receipt = next.View.Record
		x.Steps = append(x.Steps, step)
		id = step.Receipt.Followup
		if id == "" {
			if n+1 != len(history) {
				return x, errors.New("decision follows terminal record")
			}
			break
		}
	}
	back, e := get(scene.Ticket, root)
	if e != nil {
		return x, e
	}
	x.Root, x.Latest = back.Detail, back.CurrentInventory
	if last := x.Steps[len(x.Steps)-1]; x.Active && last.Inventory != nil {
		var p scene.Profile
		if e := json.Unmarshal(raw, &p); e != nil {
			return x, e
		}
		gain := p.Inventory.PerCheck
		possible := max(0, min(x.Rounds-last.Inventory.Round, limit-l.Writes()-1))
		gap := last.Inventory.Pending
		x.Forecast = &Forecast{Needed: (gap + gain - 1) / gain, Available: possible, Residual: max(0, gap-possible*gain)}
	}
	if x.Station != 0 {
		ref := x.Root.Archive
		for hop := 1; hop <= x.Station; hop++ {
			page, e := get(scene.Document, ref)
			if e != nil {
				return x, e
			}
			x.Sheet = page.Sheet
			ref = page.Sheet.Next
		}
		peer, e := get(scene.Document, x.Sheet.Peer)
		if e != nil {
			return x, e
		}
		x.Peer = peer.Sheet
	}
	return x, nil
}

// Encode returns an error as plain data so invalid edits cannot leave an
// earlier, apparently valid result in the browser.
func Encode(raw string, index, station int, history string, readOnly bool) string {
	result, e := Preview([]byte(raw), index, station, history, readOnly)
	var obj any = result
	if e != nil {
		obj = struct{ Error string }{e.Error()}
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return `{"Error":"cannot render preview"}`
	}
	return string(b)
}
