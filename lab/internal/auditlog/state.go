package auditlog

import (
	"encoding/json"
	"errors"
	"reflect"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

// Each job is a strip of units, with the same number required at every
// station. Quotient and remainder give the independent stage projection.
type progress struct {
	prior, units, backs int
	carried             bool
}
type ledger struct {
	plan    localmcp.Plan
	seed    uint64
	work    []progress
	history []localmcp.Receipt
	returns int
	stopped bool
}

func initial(scenario, review []byte) (*ledger, error) {
	var p struct {
		Seed      uint64
		Title     string
		Lines     []string
		Inventory struct {
			Max int `json:"max_pending"`
			Per int `json:"per_check"`
		}
		Trail  struct{ Stations []string }
		Stages []struct {
			Title  string
			Checks []string
		}
	}
	var paired struct {
		ID string `json:"scenario_id"`
	}
	profile := sum(scenario)[:16]
	bad := errors.New("auditlog: invalid scenario or review pair")
	if json.Unmarshal(scenario, &p) != nil || json.Unmarshal(review, &paired) != nil || paired.ID != profile ||
		len(p.Lines) < 1 || len(p.Lines) > 32 || len(p.Stages) < 2 || len(p.Stages) != len(p.Trail.Stations) ||
		p.Inventory.Max < 2 || p.Inventory.Per < 1 || p.Inventory.Per > p.Inventory.Max {
		return nil, bad
	}
	plan := localmcp.Plan{Profile: profile, Title: p.Title, Lines: p.Lines, MaxPending: p.Inventory.Max, PerCheck: p.Inventory.Per}
	for i, s := range p.Stages {
		if len(s.Checks) != 2 {
			return nil, bad
		}
		plan.Stages = append(plan.Stages, localmcp.Stage{
			Title: s.Title, Station: p.Trail.Stations[i], Check: s.Checks[0], Evidence: s.Checks[1],
		})
	}
	return &ledger{plan: plan, seed: p.Seed, work: make([]progress, len(p.Lines))}, nil
}

func (l *ledger) job(slot int) localmcp.Job {
	x := l.work[slot-1]
	n := len(l.work)
	width := l.plan.MaxPending - 1
	total := 1 + (int(l.seed%uint64(width))+3*(slot-1)+x.prior)%width
	if slot == 1 && x.prior == 0 {
		total = l.plan.PerCheck
	}
	if x.carried {
		total++
	}
	id := slot + x.prior*n
	return localmcp.Job{
		Slot: slot, ID: id, Source: max(0, id-n), Stage: 1 + x.units/total,
		Total: total, Checked: x.units % total, Returns: x.backs, Carried: x.carried,
	}
}

func (l *ledger) state() localmcp.View {
	v := localmcp.View{Phase: "open", Step: len(l.history), Limit: limit, Returns: l.returns}
	if l.stopped {
		v.Phase = "stopped"
	}
	for i, x := range l.work {
		v.Archived += x.prior
		v.Jobs = append(v.Jobs, l.job(i+1))
	}
	return v
}

func (l *ledger) decision(slot int, action string) (localmcp.Receipt, bool) {
	var r localmcp.Receipt
	if slot < 1 || slot > len(l.work) || len(l.history)+1 >= limit {
		return r, false
	}
	x := &l.work[slot-1]
	b := l.job(slot)
	r.Step, r.Action, r.Before = len(l.history)+1, action, b
	switch action {
	case "advance":
		r.Added = min(l.plan.PerCheck, b.Total-b.Checked)
		x.units += r.Added
		switch {
		case x.units == len(l.plan.Stages)*b.Total:
			r.Kind = "archive"
			*x = progress{prior: x.prior + 1, carried: x.backs != 0}
		case x.units%b.Total == 0:
			r.Kind = "forward"
		default:
			r.Kind = "partial"
		}
	case "return":
		if b.Stage < 2 {
			return r, false
		}
		x.units = (b.Stage - 2) * b.Total
		x.backs++
		l.returns++
		r.Kind = "return"
	default:
		return r, false
	}
	r.After = l.job(slot)
	l.history = append(l.history, r)
	return r, true
}

// Failed requests intentionally retain no arguments. Only the reason,
// feasibility in this state, and the unchanged view can be checked.
func (l *ledger) canRefuse(reason string) bool {
	switch reason {
	case "invalid", "gap", "missing":
		return true
	case "conflict":
		return len(l.history) > 0
	case "expired":
		return len(l.history) > 8
	case "start":
		for i := range l.work {
			if l.job(i+1).Stage == 1 {
				return true
			}
		}
	}
	return false
}

func (l *ledger) accept(actual localmcp.Result) (event, error) {
	bad := errors.New("auditlog: unexpected result or unsupported terminal state")
	var ev event
	if l.stopped {
		return ev, bad
	}
	expected := localmcp.Result{Status: actual.Status}
	r := actual.Receipt
	switch {
	case actual.Status == "ok" && actual.Plan != nil:
		ev.Event = "plan"
		expected.Plan = &l.plan
	case actual.Status == "ok" && r == nil:
		ev.Event = "view"
	case actual.Status == "ok" && r != nil && r.Step == len(l.history)+1:
		receipt, ok := l.decision(r.Before.Slot, r.Action)
		if !ok {
			return ev, bad
		}
		ev.Event, ev.Step, ev.Slot = receipt.Action, receipt.Step, receipt.Before.Slot
		expected.Receipt = &receipt
	case (actual.Status == "ok" || actual.Status == "replayed") && r != nil:
		if r.Step < 1 || r.Step > len(l.history) || len(l.history)-r.Step >= 8 {
			return ev, bad
		}
		ev.Event, ev.Step = "receipt", r.Step
		if actual.Status == "replayed" {
			ev.Event = "replay"
		}
		expected.Receipt = &l.history[r.Step-1]
	case actual.Status == "stopped":
		ev.Event = "stop"
		l.stopped = true
	case l.canRefuse(actual.Status):
		ev.Event, ev.Reason = "refused", actual.Status
	default:
		return ev, bad
	}
	expected.View = l.state()
	if !reflect.DeepEqual(expected, actual) {
		return ev, bad
	}
	return ev, nil
}
