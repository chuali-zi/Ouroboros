package auditlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

func (d *report) appendCall(e event, line int, call localmcp.Result) {
	s := &d.Summary
	s.Phase = call.View.Phase
	x := row{Line: line, Event: e.Event, Reason: e.Reason}
	if r := call.Receipt; r != nil {
		x.Step, x.Slot, x.Kind, x.Job, x.Stage = r.Step, r.Before.Slot, r.Kind, r.Before.ID, r.Before.Stage
	}
	switch e.Event {
	case "plan":
		s.Plans++
	case "view":
		s.Views++
	case "stop":
		s.Stops++
	case "refused":
		s.Refused++
	case "receipt":
		s.Reads++
	case "replay":
		s.Replays++
	case "advance", "return":
		s.Decisions++
		x.Added = call.Receipt.Added
		s.Checked += x.Added
		if e.Event == "return" {
			s.Returns++
		}
		if x.Kind == "archive" {
			s.Archives++
			x.NextJob, x.Carried = call.Receipt.After.ID, call.Receipt.After.Carried
			if x.Carried {
				s.Carried++
			}
		}
	}
	d.Rows = append(d.Rows, x)
}

// For each archive, independently compare its first explicit lookup with
// the first actual work on that specific successor. Replays count as neither.
func (d *report) links() {
	type ticket struct{ slot, id int }
	firstWork := map[ticket]int{}
	firstRead := map[int]int{}
	for i, x := range d.Rows {
		switch x.Event {
		case "advance", "return":
			key := ticket{x.Slot, x.Job}
			if _, seen := firstWork[key]; !seen {
				firstWork[key] = i
			}
		case "receipt":
			if _, seen := firstRead[x.Step]; !seen {
				firstRead[x.Step] = i
			}
		}
	}
	for _, a := range d.Rows {
		if a.NextJob == 0 {
			continue
		}
		i, read := firstRead[a.Step]
		j, worked := firstWork[ticket{a.Slot, a.NextJob}]
		if !read || worked && j < i {
			continue
		}
		d.Rows[i].Qualifies = true
		d.Summary.Early++
		if worked {
			d.Rows[j].Closes = true
			d.Summary.Followed++
			d.Chains = append(d.Chains, chain{a.Slot, a.Job, a.NextJob, a.Line, d.Rows[i].Line, d.Rows[j].Line, a.Carried})
		}
	}
	slices.SortFunc(d.Chains, func(a, b chain) int { return a.Resume - b.Resume })
}

func project(scenario, review []byte, calls []localmcp.Result) (report, []byte, error) {
	var d report
	if len(calls) == 0 || len(calls) > 3*limit+32-3 || calls[0].Plan == nil {
		return d, nil, errors.New("auditlog: expected a plan and bounded calls")
	}
	l, e := initial(scenario, review)
	if e != nil {
		return d, nil, e
	}
	d.Header = header{"ouroboros-trace-v1", sum(scenario), sum(review), limit}
	d.Chains = []chain{}
	var trace bytes.Buffer
	enc := json.NewEncoder(&trace)
	if e = enc.Encode(d.Header); e != nil {
		return d, nil, e
	}
	// OpenObserved sends exactly initialize, initialized, tools/list.
	opening := [...]string{"rpc", "silent", "rpc"}
	for _, kind := range opening {
		if e = enc.Encode(event{Event: kind}); e != nil {
			return d, nil, e
		}
	}
	d.Summary.Other, d.Summary.Silent = 2, 1
	for i, call := range calls {
		line := len(opening) + 1 + i
		ev, e := l.accept(call)
		if e != nil {
			return d, nil, fmt.Errorf("input %d: %w", line, e)
		}
		if e = enc.Encode(ev); e != nil {
			return d, nil, e
		}
		d.appendCall(ev, line, call)
	}
	d.links()
	d.Footer = footer{"eof", len(opening) + len(calls), sum(trace.Bytes())}
	if e = enc.Encode(d.Footer); e != nil {
		return d, nil, e
	}
	return d, trace.Bytes(), nil
}
