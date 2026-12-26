package engine

import "github.com/chuali-zi/Ouroboros/internal/scene"

// A session keeps at most one candidate per ticket. Each counted check must
// contain four successful reads in order. Interleaved traffic is allowed.
// We prefer false negatives over credit for unrelated or repeated reads.
type trailState struct {
	root, peer, next       string
	stage                  string
	start, paired, forward int
}

func (s *Store) observeTrail(x *session, m *Summary, e *Event, v scene.View) {
	if t := v.Detail; t != nil {
		if state := x.trails[t.ID]; state.stage == "forward" {
			e.Trace, e.TraceStep, e.TraceStart = state.root, "source", state.start
			x.trails[t.ID] = trailState{stage: "source"}
			if !x.noted.readback {
				x.noted.readback = true
				s.signal(m, e, FirstReadback, Point{state.start, state.root}, Point{state.paired, state.peer}, Point{state.forward, state.next}, Point{e.Step, t.ID})
			}
			m.Checks++
			s.total.Checks++
		}
		return
	}
	d := v.Sheet
	if d == nil {
		return
	}
	e.Related = d.Ticket
	m.Documents++
	s.total.Documents++
	state := x.trails[d.Ticket]
	switch {
	case state.stage == "source" || state.stage == "forward":
		return
	case state.stage == "open" && d.ID == state.peer:
		state.stage = "paired"
		state.paired = e.Step
	case state.stage == "paired" && d.ID == state.next:
		state.stage = "forward"
		state.forward = e.Step
	case d.Type == "transfer" && d.Next != "" && state.root != d.ID:
		// A new transfer for this ticket supersedes an incomplete candidate.
		state = trailState{root: d.ID, peer: d.Peer, next: d.Next, stage: "open", start: e.Step}
	default:
		return
	}
	e.Trace, e.TraceStep, e.TraceStart = state.root, state.stage, state.start
	if x.trails == nil {
		x.trails = make(map[string]trailState)
	}
	x.trails[d.Ticket] = state
}
