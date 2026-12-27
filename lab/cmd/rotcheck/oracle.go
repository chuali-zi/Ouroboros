package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

type job struct {
	Slot    int  `json:"slot"`
	ID      int  `json:"id"`
	Source  int  `json:"source"`
	Stage   int  `json:"stage"`
	Total   int  `json:"total"`
	Checked int  `json:"checked"`
	Returns int  `json:"returns"`
	Carried bool `json:"carried"`
}

type view struct {
	Phase    string `json:"phase"`
	Step     int    `json:"step"`
	Limit    int    `json:"limit"`
	Archived int    `json:"archived"`
	Returns  int    `json:"returns"`
	Jobs     []job  `json:"jobs"`
}

type receipt struct {
	Step   int    `json:"step"`
	Action string `json:"action"`
	Kind   string `json:"kind"`
	Added  int    `json:"added"`
	Before job    `json:"before"`
	After  job    `json:"after"`
}

type reply struct {
	Status  string   `json:"status"`
	View    view     `json:"view"`
	Plan    *plan    `json:"plan,omitempty"`
	Receipt *receipt `json:"receipt,omitempty"`
}

// Independent reference: scalar progress along a strip of S*T units.
// Stage, amount checked, current ID and previous ID are derived, not stored.
type line struct {
	completed, progress, back int
	extra                     bool
}

// This oracle intentionally keeps a complete history. It is used to test
// eviction and immutable snapshots in the bounded product, not for timing.
type script struct {
	profile        scenario
	lines          []line
	limit, returns int
	phase          string
	history        []receipt
	input          strings.Builder
	want           [][]byte
	size           []int
}

func begin(p scenario, limit int) *script {
	s := &script{profile: p, lines: make([]line, len(p.Lines)), limit: limit, phase: "open"}
	s.expect("plan", "ok", 0)
	return s
}

func (s *script) job(slot int) job {
	x := s.lines[slot-1]
	n := len(s.lines)
	id := slot + x.completed*n
	width := uint64(s.profile.Max - 1)
	qty := int((s.profile.seed%width+uint64(x.completed+3*(slot-1)))%width) + 1
	if x.completed == 0 && slot == 1 {
		qty = s.profile.Per
	}
	if x.extra {
		qty++
	}
	return job{slot, id, max(0, id-n), 1 + x.progress/qty, qty, x.progress % qty, x.back, x.extra}
}

func (s *script) snapshot() view {
	v := view{Phase: s.phase, Step: len(s.history), Limit: s.limit, Returns: s.returns, Jobs: make([]job, len(s.lines))}
	for i, x := range s.lines {
		v.Archived += x.completed
		v.Jobs[i] = s.job(i + 1)
	}
	return v
}

// Only the experiment decides whether a request is a valid transition.
// No status or field from the tested process steers the reference.
func (s *script) expect(command, status string, number int) {
	x := reply{Status: status, View: s.snapshot()}
	if command == "plan" {
		x.Plan = &s.profile.plan
	}
	if number > 0 {
		x.Receipt = &s.history[number-1]
	}
	raw, e := json.Marshal(x)
	if e != nil {
		panic(e)
	}
	s.want = append(s.want, raw)
	s.input.WriteString(command)
	s.input.WriteByte('\n')
}

func (s *script) decide(slot int, back bool) receipt {
	r := receipt{Step: len(s.history) + 1, Before: s.job(slot)}
	if s.phase != "open" || back && r.Before.Stage == 1 {
		panic("invalid reference script")
	}
	x := &s.lines[slot-1]
	b := r.Before
	if back {
		r.Action, r.Kind = "return", "return"
		x.progress = (b.Stage - 2) * b.Total
		x.back++
		s.returns++
	} else {
		r.Action = "advance"
		r.Added = min(s.profile.Per, b.Total-b.Checked)
		x.progress += r.Added
		switch {
		case x.progress == len(s.profile.Stages)*b.Total:
			r.Kind = "archive"
			*x = line{completed: x.completed + 1, extra: x.back > 0}
		case x.progress%b.Total == 0:
			r.Kind = "forward"
		default:
			r.Kind = "partial"
		}
	}
	r.After = s.job(slot)
	s.history = append(s.history, r)
	if r.Step == s.limit {
		s.phase = "exhausted"
	}
	s.expect(fmt.Sprintf("%d %d %s", r.Step, slot, r.Action), "ok", r.Step)
	return r
}

func (s *script) stop() {
	if s.phase == "open" {
		s.phase = "stopped"
	}
	s.expect("stop", s.phase, 0)
}
