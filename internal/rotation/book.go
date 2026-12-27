// Package rotation keeps a bounded, per-visitor ledger over a reviewed
// synthetic workflow. A finished job is replaced by exactly one job in
// the same line. It is independent of the regular one-ticket ledger.
package rotation

import (
	"errors"
	"slices"
)

const (
	Window       = 8
	MaxLines     = 32
	MaxSteps     = 1_000_000
	DefaultLimit = 64
)

type Status string

const (
	OK        Status = "ok"
	Open      Status = "open"
	Stopped   Status = "stopped"
	Exhausted Status = "exhausted"
	Replayed  Status = "replayed"
	Conflict  Status = "conflict"
	Expired   Status = "expired"
	Missing   Status = "missing"
	Gap       Status = "gap"
	Start     Status = "start"
	Invalid   Status = "invalid"
)

// Job is the only live ticket on its line. Its source points to the last
// archive, not to a promise that its receipt is still in the recent window.
type Job struct {
	Slot    int  `json:"slot"`
	ID      int  `json:"id"`
	Source  int  `json:"source"`
	Stage   int  `json:"stage"`
	Total   int  `json:"total"`
	Checked int  `json:"checked"`
	Returns int  `json:"returns"`
	Carried bool `json:"carried"`
}

type Receipt struct {
	Step   int    `json:"step"`
	Action string `json:"action"`
	Kind   string `json:"kind"`
	Added  int    `json:"added"`
	Before Job    `json:"before"`
	After  Job    `json:"after"`
}

type View struct {
	Phase    Status `json:"phase"`
	Step     int    `json:"step"`
	Limit    int    `json:"limit"`
	Archived int    `json:"archived"`
	Returns  int    `json:"returns"`
	Jobs     []Job  `json:"jobs"`
}

// Book has no growable per-visitor log. A single caller serializes actions
// for each visitor, either a native line reader or one browser event loop.
type Book struct {
	rules                          *Rules
	step, limit, archived, returns int
	stopped                        bool
	jobs                           [MaxLines]Job
	recent                         [Window]Receipt
}

func (rules *Rules) New(limit int) (*Book, error) {
	if limit < 1 || limit > MaxSteps || rules == nil || len(rules.plan.Lines) == 0 {
		return nil, errors.New("invalid rotation configuration or limit")
	}
	b := &Book{rules: rules, limit: limit}
	for i := range rules.plan.Lines {
		b.jobs[i] = rules.open(i+1, 0, false)
	}
	return b, nil
}

// Number each line independently of activity on other lines. The first
// job on line one can demonstrate a complete cycle in one pass per stage.
// One document slot is reserved for a prior return on all later jobs.
func (r *Rules) open(slot, previous int, carried bool) Job {
	n := len(r.plan.Lines)
	id := slot
	if previous != 0 {
		id = previous + n
	}
	completed := (id - slot) / n
	span := r.plan.MaxPending - 1
	total := 1 + (r.offset+completed+3*(slot-1))%span
	if completed == 0 && slot == 1 {
		total = r.plan.PerCheck
	}
	if carried {
		total++
	}
	return Job{Slot: slot, ID: id, Source: previous, Stage: 1, Total: total, Carried: carried}
}

func (b *Book) phase() Status {
	if b.stopped {
		return Stopped
	}
	if b.step == b.limit {
		return Exhausted
	}
	return Open
}

func (b *Book) View() View {
	return View{Phase: b.phase(), Step: b.step, Limit: b.limit, Archived: b.archived, Returns: b.returns,
		Jobs: slices.Clone(b.jobs[:len(b.rules.plan.Lines)])}
}

func (b *Book) Stop() Status {
	if b.phase() == Open {
		b.stopped = true
	}
	return b.phase()
}

func (b *Book) Read(step int) (Receipt, Status) {
	switch {
	case step <= 0:
		return Receipt{}, Invalid
	case step > b.step:
		return Receipt{}, Missing
	case b.step-step >= Window:
		return Receipt{}, Expired
	default:
		return b.recent[(step-1)%Window], OK
	}
}

// Decide applies a single explicit decision atomically. A retry precedes
// terminal checks so the last accepted action can always be confirmed.
func (b *Book) Decide(step, slot int, action string) (Receipt, Status) {
	if step <= 0 || slot < 1 || slot > len(b.rules.plan.Lines) || (action != "advance" && action != "return") {
		return Receipt{}, Invalid
	}
	if step <= b.step {
		r, s := b.Read(step)
		if s != OK {
			return Receipt{}, s
		}
		if r.Before.Slot != slot || r.Action != action {
			return Receipt{}, Conflict
		}
		return r, Replayed
	}
	if step != b.step+1 {
		return Receipt{}, Gap
	}
	if p := b.phase(); p != Open {
		return Receipt{}, p
	}

	j := b.jobs[slot-1]
	r := Receipt{Step: step, Before: j}
	switch action {
	case "return":
		if j.Stage == 1 {
			return Receipt{}, Start
		}
		r.Kind, r.Action = "return", "return"
		j.Stage--
		j.Checked = 0
		j.Returns++
		b.returns++
	case "advance":
		r.Action = "advance"
		r.Added = min(b.rules.plan.PerCheck, j.Total-j.Checked)
		j.Checked += r.Added
		switch {
		case j.Checked < j.Total:
			r.Kind = "partial"
		case j.Stage < len(b.rules.plan.Stages):
			r.Kind = "forward"
			j.Stage++
			j.Checked = 0
		default:
			r.Kind = "archive"
			b.archived++
			j = b.rules.open(j.Slot, j.ID, j.Returns > 0)
		}
	}
	r.After = j
	b.jobs[slot-1] = j
	b.step = step
	b.recent[(step-1)%Window] = r
	return r, OK
}
