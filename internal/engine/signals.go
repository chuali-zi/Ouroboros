package engine

import (
	"slices"
	"time"
)

// These are observable facts, not confidence scores or attacker labels.
// A session can produce at most one signal of each kind.
const (
	FirstWrite    = "first_write"
	FirstReadback = "document_return"
	FirstClosure  = "handover_return"
	FirstSeries   = "repeat_order"
	SignalLimit   = 256
)

type Point struct {
	Step   int    `json:"step"`
	Object string `json:"object"`
}
type Signal struct {
	Seq       uint64    `json:"seq"`
	Event     uint64    `json:"event"`
	At        time.Time `json:"at"`
	Session   string    `json:"session"`
	ElapsedMS int64     `json:"elapsed_ms"`
	Rule      string    `json:"rule"`
	Evidence  []Point   `json:"evidence"`
}
type SignalFeed struct {
	Started  time.Time `json:"started"`
	Capacity int       `json:"capacity"`
	Latest   uint64    `json:"latest"`
	Missing  uint64    `json:"missing"`
	Reset    bool      `json:"reset"`
	Items    []Signal  `json:"items"`
}
type signalWindow struct {
	seq  uint64
	ring []Signal
}
type receiptState struct {
	written Point
	read    Point
	closed  bool
}
type observations struct {
	first, readback, closure, series bool
	// Indexed by the generated first-round ticket. At most one entry per
	// original decision. Discard these when the first repeated order is seen.
	orders map[string]Point
}

func (s *Store) signal(m *Summary, e *Event, rule string, path ...Point) {
	w := &s.marks
	if w.ring == nil {
		w.ring = make([]Signal, SignalLimit)
	}
	w.seq++
	w.ring[(w.seq-1)%SignalLimit] = Signal{Seq: w.seq, Event: s.seq + 1, At: e.At, ElapsedMS: max(0, e.At.Sub(m.Start).Milliseconds()), Session: m.ID, Rule: rule, Evidence: path}
}

func (s *Store) observeWrite(x *session, m *Summary, e *Event) {
	current := Point{e.Step, e.Object}
	x.progress[e.Related] = receiptState{written: current}
	o := &x.noted
	if !o.first {
		o.first = true
		s.signal(m, e, FirstWrite, current)
	}
	if !o.series {
		if e.Round == 0 && e.Issued != "" {
			if o.orders == nil {
				o.orders = make(map[string]Point)
			}
			o.orders[e.Issued] = current
		} else if e.Round == 1 {
			prev, ok := o.orders[e.Object]
			delete(o.orders, e.Object)
			if ok && e.Issued != "" {
				o.series = true
				o.orders = nil
				s.signal(m, e, FirstSeries, prev, current)
			}
		}
	}
}
func (s *Store) handoff(x *session, m *Summary, e *Event, id string) {
	if id == "" {
		return
	}
	p, ok := x.progress[id]
	if !ok || p.read.Step != 0 {
		return
	}
	p.read = Point{e.Step, e.Object}
	x.progress[id] = p
	e.Handoff = id
	m.Handoffs++
	s.total.Handoffs++
}
func (s *Store) closeReceipt(x *session, m *Summary, e *Event, id string) {
	if id == "" {
		return
	}
	p := x.progress[id]
	if p.read.Step == 0 || p.closed {
		return
	}
	p.closed = true
	x.progress[id] = p
	e.Closed = id
	m.Loops++
	s.total.Loops++
	if !x.noted.closure {
		x.noted.closure = true
		s.signal(m, e, FirstClosure, p.written, p.read, Point{e.Step, e.Object})
	}
}

// SignalsAfter returns a copy of the retained suffix. Numbers come from a
// dedicated sequence so unrelated activity cannot evict signal evidence.
func (s *Store) SignalsAfter(after uint64) SignalFeed {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.feedLocked(after)
}
func (s *Store) feedLocked(after uint64) SignalFeed {
	w := &s.marks
	f := SignalFeed{Started: s.started, Latest: w.seq, Capacity: SignalLimit, Reset: after > w.seq}
	if f.Reset {
		after = 0
	}
	n := min(w.seq-after, uint64(SignalLimit))
	f.Missing = w.seq - after - n
	f.Items = make([]Signal, n)
	for i := uint64(0); i < n; i++ {
		item := w.ring[(w.seq-n+i)%SignalLimit]
		item.Evidence = slices.Clone(item.Evidence)
		f.Items[i] = item
	}
	return f
}
