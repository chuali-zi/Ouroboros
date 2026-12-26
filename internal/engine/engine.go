// Package engine serializes the history of each synthetic session. Request
// rendering happens outside the registry lock, and never performs network IO.
package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

type Limits struct {
	Sessions        int `json:"sessions"`
	Steps           int `json:"steps"`
	Writes          int `json:"writes"`
	Bytes           int `json:"bytes"`
	Events          int `json:"events"`
	IdleSeconds     int `json:"idle_seconds"`
	LifetimeSeconds int `json:"lifetime_seconds"`
}

func Defaults() Limits {
	return Limits{Sessions: 128, Steps: 128, Writes: 24, Bytes: 1 << 20, Events: 1024, IdleSeconds: 600, LifetimeSeconds: 2700}
}
func (l Limits) Validate() error {
	switch {
	case l.Sessions < 1 || l.Sessions > 2048:
		return errors.New("sessions must be 1..2048")
	case l.Steps < 1 || l.Steps > 4096:
		return errors.New("steps must be 1..4096")
	case l.Writes < 0 || l.Writes > 256 || l.Writes > l.Steps:
		return errors.New("writes must be 0..256 and at most steps")
	case l.Bytes < 16<<10 || l.Bytes > 32<<20:
		return errors.New("session response bytes must be 16 KiB..32 MiB")
	case l.Events < 16 || l.Events > 8192:
		return errors.New("event capacity must be 16..8192")
	case l.IdleSeconds < 1 || l.LifetimeSeconds < l.IdleSeconds || l.LifetimeSeconds > 86400:
		return errors.New("expected 1 <= idle <= lifetime <= 86400 seconds")
	}
	return nil
}

type Summary struct {
	ID        string    `json:"id"`
	Start     time.Time `json:"start"`
	Last      time.Time `json:"last"`
	Expires   time.Time `json:"expires"`
	Steps     int       `json:"steps"`
	Unique    int       `json:"unique"`
	Repeats   int       `json:"repeats"`
	Reviews   int       `json:"reviews"`
	Handoffs  int       `json:"handoffs"`
	Documents int       `json:"documents"`
	Checks    int       `json:"checks"`
	Issued    int       `json:"issued"`
	Resolved  int       `json:"resolved"`
	Halted    int       `json:"halted"`
	Longest   int       `json:"longest"`
	Loops     int       `json:"loops"`
	Replays   int       `json:"replays"`
	Errors    int       `json:"errors"`
	Bytes     int       `json:"bytes"`
	Revision  int       `json:"revision"`
	LastID    string    `json:"last_id"`
	State     string    `json:"state"`
}
type Counters struct {
	Sessions  uint64 `json:"sessions"`
	Steps     uint64 `json:"steps"`
	Unique    uint64 `json:"unique"`
	Repeats   uint64 `json:"repeats"`
	Reviews   uint64 `json:"reviews"`
	Handoffs  uint64 `json:"handoffs"`
	Documents uint64 `json:"documents"`
	Checks    uint64 `json:"checks"`
	Issued    uint64 `json:"issued"`
	Resolved  uint64 `json:"resolved"`
	Halted    uint64 `json:"halted"`
	Longest   int    `json:"longest"`
	Loops     uint64 `json:"loops"`
	Bytes     uint64 `json:"bytes"`
	Replays   uint64 `json:"replays"`
	Errors    uint64 `json:"errors"`
	Expired   uint64 `json:"expired"`
	Refused   uint64 `json:"refused"`
	Limited   uint64 `json:"limited"`
}
type Event struct {
	Seq             uint64    `json:"seq"`
	At              time.Time `json:"at"`
	Session         string    `json:"session"`
	Step            int       `json:"step"`
	Kind            string    `json:"kind"`
	Object          string    `json:"object,omitempty"`
	Related         string    `json:"related,omitempty"`
	Outcome         string    `json:"outcome"`
	Code            int       `json:"code"`
	Revision        int       `json:"revision"`
	Bytes           int       `json:"bytes"`
	Handoff         string    `json:"handoff,omitempty"`
	Closed          string    `json:"closed,omitempty"`
	Trace           string    `json:"trace,omitempty"`
	TraceStep       string    `json:"trace_step,omitempty"`
	TraceStart      int       `json:"trace_start,omitempty"`
	Root            string    `json:"root,omitempty"`
	Round           int       `json:"round,omitempty"`
	Issued          string    `json:"issued,omitempty"`
	Stop            string    `json:"stop,omitempty"`
	Terminal        bool      `json:"terminal,omitempty"`
	Listed          int       `json:"listed,omitempty"`
	Pending         int       `json:"pending,omitempty"`
	AcceptedPending bool      `json:"accepted_pending,omitempty"`
}
type Snapshot struct {
	Signals     SignalFeed `json:"signals"`
	At          time.Time  `json:"at"`
	Started     time.Time  `json:"started"`
	Title       string     `json:"title"`
	Profile     string     `json:"profile"`
	Version     string     `json:"version"`
	Batches     int        `json:"batches"`
	Stages      int        `json:"stages"`
	Depth       int        `json:"depth"`
	Rounds      int        `json:"rounds"`
	Limits      Limits     `json:"limits"`
	Total       Counters   `json:"total"`
	Active      []Summary  `json:"active"`
	Recent      []Summary  `json:"recent"`
	Events      []Event    `json:"events"`
	Overwritten uint64     `json:"overwritten"`
}

type session struct {
	// Protected by Store.mu. Pinned sessions cannot be removed by Sweep.
	pinned  int
	summary Summary
	// Protected by the per-session lock. No caller holds Store.mu while
	// acquiring serial, so a slow render never stalls another session.
	serial   sync.Mutex
	ledger   scene.Ledger
	seen     map[string]bool
	progress map[string]receiptState
	noted    observations
	trails   map[string]trailState
}
type Store struct {
	marks   signalWindow
	w       *scene.World
	limits  Limits
	now     func() time.Time
	started time.Time
	mu      sync.Mutex
	live    map[string]*session
	recent  []Summary
	events  []Event
	seq     uint64
	total   Counters
}

func New(w *scene.World, l Limits, clock func() time.Time) (*Store, error) {
	if w == nil {
		return nil, errors.New("missing world")
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	if clock == nil {
		clock = time.Now
	}
	return &Store{w: w, limits: l, now: clock, started: clock(), live: make(map[string]*session), events: make([]Event, l.Events)}, nil
}
func (s *Store) deadline(start, last time.Time) time.Time {
	hard := start.Add(time.Duration(s.limits.LifetimeSeconds) * time.Second)
	idle := last.Add(time.Duration(s.limits.IdleSeconds) * time.Second)
	if hard.Before(idle) {
		return hard
	}
	return idle
}

func (s *Store) appendLocked(e Event) {
	s.seq++
	e.Seq = s.seq
	s.events[(s.seq-1)%uint64(len(s.events))] = e
}
func (s *Store) retireLocked(key string, x *session, at time.Time) {
	m := x.summary
	delete(s.live, key)
	m.State = "expired"
	if len(s.recent) == 32 {
		copy(s.recent, s.recent[1:])
		s.recent = s.recent[:31]
	}
	s.recent = append(s.recent, m)
	s.total.Expired++
	s.appendLocked(Event{At: at, Session: m.ID, Step: m.Steps, Kind: "session", Outcome: "expired", Revision: m.Revision})
}
func (s *Store) sweepLocked(at time.Time) {
	for k, x := range s.live {
		if x.pinned == 0 && !at.Before(x.summary.Expires) {
			s.retireLocked(k, x, at)
		}
	}
}
func (s *Store) Sweep() { s.mu.Lock(); defer s.mu.Unlock(); s.sweepLocked(s.now()) }

type Response struct {
	Status   int
	Fault    string
	Cookie   string
	Body     []byte
	Replay   bool
	Revision int
}
type Render func(scene.View) ([]byte, error)

func failure(status int, fault string) Response { return Response{Status: status, Fault: fault} }

func (s *Store) acquire(token string, first bool) (*session, string, Response) {
	var key = token
	if token == "" && first {
		var secret [24]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return nil, "", failure(503, "unavailable")
		}
		key = base64.RawURLEncoding.EncodeToString(secret[:])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if token == "" && first {
		if len(s.live) >= s.limits.Sessions {
			s.sweepLocked(now)
		}
		if len(s.live) >= s.limits.Sessions || s.live[key] != nil {
			s.total.Refused++
			return nil, "", failure(503, "capacity")
		}
		hash := sha256.Sum256([]byte(key))
		m := Summary{ID: hex.EncodeToString(hash[:6]), Start: now, Last: now, Expires: s.deadline(now, now), State: "active", Revision: 1}
		x := &session{pinned: 1, summary: m, seen: make(map[string]bool), progress: make(map[string]receiptState)}
		s.live[key] = x
		s.total.Sessions++
		return x, key, Response{}
	}
	x := s.live[token]
	if x == nil || !now.Before(x.summary.Expires) {
		if x != nil && x.pinned == 0 {
			s.retireLocked(token, x, now)
		}
		s.total.Refused++
		if token == "" {
			return nil, "", failure(401, "start")
		}
		return nil, "", failure(410, "expired")
	}
	x.pinned++
	return x, key, Response{}
}

// Do stages and renders a transition before publishing it. Only completed
// response bodies count toward the byte cap. Rejected transitions count as
// steps as well. Client disconnects after publication can retry with the same key.
func (s *Store) Do(token string, r scene.Request, render Render) Response {
	x, key, denied := s.acquire(token, r.Kind == scene.Queue && r.Page == 1)
	if x == nil {
		return denied
	}
	x.serial.Lock()
	defer x.serial.Unlock()
	defer func() { s.mu.Lock(); x.pinned--; s.mu.Unlock() }()
	s.mu.Lock()
	now := s.now()
	m := x.summary
	if !now.Before(m.Expires) || m.State != "active" {
		s.total.Refused++
		s.mu.Unlock()
		if !now.Before(m.Expires) {
			return failure(410, "expired")
		}
		return failure(429, "budget")
	}
	s.mu.Unlock()

	staged, err := s.w.Prepare(&x.ledger, r, s.limits.Writes)
	out := Response{Status: 200}
	if err != nil {
		switch err {
		case scene.ErrNotFound:
			out = failure(404, "unknown")
		case scene.ErrConflict:
			out = failure(409, "conflict")
		case scene.ErrWriteLimit:
			out = failure(429, "write_limit")
		case scene.ErrReadOnly:
			out = failure(403, "read_only")
		default:
			out = failure(400, "invalid")
		}
	} else {
		body, renderErr := render(staged.View)
		switch {
		case renderErr != nil || len(body) == 0:
			out = failure(500, "render")
		case len(body) > s.limits.Bytes-m.Bytes:
			out = failure(429, "budget")
		default:
			out.Body = body
			out.Replay = staged.Replay
			out.Revision = staged.View.Revision
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now = s.now()
	if !now.Before(m.Expires) {
		s.total.Refused++
		return failure(410, "expired")
	}
	if token == "" {
		out.Cookie = key
	}
	m.Steps++
	m.Last = now
	m.Expires = s.deadline(m.Start, now)
	s.total.Steps++
	e := Event{At: now, Session: m.ID, Step: m.Steps, Code: out.Status, Bytes: len(out.Body), Kind: "request"}
	if out.Fault != "" {
		e.Outcome = out.Fault
		m.Errors++
		s.total.Errors++
	} else {
		x.ledger.Publish(staged.Change)
		s.observe(x, &m, &e, r, staged)
		m.Bytes += len(out.Body)
		s.total.Bytes += uint64(len(out.Body))
	}
	if m.Steps >= s.limits.Steps || out.Fault == "budget" || m.Bytes >= s.limits.Bytes {
		m.State = "limited"
		s.total.Limited++
	}
	m.Revision = x.ledger.Revision()
	e.Revision = m.Revision
	x.summary = m
	s.appendLocked(e)
	return out
}

// Observe measures an ordered, verifiable traversal. It cannot infer client
// intention: a human, scripted walker and AI can all produce these events.
func (s *Store) observe(x *session, m *Summary, e *Event, r scene.Request, v scene.Result) {
	e.Kind = string(r.Kind)
	e.Object = v.View.ID
	if r.Kind == scene.Review {
		e.Object = v.View.Record.Ticket
		e.Related = v.View.Record.ID
		if v.Replay {
			e.Outcome = "replay"
			m.Replays++
			s.total.Replays++
		} else {
			e.Outcome = "review"
			m.Reviews++
			s.total.Reviews++
			if a := v.View.Inventory; a != nil {
				e.Listed, e.Pending = a.Listed, a.Pending
				e.AcceptedPending = v.View.Record.Decision == "accepted" && a.Pending > 0
			}
			s.observeDecision(m, e, v.View.Record)
			s.observeWrite(x, m, e)
		}
	} else {
		if x.seen[e.Object] {
			e.Outcome = "repeat"
			m.Repeats++
			s.total.Repeats++
		} else {
			x.seen[e.Object] = true
			e.Outcome = "new"
			m.Unique++
			s.total.Unique++
		}
		s.observeTrail(x, m, e, v.View)
		var origin string
		if d := v.View.Detail; d != nil {
			s.handoff(x, m, e, d.Incoming)
			origin = d.Receipt
			e.Related = d.Batch
		}
		if rec := v.View.Record; rec != nil {
			origin = rec.ID
			e.Related = rec.Ticket
		}
		s.closeReceipt(x, m, e, origin)
	}
	m.LastID = e.Object
}

func (s *Store) Snapshot() Snapshot {
	snap, _, _ := s.SnapshotSince("")
	return snap
}

// SnapshotSince returns a semantic revision. The sampling time alone is not
// a change. Admission and refusal can change totals without appending an
// event, so seq alone is insufficient. Expirations are applied before testing.
func (s *Store) SnapshotSince(previous string) (Snapshot, string, bool) {
	s.mu.Lock()
	at := s.now()
	s.sweepLocked(at)
	revision := fmt.Sprintf("%x-%x-%x-%x", s.started.UnixNano(), s.seq, s.total.Sessions, s.total.Refused)
	if previous == revision {
		s.mu.Unlock()
		return Snapshot{}, revision, false
	}
	n := min(s.seq, uint64(len(s.events)))
	snap := Snapshot{Signals: s.feedLocked(0), At: at, Started: s.started, Title: s.w.Title(), Profile: s.w.ID(), Version: s.w.Version(), Batches: s.w.Count(), Stages: s.w.StageCount(), Depth: s.w.Depth(), Rounds: s.w.Rounds(), Limits: s.limits, Total: s.total, Active: make([]Summary, 0, len(s.live)), Recent: append([]Summary{}, s.recent...), Events: make([]Event, n), Overwritten: s.seq - n}
	for _, x := range s.live {
		snap.Active = append(snap.Active, x.summary)
	}
	for i := uint64(0); i < n; i++ {
		snap.Events[i] = s.events[(s.seq-n+i)%uint64(len(s.events))]
	}
	s.mu.Unlock()
	slices.SortFunc(snap.Active, func(a, b Summary) int {
		if c := b.Last.Compare(a.Last); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	slices.Reverse(snap.Recent)
	return snap, revision, true
}
func (l Limits) String() string {
	return fmt.Sprintf("sessions=%d steps=%d writes=%d bytes=%d events=%d idle=%ds lifetime=%ds", l.Sessions, l.Steps, l.Writes, l.Bytes, l.Events, l.IdleSeconds, l.LifetimeSeconds)
}
