package engine

import (
	"slices"
	"time"
)

// Exact 7 active-defense signal rule identifiers and severities per v1.0 contract.
const (
	SignalReconLureHit         = "recon_lure_hit"
	SignalHoneyTokenIssued     = "honeytoken_issued"
	SignalHoneyTokenRedeemed   = "honeytoken_redeemed"
	SignalMultiWorkerCorrelate = "multi_worker_correlation"
	SignalStatefulChainPivot   = "stateful_chain_pivot"
	SignalDeepLoopEngaged      = "deep_loop_engaged"
	SignalExploitProbeCaptured = "exploit_probe_captured"

	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"

	SignalLimit         = 512
	maxProbesPerCamp    = 64
	maxDedupPerCategory = 512
)

type EvidencePoint struct {
	Step     int    `json:"step"`
	WorkerID string `json:"worker_id"`
	Action   string `json:"action"`
	Object   string `json:"object"`
}

type Signal struct {
	Seq          uint64          `json:"seq"`
	EventSeq     uint64          `json:"event_seq"`
	At           time.Time       `json:"at"`
	CampaignID   string          `json:"campaign_id"`
	WorkerID     string          `json:"worker_id"`
	IP           string          `json:"ip"`
	Rule         string          `json:"rule"`
	Severity     string          `json:"severity"`
	Summary      string          `json:"summary"`
	HoneyTokenID string          `json:"honeytoken_id,omitempty"`
	Depth        int             `json:"depth"`
	ElapsedMS    int64           `json:"elapsed_ms"`
	Evidence     []EvidencePoint `json:"evidence"`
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

// RuleSeverity maps each canonical active-defense signal rule to its severity.
func RuleSeverity(rule string) string {
	switch rule {
	case SignalReconLureHit, SignalHoneyTokenIssued:
		return SeverityLow
	case SignalHoneyTokenRedeemed, SignalExploitProbeCaptured:
		return SeverityMedium
	case SignalStatefulChainPivot:
		return SeverityHigh
	case SignalMultiWorkerCorrelate, SignalDeepLoopEngaged:
		return SeverityCritical
	default:
		return SeverityLow
	}
}

type dedupState struct {
	recon      map[string]bool
	issued     map[string]bool
	redeemed   map[string]bool
	correlated map[string]bool
	pivots     map[int]bool
	deep       map[int]bool
	probes     map[string]bool
}

func newDedupState() dedupState {
	return dedupState{
		recon:      make(map[string]bool),
		issued:     make(map[string]bool),
		redeemed:   make(map[string]bool),
		correlated: make(map[string]bool),
		pivots:     make(map[int]bool),
		deep:       make(map[int]bool),
		probes:     make(map[string]bool),
	}
}

func (d *dedupState) markString(m map[string]bool, key string, limit int) bool {
	if m[key] {
		return false
	}
	if len(m) >= limit {
		return false
	}
	m[key] = true
	return true
}

func (d *dedupState) markInt(m map[int]bool, key int, limit int) bool {
	if m[key] {
		return false
	}
	if len(m) >= limit {
		return false
	}
	m[key] = true
	return true
}

func (s *Store) appendSignalLocked(sig Signal) Signal {
	w := &s.marks
	if w.ring == nil {
		w.ring = make([]Signal, SignalLimit)
	}
	w.seq++
	sig.Seq = w.seq
	sig.Evidence = slices.Clone(sig.Evidence)
	w.ring[(w.seq-1)%SignalLimit] = sig
	return sig
}

// SignalsAfter returns a copy of the retained suffix after the given cursor.
func (s *Store) SignalsAfter(after uint64) SignalFeed {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.feedLocked(after)
}

func (s *Store) feedLocked(after uint64) SignalFeed {
	w := &s.marks
	f := SignalFeed{
		Started:  s.started,
		Capacity: SignalLimit,
		Latest:   w.seq,
		Reset:    after > w.seq,
	}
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
