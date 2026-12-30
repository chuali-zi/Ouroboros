package engine

import (
	"slices"
	"sync"
)

const (
	MaxVerdictSubscribers    = 16
	VerdictSubscriberBufSize = 64
)

// verdictHub manages bounded, non-blocking live Verdict subscribers.
// Strict lock invariant: verdictHub.mu is NEVER acquired while holding Store.mu
// or Campaign.serial, and Store.mu / Campaign.serial are NEVER acquired while
// holding verdictHub.mu. Both sends and channel closes happen strictly under
// verdictHub.mu to eliminate send-on-closed and double-close panics.
type verdictHub struct {
	mu     sync.Mutex
	closed bool
	nextID uint64
	subs   map[uint64]chan Verdict
}

func cloneVerdict(v Verdict) Verdict {
	v.CorrelatedIPs = slices.Clone(v.CorrelatedIPs)
	return v
}

// SubscribeVerdicts registers a bounded non-blocking subscriber for real-time
// Verdict updates. It returns ok=false when the hub is closed or has reached
// MaxVerdictSubscribers. The returned unsubscribe function is idempotent.
func (s *Store) SubscribeVerdicts() (ch <-chan Verdict, unsubscribe func(), ok bool) {
	h := &s.verdictHub
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.subs) >= MaxVerdictSubscribers {
		return nil, func() {}, false
	}
	if h.subs == nil {
		h.subs = make(map[uint64]chan Verdict)
	}
	h.nextID++
	id := h.nextID
	sub := make(chan Verdict, VerdictSubscriberBufSize)
	h.subs[id] = sub

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if existing, exists := h.subs[id]; exists {
				delete(h.subs, id)
				close(existing)
			}
		})
	}
	return sub, unsub, true
}

// ActiveVerdicts sweeps expired campaigns and federated verdicts under Store.mu
// and returns a sorted, deduplicated Verdict slice for every unique IP present
// in active campaigns or active federated verdicts, along with the current
// active campaign count.
func (s *Store) ActiveVerdicts() (verdicts []Verdict, activeCampaigns int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())

	activeCampaigns = len(s.live)
	seen := make(map[string]bool, activeCampaigns+len(s.fedVerdicts))
	ips := make([]string, 0, activeCampaigns+len(s.fedVerdicts))
	for _, c := range s.live {
		for _, w := range c.summary.Workers {
			if w.IP != "" && !seen[w.IP] {
				seen[w.IP] = true
				ips = append(ips, w.IP)
			}
		}
	}
	for ip := range s.fedVerdicts {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	slices.Sort(ips)

	verdicts = make([]Verdict, 0, len(ips))
	for _, ip := range ips {
		verdicts = append(verdicts, s.verdictForIPLocked(ip))
	}
	return verdicts, activeCampaigns
}

// CloseVerdictStreams idempotently closes all active verdict subscriber channels
// so streaming handlers unblock immediately during graceful shutdown.
func (s *Store) CloseVerdictStreams() {
	h := &s.verdictHub
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for id, sub := range h.subs {
		delete(h.subs, id)
		close(sub)
	}
}

// VerdictSubscriberCount returns the current number of active live Verdict
// subscribers, acquiring only verdictHub.mu.
func (s *Store) VerdictSubscriberCount() int {
	h := &s.verdictHub
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// VerdictDroppedCount returns the strictly monotonic count of Verdict updates
// dropped due to full subscriber channel buffers.
func (s *Store) VerdictDroppedCount() uint64 {
	return s.verdictDropped.Load()
}

// publishVerdicts fans out verdict snapshots to all live subscribers without
// blocking. Slow subscribers drop the newest verdict when their buffer is full.
// Must ONLY be called outside Store.mu and Campaign.serial.
func (s *Store) publishVerdicts(verdicts []Verdict) {
	if len(verdicts) == 0 {
		return
	}
	h := &s.verdictHub
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.subs) == 0 {
		return
	}
	for _, v := range verdicts {
		for _, sub := range h.subs {
			select {
			case sub <- cloneVerdict(v):
			default:
				s.verdictDropped.Add(1)
			}
		}
	}
}
