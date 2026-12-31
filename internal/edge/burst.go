package edge

import (
	"math/bits"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAutoDivertBurst disables per-IP burst auto-diversion by default (0 = off).
	DefaultAutoDivertBurst = 0

	// MinAutoDivertBurst is the minimum active per-IP burst threshold.
	MinAutoDivertBurst = 1

	// MaxAutoDivertBurst caps the per-IP burst threshold.
	MaxAutoDivertBurst = 10000

	// DefaultAutoDivertWindow is the default dual-window sliding counter interval.
	DefaultAutoDivertWindow = 10 * time.Second

	// MinAutoDivertWindow is the minimum CLI sliding-window duration.
	MinAutoDivertWindow = time.Second

	// MaxAutoDivertWindow is the maximum CLI sliding-window duration.
	MaxAutoDivertWindow = 5 * time.Minute

	// DefaultAutoDivertTTL is the default latch duration once an IP triggers burst auto-diversion.
	DefaultAutoDivertTTL = 60 * time.Second

	// MinAutoDivertTTL is the minimum CLI auto-diversion latch TTL.
	MinAutoDivertTTL = time.Second

	// MaxAutoDivertTTL is the maximum CLI auto-diversion latch TTL.
	MaxAutoDivertTTL = time.Hour

	// MaxBurstTrackedIPs caps the in-memory O(1) LRU IP tracking table.
	MaxBurstTrackedIPs = 4096
)

type burstEntry struct {
	ip          string
	prevCount   int
	currCount   int
	windowStart time.Time
	divertUntil time.Time
	prev        *burstEntry
	next        *burstEntry
}

// BurstTracker performs bounded O(1) per-IP sliding-window reconnaissance burst
// detection using a dual-window linear-decay counter backed by an intrusive
// doubly-linked list LRU (maxEntries cap, default 4096).
//
// Locking invariant: BurstTracker.mu is strictly flat and must never be nested
// with Breaker.mu, Proxy.reloadMu, or VerdictCache.mu.
type BurstTracker struct {
	mu         sync.Mutex
	threshold  int
	window     time.Duration
	ttl        time.Duration
	maxEntries int
	clock      func() time.Time
	entries    map[string]*burstEntry
	head       *burstEntry
	tail       *burstEntry
}

// NewBurstTracker constructs a bounded per-IP burst tracker.
// When threshold <= 0, it returns nil so callers retain a zero-overhead disabled
// fast path. Active thresholds are clamped to [MinAutoDivertBurst, MaxAutoDivertBurst].
// Non-positive window, ttl, or maxEntries fall back to their defaults; nil clock
// defaults to time.Now.
func NewBurstTracker(threshold int, window, ttl time.Duration, maxEntries int, clock func() time.Time) *BurstTracker {
	if threshold <= 0 {
		return nil
	}
	if threshold < MinAutoDivertBurst {
		threshold = MinAutoDivertBurst
	}
	if threshold > MaxAutoDivertBurst {
		threshold = MaxAutoDivertBurst
	}
	if window <= 0 {
		window = DefaultAutoDivertWindow
	}
	if ttl <= 0 {
		ttl = DefaultAutoDivertTTL
	}
	if maxEntries <= 0 {
		maxEntries = MaxBurstTrackedIPs
	}
	if clock == nil {
		clock = time.Now
	}
	return &BurstTracker{
		threshold:  threshold,
		window:     window,
		ttl:        ttl,
		maxEntries: maxEntries,
		clock:      clock,
		entries:    make(map[string]*burstEntry, min(maxEntries, 128)),
	}
}

// Observe records one request for ip and reports whether ip should be
// automatically shadow-diverted. Empty IPs return false. Once an IP's
// linearly-weighted dual-window count reaches threshold, it latches for ttl.
// Steady-state calls run in O(1) time with zero heap allocations.
func (b *BurstTracker) Observe(ip string) bool {
	if b == nil {
		return false
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock()

	if e, ok := b.entries[ip]; ok {
		b.moveToFrontLocked(e)

		if !e.divertUntil.IsZero() {
			if now.Before(e.divertUntil) {
				return true
			}
			// Latch expired: clear prior burst state so ip recovers cleanly.
			e.divertUntil = time.Time{}
			e.prevCount = 0
			e.currCount = 0
			e.windowStart = now
		}

		elapsed := now.Sub(e.windowStart)
		if elapsed < 0 {
			e.windowStart = now
			elapsed = 0
		} else if elapsed >= b.window {
			rem := elapsed - b.window
			if rem < b.window {
				e.prevCount = e.currCount
				e.currCount = 0
				e.windowStart = e.windowStart.Add(b.window)
				elapsed = rem
			} else {
				e.prevCount = 0
				e.currCount = 0
				e.windowStart = now
				elapsed = 0
			}
		}

		e.currCount++
		if exceedsThreshold(e.currCount, e.prevCount, b.threshold, b.window, elapsed) {
			e.divertUntil = now.Add(b.ttl)
			return true
		}
		return false
	}

	var e *burstEntry
	if len(b.entries) >= b.maxEntries {
		e = b.tail
		delete(b.entries, e.ip)
		b.removeLocked(e)
	} else {
		e = &burstEntry{}
	}
	e.ip = ip
	e.prevCount = 0
	e.currCount = 1
	e.windowStart = now
	e.divertUntil = time.Time{}
	e.prev = nil
	e.next = nil

	b.entries[ip] = e
	b.pushFrontLocked(e)

	if b.threshold <= 1 {
		e.divertUntil = now.Add(b.ttl)
		return true
	}
	return false
}

// TrackedCount lazily prunes expired IP buckets and returns the number of
// currently active tracked IPs.
func (b *BurstTracker) TrackedCount() int {
	if b == nil {
		return 0
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock()
	for e := b.tail; e != nil; {
		prev := e.prev
		if b.isExpiredLocked(e, now) {
			delete(b.entries, e.ip)
			b.removeLocked(e)
		}
		e = prev
	}
	return len(b.entries)
}

func (b *BurstTracker) isExpiredLocked(e *burstEntry, now time.Time) bool {
	if !e.divertUntil.IsZero() {
		return !now.Before(e.divertUntil)
	}
	elapsed := now.Sub(e.windowStart)
	return elapsed >= b.window && elapsed-b.window >= b.window
}

func (b *BurstTracker) pushFrontLocked(e *burstEntry) {
	e.prev = nil
	e.next = b.head
	if b.head != nil {
		b.head.prev = e
	} else {
		b.tail = e
	}
	b.head = e
}

func (b *BurstTracker) removeLocked(e *burstEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		b.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		b.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (b *BurstTracker) moveToFrontLocked(e *burstEntry) {
	if b.head == e {
		return
	}
	b.removeLocked(e)
	b.pushFrontLocked(e)
}

// exceedsThreshold evaluates curr + prev*(window-elapsed)/window >= threshold
// with exact 128-bit integer arithmetic (zero float rounding, zero overflow).
func exceedsThreshold(curr, prev, threshold int, window, elapsed time.Duration) bool {
	if curr >= threshold {
		return true
	}
	if prev <= 0 {
		return false
	}
	rem := window - elapsed
	if rem <= 0 {
		return false
	}
	need := uint64(threshold - curr)
	lhsHi, lhsLo := bits.Mul64(uint64(prev), uint64(rem))
	rhsHi, rhsLo := bits.Mul64(need, uint64(window))
	return lhsHi > rhsHi || (lhsHi == rhsHi && lhsLo >= rhsLo)
}
