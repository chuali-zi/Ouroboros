package edge

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// DefaultMaxDivertIPs is the default sliding-window ceiling on unique IPs
	// diverted to the decoy before the circuit breaker trips Fail-Open.
	DefaultMaxDivertIPs = 50

	// DefaultBreakerWindow is the sliding-window duration for shadow-diversion tracking.
	DefaultBreakerWindow = 300 * time.Second

	// DefaultVerdictCacheTTL is the TTL for cached Console IP verdicts.
	DefaultVerdictCacheTTL = 60 * time.Second

	// MaxVerdictCacheEntries caps the in-memory VerdictCache size.
	MaxVerdictCacheEntries = 4096
)

// Breaker protects production traffic from mass shadow-diversion misconfigurations
// using a sliding-window unique-IP cap. When tripped, AllowDivert returns false
// and traffic degrades Fail-Open to the production origin until the cooldown expires.
type Breaker struct {
	mu           sync.Mutex
	maxDivertIPs int
	window       time.Duration
	clock        func() time.Time
	active       map[string]time.Time
	openUntil    time.Time
}

// NewBreaker creates a sliding-window circuit breaker for shadow diversion.
func NewBreaker(maxDivertIPs int, window time.Duration, clock func() time.Time) *Breaker {
	if maxDivertIPs <= 0 {
		maxDivertIPs = DefaultMaxDivertIPs
	}
	if window <= 0 {
		window = DefaultBreakerWindow
	}
	if clock == nil {
		clock = time.Now
	}
	return &Breaker{
		maxDivertIPs: maxDivertIPs,
		window:       window,
		clock:        clock,
		active:       make(map[string]time.Time, min(maxDivertIPs, 64)),
	}
}

func (b *Breaker) pruneLocked(now time.Time) {
	for ip, ts := range b.active {
		if !now.Before(ts.Add(b.window)) {
			delete(b.active, ip)
		}
	}
}

// AllowDivert decides whether ip may be shadow-diverted to the decoy.
// It prunes expired entries, honors an open trip cooldown, refreshes already
// tracked IPs, and trips Fail-Open if admitting a new IP would exceed maxDivertIPs.
func (b *Breaker) AllowDivert(ip string) bool {
	if b == nil {
		return true
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock()
	b.pruneLocked(now)

	if !b.openUntil.IsZero() {
		if now.Before(b.openUntil) {
			return false
		}
		b.openUntil = time.Time{}
	}

	if _, exists := b.active[ip]; exists {
		b.active[ip] = now
		return true
	}

	if len(b.active) >= b.maxDivertIPs {
		b.openUntil = now.Add(b.window)
		return false
	}

	b.active[ip] = now
	return true
}

// IsOpen reports whether the circuit breaker is currently tripped.
func (b *Breaker) IsOpen() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	return !b.openUntil.IsZero() && now.Before(b.openUntil)
}

// UniqueCount returns the number of unique IPs currently tracked within the active window.
func (b *Breaker) UniqueCount() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(b.clock())
	return len(b.active)
}

type verdictCacheEntry struct {
	verdict   engine.Verdict
	expiresAt time.Time
	updatedAt time.Time
}

// VerdictCache is a bounded, TTL-expiring, goroutine-safe cache of Console verdicts
// warmed by both on-demand RPC lookups and the real-time SSE verdict stream.
type VerdictCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	clock      func() time.Time
	entries    map[string]verdictCacheEntry
}

// NewVerdictCache constructs a bounded TTL cache for IP verdicts.
func NewVerdictCache(ttl time.Duration, maxEntries int, clock func() time.Time) *VerdictCache {
	if ttl <= 0 {
		ttl = DefaultVerdictCacheTTL
	}
	if maxEntries <= 0 {
		maxEntries = MaxVerdictCacheEntries
	}
	if clock == nil {
		clock = time.Now
	}
	return &VerdictCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		clock:      clock,
		entries:    make(map[string]verdictCacheEntry, min(maxEntries, 128)),
	}
}

func cloneVerdict(v engine.Verdict) engine.Verdict {
	v.CorrelatedIPs = slices.Clone(v.CorrelatedIPs)
	return v
}

func (c *VerdictCache) pruneExpiredLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
		}
	}
}

// Get returns a cached verdict for ip if present and unexpired.
func (c *VerdictCache) Get(ip string) (engine.Verdict, bool) {
	if c == nil || ip == "" {
		return engine.Verdict{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	e, ok := c.entries[ip]
	if !ok {
		return engine.Verdict{}, false
	}
	if !now.Before(e.expiresAt) {
		delete(c.entries, ip)
		return engine.Verdict{}, false
	}
	return cloneVerdict(e.verdict), true
}

// Set stores or refreshes the verdict for ip, pruning expired items and evicting
// the oldest entry if the cache is at capacity.
func (c *VerdictCache) Set(ip string, v engine.Verdict) {
	if c == nil {
		return
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	if _, exists := c.entries[ip]; !exists && len(c.entries) >= c.maxEntries {
		c.pruneExpiredLocked(now)
		if len(c.entries) >= c.maxEntries {
			var oldestKey string
			var oldestTime time.Time
			first := true
			for k, e := range c.entries {
				if first || e.updatedAt.Before(oldestTime) || (e.updatedAt.Equal(oldestTime) && k < oldestKey) {
					oldestKey = k
					oldestTime = e.updatedAt
					first = false
				}
			}
			if !first {
				delete(c.entries, oldestKey)
			}
		}
	}

	c.entries[ip] = verdictCacheEntry{
		verdict:   cloneVerdict(v),
		expiresAt: now.Add(c.ttl),
		updatedAt: now,
	}
}

// Len returns the number of unexpired cached verdicts.
func (c *VerdictCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(c.clock())
	return len(c.entries)
}
