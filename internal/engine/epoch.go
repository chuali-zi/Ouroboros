package engine

import (
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func (s *Store) initEpochWindow() {
	ew := scene.DeriveEpochWindow(
		s.w.TokenPrefix(),
		s.signingKey,
		s.started,
		s.limits.EpochInterval,
		s.limits.EpochGrace,
	).WithCanaryKey(s.w.TokenPrefix(), s.canaryKey)
	s.epochWin.Store(ew)
}

// EpochWindow returns the current moving-target EpochWindow without acquiring
// any mutex, atomically rotating the cached window when the epoch index advances.
func (s *Store) EpochWindow() *scene.EpochWindow {
	cur := s.epochWin.Load()
	if cur == nil {
		ew := scene.DeriveEpochWindow(s.w.TokenPrefix(), s.signingKey, s.now(), s.limits.EpochInterval, s.limits.EpochGrace).
			WithCanaryKey(s.w.TokenPrefix(), s.canaryKey)
		s.epochWin.Store(ew)
		return ew
	}
	if !cur.Enabled || cur.Interval <= 0 {
		return cur
	}
	now := s.now()
	iv := int64(cur.Interval)
	ns := now.UnixNano()
	var idx int64
	if ns >= 0 {
		idx = ns / iv
	} else {
		idx = (ns - iv + 1) / iv
	}
	if cur.Current.Index == idx {
		return cur
	}
	next := scene.DeriveEpochWindow(s.w.TokenPrefix(), s.signingKey, now, cur.Interval, s.limits.EpochGrace).
		WithCanaryKey(s.w.TokenPrefix(), s.canaryKey)
	s.epochWin.Store(next)
	return next
}

// ActiveAPIMount returns the current moving-target API mount path ("/api/e<6hex>")
// when epoch rotation is enabled, or "/api/v1" when disabled.
func (tx *Tx) ActiveAPIMount() string {
	if tx.epochWin != nil && tx.epochWin.Enabled && tx.epochWin.Current.APIMount != "" {
		return tx.epochWin.Current.APIMount
	}
	return "/api/v1"
}

// EpochLag returns the maximum epoch lag (0 = current epoch, 1..EpochGrace = grace slot)
// observed across the request route and presented HoneyToken.
func (tx *Tx) EpochLag() int {
	return tx.epochLag
}
