package scene

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"
)

const (
	MinEpochInterval  = time.Minute
	MaxEpochInterval  = 24 * time.Hour
	DefaultEpochGrace = 2
	MaxEpochGrace     = 6
)

// EpochSlot holds the derived prefix, moving-target API mount path, and signing
// key for a single time epoch.
type EpochSlot struct {
	Index      int64
	Prefix     string
	APIMount   string
	SigningKey [32]byte
}

// EpochWindow holds the active epoch slot plus a bounded fixed-size array of
// previous grace slots for zero-drop moving-target prefix and route rotation,
// as well as an optional static-prefix fallback slot restricted strictly to
// offline ChannelCanary tokens.
type EpochWindow struct {
	Enabled      bool
	Interval     time.Duration
	Current      EpochSlot
	Grace        [MaxEpochGrace]EpochSlot
	GraceLen     int
	CanaryActive bool
	Canary       EpochSlot
}

// NewStaticEpochWindow builds a disabled EpochWindow pinned to the scenario's
// static token prefix, master signing key, and native /api/v1 mount.
func NewStaticEpochWindow(basePrefix string, masterKey [32]byte) *EpochWindow {
	return &EpochWindow{
		Enabled:  false,
		Interval: 0,
		Current: EpochSlot{
			Index:      0,
			Prefix:     basePrefix,
			APIMount:   "/api/v1",
			SigningKey: masterKey,
		},
	}
}

// WithCanaryKey attaches the domain-isolated static-prefix canary verification
// slot to ew and returns ew for chaining. Call before publishing ew across
// goroutines. Fallback verification strictly accepts only ChannelCanary tokens.
func (ew *EpochWindow) WithCanaryKey(basePrefix string, canaryKey [32]byte) *EpochWindow {
	if ew == nil {
		return nil
	}
	if basePrefix == "" {
		ew.CanaryActive = false
		ew.Canary = EpochSlot{}
		return ew
	}
	ew.CanaryActive = true
	ew.Canary = EpochSlot{
		Index:      0,
		Prefix:     basePrefix,
		APIMount:   "/api/v1",
		SigningKey: canaryKey,
	}
	return ew
}

func epochIndexAt(at time.Time, interval time.Duration) int64 {
	if interval <= 0 {
		return 0
	}
	iv := int64(interval)
	ns := at.UnixNano()
	if ns >= 0 {
		return ns / iv
	}
	// Floor division for negative timestamps.
	return (ns - iv + 1) / iv
}

func deriveEpochSlot(basePrefix string, masterKey [32]byte, idx int64) EpochSlot {
	var idxBuf [8]byte
	binary.BigEndian.PutUint64(idxBuf[:], uint64(idx))

	keyMAC := hmac.New(sha256.New, masterKey[:])
	keyMAC.Write([]byte("epoch-key|"))
	keyMAC.Write(idxBuf[:])
	var slotKey [32]byte
	copy(slotKey[:], keyMAC.Sum(nil))

	mtdMAC := hmac.New(sha256.New, masterKey[:])
	mtdMAC.Write([]byte("epoch-mtd|"))
	mtdMAC.Write(idxBuf[:])
	d := mtdMAC.Sum(nil)

	stem := basePrefix
	if len(stem) > 3 {
		stem = stem[:3]
	}
	prefix := stem + hex.EncodeToString(d[:2])
	apiMount := "/api/e" + hex.EncodeToString(d[2:5])

	return EpochSlot{
		Index:      idx,
		Prefix:     prefix,
		APIMount:   apiMount,
		SigningKey: slotKey,
	}
}

// DeriveEpochWindow deterministically derives the active and grace EpochSlots
// for the given timestamp, interval, and grace count. When interval <= 0 it
// returns a static disabled EpochWindow.
func DeriveEpochWindow(basePrefix string, masterKey [32]byte, at time.Time, interval time.Duration, grace int) *EpochWindow {
	if interval <= 0 {
		return NewStaticEpochWindow(basePrefix, masterKey)
	}
	if grace < 0 {
		grace = 0
	}
	if grace > MaxEpochGrace {
		grace = MaxEpochGrace
	}
	idx := epochIndexAt(at, interval)
	ew := &EpochWindow{
		Enabled:  true,
		Interval: interval,
		Current:  deriveEpochSlot(basePrefix, masterKey, idx),
		GraceLen: grace,
	}
	for i := 0; i < grace; i++ {
		ew.Grace[i] = deriveEpochSlot(basePrefix, masterKey, idx-int64(i+1))
	}
	return ew
}

// MatchAPIRoute matches either the native /api/v1/ prefix (epochLag 0) or an
// active/grace moving-target /api/e<6hex>/ mount (epochLag 0..GraceLen).
func (ew *EpochWindow) MatchAPIRoute(normPath string) (rel string, epochLag int, matched bool) {
	if strings.HasPrefix(normPath, "/api/v1/") {
		return strings.TrimPrefix(normPath, "/api/v1/"), 0, true
	}
	if ew == nil || !ew.Enabled {
		return "", 0, false
	}
	curPrefix := ew.Current.APIMount + "/"
	if strings.HasPrefix(normPath, curPrefix) {
		return strings.TrimPrefix(normPath, curPrefix), 0, true
	}
	for i := 0; i < ew.GraceLen; i++ {
		gPrefix := ew.Grace[i].APIMount + "/"
		if strings.HasPrefix(normPath, gPrefix) {
			return strings.TrimPrefix(normPath, gPrefix), i + 1, true
		}
	}
	return "", 0, false
}

// ExtractRawTokenWindow extracts a HoneyToken candidate matching the active
// epoch prefix, any retained grace slot prefix, or the static canary prefix
// when CanaryActive is enabled.
func ExtractRawTokenWindow(ew *EpochWindow, raw string) string {
	if ew == nil || raw == "" {
		return ""
	}
	if tok := ExtractRawToken(ew.Current.Prefix, raw); tok != "" {
		return tok
	}
	if ew.Enabled {
		for i := 0; i < ew.GraceLen; i++ {
			if tok := ExtractRawToken(ew.Grace[i].Prefix, raw); tok != "" {
				return tok
			}
		}
	}
	if ew.CanaryActive && ew.Canary.Prefix != "" {
		if tok := ExtractRawToken(ew.Canary.Prefix, raw); tok != "" {
			return tok
		}
	}
	return ""
}

// VerifyAnyTokenWindow verifies a multi-format HoneyToken against the current
// epoch slot, all grace slots, and (when CanaryActive is set) the domain-isolated
// static canary slot strictly restricted to ChannelCanary tokens (epochLag = 0).
func VerifyAnyTokenWindow(ew *EpochWindow, raw string) (claims TokenClaims, format string, epochLag int, ok bool) {
	if ew == nil || raw == "" {
		return TokenClaims{}, "", 0, false
	}
	if cl, fmtName, valid := VerifyAnyToken(ew.Current.Prefix, ew.Current.SigningKey, raw); valid {
		return cl, fmtName, 0, true
	}
	if ew.Enabled {
		for i := 0; i < ew.GraceLen; i++ {
			slot := ew.Grace[i]
			if cl, fmtName, valid := VerifyAnyToken(slot.Prefix, slot.SigningKey, raw); valid {
				return cl, fmtName, i + 1, true
			}
		}
	}
	if ew.CanaryActive && ew.Canary.Prefix != "" {
		if cl, fmtName, valid := VerifyAnyToken(ew.Canary.Prefix, ew.Canary.SigningKey, raw); valid && cl.Channel == ChannelCanary {
			return cl, fmtName, 0, true
		}
	}
	return TokenClaims{}, "", 0, false
}
