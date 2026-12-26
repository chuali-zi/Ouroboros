// Package scene turns a finite, validated set of rules into a navigable
// synthetic workflow. It knows nothing about HTTP, traffic or evaluation.
package scene

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/safejson"
)

const (
	MaxConfigBytes = 32 << 10
	MaxBatches     = 512
	Lanes          = 2
)

type Stage struct {
	Title  string   `json:"title"`
	Checks []string `json:"checks"`
	Note   string   `json:"note"`
}
type Profile struct {
	Inventory *InventoryRules `json:"inventory,omitempty"`
	Followup  *FollowupRules  `json:"followup,omitempty"`
	Trail     *TrailRules     `json:"trail,omitempty"`
	Version   string          `json:"version"`
	Title     string          `json:"title"`
	Site      string          `json:"site"`
	Seed      uint32          `json:"seed"`
	Cycles    int             `json:"cycles"`
	Lines     []string        `json:"lines"`
	Stages    []Stage         `json:"stages"`
}
type Location struct {
	Batch int
	Lane  int
}

// World indexes names only. Pages, relationships, and derived labels are
// reconstructed as needed. Once compiled, a World is safe for concurrent use.
type World struct {
	profile Profile
	id      string
	ids     []names
	byID    map[string]Location
}
type names struct {
	batch    string
	tickets  [Lanes]string
	receipts [Lanes]string
}

func validText(s string, max int) bool {
	return s != "" && s == strings.TrimSpace(s) && utf8.RuneCountInString(s) <= max &&
		!strings.ContainsAny(s, "<>&") && strings.IndexFunc(s, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}
func Compile(raw []byte) (*World, error) {
	if len(raw) > MaxConfigBytes {
		return nil, errors.New("scenario exceeds 32 KiB")
	}
	var p Profile
	if err := safejson.Decode(raw, &p); err != nil {
		return nil, fmt.Errorf("scenario: %w", err)
	}
	if !validText(p.Version, 32) || !validText(p.Site, 40) || !validText(p.Title, 32) || p.Seed == 0 {
		return nil, errors.New("invalid version, title, site, or seed")
	}
	if len(p.Stages) < 2 || len(p.Stages) > 12 || p.Cycles < 1 || p.Cycles > MaxBatches/len(p.Stages) {
		return nil, errors.New("expected 2..12 stages, 1 or more cycles and at most 512 batches")
	}
	if len(p.Lines) < 1 || len(p.Lines) > 64 {
		return nil, errors.New("expected 1..64 equipment lines")
	}
	seen := map[string]bool{}
	for _, line := range p.Lines {
		if !validText(line, 32) || seen[line] {
			return nil, errors.New("invalid or duplicate line")
		}
		seen[line] = true
	}
	seen = map[string]bool{}
	for i, st := range p.Stages {
		if !validText(st.Title, 24) || seen[st.Title] || !validText(st.Note, 120) || len(st.Checks) != Lanes || st.Checks[0] == st.Checks[1] {
			return nil, fmt.Errorf("stage %d needs a unique label, a note and two distinct checks", i+1)
		}
		seen[st.Title] = true
		for _, item := range st.Checks {
			if !validText(item, 48) {
				return nil, fmt.Errorf("invalid check in stage %d", i+1)
			}
		}
	}
	if err := p.Followup.validate(); err != nil {
		return nil, err
	}
	if err := p.Trail.validate(); err != nil {
		return nil, err
	}
	if err := p.Inventory.validate(p); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	n := p.Cycles * len(p.Stages)
	w := &World{profile: p, id: hex.EncodeToString(digest[:8]), ids: make([]names, n), byID: make(map[string]Location, n*(1+2*Lanes))}
	for i := range w.ids {
		b := &w.ids[i]
		b.batch = w.name('B', i)
		w.byID[b.batch] = Location{i, -1}
		for j := 0; j < Lanes; j++ {
			b.tickets[j] = w.name('W', i*Lanes+j)
			b.receipts[j] = w.name('R', i*Lanes+j)
			w.byID[b.tickets[j]] = Location{i, j}
			w.byID[b.receipts[j]] = Location{i, j}
		}
	}
	return w, nil
}
func (w *World) Title() string   { return w.profile.Title }
func (w *World) Site() string    { return w.profile.Site }
func (w *World) Version() string { return w.profile.Version }
func (w *World) ID() string      { return w.id }
func (w *World) Count() int      { return len(w.ids) }
func (w *World) StageCount() int { return len(w.profile.Stages) }
func (w *World) name(prefix byte, i int) string {
	// Index suffix guarantees uniqueness even if two display prefixes coincide.
	h := w.mix(int(prefix), i)
	return fmt.Sprintf("%c-%02d%04d", prefix, h%90+10, i+1)
}
func (w *World) mix(domain, index int) uint32 {
	var data [12]byte
	binary.BigEndian.PutUint32(data[:4], w.profile.Seed)
	binary.BigEndian.PutUint32(data[4:8], uint32(domain))
	binary.BigEndian.PutUint32(data[8:], uint32(index))
	digest := sha256.Sum256(data[:])
	return binary.BigEndian.Uint32(digest[:4])
}
func (w *World) Ref(id string) (Location, bool) { x, ok := w.byID[id]; return x, ok }
func (w *World) asset(i int) string {
	cycle := i / w.StageCount()
	return w.profile.Lines[int(w.mix(0, cycle)%uint32(len(w.profile.Lines)))]
}
func (w *World) stage(i int) Stage { return w.profile.Stages[i%w.StageCount()] }
func (w *World) batch(i int) string {
	if i < 0 || i >= w.Count() {
		return ""
	}
	return w.ids[i].batch
}
func (w *World) ticket(i, j int) string {
	if i < 0 || i >= w.Count() {
		return ""
	}
	return w.ids[i].tickets[j]
}
