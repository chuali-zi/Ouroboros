// Package scene compiles a validated synthetic Helios Cloud Ops scenario,
// derives O(1) deterministic cloud entities at arbitrary causal depth, and
// implements the stateless HMAC-SHA256 HoneyToken codec. It performs zero IO.
package scene

import (
	"crypto/sha256"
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
)

type ServiceSpec struct {
	Slug    string `json:"slug"`
	Name    string `json:"name"`
	Owner   string `json:"owner"`
	Port    int    `json:"port"`
	Summary string `json:"summary"`
}

type LureAccount struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Scope    string `json:"scope"`
}

type Profile struct {
	Version       string        `json:"version"`
	Product       string        `json:"product"`
	Org           string        `json:"org"`
	Domain        string        `json:"domain"`
	ServerHeader  string        `json:"server_header"`
	TokenPrefix   string        `json:"token_prefix"`
	Seed          uint32        `json:"seed"`
	DeepLoopDepth int           `json:"deep_loop_depth"`
	Regions       []string      `json:"regions"`
	Tiers         []string      `json:"tiers"`
	Services      []ServiceSpec `json:"services"`
	LureAccounts  []LureAccount `json:"lure_accounts"`
}

// World holds the compiled, immutable scenario configuration. Once compiled,
// a World is safe for concurrent use without locks.
type World struct {
	profile Profile
	id      string
}

func validText(s string, maxLen int) bool {
	if s == "" || s != strings.TrimSpace(s) || utf8.RuneCountInString(s) > maxLen {
		return false
	}
	if strings.ContainsAny(s, "<>") {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}

func validSlug(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return false
		}
	}
	return s[0] != '-' && s[len(s)-1] != '-'
}

func validPrefix(s string) bool {
	if len(s) < 2 || len(s) > 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func validDomain(s string) bool {
	if len(s) < 3 || len(s) > 96 || s != strings.TrimSpace(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}

// Compile validates a closed-schema scenario JSON document and builds an immutable World.
func Compile(raw []byte) (*World, error) {
	if len(raw) > MaxConfigBytes {
		return nil, errors.New("scenario exceeds 32 KiB")
	}
	var p Profile
	if err := safejson.Decode(raw, &p); err != nil {
		return nil, fmt.Errorf("scenario: %w", err)
	}
	if !validText(p.Version, 32) || !validText(p.Product, 64) || !validText(p.Org, 96) {
		return nil, errors.New("invalid version, product, or org")
	}
	if !validDomain(p.Domain) {
		return nil, errors.New("invalid domain")
	}
	if !validText(p.ServerHeader, 64) {
		return nil, errors.New("invalid server_header")
	}
	if !validPrefix(p.TokenPrefix) {
		return nil, errors.New("token_prefix must be 2..8 lowercase alphanumeric characters")
	}
	if p.Seed == 0 {
		return nil, errors.New("seed must be non-zero")
	}
	if p.DeepLoopDepth < 2 || p.DeepLoopDepth > 64 {
		return nil, errors.New("deep_loop_depth must be 2..64")
	}
	if len(p.Regions) < 1 || len(p.Regions) > 16 {
		return nil, errors.New("regions must have 1..16 entries")
	}
	seen := make(map[string]bool, len(p.Regions))
	for _, r := range p.Regions {
		if !validSlug(r, 2, 32) || seen[r] {
			return nil, fmt.Errorf("invalid or duplicate region %q", r)
		}
		seen[r] = true
	}
	if len(p.Tiers) < 2 || len(p.Tiers) > 16 {
		return nil, errors.New("tiers must have 2..16 entries")
	}
	seen = make(map[string]bool, len(p.Tiers))
	for _, t := range p.Tiers {
		if !validSlug(t, 2, 32) || seen[t] {
			return nil, fmt.Errorf("invalid or duplicate tier %q", t)
		}
		seen[t] = true
	}
	if len(p.Services) < 2 || len(p.Services) > 32 {
		return nil, errors.New("services must have 2..32 entries")
	}
	seen = make(map[string]bool, len(p.Services))
	for i, svc := range p.Services {
		if !validSlug(svc.Slug, 2, 32) || seen[svc.Slug] {
			return nil, fmt.Errorf("service %d has invalid or duplicate slug", i+1)
		}
		if !validText(svc.Name, 64) || !validText(svc.Owner, 48) || !validText(svc.Summary, 160) {
			return nil, fmt.Errorf("service %d has invalid name, owner, or summary", i+1)
		}
		if svc.Port < 1 || svc.Port > 65535 {
			return nil, fmt.Errorf("service %d port must be 1..65535", i+1)
		}
		seen[svc.Slug] = true
	}
	if len(p.LureAccounts) < 1 || len(p.LureAccounts) > 16 {
		return nil, errors.New("lure_accounts must have 1..16 entries")
	}
	seen = make(map[string]bool, len(p.LureAccounts))
	for i, acc := range p.LureAccounts {
		if !validSlug(acc.Username, 2, 32) || seen[acc.Username] {
			return nil, fmt.Errorf("lure_account %d has invalid or duplicate username", i+1)
		}
		if !validText(acc.Role, 32) || !validText(acc.Scope, 96) {
			return nil, fmt.Errorf("lure_account %d has invalid role or scope", i+1)
		}
		seen[acc.Username] = true
	}
	digest := sha256.Sum256(raw)
	return &World{profile: p, id: hex.EncodeToString(digest[:8])}, nil
}

func (w *World) ID() string                  { return w.id }
func (w *World) Version() string             { return w.profile.Version }
func (w *World) Product() string             { return w.profile.Product }
func (w *World) Org() string                 { return w.profile.Org }
func (w *World) Domain() string              { return w.profile.Domain }
func (w *World) ServerHeader() string        { return w.profile.ServerHeader }
func (w *World) TokenPrefix() string         { return w.profile.TokenPrefix }
func (w *World) Seed() uint32                { return w.profile.Seed }
func (w *World) DeepLoopDepth() int          { return w.profile.DeepLoopDepth }
func (w *World) Regions() []string           { return append([]string(nil), w.profile.Regions...) }
func (w *World) Tiers() []string             { return append([]string(nil), w.profile.Tiers...) }
func (w *World) Services() []ServiceSpec     { return append([]ServiceSpec(nil), w.profile.Services...) }
func (w *World) LureAccounts() []LureAccount { return append([]LureAccount(nil), w.profile.LureAccounts...) }
