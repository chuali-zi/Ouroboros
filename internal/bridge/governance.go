package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

// maxSafeTTLDays caps direct time.Duration multiplication to prevent int64
// nanosecond overflow (~292 years = 106,751 days).
const maxSafeTTLDays = 100000

// GovernanceDoc represents the structured retirement view of a Zhuying
// governance.json document. Unknown top-level and per-item fields are ignored
// when parsing for auto-retire evaluation.
type GovernanceDoc struct {
	UpdatedAt string                    `json:"updatedAt,omitempty"`
	Items     map[string]GovernanceItem `json:"items"`
}

// GovernanceItem describes per-finding governance lifecycle metadata supporting
// both camelCase (Zhuying native) and snake_case field names.
type GovernanceItem struct {
	Status           string `json:"status,omitempty"`
	Retired          bool   `json:"retired,omitempty"`
	Owner            string `json:"owner,omitempty"`
	ReviewConclusion string `json:"reviewConclusion,omitempty"`
	RetiredAt        string `json:"retiredAt,omitempty"`
	RetiredReason    string `json:"retiredReason,omitempty"`
	ExpiresAt        string `json:"expiresAt,omitempty"`
	TTLDays          int    `json:"ttlDays,omitempty"`
	CreatedAt        string `json:"createdAt,omitempty"`
	UpdatedAt        string `json:"updatedAt,omitempty"`
}

// UnmarshalJSON parses a GovernanceDoc accepting both updatedAt and updated_at
// while rejecting non-object JSON payloads.
func (d *GovernanceDoc) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("governance document must be a JSON object")
	}
	var wire struct {
		UpdatedAt  string                    `json:"updatedAt"`
		UpdatedAtS string                    `json:"updated_at"`
		Items      map[string]GovernanceItem `json:"items"`
	}
	if err := json.Unmarshal(trimmed, &wire); err != nil {
		return err
	}
	if wire.UpdatedAt != "" {
		if _, err := parseRFC3339(wire.UpdatedAt); err != nil {
			return fmt.Errorf("governance updatedAt %q: %w", wire.UpdatedAt, err)
		}
	}
	if wire.UpdatedAtS != "" {
		if _, err := parseRFC3339(wire.UpdatedAtS); err != nil {
			return fmt.Errorf("governance updated_at %q: %w", wire.UpdatedAtS, err)
		}
	}
	items := wire.Items
	if items == nil {
		items = make(map[string]GovernanceItem)
	}
	*d = GovernanceDoc{
		UpdatedAt: firstNonEmpty(strings.TrimSpace(wire.UpdatedAt), strings.TrimSpace(wire.UpdatedAtS)),
		Items:     items,
	}
	return nil
}

// UnmarshalJSON parses a GovernanceItem accepting both camelCase and snake_case
// lifecycle fields and validating malformed timestamps or negative TTL values.
func (it *GovernanceItem) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("governance item must be a JSON object")
	}
	var wire struct {
		Status            string `json:"status"`
		Retired           bool   `json:"retired"`
		Owner             string `json:"owner"`
		ReviewConclusion  string `json:"reviewConclusion"`
		ReviewConclusionS string `json:"review_conclusion"`
		RetiredAt         string `json:"retiredAt"`
		RetiredAtS        string `json:"retired_at"`
		RetiredReason     string `json:"retiredReason"`
		RetiredReasonS    string `json:"retired_reason"`
		ExpiresAt         string `json:"expiresAt"`
		ExpiresAtS        string `json:"expires_at"`
		TTLDays           *int   `json:"ttlDays"`
		TTLDaysS          *int   `json:"ttl_days"`
		CreatedAt         string `json:"createdAt"`
		CreatedAtS        string `json:"created_at"`
		UpdatedAt         string `json:"updatedAt"`
		UpdatedAtS        string `json:"updated_at"`
	}
	if err := json.Unmarshal(trimmed, &wire); err != nil {
		return err
	}

	for _, pair := range []struct {
		name string
		val  string
	}{
		{"retiredAt", wire.RetiredAt},
		{"retired_at", wire.RetiredAtS},
		{"expiresAt", wire.ExpiresAt},
		{"expires_at", wire.ExpiresAtS},
		{"createdAt", wire.CreatedAt},
		{"created_at", wire.CreatedAtS},
		{"updatedAt", wire.UpdatedAt},
		{"updated_at", wire.UpdatedAtS},
	} {
		if strings.TrimSpace(pair.val) != "" {
			if _, err := parseRFC3339(pair.val); err != nil {
				return fmt.Errorf("invalid %s %q: %w", pair.name, pair.val, err)
			}
		}
	}

	ttl := 0
	if wire.TTLDays != nil {
		if *wire.TTLDays < 0 {
			return fmt.Errorf("ttlDays must be >= 0, got %d", *wire.TTLDays)
		}
		ttl = *wire.TTLDays
	}
	if wire.TTLDaysS != nil {
		if *wire.TTLDaysS < 0 {
			return fmt.Errorf("ttl_days must be >= 0, got %d", *wire.TTLDaysS)
		}
		if wire.TTLDays == nil {
			ttl = *wire.TTLDaysS
		}
	}

	*it = GovernanceItem{
		Status:           strings.TrimSpace(wire.Status),
		Retired:          wire.Retired,
		Owner:            strings.TrimSpace(wire.Owner),
		ReviewConclusion: firstNonEmpty(strings.TrimSpace(wire.ReviewConclusion), strings.TrimSpace(wire.ReviewConclusionS)),
		RetiredAt:        firstNonEmpty(strings.TrimSpace(wire.RetiredAt), strings.TrimSpace(wire.RetiredAtS)),
		RetiredReason:    firstNonEmpty(strings.TrimSpace(wire.RetiredReason), strings.TrimSpace(wire.RetiredReasonS)),
		ExpiresAt:        firstNonEmpty(strings.TrimSpace(wire.ExpiresAt), strings.TrimSpace(wire.ExpiresAtS)),
		TTLDays:          ttl,
		CreatedAt:        firstNonEmpty(strings.TrimSpace(wire.CreatedAt), strings.TrimSpace(wire.CreatedAtS)),
		UpdatedAt:        firstNonEmpty(strings.TrimSpace(wire.UpdatedAt), strings.TrimSpace(wire.UpdatedAtS)),
	}
	return nil
}

// LoadGovernanceFile reads a governance JSON file (rejecting symlinks and
// bounding size to MaxIngestBytes) and parses/validates its contents.
func LoadGovernanceFile(path string) (*GovernanceDoc, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("governance path is empty")
	}
	raw, err := readNoSymlinkFileBounded(trimmed, MaxIngestBytes)
	if err != nil {
		return nil, err
	}
	return ParseGovernanceBytes(raw)
}

// ParseGovernanceBytes validates UTF-8, unmarshals a governance JSON payload,
// and verifies all lifecycle timestamps and TTL constraints.
func ParseGovernanceBytes(raw []byte) (*GovernanceDoc, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("governance document is empty")
	}
	if int64(len(raw)) > MaxIngestBytes {
		return nil, fmt.Errorf("governance size %d exceeds limit %d", len(raw), MaxIngestBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("governance document is not valid UTF-8")
	}
	var doc GovernanceDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse governance JSON: %w", err)
	}
	if err := ValidateGovernance(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// ValidateGovernance checks all RFC 3339 timestamps and TTL constraints on a
// GovernanceDoc, including documents constructed programmatically in Go.
func ValidateGovernance(doc *GovernanceDoc) error {
	if doc == nil {
		return nil
	}
	if strings.TrimSpace(doc.UpdatedAt) != "" {
		if _, err := parseRFC3339(doc.UpdatedAt); err != nil {
			return fmt.Errorf("governance updatedAt %q: %w", doc.UpdatedAt, err)
		}
	}
	for _, id := range sortedKeys(doc.Items) {
		item := doc.Items[id]
		if item.TTLDays < 0 {
			return fmt.Errorf("governance item %q: ttlDays must be >= 0, got %d", id, item.TTLDays)
		}
		for _, pair := range []struct {
			name string
			val  string
		}{
			{"expiresAt", item.ExpiresAt},
			{"createdAt", item.CreatedAt},
			{"updatedAt", item.UpdatedAt},
			{"retiredAt", item.RetiredAt},
		} {
			if strings.TrimSpace(pair.val) != "" {
				if _, err := parseRFC3339(pair.val); err != nil {
					return fmt.Errorf("governance item %q invalid %s %q: %w", id, pair.name, pair.val, err)
				}
			}
		}
	}
	return nil
}

// ApplyGovernance filters active findings against governance retirement rules
// at reference time now. Retired findings are removed from the returned active
// slice and emitted in the retired slice.
func ApplyGovernance(findings []Finding, gov *GovernanceDoc, now time.Time) ([]Finding, []RetiredFinding) {
	if gov == nil || len(gov.Items) == 0 || len(findings) == 0 {
		return findings, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	remaining := make([]Finding, 0, len(findings))
	var retired []RetiredFinding
	for _, f := range findings {
		if rf, ok := evaluateFindingRetirement(f, gov, now); ok {
			retired = append(retired, rf)
			continue
		}
		remaining = append(remaining, f)
	}
	return remaining, retired
}

func evaluateFindingRetirement(f Finding, gov *GovernanceDoc, now time.Time) (RetiredFinding, bool) {
	if gov == nil || len(gov.Items) == 0 {
		return RetiredFinding{}, false
	}
	item, ok := gov.Items[f.ID]
	if !ok {
		return RetiredFinding{}, false
	}

	statusNorm := strings.ToLower(strings.TrimSpace(item.Status))
	nowStr := now.UTC().Format(time.RFC3339)

	// Rule 1: explicit terminal status or retired boolean flag.
	switch statusNorm {
	case "fixed", "resolved", "verified_fixed":
		return RetiredFinding{
			FindingID: f.ID,
			Title:     f.Title,
			RoutePath: f.RoutePath,
			Status:    "fixed",
			Reason:    firstNonEmpty(item.RetiredReason, fmt.Sprintf("governance status=%s", statusNorm)),
			RetiredAt: firstNonEmpty(item.RetiredAt, item.UpdatedAt, nowStr),
			ExpiresAt: item.ExpiresAt,
		}, true
	case "retired":
		return RetiredFinding{
			FindingID: f.ID,
			Title:     f.Title,
			RoutePath: f.RoutePath,
			Status:    "retired",
			Reason:    firstNonEmpty(item.RetiredReason, "governance status=retired"),
			RetiredAt: firstNonEmpty(item.RetiredAt, item.UpdatedAt, nowStr),
			ExpiresAt: item.ExpiresAt,
		}, true
	}
	if item.Retired {
		return RetiredFinding{
			FindingID: f.ID,
			Title:     f.Title,
			RoutePath: f.RoutePath,
			Status:    "retired",
			Reason:    firstNonEmpty(item.RetiredReason, "governance retired=true"),
			RetiredAt: firstNonEmpty(item.RetiredAt, item.UpdatedAt, nowStr),
			ExpiresAt: item.ExpiresAt,
		}, true
	}

	// Rule 2: explicit expiresAt / expires_at timestamp reached (!now.Before(expiresAt)).
	if strings.TrimSpace(item.ExpiresAt) != "" {
		if exp, err := parseRFC3339(item.ExpiresAt); err == nil && !now.Before(exp) {
			expStr := exp.UTC().Format(time.RFC3339)
			return RetiredFinding{
				FindingID: f.ID,
				Title:     f.Title,
				RoutePath: f.RoutePath,
				Status:    "expired",
				Reason:    firstNonEmpty(item.RetiredReason, fmt.Sprintf("governance expiresAt %s reached", expStr)),
				RetiredAt: firstNonEmpty(item.RetiredAt, nowStr),
				ExpiresAt: expStr,
			}, true
		}
	}

	// Rule 3: ttlDays / ttl_days > 0 with a valid createdAt or updatedAt anchor.
	if item.TTLDays > 0 {
		baseStr := firstNonEmpty(strings.TrimSpace(item.CreatedAt), strings.TrimSpace(item.UpdatedAt))
		if baseStr != "" {
			if base, err := parseRFC3339(baseStr); err == nil {
				expired, exp := checkTTLExpired(base, item.TTLDays, now)
				if expired {
					expStr := exp.UTC().Format(time.RFC3339)
					return RetiredFinding{
						FindingID: f.ID,
						Title:     f.Title,
						RoutePath: f.RoutePath,
						Status:    "expired",
						Reason:    firstNonEmpty(item.RetiredReason, fmt.Sprintf("governance ttlDays=%d elapsed since %s", item.TTLDays, base.UTC().Format(time.RFC3339))),
						RetiredAt: firstNonEmpty(item.RetiredAt, nowStr),
						ExpiresAt: expStr,
					}, true
				}
			}
		}
	}

	// Rule 4: status=open (or unrecognized active state) without expiration -> keep active.
	return RetiredFinding{}, false
}

func checkTTLExpired(base time.Time, ttlDays int, now time.Time) (bool, time.Time) {
	if ttlDays <= maxSafeTTLDays {
		exp := base.Add(time.Duration(ttlDays) * 24 * time.Hour)
		return !now.Before(exp), exp
	}
	// Overflow-safe comparison for very large TTL values (> ~273 years).
	if now.Before(base) {
		return false, time.Time{}
	}
	elapsedSecs := now.Unix() - base.Unix()
	ttlSecs := int64(ttlDays) * 86400
	if ttlSecs/86400 != int64(ttlDays) {
		// int64 second overflow -> effectively infinite TTL.
		return false, time.Time{}
	}
	if elapsedSecs > ttlSecs {
		return true, base.UTC().AddDate(0, 0, ttlDays)
	}
	if elapsedSecs == ttlSecs && now.Nanosecond() >= base.Nanosecond() {
		return true, base.UTC().AddDate(0, 0, ttlDays)
	}
	return false, time.Time{}
}

func parseRFC3339(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("empty RFC 3339 timestamp")
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// readNoSymlinkFileBounded reads a regular non-symlink file up to limit bytes
// with Lstat + SameFile verification to harden against symlink attacks and TOCTOU.
func readNoSymlinkFileBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%q size %d exceeds %d byte limit", path, info.Size(), limit)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > limit {
		return nil, fmt.Errorf("%q changed while opening", path)
	}

	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, limit)
	}
	return b, nil
}
