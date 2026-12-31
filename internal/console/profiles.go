package console

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	defaultAgentProfilesRateLimit  = 60
	defaultAgentProfilesRateWindow = 10 * time.Second
	maxAgentProfilesQueryBytes     = 160
)

// SetAgentProfilesRateLimit configures the fixed-window rate limit for
// GET|HEAD /control/agent-profiles. Non-positive values clamp to defaults
// (60 req / 10s).
func (c *Console) SetAgentProfilesRateLimit(limit int, window time.Duration) {
	if c == nil {
		return
	}
	if limit <= 0 {
		limit = defaultAgentProfilesRateLimit
	}
	if window <= 0 {
		window = defaultAgentProfilesRateWindow
	}
	c.profilesLimiter.configure(limit, window)
}

// parseAgentProfilesQuery validates raw query parameters for
// GET|HEAD /control/agent-profiles using strict byte-level checks. Only an
// empty query or a single ?campaign=<id> parameter (<= 160 bytes total) is
// accepted.
func parseAgentProfilesQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	if len(rawQuery) > maxAgentProfilesQueryBytes {
		return "", errors.New("agent-profiles query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == '?' || b == ';' || b == '%' || b == '+' || b == '&' {
			return "", errors.New("agent-profiles query contains disallowed character")
		}
	}
	key, val, ok := strings.Cut(rawQuery, "=")
	if !ok || key != "campaign" || val == "" || strings.ContainsRune(val, '=') {
		return "", errors.New("invalid agent-profiles query parameter")
	}
	if !isValidCampaignFilter(val) {
		return "", errors.New("invalid campaign filter")
	}
	return val, nil
}

func agentProfilesQueryHash(campaignFilter string) string {
	sum := sha256.Sum256([]byte("campaign=" + campaignFilter))
	return hex.EncodeToString(sum[:8])
}

// handleAgentProfiles serves GET|HEAD /control/agent-profiles with a strict
// 6-stage security pipeline:
//  1. Method check: GET and HEAD only (else 405 + Allow: GET, HEAD)
//  2. Request hygiene: reject ForceQuery, IsAbs, RawPath, non-zero body/TE (400)
//  3. Pre-Auth: c.authorize(w, r) strictly before rate limit, query parse, or ETag (401/403)
//  4. Dedicated zero-goroutine rate limiter: 60 req / 10s default (429 + Retry-After: 1; HEAD has no body)
//  5. Strict byte-level query validation: optional single ?campaign=<id> (400)
//  6. Single Store.SnapshotSince + engine.ClassifyAgentProfiles, query-scoped weak ETag / 304,
//     X-Ouroboros-Autonomous-Agents header, Content-Length, and GET-only JSON body.
func (c *Console) handleAgentProfiles(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	// 1. Method gate (GET | HEAD only).
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 2. Request hygiene checks.
	if r.URL.ForceQuery || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 3. Pre-Auth: strictly precede rate limit, query parsing, and ETag exposure.
	if !c.authorize(w, r) {
		return
	}

	// 4. Dedicated zero-goroutine fixed-window rate limiter.
	if !c.profilesLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		}
		return
	}

	// 5. Strict byte-level query validation (optional ?campaign=<id>).
	campaignFilter, err := parseAgentProfilesQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 6. Single Store.SnapshotSince + query-scoped weak ETag / 304 + deterministic classification.
	qhash := agentProfilesQueryHash(campaignFilter)
	prefix := "profiles-v1-" + qhash + "-"
	prior := validator(r.Header)
	priorSnap := ""
	if strings.HasPrefix(prior, prefix) {
		priorSnap = strings.TrimPrefix(prior, prefix)
	}

	snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
	profilesTag := prefix + snapStamp
	h.Set("ETag", `W/"`+profilesTag+`"`)
	if !changed && prior == profilesTag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	report := engine.ClassifyAgentProfiles(snap, campaignFilter)
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(report); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	body := buf.Bytes()

	h.Set("X-Ouroboros-Autonomous-Agents", strconv.Itoa(report.Summary.AutonomousAgents))
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}
