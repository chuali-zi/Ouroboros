package console

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// AttackNavigatorVersion identifies the official MITRE ATT&CK Navigator application version.
	AttackNavigatorVersion = "4.5"
	// AttackNavigatorLayerVersion identifies the official MITRE ATT&CK Navigator Layer Format version.
	AttackNavigatorLayerVersion = "4.5"
	// AttackNavigatorAttackVersion identifies the MITRE ATT&CK Enterprise major version (v15.1 -> "15").
	AttackNavigatorAttackVersion = "15"
	// AttackNavigatorDomain identifies the MITRE ATT&CK Enterprise matrix domain.
	AttackNavigatorDomain = "enterprise-attack"
	// AttackNavigatorSchemaVersion identifies the Ouroboros ATT&CK Navigator metadata schema.
	AttackNavigatorSchemaVersion = "ouroboros-attack-navigator-v1"
	// AttackNavigatorProductVersion identifies the Ouroboros release version recorded in Navigator metadata.
	AttackNavigatorProductVersion = "v8.1.0"
	// AttackNavigatorMediaType is the HTTP media type for MITRE ATT&CK Navigator JSON exports.
	AttackNavigatorMediaType = "application/json; charset=utf-8"

	defaultAttackNavigatorRateLimit  = 60
	defaultAttackNavigatorRateWindow = 10 * time.Second
	maxAttackNavigatorQueryBytes     = 160

	attackNavigatorDefaultName      = "Ouroboros Active-Defense ATT&CK Coverage"
	attackNavigatorSourceLive       = "console_live"
	attackNavigatorSortingScoreDesc = 3
	attackNavigatorTacticRowBg      = "#dddddd"
	maxAttackNavigatorCommentBytes  = 512
	maxAttackNavigatorDescBytes     = 512
	maxAttackNavigatorFilterBytes   = 160
	maxAttackNavigatorIndicatorLen  = 96
	maxAttackNavigatorCommentInds   = 5
)

// AttackNavigatorLayer is the official MITRE ATT&CK Navigator Layer Format v4.5
// document emitted by Ouroboros (100% isomorphic across offline forensics and
// the live observer console).
type AttackNavigatorLayer struct {
	Name                          string                     `json:"name"`
	Versions                      AttackNavigatorVersions    `json:"versions"`
	Domain                        string                     `json:"domain"`
	Description                   string                     `json:"description"`
	Filters                       AttackNavigatorFilters     `json:"filters"`
	Sorting                       int                        `json:"sorting"`
	Layout                        AttackNavigatorLayout      `json:"layout"`
	HideDisabled                  bool                       `json:"hideDisabled"`
	Techniques                    []AttackNavigatorTechnique `json:"techniques"`
	Gradient                      AttackNavigatorGradient    `json:"gradient"`
	LegendItems                   []AttackNavigatorLegend    `json:"legendItems"`
	Metadata                      []AttackNavigatorMetadata  `json:"metadata"`
	Links                         []AttackNavigatorLink      `json:"links"`
	ShowTacticRowBackground       bool                       `json:"showTacticRowBackground"`
	TacticRowBackground           string                     `json:"tacticRowBackground"`
	SelectTechniquesAcrossTactics bool                       `json:"selectTechniquesAcrossTactics"`
	SelectSubtechniquesWithParent bool                       `json:"selectSubtechniquesWithParent"`
	SelectVisibleTechniques       bool                       `json:"selectVisibleTechniques"`
}

// AttackNavigatorVersions declares ATT&CK, Navigator, and Layer Format versions.
type AttackNavigatorVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

// AttackNavigatorFilters specifies target ATT&CK Enterprise platforms.
type AttackNavigatorFilters struct {
	Platforms []string `json:"platforms"`
}

// AttackNavigatorLayout configures visual presentation in ATT&CK Navigator v4.5.
type AttackNavigatorLayout struct {
	Layout                string `json:"layout"`
	AggregateFunction     string `json:"aggregateFunction"`
	ShowID                bool   `json:"showID"`
	ShowName              bool   `json:"showName"`
	ShowAggregateScores   bool   `json:"showAggregateScores"`
	CountUnscored         bool   `json:"countUnscored"`
	ExpandedSubtechniques string `json:"expandedSubtechniques"`
}

// AttackNavigatorTechnique encodes one scored MITRE ATT&CK technique entry in
// the Navigator layer (strictly limited to the 14 frozen Ouroboros techniques).
type AttackNavigatorTechnique struct {
	TechniqueID       string                    `json:"techniqueID"`
	Tactic            string                    `json:"tactic"`
	Score             int                       `json:"score"`
	Color             string                    `json:"color"`
	Comment           string                    `json:"comment"`
	Enabled           bool                      `json:"enabled"`
	Metadata          []AttackNavigatorMetadata `json:"metadata"`
	ShowSubtechniques bool                      `json:"showSubtechniques"`
}

// AttackNavigatorGradient defines the 4-tier Navigator heatmap color ramp.
type AttackNavigatorGradient struct {
	Colors   []string `json:"colors"`
	MinValue int      `json:"minValue"`
	MaxValue int      `json:"maxValue"`
}

// AttackNavigatorLegend defines one legend band in the Navigator footer.
type AttackNavigatorLegend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}

// AttackNavigatorMetadata represents one ordered key/value metadata entry.
type AttackNavigatorMetadata struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AttackNavigatorLink represents an optional reference link in a Navigator layer.
type AttackNavigatorLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

var canonicalNavigatorPlatforms = []string{
	"Linux",
	"Windows",
	"macOS",
	"Containers",
	"IaaS",
	"SaaS",
	"Network",
	"PRE",
}

var canonicalNavigatorGradientColors = []string{
	"#91cf60",
	"#fee08b",
	"#fc8d59",
	"#d73027",
}

var canonicalNavigatorLegendItems = []AttackNavigatorLegend{
	{Label: "Low (1-34)", Color: "#91cf60"},
	{Label: "Medium (35-59)", Color: "#fee08b"},
	{Label: "High (60-79)", Color: "#fc8d59"},
	{Label: "Critical (80-100)", Color: "#d73027"},
}

var mitreTacticToNavigatorKebab = map[string]string{
	"Reconnaissance":      "reconnaissance",
	"Credential Access":   "credential-access",
	"Initial Access":      "initial-access",
	"Discovery":           "discovery",
	"Execution":           "execution",
	"Lateral Movement":    "lateral-movement",
	"Collection":          "collection",
	"Command and Control": "command-and-control",
	"Exfiltration":        "exfiltration",
}

var navigatorTacticBaseScore = map[string]int{
	"reconnaissance":      20,
	"discovery":           30,
	"credential-access":   45,
	"collection":          50,
	"initial-access":      60,
	"execution":           65,
	"command-and-control": 70,
	"lateral-movement":    75,
	"exfiltration":        80,
}

var navigatorExtraSecretMarkers = []sarifSensitiveMarker{
	{"session_secret=", '='},
	{"client_secret=", '='},
	{"private_key=", '='},
	{"credentials=", '='},
	{"credentials:", ':'},
	{"credential=", '='},
	{"credential:", ':'},
	{"maint_tok=", '='},
	{"id_token=", '='},
	{"hl_sid=", '='},
	{"token=", '='},
	{"token:", ':'},
	{"jwt=", '='},
	{"jwt:", ':'},
}

// SetAttackNavigatorRateLimit configures the fixed-window rate limit for
// GET|HEAD /control/export/attack-navigator.json. Non-positive values clamp
// to defaults (60 req / 10s).
func (c *Console) SetAttackNavigatorRateLimit(limit int, window time.Duration) {
	if c == nil {
		return
	}
	if limit <= 0 {
		limit = defaultAttackNavigatorRateLimit
	}
	if window <= 0 {
		window = defaultAttackNavigatorRateWindow
	}
	c.navigatorLimiter.configure(limit, window)
}

// parseAttackNavigatorQuery validates raw query parameters for
// GET|HEAD /control/export/attack-navigator.json using strict byte-level checks
// (zero regular expressions). Only an empty query or a single ?campaign=<id>
// parameter (<= 160 bytes total) is accepted.
func parseAttackNavigatorQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	if len(rawQuery) > maxAttackNavigatorQueryBytes {
		return "", errors.New("attack-navigator query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == '?' || b == ';' || b == '%' || b == '+' || b == '&' {
			return "", errors.New("attack-navigator query contains disallowed character")
		}
	}
	key, val, ok := strings.Cut(rawQuery, "=")
	if !ok || key != "campaign" || val == "" || strings.ContainsRune(val, '=') {
		return "", errors.New("invalid attack-navigator query parameter")
	}
	if !isValidCampaignFilter(val) {
		return "", errors.New("invalid campaign filter")
	}
	return val, nil
}

func attackNavigatorQueryHash(campaignFilter string) string {
	sum := sha256.Sum256([]byte("campaign=" + campaignFilter))
	return hex.EncodeToString(sum[:8])
}

// handleAttackNavigatorExport serves GET|HEAD /control/export/attack-navigator.json
// with a strict 6-stage security pipeline:
//  1. Method check: GET and HEAD only (else 405 + Allow: GET, HEAD; zero Navigator headers)
//  2. Request hygiene: reject ForceQuery, IsAbs, RawPath, non-zero body/TE (400)
//  3. Pre-Auth: c.authorize(w, r) strictly before rate limit, query parse, or ETag (401/403)
//  4. Dedicated zero-goroutine rate limiter: 60 req / 10s default (429 + Retry-After: 1; HEAD has no body)
//  5. Strict byte-level query validation (zero regex): empty or single ?campaign=<id> (400)
//  6. Single Store.SnapshotSince + query-scoped weak ETag W/"attack-nav-v1-<qhash8>-<snapStamp>" / 304,
//     ATT&CK Navigator v4.5 headers, and GET-200-only body write + Store.RecordNavigatorExport() increment.
func (c *Console) handleAttackNavigatorExport(w http.ResponseWriter, r *http.Request) {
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
	if !c.navigatorLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		}
		return
	}

	// 5. Strict byte-level single-parameter query validation (optional ?campaign=<id>).
	campaignFilter, err := parseAttackNavigatorQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 6. Single Store.SnapshotSince + query-scoped weak ETag / 304 + Navigator v4.5 render.
	qhash := attackNavigatorQueryHash(campaignFilter)
	prefix := "attack-nav-v1-" + qhash + "-"
	prior := validator(r.Header)
	priorSnap := ""
	if strings.HasPrefix(prior, prefix) {
		priorSnap = strings.TrimPrefix(prior, prefix)
	}

	snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
	navTag := prefix + snapStamp
	h.Set("ETag", `W/"`+navTag+`"`)
	if !changed && prior == navTag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	body, techCount, err := RenderAttackNavigatorFromSnapshot(snap, campaignFilter)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	h.Set("Content-Type", AttackNavigatorMediaType)
	h.Set("Content-Disposition", `attachment; filename="ouroboros-attack-navigator.json"`)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Ouroboros-Navigator-Techniques", strconv.Itoa(techCount))

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
	c.store.RecordNavigatorExport()
}

type navTechAccum struct {
	techID     string
	tactic     string
	hits       int
	campaigns  map[string]bool
	indicators map[string]bool
	firstSeen  time.Time
	lastSeen   time.Time
}

// BuildAttackNavigatorFromSnapshot constructs a deterministic, credential-redacted
// official MITRE ATT&CK Navigator Layer Format v4.5 document from a live
// engine.Snapshot and optional campaignFilter without mutating snap or acquiring
// any Store locks. All JSON slice fields are non-nil.
func BuildAttackNavigatorFromSnapshot(snap engine.Snapshot, campaignFilter string) AttackNavigatorLayer {
	filter := sanitizeSARIFText(campaignFilter, maxAttackNavigatorFilterBytes)
	filtered := filterSnapshotForEvidence(snap, filter)
	genAt := formatSARIFTime(snap.At, formatSARIFTime(snap.Started, sarifEpochZeroUTC))

	// Collect unique campaigns across Active, Recent, Events, and Signals.
	campMap := make(map[string]engine.CampaignSummary, len(filtered.Active)+len(filtered.Recent))
	campIDSet := make(map[string]bool, len(filtered.Active)+len(filtered.Recent))
	for _, c := range filtered.Recent {
		if c.ID != "" {
			campMap[c.ID] = c
			campIDSet[c.ID] = true
		}
	}
	for _, c := range filtered.Active {
		if c.ID != "" {
			campMap[c.ID] = c
			campIDSet[c.ID] = true
		}
	}

	accMap := make(map[string]*navTechAccum, len(graphMITRECatalog))
	campHasMITRE := make(map[string]map[string]bool, len(campIDSet))

	recordHit := func(techID, indicator, cid string, at time.Time) {
		spec, ok := graphMITREByID[techID]
		if !ok {
			return
		}
		a, exists := accMap[techID]
		if !exists {
			a = &navTechAccum{
				techID:     techID,
				tactic:     mitreTacticToNavigatorKebab[spec.tactic],
				campaigns:  make(map[string]bool),
				indicators: make(map[string]bool),
			}
			accMap[techID] = a
		}
		a.hits++
		if cleanCID := sanitizeSARIFText(cid, maxSARIFFieldBytes); cleanCID != "" {
			a.campaigns[cleanCID] = true
			if campHasMITRE[cleanCID] == nil {
				campHasMITRE[cleanCID] = make(map[string]bool)
			}
			campHasMITRE[cleanCID][techID] = true
		}
		if cleanInd := sanitizeNavigatorIndicator(indicator); cleanInd != "" {
			a.indicators[cleanInd] = true
		}
		if u := clampSARIFTime(at); !u.IsZero() {
			if a.firstSeen.IsZero() || u.Before(a.firstSeen) {
				a.firstSeen = u
			}
			if a.lastSeen.IsZero() || u.After(a.lastSeen) {
				a.lastSeen = u
			}
		}
	}

	// 1. Evaluate retained Events against all 14 frozen MITRE ATT&CK rules.
	for _, ev := range filtered.Events {
		cid := ev.CampaignID
		if cid == "" {
			if filter != "" {
				continue
			}
			cid = "unattributed"
		}
		campIDSet[cid] = true
		hits := matchGraphMITRE(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent, ev.TokenAction, "", ev.Signals, nil, "")
		for _, h := range hits {
			recordHit(h.id, h.indicator, cid, ev.At)
		}
	}

	// 2. Evaluate retained Signals (rules + evidence objects + summary) against all 14 rules.
	for _, sig := range filtered.Signals.Items {
		cid := sig.CampaignID
		if cid == "" {
			if filter != "" {
				continue
			}
			cid = "unattributed"
		}
		campIDSet[cid] = true
		extraPaths := make([]string, 0, len(sig.Evidence))
		for _, ep := range sig.Evidence {
			if ep.Object != "" {
				extraPaths = append(extraPaths, ep.Object)
			}
		}
		hits := matchGraphMITRE("", "", "", "", "", sig.Rule, nil, extraPaths, sig.Summary)
		for _, h := range hits {
			recordHit(h.id, h.indicator, cid, sig.At)
		}
	}

	// 3. Ring-wrap resilience: preserve channel-level MITRE attribution from CampaignSummary.Tokens
	//    whenever retained Events/Signals rolled off the ring buffer for a campaign.
	sortedCampIDs := make([]string, 0, len(campMap))
	for cid := range campMap {
		sortedCampIDs = append(sortedCampIDs, cid)
	}
	slices.Sort(sortedCampIDs)
	for _, cid := range sortedCampIDs {
		camp := campMap[cid]
		for _, tok := range camp.Tokens {
			ch := strings.TrimSpace(tok.Channel)
			if ch == "" {
				continue
			}
			tokTime := tok.IssuedAt
			if tokTime.IsZero() {
				tokTime = camp.Start
			}
			if tokTime.IsZero() {
				tokTime = camp.Last
			}
			if tok.RedeemedCount > 0 && !campHasMITRE[cid]["T1078"] {
				recordHit("T1078", "channel:"+ch, cid, tokTime)
			}
			if tech := channelToGraphMITRE(ch); tech != "" && !campHasMITRE[cid][tech] {
				recordHit(tech, "channel:"+ch, cid, tokTime)
			}
		}
	}

	campaignsTotal := len(campIDSet)

	// 4. Build strictly ASCII-ascending techniques slice (max 14 frozen techniques, zero duplicates).
	techIDs := make([]string, 0, len(accMap))
	for id := range accMap {
		techIDs = append(techIDs, id)
	}
	slices.Sort(techIDs)

	techniques := make([]AttackNavigatorTechnique, 0, len(techIDs))
	totalHits := 0
	for _, id := range techIDs {
		a := accMap[id]
		hits := max(1, a.hits)
		totalHits += hits
		campCount := len(a.campaigns)
		score := computeAttackNavigatorScore(a.tactic, hits, campCount)
		color, band := attackNavigatorScoreBand(score)

		inds := make([]string, 0, len(a.indicators))
		for ind := range a.indicators {
			inds = append(inds, ind)
		}
		slices.Sort(inds)
		if len(inds) > maxAttackNavigatorCommentInds {
			inds = inds[:maxAttackNavigatorCommentInds]
		}
		comment := buildAttackNavigatorComment(hits, campCount, inds)

		meta := make([]AttackNavigatorMetadata, 0, 5)
		meta = append(meta,
			AttackNavigatorMetadata{Name: "hits", Value: strconv.Itoa(hits)},
			AttackNavigatorMetadata{Name: "campaigns", Value: strconv.Itoa(campCount)},
			AttackNavigatorMetadata{Name: "severity_band", Value: band},
		)
		if !a.firstSeen.IsZero() {
			meta = append(meta, AttackNavigatorMetadata{Name: "first_seen", Value: a.firstSeen.UTC().Format(time.RFC3339)})
		}
		if !a.lastSeen.IsZero() {
			meta = append(meta, AttackNavigatorMetadata{Name: "last_seen", Value: a.lastSeen.UTC().Format(time.RFC3339)})
		}

		techniques = append(techniques, AttackNavigatorTechnique{
			TechniqueID:       id,
			Tactic:            a.tactic,
			Score:             score,
			Color:             color,
			Comment:           comment,
			Enabled:           true,
			Metadata:          meta,
			ShowSubtechniques: false,
		})
	}

	layerName := attackNavigatorDefaultName
	if filter != "" {
		layerName = attackNavigatorDefaultName + " (" + filter + ")"
	}

	desc := buildAttackNavigatorDescription(filter, campaignsTotal, len(techniques), totalHits, attackNavigatorSourceLive, genAt)

	topMetadata := []AttackNavigatorMetadata{
		{Name: "schema_version", Value: AttackNavigatorSchemaVersion},
		{Name: "ouroboros_version", Value: AttackNavigatorProductVersion},
		{Name: "source", Value: attackNavigatorSourceLive},
		{Name: "generated_at", Value: genAt},
		{Name: "campaign_filter", Value: filter},
		{Name: "campaigns_total", Value: strconv.Itoa(campaignsTotal)},
		{Name: "techniques_covered", Value: strconv.Itoa(len(techniques)) + "/" + strconv.Itoa(len(graphMITRECatalog))},
	}

	return AttackNavigatorLayer{
		Name: layerName,
		Versions: AttackNavigatorVersions{
			Attack:    AttackNavigatorAttackVersion,
			Navigator: AttackNavigatorVersion,
			Layer:     AttackNavigatorLayerVersion,
		},
		Domain:      AttackNavigatorDomain,
		Description: desc,
		Filters: AttackNavigatorFilters{
			Platforms: slices.Clone(canonicalNavigatorPlatforms),
		},
		Sorting: attackNavigatorSortingScoreDesc,
		Layout: AttackNavigatorLayout{
			Layout:                "side",
			AggregateFunction:     "max",
			ShowID:                true,
			ShowName:              true,
			ShowAggregateScores:   false,
			CountUnscored:         false,
			ExpandedSubtechniques: "none",
		},
		HideDisabled: false,
		Techniques:   techniques,
		Gradient: AttackNavigatorGradient{
			Colors:   slices.Clone(canonicalNavigatorGradientColors),
			MinValue: 0,
			MaxValue: 100,
		},
		LegendItems:                   slices.Clone(canonicalNavigatorLegendItems),
		Metadata:                      topMetadata,
		Links:                         []AttackNavigatorLink{},
		ShowTacticRowBackground:       true,
		TacticRowBackground:           attackNavigatorTacticRowBg,
		SelectTechniquesAcrossTactics: true,
		SelectSubtechniquesWithParent: false,
		SelectVisibleTechniques:       false,
	}
}

// RenderAttackNavigatorFromSnapshot builds an official MITRE ATT&CK Navigator
// Layer Format v4.5 document from snap and campaignFilter, encoding it as
// deterministic 2-space indented JSON with SetEscapeHTML(false) and a trailing
// LF. It returns the encoded JSON bytes, the count of covered techniques, and
// any encoding error.
func RenderAttackNavigatorFromSnapshot(snap engine.Snapshot, campaignFilter string) ([]byte, int, error) {
	layer := BuildAttackNavigatorFromSnapshot(snap, campaignFilter)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(layer); err != nil {
		return nil, 0, fmt.Errorf("console: encode ATT&CK Navigator layer: %w", err)
	}
	return buf.Bytes(), len(layer.Techniques), nil
}

func computeAttackNavigatorScore(tactic string, hits, campaigns int) int {
	base := navigatorTacticBaseScore[tactic]
	hitBonus := 0
	if hits > 1 {
		if hits >= 6 {
			hitBonus = 15
		} else {
			hitBonus = (hits - 1) * 3
		}
	}
	campBonus := 0
	if campaigns > 1 {
		if campaigns >= 3 {
			campBonus = 10
		} else {
			campBonus = (campaigns - 1) * 5
		}
	}
	score := base + hitBonus + campBonus
	if score < 1 {
		return 1
	}
	if score > 100 {
		return 100
	}
	return score
}

func attackNavigatorScoreBand(score int) (color, band string) {
	switch {
	case score >= 80:
		return "#d73027", "critical"
	case score >= 60:
		return "#fc8d59", "high"
	case score >= 35:
		return "#fee08b", "medium"
	default:
		return "#91cf60", "low"
	}
}

func buildAttackNavigatorComment(hits, campaigns int, topIndicators []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Observed %d hit(s) across %d campaign(s)", hits, campaigns)
	if len(topIndicators) > 0 {
		b.WriteString("; indicators: ")
		b.WriteString(strings.Join(topIndicators, ", "))
	}
	return truncateNavigatorUTF8(sanitizeSARIFText(b.String(), maxAttackNavigatorCommentBytes), maxAttackNavigatorCommentBytes)
}

func buildAttackNavigatorDescription(filter string, campaignsTotal, coveredCount, totalHits int, source, genAt string) string {
	var raw string
	if filter != "" {
		safeFilter := redactNavigatorText(filter)
		raw = fmt.Sprintf(
			"Ouroboros active-defense ATT&CK Enterprise v15.1 coverage for campaign %s (%d/%d techniques, %d total hits across %d campaigns; source=%s; generated_at=%s).",
			safeFilter, coveredCount, len(graphMITRECatalog), totalHits, campaignsTotal, source, genAt,
		)
	} else {
		raw = fmt.Sprintf(
			"Ouroboros active-defense ATT&CK Enterprise v15.1 coverage (%d/%d techniques, %d total hits across %d campaigns; source=%s; generated_at=%s).",
			coveredCount, len(graphMITRECatalog), totalHits, campaignsTotal, source, genAt,
		)
	}
	return truncateNavigatorUTF8(sanitizeSARIFText(raw, maxAttackNavigatorDescBytes), maxAttackNavigatorDescBytes)
}

func sanitizeNavigatorIndicator(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if qIdx := strings.IndexByte(s, '?'); qIdx >= 0 {
		s = s[:qIdx+1] + redactNavigatorQuerySecrets(s[qIdx+1:])
	}
	s = redactNavigatorText(s)
	return sanitizeSARIFText(s, maxAttackNavigatorIndicatorLen)
}

func isNavSensitiveParamKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "password", "passwd", "pwd", "pass", "passphrase",
		"secret", "client_secret", "token", "access_token", "refresh_token",
		"id_token", "api_key", "apikey", "auth", "authorization",
		"private_key", "credential", "credentials", "session_secret",
		"maint_tok", "hl_sid":
		return true
	default:
		return false
	}
}

func redactNavigatorQuerySecrets(query string) string {
	if query == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(query))
	start := 0
	for start <= len(query) {
		end := start
		for end < len(query) && query[end] != '&' && query[end] != ';' {
			end++
		}
		part := query[start:end]
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			k := part[:eq]
			if isNavSensitiveParamKey(k) {
				out.WriteString(k)
				out.WriteString("=[REDACTED]")
			} else {
				out.WriteString(part)
			}
		} else {
			out.WriteString(part)
		}
		if end >= len(query) {
			break
		}
		out.WriteByte(query[end])
		start = end + 1
	}
	return out.String()
}

func redactNavigatorText(s string) string {
	if s == "" {
		return ""
	}
	s = redactSensitiveSARIFText(s)
	var out strings.Builder
	i := 0
	changed := false
	for i < len(s) {
		matched := false
		if i == 0 || !isSARIFIdentByte(s[i-1]) {
			for _, m := range navigatorExtraSecretMarkers {
				if hasSARIFASCIIPrefixFold(s[i:], m.prefix) {
					if !changed {
						out.Grow(len(s) + 16)
						out.WriteString(s[:i])
						changed = true
					}
					valStart := i + len(m.prefix)
					if m.sep == ':' {
						for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
							valStart++
						}
					}
					out.WriteString(s[i:valStart])
					valEnd := scanSARIFSecretEnd(s, valStart)
					out.WriteString("[REDACTED]")
					i = valEnd
					matched = true
					break
				}
			}
		}
		if !matched {
			if changed {
				out.WriteByte(s[i])
			}
			i++
		}
	}
	if !changed {
		return s
	}
	return out.String()
}

func truncateNavigatorUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}
