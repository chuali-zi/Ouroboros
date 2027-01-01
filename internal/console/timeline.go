package console

import (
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

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// TimelineSchemaVersion identifies the GET /control/timeline JSON schema
	// (100% isomorphic with offline forensics ouroboros-timeline-v1).
	TimelineSchemaVersion = "ouroboros-timeline-v1"

	DefaultTimelineLimit = 200
	MinTimelineLimit     = 1
	MaxTimelineLimit     = 500

	defaultTimelineRateLimit  = 120
	defaultTimelineRateWindow = 10 * time.Second

	maxTimelineQueryBytes = 512
	maxTimelineSummaryLen = 512
)

// TimelineOptions configures deterministic kill-chain and HoneyToken lineage
// timeline projection from an engine.Snapshot.
type TimelineOptions struct {
	CampaignID string
	Limit      int
}

// TimelineMeta summarizes cardinality, truncation, cross-boundary transitions,
// total elapsed span, and deterministic revision identity of a TimelineReport.
type TimelineMeta struct {
	EventCount         int    `json:"event_count"`
	TotalMatchedEvents int    `json:"total_matched_events"`
	Limit              int    `json:"limit"`
	Truncated          bool   `json:"truncated"`
	CampaignCount      int    `json:"campaign_count"`
	LineageCount       int    `json:"lineage_count"`
	CrossWorkerHops    int    `json:"cross_worker_hops"`
	CrossProtocolHops  int    `json:"cross_protocol_hops"`
	TotalDurationMS    int64  `json:"total_duration_ms"`
	CampaignFilter     string `json:"campaign_filter"`
	Revision           string `json:"revision"`
}

// KillChainEvent is one chronological step along the reconstructed attack kill chain.
type KillChainEvent struct {
	Step          int      `json:"step"`
	Timestamp     string   `json:"timestamp"`
	DeltaMS       int64    `json:"delta_ms"`
	CampaignID    string   `json:"campaign_id"`
	WorkerID      string   `json:"worker_id"`
	IP            string   `json:"ip"`
	Protocol      string   `json:"protocol"`
	Phase         string   `json:"phase"`
	Tactic        string   `json:"tactic"`
	RouteKind     string   `json:"route_kind"`
	Action        string   `json:"action"`
	Severity      string   `json:"severity"`
	Depth         int      `json:"depth"`
	MITREIDs      []string `json:"mitre_ids"`
	TokenID       string   `json:"token_id"`
	TokenChannel  string   `json:"token_channel"`
	CrossWorker   bool     `json:"cross_worker"`
	CrossProtocol bool     `json:"cross_protocol"`
	Summary       string   `json:"summary"`
}

// TokenHop records one observed mint, relay, or redeem hop for a HoneyToken.
type TokenHop struct {
	Step          int    `json:"step"`
	Timestamp     string `json:"timestamp"`
	WorkerID      string `json:"worker_id"`
	Protocol      string `json:"protocol"`
	Action        string `json:"action"`
	RouteKind     string `json:"route_kind"`
	DeltaMS       int64  `json:"delta_ms"`
	CrossWorker   bool   `json:"cross_worker"`
	CrossProtocol bool   `json:"cross_protocol"`
}

// TokenLineage captures the end-to-end mint -> relay -> redeem provenance chain
// of a single HoneyToken across workers and decoy protocols.
type TokenLineage struct {
	TokenID          string     `json:"token_id"`
	CampaignID       string     `json:"campaign_id"`
	Channel          string     `json:"channel"`
	MintedAt         string     `json:"minted_at"`
	MintedBy         string     `json:"minted_by"`
	MintedProtocol   string     `json:"minted_protocol"`
	RedeemedAt       string     `json:"redeemed_at"`
	RedeemedBy       string     `json:"redeemed_by"`
	RedeemedProtocol string     `json:"redeemed_protocol"`
	RelayMS          int64      `json:"relay_ms"`
	CrossWorker      bool       `json:"cross_worker"`
	CrossProtocol    bool       `json:"cross_protocol"`
	Hops             []TokenHop `json:"hops"`
}

// PhaseSummaryEntry aggregates observed events, elapsed window, protocols, and
// MITRE ATT&CK techniques for one canonical kill-chain phase.
type PhaseSummaryEntry struct {
	Phase      string   `json:"phase"`
	Tactic     string   `json:"tactic"`
	EventCount int      `json:"event_count"`
	FirstSeen  string   `json:"first_seen"`
	LastSeen   string   `json:"last_seen"`
	DurationMS int64    `json:"duration_ms"`
	Protocols  []string `json:"protocols"`
	MITREIDs   []string `json:"mitre_ids"`
}

// TimelineReport is the bounded, deterministic JSON payload served by
// GET /control/timeline ("ouroboros-timeline-v1").
type TimelineReport struct {
	SchemaVersion string              `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	Meta          TimelineMeta        `json:"meta"`
	Campaigns     []string            `json:"campaigns"`
	Events        []KillChainEvent    `json:"events"`
	TokenLineages []TokenLineage      `json:"lineages"`
	PhaseSummary  []PhaseSummaryEntry `json:"phase_summary"`
}

type timelinePhaseSpec struct {
	phase  string
	tactic string
}

// canonicalTimelinePhases defines the exact 9 kill-chain phases in fixed order.
var canonicalTimelinePhases = []timelinePhaseSpec{
	{phase: "reconnaissance", tactic: "Reconnaissance"},
	{phase: "credential_access", tactic: "Credential Access"},
	{phase: "initial_access", tactic: "Initial Access"},
	{phase: "discovery", tactic: "Discovery"},
	{phase: "execution", tactic: "Execution"},
	{phase: "lateral_movement", tactic: "Lateral Movement"},
	{phase: "collection", tactic: "Collection"},
	{phase: "command_and_control", tactic: "Command and Control"},
	{phase: "exfiltration", tactic: "Exfiltration"},
}

var timelinePhaseIndex = func() map[string]int {
	m := make(map[string]int, len(canonicalTimelinePhases))
	for i, spec := range canonicalTimelinePhases {
		m[spec.phase] = i
	}
	return m
}()

var timelineTacticToPhase = map[string]string{
	"Reconnaissance":      "reconnaissance",
	"Credential Access":   "credential_access",
	"Initial Access":      "initial_access",
	"Discovery":           "discovery",
	"Execution":           "execution",
	"Lateral Movement":    "lateral_movement",
	"Collection":          "collection",
	"Command and Control": "command_and_control",
	"Exfiltration":        "exfiltration",
}

// parseTimelineQuery strictly validates raw query parameters for GET /control/timeline
// without regular expressions.
// Allowed keys:
//   - campaign: [A-Za-z0-9._:-]{1,128}
//   - limit:    canonical decimal integer 1..500 (default 200, no leading zeros, no sign)
//
// Rejects queries > 512 bytes, duplicate keys, unknown keys, empty segments,
// control characters, whitespace, semicolons, percent escapes, signs, and unsafe characters.
func parseTimelineQuery(rawQuery string) (TimelineOptions, error) {
	opts := TimelineOptions{
		Limit: DefaultTimelineLimit,
	}
	if rawQuery == "" {
		return opts, nil
	}
	if len(rawQuery) > maxTimelineQueryBytes {
		return TimelineOptions{}, errors.New("timeline query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == '?' || b == ';' || b == '%' || b == '+' {
			return TimelineOptions{}, errors.New("timeline query contains disallowed character")
		}
	}

	parts := strings.Split(rawQuery, "&")
	if len(parts) > 2 {
		return TimelineOptions{}, errors.New("too many timeline query parameters")
	}

	var seenCampaign, seenLimit bool
	for _, part := range parts {
		if part == "" {
			return TimelineOptions{}, errors.New("empty timeline query parameter segment")
		}
		key, val, ok := strings.Cut(part, "=")
		if !ok || key == "" || val == "" || strings.ContainsRune(val, '=') {
			return TimelineOptions{}, errors.New("malformed timeline query parameter")
		}
		switch key {
		case "campaign":
			if seenCampaign {
				return TimelineOptions{}, errors.New("duplicate campaign parameter")
			}
			if !isValidCampaignFilter(val) {
				return TimelineOptions{}, errors.New("invalid campaign parameter")
			}
			opts.CampaignID = val
			seenCampaign = true
		case "limit":
			if seenLimit {
				return TimelineOptions{}, errors.New("duplicate limit parameter")
			}
			n, err := parseStrictTimelineLimit(val)
			if err != nil {
				return TimelineOptions{}, err
			}
			opts.Limit = n
			seenLimit = true
		default:
			return TimelineOptions{}, errors.New("unknown timeline query parameter")
		}
	}
	return opts, nil
}

func parseStrictTimelineLimit(s string) (int, error) {
	if len(s) == 0 || len(s) > 3 || s[0] == '0' {
		return 0, errors.New("invalid limit parameter")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit limit parameter")
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < MinTimelineLimit || n > MaxTimelineLimit || strconv.Itoa(n) != s {
		return 0, errors.New("limit out of range")
	}
	return n, nil
}

func clampTimelineLimit(n int) int {
	if n <= 0 {
		return DefaultTimelineLimit
	}
	if n < MinTimelineLimit {
		return MinTimelineLimit
	}
	if n > MaxTimelineLimit {
		return MaxTimelineLimit
	}
	return n
}

func timelineQueryHash(opts TimelineOptions) string {
	limit := clampTimelineLimit(opts.Limit)
	sum := sha256.Sum256([]byte("campaign=" + opts.CampaignID + "\x00limit=" + strconv.Itoa(limit)))
	return hex.EncodeToString(sum[:8])
}

// handleTimeline serves GET /control/timeline with strict evaluation order:
//  1. c.authorize(w, r) — unauthenticated callers ALWAYS get 401/403 (zero leakage)
//  2. c.timelineLimiter — zero-goroutine fixed-window rate limiter (429 + Retry-After: 1)
//  3. parseTimelineQuery — strict zero-regex query validation (400)
//  4. Single Store.SnapshotSince + query-scoped weak ETag W/"timeline-v1-<qhash>-<snapStamp>" (304)
func (c *Console) handleTimeline(w http.ResponseWriter, r *http.Request) {
	// 1. Authorization strictly precedes rate limit, query parsing, and ETag exposure.
	if !c.authorize(w, r) {
		return
	}
	h := w.Header()

	// 2. Zero-goroutine fixed-window rate limiter.
	if !c.timelineLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		return
	}

	// 3. Strict zero-regex query parameter validation.
	opts, err := parseTimelineQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 4. Single Store.SnapshotSince call with query-scoped weak ETag / 304.
	qhash := timelineQueryHash(opts)
	prefix := "timeline-v1-" + qhash + "-"
	prior := validator(r.Header)
	priorSnap := ""
	if strings.HasPrefix(prior, prefix) {
		priorSnap = strings.TrimPrefix(prior, prefix)
	}

	snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
	tlTag := prefix + snapStamp
	h.Set("ETag", `W/"`+tlTag+`"`)
	if !changed && prior == tlTag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	rep := BuildTimelineFromSnapshot(snap, opts)
	rep.Meta.Revision = tlTag
	h.Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(rep)
}

type timelineTokenOrigin struct {
	campaignID string
	tokenID    string
	channel    string
	worker     string
	protocol   string
	issuedAt   time.Time
	redeemed   int
	lastRedeem string
}

type timelineSignalMeta struct {
	rules                []string
	maxSev               string
	summary              string
	summarySevRank       int
	extraPaths           []string
	hasCorrelationSignal bool
	evidenceOriginWorker string
	tokenChannel         string
}

// BuildTimelineFromSnapshot deterministically projects an engine.Snapshot into
// a kill-chain and HoneyToken lineage TimelineReport without acquiring Store
// locks. It combines CampaignSummary.Tokens with retained snap.Events and
// snap.Signals so HoneyToken origin worker, channel, and cross-protocol
// lineage survive event ring-buffer wraparound.
func BuildTimelineFromSnapshot(snap engine.Snapshot, opts TimelineOptions) TimelineReport {
	limit := clampTimelineLimit(opts.Limit)
	filterCID := opts.CampaignID

	genAt := snap.At
	if genAt.IsZero() {
		genAt = snap.Started
	}
	if genAt.IsZero() {
		genAt = time.Unix(0, 0).UTC()
	}

	// 1. Collect all unique campaigns (Active takes precedence over Recent).
	campMap := make(map[string]engine.CampaignSummary, len(snap.Active)+len(snap.Recent))
	for _, c := range snap.Recent {
		if c.ID != "" {
			campMap[c.ID] = c
		}
	}
	for _, c := range snap.Active {
		if c.ID != "" {
			campMap[c.ID] = c
		}
	}
	for _, ev := range snap.Events {
		if ev.CampaignID != "" {
			if _, ok := campMap[ev.CampaignID]; !ok {
				campMap[ev.CampaignID] = engine.CampaignSummary{ID: ev.CampaignID, State: "observed"}
			}
		}
	}
	for _, sig := range snap.Signals.Items {
		if sig.CampaignID != "" {
			if _, ok := campMap[sig.CampaignID]; !ok {
				campMap[sig.CampaignID] = engine.CampaignSummary{ID: sig.CampaignID, State: "observed"}
			}
		}
	}

	allCampaignIDs := make([]string, 0, len(campMap))
	for cid := range campMap {
		allCampaignIDs = append(allCampaignIDs, cid)
	}
	slices.Sort(allCampaignIDs)

	selectedCIDs := make([]string, 0, len(allCampaignIDs))
	selectedSet := make(map[string]bool, len(allCampaignIDs))
	for _, cid := range allCampaignIDs {
		if filterCID != "" && cid != filterCID {
			continue
		}
		selectedCIDs = append(selectedCIDs, cid)
		selectedSet[cid] = true
	}

	if len(selectedCIDs) == 0 {
		rev := computeTimelineRevision(snap, opts, 0, 0, false)
		return TimelineReport{
			SchemaVersion: TimelineSchemaVersion,
			GeneratedAt:   genAt.UTC().Format(time.RFC3339),
			Meta: TimelineMeta{
				Limit:          limit,
				CampaignFilter: filterCID,
				Revision:       rev,
			},
			Campaigns:     allCampaignIDs,
			Events:        []KillChainEvent{},
			TokenLineages: []TokenLineage{},
			PhaseSummary:  []PhaseSummaryEntry{},
		}
	}

	// 2. Seed ground-truth HoneyToken provenance from CampaignSummary.Tokens
	// (survives event ring-buffer wraparound).
	tokenOrigins := make(map[string]*timelineTokenOrigin)
	summaryTokenOrder := make([]string, 0)
	for _, cid := range selectedCIDs {
		camp := campMap[cid]
		for _, tok := range camp.Tokens {
			if tok.TokenID == "" {
				continue
			}
			key := cid + "\x00" + tok.TokenID
			ch := strings.TrimSpace(tok.Channel)
			origProto := ""
			if ch != "" {
				origProto = channelToGraphProtocol(ch)
			}
			if _, exists := tokenOrigins[key]; !exists {
				summaryTokenOrder = append(summaryTokenOrder, key)
			}
			tokenOrigins[key] = &timelineTokenOrigin{
				campaignID: cid,
				tokenID:    tok.TokenID,
				channel:    ch,
				worker:     tok.OriginWorkerID,
				protocol:   origProto,
				issuedAt:   tok.IssuedAt,
				redeemed:   tok.RedeemedCount,
				lastRedeem: tok.LastRedeemer,
			}
		}
	}

	// 3. Index companion signals by (campaign_id, event_seq) and backfill token origin
	// metadata from multi_worker_correlation evidence points.
	sigByEvent := make(map[string]*timelineSignalMeta, len(snap.Signals.Items))
	for _, sig := range snap.Signals.Items {
		if !selectedSet[sig.CampaignID] {
			continue
		}
		sigSev := sig.Severity
		if timelineSeverityRank(sigSev) == 0 {
			sigSev = engine.RuleSeverity(sig.Rule)
		}
		var originW string
		for _, ep := range sig.Evidence {
			if ep.Action == "honeytoken_issued" && ep.WorkerID != "" && originW == "" {
				originW = ep.WorkerID
			}
		}
		chFromSig := extractTimelineChannelFromText(sig.Summary)
		if sig.HoneyTokenID != "" {
			tkey := sig.CampaignID + "\x00" + sig.HoneyTokenID
			orig, ok := tokenOrigins[tkey]
			if !ok {
				orig = &timelineTokenOrigin{
					campaignID: sig.CampaignID,
					tokenID:    sig.HoneyTokenID,
				}
				tokenOrigins[tkey] = orig
			}
			if orig.channel == "" && chFromSig != "" {
				orig.channel = chFromSig
			}
			if orig.worker == "" && originW != "" {
				orig.worker = originW
			}
			if orig.protocol == "" && orig.channel != "" {
				orig.protocol = channelToGraphProtocol(orig.channel)
			}
		}
		if sig.EventSeq == 0 {
			continue
		}
		ekey := sig.CampaignID + "\x00" + strconv.FormatUint(sig.EventSeq, 10)
		meta, ok := sigByEvent[ekey]
		if !ok {
			meta = &timelineSignalMeta{maxSev: "info"}
			sigByEvent[ekey] = meta
		}
		if sig.Rule != "" {
			meta.rules = append(meta.rules, sig.Rule)
			if sig.Rule == engine.SignalMultiWorkerCorrelate {
				meta.hasCorrelationSignal = true
			}
		}
		if timelineSeverityRank(sigSev) > timelineSeverityRank(meta.maxSev) {
			meta.maxSev = sigSev
		}
		if sig.Summary != "" {
			sr := timelineSeverityRank(sigSev)
			if meta.summary == "" || sig.Rule == engine.SignalMultiWorkerCorrelate || sr > meta.summarySevRank {
				meta.summary = engine.Sanitize(sig.Summary, maxTimelineSummaryLen)
				meta.summarySevRank = sr
			}
		}
		if meta.evidenceOriginWorker == "" && originW != "" {
			meta.evidenceOriginWorker = originW
		}
		if meta.tokenChannel == "" && chFromSig != "" {
			meta.tokenChannel = chFromSig
		}
		for _, ep := range sig.Evidence {
			if ep.Object != "" && len(meta.extraPaths) < 8 {
				meta.extraPaths = append(meta.extraPaths, ep.Object)
			}
		}
	}

	// 4. Filter and deterministically sort retained snap.Events for selected campaigns.
	matched := make([]engine.Event, 0, len(snap.Events))
	for _, ev := range snap.Events {
		if selectedSet[ev.CampaignID] {
			matched = append(matched, ev)
		}
	}
	slices.SortFunc(matched, compareEngineEvents)

	// Refine token origins with actual mint events across all matched events
	// (prior to limit truncation so mint timestamp/protocol remain accurate).
	for _, ev := range matched {
		if ev.HoneyTokenID == "" {
			continue
		}
		proto := normalizeGraphProtocol(ev)
		tkey := ev.CampaignID + "\x00" + ev.HoneyTokenID
		orig, ok := tokenOrigins[tkey]
		if !ok {
			orig = &timelineTokenOrigin{
				campaignID: ev.CampaignID,
				tokenID:    ev.HoneyTokenID,
			}
			tokenOrigins[tkey] = orig
		}
		if ev.TokenAction == "issued" {
			if orig.worker == "" && ev.WorkerID != "" {
				orig.worker = ev.WorkerID
			}
			// Prefer the actual protocol of the mint event over fallback channel mapping.
			if proto != "" {
				orig.protocol = proto
			}
			if orig.issuedAt.IsZero() && !ev.At.IsZero() {
				orig.issuedAt = ev.At
			}
			if orig.channel == "" {
				if ch := inferTimelineChannel(ev.RouteKind, ev.Path, proto); ch != "" {
					orig.channel = ch
				}
			}
		} else if orig.channel == "" {
			if ch := inferTimelineChannel(ev.RouteKind, ev.Path, proto); ch != "" {
				orig.channel = ch
			}
			if orig.protocol == "" && orig.channel != "" {
				orig.protocol = channelToGraphProtocol(orig.channel)
			}
		}
	}

	totalMatched := len(matched)
	truncated := false
	if len(matched) > limit {
		matched = matched[:limit]
		truncated = true
	}

	// Earliest non-zero event timestamp anchors KillChainEvent.DeltaMS.
	var baseTime time.Time
	for _, ev := range matched {
		if !ev.At.IsZero() {
			baseTime = ev.At
			break
		}
	}

	// 5. Build chronological KillChainEvent slice and collect per-token hop refs.
	events := make([]KillChainEvent, 0, len(matched))
	eventTimes := make([]time.Time, 0, len(matched))
	prevCampWorker := make(map[string]string, len(selectedCIDs))
	prevCampProto := make(map[string]string, len(selectedCIDs))

	type hopRef struct {
		eventIdx   int
		step       int
		at         time.Time
		campaignID string
		tokenID    string
		workerID   string
		protocol   string
		routeKind  string
		baseAction string
	}
	hopsByToken := make(map[string][]hopRef)
	tokenOrderKeys := make([]string, 0, len(tokenOrigins))
	seenTokenKey := make(map[string]bool, len(tokenOrigins))

	for i, ev := range matched {
		step := i + 1
		var deltaMS int64
		if !baseTime.IsZero() && !ev.At.IsZero() && ev.At.After(baseTime) {
			deltaMS = ev.At.Sub(baseTime).Milliseconds()
		}

		proto := normalizeGraphProtocol(ev)
		ekey := ev.CampaignID + "\x00" + strconv.FormatUint(ev.Seq, 10)
		sigMeta := sigByEvent[ekey]

		// Merge event signals + companion signal rules for MITRE and severity.
		allRules := make([]string, 0, len(ev.Signals)+2)
		allRules = append(allRules, ev.Signals...)
		var extraPaths []string
		sigSummary := ""
		if sigMeta != nil {
			allRules = append(allRules, sigMeta.rules...)
			extraPaths = sigMeta.extraPaths
			sigSummary = sigMeta.summary
		}

		mitreSet := make(map[string]bool, 4)
		for _, h := range matchGraphMITRE(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent, ev.TokenAction, "", allRules, extraPaths, sigSummary) {
			mitreSet[h.id] = true
		}
		mitreIDs := sortedNonNilKeys(mitreSet)

		primaryRule := ""
		if len(allRules) > 0 {
			primaryRule = allRules[0]
		}
		phase, tactic := resolveTimelinePhase(mitreIDs, proto, ev.RouteKind, ev.TokenAction, primaryRule)

		tokKey := ""
		tokChan := ""
		var tokOrig *timelineTokenOrigin
		if ev.HoneyTokenID != "" {
			tokKey = ev.CampaignID + "\x00" + ev.HoneyTokenID
			tokOrig = tokenOrigins[tokKey]
			if tokOrig != nil && tokOrig.channel != "" {
				tokChan = tokOrig.channel
			} else if sigMeta != nil && sigMeta.tokenChannel != "" {
				tokChan = sigMeta.tokenChannel
			} else {
				tokChan = inferTimelineChannel(ev.RouteKind, ev.Path, proto)
			}
		}

		action := initialTimelineAction(ev, allRules, phase)
		isTokenRedeem := action == "redeem"

		crossWorker := slices.Contains(allRules, engine.SignalMultiWorkerCorrelate)
		if prevW := prevCampWorker[ev.CampaignID]; prevW != "" && ev.WorkerID != "" && prevW != ev.WorkerID {
			crossWorker = true
		}
		if isTokenRedeem && tokOrig != nil && tokOrig.worker != "" && ev.WorkerID != "" && tokOrig.worker != ev.WorkerID {
			crossWorker = true
		}

		crossProtocol := false
		if prevP := prevCampProto[ev.CampaignID]; prevP != "" && proto != "" && prevP != proto {
			crossProtocol = true
		}
		if isTokenRedeem && tokOrig != nil && tokOrig.protocol != "" && proto != "" && tokOrig.protocol != proto {
			crossProtocol = true
		}

		if ev.WorkerID != "" {
			prevCampWorker[ev.CampaignID] = ev.WorkerID
		}
		if proto != "" {
			prevCampProto[ev.CampaignID] = proto
		}

		sev := computeTimelineEventSeverity(sigMeta, allRules, action, crossWorker)
		summary := buildTimelineEventSummary(ev, sigSummary, action, proto)

		events = append(events, KillChainEvent{
			Step:          step,
			Timestamp:     formatTimelineTime(ev.At),
			DeltaMS:       deltaMS,
			CampaignID:    ev.CampaignID,
			WorkerID:      ev.WorkerID,
			IP:            ev.IP,
			Protocol:      proto,
			Phase:         phase,
			Tactic:        tactic,
			RouteKind:     ev.RouteKind,
			Action:        action,
			Severity:      sev,
			Depth:         ev.Depth,
			MITREIDs:      mitreIDs,
			TokenID:       ev.HoneyTokenID,
			TokenChannel:  tokChan,
			CrossWorker:   crossWorker,
			CrossProtocol: crossProtocol,
			Summary:       summary,
		})
		eventTimes = append(eventTimes, ev.At)

		if ev.HoneyTokenID != "" {
			hopAct := timelineHopAction(ev.TokenAction, allRules)
			if !seenTokenKey[tokKey] {
				seenTokenKey[tokKey] = true
				tokenOrderKeys = append(tokenOrderKeys, tokKey)
			}
			hopsByToken[tokKey] = append(hopsByToken[tokKey], hopRef{
				eventIdx:   i,
				step:       step,
				at:         ev.At,
				campaignID: ev.CampaignID,
				tokenID:    ev.HoneyTokenID,
				workerID:   ev.WorkerID,
				protocol:   proto,
				routeKind:  ev.RouteKind,
				baseAction: hopAct,
			})
		}
	}

	// Include summary-only tokens from CampaignSummary.Tokens (surviving ring-buffer wraparound).
	for _, tkey := range summaryTokenOrder {
		if !seenTokenKey[tkey] {
			seenTokenKey[tkey] = true
			tokenOrderKeys = append(tokenOrderKeys, tkey)
		}
	}

	// 6. Reconstruct deterministic mint -> relay -> redeem TokenLineages.
	type lineageWithTime struct {
		firstAt     time.Time
		summaryOnly bool
		lineage     TokenLineage
	}
	lineageList := make([]lineageWithTime, 0, len(tokenOrderKeys))

	for _, tokKey := range tokenOrderKeys {
		refs := hopsByToken[tokKey]
		orig := tokenOrigins[tokKey]

		if len(refs) == 0 {
			// Event ring wrapped or events were absent; preserve token provenance from CampaignSummary.Tokens.
			if orig == nil {
				continue
			}
			cw := orig.worker != "" && orig.lastRedeem != "" && orig.worker != orig.lastRedeem
			hops := make([]TokenHop, 0, 2)
			if orig.worker != "" || !orig.issuedAt.IsZero() {
				hops = append(hops, TokenHop{
					Step:      0,
					Timestamp: formatTimelineTime(orig.issuedAt),
					WorkerID:  orig.worker,
					Protocol:  orig.protocol,
					Action:    "mint",
				})
			}
			if orig.redeemed > 0 || orig.lastRedeem != "" {
				hops = append(hops, TokenHop{
					Step:        0,
					WorkerID:    orig.lastRedeem,
					Action:      "redeem",
					CrossWorker: cw,
				})
			}
			lineageList = append(lineageList, lineageWithTime{
				firstAt:     orig.issuedAt,
				summaryOnly: true,
				lineage: TokenLineage{
					TokenID:          orig.tokenID,
					CampaignID:       orig.campaignID,
					Channel:          orig.channel,
					MintedAt:         formatTimelineTime(orig.issuedAt),
					MintedBy:         orig.worker,
					MintedProtocol:   orig.protocol,
					RedeemedAt:       "",
					RedeemedBy:       orig.lastRedeem,
					RedeemedProtocol: "",
					RelayMS:          0,
					CrossWorker:      cw,
					CrossProtocol:    false,
					Hops:             hops,
				},
			})
			continue
		}

		mintIdx := -1
		redeemIdxs := make([]int, 0, len(refs))
		for idx, r := range refs {
			if r.baseAction == "mint" && mintIdx == -1 {
				mintIdx = idx
			}
			if r.baseAction == "redeem" {
				redeemIdxs = append(redeemIdxs, idx)
			}
		}

		hopActions := make([]string, len(refs))
		for idx, r := range refs {
			hopActions[idx] = r.baseAction
		}
		if len(redeemIdxs) >= 2 {
			for _, idx := range redeemIdxs[:len(redeemIdxs)-1] {
				hopActions[idx] = "relay"
				events[refs[idx].eventIdx].Action = "relay"
			}
		}

		var mintTime time.Time
		mintedAt := ""
		mintedBy := ""
		mintedProto := ""
		tokChan := ""
		if orig != nil {
			tokChan = orig.channel
			mintedBy = orig.worker
			mintedProto = orig.protocol
			if !orig.issuedAt.IsZero() {
				mintTime = orig.issuedAt
				mintedAt = formatTimelineTime(orig.issuedAt)
			}
		}
		if mintIdx >= 0 {
			m := refs[mintIdx]
			if !m.at.IsZero() {
				mintTime = m.at
				mintedAt = formatTimelineTime(m.at)
			}
			if m.workerID != "" {
				mintedBy = m.workerID
			}
			if m.protocol != "" {
				mintedProto = m.protocol
			}
		}

		var redeemTime time.Time
		redeemedAt := ""
		redeemedBy := ""
		redeemedProto := ""
		if len(redeemIdxs) > 0 {
			rd := refs[redeemIdxs[len(redeemIdxs)-1]]
			redeemTime = rd.at
			redeemedAt = formatTimelineTime(rd.at)
			redeemedBy = rd.workerID
			redeemedProto = rd.protocol
		} else if orig != nil && orig.lastRedeem != "" {
			redeemedBy = orig.lastRedeem
		}

		var hopBaseTime time.Time
		if !mintTime.IsZero() {
			hopBaseTime = mintTime
		} else {
			for _, r := range refs {
				if !r.at.IsZero() {
					hopBaseTime = r.at
					break
				}
			}
		}

		hops := make([]TokenHop, 0, len(refs))
		anyCrossWorker := mintedBy != "" && redeemedBy != "" && mintedBy != redeemedBy
		anyCrossProto := mintedProto != "" && redeemedProto != "" && mintedProto != redeemedProto

		for idx, r := range refs {
			var hopDelta int64
			if !hopBaseTime.IsZero() && !r.at.IsZero() && r.at.After(hopBaseTime) {
				hopDelta = r.at.Sub(hopBaseTime).Milliseconds()
			}
			cw := false
			cp := false
			if idx == 0 {
				if hopActions[idx] != "mint" {
					if mintedBy != "" && r.workerID != "" && r.workerID != mintedBy {
						cw = true
					}
					if mintedProto != "" && r.protocol != "" && r.protocol != mintedProto {
						cp = true
					}
				}
			} else {
				prev := refs[idx-1]
				if r.workerID != "" && ((mintedBy != "" && r.workerID != mintedBy) || (prev.workerID != "" && r.workerID != prev.workerID)) {
					cw = true
				}
				if r.protocol != "" && ((mintedProto != "" && r.protocol != mintedProto) || (prev.protocol != "" && r.protocol != prev.protocol)) {
					cp = true
				}
			}
			if cw {
				anyCrossWorker = true
			}
			if cp {
				anyCrossProto = true
			}
			hops = append(hops, TokenHop{
				Step:          r.step,
				Timestamp:     formatTimelineTime(r.at),
				WorkerID:      r.workerID,
				Protocol:      r.protocol,
				Action:        hopActions[idx],
				RouteKind:     r.routeKind,
				DeltaMS:       hopDelta,
				CrossWorker:   cw,
				CrossProtocol: cp,
			})
		}

		var relayMS int64
		if !mintTime.IsZero() && !redeemTime.IsZero() && redeemTime.After(mintTime) {
			relayMS = redeemTime.Sub(mintTime).Milliseconds()
		}

		firstAt := refs[0].at
		if firstAt.IsZero() && !mintTime.IsZero() {
			firstAt = mintTime
		}
		lineageList = append(lineageList, lineageWithTime{
			firstAt: firstAt,
			lineage: TokenLineage{
				TokenID:          refs[0].tokenID,
				CampaignID:       refs[0].campaignID,
				Channel:          tokChan,
				MintedAt:         mintedAt,
				MintedBy:         mintedBy,
				MintedProtocol:   mintedProto,
				RedeemedAt:       redeemedAt,
				RedeemedBy:       redeemedBy,
				RedeemedProtocol: redeemedProto,
				RelayMS:          relayMS,
				CrossWorker:      anyCrossWorker,
				CrossProtocol:    anyCrossProto,
				Hops:             hops,
			},
		})
	}

	slices.SortFunc(lineageList, func(a, b lineageWithTime) int {
		if cmp := compareTimelineTimes(a.firstAt, b.firstAt); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.lineage.CampaignID, b.lineage.CampaignID); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.lineage.TokenID, b.lineage.TokenID)
	})

	lineages := make([]TokenLineage, len(lineageList))
	summaryCrossWorkers := 0
	for i, item := range lineageList {
		lineages[i] = item.lineage
		if item.summaryOnly && item.lineage.CrossWorker {
			summaryCrossWorkers++
		}
	}

	// 7. Aggregate PhaseSummary in exact canonical 9-phase order.
	type phaseAccum struct {
		count     int
		first     time.Time
		last      time.Time
		protocols map[string]bool
		mitre     map[string]bool
	}
	phaseBuckets := make(map[string]*phaseAccum, len(canonicalTimelinePhases))
	crossWorkerHops := summaryCrossWorkers
	crossProtocolHops := 0
	var firstNonZero, lastNonZero time.Time

	for i, ev := range events {
		if ev.CrossWorker {
			crossWorkerHops++
		}
		if ev.CrossProtocol {
			crossProtocolHops++
		}
		et := eventTimes[i]
		if !et.IsZero() {
			if firstNonZero.IsZero() || et.Before(firstNonZero) {
				firstNonZero = et
			}
			if lastNonZero.IsZero() || et.After(lastNonZero) {
				lastNonZero = et
			}
		}

		acc, ok := phaseBuckets[ev.Phase]
		if !ok {
			acc = &phaseAccum{
				protocols: make(map[string]bool),
				mitre:     make(map[string]bool),
			}
			phaseBuckets[ev.Phase] = acc
		}
		acc.count++
		if !et.IsZero() {
			if acc.first.IsZero() || et.Before(acc.first) {
				acc.first = et
			}
			if acc.last.IsZero() || et.After(acc.last) {
				acc.last = et
			}
		}
		if ev.Protocol != "" {
			acc.protocols[ev.Protocol] = true
		}
		for _, id := range ev.MITREIDs {
			if id != "" {
				acc.mitre[id] = true
			}
		}
	}

	phaseSummary := make([]PhaseSummaryEntry, 0, len(canonicalTimelinePhases))
	for _, spec := range canonicalTimelinePhases {
		acc, ok := phaseBuckets[spec.phase]
		if !ok || acc.count == 0 {
			continue
		}
		var durMS int64
		if !acc.first.IsZero() && !acc.last.IsZero() && acc.last.After(acc.first) {
			durMS = acc.last.Sub(acc.first).Milliseconds()
		}
		phaseSummary = append(phaseSummary, PhaseSummaryEntry{
			Phase:      spec.phase,
			Tactic:     spec.tactic,
			EventCount: acc.count,
			FirstSeen:  formatTimelineTime(acc.first),
			LastSeen:   formatTimelineTime(acc.last),
			DurationMS: durMS,
			Protocols:  sortedNonNilKeys(acc.protocols),
			MITREIDs:   sortedNonNilKeys(acc.mitre),
		})
	}

	var totalDurationMS int64
	if !firstNonZero.IsZero() && !lastNonZero.IsZero() && lastNonZero.After(firstNonZero) {
		totalDurationMS = lastNonZero.Sub(firstNonZero).Milliseconds()
	}

	rev := computeTimelineRevision(snap, opts, len(events), len(lineages), truncated)

	return TimelineReport{
		SchemaVersion: TimelineSchemaVersion,
		GeneratedAt:   genAt.UTC().Format(time.RFC3339),
		Meta: TimelineMeta{
			EventCount:         len(events),
			TotalMatchedEvents: totalMatched,
			Limit:              limit,
			Truncated:          truncated,
			CampaignCount:      len(selectedCIDs),
			LineageCount:       len(lineages),
			CrossWorkerHops:    crossWorkerHops,
			CrossProtocolHops:  crossProtocolHops,
			TotalDurationMS:    totalDurationMS,
			CampaignFilter:     filterCID,
			Revision:           rev,
		},
		Campaigns:     allCampaignIDs,
		Events:        events,
		TokenLineages: lineages,
		PhaseSummary:  phaseSummary,
	}
}

func compareTimelineTimes(a, b time.Time) int {
	if a.IsZero() && b.IsZero() {
		return 0
	}
	if a.IsZero() {
		return 1
	}
	if b.IsZero() {
		return -1
	}
	if a.Before(b) {
		return -1
	}
	if a.After(b) {
		return 1
	}
	return 0
}

func compareEngineEvents(a, b engine.Event) int {
	if cmp := compareTimelineTimes(a.At, b.At); cmp != 0 {
		return cmp
	}
	if a.Seq != b.Seq {
		if a.Seq < b.Seq {
			return -1
		}
		return 1
	}
	if cmp := strings.Compare(a.CampaignID, b.CampaignID); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.WorkerID, b.WorkerID); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.RouteKind, b.RouteKind); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.Method, b.Method); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.Path, b.Path); cmp != 0 {
		return cmp
	}
	return strings.Compare(a.HoneyTokenID, b.HoneyTokenID)
}

func formatTimelineTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func sortedNonNilKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func timelineSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "info":
		return 1
	case engine.SeverityLow:
		return 2
	case engine.SeverityMedium:
		return 3
	case engine.SeverityHigh:
		return 4
	case engine.SeverityCritical:
		return 5
	default:
		return 0
	}
}

func resolveTimelinePhase(mitreIDs []string, proto, routeKind, tokenAction, rule string) (phase, tactic string) {
	bestIdx := -1
	for _, id := range mitreIDs {
		spec, ok := graphMITREByID[id]
		if !ok {
			continue
		}
		p, ok := timelineTacticToPhase[spec.tactic]
		if !ok {
			continue
		}
		if idx, ok := timelinePhaseIndex[p]; ok && idx > bestIdx {
			bestIdx = idx
		}
	}
	rk := strings.ToLower(strings.TrimSpace(routeKind))
	if bestIdx >= 0 {
		if proto == "socks5" || rk == "socks_decoy" {
			if lateralIdx, ok := timelinePhaseIndex["lateral_movement"]; ok && bestIdx < lateralIdx {
				bestIdx = lateralIdx
			}
		}
		spec := canonicalTimelinePhases[bestIdx]
		return spec.phase, spec.tactic
	}

	switch {
	case proto == "dns" || rk == "dns_decoy":
		return "exfiltration", "Exfiltration"
	case proto == "smtp" || rk == "smtp_decoy":
		return "command_and_control", "Command and Control"
	case proto == "grpc" || proto == "amqp" || proto == "mqtt" || proto == "mongodb" || proto == "kafka" || proto == "nats" || proto == "modbus" || proto == "registry" || proto == "redis" || proto == "postgres" ||
		proto == "mysql" || proto == "memcached" || proto == "ai_gateway" ||
		proto == "search" || proto == "s3" || proto == "git" || rk == "grpc_decoy" || rk == "mqtt_decoy" || rk == "mongo_decoy" || rk == "kafka_decoy" || rk == "nats_decoy" || rk == "modbus_decoy" || strings.HasPrefix(rk, "registry_"):
		return "collection", "Collection"
	case proto == "ssh" || proto == "websocket" || proto == "socks5" || rk == "ssh_decoy" || rk == "ws_decoy" || rk == "socks_decoy":
		return "lateral_movement", "Lateral Movement"
	case proto == "container_api" || strings.HasPrefix(rk, "container_api_"):
		return "execution", "Execution"
	case proto == "ldap" || rk == "ldap_decoy":
		return "discovery", "Discovery"
	case tokenAction == "redeemed" || rule == engine.SignalHoneyTokenRedeemed || rule == engine.SignalMultiWorkerCorrelate ||
		rule == engine.SignalStatefulChainPivot || tokenAction == "invalid" || rule == engine.SignalExploitProbeCaptured:
		return "initial_access", "Initial Access"
	case proto == "agent_trap" || strings.HasPrefix(rk, "agent_trap_"):
		return "reconnaissance", "Reconnaissance"
	case tokenAction == "issued" || rule == engine.SignalHoneyTokenIssued || proto == "vault" ||
		proto == "consul" || proto == "etcd" || proto == "canary":
		return "credential_access", "Credential Access"
	default:
		return "reconnaissance", "Reconnaissance"
	}
}

func isTimelineProbeRoute(rk string) bool {
	rk = strings.ToLower(strings.TrimSpace(rk))
	switch rk {
	case "mcp_probe", "graphql_probe", "ssh_decoy", "redis_decoy", "pg_decoy",
		"mysql_decoy", "ldap_decoy", "memcached_decoy", "amqp_decoy", "grpc_decoy", "mqtt_decoy", "socks_decoy", "mongo_decoy", "kafka_decoy", "nats_decoy", "modbus_decoy",
		"dns_decoy", "smtp_decoy", "ws_decoy", "ws_upgrade_required":
		return true
	}
	return strings.HasPrefix(rk, "catch_all") ||
		strings.HasPrefix(rk, "decoy_") ||
		strings.HasPrefix(rk, "registry_") ||
		strings.HasPrefix(rk, "container_api_") ||
		strings.HasPrefix(rk, "vault_") ||
		strings.HasPrefix(rk, "consul_") ||
		strings.HasPrefix(rk, "etcd_") ||
		strings.HasPrefix(rk, "search_") ||
		strings.HasPrefix(rk, "agent_trap_")
}

func initialTimelineAction(ev engine.Event, allRules []string, phase string) string {
	switch ev.TokenAction {
	case "issued":
		return "mint"
	case "redeemed":
		return "redeem"
	case "invalid":
		return "invalid"
	}
	if slices.Contains(allRules, engine.SignalExploitProbeCaptured) || isTimelineProbeRoute(ev.RouteKind) {
		return "probe"
	}
	if phase == "reconnaissance" {
		return "recon"
	}
	return "access"
}

func timelineHopAction(tokAction string, allRules []string) string {
	switch tokAction {
	case "issued":
		return "mint"
	case "redeemed":
		return "redeem"
	case "invalid":
		return "invalid"
	}
	if slices.Contains(allRules, engine.SignalMultiWorkerCorrelate) || slices.Contains(allRules, engine.SignalHoneyTokenRedeemed) {
		return "redeem"
	}
	if slices.Contains(allRules, engine.SignalHoneyTokenIssued) {
		return "mint"
	}
	return "observed"
}

func computeTimelineEventSeverity(sigMeta *timelineSignalMeta, allRules []string, action string, crossWorker bool) string {
	sev := "info"
	promote := func(cand string) {
		if timelineSeverityRank(cand) > timelineSeverityRank(sev) {
			sev = cand
		}
	}
	if sigMeta != nil {
		promote(sigMeta.maxSev)
	}
	for _, r := range allRules {
		promote(engine.RuleSeverity(r))
	}
	switch action {
	case "redeem", "relay":
		if crossWorker {
			promote(engine.SeverityCritical)
		} else {
			promote(engine.SeverityMedium)
		}
	case "invalid":
		promote(engine.SeverityMedium)
	case "mint":
		promote(engine.SeverityLow)
	}
	return sev
}

func buildTimelineEventSummary(ev engine.Event, sigSummary, action, proto string) string {
	if sigSummary != "" {
		return sigSummary
	}
	var parts []string
	if ev.Method != "" && ev.Path != "" {
		parts = append(parts, ev.Method+" "+ev.Path)
	} else if ev.Path != "" {
		parts = append(parts, ev.Path)
	} else if ev.Method != "" {
		parts = append(parts, ev.Method)
	}
	if ev.RouteKind != "" {
		parts = append(parts, "("+ev.RouteKind+")")
	}
	if ev.HoneyTokenID != "" {
		parts = append(parts, "["+action+" "+ev.HoneyTokenID+"]")
	}
	if len(parts) == 0 {
		if proto != "" {
			return proto + " " + action
		}
		return action
	}
	return engine.Sanitize(strings.Join(parts, " "), maxTimelineSummaryLen)
}

func inferTimelineChannel(routeKind, path, proto string) string {
	rk := strings.ToLower(strings.TrimSpace(routeKind))
	lp := stripQueryLower(path)
	switch {
	case rk == "recon_env" || lp == "/.env":
		return "env"
	case rk == "recon_git":
		return "git"
	case rk == "labyrinth_git":
		return "git_commit"
	case rk == "recon_openapi" || lp == "/openapi.json" || lp == "/swagger.json":
		return "openapi"
	case rk == "auth_login":
		return "login"
	case rk == "auth_exchange":
		return "exchange"
	case strings.HasPrefix(rk, "secret_"):
		return "secret"
	case strings.HasPrefix(rk, "rotate_"):
		return "rotate"
	case strings.HasPrefix(rk, "verify_"):
		return "verify"
	case rk == "decoy_actuator" || lp == "/actuator" || strings.HasPrefix(lp, "/actuator/"):
		return "actuator"
	case strings.HasPrefix(rk, "backup_"):
		return "backup"
	case strings.HasPrefix(rk, "custom_lure"):
		return "custom_lure"
	case strings.HasPrefix(rk, "mcp_") || proto == "mcp":
		return "mcp_jsonrpc"
	case rk == "diag_verify":
		return "diag_verify"
	case strings.HasPrefix(rk, "cloud_meta_") || strings.HasPrefix(lp, "/latest/meta-data"):
		return "cloud_meta"
	case strings.HasPrefix(rk, "k8s_"):
		return "k8s_api"
	case rk == "redis_decoy" || proto == "redis":
		return "redis"
	case rk == "pg_decoy" || proto == "postgres":
		return "postgres"
	case rk == "dns_decoy" || proto == "dns":
		return "dns"
	case strings.HasPrefix(rk, "labyrinth_s3_") || proto == "s3":
		return "object_store"
	case strings.HasPrefix(rk, "ai_gateway") || proto == "ai_gateway":
		return "ai_gateway"
	case rk == "smtp_decoy" || proto == "smtp":
		return "smtp"
	case rk == "ws_decoy" || proto == "websocket":
		return "websocket"
	case rk == "mysql_decoy" || proto == "mysql":
		return "mysql"
	case strings.HasPrefix(rk, "registry_"):
		return "registry"
	case strings.HasPrefix(rk, "container_api_") || proto == "container_api":
		return "container_api"
	case rk == "ldap_decoy" || proto == "ldap":
		return "ldap"
	case rk == "memcached_decoy" || proto == "memcached":
		return "memcached"
	case strings.HasPrefix(rk, "vault_") || proto == "vault":
		return "vault"
	case strings.HasPrefix(rk, "consul_") || proto == "consul":
		return "consul"
	case strings.HasPrefix(rk, "etcd_") || proto == "etcd":
		return "etcd"
	case rk == "amqp_decoy" || proto == "amqp":
		return "amqp"
	case strings.HasPrefix(rk, "search_") || proto == "search":
		return "search"
	case strings.HasPrefix(rk, "canary") || proto == "canary":
		return "canary"
	case rk == "grpc_decoy" || proto == "grpc":
		return "grpc"
	case rk == "mqtt_decoy" || proto == "mqtt":
		return "mqtt"
	case rk == "socks_decoy" || lp == "/socks5" || strings.HasPrefix(lp, "/socks5/") || proto == "socks5":
		return "socks5"
	case rk == "mongo_decoy" || lp == "/mongo" || strings.HasPrefix(lp, "/mongo/") || lp == "/mongodb" || strings.HasPrefix(lp, "/mongodb/") || proto == "mongodb":
		return "mongodb"
	case rk == "kafka_decoy" || lp == "/kafka" || strings.HasPrefix(lp, "/kafka/") || proto == "kafka":
		return "kafka"
	case rk == "nats_decoy" || lp == "/nats" || strings.HasPrefix(lp, "/nats/") || proto == "nats":
		return "nats"
	case rk == "modbus_decoy" || lp == "/modbus" || strings.HasPrefix(lp, "/modbus/") || proto == "modbus":
		return "modbus"
	case isGraphRegistryPath(lp) || proto == "registry":
		return "registry"
	case strings.HasPrefix(rk, "agent_trap_") || isGraphAgentTrapPath(lp) || proto == "agent_trap":
		return "agent_trap"
	case proto == "ssh":
		return "ssh"
	case proto == "git":
		return "git"
	case proto != "":
		return proto
	default:
		return ""
	}
}

func normalizeTimelineChannelName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) == 0 || len(s) > 32 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return ""
		}
	}
	return s
}

func extractTimelineChannelFromText(s string) string {
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "已签发 "); idx >= 0 {
		rest := s[idx+len("已签发 "):]
		if end := strings.Index(rest, " 渠道"); end > 0 && end <= 32 {
			if ch := normalizeTimelineChannelName(rest[:end]); ch != "" {
				return ch
			}
		}
	}
	if idx := strings.Index(s, "（渠道 "); idx >= 0 {
		rest := s[idx+len("（渠道 "):]
		if end := strings.Index(rest, "）"); end > 0 && end <= 32 {
			if ch := normalizeTimelineChannelName(rest[:end]); ch != "" {
				return ch
			}
		}
	}
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "channel="); idx >= 0 {
		rest := lower[idx+len("channel="):]
		end := 0
		for end < len(rest) && end < 32 {
			c := rest[end]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
				end++
				continue
			}
			break
		}
		if end > 0 {
			if ch := normalizeTimelineChannelName(rest[:end]); ch != "" {
				return ch
			}
		}
	}
	return ""
}

func computeTimelineRevision(snap engine.Snapshot, opts TimelineOptions, eventCount, lineageCount int, truncated bool) string {
	raw := fmt.Sprintf("%d|%d|%d|%d|%d|%s|%d|%d|%d|%t",
		snap.Started.UnixNano(),
		snap.At.UnixNano(),
		snap.Total.Requests,
		snap.Total.Campaigns,
		snap.Signals.Latest,
		opts.CampaignID,
		clampTimelineLimit(opts.Limit),
		eventCount,
		lineageCount,
		truncated,
	)
	sum := sha256.Sum256([]byte(raw))
	return "timeline-v1-" + hex.EncodeToString(sum[:8])
}
