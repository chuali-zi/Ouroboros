package forensics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// TimelineSchemaVersion identifies the Ouroboros kill-chain and HoneyToken
	// lineage timeline JSON schema (isomorphic with GET /control/timeline).
	TimelineSchemaVersion = "ouroboros-timeline-v1"

	// MaxOfflineTimelineEvents caps the maximum number of kill-chain events
	// projected into a single offline TimelineReport.
	MaxOfflineTimelineEvents = 4096

	// maxTimelineSourceRecords bounds raw normalized records buffered during
	// Analyze so companion signals can merge cleanly before capping output events.
	maxTimelineSourceRecords = 8192
)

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

// TimelineReport is the deterministic, schema-versioned kill-chain and
// HoneyToken lineage timeline projection ("ouroboros-timeline-v1").
type TimelineReport struct {
	SchemaVersion string              `json:"schema_version"`
	GeneratedAt   string              `json:"generated_at"`
	Meta          TimelineMeta        `json:"meta"`
	Campaigns     []string            `json:"campaigns"`
	Events        []KillChainEvent    `json:"events"`
	TokenLineages []TokenLineage      `json:"lineages"`
	PhaseSummary  []PhaseSummaryEntry `json:"phase_summary"`
}

type timelineSourceRecord struct {
	order                uint64
	seq                  uint64
	eventSeq             uint64
	at                   time.Time
	kind                 string // "event" or "signal"
	campaignID           string
	workerID             string
	ip                   string
	protocol             string
	method               string
	path                 string
	routeKind            string
	rule                 string
	severity             string
	status               int
	depth                int
	honeyTokenID         string
	tokenAction          string
	tokenChannel         string
	evidenceOriginWorker string
	summary              string
	techniques           []string
	extraSignals         []string
	isProbe              bool
	hasCorrelationSignal bool
	summarySevRank       int
}

type killChainPhaseSpec struct {
	phase  string
	tactic string
}

// canonicalKillChainPhases defines the exact 9 kill-chain phases in fixed order.
var canonicalKillChainPhases = []killChainPhaseSpec{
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

var killChainPhaseIndex = func() map[string]int {
	m := make(map[string]int, len(canonicalKillChainPhases))
	for i, spec := range canonicalKillChainPhases {
		m[spec.phase] = i
	}
	return m
}()

var mitreTacticToPhase = map[string]string{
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

// BuildTimeline constructs a deterministic kill-chain and HoneyToken lineage
// TimelineReport from an offline forensic Report without mutating rep.
func BuildTimeline(rep *Report) TimelineReport {
	if rep == nil {
		return emptyTimelineReport(epochZeroRFC3339, nil)
	}

	genAt := rep.GeneratedAt
	if genAt == "" {
		genAt = epochZeroRFC3339
	}

	campSet := make(map[string]bool, len(rep.Campaigns))
	for _, c := range rep.Campaigns {
		if c.CampaignID != "" {
			campSet[c.CampaignID] = true
		}
	}

	records, overflowDropped := extractTimelineSources(rep)
	for _, rec := range records {
		if rec.campaignID != "" {
			campSet[rec.campaignID] = true
		}
	}
	campaigns := nonNilStrings(sortedKeys(campSet))

	if len(records) == 0 {
		return emptyTimelineReport(genAt, campaigns)
	}

	// Sort raw records deterministically before companion signal merging.
	slices.SortFunc(records, compareTimelineSourceRecords)

	// Merge companion native signals (event_seq > 0) into their parent events
	// while keeping all standalone signals intact.
	merged := mergeCompanionSignals(records)
	slices.SortFunc(merged, compareTimelineSourceRecords)

	totalMatched := len(merged) + overflowDropped
	truncated := overflowDropped > 0
	if len(merged) > MaxOfflineTimelineEvents {
		merged = merged[:MaxOfflineTimelineEvents]
		truncated = true
	}

	// Pass 1: resolve canonical token channels and origin metadata per (campaign, token).
	tokenChannels := resolveTokenChannels(merged)
	tokenOrigins := resolveTokenOrigins(merged, tokenChannels)

	// Earliest non-zero timestamp serves as the timeline delta_ms anchor.
	var baseTime time.Time
	for _, rec := range merged {
		if !rec.at.IsZero() {
			baseTime = rec.at
			break
		}
	}

	// Pass 2: build chronological KillChainEvent slice and collect token hop references.
	events := make([]KillChainEvent, 0, len(merged))
	eventTimes := make([]time.Time, 0, len(merged))
	prevCampWorker := make(map[string]string, len(campaigns))
	prevCampProto := make(map[string]string, len(campaigns))

	type hopRef struct {
		eventIdx     int
		step         int
		at           time.Time
		kind         string // "event" or "signal"
		campaignID   string
		tokenID      string
		workerID     string
		protocol     string
		routeKind    string
		baseAction   string // "mint", "redeem", "invalid", "observed"
		originWorker string
	}
	hopsByToken := make(map[string][]hopRef)
	tokenOrderKeys := make([]string, 0)

	for i, rec := range merged {
		step := i + 1
		var deltaMS int64
		if !baseTime.IsZero() && !rec.at.IsZero() && rec.at.After(baseTime) {
			deltaMS = rec.at.Sub(baseTime).Milliseconds()
		}

		mitreIDs := dedupSortedStrings(rec.techniques)
		phase, tactic := resolveKillChainPhase(mitreIDs, rec.protocol, rec.routeKind, rec.tokenAction, rec.rule)

		tokKey := ""
		tokChan := ""
		var tokOrigin tokenOriginMeta
		if rec.honeyTokenID != "" {
			tokKey = rec.campaignID + "\x00" + rec.honeyTokenID
			tokChan = tokenChannels[tokKey]
			tokOrigin = tokenOrigins[tokKey]
		}

		action := initialKillChainAction(rec, phase)
		isTokenRedeem := action == "redeem"

		crossWorker := rec.hasCorrelationSignal || rec.rule == "multi_worker_correlation"
		if prevW := prevCampWorker[rec.campaignID]; prevW != "" && rec.workerID != "" && prevW != rec.workerID {
			crossWorker = true
		}
		if isTokenRedeem && tokOrigin.worker != "" && rec.workerID != "" && tokOrigin.worker != rec.workerID {
			crossWorker = true
		}

		crossProtocol := false
		if prevP := prevCampProto[rec.campaignID]; prevP != "" && rec.protocol != "" && prevP != rec.protocol {
			crossProtocol = true
		}
		if isTokenRedeem && tokOrigin.protocol != "" && rec.protocol != "" && tokOrigin.protocol != rec.protocol {
			crossProtocol = true
		}

		if rec.workerID != "" {
			prevCampWorker[rec.campaignID] = rec.workerID
		}
		if rec.protocol != "" {
			prevCampProto[rec.campaignID] = rec.protocol
		}

		sev := computeEventSeverity(rec, action, crossWorker)
		routeKind := rec.routeKind
		if routeKind == "" {
			routeKind = rec.rule
		}
		summary := buildKillChainSummary(rec, action)

		ev := KillChainEvent{
			Step:          step,
			Timestamp:     formatTimelineTime(rec.at),
			DeltaMS:       deltaMS,
			CampaignID:    rec.campaignID,
			WorkerID:      rec.workerID,
			IP:            rec.ip,
			Protocol:      rec.protocol,
			Phase:         phase,
			Tactic:        tactic,
			RouteKind:     routeKind,
			Action:        action,
			Severity:      sev,
			Depth:         rec.depth,
			MITREIDs:      mitreIDs,
			TokenID:       rec.honeyTokenID,
			TokenChannel:  tokChan,
			CrossWorker:   crossWorker,
			CrossProtocol: crossProtocol,
			Summary:       summary,
		}
		events = append(events, ev)
		eventTimes = append(eventTimes, rec.at)

		if rec.honeyTokenID != "" {
			hopAct := tokenHopActionKind(rec)
			if hopAct != "" {
				if _, exists := hopsByToken[tokKey]; !exists {
					tokenOrderKeys = append(tokenOrderKeys, tokKey)
				}
				hopsByToken[tokKey] = append(hopsByToken[tokKey], hopRef{
					eventIdx:     i,
					step:         step,
					at:           rec.at,
					kind:         rec.kind,
					campaignID:   rec.campaignID,
					tokenID:      rec.honeyTokenID,
					workerID:     rec.workerID,
					protocol:     rec.protocol,
					routeKind:    routeKind,
					baseAction:   hopAct,
					originWorker: rec.evidenceOriginWorker,
				})
			}
		}
	}

	// Pass 3: reconstruct deterministic mint -> relay -> redeem TokenLineages.
	type lineageWithTime struct {
		firstAt time.Time
		lineage TokenLineage
	}
	lineageList := make([]lineageWithTime, 0, len(tokenOrderKeys))

	for _, tokKey := range tokenOrderKeys {
		rawRefs := hopsByToken[tokKey]
		if len(rawRefs) == 0 {
			continue
		}

		// Suppress redundant standalone signals when an event already recorded
		// the exact same (action, worker, protocol) hop for this token, or when
		// a mint event by the same worker already exists (companion mint signals
		// lose event_seq and protocol context after JSON Report round-tripping).
		type dedupKey struct {
			act    string
			worker string
			proto  string
		}
		eventSeen := make(map[dedupKey]bool, len(rawRefs))
		eventMintWorker := make(map[string]bool, 1)
		for _, r := range rawRefs {
			if r.kind == "event" && (r.baseAction == "mint" || r.baseAction == "redeem") {
				eventSeen[dedupKey{act: r.baseAction, worker: r.workerID, proto: r.protocol}] = true
				if r.baseAction == "mint" {
					eventMintWorker[r.workerID] = true
				}
			}
		}

		filtered := make([]hopRef, 0, len(rawRefs))
		sigSeen := make(map[dedupKey]bool, len(rawRefs))
		for _, r := range rawRefs {
			if r.kind == "signal" && (r.baseAction == "mint" || r.baseAction == "redeem") {
				if r.baseAction == "mint" && eventMintWorker[r.workerID] {
					continue
				}
				k := dedupKey{act: r.baseAction, worker: r.workerID, proto: r.protocol}
				if eventSeen[k] || sigSeen[k] {
					continue
				}
				sigSeen[k] = true
			}
			filtered = append(filtered, r)
		}
		if len(filtered) == 0 {
			filtered = rawRefs[:1]
		}

		// Identify mint hop and intermediate relay vs final redeem hops.
		mintIdx := -1
		redeemIdxs := make([]int, 0, len(filtered))
		for idx, r := range filtered {
			if r.baseAction == "mint" && mintIdx == -1 {
				mintIdx = idx
			}
			if r.baseAction == "redeem" {
				redeemIdxs = append(redeemIdxs, idx)
			}
		}

		hopActions := make([]string, len(filtered))
		for idx, r := range filtered {
			hopActions[idx] = r.baseAction
		}
		if len(redeemIdxs) >= 2 {
			for _, idx := range redeemIdxs[:len(redeemIdxs)-1] {
				hopActions[idx] = "relay"
				evIdx := filtered[idx].eventIdx
				events[evIdx].Action = "relay"
				if merged[evIdx].summary == "" {
					events[evIdx].Summary = buildKillChainSummary(merged[evIdx], "relay")
				}
			}
		}

		tokOrigin := tokenOrigins[tokKey]
		tokChan := tokenChannels[tokKey]

		var mintTime time.Time
		mintedAt := ""
		mintedBy := tokOrigin.worker
		mintedProto := tokOrigin.protocol
		if mintIdx >= 0 {
			m := filtered[mintIdx]
			mintTime = m.at
			mintedAt = formatTimelineTime(m.at)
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
			rd := filtered[redeemIdxs[len(redeemIdxs)-1]]
			redeemTime = rd.at
			redeemedAt = formatTimelineTime(rd.at)
			redeemedBy = rd.workerID
			redeemedProto = rd.protocol
		}

		var hopBaseTime time.Time
		if !mintTime.IsZero() {
			hopBaseTime = mintTime
		} else {
			for _, r := range filtered {
				if !r.at.IsZero() {
					hopBaseTime = r.at
					break
				}
			}
		}

		hops := make([]TokenHop, 0, len(filtered))
		anyCrossWorker := mintedBy != "" && redeemedBy != "" && mintedBy != redeemedBy
		anyCrossProto := mintedProto != "" && redeemedProto != "" && mintedProto != redeemedProto

		for idx, r := range filtered {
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
				prev := filtered[idx-1]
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

		firstAt := filtered[0].at
		lineageList = append(lineageList, lineageWithTime{
			firstAt: firstAt,
			lineage: TokenLineage{
				TokenID:          filtered[0].tokenID,
				CampaignID:       filtered[0].campaignID,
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
		if cmp := compareTimes(a.firstAt, b.firstAt); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.lineage.CampaignID, b.lineage.CampaignID); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.lineage.TokenID, b.lineage.TokenID)
	})

	lineages := make([]TokenLineage, len(lineageList))
	for i, item := range lineageList {
		lineages[i] = item.lineage
	}

	// Pass 4: aggregate PhaseSummary in exact canonical 9-phase order.
	type phaseAccum struct {
		count     int
		first     time.Time
		last      time.Time
		protocols map[string]bool
		mitre     map[string]bool
	}
	phaseBuckets := make(map[string]*phaseAccum, len(canonicalKillChainPhases))
	crossWorkerHops := 0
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

	phaseSummary := make([]PhaseSummaryEntry, 0, len(canonicalKillChainPhases))
	for _, spec := range canonicalKillChainPhases {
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
			Protocols:  nonNilStrings(sortedKeys(acc.protocols)),
			MITREIDs:   nonNilStrings(sortedKeys(acc.mitre)),
		})
	}

	var totalDurationMS int64
	if !firstNonZero.IsZero() && !lastNonZero.IsZero() && lastNonZero.After(firstNonZero) {
		totalDurationMS = lastNonZero.Sub(firstNonZero).Milliseconds()
	}

	rev := computeOfflineTimelineRevision(genAt, campaigns, len(events), len(lineages), truncated)

	return TimelineReport{
		SchemaVersion: TimelineSchemaVersion,
		GeneratedAt:   genAt,
		Meta: TimelineMeta{
			EventCount:         len(events),
			TotalMatchedEvents: totalMatched,
			Limit:              MaxOfflineTimelineEvents,
			Truncated:          truncated,
			CampaignCount:      len(campaigns),
			LineageCount:       len(lineages),
			CrossWorkerHops:    crossWorkerHops,
			CrossProtocolHops:  crossProtocolHops,
			TotalDurationMS:    totalDurationMS,
			CampaignFilter:     "",
			Revision:           rev,
		},
		Campaigns:     campaigns,
		Events:        events,
		TokenLineages: lineages,
		PhaseSummary:  phaseSummary,
	}
}

// RenderTimelineJSON builds the offline kill-chain and HoneyToken lineage
// timeline from rep and encodes it as deterministic, pretty-printed JSON with
// schema_version "ouroboros-timeline-v1" and a trailing newline.
func RenderTimelineJSON(rep *Report) ([]byte, error) {
	tl := BuildTimeline(rep)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(tl); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderTimelineMarkdown renders a deterministic Chinese Markdown report
// containing the canonical 9-phase duration table, HoneyToken lineage hop
// chain table, and chronological kill-chain event timeline table. All untrusted
// telemetry strings are escaped to neutralize pipes, backslashes, newlines,
// HTML tags, and control bytes.
func RenderTimelineMarkdown(rep *Report) string {
	tl := BuildTimeline(rep)
	m := tl.Meta

	var b strings.Builder
	b.Grow(4096)

	b.WriteString("# Ouroboros 攻击杀伤链与 HoneyToken 血缘时间线报告\n\n")
	b.WriteString("- **Schema 版本**：`" + sanitizeMarkdownInline(tl.SchemaVersion) + "`\n")
	b.WriteString("- **生成时间 (UTC)**：`" + sanitizeMarkdownInline(tl.GeneratedAt) + "`\n")
	b.WriteString("- **修订版本 (Revision)**：`" + sanitizeMarkdownInline(nonEmptyOrDash(m.Revision)) + "`\n")
	campList := "-"
	if len(tl.Campaigns) > 0 {
		shown := limitStrings(tl.Campaigns, 8)
		campList = strings.Join(shown, ", ")
		if len(tl.Campaigns) > 8 {
			campList += fmt.Sprintf(" (+%d)", len(tl.Campaigns)-8)
		}
	}
	fmt.Fprintf(&b, "- **涉及战役 (%d)**：`%s`\n", m.CampaignCount, sanitizeMarkdownInline(campList))
	fmt.Fprintf(&b, "- **时间线统计**：事件 %d（匹配 %d / 上限 %d / 截断=%t）/ 令牌血缘 %d / 跨 Worker 跳变 %d / 跨协议跳变 %d / 总耗时 %d ms\n\n",
		m.EventCount, m.TotalMatchedEvents, m.Limit, m.Truncated, m.LineageCount, m.CrossWorkerHops, m.CrossProtocolHops, m.TotalDurationMS)

	// Section 1: Phase Duration Table (canonical 9-phase order)
	b.WriteString("## 1. 杀伤链阶段耗时分布\n\n")
	if len(tl.PhaseSummary) == 0 {
		b.WriteString("当前输入日志中未观测到有效杀伤链阶段事件。\n\n")
	} else {
		b.WriteString("| 阶段 (Phase) | MITRE 战术 (Tactic) | 事件数 | 首次观测 (UTC) | 末次观测 (UTC) | 耗时 (ms) | 涉及协议 | MITRE 技术 |\n")
		b.WriteString("| :--- | :--- | ---: | :--- | :--- | ---: | :--- | :--- |\n")
		for _, ps := range tl.PhaseSummary {
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %d | %s | %s |\n",
				escapeMarkdownCell(ps.Phase),
				escapeMarkdownCell(ps.Tactic),
				ps.EventCount,
				escapeMarkdownCell(nonEmptyOrDash(ps.FirstSeen)),
				escapeMarkdownCell(nonEmptyOrDash(ps.LastSeen)),
				ps.DurationMS,
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ps.Protocols, ", "))),
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ps.MITREIDs, ", "))),
			)
		}
		b.WriteString("\n")
	}

	// Section 2: HoneyToken Lineage Hop Chains
	b.WriteString("## 2. HoneyToken 血缘与跨协议跳链\n\n")
	if len(tl.TokenLineages) == 0 {
		b.WriteString("当前输入日志中未观测到 HoneyToken 签发或兑现血缘记录。\n\n")
	} else {
		b.WriteString("| Token ID | 战役 ID | 通道 | 签发者 / 协议 | 兑现者 / 协议 | 中继耗时 (ms) | 跨 Worker | 跨协议 | 血缘跳链轨迹 |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- |\n")
		for _, lin := range tl.TokenLineages {
			mintCol := formatActorProto(lin.MintedBy, lin.MintedProtocol)
			redeemCol := formatActorProto(lin.RedeemedBy, lin.RedeemedProtocol)
			hopParts := make([]string, 0, len(lin.Hops))
			for _, h := range lin.Hops {
				hopParts = append(hopParts, fmt.Sprintf("#%d %s(%s, +%dms)",
					h.Step, h.Action, formatActorProto(h.WorkerID, h.Protocol), h.DeltaMS))
			}
			hopChain := "-"
			if len(hopParts) > 0 {
				hopChain = strings.Join(hopParts, " -> ")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %t | %t | %s |\n",
				escapeMarkdownCell(nonEmptyOrDash(lin.TokenID)),
				escapeMarkdownCell(nonEmptyOrDash(lin.CampaignID)),
				escapeMarkdownCell(nonEmptyOrDash(lin.Channel)),
				escapeMarkdownCell(mintCol),
				escapeMarkdownCell(redeemCol),
				lin.RelayMS,
				lin.CrossWorker,
				lin.CrossProtocol,
				escapeMarkdownCell(hopChain),
			)
		}
		b.WriteString("\n")
	}

	// Section 3: Chronological Kill-Chain Timeline Table
	b.WriteString("## 3. 杀伤链事件时间轴\n\n")
	if len(tl.Events) == 0 {
		b.WriteString("当前输入日志中未观测到杀伤链事件记录。\n")
	} else {
		b.WriteString("| 步骤 | 时间 (UTC) | 相对耗时 (ms) | 战役 | Worker | 来源 IP | 协议 | 阶段 | 动作 | 严重度 | 深度 | 令牌 (通道) | 跨 Worker / 协议 | MITRE | 摘要 |\n")
		b.WriteString("| ---: | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- |\n")
		for _, ev := range tl.Events {
			tokCol := "-"
			if ev.TokenID != "" {
				if ev.TokenChannel != "" {
					tokCol = ev.TokenID + " (" + ev.TokenChannel + ")"
				} else {
					tokCol = ev.TokenID
				}
			}
			crossCol := fmt.Sprintf("%t / %t", ev.CrossWorker, ev.CrossProtocol)
			fmt.Fprintf(&b, "| %d | %s | +%d | %s | %s | %s | %s | %s | %s | %s | %d | %s | %s | %s | %s |\n",
				ev.Step,
				escapeMarkdownCell(nonEmptyOrDash(ev.Timestamp)),
				ev.DeltaMS,
				escapeMarkdownCell(nonEmptyOrDash(ev.CampaignID)),
				escapeMarkdownCell(nonEmptyOrDash(ev.WorkerID)),
				escapeMarkdownCell(nonEmptyOrDash(ev.IP)),
				escapeMarkdownCell(nonEmptyOrDash(ev.Protocol)),
				escapeMarkdownCell(ev.Phase),
				escapeMarkdownCell(nonEmptyOrDash(ev.Action)),
				escapeMarkdownCell(nonEmptyOrDash(ev.Severity)),
				ev.Depth,
				escapeMarkdownCell(tokCol),
				escapeMarkdownCell(crossCol),
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ev.MITREIDs, ", "))),
				escapeMarkdownCell(nonEmptyOrDash(ev.Summary)),
			)
		}
		if m.Truncated {
			fmt.Fprintf(&b, "\n> 注：离线杀伤链时间线已达上限 %d 条（总匹配 %d 条记录）。\n", m.Limit, m.TotalMatchedEvents)
		}
	}

	return b.String()
}

func emptyTimelineReport(genAt string, campaigns []string) TimelineReport {
	if genAt == "" {
		genAt = epochZeroRFC3339
	}
	if campaigns == nil {
		campaigns = []string{}
	}
	rev := computeOfflineTimelineRevision(genAt, campaigns, 0, 0, false)
	return TimelineReport{
		SchemaVersion: TimelineSchemaVersion,
		GeneratedAt:   genAt,
		Meta: TimelineMeta{
			Limit:          MaxOfflineTimelineEvents,
			CampaignCount:  len(campaigns),
			CampaignFilter: "",
			Revision:       rev,
		},
		Campaigns:     campaigns,
		Events:        []KillChainEvent{},
		TokenLineages: []TokenLineage{},
		PhaseSummary:  []PhaseSummaryEntry{},
	}
}

func extractTimelineSources(rep *Report) ([]timelineSourceRecord, int) {
	if len(rep.timelineRecords) > 0 {
		out := make([]timelineSourceRecord, len(rep.timelineRecords))
		for i, r := range rep.timelineRecords {
			cp := r
			cp.techniques = slices.Clone(r.techniques)
			cp.extraSignals = slices.Clone(r.extraSignals)
			out[i] = cp
		}
		overflow := 0
		if rep.timelineTotal > len(rep.timelineRecords) {
			overflow = rep.timelineTotal - len(rep.timelineRecords)
		}
		return out, overflow
	}

	// Fallback path for manually constructed or JSON-deserialized Reports.
	var out []timelineSourceRecord
	var order uint64
	overflow := 0
	for _, c := range rep.Campaigns {
		overflow += c.TimelineDropped
		cid := c.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		for _, te := range c.Timeline {
			order++
			at := parseTimelineTime(te.At)
			norm := normalizedRecord{
				kind:         te.Kind,
				source:       te.Source,
				seq:          te.Seq,
				at:           at,
				campaignID:   cid,
				workerID:     te.WorkerID,
				ip:           te.IP,
				method:       strings.ToUpper(te.Method),
				path:         te.Path,
				routeKind:    te.RouteKind,
				rule:         te.Rule,
				severity:     te.Severity,
				status:       te.Status,
				depth:        te.Depth,
				honeyTokenID: te.HoneyTokenID,
				tokenAction:  strings.ToLower(te.TokenAction),
				summary:      te.Summary,
			}
			proto := te.Protocol
			if proto == "" {
				proto = inferProtocol(norm)
			}
			techs := slices.Clone(te.Techniques)
			if len(techs) == 0 {
				hits := matchMITRE(norm)
				if len(hits) > 0 {
					techs = make([]string, 0, len(hits))
					for _, h := range hits {
						techs = append(techs, h.id)
					}
				}
			}
			wid := te.WorkerID
			if wid == "" {
				if te.IP != "" {
					wid = "ip:" + te.IP
				} else {
					wid = "unknown"
				}
			}
			sev := strings.ToLower(strings.TrimSpace(te.Severity))
			if sev == "" {
				if te.Kind == "signal" {
					sev = normalizeSeverity("", te.Rule)
				} else {
					sev = "info"
				}
			}
			out = append(out, timelineSourceRecord{
				order:          order,
				seq:            te.Seq,
				at:             at,
				kind:           te.Kind,
				campaignID:     cid,
				workerID:       wid,
				ip:             te.IP,
				protocol:       proto,
				method:         norm.method,
				path:           te.Path,
				routeKind:      te.RouteKind,
				rule:           te.Rule,
				severity:       sev,
				status:         te.Status,
				depth:          te.Depth,
				honeyTokenID:   te.HoneyTokenID,
				tokenAction:    norm.tokenAction,
				tokenChannel:   extractChannelFromText(te.Summary),
				summary:        te.Summary,
				techniques:     techs,
				isProbe:        isProbeEvent(norm),
				summarySevRank: severityRank(sev),
			})
		}
	}
	return out, overflow
}

func mergeCompanionSignals(records []timelineSourceRecord) []timelineSourceRecord {
	merged := make([]timelineSourceRecord, 0, len(records))
	parentByKey := make(map[string]int, len(records))

	// Pass 1: retain all events and index by (campaign_id, seq).
	for _, rec := range records {
		if rec.kind != "signal" {
			idx := len(merged)
			merged = append(merged, rec)
			if rec.seq > 0 {
				key := rec.campaignID + "\x00" + strconv.FormatUint(rec.seq, 10)
				if _, exists := parentByKey[key]; !exists {
					parentByKey[key] = idx
				}
			}
		}
	}

	// Pass 2: merge signals tied to a known parent event; retain standalone signals.
	for _, rec := range records {
		if rec.kind != "signal" {
			continue
		}
		if rec.eventSeq > 0 {
			key := rec.campaignID + "\x00" + strconv.FormatUint(rec.eventSeq, 10)
			if idx, ok := parentByKey[key]; ok {
				p := &merged[idx]
				if severityRank(rec.severity) > severityRank(p.severity) {
					p.severity = rec.severity
				}
				if len(rec.techniques) > 0 {
					p.techniques = append(p.techniques, rec.techniques...)
				}
				if rec.rule != "" {
					p.extraSignals = append(p.extraSignals, rec.rule)
					if rec.rule == "multi_worker_correlation" {
						p.hasCorrelationSignal = true
					}
				}
				if p.tokenChannel == "" && rec.tokenChannel != "" {
					p.tokenChannel = rec.tokenChannel
				}
				if p.evidenceOriginWorker == "" && rec.evidenceOriginWorker != "" {
					p.evidenceOriginWorker = rec.evidenceOriginWorker
				}
				if p.honeyTokenID == "" && rec.honeyTokenID != "" {
					p.honeyTokenID = rec.honeyTokenID
				}
				if p.tokenAction == "" {
					switch rec.rule {
					case "honeytoken_issued":
						p.tokenAction = "issued"
					case "honeytoken_redeemed", "multi_worker_correlation":
						p.tokenAction = "redeemed"
					}
				}
				if rec.summary != "" {
					sigRank := severityRank(rec.severity)
					if p.summary == "" || rec.rule == "multi_worker_correlation" || sigRank > p.summarySevRank {
						p.summary = rec.summary
						p.summarySevRank = sigRank
					}
				}
				continue
			}
		}
		merged = append(merged, rec)
	}

	return merged
}

func compareTimelineSourceRecords(a, b timelineSourceRecord) int {
	if cmp := compareTimes(a.at, b.at); cmp != 0 {
		return cmp
	}
	if a.seq != b.seq {
		if a.seq < b.seq {
			return -1
		}
		return 1
	}
	if cmp := strings.Compare(a.campaignID, b.campaignID); cmp != 0 {
		return cmp
	}
	if ka, kb := kindPriority(a.kind), kindPriority(b.kind); ka != kb {
		return ka - kb
	}
	if ta, tb := tokenActionPriority(a.tokenAction, a.rule), tokenActionPriority(b.tokenAction, b.rule); ta != tb {
		return ta - tb
	}
	if cmp := strings.Compare(a.workerID, b.workerID); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.protocol, b.protocol); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.routeKind, b.routeKind); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.method, b.method); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.path, b.path); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.honeyTokenID, b.honeyTokenID); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.rule, b.rule); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.summary, b.summary); cmp != 0 {
		return cmp
	}
	if a.order < b.order {
		return -1
	}
	if a.order > b.order {
		return 1
	}
	return 0
}

func kindPriority(kind string) int {
	if kind == "event" {
		return 0
	}
	return 1
}

func tokenActionPriority(tokAction, rule string) int {
	switch tokAction {
	case "issued":
		return 0
	case "redeemed":
		return 1
	case "invalid":
		return 2
	}
	switch rule {
	case "honeytoken_issued":
		return 0
	case "honeytoken_redeemed", "multi_worker_correlation":
		return 1
	default:
		return 3
	}
}

type tokenOriginMeta struct {
	worker   string
	protocol string
}

func resolveTokenChannels(records []timelineSourceRecord) map[string]string {
	chMap := make(map[string]string)

	// Priority 1: explicit channel parsed from JSON field or engine signal summary.
	for _, rec := range records {
		if rec.honeyTokenID == "" || rec.tokenChannel == "" {
			continue
		}
		key := rec.campaignID + "\x00" + rec.honeyTokenID
		if _, exists := chMap[key]; !exists {
			chMap[key] = rec.tokenChannel
		}
	}

	// Priority 2: infer channel from minting event's route_kind/path/protocol.
	for _, rec := range records {
		if rec.honeyTokenID == "" {
			continue
		}
		if rec.tokenAction != "issued" && rec.rule != "honeytoken_issued" {
			continue
		}
		key := rec.campaignID + "\x00" + rec.honeyTokenID
		if _, exists := chMap[key]; exists {
			continue
		}
		if ch := inferChannelFromRecord(rec.routeKind, rec.path, rec.protocol); ch != "" {
			chMap[key] = ch
		}
	}

	// Priority 3: fallback to first record referencing the token.
	for _, rec := range records {
		if rec.honeyTokenID == "" {
			continue
		}
		key := rec.campaignID + "\x00" + rec.honeyTokenID
		if _, exists := chMap[key]; exists {
			continue
		}
		if ch := inferChannelFromRecord(rec.routeKind, rec.path, rec.protocol); ch != "" {
			chMap[key] = ch
		}
	}

	return chMap
}

func resolveTokenOrigins(records []timelineSourceRecord, tokenChannels map[string]string) map[string]tokenOriginMeta {
	origins := make(map[string]tokenOriginMeta)

	// Pass 1a: direct mint event provides ground-truth origin worker & protocol.
	for _, rec := range records {
		if rec.honeyTokenID == "" || rec.kind != "event" || rec.tokenAction != "issued" {
			continue
		}
		key := rec.campaignID + "\x00" + rec.honeyTokenID
		if _, exists := origins[key]; !exists {
			origins[key] = tokenOriginMeta{
				worker:   rec.workerID,
				protocol: rec.protocol,
			}
		}
	}

	// Pass 1b: fallback to standalone honeytoken_issued signal when no mint event exists.
	for _, rec := range records {
		if rec.honeyTokenID == "" {
			continue
		}
		if rec.tokenAction != "issued" && rec.rule != "honeytoken_issued" {
			continue
		}
		key := rec.campaignID + "\x00" + rec.honeyTokenID
		if _, exists := origins[key]; !exists {
			proto := rec.protocol
			if rec.kind == "signal" {
				if chProto := channelToProtocol(tokenChannels[key]); chProto != "" {
					proto = chProto
				}
			}
			origins[key] = tokenOriginMeta{
				worker:   rec.workerID,
				protocol: proto,
			}
		}
	}

	// Pass 2: backfill origin worker from correlation signal evidence and origin
	// protocol from channel when the mint event is absent (e.g., offline canary
	// or rotated log window).
	for _, rec := range records {
		if rec.honeyTokenID == "" {
			continue
		}
		key := rec.campaignID + "\x00" + rec.honeyTokenID
		cur := origins[key]
		if cur.worker == "" && rec.evidenceOriginWorker != "" {
			cur.worker = rec.evidenceOriginWorker
		}
		if cur.protocol == "" {
			if ch := tokenChannels[key]; ch != "" {
				cur.protocol = channelToProtocol(ch)
			}
		}
		if cur.worker != "" || cur.protocol != "" {
			origins[key] = cur
		}
	}

	return origins
}

func resolveKillChainPhase(mitreIDs []string, proto, routeKind, tokenAction, rule string) (phase, tactic string) {
	bestIdx := -1
	for _, id := range mitreIDs {
		spec, ok := mitreByID[id]
		if !ok {
			continue
		}
		p, ok := mitreTacticToPhase[spec.tactic]
		if !ok {
			continue
		}
		if idx, ok := killChainPhaseIndex[p]; ok && idx > bestIdx {
			bestIdx = idx
		}
	}
	rk := strings.ToLower(strings.TrimSpace(routeKind))
	if bestIdx >= 0 {
		if proto == "socks5" || rk == "socks_decoy" {
			if lateralIdx, ok := killChainPhaseIndex["lateral_movement"]; ok && bestIdx < lateralIdx {
				bestIdx = lateralIdx
			}
		}
		spec := canonicalKillChainPhases[bestIdx]
		return spec.phase, spec.tactic
	}

	// Fallback phase inference when MITRE techniques are absent.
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
	case tokenAction == "redeemed" || rule == "honeytoken_redeemed" || rule == "multi_worker_correlation" ||
		rule == "stateful_chain_pivot" || tokenAction == "invalid" || rule == "exploit_probe_captured":
		return "initial_access", "Initial Access"
	case proto == "agent_trap" || strings.HasPrefix(rk, "agent_trap_"):
		return "reconnaissance", "Reconnaissance"
	case tokenAction == "issued" || rule == "honeytoken_issued" || proto == "vault" ||
		proto == "consul" || proto == "etcd" || proto == "canary":
		return "credential_access", "Credential Access"
	default:
		return "reconnaissance", "Reconnaissance"
	}
}

func initialKillChainAction(rec timelineSourceRecord, phase string) string {
	switch rec.tokenAction {
	case "issued":
		return "mint"
	case "redeemed":
		return "redeem"
	case "invalid":
		return "invalid"
	}
	if rec.kind == "signal" {
		switch rec.rule {
		case "honeytoken_issued":
			return "mint"
		case "honeytoken_redeemed", "multi_worker_correlation":
			return "redeem"
		default:
			if rec.rule != "" {
				return rec.rule
			}
			return "signal"
		}
	}
	if rec.isProbe {
		return "probe"
	}
	if phase == "reconnaissance" {
		return "recon"
	}
	return "access"
}

func tokenHopActionKind(rec timelineSourceRecord) string {
	switch rec.tokenAction {
	case "issued":
		return "mint"
	case "redeemed":
		return "redeem"
	case "invalid":
		return "invalid"
	}
	switch rec.rule {
	case "honeytoken_issued":
		return "mint"
	case "honeytoken_redeemed", "multi_worker_correlation":
		return "redeem"
	}
	if rec.honeyTokenID != "" && rec.kind == "event" {
		return "observed"
	}
	return ""
}

func computeEventSeverity(rec timelineSourceRecord, action string, crossWorker bool) string {
	sev := strings.ToLower(strings.TrimSpace(rec.severity))
	if sev == "" {
		sev = "info"
	}
	promote := func(cand string) {
		if severityRank(cand) > severityRank(sev) {
			sev = cand
		}
	}
	for _, sr := range rec.extraSignals {
		promote(ruleSeverity(sr))
	}
	if rec.rule != "" {
		promote(ruleSeverity(rec.rule))
	}
	switch action {
	case "redeem", "relay":
		if crossWorker {
			promote("critical")
		} else {
			promote("medium")
		}
	case "invalid":
		promote("medium")
	case "mint":
		promote("low")
	}
	return sev
}

func buildKillChainSummary(rec timelineSourceRecord, action string) string {
	if rec.summary != "" {
		return rec.summary
	}
	var parts []string
	if rec.method != "" && rec.path != "" {
		parts = append(parts, rec.method+" "+rec.path)
	} else if rec.path != "" {
		parts = append(parts, rec.path)
	} else if rec.method != "" {
		parts = append(parts, rec.method)
	}
	if rec.routeKind != "" {
		parts = append(parts, "("+rec.routeKind+")")
	} else if rec.rule != "" {
		parts = append(parts, "("+rec.rule+")")
	}
	if rec.honeyTokenID != "" {
		parts = append(parts, "["+action+" "+rec.honeyTokenID+"]")
	}
	if len(parts) == 0 {
		if rec.protocol != "" {
			return rec.protocol + " " + action
		}
		return action
	}
	return cleanField(strings.Join(parts, " "), maxSummaryLen)
}

func inferChannelFromRecord(routeKind, path, proto string) string {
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
	case strings.HasPrefix(rk, "ai_gateway_") || proto == "ai_gateway":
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
	case isRegistryPath(lp) || proto == "registry":
		return "registry"
	case strings.HasPrefix(rk, "agent_trap_") || isAgentTrapPath(lp) || proto == "agent_trap":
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

func channelToProtocol(ch string) string {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "vault":
		return "vault"
	case "consul":
		return "consul"
	case "etcd":
		return "etcd"
	case "search":
		return "search"
	case "container_api":
		return "container_api"
	case "registry":
		return "registry"
	case "ldap":
		return "ldap"
	case "memcached":
		return "memcached"
	case "amqp":
		return "amqp"
	case "grpc":
		return "grpc"
	case "mqtt":
		return "mqtt"
	case "socks5":
		return "socks5"
	case "mongodb", "mongo":
		return "mongodb"
	case "kafka":
		return "kafka"
	case "nats":
		return "nats"
	case "modbus":
		return "modbus"
	case "agent_trap":
		return "agent_trap"
	case "mysql":
		return "mysql"
	case "postgres":
		return "postgres"
	case "redis":
		return "redis"
	case "smtp":
		return "smtp"
	case "dns":
		return "dns"
	case "ssh":
		return "ssh"
	case "websocket":
		return "websocket"
	case "ai_gateway":
		return "ai_gateway"
	case "mcp_jsonrpc", "mcp":
		return "mcp"
	case "graphql":
		return "graphql"
	case "git", "git_commit":
		return "git"
	case "object_store", "s3":
		return "s3"
	case "canary":
		return "canary"
	case "env", "openapi", "login", "exchange", "secret", "rotate", "verify",
		"actuator", "backup", "custom_lure", "diag_verify", "cloud_meta", "k8s_api", "http":
		return "http"
	default:
		return ""
	}
}

func normalizeChannelName(raw string) string {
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

func extractChannelFromText(s string) string {
	if s == "" {
		return ""
	}
	// Pattern 1: engine.go "已签发 <channel> 渠道诱饵凭据 ..."
	if idx := strings.Index(s, "已签发 "); idx >= 0 {
		rest := s[idx+len("已签发 "):]
		if end := strings.Index(rest, " 渠道"); end > 0 && end <= 32 {
			if ch := normalizeChannelName(rest[:end]); ch != "" {
				return ch
			}
		}
	}
	// Pattern 2: engine.go / datadecoy.go "（渠道 <channel>）"
	if idx := strings.Index(s, "（渠道 "); idx >= 0 {
		rest := s[idx+len("（渠道 "):]
		if end := strings.Index(rest, "）"); end > 0 && end <= 32 {
			if ch := normalizeChannelName(rest[:end]); ch != "" {
				return ch
			}
		}
	}
	// Pattern 3: ASCII "channel=<channel>"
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
			if ch := normalizeChannelName(rest[:end]); ch != "" {
				return ch
			}
		}
	}
	return ""
}

func formatTimelineTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTimelineTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return clampTime(t)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return clampTime(t)
	}
	return time.Time{}
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	set := make(map[string]bool, len(in))
	for _, s := range in {
		if s != "" {
			set[s] = true
		}
	}
	return nonNilStrings(sortedKeys(set))
}

func formatActorProto(actor, proto string) string {
	switch {
	case actor != "" && proto != "":
		return actor + "@" + proto
	case actor != "":
		return actor
	case proto != "":
		return "@" + proto
	default:
		return "-"
	}
}

func computeOfflineTimelineRevision(genAt string, campaigns []string, eventCount, lineageCount int, truncated bool) string {
	h := sha256.New()
	_, _ = h.Write([]byte(TimelineSchemaVersion))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(genAt))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strconv.Itoa(eventCount)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strconv.Itoa(lineageCount)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strconv.FormatBool(truncated)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strings.Join(campaigns, ",")))
	sum := h.Sum(nil)
	return "timeline-v1-offline-" + hex.EncodeToString(sum[:8])
}
