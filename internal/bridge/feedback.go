package bridge

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// MaxFeedbackLogBytes caps telemetry log ingestion at 32 MiB.
	MaxFeedbackLogBytes int64 = 32 << 20

	circuitBreakerWindow     = 5 * time.Minute
	circuitBreakerMaxBlocks  = 50
)

// TelemetryFindingUpdate records live telemetry correlated to a specific pre-pentest finding.
type TelemetryFindingUpdate struct {
	FindingID           string   `json:"finding_id"`
	InTheWildAttempted  bool     `json:"in_the_wild_attempted"`
	RecommendedWave     string   `json:"recommended_wave"`
	PreviousWave        string   `json:"previous_wave,omitempty"`
	HighestRule         string   `json:"highest_rule"`
	HighestSeverity     string   `json:"highest_severity"`
	ConfidenceTier      string   `json:"confidence_tier"`
	CampaignIDs         []string `json:"campaign_ids"`
	CorrelatedWorkerIPs []string `json:"correlated_worker_ips"`
	SignalCount         int      `json:"signal_count"`
	EventCount          int      `json:"event_count"`
	MaxDepth            int      `json:"max_depth"`
	FirstSignalAt       string   `json:"first_signal_at,omitempty"`
	LastSignalAt        string   `json:"last_signal_at,omitempty"`
	DynamicShieldState  string   `json:"dynamic_shield_state"`
}

// CampaignFeedback summarizes observed telemetry for one attacker campaign.
type CampaignFeedback struct {
	CampaignID      string   `json:"campaign_id"`
	WorkerIPs       []string `json:"worker_ips"`
	Rules           []string `json:"rules,omitempty"`
	Paths           []string `json:"paths,omitempty"`
	HighestRule     string   `json:"highest_rule,omitempty"`
	HighestSeverity string   `json:"highest_severity"`
	ConfidenceTier  string   `json:"confidence_tier"`
	MaxDepth        int      `json:"max_depth"`
	EventCount      int      `json:"event_count"`
	SignalCount     int      `json:"signal_count"`
	FirstSeen       string   `json:"first_seen,omitempty"`
	LastSeen        string   `json:"last_seen,omitempty"`
}

// FeedbackSummary aggregates Ouroboros JSONL/OCSF telemetry and updated governance state.
type FeedbackSummary struct {
	GeneratedAt           string                            `json:"generated_at"`
	LogPath               string                            `json:"log_path"`
	GovernancePath        string                            `json:"governance_path,omitempty"`
	PlanPath              string                            `json:"plan_path,omitempty"`
	TotalLines            int                               `json:"total_lines"`
	NativeRecords         int                               `json:"native_records"`
	OCSFRecords           int                               `json:"ocsf_records"`
	MalformedLines        int                               `json:"malformed_lines,omitempty"`
	EventCount            int                               `json:"event_count"`
	SignalCount           int                               `json:"signal_count"`
	CircuitBreakerTripped bool                              `json:"circuit_breaker_tripped"`
	RecommendedContainIPs []string                          `json:"recommended_contain_ips,omitempty"`
	ElevatedFindingIDs    []string                          `json:"elevated_finding_ids,omitempty"`
	Campaigns             []CampaignFeedback                `json:"campaigns"`
	FindingUpdates        map[string]TelemetryFindingUpdate `json:"finding_updates,omitempty"`
	UpdatedGovernanceJSON []byte                            `json:"-"`
	SummaryMarkdown       []byte                            `json:"-"`
}

// parsedTelemetryRecord normalizes both native Ouroboros JSONL and OCSF 2004 JSONL lines.
type parsedTelemetryRecord struct {
	SourceFormat string // "native" | "ocsf"
	RecordType   string // "event" | "signal"
	At           time.Time
	CampaignID   string
	WorkerID     string
	IP           string
	Rule         string
	Severity     string
	Path         string
	Summary      string
	HoneyTokenID string
	Depth        int
}

// ProcessFeedback ingests an Ouroboros telemetry log (native JSONL and/or OCSF class_uid 2004),
// correlates hits against optional defense-plan.json and governance.json, evaluates the 5-minute
// circuit breaker, preserves all existing governance keys while attaching ouroborosTelemetry and
// elevating targeted findings to P0_IMMEDIATE, and renders updated JSON and Markdown summaries.
func ProcessFeedback(logPath, governancePath, planPath string) (*FeedbackSummary, error) {
	if strings.TrimSpace(logPath) == "" {
		return nil, errors.New("log path is required")
	}
	logBytes, err := readBoundedFile(logPath, MaxFeedbackLogBytes)
	if err != nil {
		return nil, fmt.Errorf("read telemetry log %q: %w", logPath, err)
	}

	var plan *DefensePlan
	var resolvedPlan string
	if strings.TrimSpace(planPath) != "" {
		resolvedPlan, plan, err = loadDefensePlan(planPath)
		if err != nil {
			return nil, fmt.Errorf("load defense plan %q: %w", planPath, err)
		}
	}

	var govDoc map[string]any
	if strings.TrimSpace(governancePath) != "" {
		gb, err := readBoundedFile(governancePath, MaxIngestBytes)
		if err != nil {
			return nil, fmt.Errorf("read governance %q: %w", governancePath, err)
		}
		if err := json.Unmarshal(gb, &govDoc); err != nil {
			return nil, fmt.Errorf("parse governance JSON: %w", err)
		}
	}
	if govDoc == nil {
		govDoc = map[string]any{
			"items": map[string]any{},
		}
	}

	sum := &FeedbackSummary{
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		LogPath:        logPath,
		GovernancePath: governancePath,
		PlanPath:       resolvedPlan,
		FindingUpdates: make(map[string]TelemetryFindingUpdate),
	}

	type campAccum struct {
		id         string
		ips        map[string]bool
		rules      map[string]bool
		paths      map[string]bool
		highestSev string
		highestRul string
		highestTir string
		maxDepth   int
		events     int
		signals    int
		firstAt    time.Time
		lastAt     time.Time
		summaries  []string
	}
	camps := make(map[string]*campAccum)

	type containEvent struct {
		at time.Time
		ip string
	}
	var containEvents []containEvent

	scanner := bufio.NewScanner(bytes.NewReader(logBytes))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		sum.TotalLines++
		rec, ok := parseTelemetryLine(line)
		if !ok {
			sum.MalformedLines++
			continue
		}
		if rec.SourceFormat == "ocsf" {
			sum.OCSFRecords++
		} else {
			sum.NativeRecords++
		}
		if rec.RecordType == "signal" {
			sum.SignalCount++
		} else {
			sum.EventCount++
		}

		cid := firstNonEmpty(rec.CampaignID, "unknown")
		ca := camps[cid]
		if ca == nil {
			ca = &campAccum{
				id:         cid,
				ips:        make(map[string]bool),
				rules:      make(map[string]bool),
				paths:      make(map[string]bool),
				highestSev: "info",
				highestTir: "L1",
			}
			camps[cid] = ca
		}
		if rec.IP != "" {
			ca.ips[rec.IP] = true
		}
		if rec.Path != "" {
			ca.paths[rec.Path] = true
		}
		if rec.Summary != "" {
			ca.summaries = append(ca.summaries, rec.Summary)
		}
		if rec.Depth > ca.maxDepth {
			ca.maxDepth = rec.Depth
		}
		if !rec.At.IsZero() {
			if ca.firstAt.IsZero() || rec.At.Before(ca.firstAt) {
				ca.firstAt = rec.At
			}
			if ca.lastAt.IsZero() || rec.At.After(ca.lastAt) {
				ca.lastAt = rec.At
			}
		}
		if rec.RecordType == "signal" {
			ca.signals++
			if rec.Rule != "" {
				ca.rules[rec.Rule] = true
			}
			sev := NormalizeSeverity(rec.Severity)
			tier := confidenceTierForRule(rec.Rule, sev)
			if tierRank(tier) > tierRank(ca.highestTir) ||
				(tierRank(tier) == tierRank(ca.highestTir) && SeverityRank(sev) > SeverityRank(ca.highestSev)) {
				ca.highestTir = tier
				ca.highestSev = sev
				ca.highestRul = rec.Rule
			}
			if tier == "L4" && rec.IP != "" {
				ts := rec.At
				if ts.IsZero() {
					ts = time.Now().UTC()
				}
				containEvents = append(containEvents, containEvent{at: ts, ip: rec.IP})
			}
		} else {
			ca.events++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan telemetry log: %w", err)
	}

	// Evaluate 5-minute sliding-window circuit breaker on L4 containment candidates.
	slices.SortFunc(containEvents, func(a, b containEvent) int {
		if a.at.Before(b.at) {
			return -1
		}
		if a.at.After(b.at) {
			return 1
		}
		return strings.Compare(a.ip, b.ip)
	})
	containIPSet := make(map[string]bool)
	for i := range containEvents {
		containIPSet[containEvents[i].ip] = true
		windowIPs := make(map[string]bool)
		windowEnd := containEvents[i].at.Add(circuitBreakerWindow)
		for j := i; j < len(containEvents) && !containEvents[j].at.After(windowEnd); j++ {
			windowIPs[containEvents[j].ip] = true
		}
		if len(windowIPs) > circuitBreakerMaxBlocks {
			sum.CircuitBreakerTripped = true
		}
	}
	if !sum.CircuitBreakerTripped {
		sum.RecommendedContainIPs = sortedKeys(containIPSet)
	}

	// Materialize deterministic CampaignFeedback list.
	for _, cid := range sortedKeys(camps) {
		ca := camps[cid]
		cf := CampaignFeedback{
			CampaignID:      ca.id,
			WorkerIPs:       sortedKeys(ca.ips),
			Rules:           sortedKeys(ca.rules),
			Paths:           sortedKeys(ca.paths),
			HighestRule:     ca.highestRul,
			HighestSeverity: ca.highestSev,
			ConfidenceTier:  ca.highestTir,
			MaxDepth:        ca.maxDepth,
			EventCount:      ca.events,
			SignalCount:     ca.signals,
		}
		if !ca.firstAt.IsZero() {
			cf.FirstSeen = ca.firstAt.UTC().Format(time.RFC3339)
		}
		if !ca.lastAt.IsZero() {
			cf.LastSeen = ca.lastAt.UTC().Format(time.RFC3339)
		}
		sum.Campaigns = append(sum.Campaigns, cf)
	}

	// Correlate campaigns to pre-pentest findings (via defense-plan routes or governance IDs).
	knownFindingWaves := make(map[string]string)
	var routeMatchers []Finding
	if plan != nil {
		for _, f := range plan.UAFG.Findings {
			knownFindingWaves[f.ID] = f.Wave
			routeMatchers = append(routeMatchers, f)
		}
	}

	itemsMap, ok := govDoc["items"].(map[string]any)
	if !ok || itemsMap == nil {
		itemsMap = make(map[string]any)
		govDoc["items"] = itemsMap
	}
	govIDs := sortedKeys(itemsMap)

	findingCamps := make(map[string][]*campAccum)
	for _, cid := range sortedKeys(camps) {
		ca := camps[cid]
		matchedIDs := make(map[string]bool)

		// 1. Match campaign paths against defense-plan finding route paths.
		for _, f := range routeMatchers {
			if f.RoutePath == "" {
				continue
			}
			normF := normalizeComparePath(f.RoutePath)
			for p := range ca.paths {
				normP := normalizeComparePath(p)
				if normP == normF || strings.HasPrefix(normP, normF+"/") {
					matchedIDs[f.ID] = true
				}
			}
		}

		// 2. Match explicit finding ID mentions in signal summaries/paths.
		allGovAndPlan := dedupStrings(append(slices.Clone(govIDs), sortedKeys(knownFindingWaves)...))
		for _, fid := range allGovAndPlan {
			for _, s := range ca.summaries {
				if strings.Contains(s, fid) {
					matchedIDs[fid] = true
				}
			}
			for p := range ca.paths {
				if strings.Contains(p, fid) {
					matchedIDs[fid] = true
				}
			}
		}

		for _, fid := range sortedKeys(matchedIDs) {
			findingCamps[fid] = append(findingCamps[fid], ca)
		}
	}

	// Build per-finding TelemetryFindingUpdate and non-destructively update govDoc["items"].
	for _, fid := range sortedKeys(findingCamps) {
		list := findingCamps[fid]
		upd := TelemetryFindingUpdate{
			FindingID:          fid,
			InTheWildAttempted: true,
			PreviousWave:       knownFindingWaves[fid],
			HighestSeverity:    "info",
			ConfidenceTier:     "L1",
		}
		campSet := make(map[string]bool)
		ipSet := make(map[string]bool)
		var firstAt, lastAt time.Time

		for _, ca := range list {
			campSet[ca.id] = true
			for ip := range ca.ips {
				ipSet[ip] = true
			}
			upd.SignalCount += ca.signals
			upd.EventCount += ca.events
			if ca.maxDepth > upd.MaxDepth {
				upd.MaxDepth = ca.maxDepth
			}
			if tierRank(ca.highestTir) > tierRank(upd.ConfidenceTier) ||
				(tierRank(ca.highestTir) == tierRank(upd.ConfidenceTier) && SeverityRank(ca.highestSev) > SeverityRank(upd.HighestSeverity)) {
				upd.ConfidenceTier = ca.highestTir
				upd.HighestSeverity = ca.highestSev
				upd.HighestRule = ca.highestRul
			}
			if !ca.firstAt.IsZero() && (firstAt.IsZero() || ca.firstAt.Before(firstAt)) {
				firstAt = ca.firstAt
			}
			if !ca.lastAt.IsZero() && (lastAt.IsZero() || ca.lastAt.After(lastAt)) {
				lastAt = ca.lastAt
			}
		}
		upd.CampaignIDs = sortedKeys(campSet)
		upd.CorrelatedWorkerIPs = sortedKeys(ipSet)
		if !firstAt.IsZero() {
			upd.FirstSignalAt = firstAt.UTC().Format(time.RFC3339)
		}
		if !lastAt.IsZero() {
			upd.LastSignalAt = lastAt.UTC().Format(time.RFC3339)
		}

		// Elevate targeted findings to P0_IMMEDIATE when corroborated (L3/L4 or high/critical),
		// or P1_SHORT_TERM on L2 exploit probes, never demoting an existing P0_IMMEDIATE.
		switch upd.ConfidenceTier {
		case "L4", "L3":
			upd.RecommendedWave = "P0_IMMEDIATE"
		case "L2":
			if upd.PreviousWave == "P0_IMMEDIATE" {
				upd.RecommendedWave = "P0_IMMEDIATE"
			} else {
				upd.RecommendedWave = "P1_SHORT_TERM"
			}
		default:
			upd.RecommendedWave = firstNonEmpty(upd.PreviousWave, "P2_LONG_TERM")
		}
		if upd.RecommendedWave == "P0_IMMEDIATE" {
			sum.ElevatedFindingIDs = append(sum.ElevatedFindingIDs, fid)
		}

		if sum.CircuitBreakerTripped {
			upd.DynamicShieldState = "alert_only_circuit_open"
		} else if upd.ConfidenceTier == "L4" {
			upd.DynamicShieldState = "contain_recommended"
		} else {
			upd.DynamicShieldState = "shadow_divert_enforced"
		}

		sum.FindingUpdates[fid] = upd

		// Preserve ALL existing keys in itemsMap[fid] while adding ouroborosTelemetry.
		entry, ok := itemsMap[fid].(map[string]any)
		if !ok || entry == nil {
			entry = map[string]any{
				"status":                 "open",
				"checkedVerificationIds": []string{},
				"reviewConclusion":       "pending",
			}
			itemsMap[fid] = entry
		}
		entry["updatedAt"] = sum.GeneratedAt
		entry["ouroborosTelemetry"] = map[string]any{
			"inTheWildAttempted":  upd.InTheWildAttempted,
			"recommendedWave":     upd.RecommendedWave,
			"previousWave":        upd.PreviousWave,
			"highestRule":         upd.HighestRule,
			"highestSeverity":     upd.HighestSeverity,
			"confidenceTier":      upd.ConfidenceTier,
			"campaignIds":         upd.CampaignIDs,
			"correlatedWorkerIps": upd.CorrelatedWorkerIPs,
			"signalCount":         upd.SignalCount,
			"eventCount":          upd.EventCount,
			"maxDepth":            upd.MaxDepth,
			"firstSignalAt":       upd.FirstSignalAt,
			"lastSignalAt":        upd.LastSignalAt,
			"dynamicShieldState":  upd.DynamicShieldState,
		}
	}

	// Preserve all existing top-level governance keys while adding summary telemetry metadata.
	govDoc["updatedAt"] = sum.GeneratedAt
	govDoc["ouroborosTelemetry"] = map[string]any{
		"generatedAt":           sum.GeneratedAt,
		"nativeRecords":         sum.NativeRecords,
		"ocsfRecords":           sum.OCSFRecords,
		"campaignCount":         len(sum.Campaigns),
		"elevatedFindingIds":    sum.ElevatedFindingIDs,
		"circuitBreakerTripped": sum.CircuitBreakerTripped,
	}

	govBytes, err := json.MarshalIndent(govDoc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal updated governance JSON: %w", err)
	}
	govBytes = append(govBytes, '\n')
	sum.UpdatedGovernanceJSON = govBytes
	sum.SummaryMarkdown = renderFeedbackMarkdown(sum)

	return sum, nil
}

// WriteFeedback atomically writes governance-updated.json and feedback-summary.md to outDir.
func WriteFeedback(sum *FeedbackSummary, outDir string) ([]string, error) {
	if sum == nil {
		return nil, errors.New("feedback summary is nil")
	}
	if strings.TrimSpace(outDir) == "" {
		return nil, errors.New("output directory is required")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return nil, fmt.Errorf("create output directory %q: %w", outDir, err)
	}

	govPath := filepath.Join(outDir, "governance-updated.json")
	if err := atomicWriteFile(govPath, sum.UpdatedGovernanceJSON, 0644); err != nil {
		return nil, fmt.Errorf("write %s: %w", govPath, err)
	}

	mdPath := filepath.Join(outDir, "feedback-summary.md")
	if err := atomicWriteFile(mdPath, sum.SummaryMarkdown, 0644); err != nil {
		return nil, fmt.Errorf("write %s: %w", mdPath, err)
	}

	return []string{govPath, mdPath}, nil
}

func parseTelemetryLine(line []byte) (parsedTelemetryRecord, bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return parsedTelemetryRecord{}, false
	}

	// 1. OCSF Detection Finding format (class_uid == 2004).
	if classRaw, hasClass := raw["class_uid"]; hasClass {
		var classUID int
		if err := json.Unmarshal(classRaw, &classUID); err == nil && classUID == 2004 {
			return parseOCSFLine(line)
		}
	}

	// 2. Native Ouroboros logRecord envelope ({"record_type": "event"|"signal", ...}).
	if _, hasRT := raw["record_type"]; hasRT {
		var env struct {
			RecordType string `json:"record_type"`
			Event      *struct {
				At           time.Time `json:"at"`
				CampaignID   string    `json:"campaign_id"`
				WorkerID     string    `json:"worker_id"`
				IP           string    `json:"ip"`
				Path         string    `json:"path"`
				HoneyTokenID string    `json:"honeytoken_id"`
				Depth        int       `json:"depth"`
				Signals      []string  `json:"signals"`
			} `json:"event"`
			Signal *struct {
				At           time.Time `json:"at"`
				CampaignID   string    `json:"campaign_id"`
				WorkerID     string    `json:"worker_id"`
				IP           string    `json:"ip"`
				Rule         string    `json:"rule"`
				Severity     string    `json:"severity"`
				Summary      string    `json:"summary"`
				HoneyTokenID string    `json:"honeytoken_id"`
				Depth        int       `json:"depth"`
				Evidence     []struct {
					Action string `json:"action"`
					Object string `json:"object"`
				} `json:"evidence"`
			} `json:"signal"`
		}
		if err := json.Unmarshal(line, &env); err == nil {
			switch strings.ToLower(env.RecordType) {
			case "event":
				if env.Event != nil {
					return parsedTelemetryRecord{
						SourceFormat: "native",
						RecordType:   "event",
						At:           env.Event.At,
						CampaignID:   env.Event.CampaignID,
						WorkerID:     env.Event.WorkerID,
						IP:           env.Event.IP,
						Path:         env.Event.Path,
						HoneyTokenID: env.Event.HoneyTokenID,
						Depth:        env.Event.Depth,
					}, true
				}
			case "signal":
				if env.Signal != nil {
					path := ""
					for _, ev := range env.Signal.Evidence {
						if strings.HasPrefix(ev.Object, "/") {
							path = ev.Object
							break
						}
					}
					return parsedTelemetryRecord{
						SourceFormat: "native",
						RecordType:   "signal",
						At:           env.Signal.At,
						CampaignID:   env.Signal.CampaignID,
						WorkerID:     env.Signal.WorkerID,
						IP:           env.Signal.IP,
						Rule:         env.Signal.Rule,
						Severity:     env.Signal.Severity,
						Path:         path,
						Summary:      env.Signal.Summary,
						HoneyTokenID: env.Signal.HoneyTokenID,
						Depth:        env.Signal.Depth,
					}, true
				}
			}
		}
	}

	// 3. Bare Webhook v2 / flat Signal JSON line fallback.
	if _, hasRule := raw["rule"]; hasRule {
		var sig struct {
			At           time.Time `json:"at"`
			CampaignID   string    `json:"campaign_id"`
			WorkerID     string    `json:"worker_id"`
			IP           string    `json:"ip"`
			Rule         string    `json:"rule"`
			Severity     string    `json:"severity"`
			Summary      string    `json:"summary"`
			HoneyTokenID string    `json:"honeytoken_id"`
			Depth        int       `json:"depth"`
			Path         string    `json:"path"`
		}
		if err := json.Unmarshal(line, &sig); err == nil && sig.Rule != "" {
			return parsedTelemetryRecord{
				SourceFormat: "native",
				RecordType:   "signal",
				At:           sig.At,
				CampaignID:   sig.CampaignID,
				WorkerID:     sig.WorkerID,
				IP:           sig.IP,
				Rule:         sig.Rule,
				Severity:     sig.Severity,
				Path:         sig.Path,
				Summary:      sig.Summary,
				HoneyTokenID: sig.HoneyTokenID,
				Depth:        sig.Depth,
			}, true
		}
	}

	return parsedTelemetryRecord{}, false
}

func parseOCSFLine(line []byte) (parsedTelemetryRecord, bool) {
	var dto struct {
		ClassUID    int    `json:"class_uid"`
		SeverityID  int    `json:"severity_id"`
		TimeMS      int64  `json:"time"`
		Message     string `json:"message"`
		SrcEndpoint struct {
			IP string `json:"ip"`
		} `json:"src_endpoint"`
		FindingInfo struct {
			UID   string `json:"uid"`
			Title string `json:"title"`
		} `json:"finding_info"`
		Unmapped struct {
			RecordType   string `json:"record_type"`
			CampaignID   string `json:"campaign_id"`
			WorkerID     string `json:"worker_id"`
			Rule         string `json:"rule"`
			Severity     string `json:"severity"`
			Path         string `json:"path"`
			Depth        int    `json:"depth"`
			HoneyTokenID string `json:"honeytoken_id"`
		} `json:"unmapped"`
	}
	if err := json.Unmarshal(line, &dto); err != nil {
		return parsedTelemetryRecord{}, false
	}

	var at time.Time
	if dto.TimeMS > 0 {
		at = time.UnixMilli(dto.TimeMS).UTC()
	}
	sev := dto.Unmapped.Severity
	if sev == "" {
		sev = severityFromOCSFID(dto.SeverityID)
	}
	rt := strings.ToLower(strings.TrimSpace(dto.Unmapped.RecordType))
	if rt == "" {
		if dto.Unmapped.Rule != "" {
			rt = "signal"
		} else {
			rt = "event"
		}
	}
	return parsedTelemetryRecord{
		SourceFormat: "ocsf",
		RecordType:   rt,
		At:           at,
		CampaignID:   dto.Unmapped.CampaignID,
		WorkerID:     dto.Unmapped.WorkerID,
		IP:           dto.SrcEndpoint.IP,
		Rule:         dto.Unmapped.Rule,
		Severity:     NormalizeSeverity(sev),
		Path:         dto.Unmapped.Path,
		Summary:      firstNonEmpty(dto.Message, dto.FindingInfo.Title),
		HoneyTokenID: dto.Unmapped.HoneyTokenID,
		Depth:        dto.Unmapped.Depth,
	}, true
}

func severityFromOCSFID(id int) string {
	switch id {
	case 5:
		return "critical"
	case 4:
		return "high"
	case 3:
		return "medium"
	case 2:
		return "low"
	default:
		return "info"
	}
}

func confidenceTierForRule(rule, sev string) string {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "multi_worker_correlation", "deep_loop_engaged":
		return "L4"
	case "honeytoken_redeemed", "stateful_chain_pivot":
		return "L3"
	case "exploit_probe_captured":
		return "L2"
	case "recon_lure_hit", "honeytoken_issued":
		return "L1"
	}
	switch NormalizeSeverity(sev) {
	case "critical":
		return "L4"
	case "high":
		return "L3"
	case "medium":
		return "L2"
	default:
		return "L1"
	}
}

func tierRank(tier string) int {
	switch tier {
	case "L4":
		return 4
	case "L3":
		return 3
	case "L2":
		return 2
	default:
		return 1
	}
}

func renderFeedbackMarkdown(sum *FeedbackSummary) []byte {
	var b strings.Builder
	b.WriteString("# Ouroboros Closed-Loop Telemetry Feedback Summary\n\n")
	fmt.Fprintf(&b, "- **Generated At**: `%s`\n", sum.GeneratedAt)
	fmt.Fprintf(&b, "- **Telemetry Records**: `%d` total (`%d` native JSONL, `%d` OCSF 2004, `%d` events, `%d` signals)\n",
		sum.NativeRecords+sum.OCSFRecords, sum.NativeRecords, sum.OCSFRecords, sum.EventCount, sum.SignalCount)
	fmt.Fprintf(&b, "- **Active Campaigns**: `%d`\n", len(sum.Campaigns))
	fmt.Fprintf(&b, "- **5-Minute Circuit Breaker**: `%v`\n", sum.CircuitBreakerTripped)
	if len(sum.ElevatedFindingIDs) > 0 {
		fmt.Fprintf(&b, "- **Elevated to `P0_IMMEDIATE`**: `%s`\n", strings.Join(sum.ElevatedFindingIDs, "`, `"))
	}
	b.WriteString("\n## Correlated Findings\n\n")
	if len(sum.FindingUpdates) == 0 {
		b.WriteString("No findings correlated with telemetry paths or signal references.\n")
	} else {
		b.WriteString("| Finding ID | Tier | Highest Rule | Recommended Wave | Shield State | Campaigns | Correlated IPs |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, fid := range sortedKeys(sum.FindingUpdates) {
			u := sum.FindingUpdates[fid]
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | `%s` | %d | %s |\n",
				u.FindingID, u.ConfidenceTier, firstNonEmpty(u.HighestRule, "-"),
				u.RecommendedWave, u.DynamicShieldState, len(u.CampaignIDs),
				strings.Join(u.CorrelatedWorkerIPs, ", "))
		}
	}

	b.WriteString("\n## Campaigns\n\n")
	if len(sum.Campaigns) == 0 {
		b.WriteString("No campaign records parsed.\n")
	} else {
		b.WriteString("| Campaign ID | Tier | Highest Severity | Max Depth | Events | Signals | Worker IPs |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, c := range sum.Campaigns {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %d | %d | %d | %s |\n",
				c.CampaignID, c.ConfidenceTier, c.HighestSeverity, c.MaxDepth,
				c.EventCount, c.SignalCount, strings.Join(c.WorkerIPs, ", "))
		}
	}
	return []byte(b.String())
}
