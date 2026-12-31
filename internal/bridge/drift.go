package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	// DriftSchemaVersion identifies the structured policy-drift audit JSON schema.
	DriftSchemaVersion = "ouroboros-drift-v1"

	// maxDriftPlanBytes caps defense-plan.json reads at 8 MiB (mirroring
	// internal/edge.MaxPolicyBytes without importing internal/edge).
	maxDriftPlanBytes int64 = 8 << 20
)

// DriftOptions configures offline policy-drift and coverage auditing.
type DriftOptions struct {
	GovernancePath string
	Now            time.Time
}

// DriftOverlap records a normalized route path where both active virtual_patch
// and shadow_divert rules apply simultaneously.
type DriftOverlap struct {
	Path                string   `json:"path"`
	VirtualPatchRuleIDs []string `json:"virtual_patch_rule_ids"`
	ShadowDivertRuleIDs []string `json:"shadow_divert_rule_ids"`
	Reason              string   `json:"reason"`
}

// DriftStaleRule records an active finding in defense-plan.json whose
// governance lifecycle status is already fixed, retired, or expired.
type DriftStaleRule struct {
	FindingID        string   `json:"finding_id"`
	RuleIDs          []string `json:"rule_ids"`
	GovernanceStatus string   `json:"governance_status"`
	Reason           string   `json:"reason"`
}

// DriftUncoveredEndpoint records a high-value endpoint lacking active non-root
// virtual_patch or shadow_divert coverage in defense-plan.json.
type DriftUncoveredEndpoint struct {
	Path     string `json:"path"`
	Source   string `json:"source"`
	Severity string `json:"severity"`
	HighRisk bool   `json:"high_risk"`
	Reason   string `json:"reason"`
}

// DriftReport summarizes policy coverage, rule overlaps, and governance
// staleness between a defense-plan.json, a scenario.json, and optional
// governance.json.
type DriftReport struct {
	SchemaVersion        string                   `json:"schema_version"`
	AnalyzedAt           string                   `json:"analyzed_at"`
	PlanPath             string                   `json:"plan_path,omitempty"`
	ScenarioPath         string                   `json:"scenario_path,omitempty"`
	GovernancePath       string                   `json:"governance_path,omitempty"`
	RunID                string                   `json:"run_id"`
	WorldID              string                   `json:"world_id"`
	TokenPrefix          string                   `json:"token_prefix"`
	HasCriticalDrift     bool                     `json:"has_critical_drift"`
	ActiveFindings       int                      `json:"active_findings"`
	VirtualPatchCount    int                      `json:"virtual_patch_count"`
	ShadowDivertCount    int                      `json:"shadow_divert_count"`
	QuarantinedCount     int                      `json:"quarantined_count"`
	HighValueRoutesTotal int                      `json:"high_value_routes_total"`
	HighValueCovered     int                      `json:"high_value_covered"`
	CoveragePct          float64                  `json:"coverage_pct"`
	UncoveredEndpoints   []DriftUncoveredEndpoint `json:"uncovered_endpoints"`
	OverlappingRules     []DriftOverlap           `json:"overlapping_rules"`
	StaleGovernanceRules []DriftStaleRule         `json:"stale_governance_rules"`
	Warnings             []string                 `json:"warnings"`
}

type driftPlanEnvelope struct {
	DefensePlan
	TokenPrefix string   `json:"token_prefix,omitempty"`
	Allowlist   []string `json:"allowlist,omitempty"`
}

type driftHighValueRoute struct {
	path           string
	fromLure       bool
	lureHighRisk   bool
	lureCategory   string
	fromFinding    bool
	findingIDs     []string
	findingActions []string
	maxSeverity    string
}

var driftHighRiskTokens = map[string]struct{}{
	"admin":       {},
	"admins":      {},
	"apikey":      {},
	"audit":       {},
	"auth":        {},
	"backup":      {},
	"backups":     {},
	"billing":     {},
	"config":      {},
	"configs":     {},
	"consul":      {},
	"cred":        {},
	"credential":  {},
	"credentials": {},
	"creds":       {},
	"debug":       {},
	"dotenv":      {},
	"dump":        {},
	"dumps":       {},
	"env":         {},
	"etcd":        {},
	"export":      {},
	"exports":     {},
	"gitops":      {},
	"iam":         {},
	"internal":    {},
	"jwks":        {},
	"k8s":         {},
	"key":         {},
	"keys":        {},
	"kube":        {},
	"oauth":       {},
	"oidc":        {},
	"passwd":      {},
	"password":    {},
	"passwords":   {},
	"payment":     {},
	"payments":    {},
	"pprof":       {},
	"private":     {},
	"rbac":        {},
	"secret":      {},
	"secrets":     {},
	"session":     {},
	"sessions":    {},
	"settlement":  {},
	"settlements": {},
	"shadow":      {},
	"snapshot":    {},
	"snapshots":   {},
	"sso":         {},
	"token":       {},
	"tokens":      {},
	"vault":       {},
	"wallet":      {},
}

// AnalyzeDrift audits policy drift and high-value route coverage from files on
// disk. planPath may be either a defense-plan.json regular file or a compiled
// output directory containing defense-plan.json. All inputs reject symlinks via
// os.Lstat + os.SameFile verification and enforce strict size bounds.
func AnalyzeDrift(planPath, scenarioPath string, opts DriftOptions) (*DriftReport, error) {
	resolvedPlan, planRaw, err := readDriftPlanFile(planPath)
	if err != nil {
		return nil, fmt.Errorf("drift: load defense plan %q: %w", planPath, err)
	}

	trimmedScenario := strings.TrimSpace(scenarioPath)
	if trimmedScenario == "" {
		return nil, errors.New("drift: scenario path is required")
	}
	scenarioRaw, err := readNoSymlinkFileBounded(trimmedScenario, scene.MaxConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("drift: load scenario %q: %w", trimmedScenario, err)
	}

	var (
		gov        *GovernanceDoc
		trimmedGov = strings.TrimSpace(opts.GovernancePath)
	)
	if trimmedGov != "" {
		loaded, err := LoadGovernanceFile(trimmedGov)
		if err != nil {
			return nil, fmt.Errorf("drift: load governance %q: %w", trimmedGov, err)
		}
		gov = loaded
	}

	rep, err := analyzeDriftParsed(planRaw, scenarioRaw, gov, opts.Now)
	if err != nil {
		return nil, err
	}
	rep.PlanPath = resolvedPlan
	rep.ScenarioPath = trimmedScenario
	rep.GovernancePath = trimmedGov
	return rep, nil
}

// AnalyzeDriftBytes audits policy drift and high-value route coverage directly
// from raw defense-plan.json, scenario.json, and optional governance.json
// payloads. Pass nil or empty govRaw when no governance document is supplied.
func AnalyzeDriftBytes(planRaw, scenarioRaw, govRaw []byte, now time.Time) (*DriftReport, error) {
	var gov *GovernanceDoc
	if len(govRaw) > 0 {
		loaded, err := ParseGovernanceBytes(govRaw)
		if err != nil {
			return nil, fmt.Errorf("drift: %w", err)
		}
		gov = loaded
	}
	return analyzeDriftParsed(planRaw, scenarioRaw, gov, now)
}

func readDriftPlanFile(planPath string) (string, []byte, error) {
	trimmed := strings.TrimSpace(planPath)
	if trimmed == "" {
		return "", nil, errors.New("plan path is required")
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("%q must not be a symlink", trimmed)
	}

	resolved := trimmed
	switch {
	case info.IsDir():
		dirFile, err := os.Open(trimmed)
		if err != nil {
			return "", nil, err
		}
		openedDir, statErr := dirFile.Stat()
		_ = dirFile.Close()
		if statErr != nil {
			return "", nil, statErr
		}
		if !os.SameFile(info, openedDir) || !openedDir.IsDir() {
			return "", nil, fmt.Errorf("%q changed while opening", trimmed)
		}
		resolved = filepath.Join(trimmed, "defense-plan.json")
	case info.Mode().IsRegular():
		// Direct regular defense-plan.json file.
	default:
		return "", nil, fmt.Errorf("%q must be a regular file or directory", trimmed)
	}

	raw, err := readNoSymlinkFileBounded(resolved, maxDriftPlanBytes)
	if err != nil {
		return "", nil, err
	}
	return resolved, raw, nil
}

func analyzeDriftParsed(planRaw, scenarioRaw []byte, gov *GovernanceDoc, now time.Time) (*DriftReport, error) {
	if len(bytes.TrimSpace(planRaw)) == 0 {
		return nil, errors.New("drift: defense plan is empty")
	}
	if int64(len(planRaw)) > maxDriftPlanBytes {
		return nil, fmt.Errorf("drift: defense plan size %d exceeds %d byte limit", len(planRaw), maxDriftPlanBytes)
	}
	if !utf8.Valid(planRaw) {
		return nil, errors.New("drift: defense plan is not valid UTF-8")
	}
	trimmedPlan := bytes.TrimSpace(planRaw)
	if len(trimmedPlan) == 0 || trimmedPlan[0] != '{' {
		return nil, errors.New("drift: defense plan must be a JSON object")
	}

	var env driftPlanEnvelope
	if err := json.Unmarshal(trimmedPlan, &env); err != nil {
		return nil, fmt.Errorf("drift: parse defense-plan.json: %w", err)
	}
	if strings.TrimSpace(env.SchemaVersion) == "" {
		return nil, errors.New("drift: defense-plan.json missing schema_version")
	}

	if len(bytes.TrimSpace(scenarioRaw)) == 0 {
		return nil, errors.New("drift: scenario is empty")
	}
	if len(scenarioRaw) > scene.MaxConfigBytes {
		return nil, fmt.Errorf("drift: scenario size %d exceeds %d byte limit", len(scenarioRaw), scene.MaxConfigBytes)
	}
	if !utf8.Valid(scenarioRaw) {
		return nil, errors.New("drift: scenario is not valid UTF-8")
	}
	world, err := scene.Compile(scenarioRaw)
	if err != nil {
		return nil, fmt.Errorf("drift: compile scenario.json: %w", err)
	}

	if gov != nil {
		if err := ValidateGovernance(gov); err != nil {
			return nil, fmt.Errorf("drift: validate governance: %w", err)
		}
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	rep := &DriftReport{
		SchemaVersion:        DriftSchemaVersion,
		AnalyzedAt:           now.Format(time.RFC3339),
		RunID:                firstNonEmpty(strings.TrimSpace(env.RunID), strings.TrimSpace(env.UAFG.RunID)),
		WorldID:              world.ID(),
		TokenPrefix:          world.TokenPrefix(),
		UncoveredEndpoints:   make([]DriftUncoveredEndpoint, 0),
		OverlappingRules:     make([]DriftOverlap, 0),
		StaleGovernanceRules: make([]DriftStaleRule, 0),
		Warnings:             make([]string, 0),
	}

	if planPrefix := strings.TrimSpace(env.TokenPrefix); planPrefix != "" && planPrefix != world.TokenPrefix() {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"defense-plan.json token_prefix %q does not match scenario.json token_prefix %q",
			planPrefix, world.TokenPrefix()))
	}

	// Count quarantined findings across uafg.quarantined and any quarantined entries
	// present inside uafg.findings, avoiding double counts on identical IDs.
	seenQuarantined := make(map[string]bool, len(env.UAFG.Quarantined))
	for _, q := range env.UAFG.Quarantined {
		qid := strings.TrimSpace(q.ID)
		if qid != "" {
			if seenQuarantined[qid] {
				continue
			}
			seenQuarantined[qid] = true
		}
		rep.QuarantinedCount++
	}

	activeFindings := make([]Finding, 0, len(env.UAFG.Findings))
	vpByPath := make(map[string][]string)
	sdByPath := make(map[string][]string)
	coveringSet := make(map[string]bool)

	for i, f := range env.UAFG.Findings {
		if strings.EqualFold(strings.TrimSpace(f.Disposition), DispositionQuarantined) {
			qid := strings.TrimSpace(f.ID)
			if qid == "" || !seenQuarantined[qid] {
				if qid != "" {
					seenQuarantined[qid] = true
				}
				rep.QuarantinedCount++
			}
			continue
		}

		activeFindings = append(activeFindings, f)
		rep.ActiveFindings++

		fid := firstNonEmpty(strings.TrimSpace(f.ID), fmt.Sprintf("finding-%d", i+1))
		action := strings.ToLower(strings.TrimSpace(f.ActionClass))
		normPath, pathOK := normalizeDriftPath(f.RoutePath)
		if !pathOK {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("active finding %s has empty or invalid route_path %q", fid, f.RoutePath))
		}

		switch action {
		case ActionVirtualPatch:
			rep.VirtualPatchCount++
			if pathOK {
				vpByPath[normPath] = append(vpByPath[normPath], fid)
				if normPath == "/" {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("active virtual_patch rule %s targets root path \"/\" and is excluded from route coverage", fid))
				} else {
					coveringSet[normPath] = true
				}
			}
		case ActionShadowDivert:
			rep.ShadowDivertCount++
			if pathOK {
				sdByPath[normPath] = append(sdByPath[normPath], fid)
				if normPath == "/" {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("active shadow_divert rule %s targets root path \"/\" and is excluded from route coverage", fid))
				} else {
					coveringSet[normPath] = true
				}
			}
		}
	}

	coveringPaths := sortedKeys(coveringSet)
	isCovered := func(routePath string) bool {
		for _, rulePath := range coveringPaths {
			if ruleCoversRoute(rulePath, routePath) {
				return true
			}
		}
		return false
	}

	// 1. Assemble deduplicated high-value route set:
	//    (a) all normalized paths from world.CustomLures(), plus
	//    (b) active non-quarantined critical/high findings lacking active non-root VP/SD protection.
	hvRoutes := make(map[string]*driftHighValueRoute)
	getOrCreateRoute := func(p string) *driftHighValueRoute {
		if existing, ok := hvRoutes[p]; ok {
			return existing
		}
		entry := &driftHighValueRoute{path: p}
		hvRoutes[p] = entry
		return entry
	}

	for _, cl := range world.CustomLures() {
		p, ok := normalizeDriftPath(cl.Path)
		if !ok {
			continue
		}
		entry := getOrCreateRoute(p)
		entry.fromLure = true
		if entry.lureCategory == "" {
			entry.lureCategory = cl.Category
		}
		if isHighRiskLure(cl) {
			entry.lureHighRisk = true
		}
	}

	for i, f := range activeFindings {
		sev := NormalizeSeverity(f.Severity)
		if sev != "critical" && sev != "high" {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(f.ActionClass))
		if action == ActionVirtualPatch || action == ActionShadowDivert {
			continue
		}
		p, ok := normalizeDriftPath(f.RoutePath)
		if !ok || isCovered(p) {
			continue
		}
		fid := firstNonEmpty(strings.TrimSpace(f.ID), fmt.Sprintf("finding-%d", i+1))
		entry := getOrCreateRoute(p)
		entry.fromFinding = true
		entry.findingIDs = append(entry.findingIDs, fid)
		if action != "" {
			entry.findingActions = append(entry.findingActions, action)
		}
		if entry.maxSeverity == "" || SeverityRank(sev) > SeverityRank(entry.maxSeverity) {
			entry.maxSeverity = sev
		}
	}

	rep.HighValueRoutesTotal = len(hvRoutes)
	for _, p := range sortedKeys(hvRoutes) {
		entry := hvRoutes[p]
		if isCovered(p) {
			rep.HighValueCovered++
			continue
		}
		rep.UncoveredEndpoints = append(rep.UncoveredEndpoints, buildUncoveredEndpoint(entry))
	}

	slices.SortFunc(rep.UncoveredEndpoints, func(a, b DriftUncoveredEndpoint) int {
		if a.HighRisk != b.HighRisk {
			if a.HighRisk {
				return -1
			}
			return 1
		}
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			if ra > rb {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})

	if rep.HighValueRoutesTotal == 0 {
		rep.CoveragePct = 100
	} else {
		rep.CoveragePct = math.Round(float64(rep.HighValueCovered)*10000/float64(rep.HighValueRoutesTotal)) / 100
	}

	// 2. Detect overlapping active virtual_patch and shadow_divert rules on the same normalized path.
	for _, p := range sortedKeys(vpByPath) {
		sdIDs := sdByPath[p]
		if len(sdIDs) == 0 {
			continue
		}
		vpSorted := dedupAndSortStrings(vpByPath[p])
		sdSorted := dedupAndSortStrings(sdIDs)
		rep.OverlappingRules = append(rep.OverlappingRules, DriftOverlap{
			Path:                p,
			VirtualPatchRuleIDs: vpSorted,
			ShadowDivertRuleIDs: sdSorted,
			Reason: fmt.Sprintf(
				"normalized path %s has both active virtual_patch (%s) and shadow_divert (%s) rules; virtual_patch intercepts before shadow_divert",
				p, strings.Join(vpSorted, ", "), strings.Join(sdSorted, ", ")),
		})
	}
	if len(rep.OverlappingRules) > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"%d route(s) have overlapping active virtual_patch and shadow_divert rules",
			len(rep.OverlappingRules)))
	}

	// 3. Detect stale active rules already retired/fixed/expired in governance.json.
	if gov != nil && len(gov.Items) > 0 {
		staleByID := make(map[string]*DriftStaleRule)
		for i, f := range activeFindings {
			rf, retired := evaluateFindingRetirement(f, gov, now)
			if !retired {
				continue
			}
			fid := firstNonEmpty(strings.TrimSpace(f.ID), fmt.Sprintf("finding-%d", i+1))
			action := strings.ToLower(strings.TrimSpace(f.ActionClass))
			ruleTag := fid
			if action != "" {
				ruleTag = action + ":" + fid
			}
			if existing, ok := staleByID[fid]; ok {
				existing.RuleIDs = append(existing.RuleIDs, ruleTag)
			} else {
				staleByID[fid] = &DriftStaleRule{
					FindingID:        fid,
					RuleIDs:          []string{ruleTag},
					GovernanceStatus: rf.Status,
					Reason:           rf.Reason,
				}
			}
		}
		for _, fid := range sortedKeys(staleByID) {
			st := staleByID[fid]
			st.RuleIDs = dedupAndSortStrings(st.RuleIDs)
			rep.StaleGovernanceRules = append(rep.StaleGovernanceRules, *st)
		}
	}

	// 4. Finalize critical drift verdict and canonical warning ordering.
	hasHighRiskGap := false
	for _, ep := range rep.UncoveredEndpoints {
		if ep.HighRisk {
			hasHighRiskGap = true
			break
		}
	}
	rep.HasCriticalDrift = len(rep.StaleGovernanceRules) > 0 || hasHighRiskGap
	rep.Warnings = dedupAndSortStrings(rep.Warnings)
	if rep.Warnings == nil {
		rep.Warnings = make([]string, 0)
	}

	return rep, nil
}

// FormatText returns a concise, deterministic human-readable policy drift and
// coverage audit summary.
func (r *DriftReport) FormatText() string {
	if r == nil {
		return "Policy Drift Audit: <nil>\n"
	}
	var b strings.Builder
	status := "OK (no critical drift)"
	if r.HasCriticalDrift {
		status = "CRITICAL DRIFT DETECTED"
	}
	fmt.Fprintf(&b, "Policy Drift Audit: %s\n", status)
	fmt.Fprintf(&b, "  run_id=%s · world=%s · token_prefix=%s · analyzed_at=%s\n",
		firstNonEmpty(r.RunID, "<none>"), r.WorldID, r.TokenPrefix, r.AnalyzedAt)
	if r.PlanPath != "" {
		fmt.Fprintf(&b, "  plan: %s\n", r.PlanPath)
	}
	if r.ScenarioPath != "" {
		fmt.Fprintf(&b, "  scenario: %s\n", r.ScenarioPath)
	}
	if r.GovernancePath != "" {
		fmt.Fprintf(&b, "  governance: %s\n", r.GovernancePath)
	}
	fmt.Fprintf(&b, "  rules: active_findings=%d virtual_patch=%d shadow_divert=%d quarantined=%d\n",
		r.ActiveFindings, r.VirtualPatchCount, r.ShadowDivertCount, r.QuarantinedCount)
	fmt.Fprintf(&b, "  coverage: %d/%d high-value routes covered (%.2f%%)\n",
		r.HighValueCovered, r.HighValueRoutesTotal, r.CoveragePct)

	if len(r.UncoveredEndpoints) > 0 {
		fmt.Fprintf(&b, "  uncovered endpoints (%d):\n", len(r.UncoveredEndpoints))
		for _, ep := range r.UncoveredEndpoints {
			tag := "WARN"
			if ep.HighRisk {
				tag = "HIGH-RISK"
			}
			fmt.Fprintf(&b, "    - [%s] %s (source=%s severity=%s): %s\n",
				tag, ep.Path, ep.Source, ep.Severity, ep.Reason)
		}
	}
	if len(r.OverlappingRules) > 0 {
		fmt.Fprintf(&b, "  overlapping rules (%d):\n", len(r.OverlappingRules))
		for _, ov := range r.OverlappingRules {
			fmt.Fprintf(&b, "    - %s: virtual_patch=[%s] shadow_divert=[%s] — %s\n",
				ov.Path, strings.Join(ov.VirtualPatchRuleIDs, ", "),
				strings.Join(ov.ShadowDivertRuleIDs, ", "), ov.Reason)
		}
	}
	if len(r.StaleGovernanceRules) > 0 {
		fmt.Fprintf(&b, "  stale governance rules (%d):\n", len(r.StaleGovernanceRules))
		for _, st := range r.StaleGovernanceRules {
			fmt.Fprintf(&b, "    - %s (status=%s rules=[%s]): %s\n",
				st.FindingID, st.GovernanceStatus, strings.Join(st.RuleIDs, ", "), st.Reason)
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintf(&b, "  warnings (%d):\n", len(r.Warnings))
		for _, w := range r.Warnings {
			fmt.Fprintf(&b, "    - %s\n", w)
		}
	}
	return b.String()
}

func buildUncoveredEndpoint(entry *driftHighValueRoute) DriftUncoveredEndpoint {
	fids := dedupAndSortStrings(entry.findingIDs)
	acts := dedupAndSortStrings(entry.findingActions)
	actionText := "unprotected"
	if len(acts) > 0 {
		actionText = strings.Join(acts, ", ")
	}
	switch {
	case entry.fromLure && entry.fromFinding:
		return DriftUncoveredEndpoint{
			Path:     entry.path,
			Source:   "scenario_custom_lure+plan_finding",
			Severity: entry.maxSeverity,
			HighRisk: true,
			Reason: fmt.Sprintf(
				"scenario custom lure and active %s finding(s) [%s] (%s) have no active non-root virtual_patch or shadow_divert coverage",
				entry.maxSeverity, strings.Join(fids, ", "), actionText),
		}
	case entry.fromFinding:
		return DriftUncoveredEndpoint{
			Path:     entry.path,
			Source:   "plan_finding",
			Severity: entry.maxSeverity,
			HighRisk: true,
			Reason: fmt.Sprintf(
				"active %s finding(s) [%s] (%s) have no active non-root virtual_patch or shadow_divert coverage",
				entry.maxSeverity, strings.Join(fids, ", "), actionText),
		}
	default:
		cat := firstNonEmpty(entry.lureCategory, "custom_lure")
		if entry.lureHighRisk {
			return DriftUncoveredEndpoint{
				Path:     entry.path,
				Source:   "scenario_custom_lure",
				Severity: "high",
				HighRisk: true,
				Reason: fmt.Sprintf(
					"high-value scenario custom lure (category=%s) has no active non-root virtual_patch or shadow_divert coverage",
					cat),
			}
		}
		return DriftUncoveredEndpoint{
			Path:     entry.path,
			Source:   "scenario_custom_lure",
			Severity: "medium",
			HighRisk: false,
			Reason: fmt.Sprintf(
				"scenario custom lure (category=%s) has no active non-root virtual_patch or shadow_divert coverage",
				cat),
		}
	}
}

func normalizeDriftPath(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p, true
}

// ruleCoversRoute reports whether a non-root active rule path covers routePath
// by exact match or clean segment-prefix boundary. Root "/" never counts as
// coverage to avoid false 100% coverage reports.
func ruleCoversRoute(rulePath, routePath string) bool {
	if rulePath == "" || rulePath == "/" || routePath == "" || routePath == "/" {
		return false
	}
	return routePath == rulePath || strings.HasPrefix(routePath, rulePath+"/")
}

func isHighRiskLure(cl scene.CustomLure) bool {
	if cl.IssueToken {
		return true
	}
	return hasHighRiskRouteToken(cl.Path) || hasHighRiskRouteToken(cl.Category)
}

func hasHighRiskRouteToken(s string) bool {
	if s == "" {
		return false
	}
	start := -1
	for i, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			tok := strings.ToLower(s[start:i])
			if _, ok := driftHighRiskTokens[tok]; ok {
				return true
			}
			start = -1
		}
	}
	if start >= 0 {
		tok := strings.ToLower(s[start:])
		if _, ok := driftHighRiskTokens[tok]; ok {
			return true
		}
	}
	return false
}

func dedupAndSortStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := dedupStrings(in)
	slices.Sort(out)
	return out
}
