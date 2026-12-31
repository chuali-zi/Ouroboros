package bridge

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func makeDriftTestScenario(t *testing.T, lures []emittedCustomLure) []byte {
	t.Helper()
	prof := emittedProfile{
		Version:       "uafg-v2",
		Product:       "Acme Edge Platform",
		Org:           "Acme Cloud Operations",
		Domain:        "acme.internal",
		ServerHeader:  "nginx/1.24.0",
		TokenPrefix:   "acm",
		Seed:          20261230,
		DeepLoopDepth: 4,
		Regions:       []string{"us-east-1", "eu-central-1"},
		Tiers:         []string{"edge-ingress", "app-worker", "vault-quorum"},
		Services: []scene.ServiceSpec{
			{
				Slug:    "edge-gateway",
				Name:    "Edge Gateway",
				Owner:   "platform-net",
				Port:    443,
				Summary: "Routes edge API traffic across internal shards.",
			},
			{
				Slug:    "vault-broker",
				Name:    "Vault Broker",
				Owner:   "infra-sec",
				Port:    8200,
				Summary: "Manages rotating credentials and key leases.",
			},
		},
		LureAccounts: []scene.LureAccount{
			{
				Username: "svc-acm-sync",
				Role:     "service-integrator",
				Scope:    "read:services read:backups",
			},
		},
		CookieName:  "acm_sid",
		Hosts:       []string{"acme.internal"},
		CustomLures: lures,
	}
	b, err := marshalJSONPretty(prof)
	if err != nil {
		t.Fatalf("marshal test scenario: %v", err)
	}
	return b
}

func makeDriftTestPlan(t *testing.T, runID string, tokenPrefix string, findings []Finding, quarantined []Finding) []byte {
	t.Helper()
	env := driftPlanEnvelope{
		DefensePlan: DefensePlan{
			SchemaVersion: "defense-plan-v1.0",
			RunID:         runID,
			SourceEngine:  "test-harness",
			GeneratedAt:   "2026-12-30T10:00:00Z",
			UAFG: Document{
				SchemaVersion: UAFGSchemaVersion,
				RunID:         runID,
				SourceEngine:  "test-harness",
				GeneratedAt:   "2026-12-30T10:00:00Z",
				Findings:      findings,
				Quarantined:   quarantined,
			},
		},
		TokenPrefix: tokenPrefix,
	}
	b, err := marshalJSONPretty(env)
	if err != nil {
		t.Fatalf("marshal test plan: %v", err)
	}
	return b
}

func TestAnalyzeDriftFullCoverage100(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// 1. Compiled sample.generic.json has full coverage on its emitted scenario.
	raw, err := LoadSources("", "", filepath.Join("testdata", "sample.generic.json"))
	if err != nil {
		t.Fatalf("LoadSources generic: %v", err)
	}
	res, err := Compile(raw, CompileOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile generic: %v", err)
	}
	outDir := t.TempDir()
	if _, err := WriteArtifacts(res, outDir); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}
	scenarioFile := filepath.Join(outDir, "scenario.json")
	planFile := filepath.Join(outDir, "defense-plan.json")

	// Directory-style planPath auto-resolves defense-plan.json.
	repDir, err := AnalyzeDrift(outDir, scenarioFile, DriftOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("AnalyzeDrift(dir): %v", err)
	}
	if repDir.SchemaVersion != DriftSchemaVersion {
		t.Fatalf("schema_version=%q, want %q", repDir.SchemaVersion, DriftSchemaVersion)
	}
	if repDir.PlanPath != planFile {
		t.Fatalf("resolved PlanPath=%q, want %q", repDir.PlanPath, planFile)
	}
	if repDir.HasCriticalDrift {
		t.Fatalf("expected HasCriticalDrift=false on clean generic plan, got %+v", repDir)
	}
	if repDir.CoveragePct != 100 || repDir.HighValueRoutesTotal != 1 || repDir.HighValueCovered != 1 {
		t.Fatalf("unexpected coverage: covered=%d total=%d pct=%.2f", repDir.HighValueCovered, repDir.HighValueRoutesTotal, repDir.CoveragePct)
	}
	if repDir.ActiveFindings != 2 || repDir.VirtualPatchCount != 1 || repDir.ShadowDivertCount != 1 || repDir.QuarantinedCount != 0 {
		t.Fatalf("unexpected rule counts: %+v", repDir)
	}

	// Ensure all slice fields serialize as JSON arrays [], never null.
	jsonBytes, err := marshalJSONPretty(repDir)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	for _, want := range []string{
		`"uncovered_endpoints": []`,
		`"overlapping_rules": []`,
		`"stale_governance_rules": []`,
		`"warnings": []`,
	} {
		if !bytes.Contains(jsonBytes, []byte(want)) {
			t.Fatalf("expected non-null empty array %s in JSON:\n%s", want, string(jsonBytes))
		}
	}
	if text := repDir.FormatText(); !strings.Contains(text, "OK (no critical drift)") || !strings.Contains(text, "100.00%") {
		t.Fatalf("unexpected FormatText output:\n%s", text)
	}

	// 2. Direct file planPath + segment-prefix coverage (exact + child path).
	scBytes := makeDriftTestScenario(t, []emittedCustomLure{
		{Path: "/api/v1/admin", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "admin_lure"},
		{Path: "/api/v1/admin/keys", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "credential_lure"},
		{Path: "/debug/pprof", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "config_lure"},
	})
	planBytes := makeDriftTestPlan(t, "run-seg-100", "acm", []Finding{
		{ID: "F-1", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/admin/"},
		{ID: "F-2", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/debug"},
	}, nil)

	repSeg, err := AnalyzeDriftBytes(planBytes, scBytes, nil, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes segment coverage: %v", err)
	}
	if repSeg.HasCriticalDrift || repSeg.CoveragePct != 100 || repSeg.HighValueRoutesTotal != 3 || repSeg.HighValueCovered != 3 {
		t.Fatalf("expected 3/3 (100%%) segment-prefix coverage, got %+v", repSeg)
	}
}

func TestAnalyzeDriftHighRiskUncoveredGaps(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// 1. Compiled bundle fixture has VULN-05 (high, choke_point_cut) and VULN-06 (high, code_fix_mandatory)
	//    unprotected by VP/SD, while VULN-03 is quarantined and VULN-01/02 lures are covered.
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources bundle: %v", err)
	}
	res, err := Compile(raw, CompileOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile bundle: %v", err)
	}
	rep, err := AnalyzeDriftBytes(res.DefensePlanJSON, res.ScenarioJSON, nil, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes bundle: %v", err)
	}
	if !rep.HasCriticalDrift {
		t.Fatalf("expected HasCriticalDrift=true on uncovered high findings, got %+v", rep)
	}
	if rep.QuarantinedCount != 1 {
		t.Fatalf("QuarantinedCount=%d, want 1", rep.QuarantinedCount)
	}
	if rep.HighValueRoutesTotal != 4 || rep.HighValueCovered != 2 || rep.CoveragePct != 50 {
		t.Fatalf("expected 2/4 (50%%) coverage, got %d/%d (%.2f%%) uncovered=%+v",
			rep.HighValueCovered, rep.HighValueRoutesTotal, rep.CoveragePct, rep.UncoveredEndpoints)
	}
	if len(rep.UncoveredEndpoints) != 2 {
		t.Fatalf("expected 2 uncovered endpoints, got %+v", rep.UncoveredEndpoints)
	}
	if rep.UncoveredEndpoints[0].Path != "/checkout/redeem" || rep.UncoveredEndpoints[1].Path != "/internal/fetch" {
		t.Fatalf("unexpected uncovered endpoint paths/order: %+v", rep.UncoveredEndpoints)
	}
	for _, ep := range rep.UncoveredEndpoints {
		if !ep.HighRisk || ep.Severity != "high" || ep.Source != "plan_finding" {
			t.Fatalf("unexpected uncovered finding entry: %+v", ep)
		}
	}

	// 2. Mix of high-risk custom lure, low-risk custom lure, combined lure+critical finding,
	//    and segment-boundary non-match (/api/v1 MUST NOT cover /api/v10/secrets).
	scBytes := makeDriftTestScenario(t, []emittedCustomLure{
		{Path: "/api/v10/secrets", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "credential_lure"},
		{Path: "/api/v2/payments", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "finops_lure"},
		{Path: "/api/v2/catalog/items", BodyTemplate: `{"status":"ok"}`, IssueToken: false, Category: "api_lure"},
	})
	planBytes := makeDriftTestPlan(t, "run-gaps", "", []Finding{
		{ID: "F-VP-1", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1"},
		{ID: "F-CRIT-1", Severity: "critical", Disposition: DispositionAccepted, ActionClass: ActionCodeFixMandatory, RoutePath: "/api/v2/payments/"},
	}, nil)

	repGap, err := AnalyzeDriftBytes(planBytes, scBytes, nil, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes gaps: %v", err)
	}
	if !repGap.HasCriticalDrift {
		t.Fatal("expected HasCriticalDrift=true")
	}
	if repGap.HighValueRoutesTotal != 3 || repGap.HighValueCovered != 0 || repGap.CoveragePct != 0 {
		t.Fatalf("expected 0/3 coverage (segment boundary must not match /api/v10), got %+v", repGap)
	}
	if len(repGap.UncoveredEndpoints) != 3 {
		t.Fatalf("expected 3 uncovered endpoints, got %+v", repGap.UncoveredEndpoints)
	}
	// Order: HighRisk desc, Severity desc, Path asc -> critical /api/v2/payments, high /api/v10/secrets, medium /api/v2/catalog/items.
	if repGap.UncoveredEndpoints[0].Path != "/api/v2/payments" ||
		repGap.UncoveredEndpoints[0].Source != "scenario_custom_lure+plan_finding" ||
		repGap.UncoveredEndpoints[0].Severity != "critical" ||
		!repGap.UncoveredEndpoints[0].HighRisk {
		t.Fatalf("unexpected first uncovered endpoint: %+v", repGap.UncoveredEndpoints[0])
	}
	if repGap.UncoveredEndpoints[1].Path != "/api/v10/secrets" || !repGap.UncoveredEndpoints[1].HighRisk {
		t.Fatalf("expected /api/v10/secrets high-risk uncovered: %+v", repGap.UncoveredEndpoints[1])
	}
	if repGap.UncoveredEndpoints[2].Path != "/api/v2/catalog/items" || repGap.UncoveredEndpoints[2].HighRisk || repGap.UncoveredEndpoints[2].Severity != "medium" {
		t.Fatalf("expected /api/v2/catalog/items non-high-risk uncovered: %+v", repGap.UncoveredEndpoints[2])
	}

	// 3. Only non-high-risk custom lure uncovered -> lowers CoveragePct but HasCriticalDrift remains false.
	planCoverHigh := makeDriftTestPlan(t, "run-noncrit-gap", "", []Finding{
		{ID: "F-1", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/api/v10/secrets"},
		{ID: "F-2", Severity: "critical", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v2/payments"},
	}, nil)
	repLowGap, err := AnalyzeDriftBytes(planCoverHigh, scBytes, nil, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes non-critical gap: %v", err)
	}
	if repLowGap.HasCriticalDrift {
		t.Fatalf("non-high-risk uncovered lure must not set HasCriticalDrift=true: %+v", repLowGap)
	}
	if repLowGap.HighValueCovered != 2 || repLowGap.HighValueRoutesTotal != 3 || repLowGap.CoveragePct != 66.67 {
		t.Fatalf("expected 2/3 (66.67%%) coverage, got %d/%d (%.2f%%)", repLowGap.HighValueCovered, repLowGap.HighValueRoutesTotal, repLowGap.CoveragePct)
	}
}

func TestAnalyzeDriftRootPathDoesNotCountAsCoverage(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	scBytes := makeDriftTestScenario(t, []emittedCustomLure{
		{Path: "/api/v1/secrets/export", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "credential_lure"},
	})
	planBytes := makeDriftTestPlan(t, "run-root-only", "", []Finding{
		{ID: "F-ROOT-VP", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/", ExploitPattern: "(?i)union\\s+select"},
		{ID: "F-ROOT-SD", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "///"},
	}, nil)

	rep, err := AnalyzeDriftBytes(planBytes, scBytes, nil, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes root-only: %v", err)
	}
	if rep.HighValueCovered != 0 || rep.HighValueRoutesTotal != 1 || rep.CoveragePct != 0 {
		t.Fatalf("root '/' rules must NOT cover /api/v1/secrets/export: %+v", rep)
	}
	if !rep.HasCriticalDrift {
		t.Fatalf("expected HasCriticalDrift=true when only root '/' rules exist: %+v", rep)
	}
	foundRootWarn := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, `root path "/"`) {
			foundRootWarn = true
			break
		}
	}
	if !foundRootWarn {
		t.Fatalf("expected warning about root path exclusion, got warnings=%v", rep.Warnings)
	}
}

func TestAnalyzeDriftOverlappingRules(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	scBytes := makeDriftTestScenario(t, []emittedCustomLure{
		{Path: "/api/v1/orders", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "credential_lure"},
		{Path: "/api/v1/payments", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true, Category: "credential_lure"},
	})
	planBytes := makeDriftTestPlan(t, "run-overlap", "", []Finding{
		{ID: "F-VP-2", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "//api/v1/orders/"},
		{ID: "F-VP-1", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/orders"},
		{ID: "F-SD-1", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/api/v1/orders/"},
		{ID: "F-VP-PAY", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/payments"},
		// Quarantined shadow_divert on /api/v1/payments must NOT produce an overlap!
		{ID: "F-SD-QUAR", Severity: "low", Disposition: DispositionQuarantined, ActionClass: ActionShadowDivert, RoutePath: "/api/v1/payments"},
	}, nil)

	rep, err := AnalyzeDriftBytes(planBytes, scBytes, nil, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes overlap: %v", err)
	}
	if rep.HasCriticalDrift {
		t.Fatalf("overlap alone with 100%% coverage and no stale governance must not set HasCriticalDrift=true: %+v", rep)
	}
	if rep.QuarantinedCount != 1 {
		t.Fatalf("QuarantinedCount=%d, want 1", rep.QuarantinedCount)
	}
	if len(rep.OverlappingRules) != 1 {
		t.Fatalf("expected 1 overlap, got %+v", rep.OverlappingRules)
	}
	ov := rep.OverlappingRules[0]
	if ov.Path != "/api/v1/orders" {
		t.Fatalf("overlap path=%q, want /api/v1/orders", ov.Path)
	}
	if !slices.Equal(ov.VirtualPatchRuleIDs, []string{"F-VP-1", "F-VP-2"}) {
		t.Fatalf("VirtualPatchRuleIDs=%v, want [F-VP-1 F-VP-2]", ov.VirtualPatchRuleIDs)
	}
	if !slices.Equal(ov.ShadowDivertRuleIDs, []string{"F-SD-1"}) {
		t.Fatalf("ShadowDivertRuleIDs=%v, want [F-SD-1]", ov.ShadowDivertRuleIDs)
	}
	if text := rep.FormatText(); !strings.Contains(text, "overlapping rules (1)") {
		t.Fatalf("expected overlapping rules section in FormatText:\n%s", text)
	}
}

func TestAnalyzeDriftStaleGovernance(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	scBytes := makeDriftTestScenario(t, []emittedCustomLure{
		{Path: "/api/v1/a", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true},
	})
	planBytes := makeDriftTestPlan(t, "run-stale", "zzz", []Finding{
		{ID: "F-01-FIXED", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/api/v1/a"},
		{ID: "F-02-RESOLVED", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/b"},
		{ID: "F-03-RETIRED", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/api/v1/c"},
		{ID: "F-04-RETFLAG", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/d"},
		{ID: "F-05-EXPAT", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/api/v1/e"},
		{ID: "F-06-EXPTTL", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/f"},
		{ID: "F-07-OPEN", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/g"},
		{ID: "F-08-QUAR", Severity: "high", Disposition: DispositionQuarantined, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/h"},
	}, nil)

	govBytes := []byte(`{
		"updatedAt": "2026-12-30T00:00:00Z",
		"items": {
			"F-01-FIXED":    {"status": "fixed", "retiredReason": "patched in release 2.4"},
			"F-02-RESOLVED": {"status": "resolved"},
			"F-03-RETIRED":  {"status": "retired"},
			"F-04-RETFLAG":  {"status": "open", "retired": true},
			"F-05-EXPAT":    {"status": "open", "expiresAt": "2026-12-30T12:00:00Z"},
			"F-06-EXPTTL":   {"status": "open", "ttlDays": 7, "createdAt": "2026-12-20T00:00:00Z"},
			"F-07-OPEN":     {"status": "open", "expiresAt": "2027-01-15T00:00:00Z", "ttlDays": 30, "createdAt": "2026-12-25T00:00:00Z"},
			"F-08-QUAR":     {"status": "fixed"}
		}
	}`)

	rep, err := AnalyzeDriftBytes(planBytes, scBytes, govBytes, fixedNow)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes stale governance: %v", err)
	}
	if !rep.HasCriticalDrift {
		t.Fatal("expected HasCriticalDrift=true when stale governance rules exist")
	}
	if rep.CoveragePct != 100 {
		t.Fatalf("expected CoveragePct=100, got %.2f", rep.CoveragePct)
	}

	wantStatuses := map[string]string{
		"F-01-FIXED":    "fixed",
		"F-02-RESOLVED": "fixed",
		"F-03-RETIRED":  "retired",
		"F-04-RETFLAG":  "retired",
		"F-05-EXPAT":    "expired",
		"F-06-EXPTTL":   "expired",
	}
	if len(rep.StaleGovernanceRules) != len(wantStatuses) {
		t.Fatalf("expected %d stale rules, got %d: %+v", len(wantStatuses), len(rep.StaleGovernanceRules), rep.StaleGovernanceRules)
	}
	for i, st := range rep.StaleGovernanceRules {
		if i > 0 && rep.StaleGovernanceRules[i-1].FindingID >= st.FindingID {
			t.Fatalf("stale rules not sorted by finding_id: %+v", rep.StaleGovernanceRules)
		}
		wantStatus, ok := wantStatuses[st.FindingID]
		if !ok {
			t.Fatalf("unexpected stale finding %q", st.FindingID)
		}
		if st.GovernanceStatus != wantStatus {
			t.Fatalf("finding %s status=%q, want %q", st.FindingID, st.GovernanceStatus, wantStatus)
		}
		if len(st.RuleIDs) == 0 || st.Reason == "" {
			t.Fatalf("finding %s missing rule_ids or reason: %+v", st.FindingID, st)
		}
	}

	// Verify token_prefix mismatch warning was recorded.
	foundPrefixWarn := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "token_prefix") && strings.Contains(w, "zzz") {
			foundPrefixWarn = true
			break
		}
	}
	if !foundPrefixWarn {
		t.Fatalf("expected token_prefix mismatch warning, got %v", rep.Warnings)
	}
	if text := rep.FormatText(); !strings.Contains(text, "CRITICAL DRIFT DETECTED") || !strings.Contains(text, "stale governance rules (6)") {
		t.Fatalf("unexpected FormatText output:\n%s", text)
	}
}

func TestAnalyzeDriftSecurityAndValidationErrors(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tmp := t.TempDir()

	scBytes := makeDriftTestScenario(t, []emittedCustomLure{
		{Path: "/debug/config", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true},
	})
	planBytes := makeDriftTestPlan(t, "run-sec", "", []Finding{
		{ID: "F-1", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/debug/config"},
	}, nil)
	govBytes := []byte(`{"items":{"F-1":{"status":"open"}}}`)

	planDir := filepath.Join(tmp, "plan-dir")
	if err := os.MkdirAll(planDir, 0755); err != nil {
		t.Fatal(err)
	}
	planFile := filepath.Join(planDir, "defense-plan.json")
	scenarioFile := filepath.Join(tmp, "scenario.json")
	govFile := filepath.Join(tmp, "governance.json")
	if err := os.WriteFile(planFile, planBytes, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scenarioFile, scBytes, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(govFile, govBytes, 0644); err != nil {
		t.Fatal(err)
	}

	// Symlink file planPath rejected.
	symPlanFile := filepath.Join(tmp, "plan-link.json")
	if err := os.Symlink(planFile, symPlanFile); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(symPlanFile, scenarioFile, DriftOptions{Now: fixedNow}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error for plan file, got %v", err)
	}

	// Symlink directory planPath rejected.
	symPlanDir := filepath.Join(tmp, "plan-dir-link")
	if err := os.Symlink(planDir, symPlanDir); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(symPlanDir, scenarioFile, DriftOptions{Now: fixedNow}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error for plan dir, got %v", err)
	}

	// Real directory containing symlink defense-plan.json rejected.
	dirWithSymPlan := filepath.Join(tmp, "dir-sym-plan")
	if err := os.MkdirAll(dirWithSymPlan, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(planFile, filepath.Join(dirWithSymPlan, "defense-plan.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(dirWithSymPlan, scenarioFile, DriftOptions{Now: fixedNow}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error for nested defense-plan.json, got %v", err)
	}

	// Symlink scenarioPath rejected.
	symScenario := filepath.Join(tmp, "scenario-link.json")
	if err := os.Symlink(scenarioFile, symScenario); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(planFile, symScenario, DriftOptions{Now: fixedNow}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error for scenario, got %v", err)
	}

	// Symlink GovernancePath rejected.
	symGov := filepath.Join(tmp, "gov-link.json")
	if err := os.Symlink(govFile, symGov); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(planFile, scenarioFile, DriftOptions{GovernancePath: symGov, Now: fixedNow}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error for governance, got %v", err)
	}

	// Oversized defense-plan.json (> 8 MiB) rejected on disk and in memory.
	bigPlan := filepath.Join(tmp, "oversized-plan.json")
	if err := os.WriteFile(bigPlan, bytes.Repeat([]byte(" "), int(maxDriftPlanBytes)+1), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(bigPlan, scenarioFile, DriftOptions{Now: fixedNow}); err == nil {
		t.Fatal("expected oversized plan file error")
	}
	if _, err := AnalyzeDriftBytes(bytes.Repeat([]byte("{"), int(maxDriftPlanBytes)+1), scBytes, nil, fixedNow); err == nil {
		t.Fatal("expected oversized plan bytes error")
	}

	// Oversized scenario.json (> 32 KiB) rejected on disk and in memory.
	bigScenario := filepath.Join(tmp, "oversized-scenario.json")
	if err := os.WriteFile(bigScenario, bytes.Repeat([]byte(" "), 32<<10+1), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeDrift(planFile, bigScenario, DriftOptions{Now: fixedNow}); err == nil {
		t.Fatal("expected oversized scenario file error")
	}
	if _, err := AnalyzeDriftBytes(planBytes, bytes.Repeat([]byte("{"), 32<<10+1), nil, fixedNow); err == nil {
		t.Fatal("expected oversized scenario bytes error")
	}

	// Invalid UTF-8, missing schema_version, non-object JSON, invalid scenario, invalid governance.
	if _, err := AnalyzeDriftBytes([]byte{0xff, 0xfe}, scBytes, nil, fixedNow); err == nil {
		t.Fatal("expected invalid UTF-8 plan error")
	}
	if _, err := AnalyzeDriftBytes(planBytes, []byte{0xff, 0xfe}, nil, fixedNow); err == nil {
		t.Fatal("expected invalid UTF-8 scenario error")
	}
	if _, err := AnalyzeDriftBytes([]byte(`{}`), scBytes, nil, fixedNow); err == nil {
		t.Fatal("expected missing schema_version error")
	}
	if _, err := AnalyzeDriftBytes([]byte(`[]`), scBytes, nil, fixedNow); err == nil {
		t.Fatal("expected non-object plan error")
	}
	if _, err := AnalyzeDriftBytes(planBytes, []byte(`{"version":"bad"}`), nil, fixedNow); err == nil {
		t.Fatal("expected invalid scenario compile error")
	}
	if _, err := AnalyzeDriftBytes(planBytes, scBytes, []byte(`not-json`), fixedNow); err == nil {
		t.Fatal("expected invalid governance JSON error")
	}
	if _, err := AnalyzeDrift("", scenarioFile, DriftOptions{Now: fixedNow}); err == nil {
		t.Fatal("expected empty planPath error")
	}
	if _, err := AnalyzeDrift(planFile, "", DriftOptions{Now: fixedNow}); err == nil {
		t.Fatal("expected empty scenarioPath error")
	}
}

func TestAnalyzeDriftDeterminism(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	luresA := []emittedCustomLure{
		{Path: "/api/v1/zebra", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true},
		{Path: "/api/v1/alpha", BodyTemplate: `{"token":"{{TOKEN}}"}`, IssueToken: true},
		{Path: "/api/v1/catalog", BodyTemplate: `{"status":"ok"}`, IssueToken: false, Category: "api_lure"},
	}
	luresB := []emittedCustomLure{luresA[2], luresA[0], luresA[1]}

	findingsA := []Finding{
		{ID: "F-02", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionVirtualPatch, RoutePath: "/api/v1/alpha"},
		{ID: "F-01", Severity: "medium", Disposition: DispositionAccepted, ActionClass: ActionShadowDivert, RoutePath: "/api/v1/alpha/"},
		{ID: "F-04", Severity: "critical", Disposition: DispositionAccepted, ActionClass: ActionCodeFixMandatory, RoutePath: "/api/v1/vault/export"},
		{ID: "F-03", Severity: "high", Disposition: DispositionAccepted, ActionClass: ActionChokePointCut, RoutePath: "/api/v1/internal/meta"},
	}
	findingsB := []Finding{findingsA[3], findingsA[1], findingsA[0], findingsA[2]}

	govBytes := []byte(`{"items":{"F-02":{"status":"fixed"},"F-01":{"status":"retired"}}}`)

	scA := makeDriftTestScenario(t, luresA)
	scB := makeDriftTestScenario(t, luresB)

	// 1. Same scenario + permuted plan findings -> 100% byte-for-byte identical JSON and text.
	repA, err := AnalyzeDriftBytes(
		makeDriftTestPlan(t, "run-det", "", findingsA, nil),
		scA,
		govBytes,
		fixedNow,
	)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes A: %v", err)
	}
	repPermFindings, err := AnalyzeDriftBytes(
		makeDriftTestPlan(t, "run-det", "", findingsB, nil),
		scA,
		govBytes,
		fixedNow,
	)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes permuted findings: %v", err)
	}
	jsonA, err := json.MarshalIndent(repA, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	jsonPermFindings, err := json.MarshalIndent(repPermFindings, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(jsonA, jsonPermFindings) {
		t.Fatalf("drift JSON output differs for permuted findings:\nA:\n%s\nB:\n%s", string(jsonA), string(jsonPermFindings))
	}
	if repA.FormatText() != repPermFindings.FormatText() {
		t.Fatalf("drift FormatText differs for permuted findings:\nA:\n%s\nB:\n%s", repA.FormatText(), repPermFindings.FormatText())
	}

	// 2. Permuted scenario custom_lures + permuted plan findings -> identical drift findings/order
	//    (only WorldID differs because scene.Compile hashes raw scenario JSON bytes).
	repPermBoth, err := AnalyzeDriftBytes(
		makeDriftTestPlan(t, "run-det", "", findingsB, nil),
		scB,
		govBytes,
		fixedNow,
	)
	if err != nil {
		t.Fatalf("AnalyzeDriftBytes permuted both: %v", err)
	}
	repPermBoth.WorldID = repA.WorldID
	jsonPermBoth, err := json.MarshalIndent(repPermBoth, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(jsonA, jsonPermBoth) {
		t.Fatalf("drift JSON output differs for permuted lures+findings:\nA:\n%s\nB:\n%s", string(jsonA), string(jsonPermBoth))
	}
	if repA.FormatText() != repPermBoth.FormatText() {
		t.Fatalf("drift FormatText differs for permuted lures+findings:\nA:\n%s\nB:\n%s", repA.FormatText(), repPermBoth.FormatText())
	}
}
