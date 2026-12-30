package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestIngestLoadSourcesAndMerge(t *testing.T) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources failed: %v", err)
	}
	if raw.RunID != "zhuyin-tr1-a1b2c3d4" {
		t.Fatalf("unexpected RunID %q", raw.RunID)
	}
	if len(raw.Assets) != 2 {
		t.Fatalf("expected 2 assets, got %d", len(raw.Assets))
	}
	if len(raw.Findings) != 6 {
		t.Fatalf("expected 6 merged findings, got %d", len(raw.Findings))
	}

	byID := make(map[string]RawFinding, len(raw.Findings))
	for _, f := range raw.Findings {
		byID[f.ID] = f
	}
	// Verify defense-report enrichments merged onto bundle VULN-01 and VULN-04.
	v1 := byID["VULN-01"]
	if v1.Wave != "P1_SHORT_TERM" || v1.Owner != "development" || v1.BoundaryGuardCode == "" {
		t.Fatalf("expected defense-report enrichments on VULN-01, got %+v", v1)
	}
	v4 := byID["VULN-04"]
	if v4.CompletenessTier != "full_context" || v4.BoundaryGuardCode == "" {
		t.Fatalf("expected full_context boundary guard on VULN-04, got %+v", v4)
	}

	// Verify ParseAuto handles generic JSON arrays cleanly.
	genBytes, err := os.ReadFile(filepath.Join("testdata", "sample.generic.json"))
	if err != nil {
		t.Fatalf("read sample.generic.json: %v", err)
	}
	gen, err := ParseAuto(genBytes)
	if err != nil {
		t.Fatalf("ParseAuto generic failed: %v", err)
	}
	if len(gen.Findings) != 2 || len(gen.Assets) != 1 {
		t.Fatalf("expected 2 generic findings and 1 synthesized asset, got %d findings / %d assets", len(gen.Findings), len(gen.Assets))
	}
}

func TestTruthGateAllSixRules(t *testing.T) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}

	gate := RunTruthGate(raw)

	// Sample bundle has 6 findings:
	// VULN-01: accepted (shadow_divert, TG-02 stripped boundary guard, <payload> allowed because concrete PoC step exists)
	// VULN-02: downgraded (shadow_divert, TG-02 stripped boundary guard, TG-05 poc_verified=false)
	// VULN-03: quarantined (TG-01 <filter_action> placeholder in sole reproduction step)
	// VULN-04: accepted (virtual_patch, full_context keeps boundary guard)
	// VULN-05: accepted (choke_point_cut, SSRF)
	// VULN-06: accepted (code_fix_mandatory, race condition)
	if len(gate.Accepted) != 4 {
		t.Fatalf("expected 4 accepted findings, got %d: %+v", len(gate.Accepted), gate.Accepted)
	}
	if len(gate.Downgraded) != 1 || gate.Downgraded[0].ID != "VULN-02" {
		t.Fatalf("expected VULN-02 downgraded, got %+v", gate.Downgraded)
	}
	if len(gate.Quarantined) != 1 || gate.Quarantined[0].ID != "VULN-03" {
		t.Fatalf("expected VULN-03 quarantined, got %+v", gate.Quarantined)
	}
	if !gate.HasFatal {
		t.Fatal("expected HasFatal=true when findings are quarantined")
	}

	activeByID := make(map[string]Finding)
	for _, f := range gate.ActiveFindings() {
		activeByID[f.ID] = f
	}
	if activeByID["VULN-01"].ActionClass != ActionShadowDivert || !activeByID["VULN-01"].BoundaryGuardStripped || activeByID["VULN-01"].BoundaryGuardCode != "" {
		t.Fatalf("VULN-01 mismatch: %+v", activeByID["VULN-01"])
	}
	if activeByID["VULN-02"].ActionClass != ActionShadowDivert || activeByID["VULN-02"].Disposition != DispositionDowngraded {
		t.Fatalf("VULN-02 mismatch: %+v", activeByID["VULN-02"])
	}
	if activeByID["VULN-04"].ActionClass != ActionVirtualPatch || activeByID["VULN-04"].BoundaryGuardStripped || activeByID["VULN-04"].BoundaryGuardCode == "" {
		t.Fatalf("VULN-04 mismatch: %+v", activeByID["VULN-04"])
	}
	if activeByID["VULN-05"].ActionClass != ActionChokePointCut {
		t.Fatalf("VULN-05 expected choke_point_cut, got %q", activeByID["VULN-05"].ActionClass)
	}
	if activeByID["VULN-06"].ActionClass != ActionCodeFixMandatory {
		t.Fatalf("VULN-06 expected code_fix_mandatory, got %q", activeByID["VULN-06"].ActionClass)
	}
}

func TestTruthGateEdgeCases(t *testing.T) {
	raw := &RawAssessment{
		RunID: "edge-cases",
		Assets: []RawAsset{
			{ID: "A1", AddressOrPath: "https://app.example.test/"},
		},
		Findings: []RawFinding{
			// TG-01: template in route path -> quarantine
			{
				ID: "TG01-PATH", Severity: "high", Confidence: "confirmed", VulnType: "sqli",
				AssetID: "A1", Location: "https://app.example.test/api/{{tenant}}/items",
				Steps: []string{"GET /api/demo/items?id=1'"}, POCVerified: true, EvidenceCount: 2,
			},
			// TG-01: TBD marker in steps -> quarantine
			{
				ID: "TG01-TBD", Severity: "medium", Confidence: "confirmed", VulnType: "sqli",
				AssetID: "A1", Location: "https://app.example.test/api/orders",
				Steps: []string{"POST /api/orders with TBD payload"}, POCVerified: true, EvidenceCount: 1,
			},
			// TG-01 false-positive guard: real XSS <script> tag MUST NOT be quarantined!
			{
				ID: "TG01-XSS-HTML", Severity: "medium", Confidence: "confirmed", VulnType: "reflected_xss",
				CWE: []string{"CWE-79"}, AssetID: "A1", Location: "https://app.example.test/search?q=<payload>",
				Steps:       []string{"GET https://app.example.test/search?q=<script>alert(1)</script> -> reflected verbatim"},
				POCVerified: true, EvidenceCount: 2,
			},
			// TG-03: invalid route path with traversal ".." -> quarantine
			{
				ID: "TG03-TRAV", Severity: "high", Confidence: "confirmed", VulnType: "path_traversal",
				AssetID: "A1", ExplicitPath: "/api/../secret",
				Steps: []string{"GET /api/secret"}, POCVerified: true, EvidenceCount: 1,
			},
			// TG-04: route path drift (location says /wp-admin/admin-ajax.php, steps say /shop/) -> quarantine
			{
				ID: "TG04-DRIFT", Severity: "low", Confidence: "confirmed", VulnType: "robustness_500",
				AssetID: "A1", Location: "https://app.example.test/wp-admin/admin-ajax.php",
				Steps:       []string{"GET https://app.example.test/shop/?rating_filter[]=1 -> 500"},
				POCVerified: true, EvidenceCount: 2,
			},
			// TG-05: completely unverified claim -> quarantine
			{
				ID: "TG05-UNVER", Severity: "high", Confidence: "tentative", VulnType: "sqli",
				AssetID: "A1", Location: "https://app.example.test/api/v1/query",
				Steps:       []string{"GET https://app.example.test/api/v1/query?k=1"},
				POCVerified: false, EvidenceCount: 0,
			},
			// TG-05: self-certified (pocVerified=true, confirmed, but evidence=0 and no reviewer) -> downgrade to shadow_divert
			{
				ID: "TG05-SELFCERT", Severity: "high", Confidence: "confirmed", VulnType: "sqli",
				CWE: []string{"CWE-89"}, AssetID: "A1", Location: "https://app.example.test/api/v1/search",
				Steps:       []string{"GET https://app.example.test/api/v1/search?q=1'"},
				POCVerified: true, EvidenceCount: 0,
			},
			// TG-06: weak JWT crypto -> code_fix_mandatory
			{
				ID: "TG06-CRYPTO", Severity: "critical", Confidence: "confirmed", VulnType: "weak_jwt",
				CWE: []string{"CWE-347"}, AssetID: "A1", Location: "https://app.example.test/auth/verify",
				Steps:       []string{"POST https://app.example.test/auth/verify accepts alg:none"},
				POCVerified: true, EvidenceCount: 2,
			},
		},
	}

	gate := RunTruthGate(raw)

	auditByID := make(map[string]TruthAudit, len(gate.Audit))
	for _, a := range gate.Audit {
		auditByID[a.FindingID] = a
	}

	expectQuarantined := map[string]string{
		"TG01-PATH":  "TG-01",
		"TG01-TBD":   "TG-01",
		"TG03-TRAV":  "TG-03",
		"TG04-DRIFT": "TG-04",
		"TG05-UNVER": "TG-05",
	}
	for id, wantRule := range expectQuarantined {
		a := auditByID[id]
		if a.Disposition != DispositionQuarantined {
			t.Fatalf("%s expected quarantined, got %+v", id, a)
		}
		if !strings.Contains(strings.Join(a.RulesFired, ","), wantRule) {
			t.Fatalf("%s expected rule %s, got %v", id, wantRule, a.RulesFired)
		}
	}

	if auditByID["TG01-XSS-HTML"].Disposition != DispositionAccepted || auditByID["TG01-XSS-HTML"].ActionClass != ActionShadowDivert {
		t.Fatalf("TG01-XSS-HTML should be accepted shadow_divert (not falsely quarantined), got %+v", auditByID["TG01-XSS-HTML"])
	}
	if auditByID["TG05-SELFCERT"].Disposition != DispositionDowngraded || auditByID["TG05-SELFCERT"].ActionClass != ActionShadowDivert {
		t.Fatalf("TG05-SELFCERT should be downgraded to shadow_divert, got %+v", auditByID["TG05-SELFCERT"])
	}
	if auditByID["TG06-CRYPTO"].Disposition != DispositionAccepted || auditByID["TG06-CRYPTO"].ActionClass != ActionCodeFixMandatory {
		t.Fatalf("TG06-CRYPTO should be accepted code_fix_mandatory, got %+v", auditByID["TG06-CRYPTO"])
	}
}

func TestSolveMinCutEdmondsKarp(t *testing.T) {
	// Classic diamond + bottleneck network:
	// S -> A (10), S -> B (10), A -> C (4), B -> C (5), C -> T (6)
	// Max flow = 6, min cut = {C -> T} (cost 6).
	edges := []Edge{
		{ID: "e-sa", From: "S", To: "A", Capacity: 10, Layer: "ingress"},
		{ID: "e-sb", From: "S", To: "B", Capacity: 10, Layer: "ingress"},
		{ID: "e-ac", From: "A", To: "C", Capacity: 4, Layer: "mid"},
		{ID: "e-bc", From: "B", To: "C", Capacity: 5, Layer: "mid"},
		{ID: "e-ct", From: "C", To: "T", Capacity: 6, Layer: "choke"},
	}

	cut, err := SolveMinCut(edges, "S", "T")
	if err != nil {
		t.Fatalf("SolveMinCut failed: %v", err)
	}
	if cut.MaxFlow != 6 {
		t.Fatalf("expected MaxFlow=6, got %d", cut.MaxFlow)
	}
	if len(cut.ChokePoints) != 1 || cut.ChokePoints[0].EdgeID != "e-ct" || cut.ChokePoints[0].Cost != 6 {
		t.Fatalf("expected single choke point e-ct (cost 6), got %+v", cut.ChokePoints)
	}

	// Parallel edges + Max-Flow Min-Cut equality check.
	parallel := []Edge{
		{ID: "p1", From: "S", To: "X", Capacity: 3, Layer: "l1"},
		{ID: "p2", From: "S", To: "X", Capacity: 4, Layer: "l1"},
		{ID: "p3", From: "X", To: "T", Capacity: 10, Layer: "l2"},
	}
	cut2, err := SolveMinCut(parallel, "S", "T")
	if err != nil {
		t.Fatalf("SolveMinCut parallel failed: %v", err)
	}
	if cut2.MaxFlow != 7 {
		t.Fatalf("expected MaxFlow=7, got %d", cut2.MaxFlow)
	}
	sumCost := 0
	for _, cp := range cut2.ChokePoints {
		sumCost += cp.Cost
	}
	if sumCost != cut2.MaxFlow {
		t.Fatalf("min-cut cost sum %d != max flow %d", sumCost, cut2.MaxFlow)
	}

	// Converging multi-finding attack graph: 3 entry findings on same asset (6+6+6=18 > shared boundary 14)
	// should pick the single shared boundary choke point!
	assets := []Asset{{ID: "ASSET-X", Hostname: "x.example.test", CrownJewelTier: 2}}
	findings := []Finding{
		{ID: "F1", AssetID: "ASSET-X", RoutePath: "/a", ActionClass: ActionVirtualPatch, FrictionCost: 6},
		{ID: "F2", AssetID: "ASSET-X", RoutePath: "/b", ActionClass: ActionVirtualPatch, FrictionCost: 6},
		{ID: "F3", AssetID: "ASSET-X", RoutePath: "/c", ActionClass: ActionVirtualPatch, FrictionCost: 6},
	}
	graph := BuildAttackGraph(assets, findings)
	cut3, err := SolveMinCut(graph, SuperSource, SuperSink)
	if err != nil {
		t.Fatalf("SolveMinCut attack graph failed: %v", err)
	}
	if cut3.MaxFlow != 14 || len(cut3.ChokePoints) != 1 || cut3.ChokePoints[0].EdgeID != "boundary-ASSET-X" {
		t.Fatalf("expected shared boundary choke point (cost 14), got maxFlow=%d chokes=%+v", cut3.MaxFlow, cut3.ChokePoints)
	}

	// Error paths: negative capacity and identical terminals.
	if _, err := SolveMinCut([]Edge{{ID: "bad", From: "S", To: "T", Capacity: -1}}, "S", "T"); err == nil {
		t.Fatal("expected error for negative capacity")
	}
	if _, err := SolveMinCut(edges, "S", "S"); err == nil {
		t.Fatal("expected error when source == sink")
	}
}

func TestCompileEmitWriteAndSceneValidate(t *testing.T) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}

	// Strict mode must fail because VULN-03 is quarantined.
	_, err = Compile(raw, CompileOptions{Strict: true})
	if !errors.Is(err, ErrStrictQuarantine) {
		t.Fatalf("expected ErrStrictQuarantine in strict mode, got %v", err)
	}

	// Non-strict mode compiles cleanly and validates scenario.json with scene.Compile!
	res, err := Compile(raw, CompileOptions{
		UpstreamAddr: "127.0.0.1:8080",
		OriginAddr:   "127.0.0.1:9000",
		Now:          time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Verify scenario.json directly via scene.Compile, zero nulls, zero OpSec leaks.
	if bytes.Contains(res.ScenarioJSON, []byte("null")) {
		t.Fatalf("scenario.json must not contain null:\n%s", string(res.ScenarioJSON))
	}
	for _, forbidden := range []string{"helios", "hl_sid", "hlia", "ouroboros", "shadow_divert", "virtual_patch", "honeypot"} {
		if strings.Contains(strings.ToLower(string(res.ScenarioJSON)), forbidden) {
			t.Fatalf("scenario.json leaked forbidden OpSec string %q", forbidden)
		}
	}
	world, err := scene.Compile(res.ScenarioJSON)
	if err != nil {
		t.Fatalf("scene.Compile rejected emitted scenario.json: %v\n%s", err, string(res.ScenarioJSON))
	}
	if world.CookieName() == "" || world.CookieName() == "hl_sid" {
		t.Fatalf("unexpected compiled CookieName %q", world.CookieName())
	}
	if len(world.Hosts()) < 2 {
		t.Fatalf("expected >=2 compiled hosts, got %v", world.Hosts())
	}
	if len(world.CustomLures()) < 2 {
		t.Fatalf("expected >=2 compiled custom lures, got %d", len(world.CustomLures()))
	}
	if _, ok := world.LookupCustomLure("/import-files/feed.csv.zip"); !ok {
		t.Fatal("expected LookupCustomLure prefix match on /import-files/feed.csv.zip")
	}

	// Verify emitted scenario.json includes v1.5 optional fields cookie_name, hosts, custom_lures.
	var rawMap map[string]any
	if err := json.Unmarshal(res.ScenarioJSON, &rawMap); err != nil {
		t.Fatalf("unmarshal scenario.json: %v", err)
	}
	if _, ok := rawMap["cookie_name"]; !ok {
		t.Fatal("expected cookie_name in emitted scenario.json")
	}
	if _, ok := rawMap["hosts"]; !ok {
		t.Fatal("expected hosts in emitted scenario.json")
	}
	if lures, ok := rawMap["custom_lures"].([]any); !ok || len(lures) < 2 {
		t.Fatalf("expected >=2 custom_lures from shadow_divert findings, got %v", rawMap["custom_lures"])
	}

	// Verify nginx-defense.conf invariants.
	nginxStr := string(res.NginxConfig)
	for _, want := range []string{
		"/__shadow_divert/",
		"proxy_pass http://ouroboros_decoy_upstream;",
		"proxy_pass http://prod_app_origin;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"merge_slashes off;",
		"$uafg_has_honeytoken",
		"location ^~ /catalog/search/4",
		"location ^~ /import-files/",
		"location ^~ /shop/",
	} {
		if !strings.Contains(nginxStr, want) {
			t.Fatalf("nginx-defense.conf missing %q", want)
		}
	}
	if strings.Contains(nginxStr, "location ^~ /wp-admin/admin-ajax.php") {
		t.Fatal("quarantined VULN-03 route must NOT appear as an enforced Nginx location")
	}

	// Verify envoy-routes.json fail-open ext_proc guidance.
	var envoy EnvoyRoutesSpec
	if err := json.Unmarshal(res.EnvoyRoutesJSON, &envoy); err != nil {
		t.Fatalf("unmarshal envoy-routes.json: %v", err)
	}
	if !envoy.ExtProcGuidance.FailureModeAllow {
		t.Fatal("envoy ext_proc_guidance.failure_mode_allow must be true")
	}
	if len(envoy.Routes) < 4 {
		t.Fatalf("expected >=4 envoy routes, got %d", len(envoy.Routes))
	}

	// Verify defense-plan.json contents.
	var plan DefensePlan
	if err := json.Unmarshal(res.DefensePlanJSON, &plan); err != nil {
		t.Fatalf("unmarshal defense-plan.json: %v", err)
	}
	if plan.UAFG.SchemaVersion != UAFGSchemaVersion {
		t.Fatalf("unexpected UAFG schema version %q", plan.UAFG.SchemaVersion)
	}
	if plan.CircuitBreaker.WindowSeconds != 300 || plan.CircuitBreaker.MaxAutoBlocksPerWindow != 50 {
		t.Fatalf("unexpected circuit breaker config: %+v", plan.CircuitBreaker)
	}
	if len(plan.SOARRules) != 4 {
		t.Fatalf("expected 4 SOAR rules (L1..L4), got %d", len(plan.SOARRules))
	}

	// Verify WriteArtifacts writes all 4 files cleanly.
	outDir := t.TempDir()
	written, err := WriteArtifacts(res, outDir)
	if err != nil {
		t.Fatalf("WriteArtifacts failed: %v", err)
	}
	if len(written) != 4 {
		t.Fatalf("expected 4 written files, got %d", len(written))
	}
	for _, p := range written {
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("written artifact %q missing or empty: %v", p, err)
		}
	}
}

func TestDiffPlans(t *testing.T) {
	raw1, err := LoadSources(filepath.Join("testdata", "sample.bundle.json"), "", "")
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	res1, err := Compile(raw1, CompileOptions{Now: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("Compile 1: %v", err)
	}
	dir1 := t.TempDir()
	if _, err := WriteArtifacts(res1, dir1); err != nil {
		t.Fatalf("WriteArtifacts 1: %v", err)
	}

	// Identical plan comparison should report no changes.
	same, err := DiffPlans(dir1, filepath.Join(dir1, "defense-plan.json"))
	if err != nil {
		t.Fatalf("DiffPlans identical: %v", err)
	}
	if same.HasChanges {
		t.Fatalf("expected HasChanges=false on identical plans, got %+v", same)
	}

	// Add a new verified finding and merge defense report to produce a changed plan.
	raw2, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		filepath.Join("testdata", "sample.generic.json"),
	)
	if err != nil {
		t.Fatalf("LoadSources 2: %v", err)
	}
	res2, err := Compile(raw2, CompileOptions{Now: time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("Compile 2: %v", err)
	}
	dir2 := t.TempDir()
	if _, err := WriteArtifacts(res2, dir2); err != nil {
		t.Fatalf("WriteArtifacts 2: %v", err)
	}

	diff, err := DiffPlans(dir1, dir2)
	if err != nil {
		t.Fatalf("DiffPlans changed: %v", err)
	}
	if !diff.HasChanges {
		t.Fatal("expected HasChanges=true")
	}
	if len(diff.FindingsAdded) != 2 {
		t.Fatalf("expected 2 added findings (GEN-01, GEN-02), got %v", diff.FindingsAdded)
	}
	if txt := diff.FormatText(); !strings.Contains(txt, "GEN-01") || !strings.Contains(txt, "Min-Cut") {
		t.Fatalf("unexpected FormatText output:\n%s", txt)
	}
}

func TestFeedbackNativeOCSFGovernanceAndCircuitBreaker(t *testing.T) {
	// First compile a defense plan from our fixture so route correlation maps cleanly.
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	res, err := Compile(raw, CompileOptions{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	planDir := t.TempDir()
	if _, err := WriteArtifacts(res, planDir); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}

	sum, err := ProcessFeedback(
		filepath.Join("testdata", "sample.telemetry.jsonl"),
		filepath.Join("testdata", "sample.governance.json"),
		planDir,
	)
	if err != nil {
		t.Fatalf("ProcessFeedback failed: %v", err)
	}
	if sum.NativeRecords != 2 || sum.OCSFRecords != 2 {
		t.Fatalf("expected 2 native and 2 OCSF records, got native=%d ocsf=%d", sum.NativeRecords, sum.OCSFRecords)
	}
	if sum.CircuitBreakerTripped {
		t.Fatal("circuit breaker should NOT trip on 2 IPs")
	}
	if len(sum.ElevatedFindingIDs) != 1 || sum.ElevatedFindingIDs[0] != "VULN-01" {
		t.Fatalf("expected VULN-01 elevated to P0_IMMEDIATE, got %v", sum.ElevatedFindingIDs)
	}

	v1Upd, ok := sum.FindingUpdates["VULN-01"]
	if !ok || v1Upd.RecommendedWave != "P0_IMMEDIATE" || v1Upd.ConfidenceTier != "L4" || len(v1Upd.CorrelatedWorkerIPs) != 2 {
		t.Fatalf("unexpected VULN-01 feedback update: %+v", v1Upd)
	}
	v2Upd, ok := sum.FindingUpdates["VULN-02"]
	if !ok || v2Upd.ConfidenceTier != "L2" || v2Upd.RecommendedWave != "P1_SHORT_TERM" {
		t.Fatalf("unexpected VULN-02 feedback update: %+v", v2Upd)
	}

	// Write outputs and verify ALL original governance.json keys were preserved.
	fbDir := t.TempDir()
	written, err := WriteFeedback(sum, fbDir)
	if err != nil {
		t.Fatalf("WriteFeedback: %v", err)
	}
	if len(written) != 2 {
		t.Fatalf("expected 2 feedback files, got %d", len(written))
	}

	govOutBytes, err := os.ReadFile(filepath.Join(fbDir, "governance-updated.json"))
	if err != nil {
		t.Fatalf("read governance-updated.json: %v", err)
	}
	var govOut map[string]any
	if err := json.Unmarshal(govOutBytes, &govOut); err != nil {
		t.Fatalf("unmarshal governance-updated.json: %v", err)
	}
	if govOut["customTopLevelKey"] != "preserve-me" {
		t.Fatalf("expected customTopLevelKey preserved, got %v", govOut["customTopLevelKey"])
	}
	items := govOut["items"].(map[string]any)
	v1Item := items["VULN-01"].(map[string]any)
	if v1Item["customItemNote"] != "keep-this-field" || v1Item["owner"] != "development" || v1Item["status"] != "open" {
		t.Fatalf("expected existing VULN-01 keys preserved, got %+v", v1Item)
	}
	tel := v1Item["ouroborosTelemetry"].(map[string]any)
	if tel["recommendedWave"] != "P0_IMMEDIATE" || tel["inTheWildAttempted"] != true {
		t.Fatalf("unexpected ouroborosTelemetry on VULN-01: %+v", tel)
	}

	// Verify 5-minute circuit breaker trips when > 50 distinct IPs trigger L4 within 300s.
	var burst bytes.Buffer
	baseTime := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 55; i++ {
		ts := baseTime.Add(time.Duration(i) * time.Second).UnixMilli()
		fmt.Fprintf(&burst, `{"class_uid":2004,"severity_id":5,"time":%d,"message":"burst","src_endpoint":{"ip":"198.51.100.%d"},"unmapped":{"record_type":"signal","campaign_id":"camp-burst","worker_id":"w-%d","rule":"multi_worker_correlation","severity":"critical","path":"/catalog/search/4","depth":4}}`+"\n",
			ts, i, i)
	}
	burstLog := filepath.Join(t.TempDir(), "burst.jsonl")
	if err := os.WriteFile(burstLog, burst.Bytes(), 0644); err != nil {
		t.Fatalf("write burst log: %v", err)
	}
	burstSum, err := ProcessFeedback(burstLog, filepath.Join("testdata", "sample.governance.json"), planDir)
	if err != nil {
		t.Fatalf("ProcessFeedback burst: %v", err)
	}
	if !burstSum.CircuitBreakerTripped {
		t.Fatal("expected circuit breaker to trip on 55 distinct L4 IPs within 5 minutes")
	}
	if len(burstSum.RecommendedContainIPs) != 0 {
		t.Fatalf("expected empty RecommendedContainIPs when circuit breaker is open, got %d", len(burstSum.RecommendedContainIPs))
	}
	if burstSum.FindingUpdates["VULN-01"].DynamicShieldState != "alert_only_circuit_open" {
		t.Fatalf("expected alert_only_circuit_open state, got %q", burstSum.FindingUpdates["VULN-01"].DynamicShieldState)
	}
}

func TestGovernanceAutoRetireAndBackwardsCompat(t *testing.T) {
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// 1. Backwards compatibility: no governance vs sample.governance.json (all open, no TTL/expiresAt)
	// must produce byte-identical artifacts with zero retired findings.
	baseRes, err := Compile(raw, CompileOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile without governance: %v", err)
	}
	openGovRes, err := Compile(raw, CompileOptions{
		GovernancePath: filepath.Join("testdata", "sample.governance.json"),
		Now:            fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile with open governance: %v", err)
	}
	if len(openGovRes.Retired) != 0 || len(openGovRes.Document.Retired) != 0 {
		t.Fatalf("expected 0 retired findings on open governance, got %+v", openGovRes.Retired)
	}
	if !bytes.Equal(baseRes.ScenarioJSON, openGovRes.ScenarioJSON) {
		t.Fatalf("scenario.json drifted when 0 findings retired")
	}
	if !bytes.Equal(baseRes.NginxConfig, openGovRes.NginxConfig) {
		t.Fatalf("nginx-defense.conf drifted when 0 findings retired")
	}
	if !bytes.Equal(baseRes.EnvoyRoutesJSON, openGovRes.EnvoyRoutesJSON) {
		t.Fatalf("envoy-routes.json drifted when 0 findings retired")
	}
	if !bytes.Equal(baseRes.DefensePlanJSON, openGovRes.DefensePlanJSON) {
		t.Fatalf("defense-plan.json drifted when 0 findings retired")
	}
	if bytes.Contains(openGovRes.DefensePlanJSON, []byte(`"retired"`)) {
		t.Fatalf("defense-plan.json must omit empty retired fields via omitempty")
	}

	// 2. Test all retirement rules: status=fixed, retired=true, expires_at, ttl_days, and open non-expired.
	govJSON := `{
  "updatedAt": "2026-12-30T10:00:00Z",
  "items": {
    "VULN-01": { "status": " FIXED ", "retiredAt": "2026-12-29T08:00:00Z", "retiredReason": "patched in PR #412" },
    "VULN-02": { "status": "open", "retired": true },
    "VULN-04": { "status": "open", "expires_at": "2026-12-30T12:00:00Z" },
    "VULN-05": { "status": "open", "ttl_days": 7, "created_at": "2026-12-20T00:00:00Z" },
    "VULN-06": { "status": "open", "ttlDays": 30, "updatedAt": "2026-12-25T00:00:00Z" }
  }
}`
	govPath := filepath.Join(t.TempDir(), "gov-retire.json")
	if err := os.WriteFile(govPath, []byte(govJSON), 0644); err != nil {
		t.Fatalf("write gov-retire.json: %v", err)
	}

	retRes, err := Compile(raw, CompileOptions{
		GovernancePath: govPath,
		Now:            fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile with retiring governance: %v", err)
	}
	if len(retRes.Retired) != 4 {
		t.Fatalf("expected 4 retired findings (VULN-01/02/04/05), got %d: %+v", len(retRes.Retired), retRes.Retired)
	}
	if len(retRes.Document.Findings) != 1 || retRes.Document.Findings[0].ID != "VULN-06" {
		t.Fatalf("expected only VULN-06 active, got %+v", retRes.Document.Findings)
	}
	retiredStatus := make(map[string]string, len(retRes.Retired))
	for _, r := range retRes.Retired {
		retiredStatus[r.FindingID] = r.Status
	}
	if retiredStatus["VULN-01"] != "fixed" || retiredStatus["VULN-02"] != "retired" ||
		retiredStatus["VULN-04"] != "expired" || retiredStatus["VULN-05"] != "expired" {
		t.Fatalf("unexpected retired statuses: %+v", retiredStatus)
	}

	nginxStr := string(retRes.NginxConfig)
	if !strings.Contains(nginxStr, "# AUTO-RETIRED by governance") {
		t.Fatalf("expected # AUTO-RETIRED comment in nginx-defense.conf:\n%s", nginxStr)
	}
	for _, retiredLoc := range []string{"location ^~ /catalog/search/4", "location ^~ /import-files/", "location ^~ /shop/"} {
		if strings.Contains(nginxStr, retiredLoc) {
			t.Fatalf("retired route %q must not appear in nginx-defense.conf", retiredLoc)
		}
	}
	if len(retRes.CompiledWorld.CustomLures()) != 0 {
		t.Fatalf("expected 0 custom_lures after retiring all shadow_divert findings, got %d", len(retRes.CompiledWorld.CustomLures()))
	}

	var plan DefensePlan
	if err := json.Unmarshal(retRes.DefensePlanJSON, &plan); err != nil {
		t.Fatalf("unmarshal defense-plan.json: %v", err)
	}
	if plan.TriageSummary.Retired != 4 || plan.TriageSummary.Accepted != 1 || plan.TriageSummary.Quarantined != 1 || plan.TriageSummary.TotalFindings != 6 {
		t.Fatalf("unexpected TriageSummary: %+v", plan.TriageSummary)
	}
	if plan.TriageSummary.VirtualPatch != 0 || plan.TriageSummary.ShadowDivert != 0 || plan.TriageSummary.CodeFixMandatory != 1 {
		t.Fatalf("unexpected active action counts in TriageSummary: %+v", plan.TriageSummary)
	}

	// 3. Retiring ALL active findings (using resolved / verified_fixed) MUST NOT trigger -strict
	// and MUST still compile a valid 4-service scenario.json.
	genRaw, err := LoadSources("", "", filepath.Join("testdata", "sample.generic.json"))
	if err != nil {
		t.Fatalf("LoadSources generic: %v", err)
	}
	allRetireRes, err := Compile(genRaw, CompileOptions{
		Strict: true,
		Now:    fixedNow,
		Governance: &GovernanceDoc{
			Items: map[string]GovernanceItem{
				"GEN-01": {Status: "verified_fixed"},
				"GEN-02": {Status: "resolved"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile -strict with all findings retired must succeed, got %v", err)
	}
	if len(allRetireRes.Retired) != 2 || len(allRetireRes.Document.Findings) != 0 {
		t.Fatalf("expected 2 retired and 0 active findings, got retired=%d active=%d", len(allRetireRes.Retired), len(allRetireRes.Document.Findings))
	}
	if len(allRetireRes.CompiledWorld.Services()) < 4 {
		t.Fatalf("expected >=4 fallback services when all findings retired, got %d", len(allRetireRes.CompiledWorld.Services()))
	}
	if bytes.Contains(allRetireRes.DefensePlanJSON, []byte(`"findings": null`)) {
		t.Fatalf("empty active findings must serialize as [] not null")
	}

	// 4. Security & validation error cases: symlink, bad timestamp, negative TTL, non-object JSON.
	symPath := filepath.Join(t.TempDir(), "gov-link.json")
	if err := os.Symlink(govPath, symPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := LoadGovernanceFile(symPath); err == nil {
		t.Fatal("LoadGovernanceFile must reject symlink")
	}
	if _, err := ParseGovernanceBytes([]byte(`{"items":{"F1":{"expiresAt":"not-a-timestamp"}}}`)); err == nil {
		t.Fatal("ParseGovernanceBytes must reject invalid expiresAt")
	}
	if _, err := ParseGovernanceBytes([]byte(`{"items":{"F1":{"ttlDays":-1}}}`)); err == nil {
		t.Fatal("ParseGovernanceBytes must reject negative ttlDays")
	}
	if _, err := ParseGovernanceBytes([]byte(`[]`)); err == nil {
		t.Fatal("ParseGovernanceBytes must reject non-object JSON")
	}
}

func TestWriteRetireGovernanceNonDestructiveMerge(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)

	// Compile old plan (bundle + generic) vs new plan (bundle only) so GEN-01 and GEN-02 are removed.
	oldRaw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		"",
		filepath.Join("testdata", "sample.generic.json"),
	)
	if err != nil {
		t.Fatalf("LoadSources old: %v", err)
	}
	newRaw, err := LoadSources(filepath.Join("testdata", "sample.bundle.json"), "", "")
	if err != nil {
		t.Fatalf("LoadSources new: %v", err)
	}
	oldRes, err := Compile(oldRaw, CompileOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile old: %v", err)
	}
	newRes, err := Compile(newRaw, CompileOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile new: %v", err)
	}
	oldDir, newDir := t.TempDir(), t.TempDir()
	if _, err := WriteArtifacts(oldRes, oldDir); err != nil {
		t.Fatalf("WriteArtifacts old: %v", err)
	}
	if _, err := WriteArtifacts(newRes, newDir); err != nil {
		t.Fatalf("WriteArtifacts new: %v", err)
	}

	rep, err := DiffPlans(oldDir, newDir)
	if err != nil {
		t.Fatalf("DiffPlans: %v", err)
	}
	if len(rep.FindingsRemoved) != 2 {
		t.Fatalf("expected 2 removed findings (GEN-01, GEN-02), got %v", rep.FindingsRemoved)
	}

	// 1. Non-destructive merge onto existing governance file with custom keys.
	govPath := filepath.Join(t.TempDir(), "governance.json")
	existing := `{
  "updatedAt": "2026-12-20T00:00:00Z",
  "customTopLevelKey": "keep-top",
  "items": {
    "VULN-01": {
      "status": "open",
      "owner": "development",
      "checkedVerificationIds": ["CHK-1"],
      "reviewConclusion": "pending",
      "ouroborosTelemetry": {"signalCount": 4}
    },
    "GEN-01": {
      "status": "open",
      "owner": "payments-team",
      "checkedVerificationIds": ["CHK-G1"],
      "reviewConclusion": "pending",
      "customField": "preserve-me"
    },
    "GEN-02": {
      "status": "open",
      "owner": "edge-team",
      "reviewConclusion": "verified_by_appsec"
    }
  }
}`
	if err := os.WriteFile(govPath, []byte(existing), 0644); err != nil {
		t.Fatalf("write existing governance: %v", err)
	}

	n, err := WriteRetireGovernance(rep, govPath, fixedNow)
	if err != nil {
		t.Fatalf("WriteRetireGovernance merge: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 retired items written, got %d", n)
	}

	rawOut, err := os.ReadFile(govPath)
	if err != nil {
		t.Fatalf("read merged governance: %v", err)
	}
	var merged map[string]any
	if err := json.Unmarshal(rawOut, &merged); err != nil {
		t.Fatalf("unmarshal merged governance: %v", err)
	}
	if merged["customTopLevelKey"] != "keep-top" {
		t.Fatalf("customTopLevelKey lost: %v", merged["customTopLevelKey"])
	}
	autoRetire := merged["autoRetire"].(map[string]any)
	ids := autoRetire["retiredFindingIds"].([]any)
	if len(ids) != 2 || ids[0] != "GEN-01" || ids[1] != "GEN-02" {
		t.Fatalf("unexpected autoRetire.retiredFindingIds: %v", ids)
	}
	items := merged["items"].(map[string]any)
	v1 := items["VULN-01"].(map[string]any)
	if v1["status"] != "open" || v1["ouroborosTelemetry"] == nil {
		t.Fatalf("existing untouched item VULN-01 altered: %+v", v1)
	}
	g1 := items["GEN-01"].(map[string]any)
	if g1["status"] != "fixed" || g1["owner"] != "payments-team" || g1["customField"] != "preserve-me" || g1["reviewConclusion"] != "fixed" {
		t.Fatalf("GEN-01 merge mismatch: %+v", g1)
	}
	g2 := items["GEN-02"].(map[string]any)
	if g2["status"] != "fixed" || g2["reviewConclusion"] != "verified_by_appsec" {
		t.Fatalf("GEN-02 must preserve non-pending reviewConclusion: %+v", g2)
	}

	// Verify output file feeds straight back into Compile auto-retire.
	recompiled, err := Compile(oldRaw, CompileOptions{GovernancePath: govPath, Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile with generated retire governance: %v", err)
	}
	if len(recompiled.Retired) != 2 {
		t.Fatalf("expected 2 auto-retired findings from merged governance, got %d", len(recompiled.Retired))
	}

	// 2. Empty FindingsRemoved must serialize retiredFindingIds as [] (never null).
	emptyPath := filepath.Join(t.TempDir(), "sub", "empty-retire.json")
	sameRep, err := DiffPlans(newDir, newDir)
	if err != nil {
		t.Fatalf("DiffPlans identical: %v", err)
	}
	n, err = WriteRetireGovernance(sameRep, emptyPath, fixedNow)
	if err != nil || n != 0 {
		t.Fatalf("WriteRetireGovernance empty: n=%d err=%v", n, err)
	}
	emptyBytes, err := os.ReadFile(emptyPath)
	if err != nil {
		t.Fatalf("read empty-retire.json: %v", err)
	}
	if !bytes.Contains(emptyBytes, []byte(`"retiredFindingIds": []`)) {
		t.Fatalf("expected empty retiredFindingIds serialized as [], got:\n%s", string(emptyBytes))
	}

	// 3. Symlink destination must be rejected.
	symDest := filepath.Join(t.TempDir(), "sym-gov.json")
	if err := os.Symlink(govPath, symDest); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := WriteRetireGovernance(rep, symDest, fixedNow); err == nil {
		t.Fatal("WriteRetireGovernance must reject symlink destination")
	}
}

func TestPreflightDirAllSevenChecksAndFailures(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}
	res, err := Compile(raw, CompileOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	makeCleanDir := func(t *testing.T) string {
		t.Helper()
		d := t.TempDir()
		if _, err := WriteArtifacts(res, d); err != nil {
			t.Fatalf("WriteArtifacts: %v", err)
		}
		return d
	}

	findCheck := func(rep *PreflightReport, name string) PreflightCheck {
		for _, c := range rep.Checks {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("missing check %q in report %+v", name, rep.Checks)
		return PreflightCheck{}
	}

	// 1. Happy path without governance or mesh -> governance_optional & federation_mesh_optional skipped, all 8 passed.
	cleanDir := makeCleanDir(t)
	rep, err := PreflightDir(cleanDir, PreflightOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("PreflightDir clean: %v", err)
	}
	if !rep.Passed || len(rep.Checks) != 8 {
		t.Fatalf("expected clean preflight PASS with 8 checks, got passed=%v len=%d errors=%v", rep.Passed, len(rep.Checks), rep.Errors)
	}
	govCheck := findCheck(rep, "governance_optional")
	if !govCheck.Passed || !govCheck.Skipped {
		t.Fatalf("expected governance_optional Passed=true Skipped=true, got %+v", govCheck)
	}
	meshCheck := findCheck(rep, "federation_mesh_optional")
	if !meshCheck.Passed || !meshCheck.Skipped {
		t.Fatalf("expected federation_mesh_optional Passed=true Skipped=true, got %+v", meshCheck)
	}
	if rep.WorldID == "" || rep.TokenPrefix == "" || rep.VirtualPatches == 0 || rep.ShadowDiverts == 0 {
		t.Fatalf("expected populated preflight summary fields, got %+v", rep)
	}
	if txt := rep.FormatText(); !strings.Contains(txt, "Preflight PASS") || !strings.Contains(txt, "[SKIP] governance_optional") || !strings.Contains(txt, "[SKIP] federation_mesh_optional") {
		t.Fatalf("unexpected FormatText:\n%s", txt)
	}

	// 2. Happy path with open sample.governance.json -> governance_optional passes without skip.
	repGov, err := PreflightDir(cleanDir, PreflightOptions{
		GovernancePath: filepath.Join("testdata", "sample.governance.json"),
		Now:            fixedNow,
	})
	if err != nil || !repGov.Passed {
		t.Fatalf("PreflightDir with open governance failed: err=%v errors=%v", err, repGov.Errors)
	}
	if gc := findCheck(repGov, "governance_optional"); !gc.Passed || gc.Skipped {
		t.Fatalf("expected governance_optional Passed=true Skipped=false, got %+v", gc)
	}

	// 3. Stale governance check: marking VULN-01 fixed fails governance_optional on un-recompiled dir,
	// and PASSES once recompiled with -governance!
	staleGovPath := filepath.Join(t.TempDir(), "retire-v1.json")
	if err := os.WriteFile(staleGovPath, []byte(`{"items":{"VULN-01":{"status":"fixed"}}}`), 0644); err != nil {
		t.Fatalf("write stale gov: %v", err)
	}
	repStale, err := PreflightDir(cleanDir, PreflightOptions{GovernancePath: staleGovPath, Now: fixedNow})
	if err != nil {
		t.Fatalf("PreflightDir stale: %v", err)
	}
	if repStale.Passed || findCheck(repStale, "governance_optional").Passed {
		t.Fatalf("expected governance_optional to fail on stale VULN-01, got %+v", repStale)
	}
	recompRes, err := Compile(raw, CompileOptions{GovernancePath: staleGovPath, Now: fixedNow})
	if err != nil {
		t.Fatalf("recompile with governance: %v", err)
	}
	recompDir := t.TempDir()
	if _, err := WriteArtifacts(recompRes, recompDir); err != nil {
		t.Fatalf("WriteArtifacts recompiled: %v", err)
	}
	repFixed, err := PreflightDir(recompDir, PreflightOptions{GovernancePath: staleGovPath, Now: fixedNow})
	if err != nil || !repFixed.Passed {
		t.Fatalf("expected recompiled dir to pass preflight with governance, err=%v errors=%v", err, repFixed.Errors)
	}

	// 4. Artifact manifest tampering detection.
	tamperDir := makeCleanDir(t)
	nginxPath := filepath.Join(tamperDir, "nginx-defense.conf")
	origNginx, _ := os.ReadFile(nginxPath)
	_ = os.WriteFile(nginxPath, append(origNginx, []byte("\n# tampered\n")...), 0644)
	repTamper, err := PreflightDir(tamperDir, PreflightOptions{Now: fixedNow})
	if err != nil || repTamper.Passed || findCheck(repTamper, "artifact_manifest").Passed {
		t.Fatalf("expected artifact_manifest failure on tampered nginx, got %+v", repTamper)
	}

	// 5. Token prefix mismatch across envoy-routes.json and optional defense-plan.json token_prefix.
	pfxDir := makeCleanDir(t)
	envoyPath := filepath.Join(pfxDir, "envoy-routes.json")
	origEnvoy, _ := os.ReadFile(envoyPath)
	mutEnvoy := bytes.ReplaceAll(origEnvoy, []byte(rep.TokenPrefix), []byte("zzz"))
	_ = os.WriteFile(envoyPath, mutEnvoy, 0644)
	repPfx, err := PreflightDir(pfxDir, PreflightOptions{Now: fixedNow})
	if err != nil || repPfx.Passed || findCheck(repPfx, "token_prefix_consistency").Passed {
		t.Fatalf("expected token_prefix_consistency failure, got %+v", repPfx)
	}

	// 6. Envoy fail-open / RE2 validation failure.
	envoyFailDir := makeCleanDir(t)
	badEnvoy := bytes.Replace(origEnvoy, []byte(`"failure_mode_allow": true`), []byte(`"failure_mode_allow": false`), 1)
	_ = os.WriteFile(filepath.Join(envoyFailDir, "envoy-routes.json"), badEnvoy, 0644)
	repEnvoy, err := PreflightDir(envoyFailDir, PreflightOptions{Now: fixedNow})
	if err != nil || repEnvoy.Passed || findCheck(repEnvoy, "envoy_routes").Passed {
		t.Fatalf("expected envoy_routes failure when failure_mode_allow=false, got %+v", repEnvoy)
	}

	// 7. Nginx brace imbalance + forbidden X-Ouroboros- header failure.
	nginxFailDir := makeCleanDir(t)
	badNginx := append(origNginx, []byte("\nproxy_set_header X-Ouroboros-Leak 1;\n{\n")...)
	_ = os.WriteFile(filepath.Join(nginxFailDir, "nginx-defense.conf"), badNginx, 0644)
	repNginx, err := PreflightDir(nginxFailDir, PreflightOptions{Now: fixedNow})
	if err != nil || repNginx.Passed || findCheck(repNginx, "nginx_defense_conf").Passed {
		t.Fatalf("expected nginx_defense_conf failure, got %+v", repNginx)
	}

	// 8. Symlink rejection for dir and inner scenario.json.
	symDir := filepath.Join(t.TempDir(), "link-dir")
	if err := os.Symlink(cleanDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := PreflightDir(symDir, PreflightOptions{Now: fixedNow}); err == nil {
		t.Fatal("PreflightDir must reject symlink directory")
	}
	symFileDir := makeCleanDir(t)
	realScenario := filepath.Join(t.TempDir(), "real-scenario.json")
	_ = os.WriteFile(realScenario, res.ScenarioJSON, 0644)
	_ = os.Remove(filepath.Join(symFileDir, "scenario.json"))
	if err := os.Symlink(realScenario, filepath.Join(symFileDir, "scenario.json")); err != nil {
		t.Fatalf("symlink scenario: %v", err)
	}
	repSymFile, err := PreflightDir(symFileDir, PreflightOptions{Now: fixedNow})
	if err != nil || repSymFile.Passed || findCheck(repSymFile, "scenario_compile").Passed {
		t.Fatalf("expected scenario_compile to reject symlinked scenario.json, got %+v", repSymFile)
	}

	// 9. Custom PolicyValidator injection error propagates cleanly.
	repCustomErr, err := PreflightDir(cleanDir, PreflightOptions{
		Now: fixedNow,
		PolicyValidator: func([]byte) (int, int, string, error) {
			return 0, 0, "", errors.New("injected edge policy error")
		},
	})
	if err != nil || repCustomErr.Passed || findCheck(repCustomErr, "defense_plan_policy").Passed {
		t.Fatalf("expected defense_plan_policy failure on validator error, got %+v", repCustomErr)
	}

	// 10. Optional defense-plan.json token_prefix mismatch fails token_prefix_consistency.
	planPfxDir := makeCleanDir(t)
	planPath := filepath.Join(planPfxDir, "defense-plan.json")
	origPlan, _ := os.ReadFile(planPath)
	mutPlan := bytes.Replace(origPlan, []byte(`"schema_version":`), []byte(`"token_prefix": "zzz", "schema_version":`), 1)
	_ = os.WriteFile(planPath, mutPlan, 0644)
	repPlanPfx, err := PreflightDir(planPfxDir, PreflightOptions{Now: fixedNow})
	if err != nil || repPlanPfx.Passed || findCheck(repPlanPfx, "token_prefix_consistency").Passed {
		t.Fatalf("expected token_prefix_consistency failure on mismatched defense-plan token_prefix, got %+v", repPlanPfx)
	}

	// 11. Auto-discovered <dir>/governance.json runs governance_optional without explicit -governance flag.
	autoGovDir := makeCleanDir(t)
	sampleGovBytes, err := os.ReadFile(filepath.Join("testdata", "sample.governance.json"))
	if err != nil {
		t.Fatalf("read sample.governance.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(autoGovDir, "governance.json"), sampleGovBytes, 0644); err != nil {
		t.Fatalf("write auto governance.json: %v", err)
	}
	repAutoGov, err := PreflightDir(autoGovDir, PreflightOptions{Now: fixedNow})
	if err != nil || !repAutoGov.Passed {
		t.Fatalf("expected auto-discovered governance.json to pass preflight, err=%v errors=%v", err, repAutoGov.Errors)
	}
	if gc := findCheck(repAutoGov, "governance_optional"); !gc.Passed || gc.Skipped {
		t.Fatalf("expected auto-discovered governance_optional Passed=true Skipped=false, got %+v", gc)
	}
}

func TestFederationMeshCompileWriteAndPreflight(t *testing.T) {
	fixedNow := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	raw, err := LoadSources(
		filepath.Join("testdata", "sample.bundle.json"),
		filepath.Join("testdata", "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("LoadSources: %v", err)
	}

	findCheck := func(rep *PreflightReport, name string) PreflightCheck {
		for _, c := range rep.Checks {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("missing check %q in report", name)
		return PreflightCheck{}
	}

	// 1. Multi-node compile emits deterministic 5th artifact federation-mesh.json and passes all 8 preflight checks.
	nodes := []string{"edge-us-1", "edge-eu-1", "edge-ap-1"}
	res1, err := Compile(raw, CompileOptions{
		UpstreamAddr: "127.0.0.1:8080",
		OriginAddr:   "127.0.0.1:9000",
		Nodes:        nodes,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile multi-node: %v", err)
	}
	res2, err := Compile(raw, CompileOptions{
		UpstreamAddr: "127.0.0.1:8080",
		OriginAddr:   "127.0.0.1:9000",
		Nodes:        nodes,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile multi-node repeat: %v", err)
	}
	if !bytes.Equal(res1.FederationMeshJSON, res2.FederationMeshJSON) {
		t.Fatal("federation-mesh.json is not deterministic across runs")
	}
	if len(res1.FederationMeshJSON) == 0 {
		t.Fatal("expected non-empty FederationMeshJSON")
	}
	if res1.ManifestSHA256[FederationMeshArtifactName] != sha256Hex(res1.FederationMeshJSON) {
		t.Fatalf("ManifestSHA256 mismatch for %s", FederationMeshArtifactName)
	}

	var mesh FederationMeshSpec
	if err := json.Unmarshal(res1.FederationMeshJSON, &mesh); err != nil {
		t.Fatalf("unmarshal federation-mesh.json: %v", err)
	}
	if mesh.SchemaVersion != MeshSchemaVersion || len(mesh.Nodes) != 3 {
		t.Fatalf("unexpected mesh spec: %+v", mesh)
	}
	wantPool := "http://127.0.0.1:8080,http://127.0.0.1:8081,http://127.0.0.1:8082"
	if mesh.EdgeDecoyPool != wantPool {
		t.Fatalf("edge_decoy_pool=%q, want %q", mesh.EdgeDecoyPool, wantPool)
	}
	// Verify full mesh (each node has 2 peers and zero self-loops) and zero real secret bytes.
	for _, n := range mesh.Nodes {
		if len(n.FedPeers) != 2 {
			t.Fatalf("node %s expected 2 peers, got %v", n.NodeID, n.FedPeers)
		}
		for _, p := range n.FedPeers {
			if p == n.FedIngestURL {
				t.Fatalf("node %s has self-loop peer %q", n.NodeID, p)
			}
		}
	}
	if mesh.SharedKeyManifest.KeyFileMode != "0600" || mesh.SharedKeyManifest.MinKeyBytes != 32 || mesh.SharedKeyManifest.MaxKeyBytes != 128 {
		t.Fatalf("unexpected shared_key_manifest: %+v", mesh.SharedKeyManifest)
	}
	var rawMeshObj map[string]any
	if err := json.Unmarshal(res1.FederationMeshJSON, &rawMeshObj); err != nil {
		t.Fatal(err)
	}
	kmObj := rawMeshObj["shared_key_manifest"].(map[string]any)
	for badKey := range forbiddenManifestSecretKeys {
		if _, exists := kmObj[badKey]; exists {
			t.Fatalf("shared_key_manifest must never emit secret key field %q", badKey)
		}
	}

	// Verify WriteArtifacts atomically emits 5 files and PreflightDir passes all 8 checks.
	makeMeshDir := func(t *testing.T) string {
		t.Helper()
		d := t.TempDir()
		written, err := WriteArtifacts(res1, d)
		if err != nil {
			t.Fatalf("WriteArtifacts: %v", err)
		}
		if len(written) != 5 {
			t.Fatalf("expected 5 written artifacts, got %d: %v", len(written), written)
		}
		return d
	}

	meshDir := makeMeshDir(t)
	rep, err := PreflightDir(meshDir, PreflightOptions{Now: fixedNow})
	if err != nil || !rep.Passed || len(rep.Checks) != 8 {
		t.Fatalf("expected 8-check preflight PASS on multi-node dir, err=%v passed=%v len=%d errors=%v",
			err, rep.Passed, len(rep.Checks), rep.Errors)
	}
	mc := findCheck(rep, "federation_mesh_optional")
	if !mc.Passed || mc.Skipped {
		t.Fatalf("expected federation_mesh_optional Passed=true Skipped=false, got %+v", mc)
	}

	// 2. Single-node mesh emits non-null [] fed_peers, and 16-node mesh succeeds with overlapping decoy base port 8444.
	soloRes, err := Compile(raw, CompileOptions{Nodes: []string{"solo.node_01"}, Now: fixedNow})
	if err != nil {
		t.Fatalf("Compile solo mesh: %v", err)
	}
	if !bytes.Contains(soloRes.FederationMeshJSON, []byte(`"fed_peers": []`)) {
		t.Fatalf("solo mesh fed_peers must serialize as [] not null:\n%s", string(soloRes.FederationMeshJSON))
	}
	sixteen := make([]string, MaxMeshNodes)
	for i := range sixteen {
		sixteen[i] = fmt.Sprintf("node-%02d", i+1)
	}
	res16, err := Compile(raw, CompileOptions{
		UpstreamAddr: "127.0.0.1:8444", // intentionally collides with defaultFedBasePort to verify auto-shift
		Nodes:        sixteen,
		Now:          fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile 16-node mesh on port 8444: %v", err)
	}
	dir16 := t.TempDir()
	if _, err := WriteArtifacts(res16, dir16); err != nil {
		t.Fatal(err)
	}
	if rep16, err := PreflightDir(dir16, PreflightOptions{Now: fixedNow}); err != nil || !rep16.Passed {
		t.Fatalf("16-node mesh preflight failed: err=%v errors=%v", err, rep16.Errors)
	}

	// 3. Compile / ParseMeshNodes rejection cases: duplicates, >16, invalid chars, OpSec terms.
	if _, err := ParseMeshNodes("a,,b"); err == nil {
		t.Fatal("expected error for empty entry in -nodes")
	}
	seventeen := append(append([]string(nil), sixteen...), "node-17")
	badNodeSets := [][]string{
		{"edge-1", "edge-1"},
		seventeen,
		{"Edge-Upper"},
		{"-leading-dash"},
		{"bad/slash"},
		{strings.Repeat("a", 65)},
		{"helios-node"},
		{"hl_sid-node"},
		{"hlia-node"},
		{"ouroboros-1"},
		{"hlk-edge"},
	}
	for i, ns := range badNodeSets {
		if _, err := Compile(raw, CompileOptions{Nodes: ns, Now: fixedNow}); err == nil {
			t.Errorf("badNodeSets[%d] (%v): expected Compile error, got nil", i, ns)
		}
	}

	// Helper to write a mutated federation-mesh.json AND update defense-plan.json digest so Check #8
	// specifically isolates structural mesh validation failures (not only Check #3 SHA mismatch).
	writeMutatedMesh := func(t *testing.T, mutate func(m *FederationMeshSpec)) string {
		t.Helper()
		d := makeMeshDir(t)
		var copySpec FederationMeshSpec
		if err := json.Unmarshal(res1.FederationMeshJSON, &copySpec); err != nil {
			t.Fatal(err)
		}
		mutate(&copySpec)
		mutBytes, err := marshalJSONPretty(copySpec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, FederationMeshArtifactName), mutBytes, 0644); err != nil {
			t.Fatal(err)
		}
		var planObj DefensePlan
		if err := json.Unmarshal(res1.DefensePlanJSON, &planObj); err != nil {
			t.Fatal(err)
		}
		planObj.Artifacts[FederationMeshArtifactName] = sha256Hex(mutBytes)
		planBytes, err := marshalJSONPretty(planObj)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "defense-plan.json"), planBytes, 0644); err != nil {
			t.Fatal(err)
		}
		return d
	}

	// 4. Preflight failure cases for Check #8 federation_mesh_optional.
	// 4a. Self-loop peer.
	selfLoopDir := writeMutatedMesh(t, func(m *FederationMeshSpec) {
		m.Nodes[0].FedPeers = append(m.Nodes[0].FedPeers, m.Nodes[0].FedIngestURL)
	})
	if r, err := PreflightDir(selfLoopDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject self-loop peer, got %+v", r)
	}

	// 4b. Duplicate node ID.
	dupNodeDir := writeMutatedMesh(t, func(m *FederationMeshSpec) {
		m.Nodes[1].NodeID = m.Nodes[0].NodeID
	})
	if r, err := PreflightDir(dupNodeDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject duplicate node_id, got %+v", r)
	}

	// 4c. Duplicate listen port.
	dupPortDir := writeMutatedMesh(t, func(m *FederationMeshSpec) {
		m.Nodes[1].DecoyListen = m.Nodes[0].DecoyListen
	})
	if r, err := PreflightDir(dupPortDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject duplicate listen port, got %+v", r)
	}

	// 4d. Open peer graph (unknown peer URL).
	unknownPeerDir := writeMutatedMesh(t, func(m *FederationMeshSpec) {
		m.Nodes[0].FedPeers = append(m.Nodes[0].FedPeers, "http://127.0.0.1:9999/federation/ingest")
	})
	if r, err := PreflightDir(unknownPeerDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject unknown peer URL, got %+v", r)
	}

	// 4e. Missing peer link (broken full mesh).
	missingPeerDir := writeMutatedMesh(t, func(m *FederationMeshSpec) {
		m.Nodes[0].FedPeers = m.Nodes[0].FedPeers[:1]
	})
	if r, err := PreflightDir(missingPeerDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject incomplete peer mesh, got %+v", r)
	}

	// 4f. Mismatched edge_decoy_pool.
	badPoolDir := writeMutatedMesh(t, func(m *FederationMeshSpec) {
		m.EdgeDecoyPool = "http://127.0.0.1:8080"
	})
	if r, err := PreflightDir(badPoolDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject mismatched edge_decoy_pool, got %+v", r)
	}

	// 4g. Tampered federation-mesh.json (SHA-256 mismatch with defense-plan.json).
	tamperDir := makeMeshDir(t)
	if err := os.WriteFile(filepath.Join(tamperDir, FederationMeshArtifactName), append(res1.FederationMeshJSON, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
	if r, err := PreflightDir(tamperDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed || findCheck(r, "artifact_manifest").Passed {
		t.Fatalf("expected preflight SHA-256 failure on tampered federation-mesh.json, got %+v", r)
	}

	// 4h. Embedded secret field inside shared_key_manifest must fail.
	secretMeshDir := makeMeshDir(t)
	secretMesh := bytes.Replace(res1.FederationMeshJSON, []byte(`"algorithm":`), []byte(`"shared_key": "leaked-raw-secret-0123456789abcdef", "algorithm":`), 1)
	if err := os.WriteFile(filepath.Join(secretMeshDir, FederationMeshArtifactName), secretMesh, 0644); err != nil {
		t.Fatal(err)
	}
	if r, err := PreflightDir(secretMeshDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject embedded secret field, got %+v", r)
	}

	// 4i. Symlinked federation-mesh.json must fail.
	symDir := makeMeshDir(t)
	realMesh := filepath.Join(t.TempDir(), "real-mesh.json")
	_ = os.WriteFile(realMesh, res1.FederationMeshJSON, 0644)
	_ = os.Remove(filepath.Join(symDir, FederationMeshArtifactName))
	if err := os.Symlink(realMesh, filepath.Join(symDir, FederationMeshArtifactName)); err != nil {
		t.Fatal(err)
	}
	if r, err := PreflightDir(symDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to reject symlinked federation-mesh.json, got %+v", r)
	}

	// 4j. Declared in defense-plan.json but missing on disk must fail.
	missingDir := makeMeshDir(t)
	_ = os.Remove(filepath.Join(missingDir, FederationMeshArtifactName))
	if r, err := PreflightDir(missingDir, PreflightOptions{Now: fixedNow}); err != nil || r.Passed || findCheck(r, "federation_mesh_optional").Passed {
		t.Fatalf("expected federation_mesh_optional to fail when declared file is missing, got %+v", r)
	}
}
