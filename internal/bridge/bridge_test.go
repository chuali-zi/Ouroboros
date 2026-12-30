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
				Steps: []string{"GET https://app.example.test/search?q=<script>alert(1)</script> -> reflected verbatim"},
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
				Steps: []string{"GET https://app.example.test/shop/?rating_filter[]=1 -> 500"},
				POCVerified: true, EvidenceCount: 2,
			},
			// TG-05: completely unverified claim -> quarantine
			{
				ID: "TG05-UNVER", Severity: "high", Confidence: "tentative", VulnType: "sqli",
				AssetID: "A1", Location: "https://app.example.test/api/v1/query",
				Steps: []string{"GET https://app.example.test/api/v1/query?k=1"},
				POCVerified: false, EvidenceCount: 0,
			},
			// TG-05: self-certified (pocVerified=true, confirmed, but evidence=0 and no reviewer) -> downgrade to shadow_divert
			{
				ID: "TG05-SELFCERT", Severity: "high", Confidence: "confirmed", VulnType: "sqli",
				CWE: []string{"CWE-89"}, AssetID: "A1", Location: "https://app.example.test/api/v1/search",
				Steps: []string{"GET https://app.example.test/api/v1/search?q=1'"},
				POCVerified: true, EvidenceCount: 0,
			},
			// TG-06: weak JWT crypto -> code_fix_mandatory
			{
				ID: "TG06-CRYPTO", Severity: "critical", Confidence: "confirmed", VulnType: "weak_jwt",
				CWE: []string{"CWE-347"}, AssetID: "A1", Location: "https://app.example.test/auth/verify",
				Steps: []string{"POST https://app.example.test/auth/verify accepts alg:none"},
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
