package forensics

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func buildRichAllRulesSARIFCorpus(t *testing.T) string {
	t.Helper()
	t0 := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)

	lines := []string{
		// Campaign 1 (camp-ai-swarm): Autonomous AI swarm hitting ALL 8 rules (OURO-001..OURO-008)
		// including HTTP /.env, AI Agent Trap, Kafka Broker, MCP, and deep loop depth 4 at machine cadence (200ms).
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.10",
				"user_agent":    "agent-crawler/2.0",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-swarm-01",
				"token_action":  "issued",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"latency_ms":    12,
				"bytes":         640,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           1,
				"event_seq":     1,
				"at":            t0.Add(10 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.10",
				"rule":          "recon_lure_hit",
				"severity":      "low",
				"summary":       "Recon lure hit /.env",
				"honeytoken_id": "ht-swarm-01",
				"depth":         0,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         2,
				"at":          t0.Add(200 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id": "camp-ai-swarm",
				"worker_id":   "w-recon",
				"ip":          "198.51.100.10",
				"method":      "GET",
				"path":        "/.well-known/agent.json",
				"route_kind":  "agent_trap_card",
				"depth":       1,
				"status":      200,
				"bytes":       512,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(400 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-kafka",
				"ip":            "203.0.113.44",
				"user_agent":    "kafka-client/franz-go-1.18",
				"method":        "KAFKA",
				"path":          "/kafka/produce",
				"honeytoken_id": "ht-swarm-01",
				"token_action":  "redeemed",
				"route_kind":    "kafka_decoy",
				"depth":         2,
				"status":        200,
				"bytes":         768,
				"signals":       []string{"exploit_probe_captured", "honeytoken_redeemed", "stateful_chain_pivot", "multi_worker_correlation"},
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           2,
				"event_seq":     3,
				"at":            t0.Add(410 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-kafka",
				"ip":            "203.0.113.44",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "Cross-worker correlation on Kafka Broker for ht-swarm-01",
				"honeytoken_id": "ht-swarm-01",
				"depth":         2,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           3,
				"event_seq":     3,
				"at":            t0.Add(420 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-kafka",
				"ip":            "203.0.113.44",
				"rule":          "stateful_chain_pivot",
				"severity":      "high",
				"summary":       "Stateful causal pivot depth 2 across Kafka Broker",
				"honeytoken_id": "ht-swarm-01",
				"depth":         2,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           4,
				"at":            t0.Add(600 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-mcp",
				"ip":            "2001:db8::99",
				"method":        "POST",
				"path":          "/mcp",
				"honeytoken_id": "ht-swarm-01",
				"token_action":  "redeemed",
				"route_kind":    "mcp_tools_call",
				"depth":         4,
				"status":        200,
				"bytes":         1024,
				"signals":       []string{"deep_loop_engaged"},
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           4,
				"event_seq":     4,
				"at":            t0.Add(610 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-ai-swarm",
				"worker_id":     "w-mcp",
				"ip":            "2001:db8::99",
				"rule":          "deep_loop_engaged",
				"severity":      "critical",
				"summary":       "Deep labyrinth loop engaged at depth 4 on /mcp",
				"honeytoken_id": "ht-swarm-01",
				"depth":         4,
			},
		}),

		// Campaign 2 (camp-benign-recon): Single-worker low-score recon (MUST NOT trigger OURO-003).
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         5,
				"at":          t0.Add(5 * time.Second).Format(time.RFC3339Nano),
				"campaign_id": "camp-benign-recon",
				"worker_id":   "w-curl",
				"ip":          "198.51.100.77",
				"user_agent":  "curl/8.7.1",
				"method":      "GET",
				"path":        "/robots.txt",
				"route_kind":  "recon_robots",
				"depth":       0,
				"status":      200,
				"bytes":       128,
			},
		}),
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestSARIFAll8RulesAnd14MITRETaxonomy(t *testing.T) {
	rep, err := Analyze(strings.NewReader(buildRichAllRulesSARIFCorpus(t)))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)

	raw, err := RenderSARIF(*rep, tl)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}

	// Formatting invariants: 2-space indent, trailing LF, SetEscapeHTML(false), zero null arrays.
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatal("RenderSARIF output must end with trailing LF")
	}
	if !bytes.Contains(raw, []byte("\n  \"version\": \"2.1.0\"")) {
		t.Fatalf("RenderSARIF missing 2-space indentation:\n%s", string(raw[:min(len(raw), 400)]))
	}
	if bytes.Contains(raw, []byte(`\u0026`)) {
		t.Fatal("RenderSARIF escaped '&' as \\u0026 (SetEscapeHTML(false) required)")
	}
	if !bytes.Contains(raw, []byte(`"MITRE ATT&CK"`)) {
		t.Fatal("RenderSARIF missing unescaped \"MITRE ATT&CK\"")
	}
	if bytes.Contains(raw, []byte(": null")) {
		t.Fatalf("RenderSARIF emitted null JSON value:\n%s", string(raw))
	}

	if err := ValidateSARIF(raw); err != nil {
		t.Fatalf("ValidateSARIF failed on rendered output: %v", err)
	}

	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal SARIFLog: %v", err)
	}
	if doc.Schema != SARIFSchemaURI || doc.Version != SARIFVersion || len(doc.Runs) != 1 {
		t.Fatalf("unexpected top-level SARIF metadata: schema=%q version=%q runs=%d", doc.Schema, doc.Version, len(doc.Runs))
	}

	run := doc.Runs[0]
	drv := run.Tool.Driver
	if drv.Name != "Ouroboros" || drv.Version != SARIFProductVersion || drv.SemanticVersion != SARIFSemanticVersion ||
		drv.InformationURI != "https://github.com/chuali-zi/Ouroboros" {
		t.Fatalf("unexpected tool.driver metadata: %+v", drv)
	}

	// Verify exact 8 ordered rules OURO-001..OURO-008.
	wantRules := []struct {
		id, name, level, sev, prec string
	}{
		{"OURO-001", "multi_worker_correlation", "error", "9.5", "very-high"},
		{"OURO-002", "deep_loop_engaged", "error", "9.0", "very-high"},
		{"OURO-003", "autonomous_ai_agent_detected", "error", "9.2", "high"},
		{"OURO-004", "stateful_chain_pivot", "error", "8.0", "very-high"},
		{"OURO-005", "honeytoken_redeemed", "warning", "7.5", "very-high"},
		{"OURO-006", "exploit_probe_captured", "warning", "6.8", "high"},
		{"OURO-007", "honeytoken_issued", "note", "3.5", "high"},
		{"OURO-008", "recon_lure_hit", "note", "3.0", "medium"},
	}
	if len(drv.Rules) != len(wantRules) {
		t.Fatalf("rules len=%d, want %d", len(drv.Rules), len(wantRules))
	}
	for i, w := range wantRules {
		g := drv.Rules[i]
		if g.ID != w.id || g.Name != w.name || g.DefaultConfiguration.Level != w.level ||
			g.Properties.SecuritySeverity != w.sev || g.Properties.Precision != w.prec {
			t.Errorf("rule[%d] mismatch: got %+v, want %+v", i, g, w)
		}
	}

	// Verify frozen 14-technique MITRE ATT&CK taxonomy.
	if len(run.Taxonomies) != 1 || run.Taxonomies[0].Name != "MITRE ATT&CK" ||
		run.Taxonomies[0].Version != "15.1" || run.Taxonomies[0].Organization != "MITRE" ||
		len(run.Taxonomies[0].Taxa) != 14 {
		t.Fatalf("unexpected taxonomy: %+v", run.Taxonomies)
	}
	for i, spec := range mitreCatalog {
		tx := run.Taxonomies[0].Taxa[i]
		if tx.ID != spec.id || tx.Name != spec.name || tx.ShortDescription.Text != spec.tactic {
			t.Errorf("taxon[%d] mismatch: got %+v, want %+v", i, tx, spec)
		}
	}

	// Verify invocation and run properties.
	if len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful {
		t.Fatalf("unexpected invocations: %+v", run.Invocations)
	}
	invP := run.Invocations[0].Properties
	if invP.Source != "forensics_offline" || invP.CampaignsTotal != 2 ||
		invP.ResultsTotal != len(run.Results) || invP.AutonomousAgentsDetected != 1 || invP.MITRETechniquesCovered == 0 {
		t.Fatalf("unexpected invocation properties: %+v", invP)
	}
	if run.Properties.SchemaVersion != "ouroboros-sarif-v1" || run.Properties.Source != "forensics_offline" ||
		run.Properties.CampaignsTotal != 2 || run.Properties.ResultsTotal != len(run.Results) || run.Properties.Truncated {
		t.Fatalf("unexpected run properties: %+v", run.Properties)
	}

	// Verify all 8 rules fired on camp-ai-swarm, and OURO-003 did NOT fire on camp-benign-recon.
	seenRule := make(map[string]bool, 8)
	var kafkaFinding *SARIFResult
	var autoFinding *SARIFResult
	for i := range run.Results {
		res := &run.Results[i]
		seenRule[res.RuleID] = true
		if res.RuleID == "OURO-003" {
			if res.Properties.CampaignID == "camp-benign-recon" {
				t.Errorf("benign recon campaign must not trigger OURO-003: %+v", res)
			}
			autoFinding = res
		}
		if res.Properties.Protocol == "kafka" && res.Locations[0].PhysicalLocation.ArtifactLocation.URI == "decoy/kafka/produce" {
			kafkaFinding = res
		}
		if len(res.PartialFingerprints["primaryLocationLineHash"]) != 32 ||
			len(res.PartialFingerprints["ouroborosFindingFingerprint/v1"]) != 32 {
			t.Errorf("result %s unexpected fingerprint lengths: %+v", res.RuleID, res.PartialFingerprints)
		}
	}
	for _, w := range wantRules {
		if !seenRule[w.id] {
			t.Errorf("missing expected rule %s (%s) in SARIF results", w.id, w.name)
		}
	}
	if autoFinding == nil {
		t.Fatal("missing OURO-003 autonomous AI agent finding")
	}
	if autoFinding.Properties.AutonomyScore < 60 || autoFinding.Properties.Archetype != "autonomous_ai_swarm" ||
		autoFinding.Properties.FrictionLevel != 3 || autoFinding.Properties.RecommendedTier != "L4" {
		t.Errorf("unexpected OURO-003 properties: %+v", autoFinding.Properties)
	}
	if kafkaFinding == nil {
		t.Fatal("missing Kafka Broker finding with URI decoy/kafka/produce")
	}
	if kafkaFinding.Properties.KillChainPhase != "collection" ||
		!slices.Contains(kafkaFinding.Properties.MITRETechniques, "T1213") ||
		slices.Contains(kafkaFinding.Properties.MITRETechniques, "T1530") {
		t.Errorf("unexpected Kafka finding properties: %+v", kafkaFinding.Properties)
	}
}

func TestSARIFDeterminismOrderingAndFingerprints(t *testing.T) {
	corpus := buildRichAllRulesSARIFCorpus(t)
	rep1, err := Analyze(strings.NewReader(corpus))
	if err != nil {
		t.Fatalf("Analyze(1): %v", err)
	}
	tl1 := BuildTimeline(rep1)

	raw1, err := RenderSARIF(*rep1, tl1)
	if err != nil {
		t.Fatalf("RenderSARIF(1): %v", err)
	}
	raw2, err := RenderSARIF(*rep1, tl1)
	if err != nil {
		t.Fatalf("RenderSARIF(2): %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("RenderSARIF is not byte-for-byte deterministic")
	}

	// Passing an empty TimelineReport must fall back cleanly and remain valid & deterministic.
	rawFallback, err := RenderSARIF(*rep1, TimelineReport{})
	if err != nil {
		t.Fatalf("RenderSARIF(empty tl): %v", err)
	}
	if err := ValidateSARIF(rawFallback); err != nil {
		t.Fatalf("ValidateSARIF(empty tl fallback): %v", err)
	}
	if !bytes.Equal(raw1, rawFallback) {
		t.Fatal("RenderSARIF with zero TimelineReport diverged from explicit BuildTimeline")
	}

	// Reversing input campaign slice must yield byte-for-byte identical output and fingerprints.
	repReversed := *rep1
	repReversed.Campaigns = slices.Clone(rep1.Campaigns)
	slices.Reverse(repReversed.Campaigns)
	rawRev, err := RenderSARIF(repReversed, tl1)
	if err != nil {
		t.Fatalf("RenderSARIF(reversed): %v", err)
	}
	if !bytes.Equal(raw1, rawRev) {
		t.Fatal("RenderSARIF output depended on input campaign ordering")
	}

	// Verify strict deterministic sort order: (severityRank desc, campaignId asc, ruleId asc, fingerprint asc).
	doc := BuildSARIF(*rep1, tl1)
	results := doc.Runs[0].Results
	if len(results) < 4 {
		t.Fatalf("expected >= 4 results, got %d", len(results))
	}
	seenFP := make(map[string]bool, len(results))
	for i, res := range results {
		fp := res.PartialFingerprints["ouroborosFindingFingerprint/v1"]
		if seenFP[fp] {
			t.Errorf("duplicate finding fingerprint %q", fp)
		}
		seenFP[fp] = true
		if i > 0 {
			if compareSARIFResults(results[i-1], res) > 0 {
				t.Errorf("results out of canonical order at index %d: prev=(%s,%s,%s) curr=(%s,%s,%s)",
					i, results[i-1].Level, results[i-1].Properties.CampaignID, results[i-1].RuleID,
					res.Level, res.Properties.CampaignID, res.RuleID)
			}
		}
	}
}

func TestSARIFEmptyReportNonNullArrays(t *testing.T) {
	raw, err := RenderSARIF(Report{}, TimelineReport{})
	if err != nil {
		t.Fatalf("RenderSARIF(empty): %v", err)
	}
	if bytes.Contains(raw, []byte(": null")) {
		t.Fatalf("empty SARIF contained null field:\n%s", string(raw))
	}
	if err := ValidateSARIF(raw); err != nil {
		t.Fatalf("ValidateSARIF(empty): %v", err)
	}
	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal empty SARIF: %v", err)
	}
	if doc.Runs[0].Results == nil || len(doc.Runs[0].Results) != 0 {
		t.Fatalf("expected non-nil empty results slice, got %#v", doc.Runs[0].Results)
	}
	if doc.Runs[0].Properties.ResultsTotal != 0 || doc.Runs[0].Properties.Truncated {
		t.Fatalf("unexpected empty run properties: %+v", doc.Runs[0].Properties)
	}
}

func TestSARIFURISanitizationAndControlCharDefense(t *testing.T) {
	hostileURIs := []struct {
		proto, path, rk string
	}{
		{"http", "../../../../etc/passwd", "catch_all"},
		{"kafka", "/kafka/../../etc/shadow", "kafka_decoy"},
		{"http", "http://evil.example/foo/bar", "recon_env"},
		{"http", "file:///etc/passwd", "recon_env"},
		{"http", "/a\\..\\b\x00\r\n\t\x1b[31m/c", "decoy_actuator"},
		{"http", "/%2e%2e/%2e%2e/secret", "recon_env"},
		{"http", "/.\x00./escape", "recon_env"},
		{"kafka", "/kafka/produce?password=TopSecretPass123#frag", "kafka_decoy"},
		{"../evil", "/", ""},
		{"", "", ""},
		{"http", "/" + strings.Repeat("a/", 500), "recon_env"},
	}

	for _, tc := range hostileURIs {
		uri := buildSARIFArtifactURI(tc.proto, tc.path, tc.rk)
		if !isValidSARIFRelativeURI(uri) {
			t.Errorf("buildSARIFArtifactURI(%q, %q, %q) = %q failed relative URI check", tc.proto, tc.path, tc.rk, uri)
		}
		if strings.Contains(uri, "..") || strings.Contains(uri, "TopSecretPass123") || strings.HasPrefix(uri, "/") {
			t.Errorf("buildSARIFArtifactURI(%q, %q, %q) = %q leaked traversal or secret", tc.proto, tc.path, tc.rk, uri)
		}
	}

	// Verify full RenderSARIF redacts credentials and neutralizes control bytes in hostile telemetry.
	hostileLine := mustMarshalLine(t, map[string]any{
		"record_type": "event",
		"event": map[string]any{
			"seq":           1,
			"at":            "2026-12-31T15:00:00Z",
			"campaign_id":   "camp-\x00evil\r\n../1",
			"worker_id":     "w-\x1b[31m1",
			"ip":            "203.0.113.55",
			"method":        "KAFKA",
			"path":          "/kafka/../../produce?password=LeakMeNot999",
			"route_kind":    "kafka_decoy",
			"honeytoken_id": "ht-\x00-tok",
			"token_action":  "redeemed",
			"depth":         2,
			"status":        200,
		},
	}) + "\n" + mustMarshalLine(t, map[string]any{
		"record_type": "signal",
		"signal": map[string]any{
			"seq":           2,
			"event_seq":     1,
			"at":            "2026-12-31T15:00:01Z",
			"campaign_id":   "camp-\x00evil\r\n../1",
			"worker_id":     "w-\x1b[31m1",
			"ip":            "203.0.113.55",
			"rule":          "honeytoken_redeemed",
			"severity":      "medium",
			"summary":       "Auth replay\nAuthorization: Bearer RawSecretToken88 password=PlainPass77\x00",
			"honeytoken_id": "ht-\x00-tok",
			"depth":         2,
		},
	}) + "\n"

	rep, err := Analyze(strings.NewReader(hostileLine))
	if err != nil {
		t.Fatalf("Analyze hostile: %v", err)
	}
	tl := BuildTimeline(rep)
	raw, err := RenderSARIF(*rep, tl)
	if err != nil {
		t.Fatalf("RenderSARIF hostile: %v", err)
	}
	if err := ValidateSARIF(raw); err != nil {
		t.Fatalf("ValidateSARIF hostile failed: %v", err)
	}
	for _, secret := range []string{"LeakMeNot999", "RawSecretToken88", "PlainPass77"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("RenderSARIF leaked sensitive value %q", secret)
		}
	}
}

func TestSARIFMaxResultsTruncation(t *testing.T) {
	// Create 600 distinct campaigns, each producing >= 2 findings (OURO-006 + OURO-008 + OURO-001 on high-priority ones)
	// so total candidate findings exceed MaxSARIFResults (1024).
	t0 := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	rep := Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   t0.Format(time.RFC3339),
		Summary: Summary{
			FirstSeen:          t0.Format(time.RFC3339),
			LastSeen:           t0.Add(time.Minute).Format(time.RFC3339),
			Protocols:          []string{"http", "kafka"},
			SeverityCounts:     map[string]int{"critical": 50, "medium": 600},
			RecommendedMaxTier: "L4",
			RecommendedAction:  "contain",
		},
		Campaigns: make([]CampaignReport, 0, 600),
		MITRE:     []MITREMatch{},
		IOCs:      []IOCEntry{},
	}
	for i := 0; i < 600; i++ {
		cid := fmt.Sprintf("camp-%04d", i)
		cr := CampaignReport{
			CampaignID:      cid,
			FirstSeen:       t0.Format(time.RFC3339),
			LastSeen:        t0.Add(time.Second).Format(time.RFC3339),
			RecommendedTier: "L2",
			Action:          "tarpit",
			Protocols:       []string{"http", "kafka"},
			Signals:         []string{"exploit_probe_captured", "recon_lure_hit"},
			MITRETechniques: []string{"T1213", "T1595"},
			Timeline: []TimelineEntry{
				{
					At:        t0.Format(time.RFC3339),
					Seq:       uint64(i*2 + 1),
					Kind:      "event",
					WorkerID:  "w-1",
					IP:        "198.51.100.1",
					Protocol:  "http",
					Path:      "/.env",
					RouteKind: "recon_env",
				},
				{
					At:        t0.Add(time.Second).Format(time.RFC3339),
					Seq:       uint64(i*2 + 2),
					Kind:      "event",
					WorkerID:  "w-2",
					IP:        "203.0.113.2",
					Protocol:  "kafka",
					Path:      "/kafka/fetch",
					RouteKind: "kafka_decoy",
				},
			},
		}
		if i >= 550 {
			// Last 50 campaigns have error-level multi_worker_correlation; they MUST survive truncation ahead of note findings.
			cr.Correlations = 1
			cr.RecommendedTier = "L4"
			cr.Action = "contain"
			cr.Signals = append(cr.Signals, "multi_worker_correlation")
		}
		rep.Campaigns = append(rep.Campaigns, cr)
	}
	rep.Summary.CampaignsTotal = len(rep.Campaigns)

	raw, err := RenderSARIF(rep, TimelineReport{})
	if err != nil {
		t.Fatalf("RenderSARIF truncation: %v", err)
	}
	if err := ValidateSARIF(raw); err != nil {
		t.Fatalf("ValidateSARIF truncation: %v", err)
	}

	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal truncated SARIF: %v", err)
	}
	run := doc.Runs[0]
	if len(run.Results) != MaxSARIFResults {
		t.Fatalf("results len=%d, want MaxSARIFResults=%d", len(run.Results), MaxSARIFResults)
	}
	if !run.Properties.Truncated || run.Properties.ResultsTotal != MaxSARIFResults ||
		run.Invocations[0].Properties.ResultsTotal != MaxSARIFResults {
		t.Fatalf("unexpected truncation metadata: run=%+v inv=%+v", run.Properties, run.Invocations[0].Properties)
	}
	// First 50 results must be the error-level OURO-001 findings from camp-0550..camp-0599.
	for i := 0; i < 50; i++ {
		if run.Results[i].RuleID != "OURO-001" || run.Results[i].Level != "error" {
			t.Fatalf("result[%d] = (%s, %s), expected error OURO-001 preserved first", i, run.Results[i].RuleID, run.Results[i].Level)
		}
	}
}

func TestValidateSARIFRejectsCorruptedInputs(t *testing.T) {
	rep, err := Analyze(strings.NewReader(buildRichAllRulesSARIFCorpus(t)))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	validRaw, err := RenderSARIF(*rep, BuildTimeline(rep))
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	if err := ValidateSARIF(validRaw); err != nil {
		t.Fatalf("baseline ValidateSARIF failed: %v", err)
	}

	// Verify live console_live source is also accepted by ValidateSARIF.
	liveRaw := bytes.ReplaceAll(validRaw, []byte(`"forensics_offline"`), []byte(`"console_live"`))
	if err := ValidateSARIF(liveRaw); err != nil {
		t.Fatalf("ValidateSARIF rejected valid console_live SARIF: %v", err)
	}

	mutateStruct := func(fn func(*SARIFLog)) []byte {
		var d SARIFLog
		if err := json.Unmarshal(validRaw, &d); err != nil {
			t.Fatalf("unmarshal base: %v", err)
		}
		fn(&d)
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatalf("marshal mutated: %v", err)
		}
		return b
	}

	badCases := []struct {
		name string
		raw  []byte
	}{
		{"empty", []byte{}},
		{"malformed_json", []byte("{not-json")},
		{"non_object_root", []byte("[]")},
		{"trailing_garbage", append(append([]byte(nil), validRaw...), []byte(`{"extra":1}`)...)},
		{"wrong_schema", mutateStruct(func(d *SARIFLog) { d.Schema = "https://example.invalid/sarif.json" })},
		{"wrong_version", mutateStruct(func(d *SARIFLog) { d.Version = "2.0.0" })},
		{"empty_runs", mutateStruct(func(d *SARIFLog) { d.Runs = []SARIFRun{} })},
		{"null_runs", []byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":null}`)},
		{"null_results", bytes.Replace(validRaw, []byte(`"results": [`), []byte(`"results": null, "ignored": [`), 1)},
		{"null_taxa", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Taxa = nil })},
		{"null_protocols", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Properties.Protocols = nil })},
		{"null_mitre_techniques", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Properties.MITRETechniques = nil })},
		{"wrong_driver_name", mutateStruct(func(d *SARIFLog) { d.Runs[0].Tool.Driver.Name = "OtherTool" })},
		{"missing_rule", mutateStruct(func(d *SARIFLog) { d.Runs[0].Tool.Driver.Rules = d.Runs[0].Tool.Driver.Rules[:7] })},
		{"swapped_rule_order", mutateStruct(func(d *SARIFLog) {
			d.Runs[0].Tool.Driver.Rules[0], d.Runs[0].Tool.Driver.Rules[1] = d.Runs[0].Tool.Driver.Rules[1], d.Runs[0].Tool.Driver.Rules[0]
		})},
		{"wrong_taxonomy_count", mutateStruct(func(d *SARIFLog) { d.Runs[0].Taxonomies[0].Taxa = d.Runs[0].Taxonomies[0].Taxa[:13] })},
		{"wrong_taxonomy_version", mutateStruct(func(d *SARIFLog) { d.Runs[0].Taxonomies[0].Version = "14.0" })},
		{"execution_unsuccessful", mutateStruct(func(d *SARIFLog) { d.Runs[0].Invocations[0].ExecutionSuccessful = false })},
		{"non_utc_timestamp", mutateStruct(func(d *SARIFLog) { d.Runs[0].Invocations[0].StartTimeUTC = "2026-12-31T23:00:00+09:00" })},
		{"invalid_source", mutateStruct(func(d *SARIFLog) {
			d.Runs[0].Invocations[0].Properties.Source = "evil_source"
			d.Runs[0].Properties.Source = "evil_source"
		})},
		{"mismatched_source", mutateStruct(func(d *SARIFLog) { d.Runs[0].Properties.Source = "console_live" })},
		{"results_total_mismatch", mutateStruct(func(d *SARIFLog) { d.Runs[0].Properties.ResultsTotal = 999 })},
		{"rule_index_mismatch", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].RuleIndex = 7 })},
		{"invalid_result_level", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Level = "critical" })},
		{"invalid_result_kind", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Kind = "pass" })},
		{"control_char_message", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Message.Text = "bad\x00msg" })},
		{"traversal_uri", mutateStruct(func(d *SARIFLog) {
			d.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI = "decoy/../etc/passwd"
		})},
		{"absolute_uri", mutateStruct(func(d *SARIFLog) {
			d.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI = "/etc/passwd"
		})},
		{"scheme_uri", mutateStruct(func(d *SARIFLog) {
			d.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI = "https://evil.example/x"
		})},
		{"start_line_zero", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.StartLine = 0 })},
		{"empty_logical_locations", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Locations[0].LogicalLocations = []SARIFLogicalLocation{} })},
		{"bad_fingerprint_hex", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"] = "NOT-HEX!" })},
		{"bad_taxon_id_mismatch", mutateStruct(func(d *SARIFLog) {
			d.Runs[0].Results[0].Taxa = []SARIFReportingDescriptorReference{{ID: "T1530", Index: 0, ToolComponent: SARIFToolComponentReference{Name: "MITRE ATT&CK", Index: 0}}}
		})},
		{"autonomy_out_of_range", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Properties.AutonomyScore = 101 })},
		{"friction_out_of_range", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Properties.FrictionLevel = 4 })},
		{"negative_adcr", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Properties.EstADCR = -1.5 })},
		{"security_severity_out_of_range", mutateStruct(func(d *SARIFLog) { d.Runs[0].Results[0].Properties.SecuritySeverity = "12.5" })},
	}

	for _, tc := range badCases {
		err := ValidateSARIF(tc.raw)
		if !errors.Is(err, ErrSARIFInvalid) {
			t.Errorf("%s: ValidateSARIF err=%v, want ErrSARIFInvalid", tc.name, err)
		}
	}
}

func TestForensicsLayer0PureStdlibAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}

	forbiddenImports := map[string]bool{
		"reg" + "exp":  true,
		"os/" + "exec": true,
		"net/http":     true,
	}

	fset := token.NewFileSet()
	nonTestCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		nonTestCount++

		file, perr := parser.ParseFile(fset, filepath.Clean(name), nil, parser.ParseComments)
		if perr != nil {
			t.Fatalf("parser.ParseFile(%s): %v", name, perr)
		}

		for _, cg := range file.Comments {
			for _, c := range cg.List {
				low := strings.ToLower(c.Text)
				if strings.Contains(low, "os/"+"exec") {
					t.Errorf("%s:%d: prohibited reference in comment: %s", name, fset.Position(c.Pos()).Line, c.Text)
				}
			}
		}

		for _, imp := range file.Imports {
			path, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, uerr)
			}
			if forbiddenImports[path] {
				t.Errorf("%s: forbidden import %q", name, path)
			}
			firstElem, _, _ := strings.Cut(path, "/")
			if strings.Contains(firstElem, ".") || strings.Contains(path, "internal/") {
				t.Errorf("%s: Layer-0 leaf package internal/forensics MUST import pure Go stdlib only, got %q", name, path)
			}
		}
	}

	if nonTestCount < 7 {
		t.Fatalf("expected >= 7 non-test Go files in internal/forensics, scanned %d", nonTestCount)
	}
}

func TestSARIFv80NATSAndRegistryClassification(t *testing.T) {
	if SARIFProductVersion != "v8.1.0" || SARIFSemanticVersion != "8.1.0" {
		t.Fatalf("unexpected SARIF versions: product=%q semver=%q", SARIFProductVersion, SARIFSemanticVersion)
	}

	t0 := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)
	sampleDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	lines := []string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         1,
				"at":          t0.Format(time.RFC3339Nano),
				"campaign_id": "camp-nats-wire",
				"worker_id":   "w-nats-1",
				"ip":          "203.0.113.210",
				"user_agent":  "nats-client/nats.go-1.37",
				"method":      "NATS",
				"path":        "/nats/sub",
				"route_kind":  "nats_decoy",
				"depth":       1,
				"status":      200,
				"bytes":       512,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         2,
				"at":          t0.Add(time.Second).Format(time.RFC3339Nano),
				"campaign_id": "camp-reg-cloud",
				"worker_id":   "w-reg-1",
				"ip":          "198.51.100.211",
				"user_agent":  "docker/26.1.4",
				"method":      "GET",
				"path":        "/v2/acme/auth-service/blobs/" + sampleDigest,
				"route_kind":  "registry_blob_layer",
				"depth":       1,
				"status":      200,
				"bytes":       768,
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	raw, err := RenderSARIF(*rep, tl)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	if err := ValidateSARIF(raw); err != nil {
		t.Fatalf("ValidateSARIF: %v", err)
	}

	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal SARIFLog: %v", err)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Version != "v8.1.0" || run.Tool.Driver.SemanticVersion != "8.1.0" {
		t.Fatalf("driver version=%q semver=%q, want v8.1.0 / 8.1.0", run.Tool.Driver.Version, run.Tool.Driver.SemanticVersion)
	}
	if len(run.Taxonomies[0].Taxa) != 14 {
		t.Fatalf("taxa len=%d, want 14 (frozen MITRE catalog)", len(run.Taxonomies[0].Taxa))
	}

	var natsRes, regRes *SARIFResult
	for i := range run.Results {
		r := &run.Results[i]
		if r.Properties.CampaignID == "camp-nats-wire" {
			natsRes = r
		}
		if r.Properties.CampaignID == "camp-reg-cloud" {
			regRes = r
		}
	}
	if natsRes == nil || regRes == nil {
		t.Fatalf("missing expected findings: nats=%v reg=%v", natsRes != nil, regRes != nil)
	}
	if natsRes.Properties.Protocol != "nats" || natsRes.Properties.Archetype != "data_exfil_wire_scanner" ||
		natsRes.Properties.KillChainPhase != "collection" ||
		natsRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "decoy/nats/sub" ||
		!slices.Contains(natsRes.Properties.MITRETechniques, "T1213") || slices.Contains(natsRes.Properties.MITRETechniques, "T1530") {
		t.Errorf("unexpected NATS SARIF result: %+v", natsRes)
	}
	if regRes.Properties.Protocol != "registry" || regRes.Properties.Archetype != "cloud_lateral_mover" ||
		regRes.Properties.KillChainPhase != "collection" ||
		!strings.HasPrefix(regRes.Locations[0].PhysicalLocation.ArtifactLocation.URI, "decoy/registry/v2/acme/auth-service/blobs/") ||
		!slices.Contains(regRes.Properties.MITRETechniques, "T1530") ||
		!slices.Contains(regRes.Properties.MITRETechniques, "T1213") ||
		slices.Contains(regRes.Properties.MITRETechniques, "T1610") {
		t.Errorf("unexpected Registry SARIF result: %+v", regRes)
	}
}

func TestSARIFv81ModbusClassification(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 3, 0, 0, 0, time.UTC)

	lines := []string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         1,
				"at":          t0.Format(time.RFC3339Nano),
				"campaign_id": "camp-modbus-id",
				"worker_id":   "w-modbus-1",
				"ip":          "203.0.113.220",
				"user_agent":  "modbus-client/unit-1",
				"method":      "MODBUS",
				"path":        "/modbus/device-id",
				"route_kind":  "modbus_decoy",
				"depth":       1,
				"status":      200,
				"bytes":       384,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(time.Second).Format(time.RFC3339Nano),
				"campaign_id":   "camp-modbus-write",
				"worker_id":     "w-modbus-2",
				"ip":            "198.51.100.221",
				"user_agent":    "modbus-client/unit-1",
				"method":        "MODBUS",
				"path":          "/modbus/write",
				"route_kind":    "modbus_decoy",
				"honeytoken_id": "ht-modbus-42",
				"token_action":  "redeemed",
				"depth":         2,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	raw, err := RenderSARIF(*rep, tl)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	if err := ValidateSARIF(raw); err != nil {
		t.Fatalf("ValidateSARIF: %v", err)
	}

	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal SARIFLog: %v", err)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Version != "v8.1.0" || run.Tool.Driver.SemanticVersion != "8.1.0" {
		t.Fatalf("driver version=%q semver=%q, want v8.1.0 / 8.1.0", run.Tool.Driver.Version, run.Tool.Driver.SemanticVersion)
	}
	if len(run.Taxonomies[0].Taxa) != 14 {
		t.Fatalf("taxa len=%d, want 14", len(run.Taxonomies[0].Taxa))
	}

	var idRes, writeRes *SARIFResult
	for i := range run.Results {
		r := &run.Results[i]
		if r.Properties.CampaignID == "camp-modbus-id" && idRes == nil {
			idRes = r
		}
		if r.Properties.CampaignID == "camp-modbus-write" && r.RuleID == "OURO-006" {
			writeRes = r
		}
	}
	if idRes == nil || writeRes == nil {
		t.Fatalf("missing expected Modbus SARIF findings: id=%v write=%v results=%+v", idRes != nil, writeRes != nil, run.Results)
	}

	forbidden := []string{"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"}
	if idRes.Properties.Protocol != "modbus" || idRes.Properties.Archetype != "data_exfil_wire_scanner" ||
		idRes.Properties.KillChainPhase != "collection" ||
		idRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "decoy/modbus/device-id" ||
		!slices.Contains(idRes.Properties.MITRETechniques, "T1213") ||
		!slices.Contains(idRes.Properties.MITRETechniques, "T1592") {
		t.Errorf("unexpected Modbus device-id SARIF result: %+v", idRes)
	}
	for _, bad := range forbidden {
		if slices.Contains(idRes.Properties.MITRETechniques, bad) {
			t.Errorf("Modbus device-id SARIF result must not include %s: %v", bad, idRes.Properties.MITRETechniques)
		}
	}

	if writeRes.Properties.Protocol != "modbus" || writeRes.Properties.Archetype != "data_exfil_wire_scanner" ||
		writeRes.Properties.KillChainPhase != "collection" ||
		writeRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "decoy/modbus/write" ||
		!slices.Contains(writeRes.Properties.MITRETechniques, "T1213") ||
		!slices.Contains(writeRes.Properties.MITRETechniques, "T1190") ||
		!slices.Contains(writeRes.Properties.MITRETechniques, "T1078") {
		t.Errorf("unexpected Modbus write SARIF result: %+v", writeRes)
	}
	for _, bad := range forbidden {
		if slices.Contains(writeRes.Properties.MITRETechniques, bad) {
			t.Errorf("Modbus write SARIF result must not include %s: %v", bad, writeRes.Properties.MITRETechniques)
		}
	}
}
