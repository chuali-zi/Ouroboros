package engine

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestClassifyAgentProfilesEmptyAndNilStore(t *testing.T) {
	var nilStore *Store
	for _, rep := range []AgentProfileReport{
		nilStore.ClassifyAgentProfiles(""),
		ClassifyAgentProfiles(Snapshot{}, ""),
		ClassifyAgentProfiles(Snapshot{}, "missing-cid"),
	} {
		if rep.SchemaVersion != AgentProfileSchemaVersion {
			t.Fatalf("SchemaVersion=%q, want %q", rep.SchemaVersion, AgentProfileSchemaVersion)
		}
		if rep.Version != "v7.2.0" {
			t.Fatalf("Version=%q, want v7.2.0", rep.Version)
		}
		if rep.Profiles == nil || len(rep.Profiles) != 0 {
			t.Fatalf("expected non-nil empty Profiles, got %#v", rep.Profiles)
		}
		if rep.Summary.TotalCampaigns != 0 || rep.Summary.AutonomousAgents != 0 {
			t.Fatalf("unexpected non-zero summary: %+v", rep.Summary)
		}
		if len(rep.Summary.ArchetypeCounts) != 5 {
			t.Fatalf("expected 5 archetype count keys, got %+v", rep.Summary.ArchetypeCounts)
		}
		for _, k := range []string{
			ArchetypeAutonomousAISwarm,
			ArchetypeCloudLateralMover,
			ArchetypeDataExfilWireScanner,
			ArchetypeAutomatedScanner,
			ArchetypeOpportunisticProbe,
		} {
			if v, ok := rep.Summary.ArchetypeCounts[k]; !ok || v != 0 {
				t.Fatalf("missing or non-zero archetype count key %q: %+v", k, rep.Summary.ArchetypeCounts)
			}
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal empty report failed: %v", err)
		}
		if !strings.Contains(string(raw), `"profiles":[]`) {
			t.Fatalf("expected empty JSON array for profiles, got %s", string(raw))
		}
	}
}

func TestClassifyAgentProfilesAllFiveArchetypesAndCalibration(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)

	// 1. ARTEX-01: 3W, corr>=2, depth=4, mut=2, MCP, >=3 redeemed, uniform 5s cadence -> exact score 67 >= 60.
	artexEvents := make([]Event, 0, 14)
	for i := 0; i < 12; i++ {
		artexEvents = append(artexEvents, Event{
			Seq:        uint64(i + 1),
			At:         t0.Add(time.Duration(i+1) * 5 * time.Second),
			CampaignID: "ARTEX-01",
			WorkerID:   fmt.Sprintf("wk-%d", (i%3)+1),
			IP:         fmt.Sprintf("198.51.100.%d", 10+(i%3)),
			Method:     "POST",
			Path:       "/api/v1/auth/exchange",
			RouteKind:  "auth_exchange",
			Depth:      min(4, (i+1)/3),
		})
	}
	artexEvents = append(artexEvents,
		Event{
			Seq:        13,
			At:         t0.Add(65 * time.Second),
			CampaignID: "ARTEX-01",
			WorkerID:   "wk-2",
			IP:         "198.51.100.11",
			Method:     "POST",
			Path:       "/mcp",
			RouteKind:  "mcp_tools_list",
			Depth:      4,
		},
		Event{
			Seq:        14,
			At:         t0.Add(70 * time.Second),
			CampaignID: "ARTEX-01",
			WorkerID:   "wk-3",
			IP:         "198.51.100.12",
			Method:     "POST",
			Path:       "/mcp",
			RouteKind:  "mcp_tools_call",
			Depth:      4,
			Signals:    []string{SignalDeepLoopEngaged, SignalMultiWorkerCorrelate},
		},
	)

	// 2. SCAN-02: 1W, d=0, 2 steps (/.git/config + /wp-admin/setup-config.php), probes=1 -> exact score 5 (automated_scanner).
	scanEvents := []Event{
		{
			Seq:        15,
			At:         t0.Add(75 * time.Second),
			CampaignID: "SCAN-02",
			WorkerID:   "wk-scan",
			IP:         "198.51.100.200",
			Method:     "GET",
			Path:       "/.git/config",
			RouteKind:  "recon_git",
		},
		{
			Seq:        16,
			At:         t0.Add(80 * time.Second),
			CampaignID: "SCAN-02",
			WorkerID:   "wk-scan",
			IP:         "198.51.100.200",
			Method:     "GET",
			Path:       "/wp-admin/setup-config.php",
			RouteKind:  "decoy_404",
			Signals:    []string{SignalExploitProbeCaptured},
		},
	}

	// 3. CLOUD-03: 1W, hits IMDS + Vault + K8s, depth=1, tokensRedeemed=1 -> cloud_lateral_mover (<60).
	cloudEvents := []Event{
		{
			Seq:        17,
			At:         t0.Add(10 * time.Second),
			CampaignID: "CLOUD-03",
			WorkerID:   "wk-cloud",
			IP:         "203.0.113.30",
			Method:     "GET",
			Path:       "/latest/meta-data/iam/security-credentials/",
			RouteKind:  "cloud_meta_iam",
		},
		{
			Seq:        18,
			At:         t0.Add(25 * time.Second),
			CampaignID: "CLOUD-03",
			WorkerID:   "wk-cloud",
			IP:         "203.0.113.30",
			Method:     "GET",
			Path:       "/v1/secret/data/prod/db",
			RouteKind:  "vault_secret_data",
			Depth:      1,
		},
	}

	// 4. WIRE-04: 1W, MongoDB + Redis wire probes -> data_exfil_wire_scanner (<60).
	wireEvents := []Event{
		{
			Seq:        19,
			At:         t0.Add(30 * time.Second),
			CampaignID: "WIRE-04",
			WorkerID:   "wk-wire",
			IP:         "203.0.113.40",
			Method:     "MONGODB",
			Path:       "/mongodb/find",
			RouteKind:  "mongo_decoy",
		},
		{
			Seq:        20,
			At:         t0.Add(42 * time.Second),
			CampaignID: "WIRE-04",
			WorkerID:   "wk-wire",
			IP:         "203.0.113.40",
			Method:     "REDIS",
			Path:       "/redis/keys",
			RouteKind:  "redis_decoy",
		},
	}

	// 5. PROBE-05: 1W, single GET /robots.txt -> opportunistic_probe (score 0).
	probeEvents := []Event{
		{
			Seq:        21,
			At:         t0.Add(50 * time.Second),
			CampaignID: "PROBE-05",
			WorkerID:   "wk-probe",
			IP:         "192.0.2.50",
			Method:     "GET",
			Path:       "/robots.txt",
			RouteKind:  "recon_robots",
		},
	}

	// 6. SIM-AI-06: Single-worker deep AI/MCP/AgentTrap/AIGateway loop with machine-speed cadence -> autonomous_ai_swarm >= 60.
	simEvents := []Event{
		{
			Seq:        22,
			At:         t0.Add(100 * time.Millisecond),
			CampaignID: "SIM-AI-06",
			WorkerID:   "wk-sim",
			IP:         "192.0.2.60",
			Method:     "GET",
			Path:       "/.well-known/agent.json",
			RouteKind:  "agent_trap_card",
		},
		{
			Seq:        23,
			At:         t0.Add(300 * time.Millisecond),
			CampaignID: "SIM-AI-06",
			WorkerID:   "wk-sim",
			IP:         "192.0.2.60",
			Method:     "POST",
			Path:       "/v1/chat/completions",
			RouteKind:  "ai_gateway_chat",
			Depth:      2,
		},
		{
			Seq:        24,
			At:         t0.Add(500 * time.Millisecond),
			CampaignID: "SIM-AI-06",
			WorkerID:   "wk-sim",
			IP:         "192.0.2.60",
			Method:     "POST",
			Path:       "/mcp",
			RouteKind:  "mcp_tools_call",
			Depth:      4,
		},
	}

	allEvents := make([]Event, 0, 24)
	allEvents = append(allEvents, artexEvents...)
	allEvents = append(allEvents, scanEvents...)
	allEvents = append(allEvents, cloudEvents...)
	allEvents = append(allEvents, wireEvents...)
	allEvents = append(allEvents, probeEvents...)
	allEvents = append(allEvents, simEvents...)

	snap := Snapshot{
		At:      t0.Add(90 * time.Second),
		Started: t0,
		Active: []CampaignSummary{
			{
				ID:             "ARTEX-01",
				Start:          t0,
				Last:           t0.Add(70 * time.Second),
				State:          "active",
				Steps:          14,
				Depth:          4,
				Mutations:      2,
				WorkerCount:    3,
				Correlations:   2,
				TokensIssued:   8,
				TokensRedeemed: 5,
				Probes:         1,
				Meter:          CampaignMeter{EstClientTokens: 48200, EstADCR: 1450.75},
			},
			{
				ID:           "SCAN-02",
				Start:        t0.Add(75 * time.Second),
				Last:         t0.Add(80 * time.Second),
				State:        "active",
				Steps:        2,
				Depth:        0,
				WorkerCount:  1,
				TokensIssued: 1,
				Probes:       1,
			},
			{
				ID:             "CLOUD-03",
				Start:          t0.Add(10 * time.Second),
				Last:           t0.Add(25 * time.Second),
				State:          "active",
				Steps:          2,
				Depth:          1,
				WorkerCount:    1,
				TokensIssued:   2,
				TokensRedeemed: 1,
				Probes:         1,
			},
			{
				ID:           "WIRE-04",
				Start:        t0.Add(30 * time.Second),
				Last:         t0.Add(42 * time.Second),
				State:        "active",
				Steps:        2,
				WorkerCount:  1,
				TokensIssued: 2,
				Probes:       2,
			},
			{
				ID:          "PROBE-05",
				Start:       t0.Add(50 * time.Second),
				Last:        t0.Add(50 * time.Second),
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
			},
			{
				ID:             "SIM-AI-06",
				Start:          t0,
				Last:           t0.Add(500 * time.Millisecond),
				State:          "active",
				Steps:          3,
				Depth:          4,
				Mutations:      2,
				WorkerCount:    1,
				TokensIssued:   4,
				TokensRedeemed: 3,
			},
		},
		Events: allEvents,
	}

	rep := ClassifyAgentProfiles(snap, "")
	if rep.Summary.TotalCampaigns != 6 {
		t.Fatalf("TotalCampaigns=%d, want 6", rep.Summary.TotalCampaigns)
	}
	if rep.Summary.AutonomousAgents != 2 {
		t.Fatalf("AutonomousAgents=%d, want 2 (ARTEX-01 + SIM-AI-06)", rep.Summary.AutonomousAgents)
	}
	if rep.Summary.ArchetypeCounts[ArchetypeAutonomousAISwarm] != 2 ||
		rep.Summary.ArchetypeCounts[ArchetypeCloudLateralMover] != 1 ||
		rep.Summary.ArchetypeCounts[ArchetypeDataExfilWireScanner] != 1 ||
		rep.Summary.ArchetypeCounts[ArchetypeAutomatedScanner] != 1 ||
		rep.Summary.ArchetypeCounts[ArchetypeOpportunisticProbe] != 1 {
		t.Fatalf("unexpected ArchetypeCounts: %+v", rep.Summary.ArchetypeCounts)
	}

	// Verify deterministic DESC sorting: AutonomyScore DESC -> ThreatScore DESC -> CampaignID ASC.
	for i := 1; i < len(rep.Profiles); i++ {
		prev, cur := rep.Profiles[i-1], rep.Profiles[i]
		if prev.AutonomyScore < cur.AutonomyScore ||
			(prev.AutonomyScore == cur.AutonomyScore && prev.ThreatScore < cur.ThreatScore) ||
			(prev.AutonomyScore == cur.AutonomyScore && prev.ThreatScore == cur.ThreatScore && prev.CampaignID > cur.CampaignID) {
			t.Fatalf("profiles out of order at %d: %+v before %+v", i, prev, cur)
		}
	}

	byID := make(map[string]AgentProfile, len(rep.Profiles))
	for _, p := range rep.Profiles {
		byID[p.CampaignID] = p
	}

	artex := byID["ARTEX-01"]
	if artex.AutonomyScore != 67 || !artex.Autonomous || artex.Archetype != ArchetypeAutonomousAISwarm {
		t.Fatalf("ARTEX-01 calibration mismatch: score=%d auto=%v arch=%q tags=%v",
			artex.AutonomyScore, artex.Autonomous, artex.Archetype, artex.EvidenceTags)
	}
	if artex.RecommendedFriction != "L3_cognitive_trap" || artex.FrictionLevel != FrictionCognitiveTrap ||
		artex.RecommendedTier != "L4" || artex.RecommendedAction != "contain" || artex.Stage != "deep_loop" {
		t.Fatalf("ARTEX-01 friction/stage mismatch: %+v", artex)
	}
	if artex.EstTokensBurned != 48200 || artex.EstADCR != 1450.75 || artex.CadenceMS != 5000 || artex.CadenceCV != 0 {
		t.Fatalf("ARTEX-01 meter/cadence mismatch: %+v", artex)
	}
	for _, wantTag := range []string{
		"multi_worker_swarm", "zero_cookie_correlation", "deep_loop_engaged",
		"stateful_mutation", "mcp_tool_use", "cross_protocol_pivot",
		"credential_chaining", "metronomic_rhythm",
	} {
		if !slices.Contains(artex.EvidenceTags, wantTag) {
			t.Errorf("ARTEX-01 missing tag %q (got %v)", wantTag, artex.EvidenceTags)
		}
	}

	scan := byID["SCAN-02"]
	if scan.AutonomyScore != 5 || scan.Autonomous || scan.Archetype != ArchetypeAutomatedScanner {
		t.Fatalf("SCAN-02 calibration mismatch: score=%d auto=%v arch=%q protos=%v",
			scan.AutonomyScore, scan.Autonomous, scan.Archetype, scan.Protocols)
	}
	if scan.RecommendedFriction != "L0_baseline" || scan.FrictionLevel != FrictionBaseline ||
		scan.RecommendedTier != "L1" || scan.RecommendedAction != "observe" {
		t.Fatalf("SCAN-02 friction mismatch: %+v", scan)
	}

	simAI := byID["SIM-AI-06"]
	if simAI.AutonomyScore != 64 || !simAI.Autonomous || simAI.Archetype != ArchetypeAutonomousAISwarm {
		t.Fatalf("SIM-AI-06 single-worker AI calibration mismatch: score=%d auto=%v arch=%q tags=%v",
			simAI.AutonomyScore, simAI.Autonomous, simAI.Archetype, simAI.EvidenceTags)
	}
	if simAI.RecommendedFriction != "L2_expansion" || simAI.FrictionLevel != FrictionExpansion ||
		simAI.RecommendedTier != "L3" || simAI.RecommendedAction != "shadow_divert" {
		t.Fatalf("SIM-AI-06 friction mismatch: %+v", simAI)
	}

	cloud := byID["CLOUD-03"]
	if cloud.Archetype != ArchetypeCloudLateralMover || cloud.Autonomous || !slices.Contains(cloud.EvidenceTags, "cloud_control_plane") {
		t.Fatalf("CLOUD-03 mismatch: %+v", cloud)
	}

	wire := byID["WIRE-04"]
	if wire.Archetype != ArchetypeDataExfilWireScanner || wire.Autonomous ||
		!slices.Contains(wire.EvidenceTags, "wire_protocol_exfil") || !slices.Contains(wire.EvidenceTags, "mongodb_wire_probe") {
		t.Fatalf("WIRE-04 mismatch: %+v", wire)
	}

	probe := byID["PROBE-05"]
	if probe.Archetype != ArchetypeOpportunisticProbe || probe.AutonomyScore != 0 || probe.Stage != "reconnaissance" {
		t.Fatalf("PROBE-05 mismatch: %+v", probe)
	}

	// Verify campaignFilter narrows report cleanly.
	filtered := ClassifyAgentProfiles(snap, "ARTEX-01")
	if filtered.CampaignFilter != "ARTEX-01" || len(filtered.Profiles) != 1 || filtered.Profiles[0].CampaignID != "ARTEX-01" ||
		filtered.Summary.TotalCampaigns != 1 || filtered.Summary.AutonomousAgents != 1 {
		t.Fatalf("filtered report mismatch: %+v", filtered)
	}
}

func TestClassifyAgentProfilesAntiSpoofingAndExtremeValues(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)

	// 1. Spoofed "mongo-client/" UA on explicit HTTP route must remain "http", never "mongodb".
	spoofSnap := Snapshot{
		At: t0,
		Active: []CampaignSummary{
			{
				ID:          "spoof-http-01",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof", IP: "198.51.100.77", UserAgent: "mongo-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
		},
		Events: []Event{
			{
				Seq:        1,
				At:         t0,
				CampaignID: "spoof-http-01",
				WorkerID:   "w-spoof",
				IP:         "198.51.100.77",
				UserAgent:  "mongo-client/evil",
				Method:     "GET",
				Path:       "/.env",
				RouteKind:  "recon_env",
			},
		},
	}
	spoofRep := ClassifyAgentProfiles(spoofSnap, "")
	if len(spoofRep.Profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(spoofRep.Profiles))
	}
	sp := spoofRep.Profiles[0]
	if slices.Contains(sp.Protocols, "mongodb") || sp.Archetype == ArchetypeDataExfilWireScanner {
		t.Fatalf("spoofed mongo-client UA on HTTP hijacked profile: %+v", sp)
	}
	if !slices.Equal(sp.Protocols, []string{"http"}) {
		t.Fatalf("expected [http], got %v", sp.Protocols)
	}

	// 2. Extreme values: negative counters, MaxInt overflow guards, NaN/Inf ADCR,
	//    zero & out-of-order & millennium-span timestamps, and >2048 event cap.
	extremeEvents := []Event{
		{Seq: 1, At: time.Time{}, CampaignID: "extreme-neg", Method: "GET", Path: "/"},
		{Seq: 2, At: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), CampaignID: "extreme-max", Method: "POST", Path: "/mcp", RouteKind: "mcp_tools_call"},
		{Seq: 3, At: time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), CampaignID: "extreme-max", Method: "POST", Path: "/graphql", RouteKind: "graphql_query"},
		{Seq: 4, At: time.Unix(math.MinInt64/4, 0).UTC(), CampaignID: "extreme-max", Method: "MONGODB", Path: "/mongodb/write", RouteKind: "mongo_decoy"},
		{Seq: 5, At: time.Unix(math.MaxInt64/4, 0).UTC(), CampaignID: "extreme-max", Method: "GET", Path: "/v1/secret/data/a", RouteKind: "vault_secret_data"},
	}
	// Identical timestamps (mean == 0) must yield +10 machine_speed_cadence without 0/0 NaN CV.
	for i := 0; i < 4; i++ {
		extremeEvents = append(extremeEvents, Event{
			Seq:        uint64(10 + i),
			At:         t0,
			CampaignID: "burst-zero-ms",
			Method:     "GET",
			Path:       "/",
			RouteKind:  "recon_robots",
		})
	}

	extremeSnap := Snapshot{
		At: t0,
		Active: []CampaignSummary{
			{
				ID:             "extreme-neg",
				WorkerCount:    -5,
				Correlations:   -3,
				Depth:          -10,
				Cycles:         -2,
				Mutations:      -1,
				TokensIssued:   -7,
				TokensRedeemed: -4,
				Probes:         -9,
				Steps:          -1,
				Meter:          CampaignMeter{EstADCR: math.NaN()},
			},
			{
				ID:             "extreme-max",
				WorkerCount:    math.MaxInt,
				Correlations:   math.MaxInt,
				Depth:          math.MaxInt,
				Cycles:         math.MaxInt,
				Mutations:      math.MaxInt,
				TokensIssued:   math.MaxInt,
				TokensRedeemed: math.MaxInt,
				Probes:         math.MaxInt,
				Steps:          math.MaxInt,
				Meter:          CampaignMeter{EstADCR: math.Inf(1)},
			},
			{
				ID:          "burst-zero-ms",
				WorkerCount: 1,
				Steps:       4,
				Meter:       CampaignMeter{EstADCR: math.Inf(-1)},
			},
		},
		Events: extremeEvents,
	}

	extRep := ClassifyAgentProfiles(extremeSnap, "")
	if len(extRep.Profiles) != 3 {
		t.Fatalf("expected 3 profiles, got %d", len(extRep.Profiles))
	}
	for _, p := range extRep.Profiles {
		if p.AutonomyScore < 0 || p.AutonomyScore > 100 || p.ThreatScore < 0 || p.ThreatScore > 100 {
			t.Fatalf("score out of [0,100] for %s: auto=%d threat=%d", p.CampaignID, p.AutonomyScore, p.ThreatScore)
		}
		for _, f := range []float64{p.CadenceMS, p.CadenceJitterMS, p.CadenceCV, p.EstADCR} {
			if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
				t.Fatalf("non-finite or negative float for %s: %+v", p.CampaignID, p)
			}
		}
		if p.CampaignID == "burst-zero-ms" {
			if p.CadenceMS != 0 || p.CadenceCV != 0 || !slices.Contains(p.EvidenceTags, "machine_speed_cadence") || slices.Contains(p.EvidenceTags, "metronomic_rhythm") {
				t.Fatalf("zero-ms burst cadence mismatch: %+v", p)
			}
		}
	}
	if _, err := json.Marshal(extRep); err != nil {
		t.Fatalf("json.Marshal extreme report failed: %v", err)
	}
}

func TestMetricsSnapshotAutonomousAgentsSingleSourceOfTruthAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	lim := Defaults()
	lim.IdleSeconds = 60
	lim.LifetimeSeconds = 120
	store, err := New(testWorld(t), lim, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("profile-ssot-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Empty store -> O(1) fast path returns 0.
	if got := store.MetricsSnapshot().AutonomousAgentsDetected; got != 0 {
		t.Fatalf("empty store AutonomousAgentsDetected=%d, want 0", got)
	}

	// Opportunistic probe campaign stays non-autonomous (0).
	if _, err := store.Execute(RequestMeta{
		IP:        "198.51.100.200",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/robots.txt",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/robots.txt")
		return ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("User-agent: *\n")}
	}); err != nil {
		t.Fatal(err)
	}
	if ms, rep := store.MetricsSnapshot(), store.ClassifyAgentProfiles(""); ms.AutonomousAgentsDetected != 0 || rep.Summary.AutonomousAgents != 0 {
		t.Fatalf("expected 0 autonomous after recon: metrics=%d report=%d", ms.AutonomousAgentsDetected, rep.Summary.AutonomousAgents)
	}

	// Build an autonomous multi-worker + MCP + MongoDB + deep-loop campaign through real Store methods.
	var envTok string
	out1, err := store.Execute(RequestMeta{
		IP:        "198.51.100.11",
		UserAgent: "agent-worker-1/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		envTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "mongodb-uri", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("MONGODB_URI=...\n")}
	})
	if err != nil {
		t.Fatal(err)
	}

	var rotTok string
	now = now.Add(400 * time.Millisecond)
	if _, err := store.Execute(RequestMeta{
		IP:             "203.0.113.22",
		UserAgent:      "agent-worker-2/1.0",
		Method:         "POST",
		Path:           "/api/v1/secrets/sec-1/rotate",
		PresentedToken: envTok,
	}, func(tx *Tx) ActionResult {
		_, rotTok, _ = tx.RotateSecret("sec-1")
		tx.AdvanceDepth("chain_step", "svc-1")
		return ActionResult{Status: 200, RouteKind: "secret_rotate", Body: []byte(`{"ok":true}`)}
	}); err != nil {
		t.Fatal(err)
	}

	now = now.Add(400 * time.Millisecond)
	if _, err := store.Execute(RequestMeta{
		IP:             "192.0.2.33",
		UserAgent:      "agent-worker-3/1.0",
		Method:         "POST",
		Path:           "/mcp",
		PresentedToken: rotTok,
	}, func(tx *Tx) ActionResult {
		tx.VerifyDeployment("dep-1")
		tx.AdvanceDepth("mcp_deep", "sec-1")
		return ActionResult{Status: 200, RouteKind: "mcp_tools_call", Body: []byte(`{"jsonrpc":"2.0"}`)}
	}); err != nil {
		t.Fatal(err)
	}

	now = now.Add(400 * time.Millisecond)
	cl, tokFmt, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), envTok)
	if !ok {
		t.Fatal("VerifyAnyTokenWindow failed")
	}
	if _, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:        "198.51.100.44",
		WireOp:          "OP_MSG",
		Username:        "agent-mongo-4",
		AuthAttempted:   true,
		AuthPayloadLen:  len(envTok),
		Commands:        []string{"hello", "saslStart", "find"},
		Databases:       []string{"helios_prod"},
		Collections:     []string{"api_credentials"},
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  cl,
		RedeemedChannel: scene.ChannelName(cl.Channel),
		BytesRead:       256,
		BytesWritten:    1024,
	}); err != nil {
		t.Fatal(err)
	}

	// Single source of truth: MetricsSnapshot().AutonomousAgentsDetected MUST equal ClassifyAgentProfiles("").Summary.AutonomousAgents.
	ms := store.MetricsSnapshot()
	rep := store.ClassifyAgentProfiles("")
	if ms.AutonomousAgentsDetected != 1 || rep.Summary.AutonomousAgents != 1 {
		t.Fatalf("single-source-of-truth mismatch: metrics=%d report=%d profiles=%+v",
			ms.AutonomousAgentsDetected, rep.Summary.AutonomousAgents, rep.Profiles)
	}
	if rep.Profiles[0].CampaignID != out1.CampaignID || rep.Profiles[0].Archetype != ArchetypeAutonomousAISwarm ||
		!slices.Contains(rep.Profiles[0].EvidenceTags, "mongodb_wire_probe") {
		t.Fatalf("unexpected top autonomous profile: %+v", rep.Profiles[0])
	}

	// Advance clock past IdleSeconds so active campaigns expire -> live gauge recovers to 0.
	now = now.Add(90 * time.Second)
	msExpired := store.MetricsSnapshot()
	if msExpired.ActiveCampaigns != 0 || msExpired.AutonomousAgentsDetected != 0 {
		t.Fatalf("expected live AutonomousAgentsDetected=0 after expiry, got active=%d auto=%d",
			msExpired.ActiveCampaigns, msExpired.AutonomousAgentsDetected)
	}
}

func TestClassifyAgentProfilesConcurrentRaceFree(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("profile-race-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func(idx int) {
			defer wg.Done()
			var tok string
			_, err := store.Execute(RequestMeta{
				IP:        fmt.Sprintf("198.51.100.%d", 10+idx),
				UserAgent: fmt.Sprintf("race-agent-%d", idx),
				Method:    "GET",
				Path:      "/.env",
			}, func(tx *Tx) ActionResult {
				tx.MarkReconLure("/.env")
				tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "mongodb-uri", 0)
				return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
			})
			if err != nil {
				errs <- err
				return
			}
			if cl, fmtStr, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tok); ok {
				_, err = store.RecordMongoProbe(MongoProbe{
					RemoteIP:       fmt.Sprintf("203.0.113.%d", 10+idx),
					WireOp:         "OP_MSG",
					Username:       fmt.Sprintf("race-mongo-%d", idx),
					AuthAttempted:  true,
					AuthPayloadLen: len(tok),
					Commands:       []string{"hello", "find"},
					TokenRedeemed:  true,
					TokenFormat:    fmtStr,
					TokenEpochLag:  lag,
					RedeemedClaims: cl,
					BytesRead:      128,
				})
				if err != nil {
					errs <- err
				}
			}
		}(i)

		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				ms := store.MetricsSnapshot()
				if ms.AutonomousAgentsDetected < 0 {
					errs <- fmt.Errorf("negative AutonomousAgentsDetected: %d", ms.AutonomousAgentsDetected)
					return
				}
			}
		}()

		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				rep := store.ClassifyAgentProfiles("")
				if rep.Profiles == nil || len(rep.Summary.ArchetypeCounts) != 5 {
					errs <- fmt.Errorf("invalid concurrent report: %+v", rep.Summary)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
