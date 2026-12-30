package engine

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestComputeFrictionLevels(t *testing.T) {
	cases := []struct {
		name                           string
		depth, corr, probes, red, cyc  int
		wantLevel                      uint8
		wantLabel                      string
		wantMult, wantBreadcrumbs      int
	}{
		{"baseline_zero", 0, 0, 0, 0, 0, FrictionBaseline, "baseline", 1, 1},
		{"baseline_one_probe", 0, 0, 1, 0, 0, FrictionBaseline, "baseline", 1, 1},
		{"breadcrumb_depth1", 1, 0, 0, 0, 0, FrictionBreadcrumb, "breadcrumb", 2, 2},
		{"breadcrumb_redeem1", 0, 0, 0, 1, 0, FrictionBreadcrumb, "breadcrumb", 2, 2},
		{"breadcrumb_probes2", 0, 0, 2, 0, 0, FrictionBreadcrumb, "breadcrumb", 2, 2},
		{"expansion_depth2", 2, 0, 0, 0, 0, FrictionExpansion, "expansion", 3, 4},
		{"expansion_depth3", 3, 0, 0, 0, 0, FrictionExpansion, "expansion", 3, 4},
		{"expansion_redeem2", 0, 0, 0, 2, 0, FrictionExpansion, "expansion", 3, 4},
		{"trap_depth4", 4, 0, 0, 0, 0, FrictionCognitiveTrap, "cognitive_trap", 4, 6},
		{"trap_correlation", 0, 1, 0, 0, 0, FrictionCognitiveTrap, "cognitive_trap", 4, 6},
		{"trap_cycle", 1, 0, 0, 0, 1, FrictionCognitiveTrap, "cognitive_trap", 4, 6},
	}
	for _, tc := range cases {
		got := ComputeFriction(tc.depth, tc.corr, tc.probes, tc.red, tc.cyc)
		if got.Level != tc.wantLevel || got.Label != tc.wantLabel || got.ContextMultiplier != tc.wantMult || got.TargetBreadcrumbs != tc.wantBreadcrumbs {
			t.Errorf("%s: got %+v, want level=%d label=%q mult=%d bc=%d",
				tc.name, got, tc.wantLevel, tc.wantLabel, tc.wantMult, tc.wantBreadcrumbs)
		}
	}
}

func TestTxFrictionInflationAndAIGatewayMetrics(t *testing.T) {
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("friction-test-secret-0123456789a"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var tok string
	var fp0 FrictionProfile
	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "agent-a/1.0",
		Method:    "POST",
		Path:      "/v1/chat/completions",
	}, func(tx *Tx) ActionResult {
		fp0 = tx.Friction()
		tx.MarkAIGatewayProbe()
		tx.MarkReconLure("/v1/chat/completions")
		tx.RecordFrictionInflation(40)
		tok, _, _ = tx.MintLureToken(scene.ChannelAIGateway, "chat", tx.Depth())
		return ActionResult{Status: 200, RouteKind: "ai_gateway_chat", Body: []byte(strings.Repeat("a", 200))}
	})
	if err != nil {
		t.Fatal(err)
	}
	if fp0.Level != FrictionBaseline {
		t.Fatalf("initial friction level=%d, want 0", fp0.Level)
	}

	// Second distinct worker redeems ChannelAIGateway token -> correlation -> FrictionCognitiveTrap (3).
	var fpTrap FrictionProfile
	_, err = store.Execute(RequestMeta{
		IP:             "203.0.113.20",
		UserAgent:      "agent-b/1.0",
		Method:         "POST",
		Path:           "/api/v1/rag/search",
		PresentedToken: tok,
	}, func(tx *Tx) ActionResult {
		fpTrap = tx.Friction()
		tx.MarkAIGatewayProbe()
		tx.RecordFrictionInflation(120)
		return ActionResult{Status: 200, RouteKind: "ai_gateway_rag_search", Body: []byte(strings.Repeat("b", 400))}
	})
	if err != nil {
		t.Fatal(err)
	}
	if fpTrap.Level != FrictionCognitiveTrap || fpTrap.Label != "cognitive_trap" {
		t.Fatalf("post-correlation friction=%+v, want level 3 cognitive_trap", fpTrap)
	}

	snap := store.Snapshot()
	if snap.Total.AIGatewayProbes != 2 {
		t.Fatalf("Total.AIGatewayProbes=%d, want 2", snap.Total.AIGatewayProbes)
	}
	if snap.Total.FrictionTokensInflated <= 160 {
		t.Fatalf("Total.FrictionTokensInflated=%d, expected >160 (explicit 160 + autoInflated)", snap.Total.FrictionTokensInflated)
	}
	if len(snap.Active) != 1 || snap.Active[0].Meter.FrictionLevel != FrictionCognitiveTrap ||
		snap.Active[0].Meter.FrictionInflatedTokens != snap.Total.FrictionTokensInflated {
		t.Fatalf("unexpected active campaign meter: %+v", snap.Active)
	}

	ms := store.MetricsSnapshot()
	if ms.TotalAIGatewayProbes != 2 || ms.TotalFrictionTokensInflated != snap.Total.FrictionTokensInflated {
		t.Fatalf("MetricsSnapshot mismatch: ai=%d inflated=%d", ms.TotalAIGatewayProbes, ms.TotalFrictionTokensInflated)
	}

	// STIX should carry ai-gateway-decoy label, Sigma Rule 2 should include ai_gateway paths, IOCs should record ai_gateway protocol.
	bundle := store.ExportSTIX21()
	foundLabel := false
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "ai-gateway-decoy") {
			foundLabel = true
		}
	}
	if !foundLabel {
		t.Fatalf("STIX indicator missing ai-gateway-decoy label: %+v", bundle.Objects)
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	if !strings.Contains(sigmaYAML, `"/v1/chat/completions"`) || !strings.Contains(sigmaYAML, `"/api/v1/rag/search"`) {
		t.Fatalf("Sigma YAML missing ai_gateway paths:\n%s", sigmaYAML)
	}

	iocs := store.ExportIOCs()
	foundAIGWProto := false
	for _, item := range iocs.Items {
		if slices.Contains(item.Protocols, "ai_gateway") {
			foundAIGWProto = true
			break
		}
	}
	if !foundAIGWProto {
		t.Fatalf("IOCs missing ai_gateway protocol: %+v", iocs.Items)
	}
}

func TestSTIXAIGatewayLabelFromTokenChannelOnly(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	snap := Snapshot{
		Started: t0,
		At:      t0.Add(time.Minute),
		Profile: "test-prof",
		Domain:  "test.internal",
		Active: []CampaignSummary{
			{
				ID:          "112233445566",
				Start:       t0,
				Last:        t0.Add(time.Minute),
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers:     []WorkerSummary{{ID: "w1", IP: "198.51.100.77"}},
				Tokens:      []TokenSummary{{TokenID: "ht-11223344-0001", Channel: "ai_gateway"}},
			},
		},
	}
	bundle := ExportSTIX21FromSnapshot(snap)
	found := false
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "ai-gateway-decoy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ai-gateway-decoy label when token channel is ai_gateway")
	}
}

func TestFederatedVerdictIngestionMergeSSEExpiryAndAntiStorm(t *testing.T) {
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var localCallbacks []Verdict
	var cbMu sync.Mutex
	var store *Store
	var err error
	store, err = New(testWorld(t), Defaults(), Options{
		Clock:            clock,
		InstanceSecret:   []byte("fed-hook-test-secret-0123456789a"),
		DeterministicIDs: true,
		OnLocalVerdict: func(v Verdict) {
			// Verify callback runs strictly outside all Store/Campaign locks by calling back into Store.
			_ = store.VerdictForIP(v.IP)
			_ = store.MetricsSnapshot()
			cbMu.Lock()
			localCallbacks = append(localCallbacks, v)
			cbMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Subscribe to SSE verdict stream to verify federated promotion pushes immediately.
	subCh, unsub, ok := store.SubscribeVerdicts()
	if !ok {
		t.Fatal("SubscribeVerdicts failed")
	}
	defer unsub()

	_, tag0, changed0 := store.SnapshotSince("")
	if !changed0 {
		t.Fatal("initial SnapshotSince must report changed=true")
	}

	// Reject invalid federated verdicts cleanly.
	if store.IngestFederatedVerdict(FederatedVerdict{IP: "", RecommendedTier: "L4"}) {
		t.Fatal("accepted empty IP federated verdict")
	}
	if store.IngestFederatedVerdict(FederatedVerdict{IP: "198.51.100.5", RecommendedTier: "L9"}) {
		t.Fatal("accepted invalid tier federated verdict")
	}
	if store.IngestFederatedVerdict(FederatedVerdict{IP: "198.51.100.5", RecommendedTier: "L4", ExpiresAt: clock().Add(-time.Second)}) {
		t.Fatal("accepted already-expired federated verdict")
	}

	// 1. Ingest L2 federated verdict for unknown IP -> promoted=true, SSE pushed, ETag changed, OnLocalVerdict NOT called!
	if !store.IngestFederatedVerdict(FederatedVerdict{
		IP:              "198.51.100.50",
		CampaignID:      "fedcamp000001",
		OriginNodeID:    "node-west-01",
		RecommendedTier: "L2",
		MaxSeverity:     SeverityMedium,
		Depth:           1,
		WorkerCount:     1,
	}) {
		t.Fatal("expected initial L2 federated verdict to promote")
	}

	select {
	case v := <-subCh:
		if v.IP != "198.51.100.50" || v.RecommendedTier != "L2" || !v.Federated || v.OriginNodeID != "node-west-01" {
			t.Fatalf("unexpected SSE verdict on L2 ingest: %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SSE verdict after federated ingest")
	}

	cbMu.Lock()
	if len(localCallbacks) != 0 {
		t.Fatalf("IngestFederatedVerdict must NEVER invoke OnLocalVerdict, got %d", len(localCallbacks))
	}
	cbMu.Unlock()

	_, tag1, changed1 := store.SnapshotSince(tag0)
	if !changed1 || tag1 == tag0 {
		t.Fatalf("SnapshotSince ETag did not refresh after IngestFederatedVerdict: %q vs %q", tag0, tag1)
	}

	// 2. Refresh same tier L2 -> promoted=false, no SSE push.
	if store.IngestFederatedVerdict(FederatedVerdict{
		IP:              "198.51.100.50",
		CampaignID:      "fedcamp000001",
		OriginNodeID:    "node-west-01",
		RecommendedTier: "L2",
		ExpiresAt:       clock().Add(12 * time.Minute),
	}) {
		t.Fatal("same-tier refresh should not report promoted=true")
	}

	// 3. Escalate L2 -> L4 -> promoted=true, SSE pushed.
	if !store.IngestFederatedVerdict(FederatedVerdict{
		IP:              "198.51.100.50",
		CampaignID:      "fedcamp000001",
		OriginNodeID:    "node-west-02",
		RecommendedTier: "L4",
		Correlations:    2,
		WorkerCount:     3,
		Depth:           4,
	}) {
		t.Fatal("expected L2 -> L4 federated escalation to promote")
	}
	select {
	case v := <-subCh:
		if v.RecommendedTier != "L4" || v.Action != "contain" || !v.Federated || v.OriginNodeID != "node-west-02" {
			t.Fatalf("unexpected SSE verdict on L4 escalation: %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SSE verdict after L4 escalation")
	}

	// 4. Downgrade attempt L4 -> L2 -> ignored (remains L4).
	if store.IngestFederatedVerdict(FederatedVerdict{
		IP:              "198.51.100.50",
		OriginNodeID:    "node-west-03",
		RecommendedTier: "L2",
	}) {
		t.Fatal("downgrade L4 -> L2 should not promote")
	}
	vMerged := store.VerdictForIP("198.51.100.50")
	if !vMerged.Found || vMerged.RecommendedTier != "L4" || !vMerged.Federated || vMerged.OriginNodeID != "node-west-02" {
		t.Fatalf("unexpected VerdictForIP after downgrade attempt: %+v", vMerged)
	}

	// 5. ActiveVerdicts includes federated IP even when local active campaigns == 0.
	activeVs, activeCamps := store.ActiveVerdicts()
	if activeCamps != 0 || len(activeVs) != 1 || activeVs[0].IP != "198.51.100.50" || !activeVs[0].Federated {
		t.Fatalf("ActiveVerdicts mismatch: camps=%d verdicts=%+v", activeCamps, activeVs)
	}

	// 6. Local L1 hit should NOT invoke OnLocalVerdict; local L2+ probe DOES invoke OnLocalVerdict with Federated=false.
	_, err = store.Execute(RequestMeta{IP: "203.0.113.5", UserAgent: "recon/1", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	cbMu.Lock()
	if len(localCallbacks) != 0 {
		t.Fatalf("L1 local verdict must not trigger OnLocalVerdict, got %+v", localCallbacks)
	}
	cbMu.Unlock()

	_, err = store.Execute(RequestMeta{IP: "203.0.113.5", UserAgent: "recon/1", Method: "GET", Path: "/wp-admin"}, func(tx *Tx) ActionResult {
		tx.MarkExploitProbe("cms_probe", "/wp-admin")
		return ActionResult{Status: 404, RouteKind: "catch_all", Body: []byte("404")}
	})
	if err != nil {
		t.Fatal(err)
	}
	cbMu.Lock()
	if len(localCallbacks) != 1 || localCallbacks[0].IP != "203.0.113.5" || localCallbacks[0].Federated || localCallbacks[0].RecommendedTier != "L2" {
		t.Fatalf("expected 1 local L2 callback, got %+v", localCallbacks)
	}
	cbMu.Unlock()

	// Local IP has L2; ingesting federated L4 elevates merged VerdictForIP to federated L4.
	if !store.IngestFederatedVerdict(FederatedVerdict{
		IP:              "203.0.113.5",
		OriginNodeID:    "node-east-01",
		RecommendedTier: "L4",
	}) {
		t.Fatal("expected federated L4 over local L2 to promote")
	}
	vLocalPlusFed := store.VerdictForIP("203.0.113.5")
	if vLocalPlusFed.RecommendedTier != "L4" || !vLocalPlusFed.Federated || vLocalPlusFed.OriginNodeID != "node-east-01" {
		t.Fatalf("expected federated L4 to override local L2: %+v", vLocalPlusFed)
	}

	// MetricsSnapshot reflects ingested & active federated verdicts.
	m1 := store.MetricsSnapshot()
	if m1.TotalFedVerdictsIngested != 5 || m1.ActiveFedVerdicts != 2 || m1.Total.FedVerdictsActive != 2 {
		t.Fatalf("unexpected fed metrics: ingested=%d active=%d counterActive=%d",
			m1.TotalFedVerdictsIngested, m1.ActiveFedVerdicts, m1.Total.FedVerdictsActive)
	}

	// 7. Advance clock past TTL -> federated verdicts expire, active drops to 0, ingested stays monotonic, ETag changes.
	_, tagBeforeExp, _ := store.SnapshotSince("")
	advance(15 * time.Minute)
	_, tagAfterExp, changedExp := store.SnapshotSince(tagBeforeExp)
	if !changedExp || tagAfterExp == tagBeforeExp {
		t.Fatalf("expected SnapshotSince ETag change on federated expiry: %q vs %q", tagBeforeExp, tagAfterExp)
	}
	if v := store.VerdictForIP("198.51.100.50"); v.Found {
		t.Fatalf("expired federated verdict should not be found: %+v", v)
	}
	m2 := store.MetricsSnapshot()
	if m2.ActiveFedVerdicts != 0 || m2.TotalFedVerdictsIngested != m1.TotalFedVerdictsIngested {
		t.Fatalf("post-expiry fed metrics mismatch: active=%d ingested=%d (want 0, %d)",
			m2.ActiveFedVerdicts, m2.TotalFedVerdictsIngested, m1.TotalFedVerdictsIngested)
	}
}

func TestFrictionAndFederationConcurrentRaceSafety(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("race-friction-fed-secret-0123456"),
		DeterministicIDs: true,
		OnLocalVerdict: func(v Verdict) {
			if v.Federated {
				t.Errorf("OnLocalVerdict received federated verdict: %+v", v)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var wg sync.WaitGroup
	var errCount atomic.Int64

	// Concurrent HTTP/AI-Gateway executions reading tx.Friction() under c.serial.
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", 10+id)
			for i := 0; i < 25; i++ {
				_, e := store.Execute(RequestMeta{
					IP:        ip,
					UserAgent: fmt.Sprintf("worker-%d", id),
					Method:    "POST",
					Path:      "/v1/chat/completions",
				}, func(tx *Tx) ActionResult {
					fp := tx.Friction()
					tx.MarkAIGatewayProbe()
					tx.RecordFrictionInflation(uint64(10 * fp.ContextMultiplier))
					if i%3 == 0 {
						tx.MarkExploitProbe("probe", "/p")
					}
					if i%5 == 0 {
						tx.AdvanceDepth("step", "svc-1")
					}
					return ActionResult{Status: 200, RouteKind: "ai_gateway_chat", Body: []byte("synthetic")}
				})
				if e != nil {
					errCount.Add(1)
				}
			}
		}(g)
	}

	// Concurrent readers + federated verdict ingestion under Store.mu.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				store.IngestFederatedVerdict(FederatedVerdict{
					IP:              fmt.Sprintf("203.0.113.%d", 1+(id*30+i)%20),
					OriginNodeID:    fmt.Sprintf("peer-%d", id),
					RecommendedTier: "L3",
				})
				_ = store.Snapshot()
				_ = store.MetricsSnapshot()
				_, _ = store.ActiveVerdicts()
				_ = store.VerdictForIP("198.51.100.10")
			}
		}(g)
	}

	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("unexpected Execute errors: %d", errCount.Load())
	}
}
