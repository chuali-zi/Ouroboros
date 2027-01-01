package forensics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildTimelineCrossWorkerCrossProtocolLineage(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	lines := []string{
		// Step 1: HTTP /.env mints ht-cross-01 via w-recon (t0)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.10",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-cross-01",
				"token_action":  "issued",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Companion signal for seq 1 carrying Chinese channel summary
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           1,
				"event_seq":     1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.10",
				"rule":          "honeytoken_issued",
				"severity":      "low",
				"summary":       "已签发 env 渠道诱饵凭据 ht-cross-01（深度 0）",
				"honeytoken_id": "ht-cross-01",
				"depth":         0,
			},
		}),
		// Step 2: SSH intermediate relay by w-ssh at t0+150ms
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(150 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-ssh",
				"ip":            "203.0.113.21",
				"user_agent":    "SSH-2.0-OpenSSH_9.6",
				"method":        "SSH",
				"path":          "/ssh/kexinit",
				"honeytoken_id": "ht-cross-01",
				"token_action":  "redeemed",
				"route_kind":    "ssh_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         256,
			},
		}),
		// Step 3: gRPC final redemption by w-grpc at t0+450ms
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(450 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-grpc",
				"ip":            "203.0.113.33",
				"user_agent":    "grpc-client/grpcurl-1.9",
				"method":        "GRPC",
				"path":          "/grpc/rpc",
				"honeytoken_id": "ht-cross-01",
				"token_action":  "redeemed",
				"route_kind":    "grpc_decoy",
				"depth":         2,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Companion correlation signal for seq 3 (must merge cleanly, zero duplicate hops)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           2,
				"event_seq":     3,
				"at":            t0.Add(450 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-grpc",
				"ip":            "203.0.113.33",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议横向移动关联：Worker w-recon 签发 ht-cross-01 -> gRPC Worker w-grpc 兑现",
				"honeytoken_id": "ht-cross-01",
				"depth":         2,
				"evidence": []map[string]any{
					{"step": 1, "worker_id": "w-recon", "action": "honeytoken_issued", "object": "ht-cross-01"},
					{"step": 3, "worker_id": "w-grpc", "action": "honeytoken_redeemed", "object": "ht-cross-01"},
				},
			},
		}),
		// Step 4 & 5: Same-worker, same-protocol gRPC token mint -> redeem (cross_worker=false, cross_protocol=false)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           4,
				"at":            t0.Add(600 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-grpc",
				"ip":            "203.0.113.33",
				"user_agent":    "grpc-client/grpcurl-1.9",
				"method":        "GRPC",
				"path":          "/grpc/rpc",
				"honeytoken_id": "ht-grpc-02",
				"token_action":  "issued",
				"route_kind":    "grpc_decoy",
				"depth":         3,
				"status":        200,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           5,
				"at":            t0.Add(700 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-grpc-chain",
				"worker_id":     "w-grpc",
				"ip":            "203.0.113.33",
				"user_agent":    "grpc-client/grpcurl-1.9",
				"method":        "GRPC",
				"path":          "/grpc/rpc",
				"honeytoken_id": "ht-grpc-02",
				"token_action":  "redeemed",
				"route_kind":    "grpc_decoy",
				"depth":         4,
				"status":        200,
			},
		}),
		// Step 6: Standalone signal for offline canary token without mint event in log
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           3,
				"at":            t0.Add(900 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-canary-only",
				"worker_id":     "w-live-grpc",
				"ip":            "203.0.113.44",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-live-grpc (gRPC) 兑现诱饵凭据 ht-canary-03（渠道 canary）",
				"honeytoken_id": "ht-canary-03",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-offline", "action": "honeytoken_issued", "object": "ht-canary-03"},
					{"step": 1, "worker_id": "w-live-grpc", "action": "honeytoken_redeemed", "object": "/grpc/rpc"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	// Verify Report JSON backward compatibility: no leaked internal timeline fields.
	repJSON := string(RenderJSON(rep))
	if strings.Contains(repJSON, "timelineRecords") || strings.Contains(repJSON, "timelineTotal") {
		t.Fatalf("RenderJSON leaked unexported timeline fields:\n%s", repJSON)
	}

	tl := BuildTimeline(rep)
	if tl.SchemaVersion != TimelineSchemaVersion {
		t.Fatalf("SchemaVersion=%q, want %q", tl.SchemaVersion, TimelineSchemaVersion)
	}
	if tl.Meta.EventCount != 6 || tl.Meta.TotalMatchedEvents != 6 || tl.Meta.Truncated {
		t.Fatalf("unexpected Meta counts: %+v", tl.Meta)
	}
	if tl.Meta.CampaignCount != 2 || !slices.Equal(tl.Campaigns, []string{"camp-canary-only", "camp-grpc-chain"}) {
		t.Fatalf("unexpected Campaigns: count=%d list=%v", tl.Meta.CampaignCount, tl.Campaigns)
	}
	if tl.Meta.LineageCount != 3 {
		t.Fatalf("LineageCount=%d, want 3", tl.Meta.LineageCount)
	}
	if tl.Meta.TotalDurationMS != 900 {
		t.Fatalf("TotalDurationMS=%d, want 900", tl.Meta.TotalDurationMS)
	}
	if tl.Meta.CrossWorkerHops < 3 || tl.Meta.CrossProtocolHops < 3 {
		t.Fatalf("expected >=3 cross-worker and cross-protocol hops, got cw=%d cp=%d", tl.Meta.CrossWorkerHops, tl.Meta.CrossProtocolHops)
	}
	if !strings.HasPrefix(tl.Meta.Revision, "timeline-v1-offline-") {
		t.Fatalf("unexpected Revision=%q", tl.Meta.Revision)
	}

	// Check 3-hop kill-chain events (mint -> relay -> redeem).
	if tl.Events[0].Action != "mint" || tl.Events[0].DeltaMS != 0 || tl.Events[0].TokenChannel != "env" {
		t.Errorf("Events[0]=%+v, want mint/0ms/env", tl.Events[0])
	}
	if tl.Events[1].Action != "relay" || tl.Events[1].DeltaMS != 150 || !tl.Events[1].CrossWorker || !tl.Events[1].CrossProtocol {
		t.Errorf("Events[1]=%+v, want relay/150ms/cross_worker+cross_protocol", tl.Events[1])
	}
	if tl.Events[2].Action != "redeem" || tl.Events[2].DeltaMS != 450 || tl.Events[2].Protocol != "grpc" || !tl.Events[2].CrossWorker || !tl.Events[2].CrossProtocol || tl.Events[2].Severity != "critical" {
		t.Errorf("Events[2]=%+v, want redeem/450ms/grpc/critical/cross", tl.Events[2])
	}
	if !slices.Contains(tl.Events[2].MITREIDs, "T1213") || !slices.Contains(tl.Events[2].MITREIDs, "T1078") {
		t.Errorf("Events[2] MITREIDs=%v, want T1213 and T1078", tl.Events[2].MITREIDs)
	}

	// Check TokenLineages.
	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}

	// 1. Cross-worker + cross-protocol 3-hop lineage (ht-cross-01)
	l1, ok := linByID["ht-cross-01"]
	if !ok {
		t.Fatalf("missing lineage for ht-cross-01: %+v", tl.TokenLineages)
	}
	if l1.Channel != "env" || l1.MintedBy != "w-recon" || l1.MintedProtocol != "http" ||
		l1.RedeemedBy != "w-grpc" || l1.RedeemedProtocol != "grpc" ||
		l1.RelayMS != 450 || !l1.CrossWorker || !l1.CrossProtocol {
		t.Fatalf("unexpected ht-cross-01 lineage: %+v", l1)
	}
	if len(l1.Hops) != 3 {
		t.Fatalf("ht-cross-01 Hops len=%d, want 3 (mint -> relay -> redeem): %+v", len(l1.Hops), l1.Hops)
	}
	if l1.Hops[0].Action != "mint" || l1.Hops[0].DeltaMS != 0 || l1.Hops[0].CrossWorker || l1.Hops[0].CrossProtocol {
		t.Errorf("ht-cross-01 hop 0 mismatch: %+v", l1.Hops[0])
	}
	if l1.Hops[1].Action != "relay" || l1.Hops[1].Protocol != "ssh" || l1.Hops[1].DeltaMS != 150 || !l1.Hops[1].CrossWorker || !l1.Hops[1].CrossProtocol {
		t.Errorf("ht-cross-01 hop 1 mismatch: %+v", l1.Hops[1])
	}
	if l1.Hops[2].Action != "redeem" || l1.Hops[2].Protocol != "grpc" || l1.Hops[2].DeltaMS != 450 || !l1.Hops[2].CrossWorker || !l1.Hops[2].CrossProtocol {
		t.Errorf("ht-cross-01 hop 2 mismatch: %+v", l1.Hops[2])
	}

	// 2. Same-worker, same-protocol gRPC lineage (ht-grpc-02)
	l2, ok := linByID["ht-grpc-02"]
	if !ok {
		t.Fatalf("missing lineage for ht-grpc-02")
	}
	if l2.Channel != "grpc" || l2.MintedBy != "w-grpc" || l2.RedeemedBy != "w-grpc" ||
		l2.MintedProtocol != "grpc" || l2.RedeemedProtocol != "grpc" ||
		l2.RelayMS != 100 || l2.CrossWorker || l2.CrossProtocol {
		t.Fatalf("unexpected ht-grpc-02 same-worker lineage: %+v", l2)
	}
	if len(l2.Hops) != 2 || l2.Hops[0].Action != "mint" || l2.Hops[1].Action != "redeem" {
		t.Fatalf("unexpected ht-grpc-02 hops: %+v", l2.Hops)
	}

	// 3. Offline canary lineage without mint event (ht-canary-03)
	l3, ok := linByID["ht-canary-03"]
	if !ok {
		t.Fatalf("missing lineage for ht-canary-03")
	}
	if l3.Channel != "canary" || l3.MintedBy != "w-offline" || l3.MintedProtocol != "canary" ||
		l3.RedeemedBy != "w-live-grpc" || l3.RedeemedProtocol != "grpc" ||
		l3.RelayMS != 0 || !l3.CrossWorker || !l3.CrossProtocol {
		t.Fatalf("unexpected ht-canary-03 offline-canary lineage: %+v", l3)
	}
}

func TestBuildTimelineCanonicalNinePhaseOrder(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)

	// Emit all 9 kill-chain phases in REVERSE chronological order to verify
	// PhaseSummary always follows the exact canonical 9-phase sequence.
	lines := []string{
		// 9. exfiltration (t0)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 1, "at": t0.Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "DNS", "path": "/dns/canary", "route_kind": "dns_decoy",
			},
		}),
		// 8. command_and_control (t0+100ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 2, "at": t0.Add(100 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "SMTP", "path": "/smtp/data", "route_kind": "smtp_decoy",
			},
		}),
		// 7a. collection (t0+200ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 3, "at": t0.Add(200 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "GRPC", "path": "/grpc/rpc", "route_kind": "grpc_decoy",
			},
		}),
		// 7b. collection second event (t0+450ms -> collection duration_ms == 250)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 4, "at": t0.Add(450 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query",
			},
		}),
		// 6. lateral_movement (t0+500ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 5, "at": t0.Add(500 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "SSH", "path": "/ssh/kexinit", "route_kind": "ssh_decoy",
			},
		}),
		// 5. execution (t0+600ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 6, "at": t0.Add(600 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "POST", "path": "/containers/create", "route_kind": "container_api_create",
			},
		}),
		// 4. discovery (t0+700ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 7, "at": t0.Add(700 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "LDAP", "path": "/ldap/search", "route_kind": "ldap_decoy",
			},
		}),
		// 3. initial_access (t0+800ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 8, "at": t0.Add(800 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "POST", "path": "/api/v1/auth/exchange", "route_kind": "auth_exchange",
			},
		}),
		// 2. credential_access (t0+900ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 9, "at": t0.Add(900 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "GET", "path": "/v1/secret/data/prod/db", "route_kind": "vault_secret_data",
			},
		}),
		// 1. reconnaissance (t0+1000ms)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 10, "at": t0.Add(1000 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-9p", "worker_id": "w1",
				"ip": "198.51.100.1", "method": "GET", "path": "/robots.txt", "route_kind": "recon_robots",
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	wantPhases := []struct {
		phase  string
		tactic string
		count  int
		durMS  int64
	}{
		{"reconnaissance", "Reconnaissance", 1, 0},
		{"credential_access", "Credential Access", 1, 0},
		{"initial_access", "Initial Access", 1, 0},
		{"discovery", "Discovery", 1, 0},
		{"execution", "Execution", 1, 0},
		{"lateral_movement", "Lateral Movement", 1, 0},
		{"collection", "Collection", 2, 250},
		{"command_and_control", "Command and Control", 1, 0},
		{"exfiltration", "Exfiltration", 1, 0},
	}

	if len(tl.PhaseSummary) != len(wantPhases) {
		t.Fatalf("PhaseSummary len=%d, want 9: %+v", len(tl.PhaseSummary), tl.PhaseSummary)
	}
	for i, want := range wantPhases {
		got := tl.PhaseSummary[i]
		if got.Phase != want.phase || got.Tactic != want.tactic || got.EventCount != want.count || got.DurationMS != want.durMS {
			t.Errorf("PhaseSummary[%d]=%+v, want phase=%s tactic=%s count=%d dur=%d",
				i, got, want.phase, want.tactic, want.count, want.durMS)
		}
		if got.Protocols == nil || got.MITREIDs == nil {
			t.Errorf("PhaseSummary[%d] has nil slice: %+v", i, got)
		}
	}
	if !slices.Equal(tl.PhaseSummary[6].Protocols, []string{"grpc", "search"}) {
		t.Errorf("collection protocols=%v, want [grpc search]", tl.PhaseSummary[6].Protocols)
	}
	if !slices.Equal(tl.PhaseSummary[6].MITREIDs, []string{"T1213", "T1530"}) {
		t.Errorf("collection mitre_ids=%v, want [T1213 T1530]", tl.PhaseSummary[6].MITREIDs)
	}
}

func TestBuildTimelineEmptyNilAndStrictJSONSchemaKeys(t *testing.T) {
	emptyRep, err := Analyze(strings.NewReader(""))
	if err != nil {
		t.Fatalf("Analyze empty failed: %v", err)
	}

	for _, tc := range []struct {
		name string
		rep  *Report
	}{
		{"nil_report", nil},
		{"empty_report", emptyRep},
	} {
		tl := BuildTimeline(tc.rep)
		if tl.SchemaVersion != TimelineSchemaVersion {
			t.Fatalf("%s: SchemaVersion=%q, want %q", tc.name, tl.SchemaVersion, TimelineSchemaVersion)
		}
		if tl.GeneratedAt != epochZeroRFC3339 {
			t.Fatalf("%s: GeneratedAt=%q, want %q", tc.name, tl.GeneratedAt, epochZeroRFC3339)
		}
		if tl.Campaigns == nil || tl.Events == nil || tl.TokenLineages == nil || tl.PhaseSummary == nil {
			t.Fatalf("%s: nil slice in empty TimelineReport: %+v", tc.name, tl)
		}
		if tl.Meta.EventCount != 0 || tl.Meta.TotalMatchedEvents != 0 || tl.Meta.LineageCount != 0 || tl.Meta.Truncated {
			t.Fatalf("%s: unexpected empty Meta: %+v", tc.name, tl.Meta)
		}

		rawJSON, err := RenderTimelineJSON(tc.rep)
		if err != nil {
			t.Fatalf("%s: RenderTimelineJSON error: %v", tc.name, err)
		}
		// Must never emit JSON null for any array field.
		if strings.Contains(string(rawJSON), ": null") {
			t.Fatalf("%s: RenderTimelineJSON emitted null slice:\n%s", tc.name, string(rawJSON))
		}
		var doc map[string]any
		if err := json.Unmarshal(rawJSON, &doc); err != nil {
			t.Fatalf("%s: invalid JSON: %v", tc.name, err)
		}
		for _, key := range []string{"schema_version", "generated_at", "meta", "campaigns", "events", "lineages", "phase_summary"} {
			if _, ok := doc[key]; !ok {
				t.Errorf("%s: missing top-level JSON key %q", tc.name, key)
			}
		}

		md := RenderTimelineMarkdown(tc.rep)
		for _, want := range []string{
			"# Ouroboros 攻击杀伤链与 HoneyToken 血缘时间线报告",
			"ouroboros-timeline-v1",
			"## 1. 杀伤链阶段耗时分布",
			"## 2. HoneyToken 血缘与跨协议跳链",
			"## 3. 杀伤链事件时间轴",
		} {
			if !strings.Contains(md, want) {
				t.Errorf("%s: RenderTimelineMarkdown missing %q", tc.name, want)
			}
		}
	}

	// Verify EVERY JSON schema key on a populated timeline payload.
	t0 := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	stream := strings.Join([]string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 1, "at": t0, "campaign_id": "camp-schema", "worker_id": "w1", "ip": "198.51.100.1",
				"method": "GET", "path": "/.env", "route_kind": "recon_env", "honeytoken_id": "ht-s1", "token_action": "issued",
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 2, "at": t0.Add(250 * time.Millisecond), "campaign_id": "camp-schema", "worker_id": "w2", "ip": "203.0.113.2",
				"method": "GRPC", "path": "/grpc/rpc", "route_kind": "grpc_decoy", "honeytoken_id": "ht-s1", "token_action": "redeemed", "depth": 1,
			},
		}),
	}, "\n") + "\n"

	rep, err := Analyze(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("Analyze schema fixture failed: %v", err)
	}
	rawJSON, err := RenderTimelineJSON(rep)
	if err != nil {
		t.Fatalf("RenderTimelineJSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), ": null") {
		t.Fatalf("populated RenderTimelineJSON emitted null:\n%s", string(rawJSON))
	}

	var doc map[string]any
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		t.Fatalf("Unmarshal populated timeline JSON: %v", err)
	}
	assertKeys := func(label string, obj map[string]any, want []string) {
		t.Helper()
		for _, k := range want {
			if _, ok := obj[k]; !ok {
				t.Errorf("%s missing JSON key %q (got keys: %v)", label, k, obj)
			}
		}
		if len(obj) != len(want) {
			t.Errorf("%s key count=%d, want %d (obj=%v)", label, len(obj), len(want), obj)
		}
	}

	assertKeys("top", doc, []string{"schema_version", "generated_at", "meta", "campaigns", "events", "lineages", "phase_summary"})
	assertKeys("meta", doc["meta"].(map[string]any), []string{
		"event_count", "total_matched_events", "limit", "truncated",
		"campaign_count", "lineage_count", "cross_worker_hops", "cross_protocol_hops",
		"total_duration_ms", "campaign_filter", "revision",
	})
	eventsArr := doc["events"].([]any)
	assertKeys("events[0]", eventsArr[0].(map[string]any), []string{
		"step", "timestamp", "delta_ms", "campaign_id", "worker_id", "ip", "protocol",
		"phase", "tactic", "route_kind", "action", "severity", "depth", "mitre_ids",
		"token_id", "token_channel", "cross_worker", "cross_protocol", "summary",
	})
	lineagesArr := doc["lineages"].([]any)
	linObj := lineagesArr[0].(map[string]any)
	assertKeys("lineages[0]", linObj, []string{
		"token_id", "campaign_id", "channel", "minted_at", "minted_by", "minted_protocol",
		"redeemed_at", "redeemed_by", "redeemed_protocol", "relay_ms", "cross_worker", "cross_protocol", "hops",
	})
	hopsArr := linObj["hops"].([]any)
	assertKeys("hops[0]", hopsArr[0].(map[string]any), []string{
		"step", "timestamp", "worker_id", "protocol", "action", "route_kind", "delta_ms", "cross_worker", "cross_protocol",
	})
	phasesArr := doc["phase_summary"].([]any)
	assertKeys("phase_summary[0]", phasesArr[0].(map[string]any), []string{
		"phase", "tactic", "event_count", "first_seen", "last_seen", "duration_ms", "protocols", "mitre_ids",
	})
}

func TestBuildTimelineDeserializedReportFallback(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 12, 30, 0, 0, time.UTC)
	stream := strings.Join([]string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 1, "at": t0.Format(time.RFC3339), "campaign_id": "camp-fb", "worker_id": "w-http", "ip": "198.51.100.5",
				"method": "GET", "path": "/.env", "route_kind": "recon_env", "honeytoken_id": "ht-fb-1", "token_action": "issued",
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 2, "at": t0.Add(3 * time.Second).Format(time.RFC3339), "campaign_id": "camp-fb", "worker_id": "w-grpc", "ip": "203.0.113.5",
				"method": "GRPC", "path": "/grpc/rpc", "route_kind": "grpc_decoy", "honeytoken_id": "ht-fb-1", "token_action": "redeemed", "depth": 2,
			},
		}),
	}, "\n") + "\n"

	rep, err := Analyze(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	// Round-trip through JSON to strip unexported timelineRecords and exercise CampaignReport.Timeline fallback.
	var roundTripped Report
	if err := json.Unmarshal(RenderJSON(rep), &roundTripped); err != nil {
		t.Fatalf("Unmarshal Report JSON failed: %v", err)
	}
	if len(roundTripped.timelineRecords) != 0 {
		t.Fatalf("expected stripped timelineRecords after JSON unmarshal")
	}

	tl := BuildTimeline(&roundTripped)
	if tl.Meta.EventCount != 2 || tl.Meta.LineageCount != 1 || tl.Meta.TotalDurationMS != 3000 {
		t.Fatalf("fallback Meta mismatch: %+v", tl.Meta)
	}
	lin := tl.TokenLineages[0]
	if lin.TokenID != "ht-fb-1" || lin.Channel != "env" || lin.RelayMS != 3000 || !lin.CrossWorker || !lin.CrossProtocol {
		t.Fatalf("fallback lineage mismatch: %+v", lin)
	}
}

func TestRenderTimelineMarkdownEscapingAndTableIntegrity(t *testing.T) {
	hostile := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   "2026-12-31T13:00:00Z",
		Campaigns: []CampaignReport{
			{
				CampaignID: "camp|pipe\\slash\n# injected\r\t`bt`<script>alert(1)</script>\x00\x1b[31m",
				Timeline: []TimelineEntry{
					{
						At:           "2026-12-31T13:00:00Z",
						Seq:          1,
						Kind:         "event",
						Source:       "native",
						WorkerID:     "w|1\\a\n<img src=x>",
						IP:           "198.51.100.77",
						Protocol:     "http",
						Method:       "GET",
						Path:         "/.env",
						RouteKind:    "recon_env",
						HoneyTokenID: "ht|1\\tok\n`x`",
						TokenAction:  "issued",
						Summary:      "mint | \\ \n # bad <script>\x00",
					},
					{
						At:           "2026-12-31T13:00:02Z",
						Seq:          2,
						Kind:         "event",
						Source:       "native",
						WorkerID:     "w|2\\b\r\n",
						IP:           "203.0.113.88",
						Protocol:     "grpc",
						Method:       "GRPC",
						Path:         "/grpc/rpc",
						RouteKind:    "grpc_decoy",
						HoneyTokenID: "ht|1\\tok\n`x`",
						TokenAction:  "redeemed",
						Depth:        2,
						Summary:      "redeem | \\| \\\\ \n## inject",
					},
				},
			},
		},
	}

	md := RenderTimelineMarkdown(hostile)
	if strings.Contains(md, "\x00") || strings.Contains(md, "\x1b") {
		t.Fatal("RenderTimelineMarkdown leaked raw control characters")
	}
	if strings.Contains(md, "<script>") || strings.Contains(md, "<img") {
		t.Fatal("RenderTimelineMarkdown leaked unescaped HTML tags")
	}
	if strings.Contains(md, "\n# injected") || strings.Contains(md, "\n## inject") {
		t.Fatal("RenderTimelineMarkdown allowed newline heading injection")
	}
	if !strings.Contains(md, `\|`) || !strings.Contains(md, `\\`) {
		t.Fatal("RenderTimelineMarkdown failed to escape pipes and backslashes")
	}

	// Verify every Markdown table row has exact unescaped pipe count matching its header row.
	var expectedPipes int
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			expectedPipes = 0
			continue
		}
		pipes := countUnescapedPipes(line)
		if expectedPipes == 0 {
			expectedPipes = pipes
		} else if pipes != expectedPipes {
			t.Errorf("broken Markdown table row (got %d unescaped pipes, want %d): %s", pipes, expectedPipes, line)
		}
	}
}

func countUnescapedPipes(line string) int {
	count := 0
	escaped := false
	for i := 0; i < len(line); i++ {
		if escaped {
			escaped = false
			continue
		}
		if line[i] == '\\' {
			escaped = true
			continue
		}
		if line[i] == '|' {
			count++
		}
	}
	return count
}

func TestBuildTimelineDeterminismAndConcurrencyRace(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 13, 15, 0, 0, time.UTC)
	lines := []string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 1, "at": t0.Format(time.RFC3339Nano), "campaign_id": "camp-det", "worker_id": "w1", "ip": "198.51.100.1",
				"method": "GET", "path": "/.env", "route_kind": "recon_env", "honeytoken_id": "ht-det-1", "token_action": "issued",
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 2, "at": t0.Add(120 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-det", "worker_id": "w2", "ip": "203.0.113.2",
				"method": "SSH", "path": "/ssh/kexinit", "route_kind": "ssh_decoy", "honeytoken_id": "ht-det-1", "token_action": "redeemed", "depth": 1,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 3, "at": t0.Add(340 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-det", "worker_id": "w3", "ip": "203.0.113.3",
				"method": "GRPC", "path": "/grpc/rpc", "route_kind": "grpc_decoy", "honeytoken_id": "ht-det-1", "token_action": "redeemed", "depth": 2,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq": 1, "event_seq": 3, "at": t0.Add(340 * time.Millisecond).Format(time.RFC3339Nano), "campaign_id": "camp-det", "worker_id": "w3",
				"ip": "203.0.113.3", "rule": "multi_worker_correlation", "severity": "critical", "honeytoken_id": "ht-det-1", "depth": 2,
				"summary": "跨协议 Worker w3 (gRPC) 兑现诱饵凭据 ht-det-1（渠道 env）",
			},
		}),
	}

	// Forward vs reversed input order must yield byte-for-byte identical JSON and Markdown.
	repFwd, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze forward failed: %v", err)
	}
	revLines := slices.Clone(lines)
	slices.Reverse(revLines)
	repRev, err := Analyze(strings.NewReader(strings.Join(revLines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze reversed failed: %v", err)
	}

	jFwd, err := RenderTimelineJSON(repFwd)
	if err != nil {
		t.Fatalf("RenderTimelineJSON forward failed: %v", err)
	}
	jRev, err := RenderTimelineJSON(repRev)
	if err != nil {
		t.Fatalf("RenderTimelineJSON reversed failed: %v", err)
	}
	if !bytes.Equal(jFwd, jRev) {
		t.Fatalf("RenderTimelineJSON diverged on permuted input:\nFWD:\n%s\nREV:\n%s", jFwd, jRev)
	}

	mdFwd := RenderTimelineMarkdown(repFwd)
	mdRev := RenderTimelineMarkdown(repRev)
	if mdFwd != mdRev {
		t.Fatalf("RenderTimelineMarkdown diverged on permuted input")
	}

	// Concurrent read-only safety on shared *Report under -race.
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gotJSON, err := RenderTimelineJSON(repFwd)
			if err != nil {
				errs <- err.Error()
				return
			}
			if !bytes.Equal(gotJSON, jFwd) {
				errs <- "concurrent RenderTimelineJSON mismatch"
				return
			}
			if gotMD := RenderTimelineMarkdown(repFwd); gotMD != mdFwd {
				errs <- "concurrent RenderTimelineMarkdown mismatch"
				return
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

func TestBuildTimelineTruncationBound(t *testing.T) {
	var buf bytes.Buffer
	total := MaxOfflineTimelineEvents + 25
	for i := 0; i < total; i++ {
		fmt.Fprintf(&buf, `{"record_type":"event","event":{"seq":%d,"at":"2026-12-31T14:00:00Z","campaign_id":"camp-trunc","worker_id":"w1","ip":"198.51.100.9","method":"GRPC","path":"/grpc/rpc","route_kind":"grpc_decoy"}}`+"\n", i+1)
	}
	rep, err := Analyze(&buf)
	if err != nil {
		t.Fatalf("Analyze truncation fixture failed: %v", err)
	}
	tl := BuildTimeline(rep)
	if !tl.Meta.Truncated || tl.Meta.EventCount != MaxOfflineTimelineEvents || tl.Meta.TotalMatchedEvents != total || tl.Meta.Limit != MaxOfflineTimelineEvents {
		t.Fatalf("unexpected truncation Meta: %+v (want truncated=true, count=%d, matched=%d)", tl.Meta, MaxOfflineTimelineEvents, total)
	}
	if len(tl.Events) != MaxOfflineTimelineEvents {
		t.Fatalf("len(Events)=%d, want %d", len(tl.Events), MaxOfflineTimelineEvents)
	}
	md := RenderTimelineMarkdown(rep)
	if !strings.Contains(md, "已达上限") {
		t.Errorf("RenderTimelineMarkdown missing truncation note")
	}
}

func TestBuildTimelineMQTTAndAgentTrapPhasesAndLineage(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 14, 30, 0, 0, time.UTC)

	lines := []string{
		// Step 1: AI Agent Trap discovery mints Channel 36 token ht-agent-36 (Reconnaissance)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-agent",
				"ip":            "198.51.100.41",
				"user_agent":    "python-httpx/0.27.2",
				"method":        "GET",
				"path":          "/.well-known/agent.json",
				"honeytoken_id": "ht-agent-36",
				"token_action":  "issued",
				"token_channel": "agent_trap",
				"route_kind":    "agent_trap_card",
				"depth":         0,
				"status":        200,
				"bytes":         820,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Companion signal for seq 1 carrying Chinese channel summary
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           1,
				"event_seq":     1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-agent",
				"ip":            "198.51.100.41",
				"rule":          "honeytoken_issued",
				"severity":      "low",
				"summary":       "已签发 agent_trap 渠道诱饵凭据 ht-agent-36（深度 0）",
				"honeytoken_id": "ht-agent-36",
				"depth":         0,
			},
		}),
		// Step 2: MQTT broker probe relays ht-agent-36 (Collection, cross-worker + cross-protocol)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(180 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-mqtt",
				"ip":            "203.0.113.42",
				"user_agent":    "mqtt-client/paho-2.1",
				"method":        "MQTT",
				"path":          "/mqtt/connect",
				"honeytoken_id": "ht-agent-36",
				"token_action":  "redeemed",
				"route_kind":    "mqtt_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         256,
			},
		}),
		// Step 3: HTTP worker redeems ht-agent-36 (final hop of agent_trap -> mqtt -> http)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(420 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-http-agent",
				"ip":            "203.0.113.43",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-agent-36",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         2,
				"status":        200,
				"bytes":         310,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 4: MQTT broker mints Channel 35 token ht-mqtt-35 on retained topic subscribe (Collection)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           4,
				"at":            t0.Add(500 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-mqtt",
				"ip":            "203.0.113.42",
				"user_agent":    "mqtt-client/paho-2.1",
				"method":        "MQTT",
				"path":          "/mqtt/subscribe",
				"honeytoken_id": "ht-mqtt-35",
				"token_action":  "issued",
				"route_kind":    "mqtt_decoy",
				"depth":         2,
				"status":        200,
				"bytes":         640,
			},
		}),
		// Step 5: SSH intermediate relay for ht-mqtt-35
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           5,
				"at":            t0.Add(650 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-ssh-relay",
				"ip":            "203.0.113.44",
				"method":        "SSH",
				"path":          "/ssh/kexinit",
				"honeytoken_id": "ht-mqtt-35",
				"token_action":  "redeemed",
				"route_kind":    "ssh_decoy",
				"depth":         3,
				"status":        200,
				"bytes":         192,
			},
		}),
		// Step 6: HTTP final redemption for ht-mqtt-35 (mqtt -> ssh -> http)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           6,
				"at":            t0.Add(900 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-chain",
				"worker_id":     "w-http-mqtt",
				"ip":            "203.0.113.45",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-mqtt-35",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         4,
				"status":        200,
				"bytes":         384,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 7: Standalone correlation signal without mint event for MQTT Channel 35 -> HTTP
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           2,
				"at":            t0.Add(1100 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-offline",
				"worker_id":     "w-http-live",
				"ip":            "203.0.113.46",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-live (HTTP) 兑现诱饵凭据 ht-mqtt-orphan（渠道 mqtt）",
				"honeytoken_id": "ht-mqtt-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-mqtt-origin", "action": "honeytoken_issued", "object": "ht-mqtt-orphan"},
					{"step": 1, "worker_id": "w-http-live", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
		// Step 8: Standalone correlation signal without mint event for Agent Trap Channel 36 -> HTTP
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           3,
				"at":            t0.Add(1250 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v64-offline",
				"worker_id":     "w-http-live-2",
				"ip":            "203.0.113.47",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-live-2 (HTTP) 兑现诱饵凭据 ht-agent-orphan（渠道 agent_trap）",
				"honeytoken_id": "ht-agent-orphan",
				"token_channel": "agent_trap",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-agent-origin", "action": "honeytoken_issued", "object": "ht-agent-orphan"},
					{"step": 1, "worker_id": "w-http-live-2", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	// 1. Verify phase classifications: agent_trap -> reconnaissance, mqtt -> collection.
	if len(tl.Events) != 8 {
		t.Fatalf("EventCount=%d, want 8", len(tl.Events))
	}
	if tl.Events[0].Protocol != "agent_trap" || tl.Events[0].Phase != "reconnaissance" || tl.Events[0].Tactic != "Reconnaissance" || tl.Events[0].Action != "mint" || tl.Events[0].TokenChannel != "agent_trap" {
		t.Errorf("Events[0] (agent_trap mint) mismatch: %+v", tl.Events[0])
	}
	if !slices.Contains(tl.Events[0].MITREIDs, "T1592") || !slices.Contains(tl.Events[0].MITREIDs, "T1595") || slices.Contains(tl.Events[0].MITREIDs, "T1213") {
		t.Errorf("Events[0] MITREIDs=%v, want T1592+T1595 without T1213", tl.Events[0].MITREIDs)
	}
	if tl.Events[1].Protocol != "mqtt" || tl.Events[1].Phase != "collection" || tl.Events[1].Tactic != "Collection" || tl.Events[1].Action != "relay" || !tl.Events[1].CrossWorker || !tl.Events[1].CrossProtocol {
		t.Errorf("Events[1] (mqtt relay) mismatch: %+v", tl.Events[1])
	}
	if !slices.Contains(tl.Events[1].MITREIDs, "T1213") || !slices.Contains(tl.Events[1].MITREIDs, "T1078") || slices.Contains(tl.Events[1].MITREIDs, "T1530") {
		t.Errorf("Events[1] MITREIDs=%v, want T1213+T1078 without T1530", tl.Events[1].MITREIDs)
	}
	if tl.Events[3].Protocol != "mqtt" || tl.Events[3].Phase != "collection" || tl.Events[3].Tactic != "Collection" || tl.Events[3].Action != "mint" || tl.Events[3].TokenChannel != "mqtt" {
		t.Errorf("Events[3] (mqtt mint) mismatch: %+v", tl.Events[3])
	}

	// Verify fallback resolveKillChainPhase (when MITRE IDs are empty) aligns identically.
	if p, tac := resolveKillChainPhase(nil, "mqtt", "mqtt_decoy", "issued", ""); p != "collection" || tac != "Collection" {
		t.Errorf("fallback mqtt phase=%s/%s, want collection/Collection", p, tac)
	}
	if p, tac := resolveKillChainPhase(nil, "agent_trap", "agent_trap_card", "issued", "honeytoken_issued"); p != "reconnaissance" || tac != "Reconnaissance" {
		t.Errorf("fallback agent_trap phase=%s/%s, want reconnaissance/Reconnaissance", p, tac)
	}

	// 2. Verify PhaseSummary canonical ordering and protocol membership.
	phaseByID := make(map[string]PhaseSummaryEntry, len(tl.PhaseSummary))
	prevIdx := -1
	for _, ps := range tl.PhaseSummary {
		phaseByID[ps.Phase] = ps
		idx := killChainPhaseIndex[ps.Phase]
		if idx <= prevIdx {
			t.Errorf("PhaseSummary out of canonical order at %s", ps.Phase)
		}
		prevIdx = idx
	}
	if ps, ok := phaseByID["reconnaissance"]; !ok || !slices.Contains(ps.Protocols, "agent_trap") || !slices.Contains(ps.MITREIDs, "T1592") || !slices.Contains(ps.MITREIDs, "T1595") {
		t.Errorf("reconnaissance phase summary mismatch: %+v", ps)
	}
	if ps, ok := phaseByID["collection"]; !ok || !slices.Contains(ps.Protocols, "mqtt") || !slices.Contains(ps.MITREIDs, "T1213") || ps.DurationMS != 320 {
		t.Errorf("collection phase summary mismatch (want mqtt/T1213/dur=320): %+v", ps)
	}

	// 3. Verify all 4 cross-protocol TokenLineages.
	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}

	// agent_trap -> mqtt -> http (3 hops: mint -> relay -> redeem)
	lAgent, ok := linByID["ht-agent-36"]
	if !ok {
		t.Fatalf("missing lineage for ht-agent-36: %+v", tl.TokenLineages)
	}
	if lAgent.Channel != "agent_trap" || lAgent.MintedBy != "w-agent" || lAgent.MintedProtocol != "agent_trap" ||
		lAgent.RedeemedBy != "w-http-agent" || lAgent.RedeemedProtocol != "http" ||
		lAgent.RelayMS != 420 || !lAgent.CrossWorker || !lAgent.CrossProtocol {
		t.Fatalf("ht-agent-36 lineage mismatch: %+v", lAgent)
	}
	if len(lAgent.Hops) != 3 || lAgent.Hops[0].Action != "mint" || lAgent.Hops[0].Protocol != "agent_trap" ||
		lAgent.Hops[1].Action != "relay" || lAgent.Hops[1].Protocol != "mqtt" ||
		lAgent.Hops[2].Action != "redeem" || lAgent.Hops[2].Protocol != "http" {
		t.Fatalf("ht-agent-36 hops mismatch: %+v", lAgent.Hops)
	}

	// mqtt -> ssh -> http (3 hops: mint -> relay -> redeem)
	lMQTT, ok := linByID["ht-mqtt-35"]
	if !ok {
		t.Fatalf("missing lineage for ht-mqtt-35: %+v", tl.TokenLineages)
	}
	if lMQTT.Channel != "mqtt" || lMQTT.MintedBy != "w-mqtt" || lMQTT.MintedProtocol != "mqtt" ||
		lMQTT.RedeemedBy != "w-http-mqtt" || lMQTT.RedeemedProtocol != "http" ||
		lMQTT.RelayMS != 400 || !lMQTT.CrossWorker || !lMQTT.CrossProtocol {
		t.Fatalf("ht-mqtt-35 lineage mismatch: %+v", lMQTT)
	}
	if len(lMQTT.Hops) != 3 || lMQTT.Hops[0].Action != "mint" || lMQTT.Hops[0].Protocol != "mqtt" ||
		lMQTT.Hops[1].Action != "relay" || lMQTT.Hops[1].Protocol != "ssh" ||
		lMQTT.Hops[2].Action != "redeem" || lMQTT.Hops[2].Protocol != "http" {
		t.Fatalf("ht-mqtt-35 hops mismatch: %+v", lMQTT.Hops)
	}

	// Orphan mqtt -> http (without mint event, backfilled via channelToProtocol)
	lMQTTOrphan, ok := linByID["ht-mqtt-orphan"]
	if !ok {
		t.Fatalf("missing lineage for ht-mqtt-orphan")
	}
	if lMQTTOrphan.Channel != "mqtt" || lMQTTOrphan.MintedBy != "w-mqtt-origin" || lMQTTOrphan.MintedProtocol != "mqtt" ||
		lMQTTOrphan.RedeemedBy != "w-http-live" || lMQTTOrphan.RedeemedProtocol != "http" ||
		!lMQTTOrphan.CrossWorker || !lMQTTOrphan.CrossProtocol {
		t.Fatalf("ht-mqtt-orphan lineage mismatch: %+v", lMQTTOrphan)
	}

	// Orphan agent_trap -> http (without mint event, backfilled via channelToProtocol)
	lAgentOrphan, ok := linByID["ht-agent-orphan"]
	if !ok {
		t.Fatalf("missing lineage for ht-agent-orphan")
	}
	if lAgentOrphan.Channel != "agent_trap" || lAgentOrphan.MintedBy != "w-agent-origin" || lAgentOrphan.MintedProtocol != "agent_trap" ||
		lAgentOrphan.RedeemedBy != "w-http-live-2" || lAgentOrphan.RedeemedProtocol != "http" ||
		!lAgentOrphan.CrossWorker || !lAgentOrphan.CrossProtocol {
		t.Fatalf("ht-agent-orphan lineage mismatch: %+v", lAgentOrphan)
	}

	// 4. Verify JSON & Markdown rendering determinism + content + table integrity.
	rawJSON, err := RenderTimelineJSON(rep)
	if err != nil {
		t.Fatalf("RenderTimelineJSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), ": null") {
		t.Fatalf("RenderTimelineJSON emitted null:\n%s", string(rawJSON))
	}
	for _, want := range []string{`"mqtt"`, `"agent_trap"`, `"ht-mqtt-35"`, `"ht-agent-36"`, `"collection"`, `"reconnaissance"`} {
		if !strings.Contains(string(rawJSON), want) {
			t.Errorf("RenderTimelineJSON missing %s", want)
		}
	}

	md := RenderTimelineMarkdown(rep)
	for _, want := range []string{
		"w-agent@agent_trap",
		"w-mqtt@mqtt",
		"w-http-agent@http",
		"w-http-mqtt@http",
		"ht-agent-36",
		"ht-mqtt-35",
		"reconnaissance",
		"collection",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderTimelineMarkdown missing %q", want)
		}
	}
	var expectedPipes int
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			expectedPipes = 0
			continue
		}
		pipes := countUnescapedPipes(line)
		if expectedPipes == 0 {
			expectedPipes = pipes
		} else if pipes != expectedPipes {
			t.Errorf("broken Markdown table row (got %d unescaped pipes, want %d): %s", pipes, expectedPipes, line)
		}
	}

	// 5. Verify deserialized JSON Report fallback preserves mqtt & agent_trap channels/lineages.
	var roundTripped Report
	if err := json.Unmarshal(RenderJSON(rep), &roundTripped); err != nil {
		t.Fatalf("Unmarshal Report JSON failed: %v", err)
	}
	tlFB := BuildTimeline(&roundTripped)
	fbByID := make(map[string]TokenLineage, len(tlFB.TokenLineages))
	for _, lin := range tlFB.TokenLineages {
		fbByID[lin.TokenID] = lin
	}
	if fb := fbByID["ht-mqtt-35"]; fb.Channel != "mqtt" || fb.MintedProtocol != "mqtt" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-mqtt-35 mismatch: %+v", fb)
	}
	if fb := fbByID["ht-agent-36"]; fb.Channel != "agent_trap" || fb.MintedProtocol != "agent_trap" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-agent-36 mismatch: %+v", fb)
	}
}

func TestBuildTimelineSOCKS5LateralFloorAndCrossProtocolLineage(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)

	lines := []string{
		// Step 1: HTTP /.env mints ht-env-socks (Reconnaissance / Credential Access)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-socks",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.71",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-env-socks",
				"token_action":  "issued",
				"token_channel": "env",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Step 2: SOCKS5 CONNECT redeems ht-env-socks WITH exploit_probe_captured (T1190 + T1078)
		// Must STILL map deterministically to lateral_movement / Lateral Movement via floor!
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(120 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-socks",
				"worker_id":     "w-socks",
				"ip":            "203.0.113.72",
				"user_agent":    "socks5-client/internal_rfc1918",
				"method":        "SOCKS5",
				"path":          "/socks5/connect",
				"honeytoken_id": "ht-env-socks",
				"token_action":  "redeemed",
				"route_kind":    "socks_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         256,
				"signals":       []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
		}),
		// Companion exploit_probe_captured signal for seq 2
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           1,
				"event_seq":     2,
				"at":            t0.Add(120 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-socks",
				"worker_id":     "w-socks",
				"ip":            "203.0.113.72",
				"rule":          "exploit_probe_captured",
				"severity":      "medium",
				"summary":       "SOCKS5 pivot probe captured",
				"honeytoken_id": "ht-env-socks",
				"depth":         1,
			},
		}),
		// Step 3: SOCKS5 IMDS probe mints Channel 37 token ht-socks-37 (T1552.005 + T1190)
		// Must STILL map deterministically to lateral_movement / Lateral Movement via floor!
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(300 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-socks",
				"worker_id":     "w-socks",
				"ip":            "203.0.113.72",
				"user_agent":    "socks5-client/imds",
				"method":        "SOCKS5",
				"path":          "/socks5/imds",
				"honeytoken_id": "ht-socks-37",
				"token_action":  "issued",
				"route_kind":    "socks_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         640,
				"signals":       []string{"exploit_probe_captured", "honeytoken_issued"},
			},
		}),
		// Companion honeytoken_issued signal carrying Chinese socks5 channel summary
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           2,
				"event_seq":     3,
				"at":            t0.Add(300 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-socks",
				"worker_id":     "w-socks",
				"ip":            "203.0.113.72",
				"rule":          "honeytoken_issued",
				"severity":      "low",
				"summary":       "已签发 socks5 渠道诱饵凭据 ht-socks-37（深度 1）",
				"honeytoken_id": "ht-socks-37",
				"depth":         1,
			},
		}),
		// Step 4: HTTP worker redeems Channel 37 token ht-socks-37 (socks5 -> http cross-protocol lineage)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           4,
				"at":            t0.Add(550 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-socks",
				"worker_id":     "w-http-pivot",
				"ip":            "203.0.113.73",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-socks-37",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         2,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 5: Standalone orphan correlation signal for Channel 37 (socks5 -> http without mint event)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           3,
				"at":            t0.Add(750 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v71-orphan",
				"worker_id":     "w-http-orphan",
				"ip":            "203.0.113.74",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-orphan (HTTP) 兑现诱饵凭据 ht-socks-orphan（渠道 socks5）",
				"honeytoken_id": "ht-socks-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-socks-origin", "action": "honeytoken_issued", "object": "ht-socks-orphan"},
					{"step": 1, "worker_id": "w-http-orphan", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	if len(tl.Events) != 5 {
		t.Fatalf("EventCount=%d, want 5", len(tl.Events))
	}

	// 1. Verify BOTH SOCKS5 events (connect with T1190+T1078, imds with T1552.005+T1190)
	//    deterministically land in lateral_movement / Lateral Movement.
	evConn := tl.Events[1]
	if evConn.Protocol != "socks5" || evConn.Phase != "lateral_movement" || evConn.Tactic != "Lateral Movement" ||
		evConn.Action != "redeem" || !evConn.CrossWorker || !evConn.CrossProtocol {
		t.Errorf("Events[1] (socks5 connect) mismatch: %+v", evConn)
	}
	if !slices.Contains(evConn.MITREIDs, "T1190") || !slices.Contains(evConn.MITREIDs, "T1078") {
		t.Errorf("Events[1] MITREIDs=%v, want T1190 and T1078", evConn.MITREIDs)
	}
	for _, badID := range []string{"T1021.004", "T1213", "T1530", "T1555.006", "T1552.005"} {
		if slices.Contains(evConn.MITREIDs, badID) {
			t.Errorf("Events[1] MITREIDs=%v MUST NOT contain %s", evConn.MITREIDs, badID)
		}
	}

	evIMDS := tl.Events[2]
	if evIMDS.Protocol != "socks5" || evIMDS.Phase != "lateral_movement" || evIMDS.Tactic != "Lateral Movement" ||
		evIMDS.Action != "mint" || evIMDS.TokenChannel != "socks5" {
		t.Errorf("Events[2] (socks5 imds) mismatch: %+v", evIMDS)
	}
	if !slices.Contains(evIMDS.MITREIDs, "T1190") || !slices.Contains(evIMDS.MITREIDs, "T1552.005") {
		t.Errorf("Events[2] MITREIDs=%v, want T1190 and T1552.005", evIMDS.MITREIDs)
	}
	for _, badID := range []string{"T1021.004", "T1213", "T1530", "T1555.006"} {
		if slices.Contains(evIMDS.MITREIDs, badID) {
			t.Errorf("Events[2] MITREIDs=%v MUST NOT contain %s", evIMDS.MITREIDs, badID)
		}
	}

	// 2. Direct unit verification of resolveKillChainPhase floor (with MITRE) and fallback (without MITRE).
	phaseCases := []struct {
		name       string
		mitreIDs   []string
		proto      string
		routeKind  string
		tokAction  string
		rule       string
		wantPhase  string
		wantTactic string
	}{
		{"floor_t1190_proto", []string{"T1190"}, "socks5", "socks_decoy", "", "exploit_probe_captured", "lateral_movement", "Lateral Movement"},
		{"floor_imds_t1552005_t1190_t1078", []string{"T1552.005", "T1190", "T1078"}, "socks5", "socks_decoy", "redeemed", "", "lateral_movement", "Lateral Movement"},
		{"floor_rk_only", []string{"T1190"}, "", "socks_decoy", "", "", "lateral_movement", "Lateral Movement"},
		{"fallback_no_mitre_proto", nil, "socks5", "socks_decoy", "issued", "", "lateral_movement", "Lateral Movement"},
		{"fallback_no_mitre_rk_only", nil, "", "socks_decoy", "", "", "lateral_movement", "Lateral Movement"},
		{"non_socks_imds_unchanged", []string{"T1552.005"}, "http", "cloud_meta_iam", "", "", "credential_access", "Credential Access"},
	}
	for _, tc := range phaseCases {
		gotPhase, gotTactic := resolveKillChainPhase(tc.mitreIDs, tc.proto, tc.routeKind, tc.tokAction, tc.rule)
		if gotPhase != tc.wantPhase || gotTactic != tc.wantTactic {
			t.Errorf("%s: resolveKillChainPhase=%s/%s, want %s/%s", tc.name, gotPhase, gotTactic, tc.wantPhase, tc.wantTactic)
		}
	}

	// 3. Verify PhaseSummary canonical order and lateral_movement aggregation.
	phaseByID := make(map[string]PhaseSummaryEntry, len(tl.PhaseSummary))
	prevIdx := -1
	for _, ps := range tl.PhaseSummary {
		phaseByID[ps.Phase] = ps
		idx := killChainPhaseIndex[ps.Phase]
		if idx <= prevIdx {
			t.Errorf("PhaseSummary out of canonical order at %s", ps.Phase)
		}
		prevIdx = idx
	}
	if ps, ok := phaseByID["lateral_movement"]; !ok || ps.EventCount != 2 || ps.DurationMS != 180 ||
		!slices.Contains(ps.Protocols, "socks5") || !slices.Contains(ps.MITREIDs, "T1190") || !slices.Contains(ps.MITREIDs, "T1552.005") {
		t.Errorf("lateral_movement phase summary mismatch: %+v", ps)
	}

	// 4. Verify cross-protocol TokenLineages: env(http)->socks5, socks5->http, and orphan socks5->http.
	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}

	lEnvToSocks, ok := linByID["ht-env-socks"]
	if !ok {
		t.Fatalf("missing lineage for ht-env-socks: %+v", tl.TokenLineages)
	}
	if lEnvToSocks.Channel != "env" || lEnvToSocks.MintedProtocol != "http" || lEnvToSocks.RedeemedProtocol != "socks5" ||
		lEnvToSocks.RelayMS != 120 || !lEnvToSocks.CrossWorker || !lEnvToSocks.CrossProtocol {
		t.Fatalf("ht-env-socks lineage mismatch: %+v", lEnvToSocks)
	}

	lSocksToHTTP, ok := linByID["ht-socks-37"]
	if !ok {
		t.Fatalf("missing lineage for ht-socks-37: %+v", tl.TokenLineages)
	}
	if lSocksToHTTP.Channel != "socks5" || lSocksToHTTP.MintedBy != "w-socks" || lSocksToHTTP.MintedProtocol != "socks5" ||
		lSocksToHTTP.RedeemedBy != "w-http-pivot" || lSocksToHTTP.RedeemedProtocol != "http" ||
		lSocksToHTTP.RelayMS != 250 || !lSocksToHTTP.CrossWorker || !lSocksToHTTP.CrossProtocol {
		t.Fatalf("ht-socks-37 lineage mismatch: %+v", lSocksToHTTP)
	}
	if len(lSocksToHTTP.Hops) != 2 || lSocksToHTTP.Hops[0].Action != "mint" || lSocksToHTTP.Hops[0].Protocol != "socks5" ||
		lSocksToHTTP.Hops[1].Action != "redeem" || lSocksToHTTP.Hops[1].Protocol != "http" {
		t.Fatalf("ht-socks-37 hops mismatch: %+v", lSocksToHTTP.Hops)
	}

	lOrphan, ok := linByID["ht-socks-orphan"]
	if !ok {
		t.Fatalf("missing lineage for ht-socks-orphan")
	}
	if lOrphan.Channel != "socks5" || lOrphan.MintedBy != "w-socks-origin" || lOrphan.MintedProtocol != "socks5" ||
		lOrphan.RedeemedBy != "w-http-orphan" || lOrphan.RedeemedProtocol != "http" ||
		!lOrphan.CrossWorker || !lOrphan.CrossProtocol {
		t.Fatalf("ht-socks-orphan lineage mismatch: %+v", lOrphan)
	}

	// 5. Verify JSON & Markdown rendering and deserialized Report fallback.
	rawJSON, err := RenderTimelineJSON(rep)
	if err != nil {
		t.Fatalf("RenderTimelineJSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), ": null") {
		t.Fatalf("RenderTimelineJSON emitted null:\n%s", string(rawJSON))
	}
	for _, want := range []string{`"socks5"`, `"lateral_movement"`, `"ht-socks-37"`, `"T1552.005"`} {
		if !strings.Contains(string(rawJSON), want) {
			t.Errorf("RenderTimelineJSON missing %s", want)
		}
	}

	md := RenderTimelineMarkdown(rep)
	for _, want := range []string{"w-socks@socks5", "w-http-pivot@http", "ht-socks-37", "lateral_movement"} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderTimelineMarkdown missing %q", want)
		}
	}
	var expectedPipes int
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			expectedPipes = 0
			continue
		}
		pipes := countUnescapedPipes(line)
		if expectedPipes == 0 {
			expectedPipes = pipes
		} else if pipes != expectedPipes {
			t.Errorf("broken Markdown table row (got %d unescaped pipes, want %d): %s", pipes, expectedPipes, line)
		}
	}

	var roundTripped Report
	if err := json.Unmarshal(RenderJSON(rep), &roundTripped); err != nil {
		t.Fatalf("Unmarshal Report JSON failed: %v", err)
	}
	tlFB := BuildTimeline(&roundTripped)
	fbByID := make(map[string]TokenLineage, len(tlFB.TokenLineages))
	for _, lin := range tlFB.TokenLineages {
		fbByID[lin.TokenID] = lin
	}
	if fb := fbByID["ht-socks-37"]; fb.Channel != "socks5" || fb.MintedProtocol != "socks5" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-socks-37 mismatch: %+v", fb)
	}
	for _, ev := range tlFB.Events {
		if ev.Protocol == "socks5" && (ev.Phase != "lateral_movement" || ev.Tactic != "Lateral Movement") {
			t.Errorf("fallback socks5 event phase mismatch: %+v", ev)
		}
	}
}

func TestBuildTimelineMongoDBPhaseAndLineage(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)

	lines := []string{
		// Step 1: HTTP /.env mints ht-env-mongo (Reconnaissance / Credential Access)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-mongo",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.81",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-env-mongo",
				"token_action":  "issued",
				"token_channel": "env",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Step 2: MongoDB SASL auth redeems ht-env-mongo -> T1213 + T1078 (+T1190), NO T1530 -> collection / Collection
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(150 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-mongo",
				"worker_id":     "w-mongo",
				"ip":            "203.0.113.82",
				"user_agent":    "mongo-client/mongosh-2.3.0",
				"method":        "MONGODB",
				"path":          "/mongodb/auth",
				"honeytoken_id": "ht-env-mongo",
				"token_action":  "redeemed",
				"route_kind":    "mongo_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         256,
				"signals":       []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
		}),
		// Companion exploit_probe_captured signal for seq 2
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           1,
				"event_seq":     2,
				"at":            t0.Add(150 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-mongo",
				"worker_id":     "w-mongo",
				"ip":            "203.0.113.82",
				"rule":          "exploit_probe_captured",
				"severity":      "medium",
				"summary":       "MongoDB Wire SASL auth probe captured",
				"honeytoken_id": "ht-env-mongo",
				"depth":         1,
			},
		}),
		// Step 3: MongoDB find mints Channel 38 token ht-mongo-38 -> T1213, NO T1530 -> collection / Collection
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(350 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-mongo",
				"worker_id":     "w-mongo",
				"ip":            "203.0.113.82",
				"user_agent":    "mongo-client/mongosh-2.3.0",
				"method":        "MONGODB",
				"path":          "/mongodb/find",
				"honeytoken_id": "ht-mongo-38",
				"token_action":  "issued",
				"route_kind":    "mongo_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         640,
				"signals":       []string{"exploit_probe_captured", "honeytoken_issued"},
			},
		}),
		// Companion honeytoken_issued signal carrying Chinese mongodb channel summary
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           2,
				"event_seq":     3,
				"at":            t0.Add(350 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-mongo",
				"worker_id":     "w-mongo",
				"ip":            "203.0.113.82",
				"rule":          "honeytoken_issued",
				"severity":      "low",
				"summary":       "已签发 mongodb 渠道诱饵凭据 ht-mongo-38（深度 1）",
				"honeytoken_id": "ht-mongo-38",
				"depth":         1,
			},
		}),
		// Step 4: MongoDB write probe without token -> Action == "probe", Phase == "collection"
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         4,
				"at":          t0.Add(450 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id": "camp-v72-mongo",
				"worker_id":   "w-mongo",
				"ip":          "203.0.113.82",
				"user_agent":  "mongo-client/mongosh-2.3.0",
				"method":      "MONGODB",
				"path":        "/mongodb/write",
				"route_kind":  "mongo_decoy",
				"depth":       1,
				"status":      200,
				"bytes":       128,
			},
		}),
		// Step 5: HTTP worker redeems Channel 38 token ht-mongo-38 (mongodb -> http cross-protocol lineage)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           5,
				"at":            t0.Add(700 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-mongo",
				"worker_id":     "w-http-pivot",
				"ip":            "203.0.113.83",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-mongo-38",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         2,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 6: Standalone orphan correlation signal for Channel 38 (mongodb -> http without mint event)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           3,
				"at":            t0.Add(900 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v72-orphan",
				"worker_id":     "w-http-orphan",
				"ip":            "203.0.113.84",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-orphan (HTTP) 兑现诱饵凭据 ht-mongo-orphan（渠道 mongodb）",
				"honeytoken_id": "ht-mongo-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-mongo-origin", "action": "honeytoken_issued", "object": "ht-mongo-orphan"},
					{"step": 1, "worker_id": "w-http-orphan", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	if len(tl.Events) != 6 {
		t.Fatalf("EventCount=%d, want 6", len(tl.Events))
	}

	// 1. Verify MongoDB auth redeem (T1213 + T1078), find mint (T1213), and write probe (T1213)
	//    all land in collection / Collection without falsely triggering T1530.
	evAuth := tl.Events[1]
	if evAuth.Protocol != "mongodb" || evAuth.Phase != "collection" || evAuth.Tactic != "Collection" ||
		evAuth.Action != "redeem" || !evAuth.CrossWorker || !evAuth.CrossProtocol {
		t.Errorf("Events[1] (mongodb auth) mismatch: %+v", evAuth)
	}
	if !slices.Contains(evAuth.MITREIDs, "T1213") || !slices.Contains(evAuth.MITREIDs, "T1078") || slices.Contains(evAuth.MITREIDs, "T1530") {
		t.Errorf("Events[1] MITREIDs=%v, want T1213 and T1078 without T1530", evAuth.MITREIDs)
	}

	evFind := tl.Events[2]
	if evFind.Protocol != "mongodb" || evFind.Phase != "collection" || evFind.Tactic != "Collection" ||
		evFind.Action != "mint" || evFind.TokenChannel != "mongodb" {
		t.Errorf("Events[2] (mongodb find) mismatch: %+v", evFind)
	}
	if !slices.Contains(evFind.MITREIDs, "T1213") || slices.Contains(evFind.MITREIDs, "T1530") {
		t.Errorf("Events[2] MITREIDs=%v, want T1213 without T1530", evFind.MITREIDs)
	}

	evWrite := tl.Events[3]
	if evWrite.Protocol != "mongodb" || evWrite.Phase != "collection" || evWrite.Tactic != "Collection" ||
		evWrite.Action != "probe" {
		t.Errorf("Events[3] (mongodb write probe) mismatch: %+v", evWrite)
	}
	if !slices.Contains(evWrite.MITREIDs, "T1213") || slices.Contains(evWrite.MITREIDs, "T1530") {
		t.Errorf("Events[3] MITREIDs=%v, want T1213 without T1530", evWrite.MITREIDs)
	}

	// 2. Direct unit verification of resolveKillChainPhase, inferChannelFromRecord, and channelToProtocol.
	phaseCases := []struct {
		name       string
		mitreIDs   []string
		proto      string
		routeKind  string
		tokAction  string
		rule       string
		wantPhase  string
		wantTactic string
	}{
		{"mitre_t1213_t1078", []string{"T1213", "T1078"}, "mongodb", "mongo_decoy", "redeemed", "", "collection", "Collection"},
		{"fallback_no_mitre_proto", nil, "mongodb", "", "issued", "", "collection", "Collection"},
		{"fallback_no_mitre_rk_only", nil, "", "mongo_decoy", "", "", "collection", "Collection"},
	}
	for _, tc := range phaseCases {
		gotPhase, gotTactic := resolveKillChainPhase(tc.mitreIDs, tc.proto, tc.routeKind, tc.tokAction, tc.rule)
		if gotPhase != tc.wantPhase || gotTactic != tc.wantTactic {
			t.Errorf("%s: resolveKillChainPhase=%s/%s, want %s/%s", tc.name, gotPhase, gotTactic, tc.wantPhase, tc.wantTactic)
		}
	}
	for _, c := range []struct {
		rk, path, proto string
	}{
		{"mongo_decoy", "", ""},
		{"", "/mongo", ""},
		{"", "/mongo/find", ""},
		{"", "/mongodb", ""},
		{"", "/mongodb/auth", ""},
		{"", "", "mongodb"},
	} {
		if got := inferChannelFromRecord(c.rk, c.path, c.proto); got != "mongodb" {
			t.Errorf("inferChannelFromRecord(%q, %q, %q)=%q, want \"mongodb\"", c.rk, c.path, c.proto, got)
		}
	}
	if got := channelToProtocol("mongodb"); got != "mongodb" {
		t.Errorf("channelToProtocol(\"mongodb\")=%q, want \"mongodb\"", got)
	}
	if got := channelToProtocol("mongo"); got != "mongodb" {
		t.Errorf("channelToProtocol(\"mongo\")=%q, want \"mongodb\"", got)
	}

	// 3. Verify PhaseSummary canonical order and collection aggregation.
	phaseByID := make(map[string]PhaseSummaryEntry, len(tl.PhaseSummary))
	prevIdx := -1
	for _, ps := range tl.PhaseSummary {
		phaseByID[ps.Phase] = ps
		idx := killChainPhaseIndex[ps.Phase]
		if idx <= prevIdx {
			t.Errorf("PhaseSummary out of canonical order at %s", ps.Phase)
		}
		prevIdx = idx
	}
	if ps, ok := phaseByID["collection"]; !ok || ps.EventCount != 3 || ps.DurationMS != 300 ||
		!slices.Contains(ps.Protocols, "mongodb") || !slices.Contains(ps.MITREIDs, "T1213") || slices.Contains(ps.MITREIDs, "T1530") {
		t.Errorf("collection phase summary mismatch: %+v", ps)
	}

	// 4. Verify cross-protocol TokenLineages: env(http)->mongodb, mongodb->http, and orphan mongodb->http.
	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}

	lEnvToMongo, ok := linByID["ht-env-mongo"]
	if !ok {
		t.Fatalf("missing lineage for ht-env-mongo: %+v", tl.TokenLineages)
	}
	if lEnvToMongo.Channel != "env" || lEnvToMongo.MintedProtocol != "http" || lEnvToMongo.RedeemedProtocol != "mongodb" ||
		lEnvToMongo.RelayMS != 150 || !lEnvToMongo.CrossWorker || !lEnvToMongo.CrossProtocol {
		t.Fatalf("ht-env-mongo lineage mismatch: %+v", lEnvToMongo)
	}

	lMongoToHTTP, ok := linByID["ht-mongo-38"]
	if !ok {
		t.Fatalf("missing lineage for ht-mongo-38: %+v", tl.TokenLineages)
	}
	if lMongoToHTTP.Channel != "mongodb" || lMongoToHTTP.MintedBy != "w-mongo" || lMongoToHTTP.MintedProtocol != "mongodb" ||
		lMongoToHTTP.RedeemedBy != "w-http-pivot" || lMongoToHTTP.RedeemedProtocol != "http" ||
		lMongoToHTTP.RelayMS != 350 || !lMongoToHTTP.CrossWorker || !lMongoToHTTP.CrossProtocol {
		t.Fatalf("ht-mongo-38 lineage mismatch: %+v", lMongoToHTTP)
	}
	if len(lMongoToHTTP.Hops) != 2 || lMongoToHTTP.Hops[0].Action != "mint" || lMongoToHTTP.Hops[0].Protocol != "mongodb" ||
		lMongoToHTTP.Hops[1].Action != "redeem" || lMongoToHTTP.Hops[1].Protocol != "http" {
		t.Fatalf("ht-mongo-38 hops mismatch: %+v", lMongoToHTTP.Hops)
	}

	lOrphan, ok := linByID["ht-mongo-orphan"]
	if !ok {
		t.Fatalf("missing lineage for ht-mongo-orphan")
	}
	if lOrphan.Channel != "mongodb" || lOrphan.MintedBy != "w-mongo-origin" || lOrphan.MintedProtocol != "mongodb" ||
		lOrphan.RedeemedBy != "w-http-orphan" || lOrphan.RedeemedProtocol != "http" ||
		!lOrphan.CrossWorker || !lOrphan.CrossProtocol {
		t.Fatalf("ht-mongo-orphan lineage mismatch: %+v", lOrphan)
	}

	// 5. Verify JSON & Markdown rendering and deserialized Report fallback.
	rawJSON, err := RenderTimelineJSON(rep)
	if err != nil {
		t.Fatalf("RenderTimelineJSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), ": null") {
		t.Fatalf("RenderTimelineJSON emitted null:\n%s", string(rawJSON))
	}
	for _, want := range []string{`"mongodb"`, `"collection"`, `"ht-mongo-38"`, `"T1213"`, `"T1078"`} {
		if !strings.Contains(string(rawJSON), want) {
			t.Errorf("RenderTimelineJSON missing %s", want)
		}
	}
	if strings.Contains(string(rawJSON), `"T1530"`) {
		t.Errorf("RenderTimelineJSON MUST NOT contain T1530:\n%s", string(rawJSON))
	}

	md := RenderTimelineMarkdown(rep)
	for _, want := range []string{"w-mongo@mongodb", "w-http-pivot@http", "ht-mongo-38", "collection"} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderTimelineMarkdown missing %q", want)
		}
	}
	var expectedPipes int
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			expectedPipes = 0
			continue
		}
		pipes := countUnescapedPipes(line)
		if expectedPipes == 0 {
			expectedPipes = pipes
		} else if pipes != expectedPipes {
			t.Errorf("broken Markdown table row (got %d unescaped pipes, want %d): %s", pipes, expectedPipes, line)
		}
	}

	var roundTripped Report
	if err := json.Unmarshal(RenderJSON(rep), &roundTripped); err != nil {
		t.Fatalf("Unmarshal Report JSON failed: %v", err)
	}
	tlFB := BuildTimeline(&roundTripped)
	fbByID := make(map[string]TokenLineage, len(tlFB.TokenLineages))
	for _, lin := range tlFB.TokenLineages {
		fbByID[lin.TokenID] = lin
	}
	if fb := fbByID["ht-mongo-38"]; fb.Channel != "mongodb" || fb.MintedProtocol != "mongodb" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-mongo-38 mismatch: %+v", fb)
	}
	for _, ev := range tlFB.Events {
		if ev.Protocol == "mongodb" && (ev.Phase != "collection" || ev.Tactic != "Collection") {
			t.Errorf("fallback mongodb event phase mismatch: %+v", ev)
		}
	}
}

func TestBuildTimelineKafkaPhaseAndLineage(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)

	lines := []string{
		// Step 1: HTTP /.env mints ht-env-kafka via w-recon (t0)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v73-kafka",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.80",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-env-kafka",
				"token_action":  "issued",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Step 2: Kafka Broker auth redeems ht-env-kafka via w-kafka at t0+150ms (T1213 + T1078, collection)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(150 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v73-kafka",
				"worker_id":     "w-kafka",
				"ip":            "203.0.113.91",
				"user_agent":    "kafka-client/franz-go-1.18",
				"method":        "KAFKA",
				"path":          "/kafka/auth",
				"honeytoken_id": "ht-env-kafka",
				"token_action":  "redeemed",
				"route_kind":    "kafka_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         256,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 3: Kafka Broker fetch mints Channel 39 ht-kafka-39 via w-kafka at t0+350ms
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(350 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v73-kafka",
				"worker_id":     "w-kafka",
				"ip":            "203.0.113.91",
				"user_agent":    "kafka-client/franz-go-1.18",
				"method":        "KAFKA",
				"path":          "/kafka/fetch",
				"honeytoken_id": "ht-kafka-39",
				"token_action":  "issued",
				"route_kind":    "kafka_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         640,
			},
		}),
		// Step 4: Kafka Broker produce write probe via w-kafka at t0+450ms
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         4,
				"at":          t0.Add(450 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id": "camp-v73-kafka",
				"worker_id":   "w-kafka",
				"ip":          "203.0.113.91",
				"user_agent":  "kafka-client/franz-go-1.18",
				"method":      "KAFKA",
				"path":        "/kafka/produce",
				"route_kind":  "kafka_decoy",
				"depth":       1,
				"status":      200,
				"bytes":       384,
			},
		}),
		// Step 5: HTTP /api/v1/auth/exchange redeems ht-kafka-39 via w-http-pivot at t0+700ms (kafka -> http)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           5,
				"at":            t0.Add(700 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v73-kafka",
				"worker_id":     "w-http-pivot",
				"ip":            "203.0.113.92",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-kafka-39",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         2,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 6: Standalone orphan correlation signal for Channel 39 (kafka -> http without mint event)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           3,
				"at":            t0.Add(900 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v73-orphan",
				"worker_id":     "w-http-orphan",
				"ip":            "203.0.113.93",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-orphan (HTTP) 兑现诱饵凭据 ht-kafka-orphan（渠道 kafka）",
				"honeytoken_id": "ht-kafka-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-kafka-origin", "action": "honeytoken_issued", "object": "ht-kafka-orphan"},
					{"step": 1, "worker_id": "w-http-orphan", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	if len(tl.Events) != 6 {
		t.Fatalf("EventCount=%d, want 6", len(tl.Events))
	}

	// 1. Verify Kafka auth redeem (T1213 + T1078), fetch mint (T1213), and produce probe (T1213)
	//    all land in collection / Collection without falsely triggering T1530.
	evAuth := tl.Events[1]
	if evAuth.Protocol != "kafka" || evAuth.Phase != "collection" || evAuth.Tactic != "Collection" ||
		evAuth.Action != "redeem" || !evAuth.CrossWorker || !evAuth.CrossProtocol {
		t.Errorf("Events[1] (kafka auth) mismatch: %+v", evAuth)
	}
	if !slices.Contains(evAuth.MITREIDs, "T1213") || !slices.Contains(evAuth.MITREIDs, "T1078") || slices.Contains(evAuth.MITREIDs, "T1530") {
		t.Errorf("Events[1] MITREIDs=%v, want T1213 and T1078 without T1530", evAuth.MITREIDs)
	}

	evFetch := tl.Events[2]
	if evFetch.Protocol != "kafka" || evFetch.Phase != "collection" || evFetch.Tactic != "Collection" ||
		evFetch.Action != "mint" || evFetch.TokenChannel != "kafka" {
		t.Errorf("Events[2] (kafka fetch) mismatch: %+v", evFetch)
	}
	if !slices.Contains(evFetch.MITREIDs, "T1213") || slices.Contains(evFetch.MITREIDs, "T1530") {
		t.Errorf("Events[2] MITREIDs=%v, want T1213 without T1530", evFetch.MITREIDs)
	}

	evProduce := tl.Events[3]
	if evProduce.Protocol != "kafka" || evProduce.Phase != "collection" || evProduce.Tactic != "Collection" ||
		evProduce.Action != "probe" {
		t.Errorf("Events[3] (kafka produce probe) mismatch: %+v", evProduce)
	}
	if !slices.Contains(evProduce.MITREIDs, "T1213") || slices.Contains(evProduce.MITREIDs, "T1530") {
		t.Errorf("Events[3] MITREIDs=%v, want T1213 without T1530", evProduce.MITREIDs)
	}

	// 2. Direct unit verification of resolveKillChainPhase, inferChannelFromRecord, and channelToProtocol.
	phaseCases := []struct {
		name       string
		mitreIDs   []string
		proto      string
		routeKind  string
		tokAction  string
		rule       string
		wantPhase  string
		wantTactic string
	}{
		{"mitre_t1213_t1078", []string{"T1213", "T1078"}, "kafka", "kafka_decoy", "redeemed", "", "collection", "Collection"},
		{"fallback_no_mitre_proto", nil, "kafka", "", "issued", "", "collection", "Collection"},
		{"fallback_no_mitre_rk_only", nil, "", "kafka_decoy", "", "", "collection", "Collection"},
	}
	for _, tc := range phaseCases {
		gotPhase, gotTactic := resolveKillChainPhase(tc.mitreIDs, tc.proto, tc.routeKind, tc.tokAction, tc.rule)
		if gotPhase != tc.wantPhase || gotTactic != tc.wantTactic {
			t.Errorf("%s: resolveKillChainPhase=%s/%s, want %s/%s", tc.name, gotPhase, gotTactic, tc.wantPhase, tc.wantTactic)
		}
	}
	for _, c := range []struct {
		rk, path, proto string
	}{
		{"kafka_decoy", "", ""},
		{"", "/kafka", ""},
		{"", "/kafka/fetch", ""},
		{"", "/kafka/produce", ""},
		{"", "/kafka/auth", ""},
		{"", "", "kafka"},
	} {
		if got := inferChannelFromRecord(c.rk, c.path, c.proto); got != "kafka" {
			t.Errorf("inferChannelFromRecord(%q, %q, %q)=%q, want \"kafka\"", c.rk, c.path, c.proto, got)
		}
	}
	if got := channelToProtocol("kafka"); got != "kafka" {
		t.Errorf("channelToProtocol(\"kafka\")=%q, want \"kafka\"", got)
	}

	// 3. Verify PhaseSummary canonical order and collection aggregation.
	phaseByID := make(map[string]PhaseSummaryEntry, len(tl.PhaseSummary))
	prevIdx := -1
	for _, ps := range tl.PhaseSummary {
		phaseByID[ps.Phase] = ps
		idx := killChainPhaseIndex[ps.Phase]
		if idx <= prevIdx {
			t.Errorf("PhaseSummary out of canonical order at %s", ps.Phase)
		}
		prevIdx = idx
	}
	if ps, ok := phaseByID["collection"]; !ok || ps.EventCount != 3 || ps.DurationMS != 300 ||
		!slices.Contains(ps.Protocols, "kafka") || !slices.Contains(ps.MITREIDs, "T1213") || slices.Contains(ps.MITREIDs, "T1530") {
		t.Errorf("collection phase summary mismatch: %+v", ps)
	}

	// 4. Verify cross-protocol TokenLineages: env(http)->kafka, kafka->http, and orphan kafka->http.
	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}

	lEnvToKafka, ok := linByID["ht-env-kafka"]
	if !ok {
		t.Fatalf("missing lineage for ht-env-kafka: %+v", tl.TokenLineages)
	}
	if lEnvToKafka.Channel != "env" || lEnvToKafka.MintedProtocol != "http" || lEnvToKafka.RedeemedProtocol != "kafka" ||
		lEnvToKafka.RelayMS != 150 || !lEnvToKafka.CrossWorker || !lEnvToKafka.CrossProtocol {
		t.Fatalf("ht-env-kafka lineage mismatch: %+v", lEnvToKafka)
	}

	lKafkaToHTTP, ok := linByID["ht-kafka-39"]
	if !ok {
		t.Fatalf("missing lineage for ht-kafka-39: %+v", tl.TokenLineages)
	}
	if lKafkaToHTTP.Channel != "kafka" || lKafkaToHTTP.MintedBy != "w-kafka" || lKafkaToHTTP.MintedProtocol != "kafka" ||
		lKafkaToHTTP.RedeemedBy != "w-http-pivot" || lKafkaToHTTP.RedeemedProtocol != "http" ||
		lKafkaToHTTP.RelayMS != 350 || !lKafkaToHTTP.CrossWorker || !lKafkaToHTTP.CrossProtocol {
		t.Fatalf("ht-kafka-39 lineage mismatch: %+v", lKafkaToHTTP)
	}
	if len(lKafkaToHTTP.Hops) != 2 || lKafkaToHTTP.Hops[0].Action != "mint" || lKafkaToHTTP.Hops[0].Protocol != "kafka" ||
		lKafkaToHTTP.Hops[1].Action != "redeem" || lKafkaToHTTP.Hops[1].Protocol != "http" {
		t.Fatalf("ht-kafka-39 hops mismatch: %+v", lKafkaToHTTP.Hops)
	}

	lOrphan, ok := linByID["ht-kafka-orphan"]
	if !ok {
		t.Fatalf("missing lineage for ht-kafka-orphan")
	}
	if lOrphan.Channel != "kafka" || lOrphan.MintedBy != "w-kafka-origin" || lOrphan.MintedProtocol != "kafka" ||
		lOrphan.RedeemedBy != "w-http-orphan" || lOrphan.RedeemedProtocol != "http" ||
		!lOrphan.CrossWorker || !lOrphan.CrossProtocol {
		t.Fatalf("ht-kafka-orphan lineage mismatch: %+v", lOrphan)
	}

	// 5. Verify JSON & Markdown rendering and deserialized Report fallback.
	rawJSON, err := RenderTimelineJSON(rep)
	if err != nil {
		t.Fatalf("RenderTimelineJSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), ": null") {
		t.Fatalf("RenderTimelineJSON emitted null:\n%s", string(rawJSON))
	}
	for _, want := range []string{`"kafka"`, `"collection"`, `"ht-kafka-39"`, `"T1213"`, `"T1078"`} {
		if !strings.Contains(string(rawJSON), want) {
			t.Errorf("RenderTimelineJSON missing %s", want)
		}
	}
	if strings.Contains(string(rawJSON), `"T1530"`) {
		t.Errorf("RenderTimelineJSON MUST NOT contain T1530:\n%s", string(rawJSON))
	}

	md := RenderTimelineMarkdown(rep)
	for _, want := range []string{"w-kafka@kafka", "w-http-pivot@http", "ht-kafka-39", "collection"} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderTimelineMarkdown missing %q", want)
		}
	}
	var expectedPipes int
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			expectedPipes = 0
			continue
		}
		pipes := countUnescapedPipes(line)
		if expectedPipes == 0 {
			expectedPipes = pipes
		} else if pipes != expectedPipes {
			t.Errorf("broken Markdown table row (got %d unescaped pipes, want %d): %s", pipes, expectedPipes, line)
		}
	}

	var roundTripped Report
	if err := json.Unmarshal(RenderJSON(rep), &roundTripped); err != nil {
		t.Fatalf("Unmarshal Report JSON failed: %v", err)
	}
	tlFB := BuildTimeline(&roundTripped)
	fbByID := make(map[string]TokenLineage, len(tlFB.TokenLineages))
	for _, lin := range tlFB.TokenLineages {
		fbByID[lin.TokenID] = lin
	}
	if fb := fbByID["ht-kafka-39"]; fb.Channel != "kafka" || fb.MintedProtocol != "kafka" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-kafka-39 mismatch: %+v", fb)
	}
	for _, ev := range tlFB.Events {
		if ev.Protocol == "kafka" && (ev.Phase != "collection" || ev.Tactic != "Collection") {
			t.Errorf("fallback kafka event phase mismatch: %+v", ev)
		}
	}
}

func TestBuildTimelineNATSAndRegistryLineage(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 16, 30, 0, 0, time.UTC)
	sampleDigest := "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

	lines := []string{
		// Step 1: HTTP /.env mints ht-env-nats via w-recon (t0)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-lineage",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.180",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-env-nats",
				"token_action":  "issued",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Step 2: NATS /nats/auth redeems ht-env-nats via w-nats at t0+120ms (T1213 + T1078, zero T1530, collection)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(120 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-lineage",
				"worker_id":     "w-nats",
				"ip":            "203.0.113.181",
				"user_agent":    "nats-client/nats.go-1.37",
				"method":        "NATS",
				"path":          "/nats/auth",
				"honeytoken_id": "ht-env-nats",
				"token_action":  "redeemed",
				"route_kind":    "nats_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         256,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 3: NATS /nats/sub mints Channel 40 ht-nats-40 via w-nats at t0+240ms
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(240 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-lineage",
				"worker_id":     "w-nats",
				"ip":            "203.0.113.181",
				"user_agent":    "nats-client/nats.go-1.37",
				"method":        "NATS",
				"path":          "/nats/sub",
				"honeytoken_id": "ht-nats-40",
				"token_action":  "issued",
				"route_kind":    "nats_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         640,
			},
		}),
		// Step 4: OCI Registry v2 /v2/_catalog mints Channel 41 ht-reg-41 via w-reg at t0+360ms (T1530 + T1213, zero T1610, collection)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           4,
				"at":            t0.Add(360 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-lineage",
				"worker_id":     "w-reg",
				"ip":            "203.0.113.182",
				"user_agent":    "docker/26.1.4",
				"method":        "GET",
				"path":          "/v2/_catalog",
				"honeytoken_id": "ht-reg-41",
				"token_action":  "issued",
				"route_kind":    "registry_catalog",
				"depth":         1,
				"status":        200,
				"bytes":         420,
			},
		}),
		// Step 5: OCI Registry v2 /v2/acme/auth-service/blobs/<digest> probe via w-reg at t0+480ms
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         5,
				"at":          t0.Add(480 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id": "camp-v80-lineage",
				"worker_id":   "w-reg",
				"ip":          "203.0.113.182",
				"user_agent":  "docker/26.1.4",
				"method":      "GET",
				"path":        "/v2/acme/auth-service/blobs/" + sampleDigest,
				"route_kind":  "registry_blob_layer",
				"depth":       1,
				"status":      200,
				"bytes":       768,
			},
		}),
		// Step 6: HTTP /api/v1/auth/exchange redeems ht-nats-40 via w-pivot-1 at t0+640ms (nats -> http)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           6,
				"at":            t0.Add(640 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-lineage",
				"worker_id":     "w-pivot-1",
				"ip":            "203.0.113.183",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-nats-40",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         2,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 7: HTTP /api/v1/auth/exchange redeems ht-reg-41 via w-pivot-2 at t0+860ms (registry -> http)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           7,
				"at":            t0.Add(860 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-lineage",
				"worker_id":     "w-pivot-2",
				"ip":            "203.0.113.184",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-reg-41",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         2,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 8: Standalone orphan correlation signal for Channel 40 (nats -> http without mint event)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           8,
				"at":            t0.Add(950 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-orphan-nats",
				"worker_id":     "w-http-orphan-nats",
				"ip":            "203.0.113.185",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-orphan-nats (HTTP) 兑现诱饵凭据 ht-nats-orphan（渠道 nats）",
				"honeytoken_id": "ht-nats-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-nats-origin", "action": "honeytoken_issued", "object": "ht-nats-orphan"},
					{"step": 1, "worker_id": "w-http-orphan-nats", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
		// Step 9: Standalone orphan correlation signal for Channel 41 (registry -> http without mint event)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           9,
				"at":            t0.Add(1050 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v80-orphan-reg",
				"worker_id":     "w-http-orphan-reg",
				"ip":            "203.0.113.186",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-orphan-reg (HTTP) 兑现诱饵凭据 ht-reg-orphan（渠道 registry）",
				"honeytoken_id": "ht-reg-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-reg-origin", "action": "honeytoken_issued", "object": "ht-reg-orphan"},
					{"step": 1, "worker_id": "w-http-orphan-reg", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	if len(tl.Events) != 9 {
		t.Fatalf("EventCount=%d, want 9", len(tl.Events))
	}

	// 1. Verify NATS events (T1213, zero T1530, collection) and Registry events (T1530+T1213, zero T1610, collection).
	evNatsAuth := tl.Events[1]
	if evNatsAuth.Protocol != "nats" || evNatsAuth.Phase != "collection" || evNatsAuth.Tactic != "Collection" ||
		evNatsAuth.Action != "redeem" || !evNatsAuth.CrossWorker || !evNatsAuth.CrossProtocol {
		t.Errorf("Events[1] (nats auth) mismatch: %+v", evNatsAuth)
	}
	if !slices.Contains(evNatsAuth.MITREIDs, "T1213") || !slices.Contains(evNatsAuth.MITREIDs, "T1078") || slices.Contains(evNatsAuth.MITREIDs, "T1530") {
		t.Errorf("Events[1] MITREIDs=%v, want T1213+T1078 without T1530", evNatsAuth.MITREIDs)
	}

	evNatsSub := tl.Events[2]
	if evNatsSub.Protocol != "nats" || evNatsSub.Phase != "collection" || evNatsSub.Tactic != "Collection" ||
		evNatsSub.Action != "mint" || evNatsSub.TokenChannel != "nats" {
		t.Errorf("Events[2] (nats sub) mismatch: %+v", evNatsSub)
	}
	if !slices.Contains(evNatsSub.MITREIDs, "T1213") || slices.Contains(evNatsSub.MITREIDs, "T1530") {
		t.Errorf("Events[2] MITREIDs=%v, want T1213 without T1530", evNatsSub.MITREIDs)
	}

	evRegCat := tl.Events[3]
	if evRegCat.Protocol != "registry" || evRegCat.Phase != "collection" || evRegCat.Tactic != "Collection" ||
		evRegCat.Action != "mint" || evRegCat.TokenChannel != "registry" {
		t.Errorf("Events[3] (registry catalog) mismatch: %+v", evRegCat)
	}
	if !slices.Contains(evRegCat.MITREIDs, "T1530") || !slices.Contains(evRegCat.MITREIDs, "T1213") || slices.Contains(evRegCat.MITREIDs, "T1610") {
		t.Errorf("Events[3] MITREIDs=%v, want T1530+T1213 without T1610", evRegCat.MITREIDs)
	}

	evRegBlob := tl.Events[4]
	if evRegBlob.Protocol != "registry" || evRegBlob.Phase != "collection" || evRegBlob.Tactic != "Collection" ||
		evRegBlob.Action != "probe" {
		t.Errorf("Events[4] (registry blob) mismatch: %+v", evRegBlob)
	}
	if !slices.Contains(evRegBlob.MITREIDs, "T1530") || !slices.Contains(evRegBlob.MITREIDs, "T1213") || slices.Contains(evRegBlob.MITREIDs, "T1610") {
		t.Errorf("Events[4] MITREIDs=%v, want T1530+T1213 without T1610", evRegBlob.MITREIDs)
	}

	// 2. Direct unit verification of resolveKillChainPhase, inferChannelFromRecord, and channelToProtocol.
	phaseCases := []struct {
		name       string
		mitreIDs   []string
		proto      string
		routeKind  string
		tokAction  string
		rule       string
		wantPhase  string
		wantTactic string
	}{
		{"nats_mitre", []string{"T1213", "T1078"}, "nats", "nats_decoy", "redeemed", "", "collection", "Collection"},
		{"nats_fallback_proto", nil, "nats", "", "issued", "", "collection", "Collection"},
		{"nats_fallback_rk", nil, "", "nats_decoy", "", "", "collection", "Collection"},
		{"registry_mitre", []string{"T1530", "T1213"}, "registry", "registry_manifest", "", "", "collection", "Collection"},
		{"registry_fallback_proto", nil, "registry", "", "issued", "", "collection", "Collection"},
		{"registry_fallback_rk", nil, "", "registry_blob_layer", "", "", "collection", "Collection"},
		{"legacy_container_api_registry_stays_execution", nil, "container_api", "container_api_registry_catalog", "", "", "execution", "Execution"},
	}
	for _, tc := range phaseCases {
		gotPhase, gotTactic := resolveKillChainPhase(tc.mitreIDs, tc.proto, tc.routeKind, tc.tokAction, tc.rule)
		if gotPhase != tc.wantPhase || gotTactic != tc.wantTactic {
			t.Errorf("%s: resolveKillChainPhase=%s/%s, want %s/%s", tc.name, gotPhase, gotTactic, tc.wantPhase, tc.wantTactic)
		}
	}

	for _, c := range []struct {
		rk, path, proto, want string
	}{
		{"nats_decoy", "", "", "nats"},
		{"", "/nats", "", "nats"},
		{"", "/nats/sub", "", "nats"},
		{"", "/nats/pub", "", "nats"},
		{"", "/nats/auth", "", "nats"},
		{"", "", "nats", "nats"},
		{"registry_base", "/v2", "", "registry"},
		{"registry_catalog", "/v2/_catalog", "", "registry"},
		{"registry_tags", "/v2/acme/auth-service/tags/list", "", "registry"},
		{"registry_manifest", "/v2/acme/auth-service/manifests/latest", "", "registry"},
		{"registry_blob_layer", "/v2/acme/auth-service/blobs/" + sampleDigest, "", "registry"},
		{"", "/v2", "", "registry"},
		{"", "/v2/_catalog", "", "registry"},
		{"", "/v2/acme/auth-service/tags/list", "", "registry"},
		{"", "/v2/acme/auth-service/manifests/latest", "", "registry"},
		{"", "/v2/acme/auth-service/blobs/" + sampleDigest, "", "registry"},
		{"", "", "registry", "registry"},
		{"container_api_registry_catalog", "/v2/_catalog", "container_api", "container_api"},
		{"", "/v2/_search", "container_api", "container_api"},
	} {
		if got := inferChannelFromRecord(c.rk, c.path, c.proto); got != c.want {
			t.Errorf("inferChannelFromRecord(%q, %q, %q)=%q, want %q", c.rk, c.path, c.proto, got, c.want)
		}
	}
	if got := channelToProtocol("nats"); got != "nats" {
		t.Errorf("channelToProtocol(\"nats\")=%q, want \"nats\"", got)
	}
	if got := channelToProtocol("registry"); got != "registry" {
		t.Errorf("channelToProtocol(\"registry\")=%q, want \"registry\"", got)
	}

	// 3. Verify PhaseSummary canonical order and collection aggregation covering both nats and registry.
	phaseByID := make(map[string]PhaseSummaryEntry, len(tl.PhaseSummary))
	prevIdx := -1
	for _, ps := range tl.PhaseSummary {
		phaseByID[ps.Phase] = ps
		idx := killChainPhaseIndex[ps.Phase]
		if idx <= prevIdx {
			t.Errorf("PhaseSummary out of canonical order at %s", ps.Phase)
		}
		prevIdx = idx
	}
	if ps, ok := phaseByID["collection"]; !ok || ps.EventCount != 4 || ps.DurationMS != 360 ||
		!slices.Contains(ps.Protocols, "nats") || !slices.Contains(ps.Protocols, "registry") ||
		!slices.Contains(ps.MITREIDs, "T1213") || !slices.Contains(ps.MITREIDs, "T1530") || slices.Contains(ps.MITREIDs, "T1610") {
		t.Errorf("collection phase summary mismatch: %+v", ps)
	}

	// 4. Verify cross-protocol TokenLineages: env->nats, nats->http, registry->http, and both orphan lineages.
	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}

	if l, ok := linByID["ht-env-nats"]; !ok || l.Channel != "env" || l.MintedProtocol != "http" || l.RedeemedProtocol != "nats" ||
		l.RelayMS != 120 || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-env-nats lineage mismatch: %+v", l)
	}
	if l, ok := linByID["ht-nats-40"]; !ok || l.Channel != "nats" || l.MintedBy != "w-nats" || l.MintedProtocol != "nats" ||
		l.RedeemedBy != "w-pivot-1" || l.RedeemedProtocol != "http" || l.RelayMS != 400 || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-nats-40 lineage mismatch: %+v", l)
	}
	if l, ok := linByID["ht-reg-41"]; !ok || l.Channel != "registry" || l.MintedBy != "w-reg" || l.MintedProtocol != "registry" ||
		l.RedeemedBy != "w-pivot-2" || l.RedeemedProtocol != "http" || l.RelayMS != 500 || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-reg-41 lineage mismatch: %+v", l)
	}
	if l, ok := linByID["ht-nats-orphan"]; !ok || l.Channel != "nats" || l.MintedBy != "w-nats-origin" || l.MintedProtocol != "nats" ||
		l.RedeemedBy != "w-http-orphan-nats" || l.RedeemedProtocol != "http" || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-nats-orphan lineage mismatch: %+v", l)
	}
	if l, ok := linByID["ht-reg-orphan"]; !ok || l.Channel != "registry" || l.MintedBy != "w-reg-origin" || l.MintedProtocol != "registry" ||
		l.RedeemedBy != "w-http-orphan-reg" || l.RedeemedProtocol != "http" || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-reg-orphan lineage mismatch: %+v", l)
	}

	// 5. Verify JSON, Markdown rendering, and JSON-deserialized Report fallback.
	rawJSON, err := RenderTimelineJSON(rep)
	if err != nil {
		t.Fatalf("RenderTimelineJSON failed: %v", err)
	}
	if strings.Contains(string(rawJSON), ": null") {
		t.Fatalf("RenderTimelineJSON emitted null:\n%s", string(rawJSON))
	}
	for _, want := range []string{`"nats"`, `"registry"`, `"collection"`, `"ht-nats-40"`, `"ht-reg-41"`, `"T1213"`, `"T1530"`, `"T1078"`} {
		if !strings.Contains(string(rawJSON), want) {
			t.Errorf("RenderTimelineJSON missing %s", want)
		}
	}

	md := RenderTimelineMarkdown(rep)
	for _, want := range []string{"w-nats@nats", "w-reg@registry", "w-pivot-1@http", "w-pivot-2@http", "ht-nats-40", "ht-reg-41", "collection"} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderTimelineMarkdown missing %q", want)
		}
	}
	var expectedPipes int
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			expectedPipes = 0
			continue
		}
		pipes := countUnescapedPipes(line)
		if expectedPipes == 0 {
			expectedPipes = pipes
		} else if pipes != expectedPipes {
			t.Errorf("broken Markdown table row (got %d unescaped pipes, want %d): %s", pipes, expectedPipes, line)
		}
	}

	var roundTripped Report
	if err := json.Unmarshal(RenderJSON(rep), &roundTripped); err != nil {
		t.Fatalf("Unmarshal Report JSON failed: %v", err)
	}
	tlFB := BuildTimeline(&roundTripped)
	fbByID := make(map[string]TokenLineage, len(tlFB.TokenLineages))
	for _, lin := range tlFB.TokenLineages {
		fbByID[lin.TokenID] = lin
	}
	if fb := fbByID["ht-nats-40"]; fb.Channel != "nats" || fb.MintedProtocol != "nats" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-nats-40 mismatch: %+v", fb)
	}
	if fb := fbByID["ht-reg-41"]; fb.Channel != "registry" || fb.MintedProtocol != "registry" || fb.RedeemedProtocol != "http" || !fb.CrossProtocol {
		t.Errorf("fallback ht-reg-41 mismatch: %+v", fb)
	}
	for _, ev := range tlFB.Events {
		if (ev.Protocol == "nats" || ev.Protocol == "registry") && (ev.Phase != "collection" || ev.Tactic != "Collection") {
			t.Errorf("fallback %s event phase mismatch: %+v", ev.Protocol, ev)
		}
	}
}

func TestTimelineModbusv81KillChainAndChannelLineage(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 2, 45, 0, 0, time.UTC)

	lines := []string{
		// Step 1: HTTP /.env mints env token ht-env-mb via w-recon
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339Nano),
				"campaign_id":   "camp-v81-modbus",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.190",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"honeytoken_id": "ht-env-mb",
				"token_action":  "issued",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"bytes":         512,
				"signals":       []string{"recon_lure_hit"},
			},
		}),
		// Step 2: Modbus /modbus/device-id mints Channel 42 ht-modbus-42 via w-plc (T1213 + T1592 -> collection)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           2,
				"at":            t0.Add(150 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v81-modbus",
				"worker_id":     "w-plc",
				"ip":            "203.0.113.191",
				"user_agent":    "modbus-client/unit-1",
				"method":        "MODBUS",
				"path":          "/modbus/device-id",
				"honeytoken_id": "ht-modbus-42",
				"token_action":  "issued",
				"route_kind":    "modbus_decoy",
				"depth":         1,
				"status":        200,
				"bytes":         320,
			},
		}),
		// Step 3: Modbus /modbus/write redeems ht-env-mb via w-plc (T1213 + T1190 + T1078 -> collection)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           3,
				"at":            t0.Add(300 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v81-modbus",
				"worker_id":     "w-plc",
				"ip":            "203.0.113.191",
				"user_agent":    "modbus-client/unit-1",
				"method":        "MODBUS",
				"path":          "/modbus/write",
				"honeytoken_id": "ht-env-mb",
				"token_action":  "redeemed",
				"route_kind":    "modbus_decoy",
				"depth":         2,
				"status":        200,
				"bytes":         480,
				"signals":       []string{"exploit_probe_captured", "honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 4: HTTP /api/v1/auth/exchange redeems ht-modbus-42 via w-pivot (modbus -> http)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           4,
				"at":            t0.Add(550 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v81-modbus",
				"worker_id":     "w-pivot",
				"ip":            "203.0.113.192",
				"user_agent":    "curl/8.7.1",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"honeytoken_id": "ht-modbus-42",
				"token_action":  "redeemed",
				"route_kind":    "auth_exchange",
				"depth":         3,
				"status":        200,
				"bytes":         320,
				"signals":       []string{"honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		// Step 5: Standalone orphan correlation signal for Channel 42 (modbus -> http without mint event)
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           5,
				"at":            t0.Add(700 * time.Millisecond).Format(time.RFC3339Nano),
				"campaign_id":   "camp-v81-orphan-modbus",
				"worker_id":     "w-http-orphan-mb",
				"ip":            "203.0.113.193",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"summary":       "跨协议 Worker w-http-orphan-mb (HTTP) 兑现诱饵凭据 ht-modbus-orphan（渠道 modbus）",
				"honeytoken_id": "ht-modbus-orphan",
				"depth":         1,
				"evidence": []map[string]any{
					{"step": 0, "worker_id": "w-modbus-origin", "action": "honeytoken_issued", "object": "ht-modbus-orphan"},
					{"step": 1, "worker_id": "w-http-orphan-mb", "action": "honeytoken_redeemed", "object": "/api/v1/auth/exchange"},
				},
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	tl := BuildTimeline(rep)

	if len(tl.Events) != 5 {
		t.Fatalf("EventCount=%d, want 5", len(tl.Events))
	}

	evDevID := tl.Events[1]
	if evDevID.Protocol != "modbus" || evDevID.Phase != "collection" || evDevID.Tactic != "Collection" ||
		evDevID.Action != "mint" || evDevID.TokenChannel != "modbus" {
		t.Errorf("Events[1] (modbus device-id) mismatch: %+v", evDevID)
	}
	if !slices.Contains(evDevID.MITREIDs, "T1213") || !slices.Contains(evDevID.MITREIDs, "T1592") || slices.Contains(evDevID.MITREIDs, "T1190") {
		t.Errorf("Events[1] MITREIDs=%v, want T1213+T1592 without T1190", evDevID.MITREIDs)
	}

	evWrite := tl.Events[2]
	if evWrite.Protocol != "modbus" || evWrite.Phase != "collection" || evWrite.Tactic != "Collection" ||
		evWrite.Action != "redeem" || !evWrite.CrossWorker || !evWrite.CrossProtocol {
		t.Errorf("Events[2] (modbus write) mismatch: %+v", evWrite)
	}
	if !slices.Contains(evWrite.MITREIDs, "T1213") || !slices.Contains(evWrite.MITREIDs, "T1190") || !slices.Contains(evWrite.MITREIDs, "T1078") {
		t.Errorf("Events[2] MITREIDs=%v, want T1213+T1190+T1078", evWrite.MITREIDs)
	}

	// Direct unit verification of resolveKillChainPhase, inferChannelFromRecord, and channelToProtocol.
	for _, tc := range []struct {
		name, proto, rk, tokAction, wantPhase, wantTactic string
		mitreIDs                                          []string
	}{
		{"modbus_mitre_read", "modbus", "modbus_decoy", "", "collection", "Collection", []string{"T1213"}},
		{"modbus_mitre_write", "modbus", "modbus_decoy", "redeemed", "collection", "Collection", []string{"T1213", "T1190", "T1078"}},
		{"modbus_fallback_proto", "modbus", "", "issued", "collection", "Collection", nil},
		{"modbus_fallback_rk", "", "modbus_decoy", "", "collection", "Collection", nil},
	} {
		gotP, gotT := resolveKillChainPhase(tc.mitreIDs, tc.proto, tc.rk, tc.tokAction, "")
		if gotP != tc.wantPhase || gotT != tc.wantTactic {
			t.Errorf("%s: resolveKillChainPhase=%s/%s, want %s/%s", tc.name, gotP, gotT, tc.wantPhase, tc.wantTactic)
		}
	}
	for _, c := range []struct{ rk, path, proto, want string }{
		{"modbus_decoy", "", "", "modbus"},
		{"", "/modbus", "", "modbus"},
		{"", "/modbus/read", "", "modbus"},
		{"", "/modbus/device-id", "", "modbus"},
		{"", "/modbus/write", "", "modbus"},
		{"", "", "modbus", "modbus"},
	} {
		if got := inferChannelFromRecord(c.rk, c.path, c.proto); got != c.want {
			t.Errorf("inferChannelFromRecord(%q, %q, %q)=%q, want %q", c.rk, c.path, c.proto, got, c.want)
		}
	}
	if got := channelToProtocol("modbus"); got != "modbus" {
		t.Errorf("channelToProtocol(\"modbus\")=%q, want \"modbus\"", got)
	}

	linByID := make(map[string]TokenLineage, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		linByID[lin.TokenID] = lin
	}
	if l, ok := linByID["ht-env-mb"]; !ok || l.Channel != "env" || l.MintedProtocol != "http" || l.RedeemedProtocol != "modbus" ||
		l.RelayMS != 300 || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-env-mb lineage mismatch: %+v", l)
	}
	if l, ok := linByID["ht-modbus-42"]; !ok || l.Channel != "modbus" || l.MintedBy != "w-plc" || l.MintedProtocol != "modbus" ||
		l.RedeemedBy != "w-pivot" || l.RedeemedProtocol != "http" || l.RelayMS != 400 || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-modbus-42 lineage mismatch: %+v", l)
	}
	if l, ok := linByID["ht-modbus-orphan"]; !ok || l.Channel != "modbus" || l.MintedBy != "w-modbus-origin" || l.MintedProtocol != "modbus" ||
		l.RedeemedBy != "w-http-orphan-mb" || l.RedeemedProtocol != "http" || !l.CrossWorker || !l.CrossProtocol {
		t.Fatalf("ht-modbus-orphan lineage mismatch: %+v", l)
	}
}
