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
