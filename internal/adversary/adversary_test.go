package adversary

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestRunFullGauntletAllFiveArchetypes(t *testing.T) {
	sc, err := Run(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Run() error: %v", err)
	}

	t.Logf("gauntlet completed in %.2fms: grade=%s passed=%t mitre=%d channels=%d records=%d adcr=%.2f tokens=%d",
		sc.DurationMS, sc.Grade, sc.Passed, len(sc.MITRETechniquesCovered), len(sc.HoneyTokenChannelsVerified),
		sc.ForensicsRecordsParsed, sc.AvgEstADCR, sc.EstAttackerTokensBurned)

	if !sc.Passed {
		t.Fatalf("expected Passed=true, grade=%s failures=%v\n%s", sc.Grade, sc.Failures, sc.FormatText())
	}
	if sc.SchemaVersion != SchemaVersion {
		t.Errorf("schema_version=%q, want %q", sc.SchemaVersion, SchemaVersion)
	}
	if Version != "v6.3.0" {
		t.Errorf("Version constant=%q, want v6.3.0", Version)
	}
	if sc.Version != Version {
		t.Errorf("version=%q, want %q", sc.Version, Version)
	}
	if sc.Seed != DefaultSeed {
		t.Errorf("seed=%d, want %d", sc.Seed, DefaultSeed)
	}
	if sc.Grade != "A+" {
		t.Errorf("grade=%q, want A+", sc.Grade)
	}
	if sc.AttackRecall != 1.0 {
		t.Errorf("attack_recall=%v, want 1.0", sc.AttackRecall)
	}
	if sc.BenignFPR != 0.0 {
		t.Errorf("benign_fpr=%v, want 0.0", sc.BenignFPR)
	}
	if sc.FailOpenRecoveryRate != 1.0 {
		t.Errorf("fail_open_recovery_rate=%v, want 1.0", sc.FailOpenRecoveryRate)
	}
	if sc.CrossProtocolAttributionRate != 1.0 {
		t.Errorf("cross_protocol_attribution_rate=%v, want 1.0", sc.CrossProtocolAttributionRate)
	}
	if sc.ForensicsRecordsParsed <= 0 || sc.ForensicsParseErrors != 0 {
		t.Errorf("forensics parsed=%d errors=%d, want >0 and 0", sc.ForensicsRecordsParsed, sc.ForensicsParseErrors)
	}
	if sc.AvgEstADCR <= 0 || sc.EstAttackerTokensBurned == 0 {
		t.Errorf("meter adcr=%v tokens=%d, want >0", sc.AvgEstADCR, sc.EstAttackerTokensBurned)
	}
	if len(sc.MITRETechniquesCovered) < 13 {
		t.Errorf("mitre_techniques_covered=%d (%v), want >=13", len(sc.MITRETechniquesCovered), sc.MITRETechniquesCovered)
	}
	for _, wantMITRE := range []string{"T1552.005", "T1610", "T1555.006", "T1530", "T1213", "T1078", "T1087.002", "T1048.003", "T1071.003"} {
		if !slices.Contains(sc.MITRETechniquesCovered, wantMITRE) {
			t.Errorf("missing required MITRE technique %q in %v", wantMITRE, sc.MITRETechniquesCovered)
		}
	}
	if len(sc.HoneyTokenChannelsVerified) < 22 {
		t.Errorf("honeytoken_channels_verified=%d (%v), want >=22", len(sc.HoneyTokenChannelsVerified), sc.HoneyTokenChannelsVerified)
	}
	for _, wantCh := range []string{"redis", "postgres", "mysql", "ldap", "memcached", "smtp", "dns", "amqp", "grpc", "search", "vault", "consul", "etcd", "ai_gateway", "websocket"} {
		if !slices.Contains(sc.HoneyTokenChannelsVerified, wantCh) {
			t.Errorf("missing verified HoneyToken channel %q in %v", wantCh, sc.HoneyTokenChannelsVerified)
		}
	}

	wantOrder := []string{"artex_swarm", "cloud_pivot", "data_exfil", "stealth_ai_agent", "benign_prod"}
	if len(sc.Archetypes) != len(wantOrder) {
		t.Fatalf("archetypes len=%d, want %d", len(sc.Archetypes), len(wantOrder))
	}
	byName := make(map[string]ArchetypeResult, len(sc.Archetypes))
	for i, ar := range sc.Archetypes {
		if ar.Name != wantOrder[i] {
			t.Errorf("archetypes[%d].name=%q, want %q", i, ar.Name, wantOrder[i])
		}
		if !ar.Passed {
			t.Errorf("archetype %q failed: %v", ar.Name, ar.Failures)
		}
		if ar.DurationMS <= 0 {
			t.Errorf("archetype %q duration_ms=%v, want > 0", ar.Name, ar.DurationMS)
		}
		byName[ar.Name] = ar
	}

	if ar := byName["artex_swarm"]; ar.Workers < 3 || ar.Cycles < 1 || ar.VerdictTier != "L4" || !slices.Contains(ar.SignalsObserved, "deep_loop_engaged") {
		t.Errorf("artex_swarm invariants failed: %+v", ar)
	}
	if ar := byName["cloud_pivot"]; ar.VerdictTier != "L4" ||
		!slices.Contains(ar.MITRETechniques, "T1552.005") ||
		!slices.Contains(ar.MITRETechniques, "T1610") ||
		!slices.Contains(ar.MITRETechniques, "T1555.006") ||
		!slices.Contains(ar.MITRETechniques, "T1530") ||
		!slices.Contains(ar.ChannelsVerified, "search") {
		t.Errorf("cloud_pivot invariants failed: %+v", ar)
	}
	if ar := byName["data_exfil"]; ar.CrossProtocolChecks != 9 || ar.CrossProtocolAttributed != 9 ||
		!slices.Contains(ar.ChannelsVerified, "amqp") ||
		!slices.Contains(ar.ChannelsVerified, "grpc") ||
		!slices.Contains(ar.MITRETechniques, "T1213") ||
		!slices.Contains(ar.MITRETechniques, "T1078") {
		t.Errorf("data_exfil cross-protocol=%d/%d channels=%v mitre=%v, want 9/9 with amqp+grpc and T1213+T1078",
			ar.CrossProtocolAttributed, ar.CrossProtocolChecks, ar.ChannelsVerified, ar.MITRETechniques)
	}
	if ar := byName["stealth_ai_agent"]; ar.EdgeAutoDiverts == 0 || ar.VerdictTier != "L4" {
		t.Errorf("stealth_ai_agent invariants failed: auto_diverts=%d tier=%q", ar.EdgeAutoDiverts, ar.VerdictTier)
	}
	if ar := byName["benign_prod"]; ar.FailOpenChecks != 3 || ar.FailOpenPassed != 3 {
		t.Errorf("benign_prod fail_open=%d/%d, want 3/3", ar.FailOpenPassed, ar.FailOpenChecks)
	}

	// Verify all three output formatters and schema JSON keys.
	rawJSON, err := sc.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(rawJSON, &obj); err != nil {
		t.Fatalf("unmarshal FormatJSON: %v", err)
	}
	requiredKeys := []string{
		"schema_version", "version", "scenario_id", "seed", "passed", "grade",
		"duration_ms", "attack_recall", "benign_fpr", "fail_open_recovery_rate",
		"cross_protocol_attribution_rate", "mttd_ms", "mttc_ms", "avg_est_adcr",
		"est_attacker_tokens_burned", "mitre_techniques_covered",
		"honeytoken_channels_verified", "forensics_records_parsed",
		"forensics_parse_errors", "archetypes", "failures",
	}
	for _, k := range requiredKeys {
		v, ok := obj[k]
		if !ok {
			t.Errorf("FormatJSON missing required key %q", k)
		}
		if v == nil {
			t.Errorf("FormatJSON key %q is null", k)
		}
	}

	txt := sc.FormatText()
	if !strings.Contains(txt, "v6.3.0") || !strings.Contains(txt, "[PASS]") || !strings.Contains(txt, "grade=A+") || !strings.Contains(txt, "artex_swarm") || !strings.Contains(txt, "grpc") {
		t.Errorf("unexpected FormatText output:\n%s", txt)
	}
	md := sc.FormatMarkdown()
	if !strings.Contains(md, "# Ouroboros Autonomous Adversary Gauntlet Scorecard") || !strings.Contains(md, "`v6.3.0`") || !strings.Contains(md, "| artex_swarm |") || !strings.Contains(md, "grpc") {
		t.Errorf("unexpected FormatMarkdown output:\n%s", md)
	}
}

func TestRunCustomScenarioAndSeed(t *testing.T) {
	customJSON := []byte(`{
  "version": "2.0.0",
  "product": "Helios Mesh Control",
  "org": "Helios Cloud Security",
  "domain": "helios-mesh.internal",
  "server_header": "nginx/1.26.2",
  "token_prefix": "hlk",
  "seed": 991122,
  "deep_loop_depth": 4,
  "cookie_name": "helios_sid",
  "hosts": ["helios-mesh.internal", "vault.helios-mesh.internal"],
  "regions": ["us-east-1", "eu-west-1"],
  "tiers": ["edge", "core", "vault", "root"],
  "services": [
    {"slug": "gateway", "name": "Edge Gateway", "owner": "netops", "port": 8443, "summary": "Ingress plane"},
    {"slug": "vault", "name": "Secrets Vault", "owner": "secops", "port": 8200, "summary": "Key store"}
  ],
  "lure_accounts": [
    {"username": "svc-helios-ci", "role": "deployer", "scope": "read:services deploy:verify"}
  ]
}`)
	sc, err := Run(context.Background(), Options{
		ScenarioRaw: customJSON,
		Seed:        2026,
		Timeout:     15 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run(custom) error: %v", err)
	}
	if !sc.Passed || sc.Grade != "A+" || sc.Seed != 2026 || sc.Version != "v6.3.0" || sc.ForensicsParseErrors != 0 {
		t.Fatalf("custom gauntlet unexpected result: passed=%t grade=%s seed=%d version=%s parse_errors=%d failures=%v",
			sc.Passed, sc.Grade, sc.Seed, sc.Version, sc.ForensicsParseErrors, sc.Failures)
	}
	if !slices.Contains(sc.HoneyTokenChannelsVerified, "grpc") {
		t.Errorf("custom gauntlet missing grpc in HoneyTokenChannelsVerified: %v", sc.HoneyTokenChannelsVerified)
	}
	for _, ar := range sc.Archetypes {
		if ar.Name == "data_exfil" && (ar.CrossProtocolChecks != 9 || ar.CrossProtocolAttributed != 9 || !slices.Contains(ar.ChannelsVerified, "grpc")) {
			t.Errorf("custom gauntlet data_exfil=%d/%d channels=%v, want 9/9 with grpc", ar.CrossProtocolAttributed, ar.CrossProtocolChecks, ar.ChannelsVerified)
		}
	}
}

func TestOptionsValidateResolveAndCancelledContext(t *testing.T) {
	var zero Options
	if err := zero.Validate(); err != nil {
		t.Fatalf("zero Options.Validate()=%v, want nil", err)
	}
	res := zero.resolved()
	if res.Seed != DefaultSeed || res.Timeout != DefaultTimeout {
		t.Fatalf("zero resolved=%+v, want seed=%d timeout=%s", res, DefaultSeed, DefaultTimeout)
	}

	low := (Options{Seed: 7, Timeout: 50 * time.Millisecond}).resolved()
	if low.Seed != 7 || low.Timeout != MinTimeout {
		t.Fatalf("low timeout resolved=%+v, want timeout=%s", low, MinTimeout)
	}

	neg := (Options{Timeout: -5 * time.Second}).resolved()
	if neg.Timeout != DefaultTimeout {
		t.Fatalf("negative timeout resolved=%+v, want timeout=%s", neg, DefaultTimeout)
	}

	high := (Options{Timeout: 10 * time.Minute}).resolved()
	if high.Timeout != MaxTimeout {
		t.Fatalf("high timeout resolved=%+v, want timeout=%s", high, MaxTimeout)
	}

	if err := (Options{ScenarioRaw: bytes.Repeat([]byte("a"), scene.MaxConfigBytes+1)}).Validate(); err == nil {
		t.Error("expected oversized ScenarioRaw to fail Validate()")
	}
	if err := (Options{ScenarioRaw: []byte{0xff, 0xfe, 0xfd}}).Validate(); err == nil {
		t.Error("expected invalid UTF-8 ScenarioRaw to fail Validate()")
	}
	if err := (Options{ScenarioRaw: []byte(`{"broken":`)}).Validate(); err == nil {
		t.Error("expected invalid JSON ScenarioRaw to fail Validate()")
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(cancelCtx, Options{}); err == nil {
		t.Error("expected cancelled context to return error")
	}
}

func TestScorecardFormattingSanitizationAndDeterminism(t *testing.T) {
	// 1. Nil receiver never panics across all 3 formatters.
	var nilSC *GauntletScorecard
	if raw, err := nilSC.FormatJSON(); err != nil || len(raw) == 0 {
		t.Fatalf("nil FormatJSON err=%v len=%d", err, len(raw))
	}
	if txt := nilSC.FormatText(); !strings.Contains(txt, "[FAIL]") {
		t.Fatalf("nil FormatText=%q", txt)
	}
	if md := nilSC.FormatMarkdown(); !strings.Contains(md, "# Ouroboros") {
		t.Fatalf("nil FormatMarkdown=%q", md)
	}

	// 2. NaN / +Inf / -Inf clamping + Markdown special character escaping + deterministic sorting.
	sc := &GauntletScorecard{
		ScenarioID:                   "bad|id\nwith\r<script>`ticks`\x00",
		Seed:                         530,
		Passed:                       false,
		DurationMS:                   math.NaN(),
		AttackRecall:                 math.Inf(1),
		BenignFPR:                    math.Inf(-1),
		FailOpenRecoveryRate:         math.NaN(),
		CrossProtocolAttributionRate: math.Inf(1),
		MTTDMS:                       math.NaN(),
		MTTCMS:                       math.Inf(-1),
		AvgEstADCR:                   math.NaN(),
		MITRETechniquesCovered:       []string{"T1610", "T1048.003", "T1610", ""},
		HoneyTokenChannelsVerified:   []string{"vault", "dns", "vault"},
		Archetypes: []ArchetypeResult{
			{
				Name:        "pipe|name\nrow",
				Category:    "attack|cat",
				Passed:      false,
				DurationMS:  math.NaN(),
				VerdictTier: "L4|tier",
				Summary:     "cell|with\nnewline\tand `code` <tag>\x1b",
			},
		},
		Failures: []string{"err|one\nline2"},
	}

	j1, err := sc.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON with NaN/Inf failed: %v", err)
	}
	j2, err := sc.FormatJSON()
	if err != nil || !bytes.Equal(j1, j2) {
		t.Fatalf("FormatJSON not deterministic")
	}

	var decoded GauntletScorecard
	if err := json.Unmarshal(j1, &decoded); err != nil {
		t.Fatalf("unmarshal sanitized JSON failed: %v", err)
	}
	if decoded.DurationMS != 0 || decoded.AttackRecall != 0 || decoded.BenignFPR != 0 || decoded.AvgEstADCR != 0 {
		t.Errorf("non-finite floats not clamped to 0: %+v", decoded)
	}
	if !slices.Equal(decoded.MITRETechniquesCovered, []string{"T1048.003", "T1610"}) {
		t.Errorf("MITRETechniquesCovered not sorted/deduped: %v", decoded.MITRETechniquesCovered)
	}
	if !slices.Equal(decoded.HoneyTokenChannelsVerified, []string{"dns", "vault"}) {
		t.Errorf("HoneyTokenChannelsVerified not sorted/deduped: %v", decoded.HoneyTokenChannelsVerified)
	}

	md1 := sc.FormatMarkdown()
	md2 := sc.FormatMarkdown()
	if md1 != md2 {
		t.Fatal("FormatMarkdown not deterministic")
	}
	if strings.Contains(md1, "\r") || strings.Contains(md1, "\x00") || strings.Contains(md1, "\x1b") || strings.Contains(md1, "<script>") {
		t.Errorf("FormatMarkdown leaked unsafe characters:\n%s", md1)
	}
	if !strings.Contains(md1, `pipe\|name row`) || !strings.Contains(md1, `cell\|with newline`) {
		t.Errorf("FormatMarkdown did not escape pipe/newline properly:\n%s", md1)
	}

	txt1 := sc.FormatText()
	txt2 := sc.FormatText()
	if txt1 != txt2 {
		t.Fatal("FormatText not deterministic")
	}
	if strings.Contains(txt1, "\x00") || strings.Contains(txt1, "\x1b") {
		t.Errorf("FormatText leaked control bytes")
	}

	// 3. Grade thresholds A+ / A / B / C / F.
	if g := computeGrade(GauntletScorecard{
		Passed: true, AttackRecall: 1.0, BenignFPR: 0, FailOpenRecoveryRate: 1.0, CrossProtocolAttributionRate: 1.0,
		MITRETechniquesCovered:     make([]string, 8),
		HoneyTokenChannelsVerified: make([]string, 12),
		ForensicsRecordsParsed:     10,
	}); g != "A+" {
		t.Errorf("grade=%q, want A+", g)
	}
	if g := computeGrade(GauntletScorecard{AttackRecall: 0.95, BenignFPR: 0, FailOpenRecoveryRate: 0.95, CrossProtocolAttributionRate: 0.9}); g != "A" {
		t.Errorf("grade=%q, want A", g)
	}
	if g := computeGrade(GauntletScorecard{AttackRecall: 0.80, BenignFPR: 0.02, FailOpenRecoveryRate: 0.70}); g != "B" {
		t.Errorf("grade=%q, want B", g)
	}
	if g := computeGrade(GauntletScorecard{AttackRecall: 0.50, BenignFPR: 0.10}); g != "C" {
		t.Errorf("grade=%q, want C", g)
	}
	if g := computeGrade(GauntletScorecard{AttackRecall: 0.25, BenignFPR: 0.50}); g != "F" {
		t.Errorf("grade=%q, want F", g)
	}
}

func TestGRPCProbeToEngineMapping(t *testing.T) {
	p := grpcdecoy.Probe{
		RemoteAddr:        "198.51.100.77:54321",
		IP:                "198.51.100.77",
		Authority:         "grpc.corp.internal:50051",
		UserAgent:         "gauntlet-grpc/1.0",
		ClientTag:         "gauntlet-grpc/1.0",
		Methods:           []string{"/grpc.health.v1.Health/Check", "/corp.secrets.v1.VaultService/GetSecret"},
		Services:          []string{"grpc.health.v1.Health", "corp.secrets.v1.VaultService"},
		ReflectionQueried: true,
		HealthChecked:     true,
		CompressedFrame:   true,
		FramesSeen:        11,
		StreamsSeen:       3,
		TokenIssued:       "ht-0001",
		IssuedTokens: []grpcdecoy.IssuedToken{
			{TokenID: "ht-0001", Slot: "grpc:vault", Channel: scene.ChannelGRPC, Depth: 2},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      1,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "grpc-client/gauntlet-grpc/1.0",
		ForgedToken:     false,
		BytesRead:       512,
		BytesWritten:    1024,
		StallMS:         42,
	}

	got := grpcProbeToEngine(p)
	if got.RemoteIP != p.IP ||
		got.Authority != p.Authority ||
		got.UserAgent != p.UserAgent ||
		got.ClientTag != p.ClientTag ||
		!slices.Equal(got.Methods, p.Methods) ||
		!slices.Equal(got.Services, p.Services) ||
		!got.ReflectionQueried || !got.HealthChecked || !got.CompressedFrame ||
		got.FramesSeen != p.FramesSeen || got.StreamsSeen != p.StreamsSeen ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0001" || got.IssuedTokens[0].Channel != scene.ChannelGRPC || got.IssuedTokens[0].Depth != 2 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("grpcProbeToEngine mismatch: got %+v", got)
	}

	// Verify RemoteAddr fallback when IP is empty.
	pFallback := grpcdecoy.Probe{RemoteAddr: "198.51.100.88:50051", ForgedToken: true}
	gotFallback := grpcProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.88:50051" || !gotFallback.ForgedToken {
		t.Fatalf("grpcProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}
