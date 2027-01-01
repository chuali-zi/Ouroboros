package adversary

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/kafkadecoy"
	"github.com/chuali-zi/Ouroboros/internal/modbusdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mongodecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/natsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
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
	if Version != "v8.1.0" {
		t.Errorf("Version constant=%q, want v8.1.0", Version)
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
	if len(sc.MITRETechniquesCovered) != 13 || slices.Contains(sc.MITRETechniquesCovered, "T1021.004") {
		t.Errorf("mitre_techniques_covered=%d (%v), want 13 (without SSH T1021.004)", len(sc.MITRETechniquesCovered), sc.MITRETechniquesCovered)
	}
	for _, wantMITRE := range []string{"T1552.005", "T1610", "T1555.006", "T1530", "T1213", "T1078", "T1087.002", "T1048.003", "T1071.003", "T1190", "T1592", "T1595"} {
		if !slices.Contains(sc.MITRETechniquesCovered, wantMITRE) {
			t.Errorf("missing required MITRE technique %q in %v", wantMITRE, sc.MITRETechniquesCovered)
		}
	}
	if len(sc.HoneyTokenChannelsVerified) != 33 {
		t.Errorf("honeytoken_channels_verified=%d (%v), want 33", len(sc.HoneyTokenChannelsVerified), sc.HoneyTokenChannelsVerified)
	}
	for _, wantCh := range []string{"redis", "postgres", "mysql", "ldap", "memcached", "smtp", "dns", "amqp", "grpc", "mqtt", "socks5", "mongodb", "kafka", "nats", "modbus", "registry", "search", "vault", "consul", "etcd", "ai_gateway", "agent_trap", "websocket"} {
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
		!slices.Contains(ar.MITRETechniques, "T1213") ||
		!slices.Contains(ar.ChannelsVerified, "search") ||
		!slices.Contains(ar.ChannelsVerified, "registry") {
		t.Errorf("cloud_pivot invariants failed: %+v", ar)
	}
	if ar := byName["data_exfil"]; ar.CrossProtocolChecks != 15 || ar.CrossProtocolAttributed != 15 ||
		!slices.Contains(ar.ChannelsVerified, "amqp") ||
		!slices.Contains(ar.ChannelsVerified, "grpc") ||
		!slices.Contains(ar.ChannelsVerified, "mqtt") ||
		!slices.Contains(ar.ChannelsVerified, "socks5") ||
		!slices.Contains(ar.ChannelsVerified, "mongodb") ||
		!slices.Contains(ar.ChannelsVerified, "kafka") ||
		!slices.Contains(ar.ChannelsVerified, "nats") ||
		!slices.Contains(ar.ChannelsVerified, "modbus") ||
		!slices.Contains(ar.MITRETechniques, "T1213") ||
		!slices.Contains(ar.MITRETechniques, "T1190") ||
		!slices.Contains(ar.MITRETechniques, "T1078") ||
		!slices.Contains(ar.MITRETechniques, "T1552.005") ||
		slices.Contains(ar.MITRETechniques, "T1021.004") ||
		slices.Contains(ar.MITRETechniques, "T1530") {
		t.Errorf("data_exfil cross-protocol=%d/%d channels=%v mitre=%v, want 15/15 with amqp+grpc+mqtt+socks5+mongodb+kafka+nats+modbus and T1213+T1190+T1078+T1552.005 (without T1021.004/T1530)",
			ar.CrossProtocolAttributed, ar.CrossProtocolChecks, ar.ChannelsVerified, ar.MITRETechniques)
	}
	if ar := byName["stealth_ai_agent"]; ar.EdgeAutoDiverts == 0 || ar.VerdictTier != "L4" ||
		!slices.Contains(ar.ChannelsVerified, "agent_trap") ||
		!slices.Contains(ar.MITRETechniques, "T1592") ||
		!slices.Contains(ar.MITRETechniques, "T1595") {
		t.Errorf("stealth_ai_agent invariants failed: auto_diverts=%d tier=%q channels=%v mitre=%v",
			ar.EdgeAutoDiverts, ar.VerdictTier, ar.ChannelsVerified, ar.MITRETechniques)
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
	if !strings.Contains(txt, "v8.1.0") || !strings.Contains(txt, "[PASS]") || !strings.Contains(txt, "grade=A+") ||
		!strings.Contains(txt, "artex_swarm") || !strings.Contains(txt, "grpc") ||
		!strings.Contains(txt, "mqtt") || !strings.Contains(txt, "socks5") ||
		!strings.Contains(txt, "mongodb") || !strings.Contains(txt, "kafka") ||
		!strings.Contains(txt, "nats") || !strings.Contains(txt, "modbus") ||
		!strings.Contains(txt, "registry") || !strings.Contains(txt, "agent_trap") {
		t.Errorf("unexpected FormatText output:\n%s", txt)
	}
	md := sc.FormatMarkdown()
	if !strings.Contains(md, "# Ouroboros Autonomous Adversary Gauntlet Scorecard") || !strings.Contains(md, "`v8.1.0`") ||
		!strings.Contains(md, "| artex_swarm |") || !strings.Contains(md, "grpc") ||
		!strings.Contains(md, "mqtt") || !strings.Contains(md, "socks5") ||
		!strings.Contains(md, "mongodb") || !strings.Contains(md, "kafka") ||
		!strings.Contains(md, "nats") || !strings.Contains(md, "modbus") ||
		!strings.Contains(md, "registry") || !strings.Contains(md, "agent_trap") {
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
	if !sc.Passed || sc.Grade != "A+" || sc.Seed != 2026 || sc.Version != "v8.1.0" || sc.ForensicsParseErrors != 0 {
		t.Fatalf("custom gauntlet unexpected result: passed=%t grade=%s seed=%d version=%s parse_errors=%d failures=%v",
			sc.Passed, sc.Grade, sc.Seed, sc.Version, sc.ForensicsParseErrors, sc.Failures)
	}
	if len(sc.HoneyTokenChannelsVerified) != 33 ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "grpc") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "mqtt") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "socks5") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "mongodb") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "kafka") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "nats") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "modbus") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "registry") ||
		!slices.Contains(sc.HoneyTokenChannelsVerified, "agent_trap") {
		t.Errorf("custom gauntlet unexpected HoneyTokenChannelsVerified (%d): %v", len(sc.HoneyTokenChannelsVerified), sc.HoneyTokenChannelsVerified)
	}
	for _, ar := range sc.Archetypes {
		if ar.Name == "cloud_pivot" && !slices.Contains(ar.ChannelsVerified, "registry") {
			t.Errorf("custom gauntlet cloud_pivot channels=%v, want registry", ar.ChannelsVerified)
		}
		if ar.Name == "data_exfil" && (ar.CrossProtocolChecks != 15 || ar.CrossProtocolAttributed != 15 ||
			!slices.Contains(ar.ChannelsVerified, "grpc") || !slices.Contains(ar.ChannelsVerified, "mqtt") ||
			!slices.Contains(ar.ChannelsVerified, "socks5") || !slices.Contains(ar.ChannelsVerified, "mongodb") ||
			!slices.Contains(ar.ChannelsVerified, "kafka") || !slices.Contains(ar.ChannelsVerified, "nats") ||
			!slices.Contains(ar.ChannelsVerified, "modbus") ||
			slices.Contains(ar.MITRETechniques, "T1530") || slices.Contains(ar.MITRETechniques, "T1021.004")) {
			t.Errorf("custom gauntlet data_exfil=%d/%d channels=%v mitre=%v, want 15/15 with grpc+mqtt+socks5+mongodb+kafka+nats+modbus (without T1530/T1021.004)", ar.CrossProtocolAttributed, ar.CrossProtocolChecks, ar.ChannelsVerified, ar.MITRETechniques)
		}
		if ar.Name == "stealth_ai_agent" && (ar.EdgeAutoDiverts == 0 || !slices.Contains(ar.ChannelsVerified, "agent_trap")) {
			t.Errorf("custom gauntlet stealth_ai_agent auto_diverts=%d channels=%v, want >0 with agent_trap", ar.EdgeAutoDiverts, ar.ChannelsVerified)
		}
	}
}

func TestRunCustomNonHeliosScenarioOpSecZeroLeak(t *testing.T) {
	nonHeliosJSON := []byte(`{
  "version": "2.1.0",
  "product": "Northwind Grid Control",
  "org": "Northwind Industrial Telemetry",
  "domain": "northwind-grid.internal",
  "server_header": "nw-edge/2.4.1",
  "token_prefix": "nwk",
  "seed": 810101,
  "deep_loop_depth": 4,
  "cookie_name": "nw_sid",
  "hosts": ["northwind-grid.internal", "ot.northwind-grid.internal"],
  "regions": ["eu-central-1", "us-west-2"],
  "tiers": ["edge", "scada", "core", "root"],
  "services": [
    {"slug": "grid-gateway", "name": "Grid Gateway", "owner": "otops", "port": 8443, "summary": "OT ingress"},
    {"slug": "grid-vault", "name": "Grid Vault", "owner": "secops", "port": 8200, "summary": "Credential plane"}
  ],
  "lure_accounts": [
    {"username": "svc-grid-plc", "role": "plc-operator", "scope": "modbus:read ot:diag"}
  ]
}`)
	sc, err := Run(context.Background(), Options{
		ScenarioRaw: nonHeliosJSON,
		Seed:        8101,
		Timeout:     15 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run(non-helios) error: %v", err)
	}
	if !sc.Passed || sc.Grade != "A+" || sc.BenignFPR != 0.0 || sc.CrossProtocolAttributionRate != 1.0 || sc.ForensicsParseErrors != 0 {
		t.Fatalf("non-helios gauntlet failed: passed=%t grade=%s fpr=%v cross=%v failures=%v",
			sc.Passed, sc.Grade, sc.BenignFPR, sc.CrossProtocolAttributionRate, sc.Failures)
	}
	if len(sc.HoneyTokenChannelsVerified) != 33 || !slices.Contains(sc.HoneyTokenChannelsVerified, "modbus") {
		t.Errorf("non-helios channels=%d (%v), want 33 including modbus", len(sc.HoneyTokenChannelsVerified), sc.HoneyTokenChannelsVerified)
	}
	rawJSON, err := sc.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	for _, out := range []string{string(rawJSON), sc.FormatText(), sc.FormatMarkdown()} {
		lower := strings.ToLower(out)
		for _, leaked := range []string{"helios", "hlk", "hl_sid", "hlia"} {
			if strings.Contains(lower, leaked) {
				t.Errorf("non-helios scorecard leaked banned OpSec marker %q", leaked)
			}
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

func TestMQTTProbeToEngineMapping(t *testing.T) {
	p := mqttdecoy.Probe{
		RemoteAddr:        "198.51.100.91:18830",
		IP:                "198.51.100.91",
		ProtocolName:      "MQTT",
		ProtocolLevel:     4,
		ClientID:          "corp-telemetry-gw-01",
		Username:          "svc-iot-ops",
		PasswordLen:       36,
		CleanSession:      true,
		KeepAlive:         30,
		WillTopic:         "iot/corp/status/gw-01",
		AuthAttempted:     true,
		Subscriptions:     []string{"#", "$SYS/broker/version"},
		PublishedTopics:   []string{"iot/corp/telemetry/ack"},
		PublishedSnippets: []string{`{"status":"ack"}`},
		Operations:        []string{"CONNECT", "SUBSCRIBE", "PUBLISH", "DISCONNECT"},
		PacketsSeen:       4,
		RetainedPushed:    4,
		WriteAttempted:    true,
		CleanDisconnect:   true,
		TokenIssued:       "ht-0035",
		IssuedTokens: []mqttdecoy.IssuedToken{
			{TokenID: "ht-0035", Slot: "mqtt:telemetry", Channel: scene.ChannelMQTT, Depth: 1},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      0,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "mqtt-client/corp-telemetry-gw-01",
		ForgedToken:     false,
		BytesRead:       256,
		BytesWritten:    1024,
		StallMS:         17,
	}

	got := mqttProbeToEngine(p)
	if got.RemoteIP != p.IP ||
		got.ProtocolName != p.ProtocolName ||
		got.ProtocolLevel != p.ProtocolLevel ||
		got.ClientID != p.ClientID ||
		got.Username != p.Username ||
		got.PasswordLen != p.PasswordLen ||
		got.CleanSession != p.CleanSession ||
		got.KeepAlive != p.KeepAlive ||
		got.WillTopic != p.WillTopic ||
		got.AuthAttempted != p.AuthAttempted ||
		!slices.Equal(got.Subscriptions, p.Subscriptions) ||
		!slices.Equal(got.PublishedTopics, p.PublishedTopics) ||
		!slices.Equal(got.PublishedSnippets, p.PublishedSnippets) ||
		!slices.Equal(got.Operations, p.Operations) ||
		got.PacketsSeen != p.PacketsSeen ||
		got.RetainedPushed != p.RetainedPushed ||
		got.WriteAttempted != p.WriteAttempted ||
		got.CleanDisconnect != p.CleanDisconnect ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0035" || got.IssuedTokens[0].Channel != scene.ChannelMQTT || got.IssuedTokens[0].Depth != 1 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("mqttProbeToEngine mismatch: got %+v", got)
	}

	pFallback := mqttdecoy.Probe{RemoteAddr: "198.51.100.92:1883", ForgedToken: true}
	gotFallback := mqttProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.92:1883" || !gotFallback.ForgedToken {
		t.Fatalf("mqttProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}

func TestSOCKSProbeToEngineMapping(t *testing.T) {
	p := socksdecoy.Probe{
		RemoteAddr:      "198.51.100.95:41080",
		IP:              "198.51.100.95",
		ProtocolVersion: socksdecoy.VersionSOCKS5,
		AuthMethods:     []uint8{socksdecoy.MethodNoAuth, socksdecoy.MethodUserPass},
		SelectedMethod:  socksdecoy.MethodUserPass,
		AuthAttempted:   true,
		Username:        "svc-egress-ops",
		PasswordLen:     36,
		Command:         socksdecoy.CmdConnect,
		CommandName:     "CONNECT",
		AddressType:     socksdecoy.AtypIPv4,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     socksdecoy.TargetClassIMDS,
		TunnelProtocol:  "http",
		TunnelMethod:    "GET",
		TunnelPath:      "/latest/meta-data/iam/security-credentials/",
		TunnelSnippet:   "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1",
		TokenIssued:     "ht-0037",
		IssuedTokens: []socksdecoy.IssuedToken{
			{TokenID: "ht-0037", Slot: "socks5:imds", Channel: scene.ChannelSOCKS, Depth: 1},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      0,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "socks5-client/svc-egress-ops",
		ForgedToken:     false,
		BytesRead:       218,
		BytesWritten:    640,
		StallMS:         12,
	}

	got := socksProbeToEngine(p)
	if got.RemoteIP != p.IP ||
		got.ProtocolVersion != p.ProtocolVersion ||
		!slices.Equal(got.AuthMethods, p.AuthMethods) ||
		got.SelectedMethod != p.SelectedMethod ||
		got.AuthAttempted != p.AuthAttempted ||
		got.Username != p.Username ||
		got.PasswordLen != p.PasswordLen ||
		got.Command != p.Command ||
		got.CommandName != p.CommandName ||
		got.AddressType != p.AddressType ||
		got.TargetHost != p.TargetHost ||
		got.TargetPort != p.TargetPort ||
		got.TargetClass != p.TargetClass ||
		got.TunnelProtocol != p.TunnelProtocol ||
		got.TunnelMethod != p.TunnelMethod ||
		got.TunnelPath != p.TunnelPath ||
		got.TunnelSnippet != p.TunnelSnippet ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0037" || got.IssuedTokens[0].Slot != "socks5:imds" || got.IssuedTokens[0].Channel != scene.ChannelSOCKS || got.IssuedTokens[0].Depth != 1 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("socksProbeToEngine mismatch: got %+v", got)
	}

	pFallback := socksdecoy.Probe{RemoteAddr: "198.51.100.96:1080", ForgedToken: true}
	gotFallback := socksProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.96:1080" || !gotFallback.ForgedToken {
		t.Fatalf("socksProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}

func TestMongoProbeToEngineMapping(t *testing.T) {
	p := mongodecoy.Probe{
		RemoteAddr:     "198.51.100.98:51017",
		IP:             "198.51.100.98",
		WireOp:         "OP_MSG",
		ClientApp:      "gauntlet-mongo",
		DriverName:     "ouroboros-gauntlet",
		AuthMechanism:  "PLAIN",
		Username:       "svc-mongo-ops",
		AuthAttempted:  true,
		AuthPayloadLen: 72,
		WriteAttempted: true,
		Commands:       []string{"hello", "saslStart", "listDatabases", "find", "insert"},
		CommandCount:   5,
		Databases:      []string{"admin", "corp_prod"},
		Collections:    []string{"service_tokens", "api_credentials"},
		TokenIssued:    "ht-0038",
		IssuedTokens: []mongodecoy.IssuedToken{
			{TokenID: "ht-0038", Slot: "mongo:service_token", Channel: scene.ChannelMongo, Depth: 1},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      0,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "mongo-client/svc-mongo-ops",
		ForgedToken:     false,
		BytesRead:       384,
		BytesWritten:    1420,
		StallMS:         19,
	}

	got := mongoProbeToEngine(p)
	if got.RemoteIP != p.IP ||
		got.WireOp != p.WireOp ||
		got.ClientApp != p.ClientApp ||
		got.DriverName != p.DriverName ||
		got.AuthMechanism != p.AuthMechanism ||
		got.Username != p.Username ||
		got.AuthAttempted != p.AuthAttempted ||
		got.AuthPayloadLen != p.AuthPayloadLen ||
		got.WriteAttempted != p.WriteAttempted ||
		!slices.Equal(got.Commands, p.Commands) ||
		got.CommandCount != p.CommandCount ||
		!slices.Equal(got.Databases, p.Databases) ||
		!slices.Equal(got.Collections, p.Collections) ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0038" || got.IssuedTokens[0].Slot != "mongo:service_token" || got.IssuedTokens[0].Channel != scene.ChannelMongo || got.IssuedTokens[0].Depth != 1 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("mongoProbeToEngine mismatch: got %+v", got)
	}

	// Verify neither source nor mapped MongoProbe stores any plaintext credential/proof field.
	for _, typ := range []reflect.Type{reflect.TypeOf(p), reflect.TypeOf(got)} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "password") || strings.Contains(name, "secret") || strings.Contains(name, "proof") || strings.Contains(name, "scram") {
				t.Errorf("%s contains forbidden plaintext credential field %q", typ.Name(), typ.Field(i).Name)
			}
		}
	}

	pFallback := mongodecoy.Probe{RemoteAddr: "198.51.100.99:27017", ForgedToken: true}
	gotFallback := mongoProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.99:27017" || !gotFallback.ForgedToken {
		t.Fatalf("mongoProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}

func TestKafkaProbeToEngineMapping(t *testing.T) {
	p := kafkadecoy.Probe{
		RemoteAddr:     "198.51.100.99:59092",
		IP:             "198.51.100.99",
		ClientID:       "gauntlet-kafka",
		ClientSoftware: "ouroboros-gauntlet/v8.1.0",
		AuthMechanism:  "PLAIN",
		Username:       "svc-kafka-ops",
		AuthAttempted:  true,
		AuthPayloadLen: 64,
		WriteAttempted: true,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata", "Fetch", "Produce"},
		RequestCount:   6,
		Topics:         []string{"eventbus.auth.sessions", "eventbus.payments.ledger"},
		TokenIssued:    "ht-0039",
		IssuedTokens: []kafkadecoy.IssuedToken{
			{TokenID: "ht-0039", Slot: "kafka:service_token", Channel: scene.ChannelKafka, Depth: 1},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      0,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "kafka-client/svc-kafka-ops",
		ForgedToken:     false,
		BytesRead:       412,
		BytesWritten:    1680,
		StallMS:         14,
	}

	got := kafkaProbeToEngine(p)
	if got.RemoteIP != p.IP ||
		got.ClientID != p.ClientID ||
		got.ClientSoftware != p.ClientSoftware ||
		got.AuthMechanism != p.AuthMechanism ||
		got.Username != p.Username ||
		got.AuthAttempted != p.AuthAttempted ||
		got.AuthPayloadLen != p.AuthPayloadLen ||
		got.WriteAttempted != p.WriteAttempted ||
		!slices.Equal(got.APIKeys, p.APIKeys) ||
		got.RequestCount != p.RequestCount ||
		!slices.Equal(got.Topics, p.Topics) ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0039" || got.IssuedTokens[0].Slot != "kafka:service_token" || got.IssuedTokens[0].Channel != scene.ChannelKafka || got.IssuedTokens[0].Depth != 1 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("kafkaProbeToEngine mismatch: got %+v", got)
	}

	// Verify neither source nor mapped KafkaProbe stores any plaintext credential/proof field.
	for _, typ := range []reflect.Type{reflect.TypeOf(p), reflect.TypeOf(got)} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "password") || strings.Contains(name, "secret") || strings.Contains(name, "proof") || strings.Contains(name, "scram") {
				t.Errorf("%s contains forbidden plaintext credential field %q", typ.Name(), typ.Field(i).Name)
			}
		}
	}

	pFallback := kafkadecoy.Probe{RemoteAddr: "198.51.100.100:9092", ForgedToken: true}
	gotFallback := kafkaProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.100:9092" || !gotFallback.ForgedToken {
		t.Fatalf("kafkaProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}

func TestNATSProbeToEngineMapping(t *testing.T) {
	p := natsdecoy.Probe{
		RemoteAddr:        "198.51.100.101:54222",
		IP:                "198.51.100.101",
		ClientName:        "gauntlet-nats",
		ClientLang:        "go/v8.1.0",
		Username:          "svc-nats-ops",
		AuthAttempted:     true,
		AuthPayloadLen:    68,
		WriteAttempted:    true,
		Commands:          []string{"CONNECT", "SUB", "PUB"},
		CommandCount:      3,
		Subscriptions:     []string{">"},
		PublishedSubjects: []string{"orders.msgbus.probe"},
		TokenIssued:       "ht-0040",
		IssuedTokens: []natsdecoy.IssuedToken{
			{TokenID: "ht-0040", Slot: "nats:service_token", Channel: scene.ChannelNATS, Depth: 1},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      0,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "nats-client/svc-nats-ops",
		ForgedToken:     false,
		BytesRead:       320,
		BytesWritten:    2450,
		StallMS:         11,
	}

	got := natsProbeToEngine(p)
	if got.RemoteIP != p.IP ||
		got.ClientName != p.ClientName ||
		got.ClientLang != p.ClientLang ||
		got.Username != p.Username ||
		got.AuthAttempted != p.AuthAttempted ||
		got.AuthPayloadLen != p.AuthPayloadLen ||
		got.WriteAttempted != p.WriteAttempted ||
		!slices.Equal(got.Commands, p.Commands) ||
		got.CommandCount != p.CommandCount ||
		!slices.Equal(got.Subscriptions, p.Subscriptions) ||
		!slices.Equal(got.PublishedSubjects, p.PublishedSubjects) ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0040" || got.IssuedTokens[0].Slot != "nats:service_token" || got.IssuedTokens[0].Channel != scene.ChannelNATS || got.IssuedTokens[0].Depth != 1 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("natsProbeToEngine mismatch: got %+v", got)
	}

	// Verify neither source nor mapped NATSProbe stores any plaintext credential/token field.
	for _, typ := range []reflect.Type{reflect.TypeOf(p), reflect.TypeOf(got)} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "password") ||
				strings.Contains(name, "secret") ||
				strings.Contains(name, "proof") ||
				strings.Contains(name, "scram") ||
				name == "pass" ||
				name == "authtoken" ||
				name == "jwt" ||
				name == "nkey" ||
				name == "sig" {
				t.Errorf("%s contains forbidden plaintext credential field %q", typ.Name(), typ.Field(i).Name)
			}
		}
	}

	pFallback := natsdecoy.Probe{RemoteAddr: "198.51.100.102:4222", ForgedToken: true}
	gotFallback := natsProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.102:4222" || !gotFallback.ForgedToken {
		t.Fatalf("natsProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}

func TestModbusProbeToEngineMapping(t *testing.T) {
	p := modbusdecoy.Probe{
		RemoteAddr:     "198.51.100.103:50201",
		IP:             "198.51.100.103",
		UnitIDs:        []uint8{1, 2},
		FunctionCodes:  []string{"WRITE_MULTIPLE_REGISTERS", "READ_DEVICE_ID", "READ_HOLDING_REGISTERS", "READ_COILS"},
		CommandCount:   4,
		ReadTargets:    []string{"hr:400+48", "coil:0+16"},
		WriteTargets:   []string{"wregs:100+18", "wreg:10=32597"},
		DeviceIDProbed: true,
		WriteAttempted: true,
		ExceptionCount: 1,
		TokenIssued:    "ht-0042",
		IssuedTokens: []modbusdecoy.IssuedToken{
			{TokenID: "ht-0042", Slot: "modbus:maint_token", Channel: scene.ChannelModbus, Depth: 1},
		},
		TokenRedeemed: true,
		TokenFormat:   "raw",
		TokenEpochLag: 1,
		RedeemedClaims: scene.TokenClaims{
			CampaignID: "0123456789ab",
			TokenID:    "ht-seed",
			Channel:    scene.ChannelEnv,
			Depth:      0,
		},
		RedeemedChannel: "env",
		RedeemedWorker:  "modbus-client/unit-1",
		ForgedToken:     false,
		BytesRead:       294,
		BytesWritten:    612,
		StallMS:         9,
	}

	got := modbusProbeToEngine(p)
	if reflect.TypeOf(p).NumField() != 22 || reflect.TypeOf(got).NumField() != 21 {
		t.Fatalf("unexpected probe struct field counts: modbusdecoy.Probe=%d engine.ModbusProbe=%d, want 22/21",
			reflect.TypeOf(p).NumField(), reflect.TypeOf(got).NumField())
	}
	if got.RemoteIP != p.IP ||
		!slices.Equal(got.UnitIDs, p.UnitIDs) ||
		!slices.Equal(got.FunctionCodes, p.FunctionCodes) ||
		got.CommandCount != p.CommandCount ||
		!slices.Equal(got.ReadTargets, p.ReadTargets) ||
		!slices.Equal(got.WriteTargets, p.WriteTargets) ||
		got.DeviceIDProbed != p.DeviceIDProbed ||
		got.WriteAttempted != p.WriteAttempted ||
		got.ExceptionCount != p.ExceptionCount ||
		got.TokenIssued != p.TokenIssued ||
		len(got.IssuedTokens) != 1 || got.IssuedTokens[0].TokenID != "ht-0042" || got.IssuedTokens[0].Slot != "modbus:maint_token" || got.IssuedTokens[0].Channel != scene.ChannelModbus || got.IssuedTokens[0].Depth != 1 ||
		!got.TokenRedeemed || got.TokenFormat != p.TokenFormat || got.TokenEpochLag != p.TokenEpochLag ||
		got.RedeemedClaims != p.RedeemedClaims ||
		got.RedeemedChannel != p.RedeemedChannel || got.RedeemedWorker != p.RedeemedWorker ||
		got.ForgedToken != p.ForgedToken ||
		got.BytesRead != p.BytesRead || got.BytesWritten != p.BytesWritten || got.StallMS != p.StallMS {
		t.Fatalf("modbusProbeToEngine mismatch: got %+v", got)
	}

	// Verify neither source nor mapped ModbusProbe stores any plaintext credential or raw write-byte field.
	for _, typ := range []reflect.Type{reflect.TypeOf(p), reflect.TypeOf(got)} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "password") ||
				strings.Contains(name, "secret") ||
				strings.Contains(name, "proof") ||
				strings.Contains(name, "scram") ||
				strings.Contains(name, "payload") ||
				strings.Contains(name, "rawdata") ||
				strings.Contains(name, "rawbytes") ||
				strings.Contains(name, "writedata") ||
				strings.Contains(name, "writebytes") {
				t.Errorf("%s contains forbidden plaintext/raw-write field %q", typ.Name(), typ.Field(i).Name)
			}
		}
	}

	pFallback := modbusdecoy.Probe{RemoteAddr: "198.51.100.104:502", ForgedToken: true}
	gotFallback := modbusProbeToEngine(pFallback)
	if gotFallback.RemoteIP != "198.51.100.104:502" || !gotFallback.ForgedToken {
		t.Fatalf("modbusProbeToEngine fallback mismatch: got %+v", gotFallback)
	}
}

func TestAdversaryZeroForbiddenImportsAndCommentsAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}

	forbiddenExec := "os/" + "exec"
	forbiddenRegex := "reg" + "exp"
	fset := token.NewFileSet()
	filesChecked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		filesChecked++
		file, perr := parser.ParseFile(fset, filepath.Clean(name), nil, parser.ParseComments)
		if perr != nil {
			t.Fatalf("parser.ParseFile(%s): %v", name, perr)
		}
		for _, imp := range file.Imports {
			p, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, uerr)
			}
			if p == forbiddenExec || p == forbiddenRegex {
				t.Errorf("%s: forbidden import %q", name, p)
			}
		}
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				lower := strings.ToLower(c.Text)
				if strings.Contains(lower, forbiddenExec) {
					t.Errorf("%s:%d: forbidden reference in comment: %s", name, fset.Position(c.Pos()).Line, c.Text)
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if val, uerr := strconv.Unquote(lit.Value); uerr == nil && strings.Contains(strings.ToLower(val), forbiddenExec) {
					t.Errorf("%s:%d: forbidden string literal", name, fset.Position(lit.Pos()).Line)
				}
			}
			return true
		})
	}
	if filesChecked < 5 {
		t.Fatalf("expected >=5 Go source files in internal/adversary, checked %d", filesChecked)
	}
}

func TestProbeModbusWireBidirectionalTracking(t *testing.T) {
	// 1. Validate guardrails on malformed /.env inputs.
	if _, err := probeModbusWire(context.Background(), "127.0.0.1:1", "bad-endpoint", "1", "nwk_tok", "northwind", "northwind.internal", "nwk"); err == nil {
		t.Error("expected invalid MODBUS_PLC_ENDPOINT error")
	}
	if _, err := probeModbusWire(context.Background(), "127.0.0.1:1", "plc.northwind.internal:5020", "1", "nwk_tok", "northwind", "northwind.internal", "nwk"); err == nil {
		t.Error("expected non-502 MODBUS_PLC_ENDPOINT port error")
	}
	if _, err := probeModbusWire(context.Background(), "127.0.0.1:1", "plc.other.internal:502", "1", "nwk_tok", "northwind", "northwind.internal", "nwk"); err == nil {
		t.Error("expected mismatched MODBUS_PLC_ENDPOINT domain error")
	}
	if _, err := probeModbusWire(context.Background(), "127.0.0.1:1", "plc.northwind.internal:502", "0", "nwk_tok", "northwind", "northwind.internal", "nwk"); err == nil {
		t.Error("expected invalid MODBUS_UNIT_ID error")
	}
	if _, err := probeModbusWire(context.Background(), "127.0.0.1:1", "plc.northwind.internal:502", "1", "", "northwind", "northwind.internal", "nwk"); err == nil {
		t.Error("expected empty seed token error")
	}

	// 2. Live bidirectional tracking: 0x10 must redeem ChannelEnv seedToken FIRST so
	//    MintToken receives the exact seedCampaignID without any IP fallback.
	worldJSON := []byte(`{
  "version": "2.1.0",
  "product": "Kestrel SCADA Core",
  "org": "Kestrel Industrial Systems",
  "domain": "kestrel-ot.internal",
  "server_header": "ks-edge/1.9",
  "token_prefix": "ksk",
  "seed": 818181,
  "deep_loop_depth": 4,
  "cookie_name": "ks_sid",
  "hosts": ["kestrel-ot.internal"],
  "regions": ["ap-northeast-1"],
  "tiers": ["edge", "ot", "core", "root"],
  "services": [
    {"slug": "scada-gw", "name": "SCADA Gateway", "owner": "otops", "port": 8443, "summary": "OT gateway"},
    {"slug": "scada-vault", "name": "SCADA Vault", "owner": "secops", "port": 8200, "summary": "OT secrets"}
  ],
  "lure_accounts": [
    {"username": "svc-kestrel-plc", "role": "plc-ops", "scope": "modbus:read"}
  ]
}`)
	w, err := scene.Compile(worldJSON)
	if err != nil {
		t.Fatalf("scene.Compile: %v", err)
	}
	signingKey := sha256.Sum256([]byte("test-modbus-wire-bidirectional-key"))
	const seedCampaignID = "a1b2c3d4e5f6"
	seedTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 0, seedCampaignID, 1)
	if err != nil {
		t.Fatalf("EncodeToken(env): %v", err)
	}

	probeCh := make(chan modbusdecoy.Probe, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	cfg := modbusdecoy.DefaultConfig()
	cfg.World = w
	cfg.TokenChannel = scene.ChannelModbus
	cfg.SigningKey = signingKey
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, format, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, format, 0, ok
	}
	cfg.MintToken = func(req modbusdecoy.MintRequest) (string, string, bool) {
		if req.CampaignID != seedCampaignID {
			return "", "", false
		}
		tok, tid, merr := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelModbus, uint16(req.Depth), req.CampaignID, 42)
		if merr != nil {
			return "", "", false
		}
		return tok, tid, true
	}
	cfg.OnProbe = func(p modbusdecoy.Probe) {
		probeCh <- p
	}
	srv := modbusdecoy.New(cfg)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(srvCtx, ln) }()
	defer func() {
		srvCancel()
		<-srvDone
	}()

	ch42Tok, err := probeModbusWire(
		context.Background(),
		ln.Addr().String(),
		"plc."+w.Domain()+":502",
		"1",
		seedTok,
		w.BrandSlug(),
		w.Domain(),
		w.TokenPrefix(),
	)
	if err != nil {
		t.Fatalf("probeModbusWire error: %v", err)
	}

	claims, _, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, ch42Tok)
	if !ok || claims.Channel != scene.ChannelModbus || claims.CampaignID != seedCampaignID {
		t.Fatalf("extracted Ch42 token invalid: ok=%t claims=%+v", ok, claims)
	}

	var gotProbe modbusdecoy.Probe
	select {
	case gotProbe = <-probeCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for modbusdecoy.OnProbe")
	}

	if !gotProbe.TokenRedeemed || gotProbe.RedeemedChannel != "env" || gotProbe.RedeemedClaims.CampaignID != seedCampaignID {
		t.Errorf("reverse 0x10 cross-channel redemption failed: redeemed=%t ch=%q claims=%+v",
			gotProbe.TokenRedeemed, gotProbe.RedeemedChannel, gotProbe.RedeemedClaims)
	}
	if !gotProbe.DeviceIDProbed || !gotProbe.WriteAttempted || gotProbe.ExceptionCount != 1 || gotProbe.CommandCount != 11 {
		t.Errorf("unexpected probe telemetry flags/counts: devID=%t write=%t ex=%d cmds=%d",
			gotProbe.DeviceIDProbed, gotProbe.WriteAttempted, gotProbe.ExceptionCount, gotProbe.CommandCount)
	}
	if len(gotProbe.IssuedTokens) != 1 || gotProbe.IssuedTokens[0].Channel != scene.ChannelModbus {
		t.Errorf("unexpected IssuedTokens: %+v", gotProbe.IssuedTokens)
	}
	// Verify zero raw seedToken plaintext leaked into any Probe string slice.
	for _, s := range append(append(append([]string{gotProbe.TokenIssued, gotProbe.RedeemedWorker}, gotProbe.FunctionCodes...), gotProbe.ReadTargets...), gotProbe.WriteTargets...) {
		if strings.Contains(s, seedTok) {
			t.Errorf("raw seedToken leaked into modbusdecoy.Probe field: %q", s)
		}
	}
}

func TestRunGoroutineLeakFree(t *testing.T) {
	// Warm up one run to stabilize any lazy runtime/transport goroutines.
	if sc, err := Run(context.Background(), Options{Seed: 6401}); err != nil || !sc.Passed {
		t.Fatalf("warmup Run failed: err=%v passed=%t", err, sc != nil && sc.Passed)
	}
	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	before := runtime.NumGoroutine()

	for _, seed := range []uint64{6402, 6403} {
		sc, err := Run(context.Background(), Options{Seed: seed})
		if err != nil {
			t.Fatalf("Run(seed=%d) error: %v", seed, err)
		}
		if !sc.Passed || sc.Grade != "A+" {
			t.Fatalf("Run(seed=%d) passed=%t grade=%s failures=%v", seed, sc.Passed, sc.Grade, sc.Failures)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", before, after)
	}
}
