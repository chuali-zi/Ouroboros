package console

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// validateConsoleAttackNavigatorStrict mirrors internal/forensics.ValidateAttackNavigator
// without violating the console Import DAG (zero internal/forensics import).
func validateConsoleAttackNavigatorStrict(t *testing.T, raw []byte) AttackNavigatorLayer {
	t.Helper()
	if len(raw) == 0 {
		t.Fatal("Navigator payload is empty")
	}
	if len(raw) > 16<<20 {
		t.Fatalf("Navigator payload exceeds 16 MiB: %d", len(raw))
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		t.Fatal("Navigator payload contains NUL byte")
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatal("Navigator payload must end with trailing LF")
	}
	if !bytes.Contains(raw, []byte("\n  \"domain\": \"enterprise-attack\"")) {
		t.Fatalf("Navigator payload missing 2-space indentation:\n%s", string(raw[:min(len(raw), 400)]))
	}
	if bytes.Contains(raw, []byte(`\u0026`)) {
		t.Fatal("Navigator payload escaped '&' as \\u0026 (SetEscapeHTML(false) required)")
	}
	if !bytes.Contains(raw, []byte(`"Ouroboros Active-Defense ATT&CK Coverage`)) {
		t.Fatal("Navigator payload missing unescaped ATT&CK name")
	}
	if bytes.Contains(raw, []byte(": null")) {
		t.Fatalf("Navigator payload emitted null JSON value:\n%s", string(raw))
	}

	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&generic); err != nil {
		t.Fatalf("malformed Navigator JSON: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		t.Fatalf("unexpected trailing JSON data after Navigator root: %v", err)
	}

	rootObj, ok := generic.(map[string]any)
	if !ok {
		t.Fatal("Navigator root must be a JSON object")
	}
	for _, key := range []string{"techniques", "legendItems", "metadata", "links"} {
		val, exists := rootObj[key]
		if !exists || val == nil {
			t.Fatalf("required array field %q missing or null", key)
		}
		if _, isArr := val.([]any); !isArr {
			t.Fatalf("field %q must be a JSON array", key)
		}
	}

	var doc AttackNavigatorLayer
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal AttackNavigatorLayer: %v", err)
	}
	if doc.Versions.Attack != "15" || doc.Versions.Navigator != "4.5" || doc.Versions.Layer != "4.5" {
		t.Fatalf("unexpected versions: %+v", doc.Versions)
	}
	if doc.Domain != "enterprise-attack" {
		t.Fatalf("unexpected domain: %q", doc.Domain)
	}
	if doc.Sorting != 3 {
		t.Fatalf("unexpected sorting: %d, want 3", doc.Sorting)
	}
	if doc.HideDisabled {
		t.Fatal("hideDisabled must be false")
	}
	if doc.Layout.Layout != "side" || doc.Layout.AggregateFunction != "max" ||
		!doc.Layout.ShowID || !doc.Layout.ShowName ||
		doc.Layout.ShowAggregateScores || doc.Layout.CountUnscored ||
		doc.Layout.ExpandedSubtechniques != "none" {
		t.Fatalf("unexpected layout: %+v", doc.Layout)
	}
	wantPlatforms := []string{"Linux", "Windows", "macOS", "Containers", "IaaS", "SaaS", "Network", "PRE"}
	if !slices.Equal(doc.Filters.Platforms, wantPlatforms) {
		t.Fatalf("filters.platforms=%v, want %v", doc.Filters.Platforms, wantPlatforms)
	}
	wantGrad := []string{"#91cf60", "#fee08b", "#fc8d59", "#d73027"}
	if !slices.Equal(doc.Gradient.Colors, wantGrad) || doc.Gradient.MinValue != 0 || doc.Gradient.MaxValue != 100 {
		t.Fatalf("unexpected gradient: %+v", doc.Gradient)
	}
	if len(doc.LegendItems) != 4 ||
		doc.LegendItems[0] != (AttackNavigatorLegend{Label: "Low (1-34)", Color: "#91cf60"}) ||
		doc.LegendItems[1] != (AttackNavigatorLegend{Label: "Medium (35-59)", Color: "#fee08b"}) ||
		doc.LegendItems[2] != (AttackNavigatorLegend{Label: "High (60-79)", Color: "#fc8d59"}) ||
		doc.LegendItems[3] != (AttackNavigatorLegend{Label: "Critical (80-100)", Color: "#d73027"}) {
		t.Fatalf("unexpected legendItems: %+v", doc.LegendItems)
	}
	if !doc.ShowTacticRowBackground || doc.TacticRowBackground != "#dddddd" ||
		!doc.SelectTechniquesAcrossTactics || doc.SelectSubtechniquesWithParent || doc.SelectVisibleTechniques {
		t.Fatalf("unexpected visual flags: bg=%v/%q across=%v sub=%v vis=%v",
			doc.ShowTacticRowBackground, doc.TacticRowBackground,
			doc.SelectTechniquesAcrossTactics, doc.SelectSubtechniquesWithParent, doc.SelectVisibleTechniques)
	}
	if doc.Links == nil {
		t.Fatal("links must be non-nil")
	}

	if doc.Techniques == nil {
		t.Fatal("techniques must be non-nil")
	}
	if len(doc.Techniques) > len(graphMITRECatalog) {
		t.Fatalf("techniques len=%d exceeds frozen 14-technique catalog", len(doc.Techniques))
	}

	prevID := ""
	for i, tech := range doc.Techniques {
		spec, known := graphMITREByID[tech.TechniqueID]
		if !known {
			t.Errorf("techniques[%d].techniqueID=%q not in frozen 14-technique catalog", i, tech.TechniqueID)
		}
		if prevID != "" && tech.TechniqueID <= prevID {
			t.Errorf("techniques[%d].techniqueID=%q violates strict ASCII ascending unique order after %q", i, tech.TechniqueID, prevID)
		}
		prevID = tech.TechniqueID

		wantTactic := mitreTacticToNavigatorKebab[spec.tactic]
		if tech.Tactic != wantTactic {
			t.Errorf("techniques[%d].tactic=%q, want %q", i, tech.Tactic, wantTactic)
		}
		if tech.Score < 1 || tech.Score > 100 {
			t.Errorf("techniques[%d].score=%d out of [1,100]", i, tech.Score)
		}
		wantColor, wantBand := attackNavigatorScoreBand(tech.Score)
		if tech.Color != wantColor {
			t.Errorf("techniques[%d].color=%q, want %q for score %d", i, tech.Color, wantColor, tech.Score)
		}
		if !tech.Enabled || tech.ShowSubtechniques {
			t.Errorf("techniques[%d] enabled=%v showSubtechniques=%v, want true/false", i, tech.Enabled, tech.ShowSubtechniques)
		}
		if len(tech.Comment) > maxAttackNavigatorCommentBytes {
			t.Errorf("techniques[%d].comment len=%d exceeds 512B", i, len(tech.Comment))
		}
		if len(tech.Metadata) < 3 {
			t.Errorf("techniques[%d].metadata len=%d, want >= 3", i, len(tech.Metadata))
			continue
		}
		if tech.Metadata[0].Name != "hits" || tech.Metadata[1].Name != "campaigns" || tech.Metadata[2].Name != "severity_band" {
			t.Errorf("techniques[%d].metadata order invalid: %+v", i, tech.Metadata)
		}
		if tech.Metadata[2].Value != wantBand {
			t.Errorf("techniques[%d].metadata severity_band=%q, want %q", i, tech.Metadata[2].Value, wantBand)
		}
		for _, m := range tech.Metadata[3:] {
			if m.Name != "first_seen" && m.Name != "last_seen" {
				t.Errorf("techniques[%d] unexpected extra metadata key %q", i, m.Name)
			}
			if !strings.HasSuffix(m.Value, "Z") {
				t.Errorf("techniques[%d].metadata[%s]=%q not UTC Z", i, m.Name, m.Value)
			}
			if _, err := time.Parse(time.RFC3339, m.Value); err != nil {
				t.Errorf("techniques[%d].metadata[%s]=%q invalid RFC3339: %v", i, m.Name, m.Value, err)
			}
		}
	}

	wantMetaKeys := []string{
		"schema_version",
		"ouroboros_version",
		"source",
		"generated_at",
		"campaign_filter",
		"campaigns_total",
		"techniques_covered",
	}
	if len(doc.Metadata) != len(wantMetaKeys) {
		t.Fatalf("top-level metadata len=%d, want %d: %+v", len(doc.Metadata), len(wantMetaKeys), doc.Metadata)
	}
	topMeta := make(map[string]string, len(doc.Metadata))
	for i, k := range wantMetaKeys {
		if doc.Metadata[i].Name != k {
			t.Errorf("metadata[%d].name=%q, want %q", i, doc.Metadata[i].Name, k)
		}
		topMeta[doc.Metadata[i].Name] = doc.Metadata[i].Value
	}
	if topMeta["schema_version"] != AttackNavigatorSchemaVersion {
		t.Errorf("schema_version=%q, want %q", topMeta["schema_version"], AttackNavigatorSchemaVersion)
	}
	if topMeta["ouroboros_version"] != "v8.1.0" {
		t.Errorf("ouroboros_version=%q, want v8.1.0", topMeta["ouroboros_version"])
	}
	if topMeta["source"] != "console_live" {
		t.Errorf("source=%q, want console_live", topMeta["source"])
	}
	if !strings.HasSuffix(topMeta["generated_at"], "Z") {
		t.Errorf("generated_at=%q not UTC Z", topMeta["generated_at"])
	}
	if _, err := time.Parse(time.RFC3339, topMeta["generated_at"]); err != nil {
		t.Errorf("generated_at=%q invalid RFC3339: %v", topMeta["generated_at"], err)
	}
	wantCovered := strconv.Itoa(len(doc.Techniques)) + "/14"
	if topMeta["techniques_covered"] != wantCovered {
		t.Errorf("techniques_covered=%q, want %q", topMeta["techniques_covered"], wantCovered)
	}

	return doc
}

func TestAttackNavigatorScoreFormulaAndColorBands(t *testing.T) {
	// Verify exact deterministic formula:
	// score = clamp(tacticBase + min(15, max(0, hits-1)*3) + min(10, max(0, campaigns-1)*5), 1, 100)
	for _, tc := range []struct {
		tactic    string
		hits      int
		campaigns int
		wantScore int
		wantColor string
		wantBand  string
	}{
		{"reconnaissance", 1, 1, 20, "#91cf60", "low"},
		{"reconnaissance", 5, 1, 32, "#91cf60", "low"},
		{"reconnaissance", 6, 1, 35, "#fee08b", "medium"},
		{"reconnaissance", 10, 3, 45, "#fee08b", "medium"},
		{"discovery", 1, 1, 30, "#91cf60", "low"},
		{"discovery", 3, 2, 41, "#fee08b", "medium"},
		{"credential-access", 1, 1, 45, "#fee08b", "medium"},
		{"credential-access", 6, 1, 60, "#fc8d59", "high"},
		{"collection", 1, 1, 50, "#fee08b", "medium"},
		{"collection", 4, 2, 64, "#fc8d59", "high"},
		{"initial-access", 1, 1, 60, "#fc8d59", "high"},
		{"initial-access", 6, 2, 80, "#d73027", "critical"},
		{"execution", 1, 1, 65, "#fc8d59", "high"},
		{"command-and-control", 1, 1, 70, "#fc8d59", "high"},
		{"lateral-movement", 1, 1, 75, "#fc8d59", "high"},
		{"lateral-movement", 2, 2, 83, "#d73027", "critical"},
		{"exfiltration", 1, 1, 80, "#d73027", "critical"},
		{"exfiltration", 99, 99, 100, "#d73027", "critical"},
		{"unknown", 0, 0, 1, "#91cf60", "low"},
	} {
		gotScore := computeAttackNavigatorScore(tc.tactic, tc.hits, tc.campaigns)
		if gotScore != tc.wantScore {
			t.Errorf("score(%s, hits=%d, camps=%d)=%d, want %d", tc.tactic, tc.hits, tc.campaigns, gotScore, tc.wantScore)
		}
		gotColor, gotBand := attackNavigatorScoreBand(gotScore)
		if gotColor != tc.wantColor || gotBand != tc.wantBand {
			t.Errorf("band(%d)=(%q,%q), want (%q,%q)", gotScore, gotColor, gotBand, tc.wantColor, tc.wantBand)
		}
	}
}

func TestAttackNavigatorSecretRedactionAndTruncation(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
	snap := engine.Snapshot{
		At:      t0,
		Started: t0.Add(-time.Minute),
		Active: []engine.CampaignSummary{
			{ID: "camp-redact", Start: t0, Last: t0, State: "active", WorkerCount: 1, Probes: 1},
		},
		Events: []engine.Event{
			{
				Seq: 1, At: t0, CampaignID: "camp-redact", WorkerID: "w1", IP: "198.51.100.77",
				Method: "GET", Path: "/.env?password=SuperSecretPassword99&maint_tok=hlk_secret_42&api_key=ak_live_12345",
				RouteKind: "recon_env", UserAgent: "scanner/1.0",
			},
			{
				Seq: 2, At: t0.Add(time.Second), CampaignID: "camp-redact", WorkerID: "w2", IP: "198.51.100.78",
				Method: "MODBUS", Path: "/modbus/write", RouteKind: "modbus_decoy",
				UserAgent: "modbus-client/unit-1", TokenAction: "redeemed",
			},
		},
		Signals: engine.SignalFeed{
			Items: []engine.Signal{
				{
					Seq: 1, EventSeq: 1, At: t0, CampaignID: "camp-redact", WorkerID: "w1", IP: "198.51.100.77",
					Rule:    engine.SignalReconLureHit,
					Summary: "Bearer TopSecretBearerToken123 session_secret=TopSecretSess99 hl_sid=SecretCookie77",
					Evidence: []engine.EvidencePoint{
						{Step: 1, WorkerID: "w1", Action: "lure", Object: "/.env?token=RawSecretTok88&jwt=eyJhbGciOiJIUzI1NiJ9.secret"},
					},
				},
			},
		},
	}

	raw, techCount, err := RenderAttackNavigatorFromSnapshot(snap, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigatorFromSnapshot: %v", err)
	}
	if techCount == 0 {
		t.Fatal("expected non-zero techniques")
	}
	validateConsoleAttackNavigatorStrict(t, raw)

	body := string(raw)
	for _, secret := range []string{
		"SuperSecretPassword99",
		"hlk_secret_42",
		"ak_live_12345",
		"TopSecretBearerToken123",
		"TopSecretSess99",
		"SecretCookie77",
		"RawSecretTok88",
		"eyJhbGciOiJIUzI1NiJ9.secret",
	} {
		if strings.Contains(body, secret) {
			t.Fatalf("Navigator JSON leaked raw secret %q", secret)
		}
	}

	// Verify sanitizeNavigatorIndicator redacts query and inline markers and truncates cleanly.
	ind := sanitizeNavigatorIndicator("path:/api/v1/login?password=SecretVal1&maint_tok=TokVal2&ok=1 session_secret=SessVal3 jwt:JwtVal4")
	for _, secret := range []string{"SecretVal1", "TokVal2", "SessVal3", "JwtVal4"} {
		if strings.Contains(ind, secret) {
			t.Fatalf("sanitizeNavigatorIndicator leaked %q in %q", secret, ind)
		}
	}
	if !strings.Contains(ind, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in %q", ind)
	}
	if len(ind) > maxAttackNavigatorIndicatorLen {
		t.Fatalf("indicator len=%d exceeds %d", len(ind), maxAttackNavigatorIndicatorLen)
	}

	// Verify UTF-8 safe comment truncation <= 512 bytes.
	longInds := []string{
		strings.Repeat("中", 80),
		strings.Repeat("文", 80),
		strings.Repeat("测", 80),
		strings.Repeat("试", 80),
		strings.Repeat("串", 80),
	}
	c := buildAttackNavigatorComment(5, 2, longInds)
	if len(c) > maxAttackNavigatorCommentBytes {
		t.Fatalf("comment len=%d exceeds %d", len(c), maxAttackNavigatorCommentBytes)
	}
}

func TestAttackNavigatorModbusAttributionAndRingWrap(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)
	forbiddenForModbus := []string{"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"}

	// 1. Read-only Modbus event -> T1213 only (no T1592, no T1190, no forbidden 7).
	readLayer := BuildAttackNavigatorFromSnapshot(engine.Snapshot{
		At:     t0,
		Active: []engine.CampaignSummary{{ID: "c-mb-read", Start: t0, Last: t0, State: "active"}},
		Events: []engine.Event{
			{Seq: 1, At: t0, CampaignID: "c-mb-read", WorkerID: "w1", IP: "198.51.100.11", Method: "MODBUS", Path: "/modbus/read", RouteKind: "modbus_decoy", UserAgent: "modbus-client/unit-1"},
		},
	}, "")
	if len(readLayer.Techniques) != 1 || readLayer.Techniques[0].TechniqueID != "T1213" || readLayer.Techniques[0].Tactic != "collection" {
		t.Fatalf("modbus /read techniques=%+v, want [T1213/collection]", readLayer.Techniques)
	}

	// 2. Device ID probe -> T1213 + T1592 (strictly sorted ascending: T1213, T1592).
	devLayer := BuildAttackNavigatorFromSnapshot(engine.Snapshot{
		At:     t0,
		Active: []engine.CampaignSummary{{ID: "c-mb-dev", Start: t0, Last: t0, State: "active"}},
		Events: []engine.Event{
			{Seq: 1, At: t0, CampaignID: "c-mb-dev", WorkerID: "w1", IP: "198.51.100.12", Method: "MODBUS", Path: "/modbus/device-id", RouteKind: "modbus_decoy", UserAgent: "modbus-client/unit-1"},
		},
	}, "")
	gotDev := make([]string, 0, len(devLayer.Techniques))
	for _, tech := range devLayer.Techniques {
		gotDev = append(gotDev, tech.TechniqueID)
	}
	if !slices.Equal(gotDev, []string{"T1213", "T1592"}) {
		t.Fatalf("modbus /device-id techniques=%v, want [T1213 T1592]", gotDev)
	}

	// 3. Write attempt + Ch42 token redemption -> T1078, T1190, T1213 (strictly sorted ascending) and zero forbidden 7.
	writeLayer := BuildAttackNavigatorFromSnapshot(engine.Snapshot{
		At:     t0,
		Active: []engine.CampaignSummary{{ID: "c-mb-write", Start: t0, Last: t0, State: "active"}},
		Events: []engine.Event{
			{Seq: 1, At: t0, CampaignID: "c-mb-write", WorkerID: "w1", IP: "198.51.100.13", Method: "MODBUS", Path: "/modbus/write", RouteKind: "modbus_decoy", UserAgent: "modbus-client/unit-1", TokenAction: "redeemed"},
		},
	}, "")
	gotWrite := make([]string, 0, len(writeLayer.Techniques))
	for _, tech := range writeLayer.Techniques {
		gotWrite = append(gotWrite, tech.TechniqueID)
	}
	if !slices.Equal(gotWrite, []string{"T1078", "T1190", "T1213"}) {
		t.Fatalf("modbus /write+redeem techniques=%v, want [T1078 T1190 T1213]", gotWrite)
	}
	for _, bad := range forbiddenForModbus {
		if slices.Contains(gotWrite, bad) || slices.Contains(gotDev, bad) {
			t.Fatalf("Modbus unexpectedly triggered forbidden technique %s", bad)
		}
	}

	// 4. Ring-wrap fallback: only CampaignSummary.Tokens (Channel: "modbus", RedeemedCount: 1), zero retained Events.
	wrapRaw, wrapCnt, err := RenderAttackNavigatorFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-mb-wrap",
				Start: t0.Add(-time.Minute),
				Last:  t0,
				State: "active",
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-mb-wrap", Channel: "modbus", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigatorFromSnapshot(ring-wrap): %v", err)
	}
	if wrapCnt != 2 {
		t.Fatalf("ring-wrap tech count=%d, want 2 (T1078, T1213)", wrapCnt)
	}
	wrapDoc := validateConsoleAttackNavigatorStrict(t, wrapRaw)
	if wrapDoc.Techniques[0].TechniqueID != "T1078" || wrapDoc.Techniques[1].TechniqueID != "T1213" {
		t.Fatalf("ring-wrap techniques=%+v, want [T1078, T1213]", wrapDoc.Techniques)
	}
}

func TestAttackNavigatorEndpointSixStagePipelineETagCounterAndARTEX(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Nil receiver safety & non-positive clamping.
	var nilConsole *Console
	nilConsole.SetAttackNavigatorRateLimit(10, time.Second)
	c.SetAttackNavigatorRateLimit(0, 0)

	// Empty snapshot renders valid Navigator v4.5 with non-null techniques:[].
	emptyRaw, emptyCnt, err := RenderAttackNavigatorFromSnapshot(s.Snapshot(), "")
	if err != nil {
		t.Fatalf("RenderAttackNavigatorFromSnapshot(empty): %v", err)
	}
	if emptyCnt != 0 {
		t.Fatalf("empty tech count=%d, want 0", emptyCnt)
	}
	emptyDoc := validateConsoleAttackNavigatorStrict(t, emptyRaw)
	if len(emptyDoc.Techniques) != 0 {
		t.Fatalf("expected 0 techniques for empty snapshot, got %d", len(emptyDoc.Techniques))
	}

	// Seed 2 distinct campaigns (campaign A: /.env + Modbus device-id + Modbus write + Ch42 redemption; campaign B: LDAP + DNS).
	var envRawTok string
	outA, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.30",
		UserAgent: "ics-scanner/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envRawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "modbus", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("MODBUS_PLC_ENDPOINT=plc.helios-ops.internal:502\n")}
	})
	if err != nil {
		t.Fatal(err)
	}
	claimsA, fmtA, lagA, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envRawTok)
	if !ok {
		t.Fatal("failed to verify envRawTok")
	}
	*now = now.Add(250 * time.Millisecond)
	mbRawTok, mbTokID, ok := s.MintDataDecoyToken(outA.CampaignID, "203.0.113.31", scene.ChannelModbus, 1)
	if !ok {
		t.Fatal("failed to mint ChannelModbus token")
	}
	if _, err := s.RecordModbusProbe(engine.ModbusProbe{
		RemoteIP:       "203.0.113.31",
		UnitIDs:        []uint8{1},
		FunctionCodes:  []string{"READ_DEVICE_ID"},
		CommandCount:   1,
		DeviceIDProbed: true,
		TokenIssued:    mbTokID,
		IssuedTokens:   []engine.ModbusIssuedToken{{TokenID: mbTokID, Channel: scene.ChannelModbus, Depth: 1}},
		BytesWritten:   148,
	}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(250 * time.Millisecond)
	if _, err := s.RecordModbusProbe(engine.ModbusProbe{
		RemoteIP:       "203.0.113.32",
		UnitIDs:        []uint8{1},
		FunctionCodes:  []string{"WRITE_MULTIPLE_REGISTERS"},
		CommandCount:   1,
		WriteTargets:   []string{"wregs:400+24"},
		WriteAttempted: true,
		TokenRedeemed:  true,
		TokenFormat:    fmtA,
		TokenEpochLag:  lagA,
		RedeemedClaims: claimsA,
		BytesWritten:   64,
	}); err != nil {
		t.Fatal(err)
	}
	_ = mbRawTok

	*now = now.Add(250 * time.Millisecond)
	outB, err := s.RecordDNSProbe(engine.DNSProbe{
		IP:           "192.0.2.88",
		QName:        "exfil.oast.helios-ops.internal",
		QType:        "TXT",
		RCode:        "NOERROR",
		BytesWritten: 96,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Stage 1: Method gate (only GET and HEAD; POST/PUT/DELETE -> 405 + Allow: GET, HEAD; zero ETag/Navigator headers).
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := doGet(c, m, "/control/export/attack-navigator.json", auth)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s /control/export/attack-navigator.json: code=%d allow=%q, want 405 / GET, HEAD", m, rec.Code, rec.Header().Get("Allow"))
		}
		if rec.Header().Get("ETag") != "" || rec.Header().Get("X-Ouroboros-Navigator-Techniques") != "" {
			t.Fatalf("%s leaked headers on 405", m)
		}
	}

	// Stage 2: Request hygiene (ForceQuery, RawPath, IsAbs, non-zero body, TE -> 400).
	for _, badPath := range []string{"/control/export/attack-navigator.json?"} {
		rec := doGet(c, http.MethodGet, badPath, auth)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("hygiene %q: code=%d, want 400", badPath, rec.Code)
		}
	}
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+consoleHost+"/control/export/attack-navigator.json", strings.NewReader("abc"))
		req.Host = consoleHost
		req.Header = auth.Clone()
		rec := &testRespRecorder{header: make(http.Header)}
		c.ServeHTTP(rec, req)
		if rec.code != http.StatusBadRequest {
			t.Fatalf("non-zero body: code=%d, want 400", rec.code)
		}
	}
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+consoleHost+"/control/export/attack-navigator.json", nil)
		req.Host = consoleHost
		req.URL.RawPath = "/control/export/attack-navigator.json"
		req.Header = auth.Clone()
		rec := &testRespRecorder{header: make(http.Header)}
		c.ServeHTTP(rec, req)
		if rec.code != http.StatusBadRequest {
			t.Fatalf("RawPath hygiene: code=%d, want 400", rec.code)
		}
	}
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+consoleHost+"/control/export/attack-navigator.json", nil)
		req.Host = consoleHost
		req.TransferEncoding = []string{"chunked"}
		req.Header = auth.Clone()
		rec := &testRespRecorder{header: make(http.Header)}
		c.ServeHTTP(rec, req)
		if rec.code != http.StatusBadRequest {
			t.Fatalf("TransferEncoding hygiene: code=%d, want 400", rec.code)
		}
	}

	// Stage 3: Pre-Auth strictly precedes rate limit, query validation, and ETag exposure.
	c.SetAttackNavigatorRateLimit(1, time.Minute)
	// Exhaust the 1-request budget with a valid HEAD? Wait — verify unauth fails BEFORE consuming limiter!
	for _, tc := range []struct {
		name string
		path string
		hdr  http.Header
		want int
	}{
		{"missing_auth_bad_query", "/control/export/attack-navigator.json?bad=1&x=2", nil, http.StatusUnauthorized},
		{"wrong_bearer", "/control/export/attack-navigator.json", http.Header{"Authorization": {"Bearer wrong-key-0000000000000000000000000"}}, http.StatusUnauthorized},
		{"evil_origin", "/control/export/attack-navigator.json", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, http.StatusForbidden},
		{"cross_site", "/control/export/attack-navigator.json", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, http.StatusForbidden},
	} {
		rec := doGet(c, http.MethodGet, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Fatalf("pre-auth %s: code=%d, want %d", tc.name, rec.Code, tc.want)
		}
		if rec.Header().Get("ETag") != "" || rec.Header().Get("X-Ouroboros-Navigator-Techniques") != "" {
			t.Fatalf("pre-auth %s leaked Navigator headers", tc.name)
		}
	}

	// Stage 4: Rate limiter (1st authorized request succeeds; 2nd returns 429 + Retry-After: 1; HEAD 429 has empty body).
	recFirst := doGet(c, http.MethodHead, "/control/export/attack-navigator.json", auth)
	if recFirst.Code != http.StatusOK {
		t.Fatalf("first authorized HEAD after unauth attempts failed: code=%d (pre-auth should not consume limiter)", recFirst.Code)
	}
	rec429Get := doGet(c, http.MethodGet, "/control/export/attack-navigator.json", auth)
	if rec429Get.Code != http.StatusTooManyRequests || rec429Get.Header().Get("Retry-After") != "1" || !strings.Contains(rec429Get.Body.String(), "rate_limit_exceeded") {
		t.Fatalf("GET 429 mismatch: code=%d retry=%q body=%q", rec429Get.Code, rec429Get.Header().Get("Retry-After"), rec429Get.Body.String())
	}
	rec429Head := doGet(c, http.MethodHead, "/control/export/attack-navigator.json", auth)
	if rec429Head.Code != http.StatusTooManyRequests || rec429Head.Header().Get("Retry-After") != "1" || rec429Head.Body.Len() != 0 {
		t.Fatalf("HEAD 429 mismatch: code=%d retry=%q bodyLen=%d", rec429Head.Code, rec429Head.Header().Get("Retry-After"), rec429Head.Body.Len())
	}
	// Even while rate limited, unauthenticated callers MUST STILL get 401!
	if recUnauth429 := doGet(c, http.MethodGet, "/control/export/attack-navigator.json", nil); recUnauth429.Code != http.StatusUnauthorized {
		t.Fatalf("unauth while rate-limited: code=%d, want 401", recUnauth429.Code)
	}

	// Restore default rate limit (60 req / 10s).
	c.SetAttackNavigatorRateLimit(60, 10*time.Second)

	// Stage 5: Strict byte-level ?campaign=<id> query validation (zero regex).
	for _, badQ := range []string{
		"foo=bar",
		"campaign=",
		"campaign=a&campaign=b",
		"campaign=a;b",
		"campaign=a%20b",
		"campaign=a+b",
		"campaign=a=b",
		"campaign=../etc/passwd",
		"campaign=" + strings.Repeat("a", 161),
	} {
		rec := doGet(c, http.MethodGet, "/control/export/attack-navigator.json?"+badQ, auth)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad query %q: code=%d, want 400", badQ, rec.Code)
		}
	}

	// Verify export counter is STILL 0 after all 4xx / 429 / HEAD requests!
	if got := s.MetricsSnapshot().TotalNavigatorExports; got != 0 {
		t.Fatalf("TotalNavigatorExports=%d after HEAD/4xx/429, want 0", got)
	}

	// Stage 6A: HEAD 200 returns canonical headers + weak ETag, empty body, does NOT increment counter.
	recHead := doGet(c, http.MethodHead, "/control/export/attack-navigator.json", auth)
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD 200 code=%d", recHead.Code)
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("HEAD 200 wrote %d body bytes, want 0", recHead.Body.Len())
	}
	headETag := recHead.Header().Get("ETag")
	if !strings.HasPrefix(headETag, `W/"attack-nav-v1-`) || !strings.HasSuffix(headETag, `"`) {
		t.Fatalf("unexpected HEAD ETag %q", headETag)
	}
	if recHead.Header().Get("Content-Type") != AttackNavigatorMediaType {
		t.Fatalf("HEAD Content-Type=%q, want %q", recHead.Header().Get("Content-Type"), AttackNavigatorMediaType)
	}
	if recHead.Header().Get("Content-Disposition") != `attachment; filename="ouroboros-attack-navigator.json"` {
		t.Fatalf("HEAD Content-Disposition=%q", recHead.Header().Get("Content-Disposition"))
	}
	if recHead.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HEAD Cache-Control=%q, want no-store", recHead.Header().Get("Cache-Control"))
	}
	headCL := recHead.Header().Get("Content-Length")
	headTechs := recHead.Header().Get("X-Ouroboros-Navigator-Techniques")
	if got := s.MetricsSnapshot().TotalNavigatorExports; got != 0 {
		t.Fatalf("HEAD 200 incremented TotalNavigatorExports to %d, want 0", got)
	}

	// Stage 6B: GET 200 returns exact matching headers + valid Navigator v4.5 JSON + increments counter to 1.
	recGet := doGet(c, http.MethodGet, "/control/export/attack-navigator.json", auth)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET 200 code=%d", recGet.Code)
	}
	if recGet.Header().Get("ETag") != headETag {
		t.Fatalf("GET ETag=%q != HEAD ETag=%q", recGet.Header().Get("ETag"), headETag)
	}
	if recGet.Header().Get("Content-Length") != headCL || strconv.Itoa(recGet.Body.Len()) != headCL {
		t.Fatalf("GET Content-Length=%q bodyLen=%d vs HEAD=%q", recGet.Header().Get("Content-Length"), recGet.Body.Len(), headCL)
	}
	if recGet.Header().Get("X-Ouroboros-Navigator-Techniques") != headTechs {
		t.Fatalf("GET X-Ouroboros-Navigator-Techniques=%q vs HEAD=%q", recGet.Header().Get("X-Ouroboros-Navigator-Techniques"), headTechs)
	}
	if recGet.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET Cache-Control=%q, want no-store", recGet.Header().Get("Cache-Control"))
	}
	doc := validateConsoleAttackNavigatorStrict(t, recGet.Body.Bytes())
	if strconv.Itoa(len(doc.Techniques)) != headTechs {
		t.Fatalf("header tech count=%q != body techniques len=%d", headTechs, len(doc.Techniques))
	}
	if got := s.MetricsSnapshot().TotalNavigatorExports; got != 1 {
		t.Fatalf("GET 200 TotalNavigatorExports=%d, want 1", got)
	}

	// Expect T1048.003 (DNS), T1078 (redeemed), T1190 (Modbus write + exploit), T1213 (Modbus), T1552.001 (.env), T1592 (Modbus device-id), T1595 (.env).
	gotIDs := make(map[string]bool, len(doc.Techniques))
	for _, tech := range doc.Techniques {
		gotIDs[tech.TechniqueID] = true
	}
	for _, want := range []string{"T1048.003", "T1078", "T1190", "T1213", "T1552.001", "T1592", "T1595"} {
		if !gotIDs[want] {
			t.Errorf("unfiltered Navigator missing expected technique %s (got %v)", want, gotIDs)
		}
	}

	// Stage 6C: Weak ETag 304 Not Modified for both GET and HEAD; counter stays 1!
	auth304 := auth.Clone()
	auth304.Set("If-None-Match", headETag)
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec304 := doGet(c, m, "/control/export/attack-navigator.json", auth304)
		if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.Header().Get("ETag") != headETag {
			t.Fatalf("%s 304 mismatch: code=%d bodyLen=%d etag=%q", m, rec304.Code, rec304.Body.Len(), rec304.Header().Get("ETag"))
		}
	}
	if got := s.MetricsSnapshot().TotalNavigatorExports; got != 1 {
		t.Fatalf("304 incremented TotalNavigatorExports to %d, want 1", got)
	}

	// Stage 6D: Campaign-filtered export uses distinct query-scoped ETag and filters out campaign A techniques!
	recB := doGet(c, http.MethodGet, "/control/export/attack-navigator.json?campaign="+outB.CampaignID, auth)
	if recB.Code != http.StatusOK {
		t.Fatalf("filtered GET code=%d", recB.Code)
	}
	if recB.Header().Get("ETag") == headETag {
		t.Fatalf("filtered ETag collided with unfiltered ETag %q", headETag)
	}
	docB := validateConsoleAttackNavigatorStrict(t, recB.Body.Bytes())
	if !strings.Contains(docB.Name, "("+outB.CampaignID+")") {
		t.Fatalf("filtered layer name=%q missing campaign filter", docB.Name)
	}
	if len(docB.Techniques) == 0 {
		t.Fatal("filtered campaign B expected techniques")
	}
	for _, tech := range docB.Techniques {
		if tech.TechniqueID == "T1213" || tech.TechniqueID == "T1552.001" || tech.TechniqueID == "T1592" {
			t.Errorf("campaign B leaked campaign A technique %s", tech.TechniqueID)
		}
	}
	if got := s.MetricsSnapshot().TotalNavigatorExports; got != 2 {
		t.Fatalf("second GET 200 TotalNavigatorExports=%d, want 2", got)
	}

	// Verify /control/metrics exposes ouroboros_navigator_exports_total 2 and ouroboros_modbus_probes_total 2.
	recMetrics := doGet(c, http.MethodGet, "/control/metrics", auth)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("metrics scrape code=%d", recMetrics.Code)
	}
	mBody := recMetrics.Body.String()
	if !strings.Contains(mBody, "ouroboros_navigator_exports_total 2\n") {
		t.Fatalf("metrics missing ouroboros_navigator_exports_total 2:\n%s", mBody)
	}
	if !strings.Contains(mBody, "ouroboros_modbus_probes_total 2\n") {
		t.Fatalf("metrics missing ouroboros_modbus_probes_total 2:\n%s", mBody)
	}

	// Stage 6E: ARTEX 16-step replay snapshot produces valid Navigator v4.5 layer.
	demo, err := replay.Build()
	if err != nil {
		t.Fatalf("replay.Build: %v", err)
	}
	demoRaw, demoCnt, err := RenderAttackNavigatorFromSnapshot(demo.Frames[len(demo.Frames)-1], "")
	if err != nil {
		t.Fatalf("RenderAttackNavigatorFromSnapshot(ARTEX): %v", err)
	}
	if demoCnt == 0 {
		t.Fatal("expected non-zero techniques for ARTEX 16-step replay")
	}
	validateConsoleAttackNavigatorStrict(t, demoRaw)
}

func TestAttackNavigatorConcurrentRace(t *testing.T) {
	c, s, _ := newTestConsole(t)
	c.SetAttackNavigatorRateLimit(500, 10*time.Second)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			_, _ = s.RecordModbusProbe(engine.ModbusProbe{
				RemoteIP:       "198.51.100.44",
				UnitIDs:        []uint8{1},
				FunctionCodes:  []string{"READ_HOLDING_REGISTERS"},
				CommandCount:   1,
				ReadTargets:    []string{"hr:400+48"},
				DeviceIDProbed: i%2 == 0,
				WriteAttempted: i%3 == 0,
				BytesWritten:   96,
			})
		}
	}()

	var okGets uint64
	for i := 0; i < 20; i++ {
		m := http.MethodGet
		if i%2 == 1 {
			m = http.MethodHead
		}
		rec := doGet(c, m, "/control/export/attack-navigator.json", auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("concurrent %s code=%d, want 200", m, rec.Code)
		}
		if m == http.MethodGet {
			okGets++
			validateConsoleAttackNavigatorStrict(t, rec.Body.Bytes())
		}
	}
	<-done

	if got := s.MetricsSnapshot().TotalNavigatorExports; got != okGets {
		t.Fatalf("TotalNavigatorExports=%d, want %d (HEAD must not increment)", got, okGets)
	}
}

type testRespRecorder struct {
	header http.Header
	code   int
	buf    bytes.Buffer
}

func (r *testRespRecorder) Header() http.Header { return r.header }
func (r *testRespRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}
func (r *testRespRecorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.buf.Write(p)
}
