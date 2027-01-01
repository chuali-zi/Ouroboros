package forensics

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAttackNavigatorConstantsAndEmptyNilReport(t *testing.T) {
	if AttackNavigatorVersion != "4.5" ||
		AttackNavigatorLayerVersion != "4.5" ||
		AttackNavigatorAttackVersion != "15" ||
		AttackNavigatorDomain != "enterprise-attack" ||
		AttackNavigatorSchemaVersion != "ouroboros-attack-navigator-v1" ||
		AttackNavigatorProductVersion != "v8.1.0" ||
		AttackNavigatorMediaType != "application/json; charset=utf-8" {
		t.Fatalf("unexpected Navigator constants: ver=%q layer=%q attack=%q domain=%q schema=%q prod=%q media=%q",
			AttackNavigatorVersion, AttackNavigatorLayerVersion, AttackNavigatorAttackVersion,
			AttackNavigatorDomain, AttackNavigatorSchemaVersion, AttackNavigatorProductVersion, AttackNavigatorMediaType)
	}

	for _, tc := range []struct {
		name   string
		rep    *Report
		filter string
	}{
		{"nil_unfiltered", nil, ""},
		{"nil_filtered", nil, "camp-none"},
		{"empty_unfiltered", &Report{}, ""},
		{"empty_filtered", &Report{}, "camp-missing"},
	} {
		raw1, err := RenderAttackNavigator(tc.rep, tc.filter)
		if err != nil {
			t.Fatalf("%s: RenderAttackNavigator err=%v", tc.name, err)
		}
		raw2, err := RenderAttackNavigator(tc.rep, tc.filter)
		if err != nil {
			t.Fatalf("%s: RenderAttackNavigator(2) err=%v", tc.name, err)
		}
		if !bytes.Equal(raw1, raw2) {
			t.Fatalf("%s: RenderAttackNavigator not byte-for-byte deterministic", tc.name)
		}
		if !bytes.HasSuffix(raw1, []byte("\n")) {
			t.Fatalf("%s: missing trailing LF", tc.name)
		}
		if !bytes.Contains(raw1, []byte("\n  \"name\":")) {
			t.Fatalf("%s: expected 2-space JSON indentation:\n%s", tc.name, string(raw1))
		}
		if bytes.Contains(raw1, []byte(`\u0026`)) {
			t.Fatalf("%s: SetEscapeHTML(false) violated (& escaped):\n%s", tc.name, string(raw1))
		}
		if !bytes.Contains(raw1, []byte(`"Ouroboros Active-Defense ATT&CK Coverage`)) {
			t.Fatalf("%s: missing unescaped ATT&CK name:\n%s", tc.name, string(raw1))
		}
		if bytes.Contains(raw1, []byte(`"techniques": null`)) || bytes.Contains(raw1, []byte(`"links": null`)) {
			t.Fatalf("%s: emitted null slice:\n%s", tc.name, string(raw1))
		}
		if err := ValidateAttackNavigator(raw1); err != nil {
			t.Fatalf("%s: ValidateAttackNavigator failed: %v\n%s", tc.name, err, string(raw1))
		}

		var doc AttackNavigatorLayer
		if err := json.Unmarshal(raw1, &doc); err != nil {
			t.Fatalf("%s: Unmarshal failed: %v", tc.name, err)
		}
		if len(doc.Techniques) != 0 || doc.Techniques == nil || doc.Links == nil || len(doc.Links) != 0 {
			t.Fatalf("%s: expected empty non-nil techniques/links, got %+v", tc.name, doc)
		}
		wantName := "Ouroboros Active-Defense ATT&CK Coverage"
		if tc.filter != "" {
			wantName += " (" + tc.filter + ")"
		}
		if doc.Name != wantName {
			t.Errorf("%s: name=%q, want %q", tc.name, doc.Name, wantName)
		}
		if !doc.ShowTacticRowBackground || doc.TacticRowBackground != "#dddddd" ||
			!doc.SelectTechniquesAcrossTactics || doc.SelectSubtechniquesWithParent || doc.SelectVisibleTechniques ||
			doc.HideDisabled || doc.Sorting != 3 {
			t.Errorf("%s: unexpected visual flags: %+v", tc.name, doc)
		}
		wantMetaOrder := []string{
			"schema_version", "ouroboros_version", "source", "generated_at",
			"campaign_filter", "campaigns_total", "techniques_covered",
		}
		if len(doc.Metadata) != len(wantMetaOrder) {
			t.Fatalf("%s: metadata len=%d, want %d", tc.name, len(doc.Metadata), len(wantMetaOrder))
		}
		for i, k := range wantMetaOrder {
			if doc.Metadata[i].Name != k {
				t.Errorf("%s: metadata[%d].name=%q, want %q", tc.name, i, doc.Metadata[i].Name, k)
			}
		}
		if doc.Metadata[6].Value != "0/14" {
			t.Errorf("%s: techniques_covered=%q, want 0/14", tc.name, doc.Metadata[6].Value)
		}
	}
}

func TestAttackNavigatorScoringColorAndAll14FrozenTechniques(t *testing.T) {
	// Verify deterministic scoring formula and 4-tier color bands across all 9 tactics.
	scoreCases := []struct {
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
		{"reconnaissance", 100, 50, 45, "#fee08b", "medium"},
		{"discovery", 1, 1, 30, "#91cf60", "low"},
		{"discovery", 3, 1, 36, "#fee08b", "medium"},
		{"credential-access", 1, 1, 45, "#fee08b", "medium"},
		{"credential-access", 6, 1, 60, "#fc8d59", "high"},
		{"collection", 1, 1, 50, "#fee08b", "medium"},
		{"collection", 4, 2, 64, "#fc8d59", "high"},
		{"initial-access", 1, 1, 60, "#fc8d59", "high"},
		{"initial-access", 6, 2, 80, "#d73027", "critical"},
		{"execution", 1, 1, 65, "#fc8d59", "high"},
		{"command-and-control", 1, 1, 70, "#fc8d59", "high"},
		{"lateral-movement", 1, 1, 75, "#fc8d59", "high"},
		{"lateral-movement", 3, 1, 81, "#d73027", "critical"},
		{"exfiltration", 1, 1, 80, "#d73027", "critical"},
		{"exfiltration", 10, 5, 100, "#d73027", "critical"},
	}
	for _, tc := range scoreCases {
		gotScore := computeAttackNavigatorScore(tc.tactic, tc.hits, tc.campaigns)
		gotColor, gotBand := attackNavigatorScoreBand(gotScore)
		if gotScore != tc.wantScore || gotColor != tc.wantColor || gotBand != tc.wantBand {
			t.Errorf("score(%s, hits=%d, camps=%d)=(%d,%s,%s), want (%d,%s,%s)",
				tc.tactic, tc.hits, tc.campaigns, gotScore, gotColor, gotBand, tc.wantScore, tc.wantColor, tc.wantBand)
		}
	}

	// Build a Report covering all 14 frozen MITRE ATT&CK techniques plus an unknown technique (must be ignored).
	matches := make([]MITREMatch, 0, len(mitreCatalog)+1)
	for i := len(mitreCatalog) - 1; i >= 0; i-- {
		spec := mitreCatalog[i]
		matches = append(matches, MITREMatch{
			TechniqueID: spec.id,
			Name:        spec.name,
			Tactic:      spec.tactic,
			Count:       (i % 7) + 1,
			CampaignIDs: []string{"camp-1", "camp-2"}[:1+(i%2)],
			Indicators:  []string{"route:ind-" + strconv.Itoa(i), "path:/p/" + spec.id},
			FirstSeen:   "2027-01-01T01:00:00Z",
			LastSeen:    "2027-01-01T02:00:00Z",
		})
	}
	// Unknown 15th technique must be filtered out silently by builder.
	matches = append(matches, MITREMatch{
		TechniqueID: "T1059",
		Name:        "Command and Scripting Interpreter",
		Tactic:      "Execution",
		Count:       9,
		CampaignIDs: []string{"camp-1"},
	})

	rep := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   "2027-01-01T02:30:00Z",
		Summary:       Summary{CampaignsTotal: 2},
		MITRE:         matches,
		Campaigns: []CampaignReport{
			{CampaignID: "camp-1"},
			{CampaignID: "camp-2"},
		},
	}

	raw, err := RenderAttackNavigator(rep, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigator(14): %v", err)
	}
	if err := ValidateAttackNavigator(raw); err != nil {
		t.Fatalf("ValidateAttackNavigator(14): %v", err)
	}

	var doc AttackNavigatorLayer
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(doc.Techniques) != 14 {
		t.Fatalf("techniques len=%d, want 14", len(doc.Techniques))
	}

	wantOrder := make([]string, len(mitreCatalog))
	for i, spec := range mitreCatalog {
		wantOrder[i] = spec.id
	}
	slices.Sort(wantOrder)

	for i, tech := range doc.Techniques {
		if tech.TechniqueID != wantOrder[i] {
			t.Errorf("techniques[%d].techniqueID=%q, want %q (strict ASCII ascending)", i, tech.TechniqueID, wantOrder[i])
		}
		if !tech.Enabled || tech.ShowSubtechniques {
			t.Errorf("techniques[%d] enabled=%v showSubtechniques=%v", i, tech.Enabled, tech.ShowSubtechniques)
		}
		if len(tech.Metadata) != 5 ||
			tech.Metadata[0].Name != "hits" ||
			tech.Metadata[1].Name != "campaigns" ||
			tech.Metadata[2].Name != "severity_band" ||
			tech.Metadata[3].Name != "first_seen" ||
			tech.Metadata[4].Name != "last_seen" {
			t.Errorf("techniques[%d] unexpected metadata order: %+v", i, tech.Metadata)
		}
	}
	if doc.Metadata[6].Value != "14/14" {
		t.Errorf("techniques_covered=%q, want 14/14", doc.Metadata[6].Value)
	}
}

func TestAttackNavigatorModbusEndToEndAndCampaignFilterParity(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC)
	lines := []string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 1, "at": t0.Format(time.RFC3339Nano),
				"campaign_id": "camp-modbus", "worker_id": "w-ot-1", "ip": "198.51.100.42",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus/device-id", "route_kind": "modbus_decoy",
				"honeytoken_id": "ht-m42", "token_action": "issued", "depth": 1, "status": 200, "bytes": 384,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 2, "at": t0.Add(2 * time.Second).Format(time.RFC3339Nano),
				"campaign_id": "camp-modbus", "worker_id": "w-ot-2", "ip": "203.0.113.42",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus/write", "route_kind": "modbus_decoy",
				"honeytoken_id": "ht-m42", "token_action": "redeemed", "depth": 2, "status": 200, "bytes": 512,
				"signals": []string{"exploit_probe_captured", "honeytoken_redeemed", "multi_worker_correlation"},
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 3, "at": t0.Add(5 * time.Second).Format(time.RFC3339Nano),
				"campaign_id": "camp-ssh", "worker_id": "w-ssh-1", "ip": "198.51.100.99",
				"method": "SSH", "path": "/ssh/kexinit", "route_kind": "ssh_decoy",
				"depth": 1, "status": 200, "bytes": 256,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 4, "at": t0.Add(6 * time.Second).Format(time.RFC3339Nano),
				"campaign_id": "camp-ssh", "worker_id": "w-ssh-1", "ip": "198.51.100.99",
				"method": "NATS", "path": "/nats/sub", "route_kind": "nats_decoy",
				"depth": 1, "status": 200, "bytes": 256,
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}

	// Unfiltered layer includes Modbus + SSH + NATS techniques.
	rawAll, err := RenderAttackNavigator(rep, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigator(all): %v", err)
	}
	if err := ValidateAttackNavigator(rawAll); err != nil {
		t.Fatalf("ValidateAttackNavigator(all): %v", err)
	}
	var allDoc AttackNavigatorLayer
	if err := json.Unmarshal(rawAll, &allDoc); err != nil {
		t.Fatalf("Unmarshal(all): %v", err)
	}
	allIDs := make([]string, len(allDoc.Techniques))
	for i, tech := range allDoc.Techniques {
		allIDs[i] = tech.TechniqueID
	}
	wantAll := []string{"T1021.004", "T1078", "T1190", "T1213", "T1592"}
	if !slices.Equal(allIDs, wantAll) {
		t.Fatalf("unfiltered techniques=%v, want %v", allIDs, wantAll)
	}
	// T1213 spans both camp-modbus (2 hits) and camp-ssh (1 hit) -> 3 hits, 2 campaigns -> 50 + 6 + 5 = 61.
	for _, tech := range allDoc.Techniques {
		if tech.TechniqueID == "T1213" {
			if tech.Score != 61 || tech.Color != "#fc8d59" {
				t.Errorf("unfiltered T1213 score=%d color=%q, want 61 / #fc8d59", tech.Score, tech.Color)
			}
		}
	}

	// Filtered to camp-modbus MUST isolate Modbus-only techniques (T1078, T1190, T1213, T1592),
	// zero T1021.004, and T1213 hits=2 campaigns=1 (score 50+3+0=53, NO nats_decoy leak).
	rawModbus, err := RenderAttackNavigator(rep, "camp-modbus")
	if err != nil {
		t.Fatalf("RenderAttackNavigator(camp-modbus): %v", err)
	}
	if err := ValidateAttackNavigator(rawModbus); err != nil {
		t.Fatalf("ValidateAttackNavigator(camp-modbus): %v", err)
	}
	var modDoc AttackNavigatorLayer
	if err := json.Unmarshal(rawModbus, &modDoc); err != nil {
		t.Fatalf("Unmarshal(camp-modbus): %v", err)
	}
	if modDoc.Name != "Ouroboros Active-Defense ATT&CK Coverage (camp-modbus)" {
		t.Errorf("filtered name=%q", modDoc.Name)
	}
	modIDs := make([]string, len(modDoc.Techniques))
	for i, tech := range modDoc.Techniques {
		modIDs[i] = tech.TechniqueID
		if tech.TechniqueID == "T1213" {
			if tech.Score != 53 || tech.Color != "#fee08b" {
				t.Errorf("filtered camp-modbus T1213 score=%d color=%q, want 53 / #fee08b", tech.Score, tech.Color)
			}
			if strings.Contains(tech.Comment, "nats_decoy") {
				t.Errorf("filtered camp-modbus T1213 leaked another campaign's indicator: %q", tech.Comment)
			}
		}
	}
	wantModbus := []string{"T1078", "T1190", "T1213", "T1592"}
	if !slices.Equal(modIDs, wantModbus) {
		t.Fatalf("filtered camp-modbus techniques=%v, want %v", modIDs, wantModbus)
	}
	if modDoc.Metadata[4].Value != "camp-modbus" || modDoc.Metadata[5].Value != "1" || modDoc.Metadata[6].Value != "4/14" {
		t.Errorf("filtered metadata mismatch: %+v", modDoc.Metadata)
	}

	// Single-campaign parity: analyzing only camp-modbus lines produces identical techniques for "" and "camp-modbus".
	singleRep, err := Analyze(strings.NewReader(lines[0] + "\n" + lines[1] + "\n"))
	if err != nil {
		t.Fatalf("Analyze(single): %v", err)
	}
	layerUnfiltered := BuildAttackNavigatorLayer(singleRep, "")
	layerFiltered := BuildAttackNavigatorLayer(singleRep, "camp-modbus")
	b1, _ := json.Marshal(layerUnfiltered.Techniques)
	b2, _ := json.Marshal(layerFiltered.Techniques)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("single-campaign unfiltered vs filtered techniques diverged:\n%s\nvs\n%s", string(b1), string(b2))
	}
}

func TestAttackNavigatorSecretRedactionAndCommentTruncation(t *testing.T) {
	rep := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   "2027-01-01T02:00:00Z",
		Summary:       Summary{CampaignsTotal: 1},
		Campaigns:     []CampaignReport{{CampaignID: "camp-redact"}},
		MITRE: []MITREMatch{
			{
				TechniqueID: "T1213",
				Name:        "Data from Information Repositories",
				Tactic:      "Collection",
				Count:       12,
				CampaignIDs: []string{"camp-redact"},
				Indicators: []string{
					"path:/modbus/write?password=SuperSecretPassword99&ok=1",
					"ua:modbus-client/Authorization: Bearer EySecretBearerToken888",
					"route:maint_tok=RawModbusMaintSecret77",
					"token=RawQueryToken66",
					"api_key=RawApiKey55",
					"sixth-indicator-must-be-capped-out",
					"seventh-indicator-" + strings.Repeat("中", 200),
				},
				FirstSeen: "2027-01-01T02:00:00Z",
				LastSeen:  "2027-01-01T02:05:00Z",
			},
		},
	}

	raw, err := RenderAttackNavigator(rep, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigator: %v", err)
	}
	if err := ValidateAttackNavigator(raw); err != nil {
		t.Fatalf("ValidateAttackNavigator: %v", err)
	}

	for _, secret := range []string{
		"SuperSecretPassword99",
		"EySecretBearerToken888",
		"RawModbusMaintSecret77",
		"RawQueryToken66",
		"RawApiKey55",
	} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("plaintext secret %q leaked into Navigator layer:\n%s", secret, string(raw))
		}
	}

	var doc AttackNavigatorLayer
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	comment := doc.Techniques[0].Comment
	if len(comment) > maxAttackNavigatorCommentBytes {
		t.Fatalf("comment length %d exceeds %d", len(comment), maxAttackNavigatorCommentBytes)
	}
	if !strings.Contains(comment, "[REDACTED]") {
		t.Errorf("expected redacted markers in comment: %q", comment)
	}
	// Verify cap to top 5 sorted indicators (7th indicator is excluded after sorting).
	if strings.Contains(comment, "ua:modbus-client") && strings.Contains(comment, "token=[REDACTED]") {
		// Check total comma-separated indicators <= 5.
		_, after, ok := strings.Cut(comment, "; indicators: ")
		if !ok {
			t.Fatalf("missing indicators section in comment: %q", comment)
		}
		if got := len(strings.Split(after, ", ")); got > 5 {
			t.Errorf("comment included %d indicators, want <= 5: %q", got, comment)
		}
	}

	// Verify UTF-8 truncation boundary on very long non-ASCII indicators.
	repLong := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   "2027-01-01T02:00:00Z",
		Summary:       Summary{CampaignsTotal: 1},
		Campaigns:     []CampaignReport{{CampaignID: "camp-utf8"}},
		MITRE: []MITREMatch{
			{
				TechniqueID: "T1190",
				Name:        "Exploit Public-Facing Application",
				Tactic:      "Initial Access",
				Count:       2,
				CampaignIDs: []string{"camp-utf8"},
				Indicators: []string{
					"a:" + strings.Repeat("工", 80),
					"b:" + strings.Repeat("控", 80),
					"c:" + strings.Repeat("诱", 80),
					"d:" + strings.Repeat("饵", 80),
					"e:" + strings.Repeat("防", 80),
				},
			},
		},
	}
	rawLong, err := RenderAttackNavigator(repLong, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigator(utf8): %v", err)
	}
	if err := ValidateAttackNavigator(rawLong); err != nil {
		t.Fatalf("ValidateAttackNavigator(utf8): %v", err)
	}
}

func TestValidateAttackNavigatorStrictMatrixAndConsoleLiveIsomorphism(t *testing.T) {
	// 1. Verify ValidateAttackNavigator accepts an isomorphic console_live layer.
	rep, err := Analyze(strings.NewReader(`{"record_type":"event","event":{"seq":1,"at":"2027-01-01T02:00:00Z","campaign_id":"camp-live","worker_id":"w1","ip":"198.51.100.1","method":"MODBUS","path":"/modbus/write","route_kind":"modbus_decoy","status":200}}` + "\n"))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	validRaw, err := RenderAttackNavigator(rep, "")
	if err != nil {
		t.Fatalf("RenderAttackNavigator: %v", err)
	}
	if err := ValidateAttackNavigator(validRaw); err != nil {
		t.Fatalf("ValidateAttackNavigator(valid): %v", err)
	}

	consoleLiveRaw := bytes.ReplaceAll(validRaw, []byte(`"forensics_offline"`), []byte(`"console_live"`))
	if err := ValidateAttackNavigator(consoleLiveRaw); err != nil {
		t.Fatalf("ValidateAttackNavigator(console_live) failed: %v", err)
	}

	mutateStruct := func(fn func(*AttackNavigatorLayer)) []byte {
		var d AttackNavigatorLayer
		if err := json.Unmarshal(validRaw, &d); err != nil {
			t.Fatalf("unmarshal validRaw: %v", err)
		}
		fn(&d)
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(d); err != nil {
			t.Fatalf("encode mutated: %v", err)
		}
		return buf.Bytes()
	}

	badCases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"oversized_16mib", bytes.Repeat([]byte(" "), maxAttackNavigatorValidateBytes+1)},
		{"raw_nul_byte", append(bytes.Clone(validRaw), 0x00)},
		{"escaped_nul_in_string", bytes.Replace(validRaw, []byte(`"Ouroboros`), []byte(`"Ouro\u0000boros`), 1)},
		{"control_byte_in_comment", bytes.Replace(validRaw, []byte(`"Observed `), []byte(`"Observed\n`), 1)},
		{"malformed_json", []byte(`{"name":`)},
		{"non_object_root", []byte(`[]`)},
		{"trailing_garbage", append(bytes.Clone(validRaw), []byte(`{"extra":1}`)...)},
		{"null_techniques", bytes.Replace(validRaw, []byte(`"techniques": [`), []byte(`"techniques": null, "_x": [`), 1)},
		{"null_links", bytes.Replace(validRaw, []byte(`"links": []`), []byte(`"links": null`), 1)},
		{"null_metadata", bytes.Replace(validRaw, []byte(`"legendItems": [`), []byte(`"legendItems": null, "_y": [`), 1)},
		{"null_platforms", mutateStruct(func(d *AttackNavigatorLayer) { d.Filters.Platforms = nil })},
		{"null_gradient_colors", mutateStruct(func(d *AttackNavigatorLayer) { d.Gradient.Colors = nil })},
		{"null_tech_metadata", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Metadata = nil })},
		{"wrong_attack_version", mutateStruct(func(d *AttackNavigatorLayer) { d.Versions.Attack = "14" })},
		{"wrong_navigator_version", mutateStruct(func(d *AttackNavigatorLayer) { d.Versions.Navigator = "4.4" })},
		{"wrong_layer_version", mutateStruct(func(d *AttackNavigatorLayer) { d.Versions.Layer = "4.4" })},
		{"wrong_domain", mutateStruct(func(d *AttackNavigatorLayer) { d.Domain = "ics-attack" })},
		{"wrong_sorting", mutateStruct(func(d *AttackNavigatorLayer) { d.Sorting = 2 })},
		{"empty_name", mutateStruct(func(d *AttackNavigatorLayer) { d.Name = "   " })},
		{"hide_disabled_true", mutateStruct(func(d *AttackNavigatorLayer) { d.HideDisabled = true })},
		{"invalid_layout", mutateStruct(func(d *AttackNavigatorLayer) { d.Layout.Layout = "flat" })},
		{"invalid_gradient_range", mutateStruct(func(d *AttackNavigatorLayer) { d.Gradient.MaxValue = 50 })},
		{"invalid_gradient_color", mutateStruct(func(d *AttackNavigatorLayer) { d.Gradient.Colors[0] = "green" })},
		{"invalid_tactic_row_bg", mutateStruct(func(d *AttackNavigatorLayer) { d.TacticRowBackground = "#DDD" })},
		{"unknown_15th_technique", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].TechniqueID = "T1059" })},
		{"duplicate_technique", mutateStruct(func(d *AttackNavigatorLayer) {
			d.Techniques = append(d.Techniques, d.Techniques[0])
		})},
		{"unsorted_techniques", mutateStruct(func(d *AttackNavigatorLayer) {
			d.Techniques[0], d.Techniques[1] = d.Techniques[1], d.Techniques[0]
		})},
		{"invalid_tactic", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Tactic = "Initial Access" })},
		{"mismatched_tactic", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Tactic = "exfiltration" })},
		{"score_zero", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Score = 0 })},
		{"score_101", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Score = 101 })},
		{"invalid_color_short", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Color = "#fff" })},
		{"invalid_color_upper", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Color = "#D73027" })},
		{"enabled_false", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Enabled = false })},
		{"show_subtechniques_true", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].ShowSubtechniques = true })},
		{"comment_over_512b", mutateStruct(func(d *AttackNavigatorLayer) { d.Techniques[0].Comment = strings.Repeat("a", 513) })},
		{"wrong_schema_version", mutateStruct(func(d *AttackNavigatorLayer) { d.Metadata[0].Value = "wrong-schema" })},
		{"wrong_source", mutateStruct(func(d *AttackNavigatorLayer) { d.Metadata[2].Value = "unknown_source" })},
		{"bad_generated_at", mutateStruct(func(d *AttackNavigatorLayer) { d.Metadata[3].Value = "not-a-timestamp" })},
		{"mismatched_techniques_covered", mutateStruct(func(d *AttackNavigatorLayer) { d.Metadata[6].Value = "9/14" })},
		{"duplicate_top_metadata", mutateStruct(func(d *AttackNavigatorLayer) {
			d.Metadata = append(d.Metadata, AttackNavigatorMetadata{Name: "source", Value: "forensics_offline"})
		})},
		{"empty_link_url", mutateStruct(func(d *AttackNavigatorLayer) {
			d.Links = []AttackNavigatorLink{{Label: "bad", URL: ""}}
		})},
	}

	for _, tc := range badCases {
		err := ValidateAttackNavigator(tc.raw)
		if !errors.Is(err, ErrAttackNavigatorInvalid) {
			t.Errorf("%s: ValidateAttackNavigator err=%v, want ErrAttackNavigatorInvalid", tc.name, err)
		}
	}

	// Verify >14 techniques check explicitly.
	var over14 AttackNavigatorLayer
	if err := json.Unmarshal(validRaw, &over14); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	over14.Techniques = make([]AttackNavigatorTechnique, 15)
	for i := range over14.Techniques {
		over14.Techniques[i] = AttackNavigatorTechnique{
			TechniqueID: fmt.Sprintf("T10%02d", i),
			Tactic:      "collection",
			Score:       50,
			Color:       "#fee08b",
			Enabled:     true,
			Metadata:    []AttackNavigatorMetadata{},
		}
	}
	rawOver14, _ := json.Marshal(over14)
	if err := ValidateAttackNavigator(rawOver14); !errors.Is(err, ErrAttackNavigatorInvalid) {
		t.Errorf("over_14_techniques: err=%v, want ErrAttackNavigatorInvalid", err)
	}
}
