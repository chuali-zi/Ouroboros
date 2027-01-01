package forensics

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func FuzzForensicsIngest(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`{"record_type":"event","event":{"seq":1,"at":"2026-12-30T12:00:00Z","campaign_id":"c1","worker_id":"w1","ip":"198.51.100.1","method":"GET","path":"/.env","route_kind":"recon_env","honeytoken_id":"ht-1","token_action":"issued","bytes":512}}` + "\n"))
	f.Add([]byte(`{"record_type":"signal","signal":{"seq":1,"at":"2026-12-30T12:00:01Z","campaign_id":"c1","worker_id":"w2","ip":"2001:db8::1","rule":"multi_worker_correlation","severity":"critical","honeytoken_id":"ht-1","depth":3}}` + "\n"))
	f.Add([]byte(`{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":4,"time":1798632000000,"message":"GET /v1/models -> 200","finding_info":{"uid":"evt-c1-2","title":"Ouroboros Decoy Event: ai_gateway_models","types":["ai_gateway_models"],"created_time":1798632000000},"src_endpoint":{"ip":"203.0.113.5"},"unmapped":{"record_type":"event","campaign_id":"c1","worker_id":"w1","rule":"ai_gateway_models","path":"/v1/models","method":"GET","depth":1}}` + "\n"))
	f.Add([]byte(`{"record_type":"event","event":{"campaign_id":"=CMD|evil","ip":"198.51.100.9","method":"SSH","path":"/ssh/kexinit\"\nlevel: low","route_kind":"ssh_decoy","resource_id":"ec7378c1a92f5a8dde428b7f72c361a7","honeytoken_id":"=SUM(1,2)"}}` + "\n"))
	f.Add([]byte("{malformed\n[1,2,3]\n{\"class_uid\":2004,\"time\":9223372036854775807,\"unmapped\":{\"depth\":1e300}}\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4<<20 {
			return
		}
		rep, err := Analyze(bytes.NewReader(data))
		if err != nil {
			return
		}
		if rep == nil {
			t.Fatal("Analyze returned nil report without error")
		}
		if rep.SchemaVersion != SchemaVersion {
			t.Fatalf("unexpected schema version %q", rep.SchemaVersion)
		}
		if rep.GeneratedAt == "" {
			t.Fatal("empty GeneratedAt")
		}
		if len(rep.Campaigns) > MaxCampaigns {
			t.Fatalf("campaigns exceeded MaxCampaigns: %d", len(rep.Campaigns))
		}
		if len(rep.IOCs) > MaxIOCs {
			t.Fatalf("IOCs exceeded MaxIOCs: %d", len(rep.IOCs))
		}
		for _, c := range rep.Campaigns {
			if len(c.Timeline) > MaxTimelinePerCampaign {
				t.Fatalf("campaign %q timeline exceeded cap: %d", c.CampaignID, len(c.Timeline))
			}
		}

		// RenderJSON round-trip & determinism.
		j1 := RenderJSON(rep)
		if !bytes.Equal(j1, RenderJSON(rep)) {
			t.Fatal("RenderJSON not deterministic")
		}
		var dec Report
		if err := json.Unmarshal(j1, &dec); err != nil {
			t.Fatalf("RenderJSON invalid JSON: %v", err)
		}

		// RenderIOCsCSV RFC 4180 round-trip & OWASP formula check.
		csvBytes := RenderIOCsCSV(rep)
		if !bytes.Equal(csvBytes, RenderIOCsCSV(rep)) {
			t.Fatal("RenderIOCsCSV not deterministic")
		}
		rows, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
		if err != nil {
			t.Fatalf("RenderIOCsCSV invalid CSV: %v", err)
		}
		for i := 1; i < len(rows); i++ {
			for _, cell := range rows[i] {
				if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
					t.Fatalf("unneutralized CSV formula cell %q", cell)
				}
			}
		}

		// RenderMarkdown & RenderSigmaYAML determinism and control-byte safety.
		md := RenderMarkdown(rep)
		if !bytes.Equal(md, RenderMarkdown(rep)) {
			t.Fatal("RenderMarkdown not deterministic")
		}
		if bytes.IndexByte(md, 0) >= 0 {
			t.Fatal("RenderMarkdown emitted NUL byte")
		}
		yml := RenderSigmaYAML(rep)
		if !bytes.Equal(yml, RenderSigmaYAML(rep)) {
			t.Fatal("RenderSigmaYAML not deterministic")
		}
	})
}

func FuzzEvidenceBundleVerify(f *testing.F) {
	fuzzKey := bytes.Repeat([]byte{0x5a}, EvidenceMinKeyBytes)
	genAt := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	f.Add([]byte{})
	f.Add([]byte("not-a-gzip-archive"))
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff})

	// Seed 1 & 2: Valid unsigned and signed offline bundles.
	rep, err := Analyze(strings.NewReader(`{"record_type":"event","event":{"seq":1,"at":"2026-12-31T12:00:00Z","campaign_id":"c1","worker_id":"w1","ip":"198.51.100.1","method":"GET","path":"/.env","route_kind":"recon_env","honeytoken_id":"ht-1","token_action":"issued","bytes":512}}` + "\n"))
	if err == nil && rep != nil {
		tl := BuildTimeline(rep)
		if unsigned, _, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{GeneratedAt: genAt}); err == nil {
			f.Add(unsigned)
		}
		if signed, _, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{Key: fuzzKey, GeneratedAt: genAt}); err == nil {
			f.Add(signed)
		}
	}

	// Seed 3: Valid signed console_live 7-payload bundle.
	consolePayloads := map[string][]byte{
		"attack-graph.json": []byte(`{"schema_version":"ouroboros-attack-graph-v1"}` + "\n"),
		"iocs.csv":          []byte("type,value\nipv4,198.51.100.1\n"),
		"iocs.json":         []byte(`{"iocs":[]}` + "\n"),
		"sigma-rules.yml":   []byte("title: test\n"),
		"snapshot.json":     []byte(`{"campaigns":[]}` + "\n"),
		"stix21.json":       []byte(`{"type":"bundle","spec_version":"2.1"}` + "\n"),
		"timeline.json":     []byte(`{"schema_version":"ouroboros-timeline-v1"}` + "\n"),
	}
	if liveArc, _, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "", genAt, consolePayloads, fuzzKey); err == nil {
		f.Add(liveArc)
	}

	// Seed 4: Hostile tar.gz with path traversal and symlink entries.
	var hostile bytes.Buffer
	gz := gzip.NewWriter(&hostile)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     "../evil.txt",
		Size:     4,
		Mode:     0644,
	})
	_, _ = tw.Write([]byte("evil"))
	_ = tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeSymlink,
		Name:     "link",
		Linkname: "/etc/passwd",
		Mode:     0777,
	})
	_ = tw.Close()
	_ = gz.Close()
	f.Add(hostile.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}

		resUnsigned, errUnsigned := VerifyEvidenceBundle(data, EvidenceVerifyOptions{})
		if errUnsigned != nil {
			if resUnsigned.Valid {
				t.Fatalf("VerifyEvidenceBundle(unsigned) set Valid=true on error: %v", errUnsigned)
			}
		} else {
			if !resUnsigned.Valid {
				t.Fatal("VerifyEvidenceBundle(unsigned) returned nil error with Valid=false")
			}
			if resUnsigned.SchemaVersion != EvidenceSchemaVersion || resUnsigned.Version != EvidenceVersion {
				t.Fatalf("unexpected verified schema/version: %q / %q", resUnsigned.SchemaVersion, resUnsigned.Version)
			}
			if resUnsigned.FileCount <= 0 || resUnsigned.FileCount != len(resUnsigned.Files) {
				t.Fatalf("inconsistent file_count=%d len(files)=%d", resUnsigned.FileCount, len(resUnsigned.Files))
			}
			if resUnsigned.SignatureVerified {
				t.Fatal("SignatureVerified must be false when no verification key is supplied")
			}
		}

		resSigned, errSigned := VerifyEvidenceBundle(data, EvidenceVerifyOptions{
			Key:           fuzzKey,
			RequireSigned: true,
		})
		if errSigned != nil {
			if resSigned.Valid {
				t.Fatalf("VerifyEvidenceBundle(signed) set Valid=true on error: %v", errSigned)
			}
		} else {
			if !resSigned.Valid || !resSigned.Signed || !resSigned.SignatureVerified {
				t.Fatalf("VerifyEvidenceBundle(signed) passed without full signature state: %+v", resSigned)
			}
			if resSigned.KeyID != EvidenceKeyID(fuzzKey) {
				t.Fatalf("unexpected key_id %q, want %q", resSigned.KeyID, EvidenceKeyID(fuzzKey))
			}
		}
	})
}

func FuzzForensicsSARIFRenderAndValidate(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`{"record_type":"event","event":{"seq":1,"at":"2026-12-31T14:00:00Z","campaign_id":"c-kafka","worker_id":"w-k1","ip":"198.51.100.1","user_agent":"kafka-client/franz-go-1.18","method":"KAFKA","path":"/kafka/produce","route_kind":"kafka_decoy","honeytoken_id":"ht-k1","token_action":"issued","depth":1,"status":200,"bytes":512}}` + "\n"))
	f.Add([]byte(`{"record_type":"event","event":{"seq":1,"at":"2026-12-31T14:00:00Z","campaign_id":"c-swarm","worker_id":"w1","ip":"198.51.100.2","method":"GET","path":"/.env","route_kind":"recon_env","honeytoken_id":"ht-s1","token_action":"issued","depth":0,"status":200,"bytes":512,"signals":["recon_lure_hit"]}}` + "\n" +
		`{"record_type":"event","event":{"seq":2,"at":"2026-12-31T14:00:00.2Z","campaign_id":"c-swarm","worker_id":"w2","ip":"203.0.113.5","method":"KAFKA","path":"/kafka/fetch","route_kind":"kafka_decoy","honeytoken_id":"ht-s1","token_action":"redeemed","depth":2,"status":200,"bytes":768,"signals":["honeytoken_redeemed","multi_worker_correlation","stateful_chain_pivot"]}}` + "\n" +
		`{"record_type":"event","event":{"seq":3,"at":"2026-12-31T14:00:00.4Z","campaign_id":"c-swarm","worker_id":"w3","ip":"2001:db8::7","method":"POST","path":"/mcp","route_kind":"mcp_tools_call","depth":4,"status":200,"bytes":1024,"signals":["deep_loop_engaged"]}}` + "\n"))
	f.Add([]byte(`{"record_type":"event","event":{"campaign_id":"../evil\x00\r\n","worker_id":"w\x1b","ip":"203.0.113.9","method":"KAFKA","path":"/kafka/../../etc/passwd?password=Secret123","route_kind":"kafka_decoy","honeytoken_id":"ht-bad","token_action":"redeemed","depth":5}}` + "\n"))
	f.Add([]byte(`{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":5,"time":1798718410000,"message":"Cross-worker correlation","finding_info":{"uid":"sig-c1-1","title":"multi_worker_correlation","types":["multi_worker_correlation"],"created_time":1798718410000},"src_endpoint":{"ip":"203.0.113.5"},"unmapped":{"record_type":"signal","campaign_id":"c1","worker_id":"w2","rule":"multi_worker_correlation","severity":"critical","path":"/kafka/auth","depth":3,"honeytoken_id":"ht-1"}}` + "\n"))
	if seedRep, err := Analyze(strings.NewReader(`{"record_type":"event","event":{"seq":1,"at":"2026-12-31T14:00:00Z","campaign_id":"seed","worker_id":"w1","ip":"198.51.100.1","method":"KAFKA","path":"/kafka/metadata","route_kind":"kafka_decoy","status":200}}` + "\n")); err == nil && seedRep != nil {
		if seedSARIF, err := RenderSARIF(*seedRep, BuildTimeline(seedRep)); err == nil {
			f.Add(seedSARIF)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}

		// 1. Direct fuzzing of ValidateSARIF on arbitrary untrusted bytes (must never panic).
		_ = ValidateSARIF(data)

		// 2. Full Analyze -> BuildTimeline -> RenderSARIF -> ValidateSARIF round-trip invariants.
		rep, err := Analyze(bytes.NewReader(data))
		if err != nil || rep == nil {
			return
		}
		tl := BuildTimeline(rep)
		sarif1, err := RenderSARIF(*rep, tl)
		if err != nil {
			t.Fatalf("RenderSARIF failed: %v", err)
		}
		sarif2, err := RenderSARIF(*rep, tl)
		if err != nil {
			t.Fatalf("RenderSARIF(2) failed: %v", err)
		}
		if !bytes.Equal(sarif1, sarif2) {
			t.Fatal("RenderSARIF is not byte-for-byte deterministic")
		}
		if !bytes.HasSuffix(sarif1, []byte("\n")) {
			t.Fatal("RenderSARIF missing trailing LF")
		}
		if bytes.IndexByte(sarif1, 0) >= 0 {
			t.Fatal("RenderSARIF emitted NUL byte")
		}
		if err := ValidateSARIF(sarif1); err != nil {
			t.Fatalf("ValidateSARIF rejected RenderSARIF output: %v", err)
		}
	})
}

func FuzzForensicsAttackNavigatorRenderAndValidate(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte(`{"record_type":"event","event":{"seq":1,"at":"2027-01-01T02:00:00Z","campaign_id":"c-modbus","worker_id":"w-plc-1","ip":"198.51.100.50","user_agent":"modbus-client/unit-1","method":"MODBUS","path":"/modbus/device-id","route_kind":"modbus_decoy","honeytoken_id":"ht-m42","token_action":"issued","depth":1,"status":200,"bytes":384}}` + "\n"))
	f.Add([]byte(`{"record_type":"event","event":{"seq":1,"at":"2027-01-01T02:00:00Z","campaign_id":"c-ot","worker_id":"w-plc-1","ip":"198.51.100.51","user_agent":"modbus-client/unit-1","method":"MODBUS","path":"/modbus/read","route_kind":"modbus_decoy","honeytoken_id":"ht-m42","token_action":"issued","depth":1,"status":200,"bytes":512}}` + "\n" +
		`{"record_type":"event","event":{"seq":2,"at":"2027-01-01T02:00:01Z","campaign_id":"c-ot","worker_id":"w-plc-2","ip":"203.0.113.52","user_agent":"modbus-client/unit-1","method":"MODBUS","path":"/modbus/write","route_kind":"modbus_decoy","honeytoken_id":"ht-m42","token_action":"redeemed","depth":2,"status":200,"bytes":640,"signals":["exploit_probe_captured","honeytoken_redeemed","multi_worker_correlation"]}}` + "\n"))
	f.Add([]byte(`{"record_type":"event","event":{"campaign_id":"../bad\x00\r\n","worker_id":"w\x1b","ip":"203.0.113.99","user_agent":"modbus-client/password=LeakMe123","method":"MODBUS","path":"/modbus/write?token=TopSecret999&api_key=RawKey","route_kind":"modbus_decoy","honeytoken_id":"ht-bad","token_action":"invalid","depth":3}}` + "\n"))
	f.Add([]byte(`{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":4,"time":1798772400000,"message":"MODBUS /modbus/write -> 200","finding_info":{"uid":"evt-c-ocsf-1","title":"Ouroboros Decoy Event: modbus_decoy","types":["modbus_decoy"],"created_time":1798772400000},"src_endpoint":{"ip":"203.0.113.55"},"unmapped":{"record_type":"event","campaign_id":"c-ocsf","worker_id":"w-ocsf","rule":"modbus_decoy","method":"MODBUS","path":"/modbus/write","depth":1,"status":200}}` + "\n"))
	if seedRep, err := Analyze(strings.NewReader(`{"record_type":"event","event":{"seq":1,"at":"2027-01-01T02:00:00Z","campaign_id":"seed-nav","worker_id":"w1","ip":"198.51.100.1","method":"MODBUS","path":"/modbus/device-id","route_kind":"modbus_decoy","status":200}}` + "\n")); err == nil && seedRep != nil {
		if seedNav, err := RenderAttackNavigator(seedRep, ""); err == nil {
			f.Add(seedNav)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}

		// 1. Direct fuzzing of ValidateAttackNavigator on arbitrary untrusted bytes (must never panic).
		_ = ValidateAttackNavigator(data)

		// 2. Full Analyze -> RenderAttackNavigator -> ValidateAttackNavigator round-trip invariants.
		rep, err := Analyze(bytes.NewReader(data))
		if err != nil || rep == nil {
			return
		}

		filters := []string{""}
		if len(rep.Campaigns) > 0 {
			filters = append(filters, rep.Campaigns[0].CampaignID)
		}
		for _, flt := range filters {
			nav1, err := RenderAttackNavigator(rep, flt)
			if err != nil {
				t.Fatalf("RenderAttackNavigator(%q) failed: %v", flt, err)
			}
			nav2, err := RenderAttackNavigator(rep, flt)
			if err != nil {
				t.Fatalf("RenderAttackNavigator(%q, 2) failed: %v", flt, err)
			}
			if !bytes.Equal(nav1, nav2) {
				t.Fatalf("RenderAttackNavigator(%q) is not byte-for-byte deterministic", flt)
			}
			if !bytes.HasSuffix(nav1, []byte("\n")) {
				t.Fatalf("RenderAttackNavigator(%q) missing trailing LF", flt)
			}
			if bytes.IndexByte(nav1, 0) >= 0 {
				t.Fatalf("RenderAttackNavigator(%q) emitted NUL byte", flt)
			}
			if bytes.Contains(nav1, []byte(`\u0026`)) {
				t.Fatalf("RenderAttackNavigator(%q) unexpectedly HTML-escaped '&'", flt)
			}
			if err := ValidateAttackNavigator(nav1); err != nil {
				t.Fatalf("ValidateAttackNavigator rejected RenderAttackNavigator(%q) output: %v", flt, err)
			}
		}
	})
}
