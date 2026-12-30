package engine

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestExportSigmaYAMLStructureDeterminismAndCustomPrefix(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	snap := Snapshot{
		Started: t0,
		At:      t0.Add(5 * time.Minute),
		Product: "Quartz Clearing Ops",
		Domain:  "ops.quartz.internal",
		Profile: "quartz-v3",
		Version: "v3.3.0",
		Active: []CampaignSummary{
			{
				ID:           "aabbccddeeff",
				Start:        t0,
				Last:         t0.Add(2 * time.Minute),
				State:        "active",
				Steps:        5,
				Depth:        2,
				Correlations: 2,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.11", UserAgent: "curl/8.7.1"},
					{ID: "w2", IP: "2001:db8::42", UserAgent: "dns-client/exfil1"},
				},
			},
		},
		Events: []Event{
			{
				Seq:           1,
				At:            t0.Add(10 * time.Second),
				CampaignID:    "aabbccddeeff",
				IP:            "198.51.100.11",
				Method:        "GET",
				Path:          "/.git/COMMIT_EDITMSG",
				RouteKind:     "labyrinth_git",
				PayloadSample: "",
			},
			{
				Seq:           2,
				At:            t0.Add(20 * time.Second),
				CampaignID:    "aabbccddeeff",
				IP:            "198.51.100.11",
				Method:        "SSH",
				Path:          "/ssh/kexinit",
				RouteKind:     "ssh_decoy",
				ResourceID:    "ec7378c1a92f5a8dde428b7f72c361a7",
				PayloadSample: "banner=SSH-2.0-OpenSSH_9.6 hassh=ec7378c1a92f5a8dde428b7f72c361a7",
			},
			{
				Seq:           3,
				At:            t0.Add(30 * time.Second),
				CampaignID:    "aabbccddeeff",
				IP:            "2001:db8::42",
				Method:        "DNS",
				Path:          "/dns/canary",
				RouteKind:     "dns_decoy",
				PayloadSample: "qtype=TXT qname=exfil1.qzk_abc.oast.ops.quartz.internal rcode=NOERROR canary=true",
			},
		},
	}

	y1 := ExportSigmaYAMLFromSnapshot(snap, "qzk")
	y2 := ExportSigmaYAMLFromSnapshot(snap, "qzk")
	if !bytes.Equal(y1, y2) {
		t.Fatal("ExportSigmaYAMLFromSnapshot is not deterministic")
	}

	yamlText := string(y1)
	docs := strings.Split(yamlText, "\n---\n")
	if len(docs) != 4 {
		t.Fatalf("expected 4 Sigma YAML documents, got %d:\n%s", len(docs), yamlText)
	}

	// Verify required Sigma v2 top-level keys and valid UUIDv5 format in every document.
	for i, doc := range docs {
		for _, key := range []string{"title:", "id:", "status:", "description:", "author:", "date: 2026-12-30", "modified: 2026-12-30", "tags:", "logsource:", "detection:", "condition:", "falsepositives:", "level:"} {
			if !strings.Contains(doc, key) {
				t.Errorf("Sigma doc %d missing %q:\n%s", i, key, doc)
			}
		}
		for _, line := range strings.Split(doc, "\n") {
			if strings.HasPrefix(line, "id: ") {
				id := strings.TrimSpace(strings.TrimPrefix(line, "id: "))
				if len(id) != 36 || id[14] != '5' {
					t.Errorf("Sigma doc %d id %q is not valid UUIDv5", i, id)
				}
			}
		}
	}

	// Verify custom prefix, OOB DNS suffix, HASSH, protocols, and campaign IPs are present without hlk_ leakage.
	for _, want := range []string{
		`"qzk_"`,
		`"ak_qzk_"`,
		`".oast.ops.quartz.internal"`,
		`"/.git/COMMIT_EDITMSG"`,
		`"ec7378c1a92f5a8dde428b7f72c361a7"`,
		`"ssh_decoy"`,
		`"redis_decoy"`,
		`"pg_decoy"`,
		`"dns_decoy"`,
		`"smtp_decoy"`,
		`attack.t1071.003`,
		`"198.51.100.11"`,
		`"2001:db8::42"`,
	} {
		if !strings.Contains(yamlText, want) {
			t.Errorf("Sigma YAML missing %s", want)
		}
	}
	if strings.Contains(yamlText, "hlk_") {
		t.Fatalf("custom prefix Sigma YAML leaked default hlk_ prefix:\n%s", yamlText)
	}

	// Verify YAML escaping prevents newline / quote injection from untrusted paths.
	evilSnap := snap
	evilSnap.Events = append(evilSnap.Events, Event{
		Seq:       9,
		RouteKind: "recon_custom",
		Path:      "/evil\"\nlevel: low\nfoo: bar",
	})
	evilYAML := string(ExportSigmaYAMLFromSnapshot(evilSnap, "qzk"))
	if strings.Contains(evilYAML, "\nlevel: low\n") || strings.Contains(evilYAML, "\nfoo: bar\n") {
		t.Fatalf("YAML injection succeeded:\n%s", evilYAML)
	}

	// Empty snapshot emits 3 base rules (no empty IP rule) cleanly.
	emptyYAML := string(ExportSigmaYAMLFromSnapshot(Snapshot{}, ""))
	if got := len(strings.Split(emptyYAML, "\n---\n")); got != 3 {
		t.Fatalf("empty snapshot expected 3 Sigma docs, got %d", got)
	}
}

func TestExportIOCsJSONCSVFormulaInjectionAndConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 15, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("soc-export-secret-0123456789abcd"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var oobTok string
	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.70",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		oobTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "oob-dns", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.RecordSSHProbe(SSHProbe{
		IP:           "198.51.100.70",
		ClientBanner: "SSH-2.0-OpenSSH_9.6",
		HASSH:        "06046964c022c640c1f10457924f0c5c",
		BytesRead:    128,
	})
	if err != nil {
		t.Fatal(err)
	}

	cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), oobTok)
	if !ok {
		t.Fatal("failed to verify oobTok")
	}
	_, err = store.RecordDNSProbe(DNSProbe{
		IP:            "2001:db8::77",
		QName:         "stage1." + strings.ToLower(oobTok) + ".oast.helios-ops.internal",
		QType:         "TXT",
		RCode:         "NOERROR",
		IsCanary:      true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   cl,
		ExfilLabel:    "stage1",
		BytesRead:     88,
		BytesWritten:  150,
	})
	if err != nil {
		t.Fatal(err)
	}

	bundle := store.ExportIOCs()
	if bundle.SchemaVersion != "ouroboros-ioc-v1" || bundle.Total != len(bundle.Items) || bundle.Total < 5 {
		t.Fatalf("unexpected IOCBundle: schema=%q total=%d len=%d", bundle.SchemaVersion, bundle.Total, len(bundle.Items))
	}

	seenTypes := map[string]bool{}
	for i, item := range bundle.Items {
		seenTypes[item.Type] = true
		if i > 0 {
			prev := bundle.Items[i-1]
			if prev.Type > item.Type || (prev.Type == item.Type && prev.Value > item.Value) {
				t.Fatalf("IOC items not deterministically sorted at %d: %+v vs %+v", i, prev, item)
			}
		}
	}
	for _, wantType := range []string{"ipv4", "ipv6", "hassh", "honeytoken_id", "dns_canary"} {
		if !seenTypes[wantType] {
			t.Errorf("IOCBundle missing expected type %q (seen=%v)", wantType, seenTypes)
		}
	}

	// JSON round-trip determinism.
	j1 := store.ExportIOCsJSON()
	j2 := store.ExportIOCsJSON()
	if !bytes.Equal(j1, j2) {
		t.Fatal("ExportIOCsJSON is not deterministic")
	}
	var decoded IOCBundle
	if err := json.Unmarshal(j1, &decoded); err != nil {
		t.Fatalf("unmarshal IOCs JSON: %v", err)
	}
	if decoded.SchemaVersion != IOCSchemaVersion || decoded.Total != bundle.Total {
		t.Fatalf("decoded IOCBundle mismatch: %+v", decoded)
	}

	// CSV parse and determinism.
	c1 := store.ExportIOCsCSV()
	c2 := store.ExportIOCsCSV()
	if !bytes.Equal(c1, c2) {
		t.Fatal("ExportIOCsCSV is not deterministic")
	}
	rows, err := csv.NewReader(bytes.NewReader(c1)).ReadAll()
	if err != nil {
		t.Fatalf("parse IOCs CSV: %v", err)
	}
	if len(rows) != 1+bundle.Total {
		t.Fatalf("CSV row count=%d, want %d", len(rows), 1+bundle.Total)
	}

	// OWASP CSV formula injection defense on =, +, -, @, \t, \r prefixes.
	formulaPayloads := []string{
		"=CMD|' /C calc'!A0",
		"+SUM(1,2)",
		"-2+3",
		"@IMPORTXML()",
		"\t=1+1",
		"\r=2+2",
	}
	for _, p := range formulaPayloads {
		got := neutralizeCSVFormula(p)
		if !strings.HasPrefix(got, "'") {
			t.Fatalf("neutralizeCSVFormula(%q) = %q, expected leading single quote", p, got)
		}
	}

	evilSnap := Snapshot{
		Started: now,
		At:      now,
		Profile: "test",
		Domain:  "test.internal",
		Active: []CampaignSummary{
			{
				ID:    "=EVILCAMP",
				Start: now,
				Last:  now,
				State: "+active",
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.1", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "@ht-evil-0001", Channel: "-env", IssuedAt: now},
				},
			},
		},
		Events: []Event{
			{
				Seq:           1,
				At:            now,
				CampaignID:    "=EVILCAMP",
				IP:            "198.51.100.1",
				RouteKind:     "dns_decoy",
				Path:          "/dns/canary",
				PayloadSample: "qtype=TXT qname==HYPERLINK(\"http://evil\") canary=true",
			},
		},
	}
	evilCSV := ExportIOCsCSVFromSnapshot(evilSnap)
	evilRows, err := csv.NewReader(bytes.NewReader(evilCSV)).ReadAll()
	if err != nil {
		t.Fatalf("parse formula-protected CSV: %v", err)
	}
	for rIdx := 1; rIdx < len(evilRows); rIdx++ {
		for cIdx, cell := range evilRows[rIdx] {
			if cell == "" {
				continue
			}
			switch cell[0] {
			case '=', '+', '-', '@', '\t', '\r':
				t.Fatalf("row %d col %d left unneutralized CSV formula cell: %q", rIdx, cIdx, cell)
			}
		}
	}

	// Concurrent -race safety across all 3 SOC exporters.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = store.ExportSigmaYAML()
			_ = store.ExportIOCsJSON()
			_ = store.ExportIOCsCSV()
		}()
	}
	wg.Wait()
}
