package engine

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func assertValidSTIXUUIDv5(t *testing.T, id, wantType string) {
	t.Helper()
	prefix := wantType + "--"
	if !strings.HasPrefix(id, prefix) {
		t.Fatalf("STIX ID %q does not start with %q", id, prefix)
	}
	rawUUID := strings.TrimPrefix(id, prefix)
	parts := strings.Split(rawUUID, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		t.Fatalf("STIX ID %q has malformed UUID format", id)
	}
	if parts[2][0] != '5' {
		t.Fatalf("STIX ID %q is not UUIDv5 (version nibble %q)", id, parts[2][0])
	}
	switch parts[3][0] {
	case '8', '9', 'a', 'b':
	default:
		t.Fatalf("STIX ID %q does not have RFC 4122 variant nibble (got %q)", id, parts[3][0])
	}
}

func TestSTIXIDDeterministicUUIDv5(t *testing.T) {
	// Ground-truth vectors independently verified against RFC 4122 UUIDv5
	// using OASIS STIX namespace 00abedf4-9b69-4c74-a520-7b1005936e1c.
	cases := []struct {
		objType string
		seed    string
		want    string
	}{
		{
			objType: "ipv4-addr",
			seed:    `{"value":"198.51.100.14"}`,
			want:    "ipv4-addr--4eac5549-1acc-57aa-a1b8-06ecba300e0c",
		},
		{
			objType: "ipv6-addr",
			seed:    `{"value":"2001:db8::1"}`,
			want:    "ipv6-addr--dbf6062a-34a6-5867-8199-223688e5c10e",
		},
	}

	for _, tc := range cases {
		got1 := STIXID(tc.objType, tc.seed)
		got2 := STIXID(tc.objType, tc.seed)
		if got1 != got2 {
			t.Fatalf("STIXID non-deterministic: %q != %q", got1, got2)
		}
		if got1 != tc.want {
			t.Fatalf("STIXID(%q, %q) = %q, want %q", tc.objType, tc.seed, got1, tc.want)
		}
		assertValidSTIXUUIDv5(t, got1, tc.objType)
	}

	idA := STIXID("indicator", "seed-a")
	idB := STIXID("indicator", "seed-b")
	if idA == idB {
		t.Fatalf("distinct seeds collided: %q", idA)
	}
	assertValidSTIXUUIDv5(t, idA, "indicator")
	assertValidSTIXUUIDv5(t, idB, "indicator")
}

func TestSTIXEmptySnapshot(t *testing.T) {
	if STIXMediaType != "application/stix+json;version=2.1" {
		t.Fatalf("unexpected STIXMediaType: %q", STIXMediaType)
	}

	empty := Snapshot{
		Started: time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC),
		At:      time.Date(2026, 12, 30, 6, 5, 0, 0, time.UTC),
		Product: "Helios Control Plane",
		Domain:  "helios.internal",
		Profile: "default",
		Version: "v2.5.0",
	}

	b1 := ExportSTIX21FromSnapshot(empty)
	b2 := ExportSTIX21FromSnapshot(empty)

	if b1.Type != "bundle" {
		t.Fatalf("bundle type = %q, want bundle", b1.Type)
	}
	assertValidSTIXUUIDv5(t, b1.ID, "bundle")
	if b1.ID != b2.ID {
		t.Fatalf("empty bundle ID not deterministic: %q != %q", b1.ID, b2.ID)
	}
	if len(b1.Objects) != 2 {
		t.Fatalf("empty snapshot object count = %d, want 2 (identity + infrastructure)", len(b1.Objects))
	}

	ident := b1.Objects[0]
	infra := b1.Objects[1]
	if ident.Type != "identity" || ident.SpecVersion != "2.1" || ident.IdentityClass != "system" {
		t.Fatalf("unexpected identity object: %+v", ident)
	}
	assertValidSTIXUUIDv5(t, ident.ID, "identity")
	if infra.Type != "infrastructure" || infra.SpecVersion != "2.1" || infra.CreatedByRef != ident.ID {
		t.Fatalf("unexpected infrastructure object: %+v", infra)
	}
	if len(infra.InfrastructureTypes) != 1 || infra.InfrastructureTypes[0] != "deception-decoy" {
		t.Fatalf("unexpected infrastructure_types: %+v", infra.InfrastructureTypes)
	}
	assertValidSTIXUUIDv5(t, infra.ID, "infrastructure")

	j1, err := json.Marshal(b1)
	if err != nil {
		t.Fatal(err)
	}
	j2, err := json.Marshal(b2)
	if err != nil {
		t.Fatal(err)
	}
	if string(j1) != string(j2) {
		t.Fatalf("empty bundle JSON not deterministic")
	}

	// Zero-value Snapshot and nil *Store must not panic and still emit valid bundles.
	var nilStore *Store
	nilBundle := nilStore.ExportSTIX21()
	if nilBundle.Type != "bundle" || len(nilBundle.Objects) != 2 {
		t.Fatalf("unexpected nil store bundle: %+v", nilBundle)
	}
	assertValidSTIXUUIDv5(t, nilBundle.ID, "bundle")
}

func TestSTIXExportStructureIPv4IPv6AndDeduplication(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	t1 := t0.Add(15 * time.Second)
	t2 := t0.Add(45 * time.Second)

	snap := Snapshot{
		Started: t0,
		At:      t2,
		Product: "Atlas Cloud Control",
		Domain:  "atlas.corp.internal",
		Profile: "atlas",
		Version: "v2.5.0",
		Active: []CampaignSummary{
			{
				ID:             "camp-alpha",
				Start:          t0.Add(5 * time.Second),
				Last:           t2,
				State:          "active",
				Steps:          7,
				Depth:          3,
				WorkerCount:    3,
				Correlations:   1,
				TokensIssued:   3,
				TokensRedeemed: 2,
				Mutations:      1,
				Probes:         2,
				Workers: []WorkerSummary{
					{ID: "w-1", IP: "198.51.100.14"},
					{ID: "w-2", IP: "2001:0db8:0000:0000:0000:0000:0000:0001"},
					{ID: "w-3", IP: "::ffff:203.0.113.7"},
				},
			},
			{
				// Campaign with no valid IPs must be skipped cleanly.
				ID:    "camp-noip",
				Start: t1,
				Last:  t1,
				State: "active",
				Steps: 1,
				Workers: []WorkerSummary{
					{ID: "w-bad", IP: "not-an-ip"},
				},
			},
		},
		Recent: []CampaignSummary{
			{
				ID:          "camp-beta",
				Start:       t1,
				Last:        t1.Add(10 * time.Second),
				State:       "expired",
				Steps:       2,
				WorkerCount: 2,
				Workers: []WorkerSummary{
					// Shares 198.51.100.14 with camp-alpha -> SCO must be deduplicated.
					{ID: "w-4", IP: "198.51.100.14"},
					{ID: "w-5", IP: "2001:db8:cafe::42"},
				},
			},
		},
		Events: []Event{
			{Seq: 1, At: t1, CampaignID: "camp-alpha", IP: "198.51.100.14", Method: "SSH", Path: "/ssh/kexinit", RouteKind: "ssh_decoy", Status: 200},
		},
		Signals: SignalFeed{
			Items: []Signal{
				{Seq: 1, CampaignID: "camp-alpha", IP: "198.51.100.14", Rule: SignalMultiWorkerCorrelate, Severity: SeverityCritical},
				{Seq: 2, CampaignID: "camp-alpha", IP: "203.0.113.7", Rule: SignalExploitProbeCaptured, Severity: SeverityMedium},
			},
		},
	}

	bundle := ExportSTIX21FromSnapshot(snap)
	if bundle.Type != "bundle" {
		t.Fatalf("bundle.Type = %q, want bundle", bundle.Type)
	}
	assertValidSTIXUUIDv5(t, bundle.ID, "bundle")

	byID := make(map[string]STIXObject, len(bundle.Objects))
	counts := make(map[string]int)
	for _, obj := range bundle.Objects {
		if obj.SpecVersion != "2.1" {
			t.Fatalf("object %s has spec_version %q, want 2.1", obj.ID, obj.SpecVersion)
		}
		assertValidSTIXUUIDv5(t, obj.ID, obj.Type)
		if _, dup := byID[obj.ID]; dup {
			t.Fatalf("duplicate STIX object ID %q in bundle", obj.ID)
		}
		byID[obj.ID] = obj
		counts[obj.Type]++
	}

	if counts["identity"] != 1 {
		t.Fatalf("identity count = %d, want 1", counts["identity"])
	}
	if counts["infrastructure"] != 1 {
		t.Fatalf("infrastructure count = %d, want 1", counts["infrastructure"])
	}
	if counts["ipv4-addr"] != 2 {
		t.Fatalf("ipv4-addr count = %d, want 2 (deduplicated)", counts["ipv4-addr"])
	}
	if counts["ipv6-addr"] != 2 {
		t.Fatalf("ipv6-addr count = %d, want 2", counts["ipv6-addr"])
	}
	if counts["indicator"] != 2 {
		t.Fatalf("indicator count = %d, want 2", counts["indicator"])
	}
	if counts["observed-data"] != 2 {
		t.Fatalf("observed-data count = %d, want 2", counts["observed-data"])
	}
	if counts["relationship"] != 4 {
		t.Fatalf("relationship count = %d, want 4", counts["relationship"])
	}

	// Verify exact SCO canonical values & deduplication.
	wantIPv4 := STIXID("ipv4-addr", `{"value":"198.51.100.14"}`)
	wantIPv4Unmapped := STIXID("ipv4-addr", `{"value":"203.0.113.7"}`)
	wantIPv6 := STIXID("ipv6-addr", `{"value":"2001:db8::1"}`)
	wantIPv6Beta := STIXID("ipv6-addr", `{"value":"2001:db8:cafe::42"}`)
	for _, want := range []struct {
		id  string
		val string
	}{
		{wantIPv4, "198.51.100.14"},
		{wantIPv4Unmapped, "203.0.113.7"},
		{wantIPv6, "2001:db8::1"},
		{wantIPv6Beta, "2001:db8:cafe::42"},
	} {
		obj, ok := byID[want.id]
		if !ok {
			t.Fatalf("missing expected SCO %q", want.id)
		}
		if obj.Value != want.val {
			t.Fatalf("SCO %s value = %q, want %q", want.id, obj.Value, want.val)
		}
		if obj.Created != "" || obj.Modified != "" {
			t.Fatalf("SCO %s should not emit created/modified timestamps", want.id)
		}
	}

	// Verify camp-alpha indicator pattern, confidence, labels, observed-data, and relationships.
	alphaIndID := STIXID("indicator", "indicator|atlas|camp-alpha")
	alphaObsID := STIXID("observed-data", "observed-data|atlas|camp-alpha")
	infraID := STIXID("infrastructure", "infrastructure|atlas|atlas.corp.internal")

	alphaInd, ok := byID[alphaIndID]
	if !ok {
		t.Fatalf("missing camp-alpha indicator %q", alphaIndID)
	}
	wantPattern := "[ipv4-addr:value = '198.51.100.14' OR ipv4-addr:value = '203.0.113.7' OR ipv6-addr:value = '2001:db8::1']"
	if alphaInd.Pattern != wantPattern {
		t.Fatalf("camp-alpha pattern =\n  %q\nwant:\n  %q", alphaInd.Pattern, wantPattern)
	}
	if alphaInd.PatternType != "stix" {
		t.Fatalf("pattern_type = %q, want stix", alphaInd.PatternType)
	}
	if alphaInd.Confidence != 95 {
		t.Fatalf("camp-alpha confidence = %d, want 95", alphaInd.Confidence)
	}
	if alphaInd.ValidFrom != alphaInd.Created || alphaInd.Modified < alphaInd.Created {
		t.Fatalf("invalid indicator timestamps: created=%s modified=%s valid_from=%s", alphaInd.Created, alphaInd.Modified, alphaInd.ValidFrom)
	}
	labelSet := make(map[string]bool, len(alphaInd.Labels))
	for _, l := range alphaInd.Labels {
		labelSet[l] = true
	}
	for _, wantLabel := range []string{"campaign:camp-alpha", "state:active", "ssh-decoy", SignalMultiWorkerCorrelate, SignalExploitProbeCaptured} {
		if !labelSet[wantLabel] {
			t.Errorf("camp-alpha indicator missing label %q (got %v)", wantLabel, alphaInd.Labels)
		}
	}

	alphaObs, ok := byID[alphaObsID]
	if !ok {
		t.Fatalf("missing camp-alpha observed-data %q", alphaObsID)
	}
	if alphaObs.NumberObserved != 7 || len(alphaObs.ObjectRefs) != 3 {
		t.Fatalf("unexpected camp-alpha observed-data: %+v", alphaObs)
	}
	for _, ref := range alphaObs.ObjectRefs {
		if _, exists := byID[ref]; !exists {
			t.Fatalf("observed-data object_ref %q does not resolve in bundle", ref)
		}
	}

	var sawBasedOn, sawIndicates bool
	for _, obj := range bundle.Objects {
		if obj.Type != "relationship" {
			continue
		}
		if obj.SourceRef == alphaIndID && obj.TargetRef == alphaObsID && obj.RelationshipType == "based-on" {
			sawBasedOn = true
		}
		if obj.SourceRef == alphaIndID && obj.TargetRef == infraID && obj.RelationshipType == "indicates" {
			sawIndicates = true
		}
		if _, ok := byID[obj.SourceRef]; !ok {
			t.Fatalf("relationship source_ref %q missing from bundle", obj.SourceRef)
		}
		if _, ok := byID[obj.TargetRef]; !ok {
			t.Fatalf("relationship target_ref %q missing from bundle", obj.TargetRef)
		}
	}
	if !sawBasedOn || !sawIndicates {
		t.Fatalf("missing camp-alpha relationships: based-on=%t indicates=%t", sawBasedOn, sawIndicates)
	}

	// Order invariance: permuting Workers and Active/Recent must yield identical JSON and Bundle ID.
	snapPermuted := snap
	snapPermuted.Active = []CampaignSummary{snap.Active[1], snap.Active[0]}
	wPerm := append([]WorkerSummary(nil), snap.Active[0].Workers...)
	wPerm[0], wPerm[2] = wPerm[2], wPerm[0]
	snapPermuted.Active[1].Workers = wPerm

	bPerm := ExportSTIX21FromSnapshot(snapPermuted)
	if bPerm.ID != bundle.ID {
		t.Fatalf("bundle ID changed under input permutation: %q != %q", bPerm.ID, bundle.ID)
	}
	raw1, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := json.Marshal(bPerm)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw1) != string(raw2) {
		t.Fatalf("bundle JSON changed under input permutation")
	}

	// Verify JSON unmarshals cleanly back to STIXBundle.
	var decoded STIXBundle
	if err := json.Unmarshal(raw1, &decoded); err != nil {
		t.Fatalf("json unmarshal failed: %v", err)
	}
	if decoded.ID != bundle.ID || len(decoded.Objects) != len(bundle.Objects) {
		t.Fatalf("round-trip mismatch: got %d objects, want %d", len(decoded.Objects), len(bundle.Objects))
	}
}

func TestSTIXStoreExportConcurrentRace(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 30, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("stix-test-secret-0123456789abcdef"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var tok string
	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.55",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tkn, _, _ := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		tok = tkn
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Execute(RequestMeta{
		IP:             "2001:db8::99",
		UserAgent:      "python-httpx/0.27",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: tok,
	}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte("{}")}
	})
	if err != nil {
		t.Fatal(err)
	}

	want := ExportSTIX21FromSnapshot(store.Snapshot())
	if len(want.Objects) < 8 {
		// 1 identity + 1 infra + 2 SCOs + 1 indicator + 1 observed-data + 2 relationships = 8
		t.Fatalf("expected at least 8 STIX objects, got %d", len(want.Objects))
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := store.ExportSTIX21()
			if got.ID != want.ID {
				t.Errorf("concurrent ExportSTIX21 ID = %q, want %q", got.ID, want.ID)
			}
			if len(got.Objects) != len(want.Objects) {
				t.Errorf("concurrent ExportSTIX21 objects = %d, want %d", len(got.Objects), len(want.Objects))
			}
		}()
	}
	wg.Wait()
}

func TestSTIXDataDecoyLabels(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC)
	snap := Snapshot{
		Started: t0,
		At:      t0.Add(time.Minute),
		Product: "Atlas Cloud Control",
		Domain:  "atlas.corp.internal",
		Profile: "atlas",
		Version: "v3.3.0",
		Active: []CampaignSummary{
			{
				ID:          "camp-redis-pg",
				Start:       t0,
				Last:        t0.Add(30 * time.Second),
				State:       "active",
				Steps:       4,
				WorkerCount: 3,
				Probes:      3,
				Workers: []WorkerSummary{
					{ID: "w-r", IP: "198.51.100.21"},
					{ID: "w-p", IP: "203.0.113.22"},
					{ID: "w-d", IP: "198.51.100.23"},
				},
			},
			{
				ID:          "camp-http-only",
				Start:       t0,
				Last:        t0.Add(10 * time.Second),
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-h", IP: "192.0.2.11"},
				},
			},
		},
		Events: []Event{
			{Seq: 1, At: t0.Add(5 * time.Second), CampaignID: "camp-redis-pg", IP: "198.51.100.21", Method: "REDIS", Path: "/redis/auth", RouteKind: "redis_decoy", Status: 200},
			{Seq: 2, At: t0.Add(10 * time.Second), CampaignID: "camp-redis-pg", IP: "203.0.113.22", Method: "POSTGRES", Path: "/postgres/query", RouteKind: "pg_decoy", Status: 200},
			{Seq: 3, At: t0.Add(12 * time.Second), CampaignID: "camp-redis-pg", IP: "198.51.100.23", Method: "DNS", Path: "/dns/canary", RouteKind: "dns_decoy", Status: 200},
			{Seq: 4, At: t0.Add(13 * time.Second), CampaignID: "camp-redis-pg", IP: "198.51.100.23", Method: "SMTP", Path: "/smtp/data", RouteKind: "smtp_decoy", Status: 200},
			{Seq: 5, At: t0.Add(15 * time.Second), CampaignID: "camp-http-only", IP: "192.0.2.11", Method: "GET", Path: "/.env", RouteKind: "recon_env", Status: 200},
		},
	}

	bundle := ExportSTIX21FromSnapshot(snap)
	indDataID := STIXID("indicator", "indicator|atlas|camp-redis-pg")
	indHTTPID := STIXID("indicator", "indicator|atlas|camp-http-only")

	var dataLabels, httpLabels []string
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && obj.ID == indDataID {
			dataLabels = obj.Labels
		}
		if obj.Type == "indicator" && obj.ID == indHTTPID {
			httpLabels = obj.Labels
		}
	}

	hasLabel := func(labels []string, target string) bool {
		for _, l := range labels {
			if l == target {
				return true
			}
		}
		return false
	}
	if !hasLabel(dataLabels, "redis-decoy") || !hasLabel(dataLabels, "pg-decoy") || !hasLabel(dataLabels, "dns-decoy") || !hasLabel(dataLabels, "smtp-decoy") {
		t.Fatalf("expected redis-decoy, pg-decoy, dns-decoy, and smtp-decoy labels on camp-redis-pg, got %v", dataLabels)
	}
	if hasLabel(dataLabels, "ssh-decoy") {
		t.Fatalf("unexpected ssh-decoy label on camp-redis-pg: %v", dataLabels)
	}
	if hasLabel(httpLabels, "redis-decoy") || hasLabel(httpLabels, "pg-decoy") || hasLabel(httpLabels, "ssh-decoy") || hasLabel(httpLabels, "dns-decoy") || hasLabel(httpLabels, "smtp-decoy") {
		t.Fatalf("unexpected data decoy label on HTTP-only campaign: %v", httpLabels)
	}
}
