package console

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

// FuzzConsoleAttackGraphQuery exercises strict query parameter parsing and
// bounded graph projection against arbitrary untrusted query strings (Fuzz #28).
func FuzzConsoleAttackGraphQuery(f *testing.F) {
	seeds := []string{
		"",
		"campaign=ARTEX-01",
		"campaign=camp_01:prod.east-2",
		"max_nodes=8",
		"max_nodes=128",
		"max_nodes=512",
		"campaign=ARTEX-01&max_nodes=64",
		"max_nodes=32&campaign=SCAN-02",
		"max_nodes=08",
		"max_nodes=7",
		"max_nodes=513",
		"max_nodes=0",
		"max_nodes=-8",
		"max_nodes=+16",
		"campaign=",
		"max_nodes=",
		"campaign=a&campaign=b",
		"max_nodes=16&max_nodes=32",
		"foo=bar",
		"?",
		"campaign=a&",
		"&campaign=a",
		"campaign=a;max_nodes=16",
		"campaign=../etc/passwd",
		"campaign=<script>alert(1)</script>",
		"campaign=a%20b",
		"campaign=" + strings.Repeat("a", 128),
		"campaign=" + strings.Repeat("a", 129),
		strings.Repeat("x=1&", 200),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	seedSnap := engine.Snapshot{
		At:      time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
		Started: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
		Active: []engine.CampaignSummary{
			{
				ID:           "ARTEX-01",
				State:        "active",
				Steps:        4,
				Depth:        4,
				WorkerCount:  2,
				Correlations: 1,
				Workers: []engine.WorkerSummary{
					{ID: "wk-1", IP: "198.51.100.1", Requests: 2},
					{ID: "wk-2", IP: "203.0.113.2", Requests: 2, CorrelatedVia: "ht-artex01-0001"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-artex01-0001", Channel: "env", OriginWorkerID: "wk-1", RedeemedCount: 1, LastRedeemer: "wk-2"},
				},
			},
		},
		Events: []engine.Event{
			{Seq: 1, CampaignID: "ARTEX-01", WorkerID: "wk-1", IP: "198.51.100.1", Method: "GET", Path: "/.env", RouteKind: "recon_env", HoneyTokenID: "ht-artex01-0001", TokenAction: "issued"},
			{Seq: 2, CampaignID: "ARTEX-01", WorkerID: "wk-2", IP: "203.0.113.2", Method: "POST", Path: "/api/v1/auth/exchange", RouteKind: "auth_exchange", HoneyTokenID: "ht-artex01-0001", TokenAction: "redeemed", Signals: []string{engine.SignalMultiWorkerCorrelate}},
		},
	}

	f.Fuzz(func(t *testing.T, rawQuery string) {
		opts, err := parseAttackGraphQuery(rawQuery)
		if err != nil {
			return
		}
		if opts.MaxNodes < MinAttackGraphMaxNodes || opts.MaxNodes > MaxAttackGraphMaxNodes {
			t.Fatalf("accepted out-of-range max_nodes=%d for query %q", opts.MaxNodes, rawQuery)
		}
		if opts.CampaignID != "" && !isValidCampaignFilter(opts.CampaignID) {
			t.Fatalf("accepted unsafe campaign=%q for query %q", opts.CampaignID, rawQuery)
		}

		// Canonical round-trip must parse identically.
		var canonParts []string
		if opts.CampaignID != "" {
			canonParts = append(canonParts, "campaign="+opts.CampaignID)
		}
		canonParts = append(canonParts, "max_nodes="+strconv.Itoa(opts.MaxNodes))
		again, err2 := parseAttackGraphQuery(strings.Join(canonParts, "&"))
		if err2 != nil || again != opts {
			t.Fatalf("non-idempotent query parse: raw=%q opts=%+v again=%+v err=%v", rawQuery, opts, again, err2)
		}

		h1 := attackGraphQueryHash(opts)
		h2 := attackGraphQueryHash(again)
		if len(h1) != 16 || h1 != h2 {
			t.Fatalf("unstable query hash: %q vs %q", h1, h2)
		}

		g := BuildAttackGraphFromSnapshot(seedSnap, opts)
		if g.SchemaVersion != AttackGraphSchemaVersion {
			t.Fatalf("bad schema_version: %q", g.SchemaVersion)
		}
		if g.Campaigns == nil || g.Nodes == nil || g.Edges == nil {
			t.Fatal("nil slices in AttackGraph")
		}
		if len(g.Nodes) > opts.MaxNodes || len(g.Edges) > MaxAttackGraphEdges {
			t.Fatalf("bounds exceeded: nodes=%d/%d edges=%d/%d", len(g.Nodes), opts.MaxNodes, len(g.Edges), MaxAttackGraphEdges)
		}
		nodeIDs := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			nodeIDs[n.ID] = true
		}
		for _, e := range g.Edges {
			if !nodeIDs[e.Source] || !nodeIDs[e.Target] {
				t.Fatalf("dangling edge %s -> %s", e.Source, e.Target)
			}
		}
	})
}

// FuzzConsoleTAXII2Query exercises zero-regex TAXII 2.1 objects query parsing
// and deterministic pagination/filtering against untrusted query strings (Fuzz #34).
func FuzzConsoleTAXII2Query(f *testing.F) {
	seeds := []string{
		"",
		"limit=1",
		"limit=100",
		"limit=500",
		"next=0",
		"next=5",
		"next=100000",
		"added_after=2026-12-30T00:00:00Z",
		"added_after=2026-12-31T00:00:00.123456Z",
		"added_after=2026-12-31T08%3A00%3A00%2B08%3A00",
		"added_after=2026-12-31T08:00:00+08:00",
		"type=indicator",
		"type=indicator,observed-data,ipv4-addr",
		"type=indicator%2Crelationship",
		"added_after=2026-12-30T00:00:00Z&limit=50&next=0&type=indicator,relationship",
		"limit=0",
		"limit=01",
		"limit=501",
		"limit=-1",
		"limit=+10",
		"limit=",
		"next=00",
		"next=01",
		"next=100001",
		"next=-1",
		"next=+5",
		"next=",
		"added_after=not-a-time",
		"added_after=2026-12-31T00:00:00,5Z",
		"added_after=2026-12-31T00:00:00z",
		"added_after=0000-01-01T00:00:00+05:00",
		"added_after=9999-12-31T23:59:59-05:00",
		"added_after=2026-12-31T00:00:00%20Z",
		"type=",
		"type=a",
		"type=Indicator",
		"type=indicator,",
		"type=,indicator",
		"type=a1,a2,a3,a4,a5,a6,a7,a8,a9",
		"type=" + strings.Repeat("a", 33),
		"type=indicator%20bad",
		"limit=10&limit=20",
		"next=0&next=1",
		"type=indicator&type=identity",
		"added_after=2026-12-31T00:00:00Z&added_after=2026-12-31T00:00:01Z",
		"foo=bar",
		"match[type]=indicator",
		"?",
		"limit=10&",
		"&limit=10",
		"limit=10;next=1",
		"limit=10\x00",
		strings.Repeat("x=1&", 200),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	t0 := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	seedSnap := engine.Snapshot{
		Profile: "fuzz-profile",
		Domain:  "fuzz.example.test",
		Product: "FuzzGateway",
		Version: "1.0",
		At:      t0.Add(10 * time.Second),
		Started: t0,
		Active: []engine.CampaignSummary{
			{
				ID:           "ARTEX-01",
				State:        "active",
				Start:        t0.Add(2 * time.Second),
				Last:         t0.Add(5 * time.Second),
				Steps:        4,
				Depth:        4,
				WorkerCount:  2,
				Correlations: 1,
				Workers: []engine.WorkerSummary{
					{ID: "wk-1", IP: "198.51.100.1", Requests: 2},
					{ID: "wk-2", IP: "203.0.113.2", Requests: 2, CorrelatedVia: "ht-artex01-0001"},
				},
			},
			{
				ID:          "SCAN-02",
				State:       "active",
				Start:       t0.Add(6 * time.Second),
				Last:        t0.Add(9 * time.Second),
				Steps:       2,
				WorkerCount: 1,
				Workers: []engine.WorkerSummary{
					{ID: "wk-3", IP: "2001:db8::9", Requests: 2},
				},
			},
		},
	}

	f.Fuzz(func(t *testing.T, rawQuery string) {
		opts, err := parseTAXII2ObjectsQuery(rawQuery)
		if err != nil {
			return
		}
		if len(rawQuery) > maxTAXII2QueryBytes {
			t.Fatalf("accepted oversized query len=%d", len(rawQuery))
		}
		if opts.Limit < MinTAXII2Limit || opts.Limit > MaxTAXII2Limit {
			t.Fatalf("accepted out-of-range limit=%d for query %q", opts.Limit, rawQuery)
		}
		if opts.Next < 0 || opts.Next > MaxTAXII2Next {
			t.Fatalf("accepted out-of-range next=%d for query %q", opts.Next, rawQuery)
		}
		if len(opts.Types) > MaxTAXII2Types {
			t.Fatalf("accepted too many types=%d for query %q", len(opts.Types), rawQuery)
		}
		for i, typ := range opts.Types {
			if !isValidSTIXTypeFilter(typ) {
				t.Fatalf("accepted invalid type=%q for query %q", typ, rawQuery)
			}
			if i > 0 && opts.Types[i-1] >= typ {
				t.Fatalf("types not strictly sorted/unique: %v", opts.Types)
			}
		}
		if opts.HasAddedAfter {
			if opts.AddedAfter.Location() != time.UTC || opts.AddedAfter.Year() < 0 || opts.AddedAfter.Year() > 9999 {
				t.Fatalf("invalid normalized AddedAfter=%v", opts.AddedAfter)
			}
		}

		// Canonical round-trip must parse identically.
		var canonParts []string
		if opts.HasAddedAfter {
			canonParts = append(canonParts, "added_after="+opts.AddedAfter.UTC().Format(time.RFC3339Nano))
		}
		canonParts = append(canonParts, "limit="+strconv.Itoa(opts.Limit))
		canonParts = append(canonParts, "next="+strconv.Itoa(opts.Next))
		if len(opts.Types) > 0 {
			canonParts = append(canonParts, "type="+strings.Join(opts.Types, ","))
		}
		again, err2 := parseTAXII2ObjectsQuery(strings.Join(canonParts, "&"))
		if err2 != nil ||
			again.Limit != opts.Limit ||
			again.Next != opts.Next ||
			again.HasAddedAfter != opts.HasAddedAfter ||
			(opts.HasAddedAfter && !again.AddedAfter.Equal(opts.AddedAfter)) ||
			!slices.Equal(again.Types, opts.Types) {
			t.Fatalf("non-idempotent taxii2 query parse: raw=%q opts=%+v again=%+v err=%v", rawQuery, opts, again, err2)
		}

		h1 := taxii2ObjectsQueryHash(opts)
		h2 := taxii2ObjectsQueryHash(again)
		if len(h1) != 16 || h1 != h2 {
			t.Fatalf("unstable taxii2 query hash: %q vs %q", h1, h2)
		}

		res := BuildTAXII2ObjectsFromSnapshot(seedSnap, opts)
		if res.Envelope.Objects == nil {
			t.Fatal("nil Objects slice in TAXIIEnvelope")
		}
		if len(res.Envelope.Objects) > opts.Limit {
			t.Fatalf("objects len=%d exceeds limit=%d", len(res.Envelope.Objects), opts.Limit)
		}
		if len(res.Envelope.Objects) == 0 {
			if res.DateAddedFirst != "" || res.DateAddedLast != "" || res.Envelope.More || res.Envelope.Next != "" {
				t.Fatalf("unexpected metadata on empty page: %+v", res)
			}
			return
		}
		firstT, errF := time.Parse(time.RFC3339Nano, res.DateAddedFirst)
		lastT, errL := time.Parse(time.RFC3339Nano, res.DateAddedLast)
		if errF != nil || errL != nil || lastT.Before(firstT) {
			t.Fatalf("invalid date-added headers: first=%q last=%q", res.DateAddedFirst, res.DateAddedLast)
		}
		if res.Envelope.More {
			nextN, errN := parseStrictTAXII2Next(res.Envelope.Next)
			if errN != nil || nextN <= opts.Next {
				t.Fatalf("invalid next cursor=%q for opts.Next=%d", res.Envelope.Next, opts.Next)
			}
		} else if res.Envelope.Next != "" {
			t.Fatalf("unexpected next=%q when more=false", res.Envelope.Next)
		}

		var prevTime time.Time
		var prevID string
		for i, obj := range res.Envelope.Objects {
			if len(opts.Types) > 0 && !slices.Contains(opts.Types, obj.Type) {
				t.Fatalf("returned unfiltered type %q for opts.Types=%v", obj.Type, opts.Types)
			}
			da := taxiiObjectDateAdded(obj, t0)
			if opts.HasAddedAfter && !da.After(opts.AddedAfter) {
				t.Fatalf("returned object dateAdded=%v not strictly after %v", da, opts.AddedAfter)
			}
			if i > 0 {
				if da.Before(prevTime) || (da.Equal(prevTime) && obj.ID < prevID) {
					t.Fatalf("out-of-order objects at %d: (%v,%s) < (%v,%s)", i, da, obj.ID, prevTime, prevID)
				}
			}
			prevTime = da
			prevID = obj.ID
		}
	})
}

// FuzzConsoleTimelineQuery exercises zero-regex GET /control/timeline query
// validation and bounded kill-chain timeline projection against arbitrary
// untrusted query strings (Fuzz #36).
func FuzzConsoleTimelineQuery(f *testing.F) {
	seeds := []string{
		"",
		"campaign=ARTEX-01",
		"campaign=camp_01:prod.east-2",
		"limit=1",
		"limit=50",
		"limit=200",
		"limit=500",
		"campaign=ARTEX-01&limit=100",
		"limit=25&campaign=SCAN-02",
		"limit=0",
		"limit=01",
		"limit=001",
		"limit=501",
		"limit=-1",
		"limit=+10",
		"limit=",
		"limit=abc",
		"campaign=",
		"campaign=a&campaign=b",
		"limit=10&limit=20",
		"foo=bar",
		"?",
		"campaign=a&",
		"&limit=10",
		"campaign=a;limit=10",
		"campaign=../etc/passwd",
		"campaign=<script>alert(1)</script>",
		"campaign=a%20b",
		"campaign=a=b",
		"campaign=" + strings.Repeat("a", 128),
		"campaign=" + strings.Repeat("a", 129),
		strings.Repeat("x=1&", 200),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	t0 := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	seedSnap := engine.Snapshot{
		At:      t0.Add(5 * time.Second),
		Started: t0,
		Active: []engine.CampaignSummary{
			{
				ID:           "ARTEX-01",
				State:        "active",
				Steps:        3,
				Depth:        3,
				WorkerCount:  2,
				Correlations: 1,
				Workers: []engine.WorkerSummary{
					{ID: "wk-1", IP: "198.51.100.1", Requests: 1},
					{ID: "wk-2", IP: "203.0.113.2", Requests: 2, CorrelatedVia: "ht-artex01-0001"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-artex01-0001", Channel: "env", OriginWorkerID: "wk-1", IssuedAt: t0, RedeemedCount: 2, LastRedeemer: "wk-2"},
				},
			},
			{
				ID:          "SCAN-02",
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers:     []engine.WorkerSummary{{ID: "wk-3", IP: "192.0.2.9", Requests: 1}},
			},
		},
		Events: []engine.Event{
			{Seq: 1, At: t0, CampaignID: "ARTEX-01", WorkerID: "wk-1", IP: "198.51.100.1", Method: "GET", Path: "/.env", RouteKind: "recon_env", HoneyTokenID: "ht-artex01-0001", TokenAction: "issued", Signals: []string{engine.SignalHoneyTokenIssued}},
			{Seq: 2, At: t0.Add(1 * time.Second), CampaignID: "ARTEX-01", WorkerID: "wk-2", IP: "203.0.113.2", Method: "GRPC", Path: "/grpc/rpc", RouteKind: "grpc_decoy", HoneyTokenID: "ht-artex01-0001", TokenAction: "redeemed", Signals: []string{engine.SignalMultiWorkerCorrelate}},
			{Seq: 3, At: t0.Add(3 * time.Second), CampaignID: "ARTEX-01", WorkerID: "wk-2", IP: "203.0.113.2", Method: "DNS", Path: "/dns", RouteKind: "dns_decoy", HoneyTokenID: "ht-artex01-0001", TokenAction: "redeemed"},
			{Seq: 4, At: t0.Add(4 * time.Second), CampaignID: "SCAN-02", WorkerID: "wk-3", IP: "192.0.2.9", Method: "GET", Path: "/robots.txt", RouteKind: "recon_robots"},
		},
	}

	f.Fuzz(func(t *testing.T, rawQuery string) {
		opts, err := parseTimelineQuery(rawQuery)
		if err != nil {
			return
		}
		if len(rawQuery) > maxTimelineQueryBytes {
			t.Fatalf("accepted oversized timeline query len=%d", len(rawQuery))
		}
		if opts.Limit < MinTimelineLimit || opts.Limit > MaxTimelineLimit {
			t.Fatalf("accepted out-of-range limit=%d for query %q", opts.Limit, rawQuery)
		}
		if opts.CampaignID != "" && !isValidCampaignFilter(opts.CampaignID) {
			t.Fatalf("accepted unsafe campaign=%q for query %q", opts.CampaignID, rawQuery)
		}

		// Canonical round-trip must parse identically.
		var canonParts []string
		if opts.CampaignID != "" {
			canonParts = append(canonParts, "campaign="+opts.CampaignID)
		}
		canonParts = append(canonParts, "limit="+strconv.Itoa(opts.Limit))
		again, err2 := parseTimelineQuery(strings.Join(canonParts, "&"))
		if err2 != nil || again != opts {
			t.Fatalf("non-idempotent timeline query parse: raw=%q opts=%+v again=%+v err=%v", rawQuery, opts, again, err2)
		}

		h1 := timelineQueryHash(opts)
		h2 := timelineQueryHash(again)
		if len(h1) != 16 || h1 != h2 {
			t.Fatalf("unstable timeline query hash: %q vs %q", h1, h2)
		}

		rep := BuildTimelineFromSnapshot(seedSnap, opts)
		if rep.SchemaVersion != TimelineSchemaVersion {
			t.Fatalf("bad schema_version: %q", rep.SchemaVersion)
		}
		if rep.Campaigns == nil || rep.Events == nil || rep.TokenLineages == nil || rep.PhaseSummary == nil {
			t.Fatal("nil top-level slice in TimelineReport")
		}
		if len(rep.Events) > opts.Limit || rep.Meta.EventCount != len(rep.Events) {
			t.Fatalf("event bounds mismatch: len=%d meta=%d limit=%d", len(rep.Events), rep.Meta.EventCount, opts.Limit)
		}
		if rep.Meta.TotalDurationMS < 0 {
			t.Fatalf("negative total_duration_ms=%d", rep.Meta.TotalDurationMS)
		}
		for i, ev := range rep.Events {
			if ev.Step != i+1 || ev.DeltaMS < 0 || ev.MITREIDs == nil {
				t.Fatalf("invalid kill-chain event at %d: %+v", i, ev)
			}
			if opts.CampaignID != "" && ev.CampaignID != opts.CampaignID {
				t.Fatalf("unfiltered campaign event %q for filter %q", ev.CampaignID, opts.CampaignID)
			}
		}
		for _, lin := range rep.TokenLineages {
			if lin.Hops == nil || lin.RelayMS < 0 {
				t.Fatalf("invalid token lineage: %+v", lin)
			}
		}
		prevPhaseIdx := -1
		for _, ps := range rep.PhaseSummary {
			if ps.Protocols == nil || ps.MITREIDs == nil || ps.DurationMS < 0 {
				t.Fatalf("invalid phase summary entry: %+v", ps)
			}
			idx, ok := timelinePhaseIndex[ps.Phase]
			if !ok || idx <= prevPhaseIdx {
				t.Fatalf("phase_summary out of canonical 9-phase order: %q (idx=%d prev=%d)", ps.Phase, idx, prevPhaseIdx)
			}
			prevPhaseIdx = idx
		}
	})
}
