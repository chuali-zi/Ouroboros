package console

import (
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
