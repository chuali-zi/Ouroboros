package console

import (
	"fmt"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func seedBenchAttackGraphSnapshot(b *testing.B) engine.Snapshot {
	b.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		b.Fatal(err)
	}
	limits := engine.Defaults()
	limits.DelayMin = 0
	limits.DelayMax = 0
	now := time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC)
	store, err := engine.New(w, limits, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("bench-graph-secret-0123456789abc"),
		DeterministicIDs: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })

	body := []byte("synthetic")
	for i := 0; i < 8; i++ {
		ipA := fmt.Sprintf("198.51.100.%d", 10+i)
		ipB := fmt.Sprintf("203.0.113.%d", 10+i)
		var tok string
		if _, err := store.Execute(engine.RequestMeta{
			IP: ipA, UserAgent: "bench-a/1.0", Method: "GET", Path: "/.env",
		}, func(tx *engine.Tx) engine.ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
			return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: body}
		}); err != nil {
			b.Fatal(err)
		}
		if _, err := store.Execute(engine.RequestMeta{
			IP: ipB, UserAgent: "bench-b/1.0", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: tok,
		}, func(tx *engine.Tx) engine.ActionResult {
			tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
			tx.MintLureToken(scene.ChannelVault, "vault-root", 1)
			return engine.ActionResult{Status: 200, RouteKind: "vault_secret_data", Body: body}
		}); err != nil {
			b.Fatal(err)
		}
		if _, err := store.Execute(engine.RequestMeta{
			IP: ipB, UserAgent: "bench-b/1.0", Method: "POST", Path: "/mcp", PresentedToken: tok,
		}, func(tx *engine.Tx) engine.ActionResult {
			tx.MintLureToken(scene.ChannelMCP, "mcp-tools", 1)
			return engine.ActionResult{Status: 200, RouteKind: "mcp_tools_list", Body: body}
		}); err != nil {
			b.Fatal(err)
		}
	}
	return store.Snapshot()
}

// BenchmarkConsoleAttackGraph benchmarks pure-CPU 5-layer attack graph projection
// from a multi-campaign, multi-worker Snapshot (Bench #59).
func BenchmarkConsoleAttackGraph(b *testing.B) {
	snap := seedBenchAttackGraphSnapshot(b)
	opts := AttackGraphOptions{MaxNodes: DefaultAttackGraphMaxNodes}

	b.ReportAllocs()
	b.ResetTimer()
	var sink AttackGraph
	for i := 0; i < b.N; i++ {
		sink = BuildAttackGraphFromSnapshot(snap, opts)
	}
	_ = sink
}

// BenchmarkConsoleTAXII2Objects benchmarks pure-CPU OASIS TAXII 2.1 Envelope
// projection, filtering, sorting, and pagination from a multi-campaign Snapshot (Bench #65).
func BenchmarkConsoleTAXII2Objects(b *testing.B) {
	snap := seedBenchAttackGraphSnapshot(b)
	opts := TAXII2ObjectsOptions{
		Limit: DefaultTAXII2Limit,
		Types: []string{"indicator", "observed-data", "relationship"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink TAXII2ObjectsResult
	for i := 0; i < b.N; i++ {
		sink = BuildTAXII2ObjectsFromSnapshot(snap, opts)
	}
	_ = sink
}

// BenchmarkConsoleTimeline benchmarks pure-CPU kill-chain and HoneyToken lineage
// timeline projection from a multi-campaign, multi-worker Snapshot (Bench #67).
func BenchmarkConsoleTimeline(b *testing.B) {
	snap := seedBenchAttackGraphSnapshot(b)
	opts := TimelineOptions{
		Limit: DefaultTimelineLimit,
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink TimelineReport
	for i := 0; i < b.N; i++ {
		sink = BuildTimelineFromSnapshot(snap, opts)
	}
	_ = sink
}
