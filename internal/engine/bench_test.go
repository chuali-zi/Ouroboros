package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func newBenchStore(b *testing.B) *Store {
	b.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		b.Fatal(err)
	}
	l := Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	store, err := New(w, l, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("bench-engine-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })
	return store
}

func seedBenchStore(b *testing.B, store *Store, campaigns int) string {
	b.Helper()
	var targetIP string
	body := []byte("BOOTSTRAP_TOKEN=synthetic-payload")
	for i := 0; i < campaigns; i++ {
		ipA := fmt.Sprintf("198.51.100.%d", 10+i)
		ipB := fmt.Sprintf("203.0.113.%d", 10+i)
		if i == 0 {
			targetIP = ipB
		}
		var rawTok string
		if _, err := store.Execute(RequestMeta{
			IP:        ipA,
			UserAgent: "bench-worker-a/1.0",
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			rawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: body}
		}); err != nil {
			b.Fatal(err)
		}
		if _, err := store.Execute(RequestMeta{
			IP:             ipB,
			UserAgent:      "bench-worker-b/1.0",
			Method:         "POST",
			Path:           "/api/v1/auth/exchange",
			PresentedToken: rawTok,
		}, func(tx *Tx) ActionResult {
			tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
			return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: body}
		}); err != nil {
			b.Fatal(err)
		}
	}
	return targetIP
}

func BenchmarkStoreExecute(b *testing.B) {
	store := newBenchStore(b)
	ips := make([]string, 16)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", 10+i)
	}
	body := []byte("BOOTSTRAP_TOKEN=bench")

	b.ReportAllocs()
	b.ResetTimer()
	var sink Outcome
	for i := 0; i < b.N; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        ips[i&15],
			UserAgent: "bench-agent/1.0",
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: body}
		})
		if err != nil {
			b.Fatal(err)
		}
		sink = out
	}
	_ = sink
}

func BenchmarkStoreSnapshot(b *testing.B) {
	store := newBenchStore(b)
	seedBenchStore(b, store, 16)

	b.ReportAllocs()
	b.ResetTimer()
	var sink Snapshot
	for i := 0; i < b.N; i++ {
		sink = store.Snapshot()
	}
	_ = sink
}

func BenchmarkStoreVerdictForIP(b *testing.B) {
	store := newBenchStore(b)
	targetIP := seedBenchStore(b, store, 16)

	b.ReportAllocs()
	b.ResetTimer()
	var sink Verdict
	for i := 0; i < b.N; i++ {
		sink = store.VerdictForIP(targetIP)
	}
	_ = sink
}

func BenchmarkStoreMetricsSnapshot(b *testing.B) {
	store := newBenchStore(b)
	seedBenchStore(b, store, 16)
	_, unsub, ok := store.SubscribeVerdicts()
	if !ok {
		b.Fatal("SubscribeVerdicts failed")
	}
	defer unsub()

	b.ReportAllocs()
	b.ResetTimer()
	var sink MetricsSnapshot
	for i := 0; i < b.N; i++ {
		sink = store.MetricsSnapshot()
	}
	_ = sink
}

func BenchmarkEngineClassifyAgentProfiles(b *testing.B) {
	store := newBenchStore(b)
	seedBenchStore(b, store, 16)
	snap := store.Snapshot()

	b.ReportAllocs()
	b.ResetTimer()
	var sink AgentProfileReport
	for i := 0; i < b.N; i++ {
		sink = ClassifyAgentProfiles(snap, "")
	}
	_ = sink
}
