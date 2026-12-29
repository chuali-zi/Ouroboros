package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestAllSevenSignalsAndCursorSemantics(t *testing.T) {
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("signals-secret-0123456789abcdef0"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. recon_lure_hit + honeytoken_issued
	var tok string
	_, _ = store.Execute(RequestMeta{IP: "198.51.100.1", UserAgent: "w1", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})

	// 2. honeytoken_redeemed + multi_worker_correlation + stateful_chain_pivot (depth 1..4 -> deep_loop_engaged)
	for step := 1; step <= 4; step++ {
		now = now.Add(2 * time.Second)
		_, _ = store.Execute(RequestMeta{
			IP:             "203.0.113.2",
			UserAgent:      "w2",
			Method:         "POST",
			Path:           "/api/v1/auth/exchange",
			PresentedToken: tok,
		}, func(tx *Tx) ActionResult {
			d, _ := tx.AdvanceDepth("auth_exchange", tx.Shard(tx.Depth()+1).Service.ID)
			tok, _ = tx.MintToken(scene.ChannelExchange, d)
			return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
		})
	}

	// 3. exploit_probe_captured (forged token & catch-all probe)
	now = now.Add(2 * time.Second)
	_, _ = store.Execute(RequestMeta{
		IP:             "192.0.2.9",
		UserAgent:      "scanner",
		Method:         "GET",
		Path:           "/wp-admin",
		PresentedToken: "hlk_forged_invalid_token_000000000000",
	}, func(tx *Tx) ActionResult {
		tx.MarkExploitProbe("cms_probe", "/wp-admin")
		return ActionResult{Status: 404, RouteKind: "catch_all", Body: []byte("not found")}
	})

	feed := store.SignalsAfter(0)
	if feed.Capacity != SignalLimit || feed.Reset || feed.Missing != 0 {
		t.Fatalf("unexpected feed metadata: %+v", feed)
	}
	seenRules := map[string]string{}
	for _, sig := range feed.Items {
		seenRules[sig.Rule] = sig.Severity
	}
	want := map[string]string{
		SignalReconLureHit:         SeverityLow,
		SignalHoneyTokenIssued:     SeverityLow,
		SignalHoneyTokenRedeemed:   SeverityMedium,
		SignalMultiWorkerCorrelate: SeverityCritical,
		SignalStatefulChainPivot:   SeverityHigh,
		SignalDeepLoopEngaged:      SeverityCritical,
		SignalExploitProbeCaptured: SeverityMedium,
	}
	for rule, sev := range want {
		if got, ok := seenRules[rule]; !ok || got != sev {
			t.Errorf("signal %s: got (%v, %q), want (true, %q)", rule, ok, got, sev)
		}
	}

	// Cursor beyond latest triggers Reset=true.
	resetFeed := store.SignalsAfter(feed.Latest + 5)
	if !resetFeed.Reset || len(resetFeed.Items) != len(feed.Items) {
		t.Fatalf("expected reset feed on future cursor, got %+v", resetFeed)
	}
	// Cursor at latest returns empty suffix.
	emptyFeed := store.SignalsAfter(feed.Latest)
	if emptyFeed.Reset || len(emptyFeed.Items) != 0 || emptyFeed.Latest != feed.Latest {
		t.Fatalf("expected empty suffix at latest cursor, got %+v", emptyFeed)
	}
}

func TestSignalRingOverflowMissingCount(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Emit > SignalLimit (512) unique honeytoken_issued signals across campaigns.
	for i := 0; i < SignalLimit+25; i++ {
		_, err := store.Execute(RequestMeta{
			IP:        fmt.Sprintf("198.51.%d.%d", i/250, i%250+1),
			UserAgent: "overflow",
			Method:    "POST",
			Path:      "/api/v1/auth/login",
		}, func(tx *Tx) ActionResult {
			tx.MintToken(scene.ChannelLogin, 0)
			return ActionResult{Status: 200, RouteKind: "auth_login", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	feed := store.SignalsAfter(0)
	if len(feed.Items) != SignalLimit || feed.Missing != 25 || feed.Latest != SignalLimit+25 {
		t.Fatalf("unexpected ring overflow: len=%d missing=%d latest=%d", len(feed.Items), feed.Missing, feed.Latest)
	}
	if feed.Items[0].Seq != 26 || feed.Items[len(feed.Items)-1].Seq != SignalLimit+25 {
		t.Fatalf("unexpected sequence bounds: first=%d last=%d", feed.Items[0].Seq, feed.Items[len(feed.Items)-1].Seq)
	}
}
