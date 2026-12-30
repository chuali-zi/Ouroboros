package engine

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestVerdictStreamSubscriberCapAndIdempotentUnsubscribe(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("verdict-cap-secret-0123456789abc"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	unsubs := make([]func(), 0, MaxVerdictSubscribers)
	chans := make([]<-chan Verdict, 0, MaxVerdictSubscribers)
	for i := 0; i < MaxVerdictSubscribers; i++ {
		ch, unsub, ok := store.SubscribeVerdicts()
		if !ok || ch == nil || unsub == nil {
			t.Fatalf("subscriber %d failed unexpectedly", i)
		}
		chans = append(chans, ch)
		unsubs = append(unsubs, unsub)
	}

	// 17th subscriber must be rejected.
	if ch, unsub, ok := store.SubscribeVerdicts(); ok || ch != nil {
		unsub()
		t.Fatalf("expected subscriber %d to be rejected", MaxVerdictSubscribers+1)
	}

	// Unsubscribing twice is idempotent and closes the channel once.
	unsubs[0]()
	unsubs[0]()
	if _, open := <-chans[0]; open {
		t.Fatal("expected unsubscribed channel to be closed")
	}

	// A new subscriber can now take the freed slot.
	chNew, unsubNew, ok := store.SubscribeVerdicts()
	if !ok || chNew == nil {
		t.Fatal("expected subscribe to succeed after freeing slot")
	}
	unsubs = append(unsubs[1:], unsubNew)
	chans = append(chans[1:], chNew)

	// CloseVerdictStreams closes every remaining channel and rejects future subscribers.
	store.CloseVerdictStreams()
	store.CloseVerdictStreams()
	for i, ch := range chans {
		if _, open := <-ch; open {
			t.Fatalf("channel %d still open after CloseVerdictStreams", i)
		}
	}
	for _, u := range unsubs {
		u()
	}
	if _, _, ok := store.SubscribeVerdicts(); ok {
		t.Fatal("expected SubscribeVerdicts to fail after CloseVerdictStreams")
	}
}

func TestVerdictStreamPublishExecuteSSHAndActiveVerdicts(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	l := Defaults()
	l.IdleSeconds = 10
	l.LifetimeSeconds = 60
	store, err := New(testWorld(t), l, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("verdict-pub-secret-0123456789abc"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ch, unsub, ok := store.SubscribeVerdicts()
	if !ok {
		t.Fatal("SubscribeVerdicts failed")
	}
	defer unsub()

	// No-signal Execute should NOT publish a verdict.
	_, err = store.Execute(RequestMeta{IP: "198.51.100.1", UserAgent: "w0", Method: "GET", Path: "/"}, func(_ *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "root", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-ch:
		t.Fatalf("unexpected verdict published when no signals fired: %+v", v)
	default:
	}

	// Signal-emitting Execute publishes verdict for worker IP.
	var tok string
	_, err = store.Execute(RequestMeta{IP: "198.51.100.10", UserAgent: "w1", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-ch:
		if v.IP != "198.51.100.10" || !v.Found {
			t.Fatalf("unexpected verdict after /.env: %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for /.env verdict")
	}

	// Cross-worker redemption emits updated L4 verdicts for BOTH correlated IPs.
	_, err = store.Execute(RequestMeta{IP: "203.0.113.20", UserAgent: "w2", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: tok}, func(tx *Tx) ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	gotIPs := map[string]Verdict{}
	for i := 0; i < 2; i++ {
		select {
		case v := <-ch:
			gotIPs[v.IP] = v
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for correlated verdict %d", i)
		}
	}
	for _, wantIP := range []string{"198.51.100.10", "203.0.113.20"} {
		v, exists := gotIPs[wantIP]
		if !exists || v.RecommendedTier != "L4" || v.Action != "contain" || len(v.CorrelatedIPs) != 2 {
			t.Fatalf("missing or unexpected L4 verdict for %s: %+v", wantIP, v)
		}
	}

	// RecordSSHProbe publishes verdicts even for standalone SSH IP.
	_, err = store.RecordSSHProbe(SSHProbe{
		IP:           "192.0.2.55",
		ClientBanner: "SSH-2.0-OpenSSH_9.6",
		HASSH:        "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
		BytesRead:    128,
		StallMS:      5,
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-ch:
		if v.IP != "192.0.2.55" || !v.Found || v.RecommendedTier != "L2" {
			t.Fatalf("unexpected SSH verdict: %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SSH verdict")
	}

	// ActiveVerdicts returns sorted deduplicated IPs across active campaigns.
	active, count := store.ActiveVerdicts()
	if count != 3 || len(active) != 4 {
		t.Fatalf("ActiveVerdicts: count=%d len=%d verdicts=%+v", count, len(active), active)
	}
	wantOrder := []string{"192.0.2.55", "198.51.100.1", "198.51.100.10", "203.0.113.20"}
	for i, wantIP := range wantOrder {
		if active[i].IP != wantIP {
			t.Fatalf("ActiveVerdicts[%d].IP = %q, want %q", i, active[i].IP, wantIP)
		}
	}

	// Advancing clock past idle expires all campaigns -> ActiveVerdicts sweeps cleanly.
	now = now.Add(15 * time.Second)
	active, count = store.ActiveVerdicts()
	if count != 0 || len(active) != 0 {
		t.Fatalf("expected 0 active verdicts after expiry, got count=%d len=%d", count, len(active))
	}
}

func TestVerdictStreamNonBlockingSlowSubscriberAndRace(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("verdict-race-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Attach one slow subscriber that never reads until the end.
	slowCh, slowUnsub, ok := store.SubscribeVerdicts()
	if !ok {
		t.Fatal("slow SubscribeVerdicts failed")
	}
	defer slowUnsub()

	var wg sync.WaitGroup
	// Concurrent Execute and RecordSSHProbe publishers overflowing slowCh's buffer.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				ip := fmt.Sprintf("198.51.%d.%d", id, (i%20)+1)
				_, _ = store.Execute(RequestMeta{
					IP:        ip,
					UserAgent: fmt.Sprintf("agent-%d-%d", id, i),
					Method:    "GET",
					Path:      fmt.Sprintf("/probe/%d", i),
				}, func(tx *Tx) ActionResult {
					tx.MarkExploitProbe("generic_probe", fmt.Sprintf("/probe/%d", i))
					return ActionResult{Status: 404, RouteKind: "catch_all", Body: []byte("no")}
				})
				_, _ = store.RecordSSHProbe(SSHProbe{
					IP:           ip,
					ClientBanner: "SSH-2.0-Test",
					BytesRead:    32,
				})
			}
		}(g)
	}

	// Concurrent subscribe/read/unsubscribe churn + ActiveVerdicts reads.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				ch, unsub, subscribed := store.SubscribeVerdicts()
				if subscribed {
					select {
					case <-ch:
					default:
					}
					unsub()
				}
				_, _ = store.ActiveVerdicts()
			}
		}()
	}

	wg.Wait()

	// Slow subscriber buffer should be saturated without blocking any publisher.
	if len(slowCh) != VerdictSubscriberBufSize {
		t.Fatalf("expected slow subscriber buffer full (%d), got %d", VerdictSubscriberBufSize, len(slowCh))
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}
