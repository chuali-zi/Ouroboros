package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func testWorld(t testing.TB) *scene.World {
	t.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestLimitsValidation(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatalf("Defaults invalid: %v", err)
	}
	cases := []func(*Limits){
		func(l *Limits) { l.Campaigns = 0 },
		func(l *Limits) { l.Campaigns = 4097 },
		func(l *Limits) { l.MaxDepth = 3 },
		func(l *Limits) { l.MaxDepth = 1025 },
		func(l *Limits) { l.Events = 32 },
		func(l *Limits) { l.Events = 16385 },
		func(l *Limits) { l.IdleSeconds = 0 },
		func(l *Limits) { l.LifetimeSeconds = l.IdleSeconds - 1 },
		func(l *Limits) { l.DelayMin = -1 },
		func(l *Limits) { l.DelayMin = 11 * time.Second },
		func(l *Limits) { l.DelayMin = 2 * time.Second; l.DelayMax = time.Second },
		func(l *Limits) { l.DelayMax = 16 * time.Second },
	}
	for i, mutate := range cases {
		l := Defaults()
		mutate(&l)
		if err := l.Validate(); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, l)
		}
	}
}

func TestCrossWorkerCorrelationAndReadbackConsistency(t *testing.T) {
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("test-secret-0123456789abcdef0123"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Worker A hits /.env and receives a campaign-bound HoneyToken.
	var envTok string
	outA, err := store.Execute(RequestMeta{
		IP:        "198.51.100.14",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		envTok = tok
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Refreshing /.env reuses the exact same token idempotently.
	var envTok2 string
	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.14",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tok, _, isNew := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		if isNew {
			t.Error("expected idempotent lure token reuse")
		}
		envTok2 = tok
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil || envTok2 != envTok {
		t.Fatalf("lure token not idempotent: %q vs %q (err=%v)", envTok, envTok2, err)
	}

	// Worker B (completely different IP & UA, zero cookies) redeems Worker A's token and rotates a secret.
	now = now.Add(5 * time.Second)
	var rotatedTok string
	var secretID string
	outB, err := store.Execute(RequestMeta{
		IP:             "203.0.113.77",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/secrets/rotate",
		PresentedToken: envTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Fatal("expected authenticated tx")
		}
		secretID = tx.Shard(1).Secret.ID
		mut, tok, _ := tx.RotateSecret(secretID)
		rotatedTok = tok
		if mut.Revision != 2 || mut.Status != "rotated" {
			t.Fatalf("unexpected rotation mutation: %+v", mut)
		}
		return ActionResult{Status: 200, RouteKind: "secret_rotate", ResourceID: secretID, Body: []byte("rotated")}
	})
	if err != nil {
		t.Fatal(err)
	}
	if outB.CampaignID != outA.CampaignID {
		t.Fatalf("cross-worker binding failed: A=%s B=%s", outA.CampaignID, outB.CampaignID)
	}
	if outB.WorkerID == outA.WorkerID {
		t.Fatal("expected distinct worker IDs")
	}

	// Worker A reads back the secret mutated by Worker B.
	now = now.Add(3 * time.Second)
	_, err = store.Execute(RequestMeta{
		IP:             "198.51.100.14",
		UserAgent:      "curl/8.7.1",
		Method:         "GET",
		Path:           "/api/v1/secrets/" + secretID,
		PresentedToken: envTok,
	}, func(tx *Tx) ActionResult {
		mut, ok := tx.GetSecretState(secretID)
		if !ok || mut.Revision != 2 || mut.Value != rotatedTok {
			t.Fatalf("read-back inconsistency: ok=%v mut=%+v wantTok=%q", ok, mut, rotatedTok)
		}
		return ActionResult{Status: 200, RouteKind: "secret_detail", ResourceID: secretID, Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap := store.Snapshot()
	if snap.Total.Campaigns != 1 || snap.Total.Workers != 2 || snap.Total.Correlations != 1 {
		t.Fatalf("unexpected totals: %+v", snap.Total)
	}
	if len(snap.Active) != 1 || snap.Active[0].WorkerCount != 2 || snap.Active[0].Correlations != 1 {
		t.Fatalf("unexpected campaign summary: %+v", snap.Active)
	}
}

func TestBoundedMutationLRUAndCyclicRollover(t *testing.T) {
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	l := Defaults()
	l.MaxDepth = 4
	store, err := New(testWorld(t), l, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("rollover-secret-0123456789abcdef"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Perform 260 rotations (> MaxMutationsPerCampaign=256 and > 60 rollovers of max_depth=4).
	for i := 0; i < 260; i++ {
		now = now.Add(time.Second)
		id := "sec-test-" + string(rune('a'+i%26)) + "-" + time.Duration(i).String()
		_, err := store.Execute(RequestMeta{
			IP:        "198.51.100.50",
			UserAgent: "agent/1.0",
			Method:    "POST",
			Path:      "/api/v1/secrets/rotate",
		}, func(tx *Tx) ActionResult {
			tx.RotateSecret(id)
			return ActionResult{Status: 200, RouteKind: "secret_rotate", ResourceID: id, Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}

	// Verify LRU cap of 256: oldest key evicted, newest key retained.
	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.50",
		UserAgent: "agent/1.0",
		Method:    "GET",
		Path:      "/api/v1/secrets/check",
	}, func(tx *Tx) ActionResult {
		if len(tx.camp.mutations.items) != MaxMutationsPerCampaign {
			t.Fatalf("mutations len=%d, want %d", len(tx.camp.mutations.items), MaxMutationsPerCampaign)
		}
		if _, ok := tx.GetSecretState("sec-test-a-0s"); ok {
			t.Fatal("expected oldest mutation to be evicted")
		}
		if _, ok := tx.GetSecretState("sec-test-" + string(rune('a'+259%26)) + "-" + time.Duration(259).String()); !ok {
			t.Fatal("expected newest mutation to be retained")
		}
		return ActionResult{Status: 200, RouteKind: "secret_detail", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap := store.Snapshot()
	if snap.Active[0].Depth != 260 || snap.Active[0].Cycles != 65 {
		t.Fatalf("unexpected depth/cycles: depth=%d cycles=%d", snap.Active[0].Depth, snap.Active[0].Cycles)
	}
	if snap.Total.Cycles != 65 || snap.Total.DeepLoops == 0 {
		t.Fatalf("unexpected rollover totals: %+v", snap.Total)
	}
}

func TestCampaignCapacityLRUEvictionAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	l := Defaults()
	l.Campaigns = 2
	l.IdleSeconds = 10
	l.LifetimeSeconds = 30
	store, err := New(testWorld(t), l, Options{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	hit := func(ip string) {
		_, err := store.Execute(RequestMeta{IP: ip, UserAgent: "u", Method: "GET", Path: "/"}, func(tx *Tx) ActionResult {
			return ActionResult{Status: 200, RouteKind: "recon_root", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	hit("198.51.100.1")
	now = now.Add(time.Second)
	hit("198.51.100.2")
	now = now.Add(time.Second)
	// Exceeds capacity 2 -> evicts oldest idle (.1).
	hit("198.51.100.3")
	snap := store.Snapshot()
	if len(snap.Active) != 2 || snap.Total.Evicted != 1 {
		t.Fatalf("expected 2 active and 1 evicted, got active=%d evicted=%d", len(snap.Active), snap.Total.Evicted)
	}
	// Advance past idle timeout -> Sweep expires both.
	now = now.Add(15 * time.Second)
	store.Sweep()
	snap = store.Snapshot()
	if len(snap.Active) != 0 || snap.Total.Expired != 2 {
		t.Fatalf("expected 0 active and 2 expired, got active=%d expired=%d", len(snap.Active), snap.Total.Expired)
	}
}

func TestLogAndWebhookSinksAsyncAndNonBlocking(t *testing.T) {
	var received atomic.Int64
	var lastEventHeader, lastSeverityHeader, lastUA atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastEventHeader.Store(r.Header.Get("X-Ouroboros-Event"))
		lastSeverityHeader.Store(r.Header.Get("X-Ouroboros-Severity"))
		lastUA.Store(r.Header.Get("User-Agent"))
		body, _ := io.ReadAll(r.Body)
		var sig Signal
		if err := json.Unmarshal(body, &sig); err == nil && sig.Rule != "" {
			received.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		LogWriter:  &logBuf,
		LogTarget:  "buffer",
		WebhookURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.9",
		UserAgent: "scanner/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Flush sinks cleanly on Close().
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if received.Load() != 2 {
		t.Fatalf("expected 2 webhook signals, got %d", received.Load())
	}
	if lastUA.Load() != "Ouroboros-Alert/1.0" || lastEventHeader.Load() == "" || lastSeverityHeader.Load() == "" {
		t.Fatalf("unexpected webhook headers: ua=%v event=%v sev=%v", lastUA.Load(), lastEventHeader.Load(), lastSeverityHeader.Load())
	}
	snap := store.Snapshot()
	if snap.Total.WebhookSent != 2 || snap.Total.WebhookErrors != 0 || snap.Total.LogWritten != 3 {
		t.Fatalf("unexpected sink totals: sent=%d errs=%d logWritten=%d", snap.Total.WebhookSent, snap.Total.WebhookErrors, snap.Total.LogWritten)
	}

	// Verify JSONL format: 1 event line + 2 signal lines.
	sc := bufio.NewScanner(&logBuf)
	var events, sigs int
	for sc.Scan() {
		var row map[string]any
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatalf("invalid JSONL line: %v", err)
		}
		switch row["record_type"] {
		case "event":
			events++
		case "signal":
			sigs++
		default:
			t.Fatalf("unexpected record_type: %v", row["record_type"])
		}
	}
	if events != 1 || sigs != 2 {
		t.Fatalf("expected 1 event and 2 signal JSONL lines, got events=%d sigs=%d", events, sigs)
	}
}

func TestWebhookDropOnFullDoesNotBlock(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(block)
		srv.Close()
	}()

	store, err := New(testWorld(t), Defaults(), Options{
		WebhookURL:    srv.URL,
		WebhookClient: &http.Client{Timeout: 500 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Burst > webhookQueueCap (256) distinct signals rapidly; Execute must return immediately without blocking.
	start := time.Now()
	for i := 0; i < 320; i++ {
		_, err := store.Execute(RequestMeta{
			IP:        "198.51.100.77",
			UserAgent: "burst",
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
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Execute blocked during webhook saturation: %v", elapsed)
	}
	snap := store.Snapshot()
	if snap.Total.WebhookDropped == 0 {
		t.Fatal("expected webhook_dropped > 0 when queue saturated")
	}
	_ = store.Close()
}

func TestConcurrentRaceStress(t *testing.T) {
	l := Defaults()
	l.DelayMin = time.Millisecond
	l.DelayMax = 5 * time.Millisecond
	store, err := New(testWorld(t), l, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := "198.51.100." + string(rune('1'+id))
			for i := 0; i < 30; i++ {
				if d := store.TarpitDelay(); d < l.DelayMin || d > l.DelayMax {
					t.Errorf("tarpit delay out of bounds: %v", d)
				}
				_, _ = store.Execute(RequestMeta{
					IP:        ip,
					UserAgent: "race-worker",
					Method:    "POST",
					Path:      "/api/v1/auth/exchange",
				}, func(tx *Tx) ActionResult {
					tx.AdvanceDepth("auth_exchange", tx.Shard(tx.Depth()+1).Service.ID)
					tx.MintToken(scene.ChannelExchange, tx.Depth())
					return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
				})
				if i%5 == 0 {
					_, tag, changed := store.SnapshotSince("")
					if !changed || !strings.HasPrefix(tag, "snap-v2-") {
						t.Errorf("unexpected snapshot revision: %q changed=%v", tag, changed)
					}
					_ = store.SignalsAfter(0)
					store.Sweep()
				}
			}
		}(g)
	}
	wg.Wait()
}

type blockingWriter struct {
	unblock chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	<-b.unblock
	return len(p), nil
}

func TestLogSinkDropOnFullDoesNotBlock(t *testing.T) {
	bw := &blockingWriter{unblock: make(chan struct{})}
	store, err := New(testWorld(t), Defaults(), Options{
		LogWriter: bw,
		LogTarget: "blocked",
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < logQueueCap+80; i++ {
		_, err := store.Execute(RequestMeta{
			IP:        "198.51.100.33",
			UserAgent: "log-burst",
			Method:    "GET",
			Path:      "/robots.txt",
		}, func(tx *Tx) ActionResult {
			return ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Execute blocked during log saturation: %v", elapsed)
	}
	snap := store.Snapshot()
	if snap.Total.LogDropped == 0 {
		t.Fatal("expected log_dropped > 0 when log queue saturated")
	}
	close(bw.unblock)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

