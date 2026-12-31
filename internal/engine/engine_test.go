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

func TestOCSFLogFormatAndSignedWebhookV2(t *testing.T) {
	if err := ValidateLogFormat("invalid"); err == nil {
		t.Fatal("expected ValidateLogFormat to reject invalid format")
	}
	if _, err := New(testWorld(t), Defaults(), Options{LogFormat: "xml"}); err == nil {
		t.Fatal("expected New to reject invalid LogFormat")
	}

	const secret = "whsec_test_signing_secret_012345"
	var gotPayloads []WebhookPayload
	var gotSigOK atomic.Int64
	var gotHeadersOK atomic.Int64
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sigHdr := r.Header.Get("X-Ouroboros-Signature-256")
		if VerifyWebhookSignature(secret, body, sigHdr) && !VerifyWebhookSignature("wrong-secret", body, sigHdr) {
			gotSigOK.Add(1)
		}
		if r.Header.Get("X-Ouroboros-Confidence-Tier") != "" &&
			r.Header.Get("X-Ouroboros-Delivery-Id") != "" &&
			r.Header.Get("X-Ouroboros-Timestamp") != "" {
			gotHeadersOK.Add(1)
		}
		var wp WebhookPayload
		if err := json.Unmarshal(body, &wp); err == nil {
			mu.Lock()
			gotPayloads = append(gotPayloads, wp)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("ocsf-wh-secret-0123456789abcdef0"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogTarget:        "ocsf-buf",
		LogFormat:        LogFormatOCSF,
		WebhookURL:       srv.URL,
		WebhookSecret:    secret,
	})
	if err != nil {
		t.Fatal(err)
	}

	var jwtTok string
	out1, err := store.Execute(RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "worker-a",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		if tx.Step() != 1 {
			t.Errorf("step=%d, want 1", tx.Step())
		}
		tx.MarkReconLure("/.env")
		raw, _, _ := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		jwtTok = tx.FormatToken(scene.TokenFormatJWT, raw, "svc-a")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil || out1.Depth != 0 {
		t.Fatalf("exec1: err=%v depth=%d", err, out1.Depth)
	}

	// Worker B redeems JWT token -> cross-worker correlation (L4) + pivot (L3).
	out2, err := store.Execute(RequestMeta{
		IP:             "203.0.113.20",
		UserAgent:      "worker-b",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: jwtTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() || tx.Step() != 2 {
			t.Errorf("auth=%v step=%d", tx.Authenticated(), tx.Step())
		}
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})
	if err != nil || out2.Depth != 1 || out2.CampaignID != out1.CampaignID {
		t.Fatalf("exec2: err=%v depth=%d cid=%s vs %s", err, out2.Depth, out2.CampaignID, out1.CampaignID)
	}

	snap := store.Snapshot()
	if snap.Sinks.LogFormat != LogFormatOCSF || !snap.Sinks.WebhookSigned {
		t.Fatalf("unexpected sink status: %+v", snap.Sinks)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Check webhook v2 payloads & signatures.
	mu.Lock()
	nPayloads := len(gotPayloads)
	payloadsCopy := append([]WebhookPayload(nil), gotPayloads...)
	mu.Unlock()
	if nPayloads < 4 || gotSigOK.Load() != int64(nPayloads) || gotHeadersOK.Load() != int64(nPayloads) {
		t.Fatalf("webhook v2 check failed: n=%d sigOK=%d hdrOK=%d", nPayloads, gotSigOK.Load(), gotHeadersOK.Load())
	}
	sawL4 := false
	for _, wp := range payloadsCopy {
		if wp.SchemaVersion != WebhookSchemaV2 || !strings.HasPrefix(wp.DeliveryID, "del-") {
			t.Errorf("unexpected webhook envelope: %+v", wp)
		}
		if wp.Rule == SignalMultiWorkerCorrelate {
			sawL4 = true
			if wp.ConfidenceTier != "L4" || wp.WorkerCount != 2 || len(wp.CorrelatedIPs) != 2 {
				t.Errorf("unexpected L4 webhook payload: %+v", wp)
			}
		}
	}
	if !sawL4 {
		t.Fatal("missing multi_worker_correlation webhook payload")
	}

	// Check OCSF JSONL lines.
	sc := bufio.NewScanner(&logBuf)
	var ocsfEvents, ocsfSignals int
	for sc.Scan() {
		var f OCSFFinding
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			t.Fatalf("invalid OCSF JSON: %v", err)
		}
		if f.ClassUID != 2004 || f.CategoryUID != 2 || f.TypeUID != 200401 || f.ActivityID != 1 {
			t.Fatalf("bad OCSF identifiers: %+v", f)
		}
		if f.SrcEndpoint.IP == "" || f.Time <= 0 {
			t.Fatalf("missing OCSF endpoint/time: %+v", f)
		}
		switch f.Unmapped["record_type"] {
		case "event":
			ocsfEvents++
			if f.SeverityID != 1 || f.Unmapped["path"] == "" {
				t.Errorf("bad OCSF event finding: %+v", f)
			}
		case "signal":
			ocsfSignals++
			if f.SeverityID < 2 || f.SeverityID > 5 {
				t.Errorf("bad OCSF signal severity_id: %+v", f)
			}
		default:
			t.Fatalf("unexpected OCSF record_type: %v", f.Unmapped["record_type"])
		}
	}
	if ocsfEvents != 2 || ocsfSignals < 4 {
		t.Fatalf("unexpected OCSF counts: events=%d signals=%d", ocsfEvents, ocsfSignals)
	}
}

func TestVerdictForIPAndVerifyToken(t *testing.T) {
	now := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	l := Defaults()
	l.IdleSeconds = 30
	store, err := New(testWorld(t), l, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("verdict-secret-0123456789abcdef0"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Unknown IP -> observe / L1 / Found=false.
	vNone := store.VerdictForIP("198.51.100.250")
	if vNone.Found || vNone.Action != "observe" || vNone.RecommendedTier != "L1" || vNone.MaxSeverity != "none" {
		t.Fatalf("unexpected unknown IP verdict: %+v", vNone)
	}

	// Worker A recon -> L1/observe.
	var rawTok, apiKeyTok string
	_, _ = store.Execute(RequestMeta{IP: "198.51.100.1", UserAgent: "wA", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		rawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		apiKeyTok = tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "svc")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})

	v1 := store.VerdictForIP("198.51.100.1")
	if !v1.Found || v1.RecommendedTier != "L1" || v1.Action != "observe" || v1.CampaignState != "active" {
		t.Fatalf("unexpected L1 verdict: %+v", v1)
	}

	// VerifyToken before redemption.
	tv1 := store.VerifyToken(apiKeyTok)
	if !tv1.Valid || tv1.Format != scene.TokenFormatAPIKey || tv1.Channel != "env" || tv1.Redeemed || tv1.CampaignState != "active" {
		t.Fatalf("unexpected pre-redemption VerifyToken: %+v", tv1)
	}
	if bad := store.VerifyToken("hlk_invalid"); bad.Valid {
		t.Fatalf("accepted invalid token: %+v", bad)
	}

	// Worker B redeems -> L4/contain with both IPs correlated.
	now = now.Add(5 * time.Second)
	_, _ = store.Execute(RequestMeta{IP: "203.0.113.2", UserAgent: "wB", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: apiKeyTok}, func(tx *Tx) ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})

	v4 := store.VerdictForIP("203.0.113.2")
	if !v4.Found || v4.RecommendedTier != "L4" || v4.Action != "contain" || v4.WorkerCount != 2 || len(v4.CorrelatedIPs) != 2 {
		t.Fatalf("unexpected L4 verdict: %+v", v4)
	}

	tv2 := store.VerifyToken(rawTok)
	if !tv2.Valid || tv2.Format != scene.TokenFormatBearer || !tv2.Redeemed || tv2.RedeemedCount != 1 {
		t.Fatalf("unexpected post-redemption VerifyToken: %+v", tv2)
	}

	// Expire campaign -> verdict still resolves from recent history as "expired".
	now = now.Add(60 * time.Second)
	vExp := store.VerdictForIP("198.51.100.1")
	if !vExp.Found || vExp.CampaignState != "expired" {
		t.Fatalf("expected expired campaign verdict, got %+v", vExp)
	}
}

func TestTwoStageTarpitDelayBounds(t *testing.T) {
	l := Defaults()
	l.DelayMin = 100 * time.Millisecond
	l.DelayMax = 500 * time.Millisecond
	store, err := New(testWorld(t), l, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	q1Max := l.DelayMin + (l.DelayMax-l.DelayMin)/4
	var sumStage1, sumStage2 time.Duration
	const n = 200
	for i := 0; i < n; i++ {
		d1 := store.TarpitDelayForDepth(1)
		if d1 < l.DelayMin || d1 > q1Max {
			t.Fatalf("stage 1 delay %v outside [%v, %v]", d1, l.DelayMin, q1Max)
		}
		sumStage1 += d1

		d2 := store.TarpitDelayForDepth(4)
		if d2 < l.DelayMin || d2 > l.DelayMax {
			t.Fatalf("stage 2 delay %v outside [%v, %v]", d2, l.DelayMin, l.DelayMax)
		}
		sumStage2 += d2
	}
	if sumStage2 <= sumStage1 {
		t.Fatalf("expected stage 2 mean (%v) > stage 1 mean (%v)", sumStage2/n, sumStage1/n)
	}
}

func TestOnEventHookCoverageIsolationLockFreeAndConcurrency(t *testing.T) {
	if OCSFProductVersion != "v7.0.0" {
		t.Fatalf("OCSFProductVersion=%q, want v7.0.0", OCSFProductVersion)
	}

	var (
		mu              sync.Mutex
		seenRouteKinds  = make(map[string]int)
		seenEventCount  atomic.Int64
		seenSignalCount atomic.Int64
		logBuf          bytes.Buffer
		store           *Store
	)

	var err error
	store, err = New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("onevent-hook-secret-0123456789ab"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogFormat:        LogFormatOCSF,
		OnEvent: func(ev Event, signals []Signal) {
			seenEventCount.Add(1)
			seenSignalCount.Add(int64(len(signals)))

			// Verify lock-free invocation: calling Store locking read APIs from inside
			// OnEvent must never deadlock on Campaign.serial or Store.mu.
			if store != nil {
				snap := store.Snapshot()
				ms := store.MetricsSnapshot()
				_ = store.VerdictForIP(ev.IP)
				if snap.Total.Requests == 0 || ms.Total.Requests == 0 {
					t.Errorf("expected non-zero requests in re-entrant snapshot/metrics inside OnEvent")
				}
			}

			mu.Lock()
			seenRouteKinds[ev.RouteKind]++
			mu.Unlock()

			// Mutate every slice handed to OnEvent to prove deep-copy isolation against
			// Store internal ring buffers and async log/webhook sinks under -race.
			for i := range ev.Signals {
				ev.Signals[i] = "CORRUPTED_EVENT_SIGNAL"
			}
			for i := range signals {
				signals[i].Rule = "CORRUPTED_SIGNAL_RULE"
				for j := range signals[i].Evidence {
					signals[i].Evidence[j].Action = "CORRUPTED_EVIDENCE_ACTION"
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. HTTP decoy interaction (issues honeytoken + recon lure signal).
	var envTok string
	_, err = store.Execute(RequestMeta{
		IP:        "198.51.100.41",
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
		t.Fatalf("HTTP Execute failed: %v", err)
	}
	if envTok == "" {
		t.Fatal("expected non-empty honeytoken from HTTP Execute")
	}

	// 2. SSH wire decoy probe.
	if _, err := store.RecordSSHProbe(SSHProbe{
		IP:           "198.51.100.42",
		ClientBanner: "SSH-2.0-OpenSSH_9.6",
		HASSH:        "0123456789abcdef0123456789abcdef",
		BytesRead:    128,
		StallMS:      50,
	}); err != nil {
		t.Fatalf("RecordSSHProbe failed: %v", err)
	}

	// 3. Decoupled wire decoy probes (Redis + MQTT via recordDataProbe).
	if _, err := store.RecordRedisProbe(RedisProbe{
		IP:            "198.51.100.43",
		ClientName:    "redis-cli",
		AuthAttempted: true,
		Commands:      []string{"AUTH", "CONFIG GET *"},
		CommandCount:  2,
		SensitiveKeys: []string{"app:secret"},
	}); err != nil {
		t.Fatalf("RecordRedisProbe failed: %v", err)
	}
	if _, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:        "198.51.100.44",
		ProtocolName:    "MQTT",
		ProtocolLevel:   4,
		ClientID:        "iot-probe-01",
		AuthAttempted:   true,
		Subscriptions:   []string{"$SYS/#"},
		PublishedTopics: []string{"ot/plc/config"},
		Operations:      []string{"CONNECT", "SUBSCRIBE", "PUBLISH"},
	}); err != nil {
		t.Fatalf("RecordMQTTProbe failed: %v", err)
	}

	// 4. Concurrent HTTP + SSH + wire decoy stress under -race.
	const workers = 8
	const iters = 5
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ip := "203.0.113." + string(rune('1'+id))
				switch (id + i) % 4 {
				case 0:
					_, _ = store.Execute(RequestMeta{
						IP:        ip,
						UserAgent: "agent-race/1.0",
						Method:    "GET",
						Path:      "/.env",
					}, func(tx *Tx) ActionResult {
						tx.MarkReconLure("/.env")
						return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
					})
				case 1:
					_, _ = store.RecordSSHProbe(SSHProbe{
						IP:           ip,
						ClientBanner: "SSH-2.0-RaceTest",
						HASSH:        "fedcba9876543210fedcba9876543210",
						BytesRead:    64,
					})
				case 2:
					_, _ = store.RecordRedisProbe(RedisProbe{
						IP:           ip,
						ClientName:   "redis-race",
						Commands:     []string{"PING", "INFO"},
						CommandCount: 2,
					})
				case 3:
					_, _ = store.RecordMQTTProbe(MQTTProbe{
						RemoteIP:      ip,
						ProtocolName:  "MQTT",
						ProtocolLevel: 4,
						ClientID:      "mqtt-race",
						Operations:    []string{"CONNECT", "DISCONNECT"},
					})
				}
			}
		}(w)
	}
	wg.Wait()

	wantTotal := int64(4 + workers*iters)
	if got := seenEventCount.Load(); got != wantTotal {
		t.Fatalf("OnEvent called %d times, want %d", got, wantTotal)
	}
	if seenSignalCount.Load() == 0 {
		t.Fatal("expected OnEvent to receive non-empty signals across HTTP/SSH/wire decoys")
	}

	mu.Lock()
	for _, rk := range []string{"recon_env", "ssh_decoy", "redis_decoy", "mqtt_decoy"} {
		if seenRouteKinds[rk] == 0 {
			t.Errorf("OnEvent missing route_kind %q (seen=%v)", rk, seenRouteKinds)
		}
	}
	mu.Unlock()

	// Verify Store internal ring buffers were completely isolated from OnEvent mutations.
	snap := store.Snapshot()
	for _, ev := range snap.Events {
		for _, sig := range ev.Signals {
			if sig == "CORRUPTED_EVENT_SIGNAL" {
				t.Fatalf("Store event ring corrupted by OnEvent slice mutation: %+v", ev)
			}
		}
	}
	for _, sig := range snap.Signals.Items {
		if sig.Rule == "CORRUPTED_SIGNAL_RULE" {
			t.Fatalf("Store signal ring corrupted by OnEvent slice mutation: %+v", sig)
		}
		for _, ep := range sig.Evidence {
			if ep.Action == "CORRUPTED_EVIDENCE_ACTION" {
				t.Fatalf("Store signal evidence corrupted by OnEvent slice mutation: %+v", sig)
			}
		}
	}

	// Verify OCSF log sink was also unaffected and emits v7.0.0.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	if strings.Contains(ocsf, "CORRUPTED_") {
		t.Fatalf("OCSF log sink corrupted by OnEvent mutation: %s", ocsf)
	}
	if !strings.Contains(ocsf, `"v7.0.0"`) {
		t.Fatalf("OCSF log output missing v7.0.0: %s", ocsf)
	}
}

func TestOnEventHookPanicIsolation(t *testing.T) {
	var (
		logBuf        bytes.Buffer
		localVerdicts atomic.Int64
		onEventCalls  atomic.Int64
	)
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("onevent-panic-secret-0123456789a"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogFormat:        LogFormatOCSF,
		OnLocalVerdict: func(v Verdict) {
			localVerdicts.Add(1)
		},
		OnEvent: func(ev Event, signals []Signal) {
			onEventCalls.Add(1)
			panic("simulated downstream observer panic")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var tok string
	if _, err := store.Execute(RequestMeta{
		IP:        "198.51.100.88",
		UserAgent: "panic-probe/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	}); err != nil {
		t.Fatalf("Execute failed after OnEvent panic: %v", err)
	}

	// Second worker redeems token -> triggers L4 local verdict even though OnEvent panics.
	if _, err := store.Execute(RequestMeta{
		IP:             "203.0.113.89",
		UserAgent:      "panic-probe/2.0",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: tok,
	}, func(tx *Tx) ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	}); err != nil {
		t.Fatalf("second Execute failed after OnEvent panic: %v", err)
	}

	if _, err := store.RecordRedisProbe(RedisProbe{
		IP:           "198.51.100.90",
		ClientName:   "redis-panic",
		Commands:     []string{"PING"},
		CommandCount: 1,
	}); err != nil {
		t.Fatalf("RecordRedisProbe failed after OnEvent panic: %v", err)
	}

	if got := onEventCalls.Load(); got != 3 {
		t.Fatalf("onEventCalls=%d, want 3", got)
	}
	if localVerdicts.Load() == 0 {
		t.Fatal("expected OnLocalVerdict to still fire after OnEvent panic")
	}
	if snap := store.Snapshot(); snap.Total.Requests != 3 {
		t.Fatalf("snap.Total.Requests=%d, want 3", snap.Total.Requests)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logBuf.String(), `"v7.0.0"`) {
		t.Fatalf("OCSF output missing v7.0.0 after OnEvent panic")
	}
}
