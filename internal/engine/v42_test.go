package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestLogRotationBounded0600SymlinkSafetyAndRace(t *testing.T) {
	dir := t.TempDir()

	// 1. OpenLogWriter rejects symlinks and non-regular files (directories).
	target := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(target, []byte("seed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenLogWriter(linkPath, nil); err == nil {
		t.Fatal("OpenLogWriter accepted symlink")
	}
	if _, _, err := OpenLogWriter(dir, nil); err == nil {
		t.Fatal("OpenLogWriter accepted directory")
	}

	// OpenLogWriter tightens an existing regular file's permissions to 0600.
	lwExisting, lcExisting, err := OpenLogWriter(target, nil)
	if err != nil {
		t.Fatalf("OpenLogWriter existing file: %v", err)
	}
	if lwExisting == nil || lcExisting == nil {
		t.Fatal("expected non-nil writer and closer")
	}
	_ = lcExisting.Close()
	if fi, err := os.Lstat(target); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 on opened file, got err=%v perm=%o", err, fi.Mode().Perm())
	}

	// 2. Options validation rejects invalid rotation bounds & non-file rotation targets.
	var memBuf bytes.Buffer
	for _, badOpts := range []Options{
		{LogMaxBytes: -1},
		{LogMaxBackups: -1},
		{LogMaxBackups: MaxLogMaxBackups + 1},
		{LogMaxBytes: 1024},
		{LogWriter: &memBuf, LogTarget: "-", LogMaxBytes: 1024},
		{LogWriter: &memBuf, LogTarget: "mem", LogMaxBytes: 1024},
	} {
		if _, err := New(testWorld(t), Defaults(), badOpts); err == nil {
			t.Errorf("New accepted invalid rotation options: %+v", badOpts)
		}
	}

	// 3. Live bounded rotation with default backups (3) and custom backups (2).
	logPath := filepath.Join(dir, "telemetry.jsonl")
	lw, lc, err := OpenLogWriter(logPath, nil)
	if err != nil {
		t.Fatalf("OpenLogWriter: %v", err)
	}
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("log-rotate-secret-0123456789abcd"),
		DeterministicIDs: true,
		LogWriter:        lw,
		LogCloser:        lc,
		LogTarget:        logPath,
		LogFormat:        LogFormatJSONL,
		LogMaxBytes:      600,
		LogMaxBackups:    2,
	})
	if err != nil {
		_ = lc.Close()
		t.Fatal(err)
	}

	snap0 := store.Snapshot()
	if !snap0.Sinks.LogEnabled || snap0.Sinks.LogMaxBytes != 600 || snap0.Sinks.LogMaxBackups != 2 {
		t.Fatalf("unexpected SinkStatus rotation config: %+v", snap0.Sinks)
	}

	// Concurrent Execute + Snapshot + MetricsSnapshot under -race to trigger multiple rotations.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_, err := store.Execute(RequestMeta{
					IP:        fmt.Sprintf("198.51.100.%d", 10+id),
					UserAgent: "rot-agent/1.0",
					Method:    "GET",
					Path:      fmt.Sprintf("/api/v1/services/svc-%d-%d", id, i),
				}, func(tx *Tx) ActionResult {
					return ActionResult{Status: 200, RouteKind: "service_detail", Body: []byte("ok")}
				})
				if err != nil {
					t.Errorf("Execute: %v", err)
				}
				if i%3 == 0 {
					_ = store.Snapshot()
					_ = store.MetricsSnapshot()
				}
			}
		}(g)
	}
	wg.Wait()

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	snap := store.Snapshot()
	ms := store.MetricsSnapshot()
	if snap.Total.LogWritten != 32 || snap.Total.LogDropped != 0 {
		t.Fatalf("unexpected log counts: written=%d dropped=%d", snap.Total.LogWritten, snap.Total.LogDropped)
	}
	if snap.Total.LogRotations < 3 || ms.LogRotations != snap.Total.LogRotations || ms.Total.LogRotations != snap.Total.LogRotations {
		t.Fatalf("expected >=3 log rotations and consistent metrics: snap=%d ms=%d ms.Total=%d",
			snap.Total.LogRotations, ms.LogRotations, ms.Total.LogRotations)
	}

	// Active log + .1 + .2 must exist with 0600 mode; .3 must NOT exist (maxBackups=2).
	for _, p := range []string{logPath, logPath + ".1", logPath + ".2"} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("missing rotated file %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("rotated file %s mode=%o, want 0600", p, fi.Mode().Perm())
		}
		if fi.Size() == 0 {
			t.Fatalf("rotated file %s is empty", p)
		}
	}
	if _, err := os.Lstat(logPath + ".3"); !os.IsNotExist(err) {
		t.Fatalf("expected backup .3 to be pruned (maxBackups=2), stat err=%v", err)
	}

	// Verify default LogMaxBackups = 3 when LogMaxBytes > 0 and LogMaxBackups == 0.
	defPath := filepath.Join(dir, "default-backups.jsonl")
	lw2, lc2, err := OpenLogWriter(defPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := New(testWorld(t), Defaults(), Options{
		LogWriter:   lw2,
		LogCloser:   lc2,
		LogTarget:   defPath,
		LogMaxBytes: 1024,
	})
	if err != nil {
		_ = lc2.Close()
		t.Fatal(err)
	}
	if got := s2.Snapshot().Sinks.LogMaxBackups; got != DefaultLogMaxBackups {
		t.Fatalf("default LogMaxBackups=%d, want %d", got, DefaultLogMaxBackups)
	}
	_ = s2.Close()

	// 4. rotate() rejects symlink planted at backup .1 without overwriting symlink target.
	symLog := filepath.Join(dir, "sym-rotate.jsonl")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, symLog+".1"); err != nil {
		t.Fatal(err)
	}
	lw3, lc3, err := OpenLogWriter(symLog, nil)
	if err != nil {
		t.Fatal(err)
	}
	s3, err := New(testWorld(t), Defaults(), Options{
		LogWriter:     lw3,
		LogCloser:     lc3,
		LogTarget:     symLog,
		LogMaxBytes:   200,
		LogMaxBackups: 2,
	})
	if err != nil {
		_ = lc3.Close()
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		_, _ = s3.Execute(RequestMeta{IP: "198.51.100.88", UserAgent: "sym", Method: "GET", Path: "/x"}, func(tx *Tx) ActionResult {
			return ActionResult{Status: 200, RouteKind: "recon_root", Body: []byte("ok")}
		})
	}
	_ = s3.Close()
	if s3.MetricsSnapshot().LogRotations != 0 {
		t.Fatalf("expected 0 rotations when .1 is a symlink, got %d", s3.MetricsSnapshot().LogRotations)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "untouched" {
		t.Fatalf("symlink victim was modified: err=%v data=%q", err, string(data))
	}
}

func TestWebhookRetryBackoff5xx4xxNetworkAndShutdown(t *testing.T) {
	// 1. 503 twice then 200 on 3rd attempt -> succeeds with sent=1, errors=0, attempts=3.
	var attempts5xx atomic.Int32
	srv5xxRecover := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts5xx.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv5xxRecover.Close()

	s1, err := New(testWorld(t), Defaults(), Options{WebhookURL: srv5xxRecover.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s1.Execute(RequestMeta{IP: "198.51.100.1", UserAgent: "u", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	if attempts5xx.Load() != 3 {
		t.Fatalf("5xx recovery attempts=%d, want 3", attempts5xx.Load())
	}
	if snap := s1.Snapshot(); snap.Total.WebhookSent != 1 || snap.Total.WebhookErrors != 0 {
		t.Fatalf("5xx recovery totals: sent=%d errs=%d", snap.Total.WebhookSent, snap.Total.WebhookErrors)
	}

	// 2. Persistent 500 -> tries 3 times total, records ONLY 1 webhookError.
	var attempts500 atomic.Int32
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts500.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv500.Close()

	s2, err := New(testWorld(t), Defaults(), Options{WebhookURL: srv500.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s2.Execute(RequestMeta{IP: "198.51.100.2", UserAgent: "u", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	_ = s2.Close()
	if attempts500.Load() != 3 {
		t.Fatalf("persistent 500 attempts=%d, want 3", attempts500.Load())
	}
	if snap := s2.Snapshot(); snap.Total.WebhookSent != 0 || snap.Total.WebhookErrors != 1 {
		t.Fatalf("persistent 500 totals: sent=%d errs=%d", snap.Total.WebhookSent, snap.Total.WebhookErrors)
	}

	// 3. 400 Bad Request (4xx) -> MUST NOT retry (1 attempt total), records 1 webhookError.
	var attempts4xx atomic.Int32
	srv4xx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts4xx.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv4xx.Close()

	s3, err := New(testWorld(t), Defaults(), Options{WebhookURL: srv4xx.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s3.Execute(RequestMeta{IP: "198.51.100.3", UserAgent: "u", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	_ = s3.Close()
	if attempts4xx.Load() != 1 {
		t.Fatalf("4xx attempts=%d, want 1 (no retry)", attempts4xx.Load())
	}
	if snap := s3.Snapshot(); snap.Total.WebhookSent != 0 || snap.Total.WebhookErrors != 1 {
		t.Fatalf("4xx totals: sent=%d errs=%d", snap.Total.WebhookSent, snap.Total.WebhookErrors)
	}

	// 4. Network error retries up to 2 times (3 total attempts) and records ONLY 1 webhookError.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	s4, err := New(testWorld(t), Defaults(), Options{
		WebhookURL:    deadURL,
		WebhookClient: &http.Client{Timeout: 300 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s4.Execute(RequestMeta{IP: "198.51.100.4", UserAgent: "u", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	_ = s4.Close()
	if snap := s4.Snapshot(); snap.Total.WebhookSent != 0 || snap.Total.WebhookErrors != 1 {
		t.Fatalf("network error totals: sent=%d errs=%d", snap.Total.WebhookSent, snap.Total.WebhookErrors)
	}
}

func TestJA4AndWebSocketSessionTelemetryAndSOCExports(t *testing.T) {
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("v42-ja4-ws-secret-0123456789abcd"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogTarget:        "ocsf-buf",
		LogFormat:        LogFormatOCSF,
	})
	if err != nil {
		t.Fatal(err)
	}

	const ja4A = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	const ja4B = "t12i080500_0123456789ab_fedcba987654"

	// Execute WebSocket decoy upgrade with BOTH MarkWebSocketSession() AND RouteKind=="ws_decoy" -> must count exactly 1 session!
	var wsTok, wsTID string
	var gotTxJA4 string
	outWS, err := store.Execute(RequestMeta{
		IP:        "198.51.100.60",
		UserAgent: "ws-client/1.0",
		Method:    "GET",
		Path:      "/api/v1/ws",
		JA4:       ja4A,
	}, func(tx *Tx) ActionResult {
		gotTxJA4 = tx.JA4()
		tx.MarkReconLure("/api/v1/ws")
		tx.MarkWebSocketSession()
		wsTok, wsTID = tx.MintToken(scene.ChannelWebSocket, tx.Depth())
		return ActionResult{Status: 101, RouteKind: "ws_decoy", Body: []byte(`{"event":"session_ready"}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotTxJA4 != ja4A {
		t.Fatalf("tx.JA4()=%q, want %q", gotTxJA4, ja4A)
	}

	// Execute a second request with only RouteKind=="ws_decoy" (without MarkWebSocketSession) -> also counts 1 WS session.
	_, err = store.Execute(RequestMeta{
		IP:             "203.0.113.61",
		UserAgent:      "ws-client/2.0",
		Method:         "GET",
		Path:           "/ws",
		PresentedToken: wsTok,
		JA4:            ja4B,
	}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 101, RouteKind: "ws_decoy", Body: []byte(`{"event":"session_ready"}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Push > MaxJA4sPerCampaign distinct JA4s into same campaign to verify bounded cap = 8.
	for i := 0; i < MaxJA4sPerCampaign+4; i++ {
		_, err = store.Execute(RequestMeta{
			IP:             "198.51.100.60",
			UserAgent:      "ws-client/1.0",
			Method:         "GET",
			Path:           "/api/v1/services",
			PresentedToken: wsTok,
			JA4:            fmt.Sprintf("t13d1516h2_%012x_e5627efa2ab1", i),
		}, func(tx *Tx) ActionResult {
			return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte("{}")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	snap := store.Snapshot()
	ms := store.MetricsSnapshot()
	wantTLS := uint64(2 + MaxJA4sPerCampaign + 4)
	if snap.Total.TLSFingerprints != wantTLS || ms.TotalTLSFingerprints != wantTLS {
		t.Fatalf("TLSFingerprints snap=%d ms=%d, want %d", snap.Total.TLSFingerprints, ms.TotalTLSFingerprints, wantTLS)
	}
	if snap.Total.WebSocketSessions != 2 || ms.TotalWebSocketSessions != 2 {
		t.Fatalf("WebSocketSessions snap=%d ms=%d, want 2", snap.Total.WebSocketSessions, ms.TotalWebSocketSessions)
	}

	// Verify CampaignSummary.JA4s cap & cloneCampaignSummary deep copy isolation.
	if len(snap.Active) != 1 || snap.Active[0].ID != outWS.CampaignID {
		t.Fatalf("unexpected active campaigns: %+v", snap.Active)
	}
	if len(snap.Active[0].JA4s) != MaxJA4sPerCampaign {
		t.Fatalf("CampaignSummary.JA4s len=%d, want %d", len(snap.Active[0].JA4s), MaxJA4sPerCampaign)
	}
	if snap.Active[0].JA4s[0] != ja4A || snap.Active[0].JA4s[1] != ja4B {
		t.Fatalf("unexpected first two JA4s: %v", snap.Active[0].JA4s)
	}
	cloned := cloneCampaignSummary(snap.Active[0])
	cloned.JA4s[0] = "mutated"
	if snap.Active[0].JA4s[0] != ja4A {
		t.Fatal("cloneCampaignSummary did not deep-copy JA4s")
	}

	// Verify STIX 2.1 XOuroborosJA4 + websocket-decoy label.
	stixBundle := store.ExportSTIX21()
	var foundWSLabel, foundSTIXJA4 bool
	for _, obj := range stixBundle.Objects {
		if obj.Type == "indicator" {
			if slices.Contains(obj.Labels, "websocket-decoy") {
				foundWSLabel = true
			}
			if slices.Contains(obj.XOuroborosJA4, ja4A) && slices.Contains(obj.XOuroborosJA4, ja4B) {
				foundSTIXJA4 = true
			}
		}
	}
	if !foundWSLabel || !foundSTIXJA4 {
		t.Fatalf("STIX export missing websocket-decoy (%v) or x_ouroboros_ja4 (%v)", foundWSLabel, foundSTIXJA4)
	}

	// Verify Sigma YAML Rule 3 includes ws_decoy and selection_tls_ja4 (tls.ja4).
	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{`"ws_decoy"`, "selection_tls_ja4:", "tls.ja4:", `"` + ja4A + `"`, `"` + ja4B + `"`} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma YAML missing %s:\n%s", want, sigmaYAML)
		}
	}

	// Verify IOC export maps websocket protocol and emits type="ja4" IOCs.
	iocs := store.ExportIOCs()
	var sawJA4IOC, sawWSTokenIOC, sawWSIPIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ja4" && rec.Value == ja4A && slices.Contains(rec.Protocols, "websocket") {
			sawJA4IOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == wsTID && slices.Contains(rec.Protocols, "websocket") {
			sawWSTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "198.51.100.60" && slices.Contains(rec.Protocols, "websocket") {
			sawWSIPIOC = true
		}
	}
	if !sawJA4IOC || !sawWSTokenIOC || !sawWSIPIOC {
		t.Fatalf("IOC export missing ja4/websocket mapping: ja4=%v wsTok=%v wsIP=%v items=%+v", sawJA4IOC, sawWSTokenIOC, sawWSIPIOC, iocs.Items)
	}

	// Verify OCSF v4.2.0 unmapped["ja4"].
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(&logBuf)
	var sawOCSFJA4 bool
	for sc.Scan() {
		var f OCSFFinding
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			t.Fatalf("unmarshal OCSF: %v", err)
		}
		if f.Metadata.Product.Version != "v8.0.0" {
			t.Fatalf("OCSF product version=%q, want v8.0.0", f.Metadata.Product.Version)
		}
		if f.Unmapped["record_type"] == "event" && f.Unmapped["ja4"] == ja4A {
			sawOCSFJA4 = true
		}
	}
	if !sawOCSFJA4 {
		t.Fatalf("OCSF output missing unmapped.ja4=%q", ja4A)
	}
}
