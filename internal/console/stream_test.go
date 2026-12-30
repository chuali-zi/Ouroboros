package console

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/server"
)

type sseFrame struct {
	Event   string
	Data    string
	Comment string
}

func readSSEFrame(r *bufio.Reader) (sseFrame, error) {
	var f sseFrame
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return sseFrame{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if f.Event != "" || f.Data != "" || f.Comment != "" {
				return f, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			f.Comment = strings.TrimSpace(strings.TrimPrefix(line, ":"))
		} else if strings.HasPrefix(line, "event:") {
			f.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			f.Data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
}

func TestVerdictStreamBoundaries(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/verdicts/stream", nil, http.StatusUnauthorized},
		{"GET", "/control/verdicts/stream", http.Header{"Authorization": {"Bearer wrong"}}, http.StatusUnauthorized},
		{"GET", "/control/verdicts/stream", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, http.StatusForbidden},
		{"GET", "/control/verdicts/stream", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, http.StatusForbidden},
		{"POST", "/control/verdicts/stream", auth, http.StatusMethodNotAllowed},
		{"GET", "/control/verdicts/stream?foo=1", auth, http.StatusBadRequest},
		{"GET", "/control/verdicts/stream?", auth, http.StatusBadRequest},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.path, rec.Header().Get("Allow"))
		}
	}

	// SetStreamKeepalive clamps non-positive durations back to default 15s.
	c.SetStreamKeepalive(0)
	if got := c.streamKeepalive(); got != defaultStreamKeepalive {
		t.Fatalf("keepalive(0)=%v, want %v", got, defaultStreamKeepalive)
	}
	c.SetStreamKeepalive(-time.Second)
	if got := c.streamKeepalive(); got != defaultStreamKeepalive {
		t.Fatalf("keepalive(-1s)=%v, want %v", got, defaultStreamKeepalive)
	}
}

func TestVerdictStreamReadyInitialLiveAndKeepalive(t *testing.T) {
	c, store, _ := newTestConsole(t)
	c.SetStreamKeepalive(30 * time.Millisecond)

	// Seed an active campaign before connecting so initial replay is verified.
	var seedTok string
	_, err := store.Execute(engine.RequestMeta{IP: "198.51.100.11", UserAgent: "w0", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		seedTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(c)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/control/verdicts/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testKey)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream; charset=utf-8" {
		t.Errorf("Content-Type=%q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control=%q", cc)
	}
	if xab := resp.Header.Get("X-Accel-Buffering"); xab != "no" {
		t.Errorf("X-Accel-Buffering=%q", xab)
	}

	br := bufio.NewReader(resp.Body)

	// 1. First frame: event: ready
	fReady, err := readSSEFrame(br)
	if err != nil {
		t.Fatalf("read ready frame: %v", err)
	}
	if fReady.Event != "ready" {
		t.Fatalf("first event=%q, want ready (frame=%+v)", fReady.Event, fReady)
	}
	var readyObj struct {
		Status          string `json:"status"`
		ActiveCampaigns int    `json:"active_campaigns"`
	}
	if err := json.Unmarshal([]byte(fReady.Data), &readyObj); err != nil || readyObj.Status != "streaming" || readyObj.ActiveCampaigns != 1 {
		t.Fatalf("unexpected ready payload: err=%v data=%q", err, fReady.Data)
	}

	// 2. Second frame: initial active verdict for 198.51.100.11.
	fInit, err := readSSEFrame(br)
	if err != nil {
		t.Fatalf("read initial verdict frame: %v", err)
	}
	if fInit.Event != "verdict" {
		t.Fatalf("second event=%q, want verdict", fInit.Event)
	}
	var vInit engine.Verdict
	if err := json.Unmarshal([]byte(fInit.Data), &vInit); err != nil || !vInit.Found || vInit.IP != "198.51.100.11" {
		t.Fatalf("unexpected initial verdict: err=%v v=%+v", err, vInit)
	}

	// 3. Trigger live cross-worker correlation and SSH probe; expect live verdicts + keepalive.
	_, err = store.Execute(engine.RequestMeta{
		IP:             "203.0.113.22",
		UserAgent:      "w1",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: seedTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.RecordSSHProbe(engine.SSHProbe{
		IP:           "192.0.2.88",
		ClientBanner: "SSH-2.0-OpenSSH_9.6",
		HASSH:        "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
		BytesRead:    96,
	})
	if err != nil {
		t.Fatal(err)
	}

	sawL4 := false
	sawSSH := false
	sawKeepalive := false
	for !(sawL4 && sawSSH && sawKeepalive) {
		f, err := readSSEFrame(br)
		if err != nil {
			t.Fatalf("stream read error before receiving all expected frames: %v (sawL4=%v sawSSH=%v sawKeepalive=%v)", err, sawL4, sawSSH, sawKeepalive)
		}
		if f.Comment == "keepalive" {
			sawKeepalive = true
			continue
		}
		if f.Event == "verdict" {
			var v engine.Verdict
			if err := json.Unmarshal([]byte(f.Data), &v); err != nil {
				t.Fatalf("decode verdict frame: %v", err)
			}
			if v.IP == "203.0.113.22" && v.RecommendedTier == "L4" && v.Action == "contain" {
				sawL4 = true
			}
			if v.IP == "192.0.2.88" && v.RecommendedTier == "L2" {
				sawSSH = true
			}
		}
	}
}

func TestVerdictStreamSubscriberCapAndSlotReuse(t *testing.T) {
	c, _, _ := newTestConsole(t)
	c.SetStreamKeepalive(5 * time.Second)

	ts := httptest.NewServer(c)
	defer ts.Close()

	cancels := make([]context.CancelFunc, 0, engine.MaxVerdictSubscribers)
	resps := make([]*http.Response, 0, engine.MaxVerdictSubscribers)
	defer func() {
		for _, cancel := range cancels {
			cancel()
		}
		for _, resp := range resps {
			_ = resp.Body.Close()
		}
	}()

	openStream := func() (*http.Response, context.CancelFunc, *bufio.Reader) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/control/verdicts/stream", nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+testKey)
		resp, err := ts.Client().Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		return resp, cancel, bufio.NewReader(resp.Body)
	}

	// Open MaxVerdictSubscribers concurrent streams and verify each emits ready.
	for i := 0; i < engine.MaxVerdictSubscribers; i++ {
		resp, cancel, br := openStream()
		cancels = append(cancels, cancel)
		resps = append(resps, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("subscriber %d: status=%d, want 200", i, resp.StatusCode)
		}
		f, err := readSSEFrame(br)
		if err != nil || f.Event != "ready" {
			t.Fatalf("subscriber %d ready frame failed: err=%v f=%+v", i, err, f)
		}
	}

	// 17th subscriber must receive 503 subscriber_limit_reached.
	overReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/control/verdicts/stream", nil)
	overReq.Header.Set("Authorization", "Bearer "+testKey)
	overResp, err := ts.Client().Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	overBody, _ := io.ReadAll(overResp.Body)
	_ = overResp.Body.Close()
	if overResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("17th subscriber: status=%d, want 503 (body=%s)", overResp.StatusCode, string(overBody))
	}
	if strings.TrimSpace(string(overBody)) != `{"error":"subscriber_limit_reached"}` {
		t.Fatalf("unexpected 503 body: %q", string(overBody))
	}

	// Close first subscriber -> wait briefly for server handler cleanup -> next subscriber succeeds.
	cancels[0]()
	_ = resps[0].Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, cancel, br := openStream()
		if resp.StatusCode == http.StatusOK {
			f, err := readSSEFrame(br)
			cancel()
			_ = resp.Body.Close()
			if err != nil || f.Event != "ready" {
				t.Fatalf("reused slot ready frame failed: err=%v f=%+v", err, f)
			}
			break
		}
		cancel()
		_ = resp.Body.Close()
		if time.Now().After(deadline) {
			t.Fatalf("subscriber slot was not released after client disconnect (last status=%d)", resp.StatusCode)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestVerdictStreamClearsWriteTimeoutAndGracefulShutdown(t *testing.T) {
	c, store, _ := newTestConsole(t)
	c.SetStreamKeepalive(25 * time.Millisecond)

	ln, err := server.Local("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	stopStreams := context.AfterFunc(srvCtx, store.CloseVerdictStreams)
	defer stopStreams()

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- server.Run(srvCtx, store.Sweep, server.Endpoint{
			Listener:        ln,
			Handler:         c,
			Connections:     32,
			StrictAuthority: true,
			WriteTimeout:    80 * time.Millisecond, // Intentionally short to prove SetWriteDeadline(time.Time{}) clears it!
		})
	}()

	addr := ln.Addr().String()
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/control/verdicts/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testKey)
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}

	br := bufio.NewReader(resp.Body)
	f, err := readSSEFrame(br)
	if err != nil || f.Event != "ready" {
		t.Fatalf("ready frame failed: err=%v f=%+v", err, f)
	}

	// Keep reading keepalives well past WriteTimeout (80ms) to prove write deadline was cleared.
	keepalives := 0
	start := time.Now()
	for keepalives < 5 || time.Since(start) < 140*time.Millisecond {
		frame, err := readSSEFrame(br)
		if err != nil {
			t.Fatalf("stream died before WriteTimeout verification completed (elapsed=%v keepalives=%d): %v", time.Since(start), keepalives, err)
		}
		if frame.Comment == "keepalive" {
			keepalives++
		}
	}

	// Cancel server context: CloseVerdictStreams must unblock SSE handler so server.Run exits promptly.
	shutdownStart := time.Now()
	srvCancel()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("server.Run returned error on graceful shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server.Run hung waiting for SSE handler during graceful shutdown")
	}
	if elapsed := time.Since(shutdownStart); elapsed > time.Second {
		t.Fatalf("graceful shutdown took too long (%v); SSE stream likely did not unblock immediately", elapsed)
	}
}
