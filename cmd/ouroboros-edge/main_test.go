package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestVersionHelpAndCLIUsageErrors(t *testing.T) {
	var out, errBuf bytes.Buffer

	// version
	if code := run(context.Background(), []string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-edge v3.2.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	// help / empty args
	out.Reset()
	if code := run(context.Background(), nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ouroboros-edge serve") {
		t.Fatalf("empty args help failed: code=%d out=%q", code, out.String())
	}

	// Usage error paths -> exit code 2
	usageErrCases := [][]string{
		{"unknown-cmd"},
		{"version", "extra"},
		{"check"},
		{"serve"},
		{"serve", "-origin", "http://127.0.0.1:9000"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-mode", "invalid"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-vp-status", "418"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-max-divert-ips", "0"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-verdict-timeout", "10s"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-console", "http://127.0.0.1:8081"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-key-file", "/tmp/x"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-allowlist", "bad-cidr"},
	}
	for _, args := range usageErrCases {
		out.Reset()
		errBuf.Reset()
		if code := run(context.Background(), args, &out, &errBuf); code != 2 {
			t.Errorf("args=%v: got exit %d, want 2 (stderr=%s)", args, code, errBuf.String())
		}
	}
}

func TestCheckSubcommand(t *testing.T) {
	testdata := filepath.Join("..", "..", "internal", "bridge", "testdata")
	raw, err := bridge.LoadSources("", "", filepath.Join(testdata, "sample.generic.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := bridge.Compile(raw, bridge.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := bridge.WriteArtifacts(res, dir); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"check", "-plan", dir, "-allowlist", "127.0.0.1/32,10.0.0.0/8"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("check dir exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ouroboros-edge v3.2.0") || !strings.Contains(out.String(), "virtual_patches=1") || !strings.Contains(out.String(), "shadow_diverts=1") {
		t.Fatalf("unexpected check output: %q", out.String())
	}

	// Bad allowlist -> exit 1
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"check", "-plan", dir, "-allowlist", "not-an-ip"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for bad allowlist in check, got %d", code)
	}

	// Missing plan file -> exit 1
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"check", "-plan", filepath.Join(dir, "missing.json")}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for missing plan file, got %d", code)
	}
}

func TestKeyFilePermissionsValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 0600 permission check is non-Windows")
	}

	tmp := t.TempDir()
	validKey := "ouroboros-edge-cli-test-key-0123456789abcdef"

	// 0644 key file must be rejected with exit code 1.
	widePath := filepath.Join(tmp, "wide.key")
	if err := os.WriteFile(widePath, []byte(validKey+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"serve",
		"-origin", "http://127.0.0.1:19000",
		"-decoy", "http://127.0.0.1:18080",
		"-console", "http://127.0.0.1:18081",
		"-key-file", widePath,
	}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "0600") {
		t.Fatalf("expected exit 1 and 0600 error for 0644 key file, got code=%d stderr=%q", code, errBuf.String())
	}
	if strings.Contains(errBuf.String(), validKey) || strings.Contains(out.String(), validKey) {
		t.Fatal("key leaked in CLI output")
	}

	// Symlink to 0600 key file must also be rejected.
	goodPath := filepath.Join(tmp, "good.key")
	if err := os.WriteFile(goodPath, []byte(validKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(tmp, "link.key")
	if err := os.Symlink(goodPath, symPath); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	code = run(context.Background(), []string{
		"serve",
		"-origin", "http://127.0.0.1:19000",
		"-decoy", "http://127.0.0.1:18080",
		"-console", "http://127.0.0.1:18081",
		"-key-file", symPath,
	}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 for symlink key file, got %d (stderr=%s)", code, errBuf.String())
	}
}

func TestServeEndToEndAndAdminLoopback(t *testing.T) {
	// 1. Origin server
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"origin":true}`))
	}))
	defer originSrv.Close()

	// 2. Real Ouroboros decoy + console + SSE wrapper
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	lim := engine.Defaults()
	lim.TrustProxy = true
	lim.DelayMin = 0
	lim.DelayMax = 0
	store, err := engine.New(w, lim, engine.Options{
		InstanceSecret:   []byte("cli-serve-test-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	decoySrv := httptest.NewServer(site.New(store))
	defer decoySrv.Close()

	consoleKey := "ouroboros-edge-serve-e2e-key-0123456789abcdef"
	cons, err := console.New(store, decoySrv.URL+"/", consoleKey, version)
	if err != nil {
		t.Fatal(err)
	}
	consoleSrv := httptest.NewServer(cons)
	defer consoleSrv.Close()

	// 3. Write 0600 key file & defense-plan.json
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "console.key")
	if err := os.WriteFile(keyPath, []byte(consoleKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(tmpDir, "defense-plan.json")
	planJSON := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "cli-serve-e2e",
		"token_prefix": "hl",
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/v2/products","param":"category","exploit_pattern":"(?i)union\\s+select"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"}
			]
		}
	}`
	if err := os.WriteFile(planPath, []byte(planJSON), 0644); err != nil {
		t.Fatal(err)
	}

	// 4. Launch ouroboros-edge serve on ephemeral ports
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	outBuf := &syncBuffer{}
	errBuf := &syncBuffer{}
	doneCh := make(chan int, 1)

	go func() {
		doneCh <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-origin", originSrv.URL,
			"-decoy", decoySrv.URL,
			"-plan", planPath,
			"-console", consoleSrv.URL,
			"-key-file", keyPath,
			"-allowlist", "10.99.0.0/24",
			"-mode", "enforce",
			"-trust-proxy",
			"-admin", "127.0.0.1:0",
		}, outBuf, errBuf)
	}()

	var listenURL, adminURL string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := outBuf.String()
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "Listen: ") {
				listenURL = strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(line, "Listen: ")), "/")
			}
			if strings.HasPrefix(line, "Admin (loopback-only): ") {
				adminURL = strings.TrimSpace(strings.TrimPrefix(line, "Admin (loopback-only): "))
			}
		}
		if listenURL != "" && adminURL != "" && strings.Contains(text, "Fail-Open edge proxy ready") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if listenURL == "" || adminURL == "" {
		cancel()
		t.Fatalf("serve did not become ready: out=%q err=%q", outBuf.String(), errBuf.String())
	}
	// Bearer key must NEVER appear in stdout/stderr.
	if strings.Contains(outBuf.String(), consoleKey) || strings.Contains(errBuf.String(), consoleKey) {
		cancel()
		t.Fatal("bearer key leaked in serve output")
	}

	// 5. Exercise live proxy: benign -> origin, virtual-patch -> 403, shadow-divert -> decoy.
	doReq := func(path, ip string) *http.Response {
		req, _ := http.NewRequest("GET", listenURL+path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	rBenign := doReq("/v2/products?category=books", "198.51.100.1")
	if rBenign.StatusCode != 200 || rBenign.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("benign failed: status=%d backend=%q", rBenign.StatusCode, rBenign.Header.Get("X-Backend"))
	}

	rBlock := doReq("/v2/products?category=1+UNION+SELECT+1", "198.51.100.2")
	if rBlock.StatusCode != http.StatusForbidden {
		t.Fatalf("virtual patch expected 403, got %d", rBlock.StatusCode)
	}

	rDivert := doReq("/debug/config", "198.51.100.3")
	if rDivert.Header.Get("X-Backend") == "prod-origin" {
		t.Fatal("expected /debug/config shadow-diverted to decoy")
	}

	// 6. Verify admin stats endpoint on loopback listener + SSEConnected == true!
	deadline = time.Now().Add(2 * time.Second)
	var stats edge.Stats
	for time.Now().Before(deadline) {
		resp, err := http.Get(adminURL)
		if err != nil {
			t.Fatalf("GET admin stats: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("admin stats status=%d", resp.StatusCode)
		}
		if err := json.Unmarshal(b, &stats); err != nil {
			t.Fatalf("decode admin stats: %v", err)
		}
		if stats.SSEConnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !stats.SSEConnected || stats.TotalRequests != 3 || stats.OriginForwarded != 1 || stats.VirtualPatched != 1 || stats.ShadowDiverted != 1 {
		t.Fatalf("unexpected live admin stats: %+v", stats)
	}

	// 6b. Verify live GET /edge/metrics on the same loopback admin listener.
	metricsURL := strings.TrimSuffix(adminURL, "/edge/stats") + "/edge/metrics"
	mResp, err := http.Get(metricsURL)
	if err != nil {
		t.Fatalf("GET admin metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || mResp.Header.Get("Content-Type") != edge.MetricsContentType {
		t.Fatalf("admin metrics status=%d ct=%q", mResp.StatusCode, mResp.Header.Get("Content-Type"))
	}
	mText := string(mBody)
	if !strings.Contains(mText, `ouroboros_edge_info{version="v3.2.0",mode="enforce"} 1`) ||
		!strings.Contains(mText, "ouroboros_edge_requests_total 3\n") ||
		!strings.Contains(mText, "ouroboros_edge_sse_connected 1\n") {
		t.Fatalf("unexpected live admin metrics:\n%s", mText)
	}

	// 7. StrictAuthority check on admin listener (mismatched Host -> 421 Misdirected Request).
	for _, targetURL := range []string{adminURL, metricsURL} {
		badHostReq, _ := http.NewRequest("GET", targetURL, nil)
		badHostReq.Host = "evil.invalid:8001"
		badResp, err := http.DefaultClient.Do(badHostReq)
		if err != nil {
			t.Fatalf("bad host admin request (%s): %v", targetURL, err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("expected 421 Misdirected Request on mismatched admin Host (%s), got %d", targetURL, badResp.StatusCode)
		}
	}

	// 8. Graceful shutdown via context cancellation -> exit code 0.
	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected exit 0 on graceful shutdown, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ouroboros-edge serve did not shut down cleanly within 5s")
	}
}
