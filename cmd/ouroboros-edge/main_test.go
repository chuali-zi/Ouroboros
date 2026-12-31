package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/federation"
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
	if !strings.Contains(out.String(), "ouroboros-edge v6.4.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	// help / empty args
	out.Reset()
	if code := run(context.Background(), nil, &out, &errBuf); code != 0 ||
		!strings.Contains(out.String(), "ouroboros-edge serve") ||
		!strings.Contains(out.String(), "v6.4.0") ||
		!strings.Contains(out.String(), "-auto-divert-burst") ||
		!strings.Contains(out.String(), "-policy-url") ||
		!strings.Contains(out.String(), "-policy-key-file") ||
		!strings.Contains(out.String(), "-policy-poll") {
		t.Fatalf("empty args help failed: code=%d out=%q", code, out.String())
	}

	tooManyDecoys := make([]string, edge.MaxDecoyPoolSize+1)
	for i := range tooManyDecoys {
		tooManyDecoys[i] = fmt.Sprintf("http://127.0.0.1:%d", 18000+i)
	}

	// Usage error paths -> exit code 2
	usageErrCases := [][]string{
		{"unknown-cmd"},
		{"version", "extra"},
		{"check"},
		{"serve"},
		{"serve", "-origin", "http://127.0.0.1:9000"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "ftp://127.0.0.1:8080"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", strings.Join(tooManyDecoys, ",")},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-mode", "invalid"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-vp-status", "418"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-max-divert-ips", "0"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-verdict-timeout", "10s"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tarpit-min", "-1ms"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tarpit-max", "-1ms"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tarpit-min", "6s"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tarpit-max", "6s"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tarpit-min", "200ms", "-tarpit-max", "100ms"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tarpit-min", "200ms", "-tarpit-max", "0s"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-auto-divert-burst", "-1"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-auto-divert-burst", "10001"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-auto-divert-window", "500ms"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-auto-divert-window", "6m"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-auto-divert-ttl", "500ms"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-auto-divert-ttl", "2h"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-policy-url", "http://127.0.0.1:9443/federation/bundle"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-policy-key-file", "/tmp/bundle.key"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-policy-url", "ftp://127.0.0.1:9443/federation/bundle", "-policy-key-file", "/tmp/bundle.key"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-policy-url", "http://", "-policy-key-file", "/tmp/bundle.key"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-policy-poll", "500ms"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-policy-poll", "25h"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-console", "http://127.0.0.1:8081"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-key-file", "/tmp/x"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tls-listen", "127.0.0.1:0", "-tls-cert", "/tmp/a.crt"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tls-listen", "127.0.0.1:0", "-tls-key", "/tmp/a.key"},
		{"serve", "-origin", "http://127.0.0.1:9000", "-decoy", "http://127.0.0.1:8080", "-tls-cert", "/tmp/a.crt", "-tls-key", "/tmp/a.key"},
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
	if !strings.Contains(out.String(), "ouroboros-edge v6.4.0") || !strings.Contains(out.String(), "virtual_patches=1") || !strings.Contains(out.String(), "shadow_diverts=1") {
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
	if !stats.SSEConnected || stats.TotalRequests != 3 || stats.OriginForwarded != 1 || stats.VirtualPatched != 1 || stats.ShadowDiverted != 1 || stats.DecoyPoolSize != 1 || stats.DecoyFailovers != 0 || stats.TarpitTotalMS != 0 {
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
	if !strings.Contains(mText, `ouroboros_edge_info{version="v6.4.0",mode="enforce"} 1`) ||
		!strings.Contains(mText, "ouroboros_edge_requests_total 3\n") ||
		!strings.Contains(mText, "ouroboros_edge_sse_connected 1\n") ||
		!strings.Contains(mText, "ouroboros_edge_policy_reloads_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_policy_reload_errors_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_decoy_failovers_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_tarpit_ms_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_auto_diverts_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_burst_tracked_ips 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_bundle_revision 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_bundle_pulls_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_bundle_rejections_total 0\n") {
		t.Fatalf("unexpected live admin metrics:\n%s", mText)
	}

	// 7. StrictAuthority check on admin listener (mismatched Host -> 421 Misdirected Request).
	reloadURL := strings.TrimSuffix(adminURL, "/edge/stats") + "/edge/reload"
	for _, tc := range []struct {
		method string
		url    string
	}{
		{http.MethodGet, adminURL},
		{http.MethodGet, metricsURL},
		{http.MethodPost, reloadURL},
	} {
		badHostReq, _ := http.NewRequest(tc.method, tc.url, nil)
		badHostReq.Host = "evil.invalid:8001"
		badResp, err := http.DefaultClient.Do(badHostReq)
		if err != nil {
			t.Fatalf("bad host admin request (%s %s): %v", tc.method, tc.url, err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("expected 421 Misdirected Request on mismatched admin Host (%s %s), got %d", tc.method, tc.url, badResp.StatusCode)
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

func TestServeHotReloadHTTPAndSIGHUP(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"origin":true}`))
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	tmpDir := t.TempDir()
	planPath := filepath.Join(tmpDir, "defense-plan.json")
	planV1 := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "cli-hot-v1",
		"token_prefix": "h1",
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/v1/block","param":"q","exploit_pattern":"(?i)evil"}
			]
		}
	}`
	if err := os.WriteFile(planPath, []byte(planV1), 0644); err != nil {
		t.Fatal(err)
	}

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

	adminBase := strings.TrimSuffix(adminURL, "/edge/stats")
	reloadURL := adminBase + "/edge/reload"
	metricsURL := adminBase + "/edge/metrics"

	// Dedicated keep-alive client to confirm active connections stay healthy across reloads.
	keepAliveClient := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		},
	}
	defer keepAliveClient.CloseIdleConnections()

	doProxy := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, listenURL+path, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		resp, err := keepAliveClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	// 1. Initial V1 blocks /v1/block and allows /v2/block.
	if resp := doProxy("/v1/block?q=evil"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("v1 /v1/block expected 403, got %d", resp.StatusCode)
	}
	if resp := doProxy("/v2/block?q=evil"); resp.StatusCode != http.StatusOK {
		t.Fatalf("v1 /v2/block expected 200, got %d", resp.StatusCode)
	}

	// 2. Method / query / body / StrictAuthority boundary checks on live POST /edge/reload.
	getReload, err := http.Get(reloadURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = getReload.Body.Close()
	if getReload.StatusCode != http.StatusMethodNotAllowed || getReload.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET /edge/reload expected 405 Allow: POST, got %d allow=%q", getReload.StatusCode, getReload.Header.Get("Allow"))
	}

	qReload, err := http.Post(reloadURL+"?x=1", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = qReload.Body.Close()
	if qReload.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /edge/reload?x=1 expected 400, got %d", qReload.StatusCode)
	}

	bodyReload, err := http.Post(reloadURL, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = bodyReload.Body.Close()
	if bodyReload.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /edge/reload with body expected 400, got %d", bodyReload.StatusCode)
	}

	// 3. Atomic HTTP POST /edge/reload to V2.
	planV2 := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "cli-hot-v2",
		"token_prefix": "h2",
		"uafg": {
			"findings": [
				{"finding_id":"VP-2","disposition":"accepted","action_class":"virtual_patch","route_path":"/v2/block","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-2","disposition":"accepted","action_class":"shadow_divert","route_path":"/v2/lure","vuln_type":"secret_leak"}
			]
		}
	}`
	if err := os.WriteFile(planPath, []byte(planV2), 0644); err != nil {
		t.Fatal(err)
	}

	postReq, _ := http.NewRequest(http.MethodPost, reloadURL, nil)
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /edge/reload expected 200, got %d body=%s", postResp.StatusCode, string(postBody))
	}
	var rr edge.ReloadResponse
	if err := json.Unmarshal(postBody, &rr); err != nil {
		t.Fatalf("decode ReloadResponse: %v", err)
	}
	if !rr.Reloaded || rr.PolicyReloads != 1 || rr.VirtualPatches != 1 || rr.ShadowDiverts != 1 || rr.TokenPrefix != "h2" || rr.LastReloadUnix <= 0 {
		t.Fatalf("unexpected ReloadResponse: %+v", rr)
	}

	// Traffic immediately reflects V2 over the same keep-alive client.
	if resp := doProxy("/v1/block?q=evil"); resp.StatusCode != http.StatusOK {
		t.Fatalf("v2 /v1/block expected 200, got %d", resp.StatusCode)
	}
	if resp := doProxy("/v2/block?q=evil"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("v2 /v2/block expected 403, got %d", resp.StatusCode)
	}
	if resp := doProxy("/v2/lure"); resp.Header.Get("X-Backend") != "decoy" {
		t.Fatalf("v2 /v2/lure expected decoy, got %q", resp.Header.Get("X-Backend"))
	}

	// 4. Corrupt policy on disk + POST /edge/reload -> 400 JSON, V2 preserved.
	if err := os.WriteFile(planPath, []byte("{corrupt-json"), 0644); err != nil {
		t.Fatal(err)
	}
	badPostReq, _ := http.NewRequest(http.MethodPost, reloadURL, nil)
	badPostResp, err := http.DefaultClient.Do(badPostReq)
	if err != nil {
		t.Fatal(err)
	}
	badBody, _ := io.ReadAll(badPostResp.Body)
	_ = badPostResp.Body.Close()
	if badPostResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on corrupt policy reload, got %d body=%s", badPostResp.StatusCode, string(badBody))
	}
	if resp := doProxy("/v2/block?q=evil"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("v2 must stay active after failed HTTP reload, got %d", resp.StatusCode)
	}

	// 5. Real SIGHUP hot reload (valid V3, then invalid policy) on POSIX systems.
	fetchStats := func() edge.Stats {
		t.Helper()
		resp, err := http.Get(adminURL)
		if err != nil {
			t.Fatalf("GET /edge/stats: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var st edge.Stats
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatalf("decode stats: %v", err)
		}
		return st
	}

	if runtime.GOOS != "windows" {
		selfProc, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatalf("os.FindProcess: %v", err)
		}

		planV3 := `{
			"schema_version": "defense-plan-v1.0",
			"run_id": "cli-hot-v3",
			"token_prefix": "h3",
			"uafg": {
				"findings": [
					{"finding_id":"VP-3","disposition":"accepted","action_class":"virtual_patch","route_path":"/v3/sighup","param":"q","exploit_pattern":"(?i)evil"}
				]
			}
		}`
		if err := os.WriteFile(planPath, []byte(planV3), 0644); err != nil {
			t.Fatal(err)
		}
		if err := selfProc.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP (valid): %v", err)
		}

		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if st := fetchStats(); st.PolicyReloads >= 2 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st := fetchStats(); st.PolicyReloads != 2 || st.PolicyReloadErrors != 1 {
			t.Fatalf("expected PolicyReloads=2 PolicyReloadErrors=1 after SIGHUP, got %+v", st)
		}
		if resp := doProxy("/v3/sighup?q=evil"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("v3 /v3/sighup expected 403 after SIGHUP reload, got %d", resp.StatusCode)
		}
		if resp := doProxy("/v2/block?q=evil"); resp.StatusCode != http.StatusOK {
			t.Fatalf("v3 /v2/block expected 200 after SIGHUP reload, got %d", resp.StatusCode)
		}
		if !strings.Contains(errBuf.String(), "ouroboros-edge reload: status=ok") || !strings.Contains(errBuf.String(), "reloads=2") {
			t.Fatalf("expected structured SIGHUP ok log in stderr, got: %q", errBuf.String())
		}

		// Corrupt file + SIGHUP -> error logged, PolicyReloadErrors increments, V3 stays active!
		if err := os.WriteFile(planPath, []byte(`{"schema_version":"v1","uafg":{"findings":[{"finding_id":"E","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"[bad"}]}}`), 0644); err != nil {
			t.Fatal(err)
		}
		if err := selfProc.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP (invalid): %v", err)
		}
		deadline = time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if st := fetchStats(); st.PolicyReloadErrors >= 2 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st := fetchStats(); st.PolicyReloads != 2 || st.PolicyReloadErrors != 2 {
			t.Fatalf("expected PolicyReloads=2 PolicyReloadErrors=2 after invalid SIGHUP, got %+v", st)
		}
		if resp := doProxy("/v3/sighup?q=evil"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("v3 must stay active after failed SIGHUP reload, got %d", resp.StatusCode)
		}
		if !strings.Contains(errBuf.String(), "ouroboros-edge reload: status=error") {
			t.Fatalf("expected structured SIGHUP error log in stderr, got: %q", errBuf.String())
		}
	}

	// 6. Verify /edge/metrics reflects exact reload & reload_error totals.
	mResp, err := http.Get(metricsURL)
	if err != nil {
		t.Fatal(err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	if runtime.GOOS != "windows" {
		if !strings.Contains(mText, "ouroboros_edge_policy_reloads_total 2\n") ||
			!strings.Contains(mText, "ouroboros_edge_policy_reload_errors_total 2\n") {
			t.Fatalf("unexpected live metrics after HTTP+SIGHUP reloads:\n%s", mText)
		}
	}

	// 7. Clean shutdown via context cancellation (SIGHUP did NOT terminate server!).
	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected exit 0 after hot-reload test, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ouroboros-edge serve did not shut down cleanly after SIGHUP test")
	}
}

func TestServeReloadNoPlanConflict409(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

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
			"-admin", "127.0.0.1:0",
		}, outBuf, errBuf)
	}()

	var adminURL string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := outBuf.String()
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "Admin (loopback-only): ") {
				adminURL = strings.TrimSpace(strings.TrimPrefix(line, "Admin (loopback-only): "))
			}
		}
		if adminURL != "" && strings.Contains(text, "Fail-Open edge proxy ready") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if adminURL == "" {
		cancel()
		t.Fatalf("serve without -plan did not become ready: out=%q err=%q", outBuf.String(), errBuf.String())
	}

	reloadURL := strings.TrimSuffix(adminURL, "/edge/stats") + "/edge/reload"
	req, _ := http.NewRequest(http.MethodPost, reloadURL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		cancel()
		t.Fatalf("expected 409 Conflict when -plan is unset, got %d body=%s", resp.StatusCode, string(body))
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil || payload["reloaded"] != false {
		cancel()
		t.Fatalf("unexpected 409 JSON body: %s (err=%v)", string(body), err)
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve without -plan did not shut down cleanly")
	}
}

func TestServeMultiDecoyPoolAndTarpitCLI(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	// Dead decoy #0 + healthy decoy #1 verifying comma-separated -decoy failover with POST body replay.
	deadDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadDecoyURL := deadDecoy.URL
	deadDecoy.Close()

	var (
		mu       sync.Mutex
		gotBody  string
		decoyHit int
	)
	aliveDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		decoyHit++
		gotBody = string(b)
		mu.Unlock()
		w.Header().Set("X-Backend", "decoy-secondary")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"decoy":"alive"}`))
	}))
	defer aliveDecoy.Close()

	// Find an IP whose SelectDecoyIndex on a 2-node pool is 0 (the dead decoy).
	probeProxy, err := edge.NewProxy(edge.ProxyConfig{
		OriginURL: originSrv.URL,
		DecoyURL:  deadDecoyURL + "," + aliveDecoy.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	var ipForDead string
	for i := 1; i < 250; i++ {
		cand := fmt.Sprintf("198.51.100.%d", i)
		if probeProxy.SelectDecoyIndex(cand) == 0 {
			ipForDead = cand
			break
		}
	}
	if ipForDead == "" {
		t.Fatal("failed to find IP mapping to decoy index 0")
	}

	tmpDir := t.TempDir()
	planPath := filepath.Join(tmpDir, "defense-plan.json")
	planJSON := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "cli-pool-tarpit",
		"uafg": {
			"findings": [
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"}
			]
		}
	}`
	if err := os.WriteFile(planPath, []byte(planJSON), 0644); err != nil {
		t.Fatal(err)
	}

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
			"-decoy", deadDecoyURL + " , " + aliveDecoy.URL + " , " + aliveDecoy.URL + "/",
			"-plan", planPath,
			"-allowlist", "10.0.0.0/8",
			"-tarpit-min", "20ms",
			"-tarpit-max", "40ms",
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
		t.Fatalf("serve multi-decoy did not become ready: out=%q err=%q", outBuf.String(), errBuf.String())
	}
	banner := outBuf.String()
	if !strings.Contains(banner, "(2 nodes)") || !strings.Contains(banner, "Tarpit: 20ms..40ms") {
		cancel()
		t.Fatalf("unexpected multi-decoy/tarpit banner:\n%s", banner)
	}

	// Send shadow-diverted POST -> tarpitted >=20ms, fails over from dead decoy #0 to alive decoy #1 with replayed body!
	payload := `{"cli":"multi-decoy-failover"}`
	reqStart := time.Now()
	req, _ := http.NewRequest(http.MethodPost, listenURL+"/debug/config", strings.NewReader(payload))
	req.Header.Set("X-Forwarded-For", ipForDead)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("POST /debug/config: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(reqStart)

	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Backend") != "decoy-secondary" {
		cancel()
		t.Fatalf("expected failover to decoy-secondary, got status=%d backend=%q", resp.StatusCode, resp.Header.Get("X-Backend"))
	}
	if elapsed < 18*time.Millisecond {
		cancel()
		t.Fatalf("expected tarpit delay >= 20ms, elapsed=%s", elapsed)
	}
	mu.Lock()
	if decoyHit != 1 || gotBody != payload {
		mu.Unlock()
		cancel()
		t.Fatalf("secondary decoy mismatch: hits=%d body=%q", decoyHit, gotBody)
	}
	mu.Unlock()

	// Verify admin /edge/stats and /edge/metrics reflect pool=2, failovers=1, failOpen=0, tarpit>=18ms.
	stResp, err := http.Get(adminURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	var st edge.Stats
	if err := json.Unmarshal(stBody, &st); err != nil {
		cancel()
		t.Fatal(err)
	}
	if st.DecoyPoolSize != 2 || st.DecoyErrors != 1 || st.DecoyFailovers != 1 || st.FailOpenFallbacks != 0 || st.TarpitTotalMS < 18 {
		cancel()
		t.Fatalf("unexpected multi-decoy/tarpit stats: %+v", st)
	}

	metricsURL := strings.TrimSuffix(adminURL, "/edge/stats") + "/edge/metrics"
	mResp, err := http.Get(metricsURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	if !strings.Contains(mText, `ouroboros_edge_info{version="v6.4.0",mode="enforce"} 1`) ||
		!strings.Contains(mText, "ouroboros_edge_decoy_failovers_total 1\n") ||
		!strings.Contains(mText, fmt.Sprintf("ouroboros_edge_tarpit_ms_total %d\n", st.TarpitTotalMS)) ||
		!strings.Contains(mText, "ouroboros_edge_auto_diverts_total 0\n") ||
		!strings.Contains(mText, "ouroboros_edge_burst_tracked_ips 0\n") {
		cancel()
		t.Fatalf("unexpected multi-decoy/tarpit metrics:\n%s", mText)
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve multi-decoy did not shut down cleanly")
	}
}

func writeEdgeTestPEMPair(t *testing.T, dir string, keyMode os.FileMode) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{Organization: []string{"Edge Test"}, CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "edge.crt")
	keyPath := filepath.Join(dir, "edge.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, keyMode); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestServeNativeTLSProxyEndToEnd(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "origin-tls-test")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-https-ok"))
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy-tls-test")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("decoy-https-diverted"))
	}))
	defer decoySrv.Close()

	// 1. Loose 0644 PEM key must be rejected (exit 1).
	if runtime.GOOS != "windows" {
		badCert, badKey := writeEdgeTestPEMPair(t, t.TempDir(), 0644)
		var out, errBuf bytes.Buffer
		ctxBad, cancelBad := context.WithCancel(context.Background())
		cancelBad()
		if code := run(ctxBad, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-tls-listen", "127.0.0.1:0",
			"-tls-cert", badCert,
			"-tls-key", badKey,
			"-origin", originSrv.URL,
			"-decoy", decoySrv.URL,
		}, &out, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 for 0644 -tls-key, got %d (stderr=%s)", code, errBuf.String())
		}
	}

	// 2. Valid 0600 PEM cert/key starts cleanly.
	okCert, okKey := writeEdgeTestPEMPair(t, t.TempDir(), 0600)
	{
		var out, errBuf bytes.Buffer
		ctxPEM, cancelPEM := context.WithCancel(context.Background())
		cancelPEM()
		if code := run(ctxPEM, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-tls-listen", "127.0.0.1:0",
			"-tls-cert", okCert,
			"-tls-key", okKey,
			"-origin", originSrv.URL,
			"-decoy", decoySrv.URL,
		}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "TLS Listen: https://") || !strings.Contains(out.String(), "PEM cert") {
			t.Fatalf("PEM TLS serve failed: code=%d out=%q stderr=%q", code, out.String(), errBuf.String())
		}
	}

	// 3. Live ephemeral HTTPS proxy forwards legitimate traffic to origin over real TLS.
	var out, errBuf syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-tls-listen", "127.0.0.1:0",
			"-origin", originSrv.URL,
			"-decoy", decoySrv.URL,
			"-allowlist", "",
		}, &out, &errBuf)
	}()

	var tlsURL string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Fail-Open edge proxy ready.") {
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(line, "TLS Listen: ") {
					rest := strings.TrimSpace(strings.TrimPrefix(line, "TLS Listen: "))
					tlsURL, _, _ = strings.Cut(rest, " ")
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tlsURL == "" {
		cancel()
		t.Fatalf("failed to parse TLS Listen URL:\n%s\nstderr=%s", out.String(), errBuf.String())
	}

	tlsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}
	defer tlsClient.CloseIdleConnections()

	resp, err := tlsClient.Get(strings.TrimRight(tlsURL, "/") + "/api/health")
	if err != nil {
		cancel()
		t.Fatalf("HTTPS GET /api/health via edge: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Backend") != "origin-tls-test" || string(body) != "origin-https-ok" {
		cancel()
		t.Fatalf("unexpected HTTPS origin proxy response: status=%d backend=%q body=%q", resp.StatusCode, resp.Header.Get("X-Backend"), string(body))
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected exit 0 on shutdown, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("edge TLS serve did not shut down cleanly")
	}
}

func TestServeAutoDivertBurstCLI(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("decoy-ok"))
	}))
	defer decoySrv.Close()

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
			"-allowlist", "10.0.0.0/8",
			"-auto-divert-burst", "3",
			"-auto-divert-window", "10s",
			"-auto-divert-ttl", "30s",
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
		t.Fatalf("serve auto-divert did not become ready: out=%q err=%q", outBuf.String(), errBuf.String())
	}
	banner := outBuf.String()
	if !strings.Contains(banner, "Auto-Divert Burst: threshold=3 window=10s ttl=30s") {
		cancel()
		t.Fatalf("unexpected auto-divert banner:\n%s", banner)
	}

	doReq := func(ip string) string {
		req, _ := http.NewRequest(http.MethodGet, listenURL+"/api/items", nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /api/items: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.Header.Get("X-Backend")
	}

	// Allowlist IP sends 4 requests -> all hit origin, never tracked.
	for i := 0; i < 4; i++ {
		if got := doReq("10.1.2.3"); got != "origin" {
			cancel()
			t.Fatalf("allowlist request %d diverted to %q", i, got)
		}
	}

	// External IP: reqs 1 & 2 -> origin; reqs 3 & 4 -> auto-diverted to decoy.
	for i := 1; i <= 2; i++ {
		if got := doReq("198.51.100.44"); got != "origin" {
			cancel()
			t.Fatalf("pre-threshold req %d got %q, want origin", i, got)
		}
	}
	for i := 3; i <= 4; i++ {
		if got := doReq("198.51.100.44"); got != "decoy" {
			cancel()
			t.Fatalf("post-threshold req %d got %q, want decoy", i, got)
		}
	}

	// Verify /edge/stats and /edge/metrics reflect auto-diversion counts.
	stResp, err := http.Get(adminURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	_ = stResp.Body.Close()
	var st edge.Stats
	if err := json.Unmarshal(stBody, &st); err != nil {
		cancel()
		t.Fatal(err)
	}
	if st.AllowlistBypassed != 4 || st.AutoDiverts != 2 || st.ShadowDiverted != 2 || st.BurstTrackedIPs != 1 {
		cancel()
		t.Fatalf("unexpected auto-divert CLI stats: %+v", st)
	}

	metricsURL := strings.TrimSuffix(adminURL, "/edge/stats") + "/edge/metrics"
	mResp, err := http.Get(metricsURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	if !strings.Contains(mText, `ouroboros_edge_info{version="v6.4.0",mode="enforce"} 1`) ||
		!strings.Contains(mText, "ouroboros_edge_auto_diverts_total 2\n") ||
		!strings.Contains(mText, "ouroboros_edge_burst_tracked_ips 1\n") {
		cancel()
		t.Fatalf("unexpected auto-divert CLI metrics:\n%s", mText)
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve auto-divert did not shut down cleanly")
	}
}

func TestPolicyKeyFilePermissionsAndSymlinkValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 0600 permission check is non-Windows")
	}

	tmp := t.TempDir()
	validKey := "ouroboros-edge-policy-bundle-key-0123456789abcdef"

	// 0644 policy key file must be rejected with exit code 1 and never leak key.
	widePath := filepath.Join(tmp, "wide-bundle.key")
	if err := os.WriteFile(widePath, []byte(validKey+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"serve",
		"-origin", "http://127.0.0.1:19000",
		"-decoy", "http://127.0.0.1:18080",
		"-policy-url", "http://127.0.0.1:19443/federation/bundle",
		"-policy-key-file", widePath,
	}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "0600") {
		t.Fatalf("expected exit 1 and 0600 error for 0644 policy key file, got code=%d stderr=%q", code, errBuf.String())
	}
	if strings.Contains(errBuf.String(), validKey) || strings.Contains(out.String(), validKey) {
		t.Fatal("policy key leaked in CLI output")
	}

	// Symlink policy key file must be rejected with exit code 1.
	goodPath := filepath.Join(tmp, "good-bundle.key")
	if err := os.WriteFile(goodPath, []byte(validKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(tmp, "link-bundle.key")
	if err := os.Symlink(goodPath, symPath); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	code = run(context.Background(), []string{
		"serve",
		"-origin", "http://127.0.0.1:19000",
		"-decoy", "http://127.0.0.1:18080",
		"-policy-url", "http://127.0.0.1:19443/federation/bundle",
		"-policy-key-file", symPath,
	}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "symlink") {
		t.Fatalf("expected exit 1 and symlink error, got code=%d stderr=%q", code, errBuf.String())
	}
}

func TestServePolicyURLPureAndFallbackWithRealFederationHub(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("decoy-ok"))
	}))
	defer decoySrv.Close()

	fedKey := []byte("ouroboros-v60-fed-shared-key-0123456789abcdef")
	bundleKey := []byte("ouroboros-v60-bundle-hmac-key-0123456789abcdef")

	makePlan := func(runID, route string) []byte {
		return []byte(fmt.Sprintf(`{
			"schema_version": "defense-plan-v1.0",
			"run_id": %q,
			"uafg": {
				"findings": [
					{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":%q,"param":"q","exploit_pattern":"(?i)evil"}
				]
			}
		}`, runID, route))
	}

	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "bundle.key")
	if err := os.WriteFile(keyPath, append(append([]byte(nil), bundleKey...), '\n'), 0600); err != nil {
		t.Fatal(err)
	}

	waitReady := func(t *testing.T, outBuf *syncBuffer, cancel context.CancelFunc) (string, string) {
		t.Helper()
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
				return listenURL, adminURL
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		t.Fatalf("serve did not become ready: out=%q", outBuf.String())
		return "", ""
	}

	getStats := func(t *testing.T, adminURL string) edge.Stats {
		t.Helper()
		resp, err := http.Get(adminURL)
		if err != nil {
			t.Fatalf("GET %s: %v", adminURL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", adminURL, resp.StatusCode, string(body))
		}
		var st edge.Stats
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatalf("decode stats: %v", err)
		}
		return st
	}

	doProxy := func(t *testing.T, listenURL, path string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, listenURL+path, nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	t.Run("pure_policy_url_unblocked_startup_and_hot_switch", func(t *testing.T) {
		hub, err := federation.NewHub(federation.Config{
			NodeID:    "fed-node-1",
			SharedKey: fedKey,
		})
		if err != nil {
			t.Fatalf("federation.NewHub: %v", err)
		}
		if err := hub.SetBundleAuthKey(bundleKey); err != nil {
			t.Fatalf("SetBundleAuthKey: %v", err)
		}
		hubSrv := httptest.NewServer(hub.Handler())
		defer hubSrv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var outBuf, errBuf syncBuffer
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- run(ctx, []string{
				"serve",
				"-listen", "127.0.0.1:0",
				"-admin", "127.0.0.1:0",
				"-origin", originSrv.URL,
				"-decoy", decoySrv.URL,
				"-policy-url", hubSrv.URL + federation.BundlePath,
				"-policy-key-file", keyPath,
				"-policy-poll", "1s",
				"-trust-proxy",
				"-allowlist", "",
			}, &outBuf, &errBuf)
		}()

		// 1. Even with no bundle published on hub (404), edge starts immediately Fail-Open.
		listenURL, adminURL := waitReady(t, &outBuf, cancel)
		if !strings.Contains(outBuf.String(), "Policy Bundle: ") {
			cancel()
			t.Fatalf("missing Policy Bundle banner line: %s", outBuf.String())
		}
		if code := doProxy(t, listenURL, "/api/v1/secret?q=evil"); code != http.StatusOK {
			cancel()
			t.Fatalf("Fail-Open before bundle publish: got %d, want 200", code)
		}

		// Wait for initial pull attempt (404 -> policy_reload_errors >= 1, bundle_rejections == 0).
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			st := getStats(t, adminURL)
			if st.BundlePulls >= 1 && st.PolicyReloadErrors >= 1 {
				if st.BundleRevision != 0 || st.BundleRejections != 0 {
					cancel()
					t.Fatalf("unexpected pre-publish stats: %+v", st)
				}
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		// 2. Publish signed rev 1 bundle to real federation.Hub -> edge pulls via HMAC auth and enforces /api/v1/secret.
		b1, raw1, err := bundle.Sign(makePlan("hub-rev-1", "/api/v1/secret"), bundleKey, bundle.SignOptions{
			Revision: 1,
			Issuer:   "ouroboros-bridge",
			TTL:      time.Hour,
		})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if err := hub.SetBundleBytes(raw1, b1.Revision, b1.BundleID); err != nil {
			cancel()
			t.Fatalf("hub.SetBundleBytes rev1: %v", err)
		}

		deadline = time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if getStats(t, adminURL).BundleRevision == 1 {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if st := getStats(t, adminURL); st.BundleRevision != 1 || st.BundleRejections != 0 {
			cancel()
			t.Fatalf("expected bundle_revision=1 after hub publish, got %+v (stderr=%s)", st, errBuf.String())
		}
		if code := doProxy(t, listenURL, "/api/v1/secret?q=evil"); code != http.StatusForbidden {
			cancel()
			t.Fatalf("after rev1: /api/v1/secret?q=evil got %d, want 403", code)
		}
		if code := doProxy(t, listenURL, "/api/v2/admin?q=evil"); code != http.StatusOK {
			cancel()
			t.Fatalf("after rev1: /api/v2/admin?q=evil got %d, want 200", code)
		}

		// Verify live /edge/metrics reflects v6.4.0 and bundle_revision 1.
		metricsURL := strings.TrimSuffix(adminURL, "/edge/stats") + "/edge/metrics"
		mResp, err := http.Get(metricsURL)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		mBody, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		mText := string(mBody)
		if !strings.Contains(mText, `ouroboros_edge_info{version="v6.4.0",mode="enforce"} 1`) ||
			!strings.Contains(mText, "ouroboros_edge_bundle_revision 1\n") ||
			!strings.Contains(mText, "ouroboros_edge_bundle_rejections_total 0\n") {
			cancel()
			t.Fatalf("unexpected live bundle metrics:\n%s", mText)
		}

		// 3. Publish signed rev 2 bundle -> edge hot-switches enforcement atomically.
		b2, raw2, err := bundle.Sign(makePlan("hub-rev-2", "/api/v2/admin"), bundleKey, bundle.SignOptions{
			Revision: 2,
			Issuer:   "ouroboros-bridge",
			TTL:      time.Hour,
		})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if err := hub.SetBundleBytes(raw2, b2.Revision, b2.BundleID); err != nil {
			cancel()
			t.Fatalf("hub.SetBundleBytes rev2: %v", err)
		}

		deadline = time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if getStats(t, adminURL).BundleRevision == 2 {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		if st := getStats(t, adminURL); st.BundleRevision != 2 || st.BundleRejections != 0 {
			cancel()
			t.Fatalf("expected bundle_revision=2, got %+v", st)
		}
		if code := doProxy(t, listenURL, "/api/v1/secret?q=evil"); code != http.StatusOK {
			cancel()
			t.Fatalf("after rev2: /api/v1/secret?q=evil got %d, want 200", code)
		}
		if code := doProxy(t, listenURL, "/api/v2/admin?q=evil"); code != http.StatusForbidden {
			cancel()
			t.Fatalf("after rev2: /api/v2/admin?q=evil got %d, want 403", code)
		}

		// Verify zero HMAC key leakage in CLI output.
		if strings.Contains(outBuf.String(), string(bundleKey)) || strings.Contains(errBuf.String(), string(bundleKey)) {
			cancel()
			t.Fatal("bundle HMAC key leaked in CLI output")
		}
		if hub.ClusterSummary().AuthFailures != 0 {
			cancel()
			t.Fatalf("real federation.Hub reported authFailures=%d, want 0", hub.ClusterSummary().AuthFailures)
		}

		cancel()
		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("serve pure -policy-url did not shut down cleanly")
		}
	})

	t.Run("plan_fallback_plus_policy_url_override", func(t *testing.T) {
		hub, err := federation.NewHub(federation.Config{
			NodeID:    "fed-node-2",
			SharedKey: bundleKey,
		})
		if err != nil {
			t.Fatalf("federation.NewHub: %v", err)
		}
		b1, raw1, err := bundle.Sign(makePlan("remote-override", "/remote-override"), bundleKey, bundle.SignOptions{
			Revision: 1,
			TTL:      time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := hub.SetBundleBytes(raw1, b1.Revision, b1.BundleID); err != nil {
			t.Fatal(err)
		}
		hubSrv := httptest.NewServer(hub.Handler())
		defer hubSrv.Close()

		localPlan := filepath.Join(tmpDir, "local-fallback.json")
		if err := os.WriteFile(localPlan, makePlan("local-fallback", "/local-only"), 0644); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var outBuf, errBuf syncBuffer
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- run(ctx, []string{
				"serve",
				"-listen", "127.0.0.1:0",
				"-admin", "127.0.0.1:0",
				"-origin", originSrv.URL,
				"-decoy", decoySrv.URL,
				"-plan", localPlan,
				"-policy-url", hubSrv.URL + federation.BundlePath,
				"-policy-key-file", keyPath,
				"-policy-poll", "1s",
				"-trust-proxy",
				"-allowlist", "",
			}, &outBuf, &errBuf)
		}()

		listenURL, adminURL := waitReady(t, &outBuf, cancel)
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if getStats(t, adminURL).BundleRevision == 1 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if st := getStats(t, adminURL); st.BundleRevision != 1 {
			cancel()
			t.Fatalf("remote signed bundle did not override local plan: %+v", st)
		}
		if code := doProxy(t, listenURL, "/remote-override?q=evil"); code != http.StatusForbidden {
			cancel()
			t.Fatalf("remote override rule not enforced: got %d, want 403", code)
		}
		if code := doProxy(t, listenURL, "/local-only?q=evil"); code != http.StatusOK {
			cancel()
			t.Fatalf("local fallback rule should be superseded by remote bundle: got %d, want 200", code)
		}

		cancel()
		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("serve plan+policy-url did not shut down cleanly")
		}
	})
}
