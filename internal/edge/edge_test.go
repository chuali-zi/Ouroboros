package edge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/server"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

const testConsoleKey = "edge-unit-test-console-key-0123456789abcdef012345"

func newTestDecoyAndConsole(t *testing.T) (*engine.Store, *httptest.Server, *httptest.Server, *scene.World) {
	t.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatalf("scene.Compile: %v", err)
	}
	lim := engine.Defaults()
	lim.TrustProxy = true
	lim.DelayMin = 0
	lim.DelayMax = 0
	store, err := engine.New(w, lim, engine.Options{
		InstanceSecret:   []byte("edge-test-instance-secret-012345"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	decoySrv := httptest.NewServer(site.New(store))
	t.Cleanup(decoySrv.Close)

	cons, err := console.New(store, decoySrv.URL+"/", testConsoleKey, "v7.0.0-test")
	if err != nil {
		t.Fatalf("console.New: %v", err)
	}
	consoleSrv := httptest.NewServer(cons)
	t.Cleanup(consoleSrv.Close)

	return store, decoySrv, consoleSrv, w
}

func compileBridgeFixture(t *testing.T) *bridge.EmitResult {
	t.Helper()
	testdata := filepath.Join("..", "bridge", "testdata")
	raw, err := bridge.LoadSources(
		filepath.Join(testdata, "sample.bundle.json"),
		filepath.Join(testdata, "sample.defense-report.json"),
		"",
	)
	if err != nil {
		t.Fatalf("bridge.LoadSources: %v", err)
	}
	res, err := bridge.Compile(raw, bridge.CompileOptions{})
	if err != nil {
		t.Fatalf("bridge.Compile: %v", err)
	}
	return res
}

func TestPolicyLoadValidationAndSymlinkRejection(t *testing.T) {
	res := compileBridgeFixture(t)
	dir := t.TempDir()
	if _, err := bridge.WriteArtifacts(res, dir); err != nil {
		t.Fatalf("bridge.WriteArtifacts: %v", err)
	}

	// Load from directory -> automatically resolves defense-plan.json AND sibling scenario.json token_prefix.
	polDir, err := LoadPolicyFile(dir)
	if err != nil {
		t.Fatalf("LoadPolicyFile(dir): %v", err)
	}
	if polDir.SchemaVersion != "defense-plan-v1.0" {
		t.Fatalf("unexpected schema_version: %q", polDir.SchemaVersion)
	}
	if polDir.TokenPrefix == "" || polDir.TokenPrefix != res.CompiledWorld.TokenPrefix() {
		t.Fatalf("expected sibling scenario token_prefix %q, got %q", res.CompiledWorld.TokenPrefix(), polDir.TokenPrefix)
	}
	if len(polDir.VirtualPatches) == 0 || len(polDir.ShadowDiverts) == 0 {
		t.Fatalf("expected both virtual_patches and shadow_diverts from fixture, got vp=%d sd=%d", len(polDir.VirtualPatches), len(polDir.ShadowDiverts))
	}

	// Load directly from defense-plan.json file.
	polFile, err := LoadPolicyFile(filepath.Join(dir, "defense-plan.json"))
	if err != nil {
		t.Fatalf("LoadPolicyFile(file): %v", err)
	}
	if polFile.RunID != polDir.RunID || len(polFile.VirtualPatches) != len(polDir.VirtualPatches) {
		t.Fatalf("directory vs file load mismatch")
	}

	// Symlink rejection (both file symlink and dir symlink).
	symFile := filepath.Join(t.TempDir(), "link-plan.json")
	if err := os.Symlink(filepath.Join(dir, "defense-plan.json"), symFile); err != nil {
		t.Fatalf("os.Symlink file: %v", err)
	}
	if _, err := LoadPolicyFile(symFile); err == nil {
		t.Fatal("expected error loading symlink policy file")
	}

	symDir := filepath.Join(t.TempDir(), "link-dir")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatalf("os.Symlink dir: %v", err)
	}
	if _, err := LoadPolicyFile(symDir); err == nil {
		t.Fatal("expected error loading symlink policy directory")
	}

	// Quarantined findings MUST be ignored even if placed inside uafg.findings.
	quarantinePlan := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "q-test",
		"token_prefix": "ab",
		"allowlist": ["10.0.0.0/24", "192.0.2.5", "::ffff:198.51.100.9", "2001:db8::1"],
		"uafg": {
			"findings": [
				{
					"finding_id": "Q-1",
					"disposition": "quarantined",
					"action_class": "virtual_patch",
					"route_path": "/should-not-enforce",
					"exploit_pattern": "bad"
				},
				{
					"finding_id": "VP-1",
					"disposition": "accepted",
					"action_class": "virtual_patch",
					"route_path": "/api/items",
					"param": "id",
					"methods": ["get"],
					"exploit_pattern": "(?i)union\\s+select"
				},
				{
					"finding_id": "SD-1",
					"disposition": "accepted",
					"action_class": "shadow_divert",
					"route_path": "/debug/config",
					"vuln_type": "secret_leak",
					"exploit_pattern": "(?i)unused"
				}
			]
		}
	}`
	qPol, err := LoadPolicyBytes([]byte(quarantinePlan))
	if err != nil {
		t.Fatalf("LoadPolicyBytes(quarantinePlan): %v", err)
	}
	if qPol.QuarantinedSkipped != 1 || len(qPol.VirtualPatches) != 1 || len(qPol.ShadowDiverts) != 1 {
		t.Fatalf("unexpected counts: quarantined=%d vp=%d sd=%d", qPol.QuarantinedSkipped, len(qPol.VirtualPatches), len(qPol.ShadowDiverts))
	}
	if !qPol.ShadowDiverts[0].ExactHoneypot {
		t.Fatal("expected secret_leak without param to be marked ExactHoneypot")
	}

	// Allowlist IP normalization & matching.
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"10.0.0.42", true},
		{"::ffff:10.0.0.42", true},
		{"192.0.2.5", true},
		{"198.51.100.9", true},
		{"2001:db8::1", true},
		{"10.0.1.1", false},
		{"not-an-ip", false},
	} {
		if got := qPol.IsAllowlisted(tc.ip); got != tc.want {
			t.Errorf("IsAllowlisted(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	// Error cases: empty, invalid UTF-8, missing schema_version, invalid regex, >512 regex, invalid CIDR.
	longRegex := strings.Repeat("a", MaxExploitPatternBytes+1)
	badCases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"invalid-utf8", []byte{0xff, 0xfe, '{', '}'}},
		{"bad-json", []byte("{not json")},
		{"missing-schema", []byte(`{"run_id":"x"}`)},
		{"bad-allowlist", []byte(`{"schema_version":"v1","allowlist":["999.999.999.999"]}`)},
		{"bad-regex", []byte(`{"schema_version":"v1","uafg":{"findings":[{"finding_id":"1","disposition":"accepted","action_class":"virtual_patch","route_path":"/a","exploit_pattern":"[unclosed"}]}}`)},
		{"oversized-regex", []byte(fmt.Sprintf(`{"schema_version":"v1","uafg":{"findings":[{"finding_id":"1","disposition":"accepted","action_class":"virtual_patch","route_path":"/a","exploit_pattern":%q}]}}`, longRegex))},
		{"bad-route", []byte(`{"schema_version":"v1","uafg":{"findings":[{"finding_id":"1","disposition":"accepted","action_class":"virtual_patch","route_path":"no-slash","exploit_pattern":"foo"}]}}`)},
		{"root-vpatch-no-regex", []byte(`{"schema_version":"v1","uafg":{"findings":[{"finding_id":"1","disposition":"accepted","action_class":"virtual_patch","route_path":"/"}]}}`)},
	}
	for _, tc := range badCases {
		if _, err := LoadPolicyBytes(tc.raw); err == nil {
			t.Errorf("expected error for case %s", tc.name)
		}
	}
}

func TestBreakerSlidingWindowAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	b := NewBreaker(3, 300*time.Second, func() time.Time { return now })

	if !b.AllowDivert("198.51.100.1") || !b.AllowDivert("198.51.100.2") || !b.AllowDivert("198.51.100.3") {
		t.Fatal("first 3 unique IPs should be allowed")
	}
	if b.IsOpen() || b.UniqueCount() != 3 {
		t.Fatalf("expected closed breaker with 3 unique IPs, got open=%v count=%d", b.IsOpen(), b.UniqueCount())
	}

	// Already-tracked IP refreshes timestamp without tripping breaker.
	now = now.Add(10 * time.Second)
	if !b.AllowDivert("198.51.100.1") {
		t.Fatal("already-tracked IP should remain allowed")
	}
	if b.IsOpen() {
		t.Fatal("breaker should stay closed on tracked IP refresh")
	}

	// 4th unique IP trips the breaker Fail-Open.
	if b.AllowDivert("198.51.100.4") {
		t.Fatal("4th unique IP should trip breaker and return false")
	}
	if !b.IsOpen() {
		t.Fatal("expected breaker to be open")
	}

	// While open, even previously-tracked IPs degrade Fail-Open.
	now = now.Add(60 * time.Second)
	if b.AllowDivert("198.51.100.1") {
		t.Fatal("tracked IP must return false while breaker is open")
	}

	// Advance past cooldown window -> breaker closes and old entries prune.
	now = now.Add(250 * time.Second) // total 310s since trip
	if b.IsOpen() {
		t.Fatal("expected breaker to recover after cooldown window")
	}
	if b.UniqueCount() != 0 {
		t.Fatalf("expected expired IPs pruned, got %d", b.UniqueCount())
	}
	if !b.AllowDivert("198.51.100.99") {
		t.Fatal("expected breaker to allow new IP after recovery")
	}
}

func TestVerdictCacheTTLEvictionAndConcurrency(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	cache := NewVerdictCache(30*time.Second, 2, clock)
	cache.Set("198.51.100.1", engine.Verdict{IP: "198.51.100.1", Found: true, RecommendedTier: "L3", CorrelatedIPs: []string{"198.51.100.1"}})
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	cache.Set("198.51.100.2", engine.Verdict{IP: "198.51.100.2", Found: true, RecommendedTier: "L4"})

	got, ok := cache.Get("198.51.100.1")
	if !ok || got.RecommendedTier != "L3" {
		t.Fatalf("cache hit failed: ok=%v v=%+v", ok, got)
	}
	// Mutating returned slice must not affect cached value.
	got.CorrelatedIPs[0] = "mutated"
	got2, _ := cache.Get("198.51.100.1")
	if got2.CorrelatedIPs[0] != "198.51.100.1" {
		t.Fatal("VerdictCache failed to clone CorrelatedIPs")
	}

	// Insert 3rd entry at capacity=2 -> evicts oldest (198.51.100.1).
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	cache.Set("198.51.100.3", engine.Verdict{IP: "198.51.100.3", Found: true, RecommendedTier: "L4"})
	if cache.Len() != 2 {
		t.Fatalf("expected len 2, got %d", cache.Len())
	}
	if _, ok := cache.Get("198.51.100.1"); ok {
		t.Fatal("expected oldest entry 198.51.100.1 evicted")
	}

	// Advance past TTL -> entries expire.
	mu.Lock()
	now = now.Add(40 * time.Second)
	mu.Unlock()
	if cache.Len() != 0 {
		t.Fatalf("expected all entries expired, got %d", cache.Len())
	}

	// Concurrent -race stress test.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ip := fmt.Sprintf("198.51.100.%d", (id*10+i)%5+1)
				cache.Set(ip, engine.Verdict{IP: ip, Found: true, RecommendedTier: "L3"})
				_, _ = cache.Get(ip)
				_ = cache.Len()
			}
		}(g)
	}
	wg.Wait()
}

func TestProxyPipelineEndToEnd(t *testing.T) {
	store, decoySrv, consoleSrv, world := newTestDecoyAndConsole(t)

	var (
		originMu      sync.Mutex
		originHits    int
		lastOriginReq struct {
			Host string
			Path string
			XFF  string
			XRI  string
			Hdrs http.Header
		}
	)
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originMu.Lock()
		originHits++
		lastOriginReq.Host = r.Host
		lastOriginReq.Path = r.URL.RequestURI()
		lastOriginReq.XFF = r.Header.Get("X-Forwarded-For")
		lastOriginReq.XRI = r.Header.Get("X-Real-IP")
		lastOriginReq.Hdrs = r.Header.Clone()
		originMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Backend", "prod-origin")
		_, _ = w.Write([]byte(`{"backend":"origin","ok":true}`))
	}))
	defer originSrv.Close()

	planJSON := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "edge-e2e",
		"allowlist": ["10.10.0.0/24"],
		"uafg": {
			"findings": [
				{
					"finding_id": "VP-SQLI",
					"disposition": "accepted",
					"action_class": "virtual_patch",
					"host": "app.example.test",
					"route_path": "/v2/products",
					"param": "category",
					"methods": ["GET"],
					"vuln_type": "sqli",
					"exploit_pattern": "(?i)(union\\s+select|'\\s*or\\s*'1'='1)"
				},
				{
					"finding_id": "VP-ROBUST",
					"disposition": "accepted",
					"action_class": "virtual_patch",
					"route_path": "/shop/",
					"param": "rating_filter",
					"methods": ["GET"],
					"vuln_type": "robustness_500",
					"exploit_pattern": "(?i)(?:^|&)rating_filter(?:\\[|%5b)"
				},
				{
					"finding_id": "SD-XSS",
					"disposition": "accepted",
					"action_class": "shadow_divert",
					"route_path": "/catalog/search",
					"param": "q",
					"vuln_type": "reflected_xss",
					"exploit_pattern": "(?i)<script|(%3c|<)script"
				},
				{
					"finding_id": "SD-LURE",
					"disposition": "accepted",
					"action_class": "shadow_divert",
					"route_path": "/debug/config",
					"vuln_type": "secret_leak",
					"exploit_pattern": "(?i)unused"
				}
			]
		}
	}`
	pol, err := LoadPolicyBytes([]byte(planJSON))
	if err != nil {
		t.Fatalf("LoadPolicyBytes: %v", err)
	}

	consClient, err := NewConsoleClient(consoleSrv.URL, testConsoleKey, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("NewConsoleClient: %v", err)
	}
	defer consClient.CloseIdleConnections()

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:          originSrv.URL,
		DecoyURL:           decoySrv.URL,
		Policy:             pol,
		Console:            consClient,
		Mode:               ModeEnforce,
		VirtualPatchStatus: http.StatusForbidden,
		TokenPrefix:        world.TokenPrefix(),
		TrustProxy:         true,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	doEdge := func(method, host, path, ip string, extraHdr map[string]string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, edgeSrv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-Ouroboros-Inject", "must-be-stripped")
		for k, v := range extraHdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(body)
	}

	// 1. Benign pass-through -> origin (with Host preserved & X-Ouroboros-* stripped).
	resp, body := doEdge("GET", "app.example.test", "/v2/products?category=books", "198.51.100.11", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "prod-origin" || !strings.Contains(body, `"origin"`) {
		t.Fatalf("benign pass-through failed: status=%d body=%s", resp.StatusCode, body)
	}
	originMu.Lock()
	if lastOriginReq.Host != "app.example.test" || lastOriginReq.XFF != "198.51.100.11" || lastOriginReq.XRI != "198.51.100.11" {
		t.Fatalf("origin forwarding mismatch: %+v", lastOriginReq)
	}
	for k := range lastOriginReq.Hdrs {
		if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
			t.Fatalf("leaked X-Ouroboros header %q to origin", k)
		}
	}
	originMu.Unlock()

	// 2. Allowlist bypass -> even SQLi payload from 10.10.0.5 goes straight to origin.
	resp, _ = doEdge("GET", "app.example.test", "/v2/products?category=1%27+OR+%271%27%3D%271", "10.10.0.5", nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("allowlist bypass failed: status=%d backend=%q", resp.StatusCode, resp.Header.Get("X-Backend"))
	}

	// 3. Virtual-Patch blocks SQLi and robustness array param in enforce mode (403 OpSec-clean).
	resp, body = doEdge("GET", "app.example.test", "/v2/products?category=1%27+OR+%271%27%3D%271", "198.51.100.12", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 virtual patch for SQLi, got %d body=%s", resp.StatusCode, body)
	}
	if strings.TrimSpace(body) != `{"error":"request_blocked","status":403}` {
		t.Fatalf("unexpected virtual patch body: %q", body)
	}
	for _, forbidden := range []string{"helios", "hl_sid", "hlia", "ouroboros"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Fatalf("virtual patch body leaked %q", forbidden)
		}
	}

	resp, _ = doEdge("GET", "app.example.test", "/shop/?rating_filter[]=1", "198.51.100.13", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 virtual patch for rating_filter[], got %d", resp.StatusCode)
	}

	// 4. Shadow-Diversion via ExactHoneypot (/debug/config) & ExploitRegex (/catalog/search/4?q=<script>) -> real site.New(store) decoy!
	resp, body = doEdge("GET", "app.example.test", "/debug/config", "198.51.100.20", nil)
	if resp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatalf("expected /debug/config diverted to decoy, but hit origin")
	}
	for k := range resp.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
			t.Fatalf("decoy response leaked %q", k)
		}
	}
	// Verify Ouroboros store recorded the campaign under the real client IP 198.51.100.20!
	if v := store.VerdictForIP("198.51.100.20"); !v.Found {
		t.Fatalf("expected Ouroboros store to observe shadow-diverted IP 198.51.100.20, got %+v", v)
	}

	// Benign /catalog/search/4?q=shoes -> origin; XSS payload -> decoy!
	resp, _ = doEdge("GET", "app.example.test", "/catalog/search/4?q=shoes", "198.51.100.21", nil)
	if resp.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("expected benign /catalog/search/4 to go to origin")
	}
	resp, _ = doEdge("GET", "app.example.test", "/catalog/search/4?q=%3Cscript%3Ealert(1)%3C/script%3E", "198.51.100.22", nil)
	if resp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatalf("expected XSS /catalog/search/4 diverted to decoy")
	}

	// 5. HoneyToken cross-worker diversion via real console.New(...):
	// Mint a real HoneyToken for worker 1 (198.51.100.30) in Ouroboros store.
	var mintedToken string
	_, err = store.Execute(engine.RequestMeta{
		IP:        "198.51.100.30",
		UserAgent: "worker-1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		rawTok, _, _ := tx.MintLureToken(scene.ChannelEnv, "env-lure", 0)
		mintedToken = rawTok
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil || mintedToken == "" {
		t.Fatalf("failed to mint real HoneyToken: err=%v tok=%q", err, mintedToken)
	}

	// Worker 2 (203.0.113.42, brand new IP!) presents the HoneyToken via Bearer -> diverted to decoy!
	resp, _ = doEdge("GET", "app.example.test", "/api/v1/services", "203.0.113.42", map[string]string{
		"Authorization": "Bearer " + mintedToken,
	})
	if resp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatalf("expected worker-2 carrying valid HoneyToken to be shadow-diverted to decoy")
	}

	// Worker 3 (203.0.113.43) presents HoneyToken in Cookie (ak_ format) -> diverted!
	resp, _ = doEdge("GET", "app.example.test", "/profile", "203.0.113.43", map[string]string{
		"Cookie": "session=ok; " + world.CookieName() + "=ak_" + mintedToken,
	})
	if resp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatalf("expected worker-3 carrying Cookie ak_ HoneyToken to be shadow-diverted to decoy")
	}

	// Worker 4 (203.0.113.44) presents forged token matching prefix shape -> VerifyToken Valid=false -> origin!
	forged := world.TokenPrefix() + "_" + strings.Repeat("A", 32)
	resp, _ = doEdge("GET", "app.example.test", "/profile", "203.0.113.44", map[string]string{
		"Authorization": "Bearer " + forged,
	})
	if resp.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("expected forged token to pass through to origin, not decoy")
	}

	// 6. L3/L4 Verdict Shadow-Diversion via real console.New(...):
	// Advance attacker IP 198.51.100.77 to L3/L4 by redeeming the minted token.
	_, err = store.Execute(engine.RequestMeta{
		IP:             "198.51.100.77",
		UserAgent:      "worker-l4",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: mintedToken,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "exchange")
		return engine.ActionResult{Status: 200, RouteKind: "api_exchange", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatalf("store.Execute L4 advance: %v", err)
	}
	v77 := store.VerdictForIP("198.51.100.77")
	if !v77.Found || (v77.RecommendedTier != "L3" && v77.RecommendedTier != "L4") {
		t.Fatalf("expected 198.51.100.77 at L3/L4, got %+v", v77)
	}

	// Completely benign path "/" from 198.51.100.77 with NO token -> diverted solely by L3/L4 verdict!
	resp, _ = doEdge("GET", "app.example.test", "/", "198.51.100.77", nil)
	if resp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatalf("expected L3/L4 attacker IP 198.51.100.77 diverted to decoy on benign path")
	}

	// Verify stats consistency.
	st := proxy.Stats()
	if st.Mode != ModeEnforce || st.AllowlistBypassed != 1 || st.VirtualPatched != 2 || st.ShadowDiverted != 5 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if st.BreakerOpen || st.DecoyErrors != 0 || st.FailOpenFallbacks != 0 {
		t.Fatalf("unexpected error/breaker stats: %+v", st)
	}
}

func TestProxyAlertOnlyModeAnd400Status(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer originSrv.Close()

	decoyHits := atomic.Int64{}
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"uafg": {
			"findings": [
				{
					"finding_id": "VP-1",
					"disposition": "accepted",
					"action_class": "virtual_patch",
					"route_path": "/v2/products",
					"param": "category",
					"exploit_pattern": "(?i)union\\s+select"
				},
				{
					"finding_id": "SD-1",
					"disposition": "accepted",
					"action_class": "shadow_divert",
					"route_path": "/debug/config",
					"vuln_type": "secret_leak"
				}
			]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	// alert-only mode: counts virtual_patched, NEVER blocks, NEVER diverts to decoy!
	alertProxy, err := NewProxy(ProxyConfig{
		OriginURL: originSrv.URL,
		DecoyURL:  decoySrv.URL,
		Policy:    pol,
		Mode:      ModeAlertOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	alertSrv := httptest.NewServer(alertProxy)
	defer alertSrv.Close()

	resp, err := http.Get(alertSrv.URL + "/v2/products?category=UNION+SELECT+1")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("alert-only virtual patch should pass through to origin, got %d", resp.StatusCode)
	}

	resp, err = http.Get(alertSrv.URL + "/debug/config")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "prod-origin" || decoyHits.Load() != 0 {
		t.Fatalf("alert-only shadow divert should pass through to origin, decoyHits=%d", decoyHits.Load())
	}

	st := alertProxy.Stats()
	if st.Mode != ModeAlertOnly || st.VirtualPatched != 1 || st.OriginForwarded != 2 || st.ShadowDiverted != 0 {
		t.Fatalf("unexpected alert-only stats: %+v", st)
	}

	// enforce mode with VirtualPatchStatus=400.
	vp400Proxy, err := NewProxy(ProxyConfig{
		OriginURL:          originSrv.URL,
		DecoyURL:           decoySrv.URL,
		Policy:             pol,
		Mode:               ModeEnforce,
		VirtualPatchStatus: http.StatusBadRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	vp400Srv := httptest.NewServer(vp400Proxy)
	defer vp400Srv.Close()

	resp, err = http.Get(vp400Srv.URL + "/v2/products?category=UNION+SELECT+1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || strings.TrimSpace(string(body)) != `{"error":"request_blocked","status":400}` {
		t.Fatalf("expected 400 request_blocked, got %d %q", resp.StatusCode, string(body))
	}
}

func TestProxyGenericTokenPrefixAutoDetection(t *testing.T) {
	store, decoySrv, consoleSrv, _ := newTestDecoyAndConsole(t)

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	// Mint JWT HoneyToken for worker 1.
	var jwtTok string
	_, err := store.Execute(engine.RequestMeta{
		IP: "198.51.100.50", UserAgent: "u", Method: "GET", Path: "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		raw, _, _ := tx.MintLureToken(scene.ChannelEnv, "env", 0)
		jwtTok = tx.FormatToken(scene.TokenFormatJWT, raw, "svc-worker")
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil || jwtTok == "" {
		t.Fatalf("mint JWT failed: %v", err)
	}

	consClient, err := NewConsoleClient(consoleSrv.URL, testConsoleKey, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer consClient.CloseIdleConnections()

	// TokenPrefix intentionally unset -> generic matcher extracts JWT jti!
	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Console:    consClient,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	req, _ := http.NewRequest("GET", edgeSrv.URL+"/api/v1/services", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.88")
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatal("expected JWT HoneyToken auto-detected without TokenPrefix and diverted to decoy")
	}

	// Query param token without TokenPrefix.
	req2, _ := http.NewRequest("GET", edgeSrv.URL+"/status?token="+jwtTok, nil)
	req2.Header.Set("X-Forwarded-For", "203.0.113.89")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.Header.Get("X-Backend") == "prod-origin" {
		t.Fatal("expected query JWT HoneyToken auto-detected and diverted to decoy")
	}
}

func TestSSECacheWarmingAndCleanShutdown(t *testing.T) {
	var (
		verdictRPCCount atomic.Int64
		sseConnects     atomic.Int64
		pushCh          = make(chan engine.Verdict, 8)
		dropFirst       = make(chan struct{})
		dropOnce        sync.Once
	)

	// Spec-conformant mock Console implementing Track 1's exact SSE wire format (#91 §1.3).
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testConsoleKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/control/verdict" {
			verdictRPCCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.Verdict{
				IP:              r.URL.Query().Get("ip"),
				Found:           false,
				RecommendedTier: "L1",
				Action:          "observe",
			})
			return
		}
		if r.URL.Path != "/control/verdicts/stream" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		connNum := sseConnects.Add(1)
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		_, _ = fmt.Fprint(w, "event: ready\ndata: {\"status\":\"streaming\",\"active_campaigns\":1}\n\n")
		_, _ = fmt.Fprint(w, ": keepalive\n\n")
		if connNum == 1 {
			initV, _ := json.Marshal(engine.Verdict{
				IP:              "198.51.100.200",
				Found:           true,
				CampaignID:      "abcdef123456",
				RecommendedTier: "L4",
				Action:          "contain",
			})
			_, _ = fmt.Fprintf(w, "event: verdict\ndata: %s\n\n", initV)
		}
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-dropFirst:
				if connNum == 1 {
					return
				}
			case v := <-pushCh:
				b, _ := json.Marshal(v)
				_, _ = fmt.Fprintf(w, "event: verdict\ndata: %s\n\n", b)
				flusher.Flush()
			}
		}
	}))
	defer sseSrv.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	baseGoroutines := runtime.NumGoroutine()

	client, err := NewConsoleClient(sseSrv.URL, testConsoleKey, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	stopSSE := client.StartSSE(context.Background())

	// Wait until SSE ready + initial verdict warmed into cache.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if client.SSEConnected() {
			if v, ok := client.Cache().Get("198.51.100.200"); ok && v.RecommendedTier == "L4" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !client.SSEConnected() {
		stopSSE()
		t.Fatal("SSE client did not connect")
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Console:    client,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		stopSSE()
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	if !proxy.Stats().SSEConnected {
		stopSSE()
		t.Fatal("expected Proxy.Stats().SSEConnected == true")
	}

	// Hit edge from SSE-warmed IP -> must divert with ZERO /control/verdict RPC calls!
	req, _ := http.NewRequest("GET", edgeSrv.URL+"/any-path", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.200")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		stopSSE()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Backend") != "decoy" {
		stopSSE()
		t.Fatalf("expected SSE-warmed IP diverted to decoy, got backend=%q", resp.Header.Get("X-Backend"))
	}
	if verdictRPCCount.Load() != 0 {
		stopSSE()
		t.Fatalf("expected 0 /control/verdict RPC calls for SSE-warmed IP, got %d", verdictRPCCount.Load())
	}

	// Drop first stream -> verify automatic reconnect & live pushed verdict caching.
	dropOnce.Do(func() { close(dropFirst) })
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !(sseConnects.Load() >= 2 && client.SSEConnected()) {
		time.Sleep(15 * time.Millisecond)
	}
	if sseConnects.Load() < 2 || !client.SSEConnected() {
		stopSSE()
		t.Fatalf("expected SSE auto-reconnect, connects=%d connected=%v", sseConnects.Load(), client.SSEConnected())
	}

	pushCh <- engine.Verdict{
		IP:              "198.51.100.201",
		Found:           true,
		RecommendedTier: "L3",
		Action:          "shadow_divert",
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := client.Cache().Get("198.51.100.201"); ok && v.RecommendedTier == "L3" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if v, ok := client.Cache().Get("198.51.100.201"); !ok || v.RecommendedTier != "L3" {
		stopSSE()
		t.Fatalf("expected live pushed L3 verdict cached after reconnect, ok=%v v=%+v", ok, v)
	}

	// Clean stop() shutdown (idempotent & fast, zero goroutine leak).
	stopStart := time.Now()
	stopSSE()
	stopSSE() // idempotent
	if elapsed := time.Since(stopStart); elapsed > time.Second {
		t.Fatalf("stopSSE took too long: %s", elapsed)
	}
	if client.SSEConnected() {
		t.Fatal("expected SSEConnected == false after stopSSE")
	}

	// Give runtime a moment to settle idle server goroutines, then check no runaway leak.
	edgeSrv.Close()
	originSrv.Close()
	decoySrv.Close()
	sseSrv.Close()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > baseGoroutines+2 {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, after)
	}
}

func TestFailOpenDeadDecoyWithBodyReplay(t *testing.T) {
	var (
		gotMethod string
		gotBody   string
		gotHost   string
		gotXFF    string
	)
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotMethod = r.Method
		gotBody = string(b)
		gotHost = r.Host
		gotXFF = r.Header.Get("X-Forwarded-For")
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"recovered":true}`))
	}))
	defer originSrv.Close()

	// Start and immediately close decoy to guarantee immediate connection refused.
	deadDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadDecoyURL := deadDecoy.URL
	deadDecoy.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"uafg": {
			"findings": [{
				"finding_id": "SD-1",
				"disposition": "accepted",
				"action_class": "shadow_divert",
				"route_path": "/debug/config",
				"vuln_type": "secret_leak"
			}]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   deadDecoyURL,
		Policy:     pol,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	payload := `{"action":"sync","items":[1,2,3]}`
	req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/debug/config?mode=1", bytes.NewBufferString(payload))
	req.Host = "api.prod.test"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "198.51.100.66")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST through dead-decoy proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Backend") != "prod-origin" || string(body) != `{"recovered":true}` {
		t.Fatalf("expected Fail-Open recovery to origin, got status=%d backend=%q body=%q", resp.StatusCode, resp.Header.Get("X-Backend"), string(body))
	}
	if gotMethod != http.MethodPost || gotBody != payload || gotHost != "api.prod.test" || gotXFF != "198.51.100.66" {
		t.Fatalf("origin fallback request mismatch: method=%q body=%q host=%q xff=%q", gotMethod, gotBody, gotHost, gotXFF)
	}

	st := proxy.Stats()
	if st.ShadowDiverted != 1 || st.DecoyErrors != 1 || st.FailOpenFallbacks != 1 || st.OriginForwarded != 1 {
		t.Fatalf("unexpected Fail-Open counters: %+v", st)
	}
}

func TestFailOpenSlowAndDeadConsole(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	// 1. Slow console (sleeps 300ms while client timeout is 40ms) -> must Fail-Open quickly!
	slowDone := make(chan struct{})
	slowConsole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-r.Context().Done():
		case <-slowDone:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(slowDone)
		slowConsole.Close()
	}()

	slowClient, err := NewConsoleClient(slowConsole.URL, testConsoleKey, 40*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer slowClient.CloseIdleConnections()

	slowProxy, err := NewProxy(ProxyConfig{
		OriginURL:   originSrv.URL,
		DecoyURL:    decoySrv.URL,
		Console:     slowClient,
		Mode:        ModeEnforce,
		TokenPrefix: "hl",
		TrustProxy:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	slowEdge := httptest.NewServer(slowProxy)
	defer slowEdge.Close()

	start := time.Now()
	req, _ := http.NewRequest("GET", slowEdge.URL+"/orders", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.80")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != 200 || resp.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("slow console should fail open to origin, got status=%d backend=%q", resp.StatusCode, resp.Header.Get("X-Backend"))
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("slow console Fail-Open took too long: %s", elapsed)
	}
	if st := slowProxy.Stats(); st.FailOpenFallbacks != 1 || st.OriginForwarded != 1 {
		t.Fatalf("unexpected slow console stats: %+v", st)
	}

	// 2. Dead console (closed server) -> immediate Fail-Open on both QueryVerdict and VerifyToken.
	deadConsole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadConsoleURL := deadConsole.URL
	deadConsole.Close()

	deadClient, err := NewConsoleClient(deadConsoleURL, testConsoleKey, 50*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer deadClient.CloseIdleConnections()

	deadProxy, err := NewProxy(ProxyConfig{
		OriginURL:   originSrv.URL,
		DecoyURL:    decoySrv.URL,
		Console:     deadClient,
		Mode:        ModeEnforce,
		TokenPrefix: "hl",
		TrustProxy:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	deadEdge := httptest.NewServer(deadProxy)
	defer deadEdge.Close()

	req2, _ := http.NewRequest("GET", deadEdge.URL+"/orders", nil)
	req2.Header.Set("X-Forwarded-For", "198.51.100.81")
	req2.Header.Set("Authorization", "Bearer hl_"+strings.Repeat("B", 32))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != 200 || resp2.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("dead console should fail open to origin, got status=%d backend=%q", resp2.StatusCode, resp2.Header.Get("X-Backend"))
	}
	if st := deadProxy.Stats(); st.FailOpenFallbacks != 2 || st.OriginForwarded != 1 {
		t.Fatalf("expected 2 fail_open_fallbacks (verdict+verify-token) and 1 origin_forwarded, got %+v", st)
	}
}

func TestProxyCircuitBreakerAutoOpen(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"uafg": {
			"findings": [{
				"finding_id": "SD-1",
				"disposition": "accepted",
				"action_class": "shadow_divert",
				"route_path": "/debug/config",
				"vuln_type": "secret_leak"
			}]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     pol,
		Breaker:    NewBreaker(3, 300*time.Second, nil),
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	hit := func(ip string) string {
		req, _ := http.NewRequest("GET", edgeSrv.URL+"/debug/config", nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.Header.Get("X-Backend")
	}

	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.1"} {
		if b := hit(ip); b != "decoy" {
			t.Fatalf("expected IP %s diverted to decoy, got %q", ip, b)
		}
	}
	if proxy.Stats().BreakerOpen {
		t.Fatal("breaker should not be open yet")
	}

	// 4th unique IP trips the breaker -> Fail-Open to origin!
	if b := hit("198.51.100.4"); b != "prod-origin" {
		t.Fatalf("expected 4th unique IP to trip breaker and fail open to origin, got %q", b)
	}
	// Already-seen IP also degrades to origin while breaker is open!
	if b := hit("198.51.100.1"); b != "prod-origin" {
		t.Fatalf("expected tracked IP to degrade to origin while breaker open, got %q", b)
	}

	st := proxy.Stats()
	if !st.BreakerOpen || st.DivertedUniqueIPs != 3 || st.ShadowDiverted != 4 || st.FailOpenFallbacks != 2 || st.OriginForwarded != 2 {
		t.Fatalf("unexpected breaker stats: %+v", st)
	}
}

func TestAdminHandlerStatsAndBoundaries(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	proxy, err := NewProxy(ProxyConfig{
		OriginURL: originSrv.URL,
		DecoyURL:  decoySrv.URL,
		Mode:      ModeEnforce,
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := NewAdminHandler(proxy)

	// 405 on POST with Allow: GET
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/edge/stats", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("expected 405 Allow: GET, got %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	// 400 on query params or trailing '?'
	for _, target := range []string{"/edge/stats?foo=bar", "/edge/stats?"} {
		rec = httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d", target, rec.Code)
		}
	}

	// 404 on other paths
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}

	// 200 on GET /edge/stats with Cache-Control: private, no-store
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/edge/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected Cache-Control: %q", rec.Header().Get("Cache-Control"))
	}
	var st Stats
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("invalid stats JSON: %v", err)
	}
	if st.Mode != ModeEnforce {
		t.Fatalf("unexpected stats mode: %+v", st)
	}
}

func TestProxyConcurrentRace(t *testing.T) {
	_, decoySrv, consoleSrv, world := newTestDecoyAndConsole(t)

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer originSrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/vp","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/sd","vuln_type":"secret_leak"}
			]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	consClient, err := NewConsoleClient(consoleSrv.URL, testConsoleKey, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer consClient.CloseIdleConnections()

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:   originSrv.URL,
		DecoyURL:    decoySrv.URL,
		Policy:      pol,
		Console:     consClient,
		Mode:        ModeEnforce,
		TokenPrefix: world.TokenPrefix(),
		TrustProxy:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()
	admin := NewAdminHandler(proxy)

	var wg sync.WaitGroup
	paths := []struct {
		path string
		ip   string
	}{
		{"/benign", "198.51.100.1"},
		{"/vp?q=evil", "198.51.100.2"},
		{"/sd", "198.51.100.3"},
		{"/vp?q=evil", "10.0.0.5"},
	}

	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				tc := paths[(id+i)%len(paths)]
				req, _ := http.NewRequest("GET", edgeSrv.URL+tc.path, nil)
				req.Header.Set("X-Forwarded-For", tc.ip)
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				rec := httptest.NewRecorder()
				admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/edge/stats", nil))
			}
		}(g)
	}
	wg.Wait()

	if st := proxy.Stats(); st.TotalRequests != 120 {
		t.Fatalf("expected 120 total requests, got %d", st.TotalRequests)
	}
}

func TestProxySecurityBoundariesAndHungDecoyFallback(t *testing.T) {
	// 1. Oversized policy (> MaxPolicyBytes) rejected cleanly.
	huge := make([]byte, MaxPolicyBytes+1)
	if _, err := LoadPolicyBytes(huge); err == nil {
		t.Fatal("expected error for policy exceeding MaxPolicyBytes")
	}

	// 2. TrustProxy=false ignores spoofed X-Forwarded-For allowlist bypass, strips X-Ouroboros-*,
	// and preserves Host:port matching.
	var (
		decoyMu   sync.Mutex
		decoyXFF  string
		decoyXRI  string
		decoyHost string
		decoyLeak bool
	)
	decoySpy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyMu.Lock()
		decoyXFF = r.Header.Get("X-Forwarded-For")
		decoyXRI = r.Header.Get("X-Real-IP")
		decoyHost = r.Host
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
				decoyLeak = true
			}
		}
		decoyMu.Unlock()
		w.Header().Set("X-Ouroboros-Internal", "must-be-stripped-on-resp")
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySpy.Close()

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"allowlist": ["10.10.0.0/24"],
		"uafg": {
			"findings": [
				{
					"finding_id": "VP-HOST",
					"disposition": "accepted",
					"action_class": "virtual_patch",
					"host": "app.example.test",
					"route_path": "/v2/products",
					"param": "category",
					"exploit_pattern": "(?i)union\\s+select"
				},
				{
					"finding_id": "SD-LURE",
					"disposition": "accepted",
					"action_class": "shadow_divert",
					"route_path": "/debug/config",
					"vuln_type": "secret_leak"
				}
			]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySpy.URL,
		Policy:     pol,
		Mode:       ModeEnforce,
		TrustProxy: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	// Spoofed XFF=10.10.0.5 must NOT bypass virtual-patch when TrustProxy=false, and Host:port matches!
	req, _ := http.NewRequest("GET", edgeSrv.URL+"/v2/products?category=UNION+SELECT+1", nil)
	req.Host = "app.example.test:8443"
	req.Header.Set("X-Forwarded-For", "10.10.0.5")
	req.Header.Set("X-Real-IP", "10.10.0.5")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when spoofed XFF ignored under TrustProxy=false, got %d", resp.StatusCode)
	}

	// Host mismatch ("other.example.test") must NOT trigger host-scoped virtual patch.
	reqOther, _ := http.NewRequest("GET", edgeSrv.URL+"/v2/products?category=UNION+SELECT+1", nil)
	reqOther.Host = "other.example.test"
	respOther, err := http.DefaultClient.Do(reqOther)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOther.Body.Close()
	if respOther.StatusCode != http.StatusOK || respOther.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("expected host mismatch to pass through to origin, got %d", respOther.StatusCode)
	}

	// Shadow-diverted request under TrustProxy=false overwrites spoofed XFF/XRI with real loopback IP,
	// preserves Host, and strips X-Ouroboros-* on both request and response.
	reqDiv, _ := http.NewRequest("GET", edgeSrv.URL+"/debug/config", nil)
	reqDiv.Host = "app.example.test"
	reqDiv.Header.Set("X-Forwarded-For", "10.10.0.5")
	reqDiv.Header.Set("X-Ouroboros-Tag", "leak")
	respDiv, err := http.DefaultClient.Do(reqDiv)
	if err != nil {
		t.Fatal(err)
	}
	_ = respDiv.Body.Close()
	if respDiv.Header.Get("X-Backend") != "decoy" {
		t.Fatalf("expected shadow divert to decoy, got %q", respDiv.Header.Get("X-Backend"))
	}
	if respDiv.Header.Get("X-Ouroboros-Internal") != "" {
		t.Fatal("expected X-Ouroboros-* response header stripped")
	}
	decoyMu.Lock()
	if decoyLeak || decoyXFF != "127.0.0.1" || decoyXRI != "127.0.0.1" || decoyHost != "app.example.test" {
		t.Fatalf("decoy received unclean headers: leak=%v xff=%q xri=%q host=%q", decoyLeak, decoyXFF, decoyXRI, decoyHost)
	}
	decoyMu.Unlock()

	// 3. Hung decoy exceeding DecoyTimeout falls back Fail-Open to origin with full 64 KiB body replay!
	hungDone := make(chan struct{})
	hungDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
		case <-hungDone:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(hungDone)
		hungDecoy.Close()
	}()

	var replayedLen int
	originLenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		replayedLen = len(b)
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originLenSrv.Close()

	hungProxy, err := NewProxy(ProxyConfig{
		OriginURL:    originLenSrv.URL,
		DecoyURL:     hungDecoy.URL,
		Policy:       pol,
		Mode:         ModeEnforce,
		DecoyTimeout: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	hungEdge := httptest.NewServer(hungProxy)
	defer hungEdge.Close()

	exact64K := bytes.Repeat([]byte("A"), maxReplayBodyBytes)
	resp64K, err := http.Post(hungEdge.URL+"/debug/config", "application/octet-stream", bytes.NewReader(exact64K))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp64K.Body.Close()
	if resp64K.StatusCode != 200 || resp64K.Header.Get("X-Backend") != "prod-origin" || replayedLen != maxReplayBodyBytes {
		t.Fatalf("hung decoy Fail-Open failed: status=%d backend=%q replayedLen=%d", resp64K.StatusCode, resp64K.Header.Get("X-Backend"), replayedLen)
	}
	if st := hungProxy.Stats(); st.DecoyErrors != 1 || st.FailOpenFallbacks != 1 || st.OriginForwarded != 1 {
		t.Fatalf("unexpected hung decoy stats: %+v", st)
	}

	// 4. ConsoleClient does not follow 302 redirects (preventing bearer key exfil) and fails open on 401/500/bad JSON.
	redirectHit := atomic.Bool{}
	evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTarget.Close()

	badCons := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("ip") {
		case "198.51.100.1":
			http.Redirect(w, r, evilTarget.URL, http.StatusFound)
		case "198.51.100.2":
			w.WriteHeader(http.StatusUnauthorized)
		case "198.51.100.3":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{not-json"))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer badCons.Close()

	cc, err := NewConsoleClient(badCons.URL, testConsoleKey, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.CloseIdleConnections()

	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "not-an-ip"} {
		if _, ok := cc.QueryVerdict(context.Background(), ip); ok {
			t.Errorf("QueryVerdict(%q) should fail open with ok=false", ip)
		}
	}
	if redirectHit.Load() {
		t.Fatal("ConsoleClient followed 302 redirect and risked leaking bearer key!")
	}
	if _, ok := cc.VerifyToken(context.Background(), "hl_"+strings.Repeat("C", 32)); ok {
		t.Fatal("VerifyToken on 503 console should fail open with ok=false")
	}
}

func TestRealConsoleSSESubscriberIntegration(t *testing.T) {
	store, decoySrv, consoleSrv, _ := newTestDecoyAndConsole(t)

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	client, err := NewConsoleClient(consoleSrv.URL, testConsoleKey, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	stopSSE := client.StartSSE(context.Background())
	defer stopSSE()

	// Wait for real console.New /control/verdicts/stream to emit event: ready.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !client.SSEConnected() {
		time.Sleep(10 * time.Millisecond)
	}
	if !client.SSEConnected() {
		t.Fatal("failed to connect to real Console /control/verdicts/stream")
	}

	// Trigger a live campaign L3/L4 escalation directly in engine.Store -> real SSE pushes event: verdict!
	var tok string
	_, err = store.Execute(engine.RequestMeta{
		IP: "198.51.100.220", UserAgent: "agent-a", Method: "GET", Path: "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		raw, _, _ := tx.MintLureToken(scene.ChannelEnv, "env", 0)
		tok = raw
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil || tok == "" {
		t.Fatalf("mint failed: %v", err)
	}
	_, err = store.Execute(engine.RequestMeta{
		IP: "198.51.100.221", UserAgent: "agent-b", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: tok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "exchange")
		return engine.ActionResult{Status: 200, RouteKind: "api_exchange", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatalf("redeem failed: %v", err)
	}

	// Both correlated IPs (198.51.100.220 and 198.51.100.221) must arrive over real SSE into VerdictCache!
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		v1, ok1 := client.Cache().Get("198.51.100.220")
		v2, ok2 := client.Cache().Get("198.51.100.221")
		if ok1 && ok2 && (v1.RecommendedTier == "L3" || v1.RecommendedTier == "L4") && (v2.RecommendedTier == "L3" || v2.RecommendedTier == "L4") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	v1, ok1 := client.Cache().Get("198.51.100.220")
	v2, ok2 := client.Cache().Get("198.51.100.221")
	if !ok1 || !ok2 || (v1.RecommendedTier != "L3" && v1.RecommendedTier != "L4") || (v2.RecommendedTier != "L3" && v2.RecommendedTier != "L4") {
		t.Fatalf("real Console SSE did not warm both correlated IPs: v1=(%v,%+v) v2=(%v,%+v)", ok1, v1, ok2, v2)
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Console:    client,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	// Both correlated IPs divert immediately to real site.New(store) decoy!
	for _, ip := range []string{"198.51.100.220", "198.51.100.221"} {
		req, _ := http.NewRequest("GET", edgeSrv.URL+"/home", nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.Header.Get("X-Backend") == "prod-origin" {
			t.Fatalf("expected SSE-warmed correlated IP %s diverted to decoy", ip)
		}
	}

	stopSSE()
	if client.SSEConnected() {
		t.Fatal("expected SSEConnected == false after stopSSE")
	}
}

func TestAdminMetricsEndpointAndStatsParity(t *testing.T) {
	if Version != "v7.0.0" {
		t.Fatalf("Version=%q, want v7.0.0", Version)
	}

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer originSrv.Close()

	// Two dead decoy servers to exercise DecoyErrors, DecoyFailovers, and FailOpenFallbacks.
	deadDecoy1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadDecoy1URL := deadDecoy1.URL
	deadDecoy1.Close()
	deadDecoy2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadDecoy2URL := deadDecoy2.URL
	deadDecoy2.Close()

	planJSON := `{
		"schema_version": "defense-plan-v1.0",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/vp","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/sd","vuln_type":"secret_leak"}
			]
		}
	}`
	pol, err := LoadPolicyBytes([]byte(planJSON))
	if err != nil {
		t.Fatal(err)
	}

	planFile := filepath.Join(t.TempDir(), "defense-plan.json")
	if err := os.WriteFile(planFile, []byte(planJSON), 0644); err != nil {
		t.Fatal(err)
	}

	breaker := NewBreaker(1, DefaultBreakerWindow, nil)
	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   deadDecoy1URL + "," + deadDecoy2URL,
		Policy:     pol,
		PolicyPath: planFile,
		Breaker:    breaker,
		Mode:       ModeEnforce,
		TrustProxy: true,
		TarpitMin:  time.Millisecond,
		TarpitMax:  2 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := NewAdminHandler(proxy)

	// 1. Boundary checks on /edge/metrics.
	for _, tc := range []struct {
		method string
		target string
		body   string
		want   int
	}{
		{http.MethodPost, "/edge/metrics", "", http.StatusMethodNotAllowed},
		{http.MethodPut, "/edge/metrics", "", http.StatusMethodNotAllowed},
		{http.MethodHead, "/edge/metrics", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/edge/metrics?foo=1", "", http.StatusBadRequest},
		{http.MethodGet, "/edge/metrics?", "", http.StatusBadRequest},
		{http.MethodGet, "/edge/metrics", "body", http.StatusBadRequest},
		{http.MethodGet, "/edge/unknown", "", http.StatusNotFound},
	} {
		var bodyReader io.Reader
		if tc.body != "" {
			bodyReader = strings.NewReader(tc.body)
		}
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, bodyReader))
		if rec.Code != tc.want {
			t.Errorf("%s %s (body=%q): got %d, want %d", tc.method, tc.target, tc.body, rec.Code, tc.want)
		}
		if tc.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.target, rec.Header().Get("Allow"))
		}
	}

	// 2. Drive traffic + file reload + signed bundle apply/rejection covering all 20 metric families.
	doProxy := func(path, ip string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		proxy.ServeHTTP(rec, req)
	}
	doProxy("/benign", "198.51.100.1")    // origin_forwarded
	doProxy("/vp?q=evil", "10.0.0.5")     // allowlist_bypassed + origin_forwarded
	doProxy("/vp?q=evil", "198.51.100.2") // virtual_patched
	doProxy("/sd", "198.51.100.3")        // shadow_diverted (admits IP #1) -> tarpit -> dead decoy1 -> failover -> dead decoy2 -> fail_open + origin_forwarded
	doProxy("/sd", "198.51.100.4")        // breaker trips (max=1) -> breaker_open=1, fail_open + origin_forwarded

	if err := proxy.ReloadPolicyFile(""); err != nil {
		t.Fatalf("ReloadPolicyFile valid: %v", err)
	}
	if err := proxy.ReloadPolicyFile(filepath.Join(t.TempDir(), "missing-plan.json")); err == nil {
		t.Fatal("expected ReloadPolicyFile error on missing file")
	}

	bKey := []byte("metrics-parity-bundle-hmac-key-0123456789abcdef!")
	_, bRaw, err := bundle.Sign([]byte(planJSON), bKey, bundle.SignOptions{Revision: 3})
	if err != nil {
		t.Fatalf("bundle.Sign: %v", err)
	}
	proxy.incBundlePulls()
	if _, err := proxy.ApplyBundleBytes(bRaw, bKey, time.Now()); err != nil {
		t.Fatalf("ApplyBundleBytes valid: %v", err)
	}
	proxy.incBundlePulls()
	if _, err := proxy.ApplyBundleBytes(bRaw, bKey, time.Now()); !errors.Is(err, bundle.ErrRollback) {
		t.Fatalf("ApplyBundleBytes replay: got %v, want ErrRollback", err)
	}

	// 3. Scrape /edge/stats and /edge/metrics and assert 1:1 parity and exact 20-family Prometheus 0.0.4 format.
	statsRec := httptest.NewRecorder()
	admin.ServeHTTP(statsRec, httptest.NewRequest(http.MethodGet, "/edge/stats", nil))
	if statsRec.Code != http.StatusOK {
		t.Fatalf("/edge/stats code=%d", statsRec.Code)
	}
	var st Stats
	if err := json.Unmarshal(statsRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode stats: %v", err)
	}

	metRec := httptest.NewRecorder()
	admin.ServeHTTP(metRec, httptest.NewRequest(http.MethodGet, "/edge/metrics", nil))
	if metRec.Code != http.StatusOK {
		t.Fatalf("/edge/metrics code=%d", metRec.Code)
	}
	if got := metRec.Header().Get("Content-Type"); got != MetricsContentType {
		t.Fatalf("Content-Type=%q, want %q", got, MetricsContentType)
	}
	if got := metRec.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control=%q", got)
	}
	if got := metRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
	if got := metRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
	if got := metRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy=%q", got)
	}
	if etag := metRec.Header().Get("ETag"); etag != "" {
		t.Fatalf("expected no ETag on /edge/metrics, got %q", etag)
	}

	body := metRec.Body.String()
	if !strings.HasSuffix(body, "\n") || strings.Contains(body, "\r") {
		t.Fatalf("invalid line endings in edge metrics: %q", body)
	}

	wantFamilies := []struct {
		name string
		typ  string
	}{
		{"ouroboros_edge_info", "gauge"},
		{"ouroboros_edge_requests_total", "counter"},
		{"ouroboros_edge_origin_forwarded_total", "counter"},
		{"ouroboros_edge_shadow_diverted_total", "counter"},
		{"ouroboros_edge_virtual_patched_total", "counter"},
		{"ouroboros_edge_allowlist_bypassed_total", "counter"},
		{"ouroboros_edge_fail_open_fallbacks_total", "counter"},
		{"ouroboros_edge_decoy_errors_total", "counter"},
		{"ouroboros_edge_breaker_open", "gauge"},
		{"ouroboros_edge_diverted_unique_ips", "gauge"},
		{"ouroboros_edge_sse_connected", "gauge"},
		{"ouroboros_edge_policy_reloads_total", "counter"},
		{"ouroboros_edge_policy_reload_errors_total", "counter"},
		{"ouroboros_edge_decoy_failovers_total", "counter"},
		{"ouroboros_edge_tarpit_ms_total", "counter"},
		{"ouroboros_edge_auto_diverts_total", "counter"},
		{"ouroboros_edge_burst_tracked_ips", "gauge"},
		{"ouroboros_edge_bundle_revision", "gauge"},
		{"ouroboros_edge_bundle_pulls_total", "counter"},
		{"ouroboros_edge_bundle_rejections_total", "counter"},
	}

	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	var gotHelps, gotTypes []string
	samples := make(map[string]string)
	sampleCount := 0
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "# HELP "):
			fields := strings.SplitN(strings.TrimPrefix(line, "# HELP "), " ", 2)
			gotHelps = append(gotHelps, fields[0])
		case strings.HasPrefix(line, "# TYPE "):
			fields := strings.SplitN(strings.TrimPrefix(line, "# TYPE "), " ", 2)
			gotTypes = append(gotTypes, fields[0]+":"+fields[1])
		default:
			fields := strings.SplitN(line, " ", 2)
			if len(fields) != 2 {
				t.Fatalf("malformed metric line: %q", line)
			}
			samples[fields[0]] = fields[1]
			sampleCount++
		}
	}
	if len(gotHelps) != 20 || len(gotTypes) != 20 || sampleCount != 20 {
		t.Fatalf("unexpected family/sample counts: helps=%d types=%d samples=%d (want 20/20/20)", len(gotHelps), len(gotTypes), sampleCount)
	}
	for i, wf := range wantFamilies {
		if gotHelps[i] != wf.name || gotTypes[i] != wf.name+":"+wf.typ {
			t.Errorf("family[%d]: help=%q type=%q, want %s:%s", i, gotHelps[i], gotTypes[i], wf.name, wf.typ)
		}
	}

	wantSamples := map[string]string{
		`ouroboros_edge_info{version="v7.0.0",mode="enforce"}`: "1",
		"ouroboros_edge_requests_total":                        fmt.Sprintf("%d", st.TotalRequests),
		"ouroboros_edge_origin_forwarded_total":                fmt.Sprintf("%d", st.OriginForwarded),
		"ouroboros_edge_shadow_diverted_total":                 fmt.Sprintf("%d", st.ShadowDiverted),
		"ouroboros_edge_virtual_patched_total":                 fmt.Sprintf("%d", st.VirtualPatched),
		"ouroboros_edge_allowlist_bypassed_total":              fmt.Sprintf("%d", st.AllowlistBypassed),
		"ouroboros_edge_fail_open_fallbacks_total":             fmt.Sprintf("%d", st.FailOpenFallbacks),
		"ouroboros_edge_decoy_errors_total":                    fmt.Sprintf("%d", st.DecoyErrors),
		"ouroboros_edge_breaker_open":                          "1",
		"ouroboros_edge_diverted_unique_ips":                   fmt.Sprintf("%d", st.DivertedUniqueIPs),
		"ouroboros_edge_sse_connected":                         "0",
		"ouroboros_edge_policy_reloads_total":                  fmt.Sprintf("%d", st.PolicyReloads),
		"ouroboros_edge_policy_reload_errors_total":            fmt.Sprintf("%d", st.PolicyReloadErrors),
		"ouroboros_edge_decoy_failovers_total":                 fmt.Sprintf("%d", st.DecoyFailovers),
		"ouroboros_edge_tarpit_ms_total":                       fmt.Sprintf("%d", st.TarpitTotalMS),
		"ouroboros_edge_auto_diverts_total":                    fmt.Sprintf("%d", st.AutoDiverts),
		"ouroboros_edge_burst_tracked_ips":                     fmt.Sprintf("%d", st.BurstTrackedIPs),
		"ouroboros_edge_bundle_revision":                       fmt.Sprintf("%d", st.BundleRevision),
		"ouroboros_edge_bundle_pulls_total":                    fmt.Sprintf("%d", st.BundlePulls),
		"ouroboros_edge_bundle_rejections_total":               fmt.Sprintf("%d", st.BundleRejections),
	}
	for k, want := range wantSamples {
		if samples[k] != want {
			t.Errorf("metric %s=%q, want %q (stats=%+v)", k, samples[k], want, st)
		}
	}
	if !st.BreakerOpen || st.DecoyPoolSize != 2 || st.DecoyErrors != 2 || st.DecoyFailovers != 1 || st.TarpitTotalMS < 1 || st.FailOpenFallbacks != 2 || st.TotalRequests != 5 || st.PolicyReloads != 2 || st.PolicyReloadErrors != 2 || st.LastReloadUnix <= 0 || st.BundleRevision != 3 || st.BundlePulls != 2 || st.BundleRejections != 1 {
		t.Fatalf("unexpected exercised stats: %+v", st)
	}

	// 4. Verify alert-only mode and SSEConnected=true rendering via RenderMetrics.
	alertRendered := string(RenderMetrics(Stats{
		Mode:               ModeAlertOnly,
		SSEConnected:       true,
		PolicyReloads:      2,
		PolicyReloadErrors: 3,
		DecoyFailovers:     7,
		TarpitTotalMS:      420,
		AutoDiverts:        11,
		BurstTrackedIPs:    5,
		BundleRevision:     9,
		BundlePulls:        14,
		BundleRejections:   2,
	}))
	if !strings.Contains(alertRendered, `ouroboros_edge_info{version="v7.0.0",mode="alert-only"} 1`+"\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_sse_connected 1\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_policy_reloads_total 2\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_policy_reload_errors_total 3\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_decoy_failovers_total 7\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_tarpit_ms_total 420\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_auto_diverts_total 11\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_burst_tracked_ips 5\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_bundle_revision 9\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_bundle_pulls_total 14\n") ||
		!strings.Contains(alertRendered, "ouroboros_edge_bundle_rejections_total 2\n") {
		t.Fatalf("unexpected alert-only/SSE render:\n%s", alertRendered)
	}

	// 5. Concurrent scrape + proxy traffic under -race.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if id%2 == 0 {
					doProxy("/benign", "198.51.100.10")
				} else {
					r := httptest.NewRecorder()
					admin.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/edge/metrics", nil))
					if r.Code != http.StatusOK {
						t.Errorf("concurrent /edge/metrics code=%d", r.Code)
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestPolicyHotReloadAtomicAndStatePreservation(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	// Mock console verifying HoneyToken candidates & serving verdicts.
	var (
		muLastTok    sync.Mutex
		lastVerified string
	)
	consSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testConsoleKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/control/verdict":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.Verdict{IP: r.URL.Query().Get("ip"), Found: false, RecommendedTier: "L1"})
		case "/control/verify-token":
			var req struct {
				Token string `json:"token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			muLastTok.Lock()
			lastVerified = req.Token
			muLastTok.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(engine.TokenVerification{Valid: true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer consSrv.Close()

	consClient, err := NewConsoleClient(consSrv.URL, testConsoleKey, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer consClient.CloseIdleConnections()

	// Pre-warm VerdictCache with an L4 IP; it MUST survive policy reload.
	consClient.Cache().Set("198.51.100.250", engine.Verdict{
		IP:              "198.51.100.250",
		Found:           true,
		RecommendedTier: "L4",
		Action:          "contain",
	})

	tmpDir := t.TempDir()
	planFile := filepath.Join(tmpDir, "defense-plan.json")
	planV1 := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "reload-v1",
		"token_prefix": "aa",
		"allowlist": ["10.10.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-V1","disposition":"accepted","action_class":"virtual_patch","route_path":"/v1/block","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-V1","disposition":"accepted","action_class":"shadow_divert","route_path":"/v1/lure","vuln_type":"secret_leak"}
			]
		}
	}`
	if err := os.WriteFile(planFile, []byte(planV1), 0644); err != nil {
		t.Fatal(err)
	}
	polV1, err := LoadPolicyFile(planFile)
	if err != nil {
		t.Fatal(err)
	}
	baseAllow, err := ParseAllowlist([]string{"10.99.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}

	breaker := NewBreaker(10, DefaultBreakerWindow, nil)
	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     polV1,
		PolicyPath: planFile,
		Console:    consClient,
		Breaker:    breaker,
		Mode:       ModeEnforce,
		Allowlist:  baseAllow,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if proxy.Policy() != polV1 || proxy.PolicyPath() != planFile {
		t.Fatalf("unexpected initial Policy/PolicyPath: pol=%p path=%q", proxy.Policy(), proxy.PolicyPath())
	}

	doReq := func(path, ip string, hdr map[string]string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		proxy.ServeHTTP(rec, req)
		return rec
	}

	// Verify V1 enforcement & warm breaker with 1 unique IP.
	if rec := doReq("/v1/block?q=evil", "198.51.100.1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("v1 /v1/block expected 403, got %d", rec.Code)
	}
	if rec := doReq("/v2/block?q=evil", "198.51.100.1", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("v1 /v2/block expected origin 200, got %d", rec.Code)
	}
	if rec := doReq("/v1/lure", "198.51.100.2", nil); rec.Header().Get("X-Backend") != "decoy" {
		t.Fatalf("v1 /v1/lure expected decoy, got %q", rec.Header().Get("X-Backend"))
	}
	if rec := doReq("/v1/block?q=evil", "10.10.0.5", nil); rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("v1 policy allowlist 10.10.0.5 should bypass to origin")
	}
	if rec := doReq("/v1/block?q=evil", "10.99.0.5", nil); rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("base allowlist 10.99.0.5 should bypass to origin")
	}

	// Token with prefix "aa" extracted under v1.
	tokAA := "aa_" + strings.Repeat("a", 32)
	if rec := doReq("/profile", "198.51.100.3", map[string]string{"Authorization": "Bearer " + tokAA}); rec.Header().Get("X-Backend") != "decoy" {
		t.Fatalf("v1 token aa_ should divert to decoy")
	}

	// Swap defense-plan.json to V2: different virtual patch, shadow divert, allowlist, and token_prefix.
	planV2 := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "reload-v2",
		"token_prefix": "bb",
		"allowlist": ["10.20.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-V2","disposition":"accepted","action_class":"virtual_patch","route_path":"/v2/block","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-V2","disposition":"accepted","action_class":"shadow_divert","route_path":"/v2/lure","vuln_type":"secret_leak"}
			]
		}
	}`
	if err := os.WriteFile(planFile, []byte(planV2), 0644); err != nil {
		t.Fatal(err)
	}
	if err := proxy.ReloadPolicyFile(""); err != nil {
		t.Fatalf("ReloadPolicyFile(v2): %v", err)
	}

	if got := proxy.Policy(); got == nil || got.RunID != "reload-v2" || got.TokenPrefix != "bb" {
		t.Fatalf("expected active policy reload-v2, got %+v", got)
	}
	st := proxy.Stats()
	if st.PolicyReloads != 1 || st.PolicyReloadErrors != 0 || st.LastReloadUnix <= 0 {
		t.Fatalf("unexpected reload stats after v2: %+v", st)
	}

	// V1 rules removed; V2 rules active; V1 policy allowlist replaced; baseAllowlist preserved!
	if rec := doReq("/v1/block?q=evil", "198.51.100.1", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("after v2 reload, old /v1/block should pass to origin, got %d", rec.Code)
	}
	if rec := doReq("/v2/block?q=evil", "198.51.100.1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("after v2 reload, new /v2/block should return 403, got %d", rec.Code)
	}
	if rec := doReq("/v2/lure", "198.51.100.4", nil); rec.Header().Get("X-Backend") != "decoy" {
		t.Fatalf("after v2 reload, new /v2/lure should divert to decoy")
	}
	if rec := doReq("/v2/block?q=evil", "10.10.0.5", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("old policy allowlist 10.10.0.5 must NOT bypass after v2 reload, got %d", rec.Code)
	}
	if rec := doReq("/v2/block?q=evil", "10.20.0.5", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("new policy allowlist 10.20.0.5 must bypass to origin, got %d", rec.Code)
	}
	if rec := doReq("/v2/block?q=evil", "10.99.0.5", nil); rec.Code != http.StatusOK || rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("baseAllowlist 10.99.0.5 must remain preserved across reload, got %d", rec.Code)
	}

	// Dynamic token_prefix switched to "bb": aa_ no longer matched when policy prefix is "bb", bb_ is matched.
	tokBB := "bb_" + strings.Repeat("b", 32)
	if rec := doReq("/profile", "198.51.100.5", map[string]string{"Authorization": "Bearer " + tokAA}); rec.Header().Get("X-Backend") != "prod-origin" {
		t.Fatalf("old aa_ token should not match under v2 prefix bb")
	}
	if rec := doReq("/profile", "198.51.100.6", map[string]string{"Authorization": "Bearer " + tokBB}); rec.Header().Get("X-Backend") != "decoy" {
		t.Fatalf("new bb_ token should match under v2 prefix bb")
	}
	muLastTok.Lock()
	gotLastTok := lastVerified
	muLastTok.Unlock()
	if gotLastTok != tokBB {
		t.Fatalf("last verified token=%q, want %q", gotLastTok, tokBB)
	}

	// VerdictCache and Breaker state preserved across reload!
	if v, ok := consClient.Cache().Get("198.51.100.250"); !ok || v.RecommendedTier != "L4" {
		t.Fatalf("VerdictCache lost warmed entry across reload: ok=%v v=%+v", ok, v)
	}
	if rec := doReq("/benign", "198.51.100.250", nil); rec.Header().Get("X-Backend") != "decoy" {
		t.Fatalf("SSE-warmed L4 IP should still divert after reload")
	}
	if breaker.UniqueCount() < 4 {
		t.Fatalf("Breaker unique IP tracking reset across reload: count=%d", breaker.UniqueCount())
	}

	// Override TokenPrefix takes precedence over reloaded policy token_prefix.
	overrideProxy, err := NewProxy(ProxyConfig{
		OriginURL:   originSrv.URL,
		DecoyURL:    decoySrv.URL,
		Policy:      polV1,
		PolicyPath:  planFile,
		Console:     consClient,
		Mode:        ModeEnforce,
		TokenPrefix: "ov",
		TrustProxy:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := overrideProxy.ReloadPolicyFile(""); err != nil {
		t.Fatalf("overrideProxy reload: %v", err)
	}
	if got := overrideProxy.effectiveTokenPrefix(overrideProxy.Policy()); got != "ov" {
		t.Fatalf("overrideTokenPrefix lost after reload: got %q, want ov", got)
	}

	// Bad policy updates (corrupt JSON, invalid regex, symlink) MUST fail, increment policy_reload_errors,
	// and keep V2 active without interruption!
	for _, badBody := range []string{
		"{not-valid-json",
		`{"schema_version":"defense-plan-v1.0","uafg":{"findings":[{"finding_id":"B","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"[unclosed"}]}}`,
	} {
		if err := os.WriteFile(planFile, []byte(badBody), 0644); err != nil {
			t.Fatal(err)
		}
		if err := proxy.ReloadPolicyFile(""); err == nil {
			t.Fatalf("expected error reloading bad policy %q", badBody)
		}
	}
	// Symlink path must also fail and increment error count.
	symPath := filepath.Join(tmpDir, "sym-plan.json")
	if err := os.Symlink(planFile, symPath); err != nil {
		t.Fatal(err)
	}
	if err := proxy.ReloadPolicyFile(symPath); err == nil {
		t.Fatal("expected error reloading symlink policy")
	}

	st = proxy.Stats()
	if st.PolicyReloads != 1 || st.PolicyReloadErrors != 3 {
		t.Fatalf("expected reloads=1 errors=3, got %+v", st)
	}
	if proxy.Policy() == nil || proxy.Policy().RunID != "reload-v2" {
		t.Fatalf("expected previous policy reload-v2 preserved after bad reloads, got %+v", proxy.Policy())
	}
	if rec := doReq("/v2/block?q=evil", "198.51.100.1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("v2 virtual patch must stay active after failed reloads, got %d", rec.Code)
	}

	// Proxy without PolicyPath returns ErrNoPolicyPath and does NOT increment PolicyReloadErrors.
	noPathProxy, err := NewProxy(ProxyConfig{
		OriginURL: originSrv.URL,
		DecoyURL:  decoySrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := noPathProxy.ReloadPolicyFile(""); !errors.Is(err, ErrNoPolicyPath) {
		t.Fatalf("expected ErrNoPolicyPath, got %v", err)
	}
	if st := noPathProxy.Stats(); st.PolicyReloadErrors != 0 || st.PolicyReloads != 0 {
		t.Fatalf("ErrNoPolicyPath must not increment counters: %+v", st)
	}

	// Explicit path works even when PolicyPath is empty.
	if err := os.WriteFile(planFile, []byte(planV2), 0644); err != nil {
		t.Fatal(err)
	}
	if err := noPathProxy.ReloadPolicyFile(planFile); err != nil {
		t.Fatalf("explicit ReloadPolicyFile failed: %v", err)
	}
	if noPathProxy.Policy() == nil || noPathProxy.Policy().RunID != "reload-v2" {
		t.Fatalf("explicit reload did not activate reload-v2")
	}
}

func TestAdminReloadEndpointAllStatuses(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	// 1. 409 Conflict when PolicyPath is unset.
	noPathProxy, err := NewProxy(ProxyConfig{
		OriginURL: originSrv.URL,
		DecoyURL:  decoySrv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	noPathAdmin := NewAdminHandler(noPathProxy)
	rec409 := httptest.NewRecorder()
	noPathAdmin.ServeHTTP(rec409, httptest.NewRequest(http.MethodPost, "/edge/reload", nil))
	if rec409.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %d body=%s", rec409.Code, rec409.Body.String())
	}
	if ct := rec409.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("409 Content-Type=%q", ct)
	}
	if cc := rec409.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("409 Cache-Control=%q", cc)
	}
	var errPayload map[string]any
	if err := json.Unmarshal(rec409.Body.Bytes(), &errPayload); err != nil {
		t.Fatalf("409 body not valid JSON: %v", err)
	}
	if errPayload["reloaded"] != false || errPayload["status"] != float64(http.StatusConflict) {
		t.Fatalf("unexpected 409 JSON payload: %+v", errPayload)
	}

	// 2. Configured PolicyPath proxy.
	tmpDir := t.TempDir()
	planFile := filepath.Join(tmpDir, "defense-plan.json")
	planV1 := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "admin-v1",
		"token_prefix": "p1",
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/old-patch","param":"q","exploit_pattern":"(?i)bad"}
			]
		}
	}`
	if err := os.WriteFile(planFile, []byte(planV1), 0644); err != nil {
		t.Fatal(err)
	}
	polV1, err := LoadPolicyFile(planFile)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     polV1,
		PolicyPath: planFile,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := NewAdminHandler(proxy)

	// 405 Method Not Allowed with Allow: POST.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodHead} {
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest(method, "/edge/reload", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("%s /edge/reload: got %d allow=%q, want 405 POST", method, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// 400 Bad Request on query, trailing '?', body, chunked body, RawPath, and absolute URI.
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"query", httptest.NewRequest(http.MethodPost, "/edge/reload?force=1", nil)},
		{"force-query", httptest.NewRequest(http.MethodPost, "/edge/reload?", nil)},
		{"body", httptest.NewRequest(http.MethodPost, "/edge/reload", strings.NewReader(`{"x":1}`))},
		{"chunked-body", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/edge/reload", io.NopCloser(strings.NewReader("x")))
			r.TransferEncoding = []string{"chunked"}
			return r
		}()},
		{"raw-path", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/edge/reload", nil)
			r.URL.RawPath = "/edge%2Freload"
			return r
		}()},
		{"abs-uri", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8001/edge/reload", nil)
			return r
		}()},
	} {
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, tc.req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("case %s: got %d, want 400", tc.name, rec.Code)
		}
	}

	// 421 Misdirected Request under server.Wrap StrictAuthority.
	strictAdmin := server.Wrap("127.0.0.1:8001", admin)
	badHostReq := httptest.NewRequest(http.MethodPost, "/edge/reload", nil)
	badHostReq.Host = "evil.invalid:8001"
	rec421 := httptest.NewRecorder()
	strictAdmin.ServeHTTP(rec421, badHostReq)
	if rec421.Code != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 Misdirected Request on mismatched Host, got %d", rec421.Code)
	}

	// 200 OK JSON ReloadResponse after updating policy file on disk.
	planV2 := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "admin-v2",
		"token_prefix": "p2",
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/new-patch","param":"q","exploit_pattern":"(?i)bad"},
				{"finding_id":"VP-2","disposition":"accepted","action_class":"virtual_patch","route_path":"/new-patch-2","param":"id","exploit_pattern":"(?i)union"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/new-lure","vuln_type":"secret_leak"}
			]
		}
	}`
	if err := os.WriteFile(planFile, []byte(planV2), 0644); err != nil {
		t.Fatal(err)
	}
	goodReq := httptest.NewRequest(http.MethodPost, "/edge/reload", nil)
	goodReq.Host = "127.0.0.1:8001"
	rec200 := httptest.NewRecorder()
	strictAdmin.ServeHTTP(rec200, goodReq)
	if rec200.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on valid reload, got %d body=%s", rec200.Code, rec200.Body.String())
	}
	if rec200.Header().Get("Cache-Control") != "private, no-store" || rec200.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("unexpected 200 headers: %+v", rec200.Header())
	}
	var rr ReloadResponse
	if err := json.Unmarshal(rec200.Body.Bytes(), &rr); err != nil {
		t.Fatalf("decode ReloadResponse: %v", err)
	}
	if !rr.Reloaded || rr.PolicyReloads != 1 || rr.VirtualPatches != 2 || rr.ShadowDiverts != 1 || rr.TokenPrefix != "p2" || rr.LastReloadUnix <= 0 {
		t.Fatalf("unexpected ReloadResponse: %+v", rr)
	}

	// Verify V2 now active.
	vpRec := httptest.NewRecorder()
	proxy.ServeHTTP(vpRec, httptest.NewRequest(http.MethodGet, "/new-patch?q=bad", nil))
	if vpRec.Code != http.StatusForbidden {
		t.Fatalf("expected /new-patch blocked (403) after reload, got %d", vpRec.Code)
	}

	// 400 Bad Request JSON on invalid policy file -> keeps V2 active!
	if err := os.WriteFile(planFile, []byte(`{"schema_version":"v1","uafg":{"findings":[{"finding_id":"X","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"(unclosed"}]}}`), 0644); err != nil {
		t.Fatal(err)
	}
	recBadPol := httptest.NewRecorder()
	admin.ServeHTTP(recBadPol, httptest.NewRequest(http.MethodPost, "/edge/reload", nil))
	if recBadPol.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid policy file, got %d body=%s", recBadPol.Code, recBadPol.Body.String())
	}
	if recBadPol.Header().Get("Content-Type") != "application/json; charset=utf-8" || recBadPol.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected 400 bad-policy headers: %+v", recBadPol.Header())
	}
	var badPayload map[string]any
	if err := json.Unmarshal(recBadPol.Body.Bytes(), &badPayload); err != nil {
		t.Fatalf("400 bad-policy body not JSON: %v", err)
	}
	if badPayload["reloaded"] != false || badPayload["status"] != float64(http.StatusBadRequest) {
		t.Fatalf("unexpected 400 bad-policy JSON: %+v", badPayload)
	}

	// Old V2 policy must remain active and stats must reflect 1 reload + 1 error.
	vpRec2 := httptest.NewRecorder()
	proxy.ServeHTTP(vpRec2, httptest.NewRequest(http.MethodGet, "/new-patch?q=bad", nil))
	if vpRec2.Code != http.StatusForbidden {
		t.Fatalf("expected V2 policy retained after 400 bad reload, got %d", vpRec2.Code)
	}
	if st := proxy.Stats(); st.PolicyReloads != 1 || st.PolicyReloadErrors != 1 {
		t.Fatalf("expected reloads=1 errors=1, got %+v", st)
	}
}

func TestProxyReloadConcurrentRace(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	planAJSON := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "race-a",
		"token_prefix": "ra",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-A","disposition":"accepted","action_class":"virtual_patch","route_path":"/vp-a","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-A","disposition":"accepted","action_class":"shadow_divert","route_path":"/sd-a","vuln_type":"secret_leak"}
			]
		}
	}`
	planBJSON := `{
		"schema_version": "defense-plan-v1.0",
		"run_id": "race-b",
		"token_prefix": "rb",
		"allowlist": ["10.1.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-B","disposition":"accepted","action_class":"virtual_patch","route_path":"/vp-b","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-B","disposition":"accepted","action_class":"shadow_divert","route_path":"/sd-b","vuln_type":"secret_leak"}
			]
		}
	}`

	tmpDir := t.TempDir()
	planFileA := filepath.Join(tmpDir, "plan-a.json")
	planFileB := filepath.Join(tmpDir, "plan-b.json")
	badFile := filepath.Join(tmpDir, "plan-bad.json")
	if err := os.WriteFile(planFileA, []byte(planAJSON), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planFileB, []byte(planBJSON), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badFile, []byte("{corrupt"), 0644); err != nil {
		t.Fatal(err)
	}

	polA, err := LoadPolicyFile(planFileA)
	if err != nil {
		t.Fatal(err)
	}
	polB, err := LoadPolicyFile(planFileB)
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     polA,
		PolicyPath: planFileA,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := NewAdminHandler(proxy)

	var wg sync.WaitGroup
	// 8 concurrent traffic workers hitting ServeHTTP.
	trafficCases := []struct {
		path string
		ip   string
	}{
		{"/benign", "198.51.100.1"},
		{"/vp-a?q=evil", "198.51.100.2"},
		{"/vp-b?q=evil", "198.51.100.3"},
		{"/sd-a", "198.51.100.4"},
		{"/sd-b", "198.51.100.5"},
		{"/vp-a?q=evil", "10.0.0.5"},
		{"/vp-b?q=evil", "10.1.0.5"},
	}
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				tc := trafficCases[(id+i)%len(trafficCases)]
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, tc.path, nil)
				req.Header.Set("X-Forwarded-For", tc.ip)
				proxy.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
					t.Errorf("unexpected proxy status=%d for %s", rec.Code, tc.path)
				}
			}
		}(g)
	}

	// 4 concurrent reloaders exercising ReloadPolicy, ReloadPolicyFile (good & bad), and POST /edge/reload.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				switch (id + i) % 4 {
				case 0:
					if i%2 == 0 {
						proxy.ReloadPolicy(polA)
					} else {
						proxy.ReloadPolicy(polB)
					}
				case 1:
					if err := proxy.ReloadPolicyFile(planFileB); err != nil {
						t.Errorf("ReloadPolicyFile(B): %v", err)
					}
				case 2:
					if err := proxy.ReloadPolicyFile(badFile); err == nil {
						t.Errorf("expected error reloading badFile")
					}
				case 3:
					rec := httptest.NewRecorder()
					admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/edge/reload", nil))
					if rec.Code != http.StatusOK {
						t.Errorf("concurrent POST /edge/reload code=%d body=%s", rec.Code, rec.Body.String())
					}
				}
			}
		}(g)
	}

	// 2 concurrent admin readers scraping /edge/stats and /edge/metrics.
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				path := "/edge/stats"
				if (id+i)%2 == 1 {
					path = "/edge/metrics"
				}
				rec := httptest.NewRecorder()
				admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent GET %s code=%d", path, rec.Code)
				}
			}
		}(g)
	}

	wg.Wait()

	st := proxy.Stats()
	if st.TotalRequests != 320 || st.PolicyReloads == 0 || st.PolicyReloadErrors == 0 || st.LastReloadUnix <= 0 {
		t.Fatalf("unexpected post-race stats: %+v", st)
	}
	if proxy.Policy() == nil {
		t.Fatal("active policy unexpectedly nil after concurrent reloads")
	}
}

func TestParseDecoyURLsValidationAndDedup(t *testing.T) {
	// Single URL.
	urls, err := ParseDecoyURLs("http://127.0.0.1:8080")
	if err != nil || len(urls) != 1 || urls[0].String() != "http://127.0.0.1:8080" {
		t.Fatalf("single URL parse failed: urls=%v err=%v", urls, err)
	}

	// Multiple URLs with whitespace, case differences, trailing root slash dedup, and IPv6/https.
	urls, err = ParseDecoyURLs(" HTTP://Decoy-1.Internal:8080/ , https://decoy-2.internal:8443 , http://decoy-1.internal:8080 , http://[::1]:8082 , ")
	if err != nil {
		t.Fatalf("multi URL parse failed: %v", err)
	}
	want := []string{
		"http://decoy-1.internal:8080",
		"https://decoy-2.internal:8443",
		"http://[::1]:8082",
	}
	if len(urls) != len(want) {
		t.Fatalf("got %d URLs (%v), want %d (%v)", len(urls), urls, len(want), want)
	}
	for i, w := range want {
		if urls[i].String() != w {
			t.Errorf("urls[%d] = %q, want %q", i, urls[i].String(), w)
		}
	}

	// Exactly MaxDecoyPoolSize (16) unique URLs + duplicates succeeds.
	var parts []string
	for i := 0; i < MaxDecoyPoolSize; i++ {
		parts = append(parts, fmt.Sprintf("http://127.0.0.1:%d", 18000+i))
	}
	parts = append(parts, "http://127.0.0.1:18000", "http://127.0.0.1:18001/")
	urls16, err := ParseDecoyURLs(strings.Join(parts, ","))
	if err != nil || len(urls16) != MaxDecoyPoolSize {
		t.Fatalf("16 unique URLs + dups failed: len=%d err=%v", len(urls16), err)
	}

	// MaxDecoyPoolSize + 1 (17) unique URLs rejected.
	parts17 := append(parts, "http://127.0.0.1:19999")
	if _, err := ParseDecoyURLs(strings.Join(parts17, ",")); err == nil {
		t.Fatal("expected error for 17 unique decoy URLs")
	}

	// Invalid cases.
	for _, raw := range []string{
		"",
		"   ",
		",,,",
		"ftp://127.0.0.1:8080",
		"ws://127.0.0.1:8080",
		"http://",
		"http://:8080",
		"127.0.0.1:8080",
		"http:opaque",
		"http://127.0.0.1:8080,ftp://127.0.0.1:8081",
	} {
		if _, err := ParseDecoyURLs(raw); err == nil {
			t.Errorf("ParseDecoyURLs(%q) unexpectedly succeeded", raw)
		}
	}

	// ProxyConfig.DecoyURLs validation: nil element, invalid scheme/port, >16 unique, and post-init mutation isolation.
	u1, _ := url.Parse("http://127.0.0.1:18100")
	u2, _ := url.Parse("http://127.0.0.1:18101")
	if _, err := NewProxy(ProxyConfig{OriginURL: "http://127.0.0.1:9000", DecoyURLs: []*url.URL{u1, nil}}); err == nil {
		t.Fatal("expected error for nil element in DecoyURLs")
	}
	if _, err := NewProxy(ProxyConfig{OriginURL: "http://127.0.0.1:9000", DecoyURLs: []*url.URL{{Scheme: "ftp", Host: "127.0.0.1:8080"}}}); err == nil {
		t.Fatal("expected error for ftp scheme in DecoyURLs")
	}
	if _, err := NewProxy(ProxyConfig{OriginURL: "http://127.0.0.1:9000", DecoyURLs: []*url.URL{{Scheme: "http", Host: "127.0.0.1:badport"}}}); err == nil {
		t.Fatal("expected error for invalid port in DecoyURLs")
	}
	tooMany := make([]*url.URL, MaxDecoyPoolSize+1)
	for i := range tooMany {
		tooMany[i], _ = url.Parse(fmt.Sprintf("http://127.0.0.1:%d", 18200+i))
	}
	if _, err := NewProxy(ProxyConfig{OriginURL: "http://127.0.0.1:9000", DecoyURLs: tooMany}); err == nil {
		t.Fatal("expected error for >16 unique DecoyURLs")
	}

	// Dedup and mutation isolation on ProxyConfig.DecoyURLs.
	u1Copy, _ := url.Parse("HTTP://127.0.0.1:18100/")
	inSlice := []*url.URL{u1, u2, u1Copy}
	p, err := NewProxy(ProxyConfig{
		OriginURL: "http://127.0.0.1:9000",
		DecoyURLs: inSlice,
	})
	if err != nil {
		t.Fatalf("NewProxy(DecoyURLs): %v", err)
	}
	u1.Host = "mutated.invalid:9999"
	inSlice[0] = nil
	if st := p.Stats(); st.DecoyPoolSize != 2 {
		t.Fatalf("DecoyPoolSize=%d, want 2", st.DecoyPoolSize)
	}
	if p.decoys[0].url.Host != "127.0.0.1:18100" {
		t.Fatalf("proxy decoy URL mutated externally: %q", p.decoys[0].url.Host)
	}
}

func TestSelectDecoyIndexConsistencyStickinessAndDistribution(t *testing.T) {
	// Nil proxy and single-node pool always return 0.
	var nilProxy *Proxy
	if got := nilProxy.SelectDecoyIndex("198.51.100.1"); got != 0 {
		t.Fatalf("nilProxy.SelectDecoyIndex = %d, want 0", got)
	}
	single, err := NewProxy(ProxyConfig{
		OriginURL: "http://127.0.0.1:9000",
		DecoyURL:  "http://127.0.0.1:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"", "198.51.100.1", "2001:db8::1"} {
		if got := single.SelectDecoyIndex(ip); got != 0 {
			t.Fatalf("single.SelectDecoyIndex(%q) = %d, want 0", ip, got)
		}
	}

	// 3-node and 4-node pools for stickiness, distribution, and Jump Consistent Hash minimal movement.
	p3, err := NewProxy(ProxyConfig{
		OriginURL: "http://127.0.0.1:9000",
		DecoyURL:  "http://127.0.0.1:8080,http://127.0.0.1:8081,http://127.0.0.1:8082",
	})
	if err != nil {
		t.Fatal(err)
	}
	p4, err := NewProxy(ProxyConfig{
		OriginURL: "http://127.0.0.1:9000",
		DecoyURL:  "http://127.0.0.1:8080,http://127.0.0.1:8081,http://127.0.0.1:8082,http://127.0.0.1:8083",
	})
	if err != nil {
		t.Fatal(err)
	}

	var counts [4]int
	moved := 0
	const totalIPs = 400
	for i := 0; i < totalIPs; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1)
		idx3 := p3.SelectDecoyIndex(ip)
		idx4 := p4.SelectDecoyIndex(ip)
		if idx3 < 0 || idx3 >= 3 || idx4 < 0 || idx4 >= 4 {
			t.Fatalf("index out of range: idx3=%d idx4=%d", idx3, idx4)
		}
		// Campaign stickiness: repeated queries always return identical node.
		for rep := 0; rep < 5; rep++ {
			if p4.SelectDecoyIndex(ip) != idx4 {
				t.Fatalf("non-deterministic SelectDecoyIndex for %s", ip)
			}
		}
		counts[idx4]++
		if idx4 != idx3 {
			moved++
			// Jump Consistent Hash invariant: when growing 3 -> 4, moved keys ONLY land on bucket 3!
			if idx4 != 3 {
				t.Fatalf("jump hash invariant violated for %s: %d -> %d", ip, idx3, idx4)
			}
		}
	}
	for b, c := range counts {
		if c < 60 || c > 140 {
			t.Fatalf("unbalanced decoy distribution across 4 buckets: %v (bucket %d has %d)", counts, b, c)
		}
	}
	if moved == 0 || moved > 160 {
		t.Fatalf("unexpected Jump Consistent Hash movement growing 3->4: moved=%d/%d", moved, totalIPs)
	}

	// Zero-allocation guarantee.
	allocs := testing.AllocsPerRun(100, func() {
		_ = p4.SelectDecoyIndex("198.51.100.42")
	})
	if allocs != 0 {
		t.Fatalf("SelectDecoyIndex allocated %.2f times/op, want 0", allocs)
	}
}

func TestMultiDecoyPoolStickinessFailoverAndAllDeadFailOpen(t *testing.T) {
	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"uafg": {
			"findings": [{
				"finding_id": "SD-1",
				"disposition": "accepted",
				"action_class": "shadow_divert",
				"route_path": "/debug/config",
				"vuln_type": "secret_leak"
			}]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	// Helper: find an IP whose SelectDecoyIndex(ip) == wantIdx.
	findIPForBucket := func(p *Proxy, wantIdx int) string {
		for i := 1; i < 1000; i++ {
			ip := fmt.Sprintf("198.51.100.%d", i)
			if i > 250 {
				ip = fmt.Sprintf("203.0.113.%d", i-250)
			}
			if p.SelectDecoyIndex(ip) == wantIdx {
				return ip
			}
		}
		t.Fatalf("could not find IP hashing to bucket %d", wantIdx)
		return ""
	}

	t.Run("stickiness_and_primary_dead_failover_with_post_body_replay", func(t *testing.T) {
		var (
			originHits atomic.Int64
			mu         sync.Mutex
			hits       [3]int
			lastBody   [3]string
			lastHost   [3]string
			lastXFF    [3]string
			lastMethod [3]string
		)
		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originHits.Add(1)
			w.Header().Set("X-Backend", "prod-origin")
			w.WriteHeader(http.StatusOK)
		}))
		defer originSrv.Close()

		var decoys [3]*httptest.Server
		var decoyURLs []string
		for i := 0; i < 3; i++ {
			idx := i
			decoys[idx] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				hits[idx]++
				lastBody[idx] = string(b)
				lastHost[idx] = r.Host
				lastXFF[idx] = r.Header.Get("X-Forwarded-For")
				lastMethod[idx] = r.Method
				mu.Unlock()
				w.Header().Set("X-Backend", fmt.Sprintf("decoy-%d", idx))
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"decoy":%d}`, idx)
			}))
			decoyURLs = append(decoyURLs, decoys[idx].URL)
		}
		defer func() {
			for _, d := range decoys {
				d.Close()
			}
		}()

		var nowMu sync.Mutex
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

		proxy, err := NewProxy(ProxyConfig{
			OriginURL:  originSrv.URL,
			DecoyURL:   strings.Join(decoyURLs, ","),
			Policy:     pol,
			Mode:       ModeEnforce,
			TrustProxy: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		proxy.nowFunc = func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}

		edgeSrv := httptest.NewServer(proxy)
		defer edgeSrv.Close()

		// 1. Stickiness: IP hashing to bucket 0 hits decoy-0 repeatedly.
		ip0 := findIPForBucket(proxy, 0)
		for i := 0; i < 3; i++ {
			req, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/debug/config", nil)
			req.Header.Set("X-Forwarded-For", ip0)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.Header.Get("X-Backend") != "decoy-0" {
				t.Fatalf("expected sticky decoy-0, got %q", resp.Header.Get("X-Backend"))
			}
		}
		if st := proxy.Stats(); st.DecoyPoolSize != 3 || st.DecoyFailovers != 0 || st.DecoyErrors != 0 || st.FailOpenFallbacks != 0 {
			t.Fatalf("unexpected healthy pool stats: %+v", st)
		}

		// 2. Kill primary decoy-0 -> POST with JSON payload MUST failover in ring order to decoy-1 with body replay and failOpenFallbacks==0!
		decoys[0].Close()

		payload := `{"op":"dump","blob":"` + strings.Repeat("Z", 8192) + `"}`
		req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/debug/config?mode=1", bytes.NewBufferString(payload))
		req.Host = "api.prod.test"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", ip0)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST failover failed: %v", err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Backend") != "decoy-1" || string(respBody) != `{"decoy":1}` {
			t.Fatalf("expected failover to decoy-1, got status=%d backend=%q body=%q", resp.StatusCode, resp.Header.Get("X-Backend"), string(respBody))
		}
		if originHits.Load() != 0 {
			t.Fatalf("origin must NOT be hit when secondary decoy is alive, originHits=%d", originHits.Load())
		}
		mu.Lock()
		if lastMethod[1] != http.MethodPost || lastBody[1] != payload || lastHost[1] != "api.prod.test" || lastXFF[1] != ip0 {
			t.Fatalf("decoy-1 replayed request mismatch: method=%q bodyLen=%d host=%q xff=%q", lastMethod[1], len(lastBody[1]), lastHost[1], lastXFF[1])
		}
		mu.Unlock()

		st := proxy.Stats()
		if st.DecoyErrors != 1 || st.DecoyFailovers != 1 || st.FailOpenFallbacks != 0 || st.OriginForwarded != 0 {
			t.Fatalf("unexpected failover stats: %+v", st)
		}

		// 3. Immediate follow-up request during 5s cooldown skips dead decoy-0 directly to decoy-1 without new error!
		req2, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/debug/config", nil)
		req2.Header.Set("X-Forwarded-For", ip0)
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp2.Body.Close()
		if resp2.Header.Get("X-Backend") != "decoy-1" {
			t.Fatalf("expected cooldown-bypass directly to decoy-1, got %q", resp2.Header.Get("X-Backend"))
		}
		if st2 := proxy.Stats(); st2.DecoyErrors != 1 || st2.FailOpenFallbacks != 0 {
			t.Fatalf("expected cooldown to avoid hitting dead decoy-0 again, got %+v", st2)
		}

		// 4. Kill decoy-1 as well -> double failover to decoy-2 with POST body replay and STILL failOpenFallbacks==0!
		decoys[1].Close()
		nowMu.Lock()
		now = now.Add(10 * time.Second) // expire decoy-0 cooldown so ring order 0 -> 1 -> 2 is exercised!
		nowMu.Unlock()

		req3, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/debug/config", bytes.NewBufferString(`{"hop":"third"}`))
		req3.Header.Set("X-Forwarded-For", ip0)
		resp3, err := http.DefaultClient.Do(req3)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp3.Body.Close()
		if resp3.StatusCode != http.StatusOK || resp3.Header.Get("X-Backend") != "decoy-2" {
			t.Fatalf("expected failover to decoy-2, got status=%d backend=%q", resp3.StatusCode, resp3.Header.Get("X-Backend"))
		}
		mu.Lock()
		if lastBody[2] != `{"hop":"third"}` {
			t.Fatalf("decoy-2 body=%q, want %q", lastBody[2], `{"hop":"third"}`)
		}
		mu.Unlock()
		if st3 := proxy.Stats(); st3.DecoyErrors != 3 || st3.DecoyFailovers != 3 || st3.FailOpenFallbacks != 0 || originHits.Load() != 0 {
			t.Fatalf("expected 2-hop failover to decoy-2 with 0 fail-open, got stats=%+v originHits=%d", st3, originHits.Load())
		}
	})

	t.Run("all_decoys_dead_fail_open_and_cooldown_recovery_probe", func(t *testing.T) {
		var (
			originMu   sync.Mutex
			originBody string
			originHits int
		)
		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			originMu.Lock()
			originHits++
			originBody = string(b)
			originMu.Unlock()
			w.Header().Set("X-Backend", "prod-origin")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"origin_recovered":true}`))
		}))
		defer originSrv.Close()

		// Controllable decoy transport so we can simulate all-dead -> recovery probe cleanly.
		var nodeDown [3]atomic.Bool
		nodeDown[0].Store(true)
		nodeDown[1].Store(true)
		nodeDown[2].Store(true)
		var probeCounts [3]atomic.Int64

		decoyRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var idx int
			switch r.URL.Host {
			case "decoy0.internal:8080":
				idx = 0
			case "decoy1.internal:8080":
				idx = 1
			case "decoy2.internal:8080":
				idx = 2
			default:
				return nil, fmt.Errorf("unexpected decoy host %q", r.URL.Host)
			}
			probeCounts[idx].Add(1)
			if nodeDown[idx].Load() {
				return nil, errors.New("connection refused")
			}
			body := []byte(fmt.Sprintf(`{"recovered_decoy":%d}`, idx))
			return &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        http.Header{"X-Backend": {fmt.Sprintf("decoy-%d", idx)}},
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       r,
			}, nil
		})

		proxy, err := NewProxy(ProxyConfig{
			OriginURL:      originSrv.URL,
			DecoyURL:       "http://decoy0.internal:8080,http://decoy1.internal:8080,http://decoy2.internal:8080",
			Policy:         pol,
			Mode:           ModeEnforce,
			TrustProxy:     true,
			DecoyTransport: decoyRT,
		})
		if err != nil {
			t.Fatal(err)
		}
		edgeSrv := httptest.NewServer(proxy)
		defer edgeSrv.Close()

		ip1 := findIPForBucket(proxy, 1)

		// 1. All 3 decoys dead -> tries 1 -> 2 -> 0 (3 errors, 2 failovers) -> ONLY THEN Fails-Open to origin with body replay!
		payload := `{"all_dead":"replay_to_origin"}`
		req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/debug/config", bytes.NewBufferString(payload))
		req.Header.Set("X-Forwarded-For", ip1)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Backend") != "prod-origin" {
			t.Fatalf("expected Fail-Open to prod-origin, got status=%d backend=%q", resp.StatusCode, resp.Header.Get("X-Backend"))
		}
		originMu.Lock()
		if originHits != 1 || originBody != payload {
			t.Fatalf("origin fallback mismatch: hits=%d body=%q", originHits, originBody)
		}
		originMu.Unlock()
		if probeCounts[0].Load() != 1 || probeCounts[1].Load() != 1 || probeCounts[2].Load() != 1 {
			t.Fatalf("expected all 3 decoys tried once before Fail-Open, got probes=%d,%d,%d",
				probeCounts[0].Load(), probeCounts[1].Load(), probeCounts[2].Load())
		}
		st := proxy.Stats()
		if st.DecoyErrors != 3 || st.DecoyFailovers != 2 || st.FailOpenFallbacks != 1 || st.OriginForwarded != 1 {
			t.Fatalf("unexpected all-dead Fail-Open stats: %+v", st)
		}

		// 2. All 3 nodes are now in cooldown; bring primary decoy-1 back online -> next request MUST still probe from primaryIdx (1) and recover immediately!
		nodeDown[1].Store(false)
		reqRec, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+"/debug/config", nil)
		reqRec.Header.Set("X-Forwarded-For", ip1)
		respRec, err := http.DefaultClient.Do(reqRec)
		if err != nil {
			t.Fatal(err)
		}
		_ = respRec.Body.Close()
		if respRec.StatusCode != http.StatusOK || respRec.Header.Get("X-Backend") != "decoy-1" {
			t.Fatalf("expected recovery probe to primary decoy-1, got status=%d backend=%q", respRec.StatusCode, respRec.Header.Get("X-Backend"))
		}
		if proxy.decoys[1].unhealthyUntil.Load() != 0 {
			t.Fatalf("expected decoy-1 unhealthyUntil reset to 0 after recovery, got %d", proxy.decoys[1].unhealthyUntil.Load())
		}
		if st2 := proxy.Stats(); st2.FailOpenFallbacks != 1 {
			t.Fatalf("recovery request must not fail-open, stats=%+v", st2)
		}
	})

	t.Run("non_replayable_large_body_fails_open_without_decoy_retry", func(t *testing.T) {
		originHits := atomic.Int64{}
		originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originHits.Add(1)
			w.Header().Set("X-Backend", "prod-origin")
			w.WriteHeader(http.StatusOK)
		}))
		defer originSrv.Close()

		dead0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		dead0URL := dead0.URL
		dead0.Close()
		alive1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Backend", "decoy-1")
			w.WriteHeader(http.StatusOK)
		}))
		defer alive1.Close()

		proxy, err := NewProxy(ProxyConfig{
			OriginURL:  originSrv.URL,
			DecoyURL:   dead0URL + "," + alive1.URL,
			Policy:     pol,
			Mode:       ModeEnforce,
			TrustProxy: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		edgeSrv := httptest.NewServer(proxy)
		defer edgeSrv.Close()

		ip0 := findIPForBucket(proxy, 0)
		largeBody := bytes.Repeat([]byte("X"), maxReplayBodyBytes+1024)
		req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/debug/config", bytes.NewReader(largeBody))
		req.Header.Set("X-Forwarded-For", ip0)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Backend") != "prod-origin" || originHits.Load() != 1 {
			t.Fatalf("expected non-replayable large body to fail-open directly to origin, got status=%d backend=%q originHits=%d",
				resp.StatusCode, resp.Header.Get("X-Backend"), originHits.Load())
		}
		if st := proxy.Stats(); st.DecoyErrors != 1 || st.DecoyFailovers != 0 || st.FailOpenFallbacks != 1 {
			t.Fatalf("unexpected non-replayable stats: %+v", st)
		}
	})
}

func TestAdaptiveTarpitL3L4SafetyRedlinesAndContextCancel(t *testing.T) {
	// 1. Config validation and normalization.
	for _, tc := range []struct {
		name string
		min  time.Duration
		max  time.Duration
	}{
		{"neg-min", -time.Millisecond, 10 * time.Millisecond},
		{"neg-max", 0, -time.Millisecond},
		{"min-gt-max", 200 * time.Millisecond, 100 * time.Millisecond},
		{"exceeds-5s", 0, MaxTarpitDuration + time.Millisecond},
	} {
		if _, err := NewProxy(ProxyConfig{
			OriginURL: "http://127.0.0.1:9000",
			DecoyURL:  "http://127.0.0.1:8080",
			TarpitMin: tc.min,
			TarpitMax: tc.max,
		}); err == nil {
			t.Errorf("expected NewProxy error for tarpit case %s (%v..%v)", tc.name, tc.min, tc.max)
		}
	}

	// Normalization: TarpitMin > 0 && TarpitMax == 0 -> TarpitMax = TarpitMin.
	normProxy, err := NewProxy(ProxyConfig{
		OriginURL: "http://127.0.0.1:9000",
		DecoyURL:  "http://127.0.0.1:8080",
		TarpitMin: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("TarpitMin normalization failed: %v", err)
	}
	if normProxy.tarpitMin != 50*time.Millisecond || normProxy.tarpitMax != 50*time.Millisecond {
		t.Fatalf("unexpected normalized tarpit bounds: %v..%v", normProxy.tarpitMin, normProxy.tarpitMax)
	}

	// 2. Deterministic L3/L4 jitter band & 0-alloc guarantee.
	bandProxy, err := NewProxy(ProxyConfig{
		OriginURL: "http://127.0.0.1:9000",
		DecoyURL:  "http://127.0.0.1:8080",
		TarpitMin: 40 * time.Millisecond,
		TarpitMax: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	mid := 80 * time.Millisecond
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		path := fmt.Sprintf("/api/v1/item/%d", i)
		dL3 := bandProxy.computeTarpitDelay(ip, path, false)
		dL4 := bandProxy.computeTarpitDelay(ip, path, true)
		if dL3 < 40*time.Millisecond || dL3 > mid {
			t.Fatalf("L3 delay %v outside [40ms, 80ms]", dL3)
		}
		if dL4 < mid || dL4 > 120*time.Millisecond {
			t.Fatalf("L4 delay %v outside [80ms, 120ms]", dL4)
		}
		if bandProxy.computeTarpitDelay(ip, path, false) != dL3 || bandProxy.computeTarpitDelay(ip, path, true) != dL4 {
			t.Fatal("computeTarpitDelay is not deterministic")
		}
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_ = bandProxy.computeTarpitDelay("198.51.100.1", "/debug/config", true)
	}); allocs != 0 {
		t.Fatalf("computeTarpitDelay allocated %.2f times/op, want 0", allocs)
	}

	// 3. Safety Redlines: Allowlist, Virtual-Patch, Benign Origin, alert-only, and Breaker-tripped MUST NEVER be tarpitted!
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	decoyHits := atomic.Int64{}
	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.Header().Set("X-Backend", "decoy")
		w.WriteHeader(http.StatusOK)
	}))
	defer decoySrv.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"allowlist": ["10.0.0.0/24"],
		"uafg": {
			"findings": [
				{"finding_id":"VP-1","disposition":"accepted","action_class":"virtual_patch","route_path":"/vp","param":"q","exploit_pattern":"(?i)evil"},
				{"finding_id":"SD-1","disposition":"accepted","action_class":"shadow_divert","route_path":"/sd","vuln_type":"secret_leak"}
			]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	redlineProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     pol,
		Breaker:    NewBreaker(1, DefaultBreakerWindow, nil),
		Mode:       ModeEnforce,
		TrustProxy: true,
		TarpitMin:  300 * time.Millisecond,
		TarpitMax:  500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	checkFastNoTarpit := func(label, path, ip string, wantCode int) {
		t.Helper()
		start := time.Now()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		redlineProxy.ServeHTTP(rec, req)
		elapsed := time.Since(start)
		if rec.Code != wantCode {
			t.Fatalf("%s: status=%d, want %d", label, rec.Code, wantCode)
		}
		if elapsed > 100*time.Millisecond {
			t.Fatalf("%s was unexpectedly tarpitted: elapsed=%s", label, elapsed)
		}
	}
	checkFastNoTarpit("allowlist", "/sd", "10.0.0.5", http.StatusOK)
	checkFastNoTarpit("virtual-patch", "/vp?q=evil", "198.51.100.1", http.StatusForbidden)
	checkFastNoTarpit("benign-origin", "/benign", "198.51.100.2", http.StatusOK)
	if st := redlineProxy.Stats(); st.TarpitTotalMS != 0 {
		t.Fatalf("expected TarpitTotalMS==0 across allowlist/vp/origin, got %d", st.TarpitTotalMS)
	}

	// alert-only mode MUST NEVER tarpit even on /sd!
	alertProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     pol,
		Mode:       ModeAlertOnly,
		TrustProxy: true,
		TarpitMin:  300 * time.Millisecond,
		TarpitMax:  500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	startAlert := time.Now()
	recAlert := httptest.NewRecorder()
	reqAlert := httptest.NewRequest(http.MethodGet, "/sd", nil)
	reqAlert.Header.Set("X-Forwarded-For", "198.51.100.9")
	alertProxy.ServeHTTP(recAlert, reqAlert)
	if time.Since(startAlert) > 100*time.Millisecond || alertProxy.Stats().TarpitTotalMS != 0 {
		t.Fatalf("alert-only mode must never tarpit: elapsed=%s tarpitMS=%d", time.Since(startAlert), alertProxy.Stats().TarpitTotalMS)
	}

	// Breaker-tripped Fail-Open MUST NEVER tarpit!
	redlineProxy.breaker.AllowDivert("198.51.100.50") // fill capacity=1
	checkFastNoTarpit("breaker-tripped", "/sd", "198.51.100.51", http.StatusOK)
	if st := redlineProxy.Stats(); st.TarpitTotalMS != 0 || !st.BreakerOpen {
		t.Fatalf("breaker-tripped request must not tarpit: %+v", st)
	}

	// 4. Real L3 vs L4 adaptive tarpit timing & TarpitTotalMS accounting.
	consClient, err := NewConsoleClient("http://127.0.0.1:1", testConsoleKey, 50*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer consClient.CloseIdleConnections()
	consClient.Cache().Set("198.51.100.73", engine.Verdict{IP: "198.51.100.73", Found: true, RecommendedTier: "L3"})
	consClient.Cache().Set("198.51.100.74", engine.Verdict{IP: "198.51.100.74", Found: true, RecommendedTier: "L4"})

	tarpitProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Console:    consClient,
		Mode:       ModeEnforce,
		TrustProxy: true,
		TarpitMin:  30 * time.Millisecond,
		TarpitMax:  90 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	tStartL3 := time.Now()
	recL3 := httptest.NewRecorder()
	reqL3 := httptest.NewRequest(http.MethodGet, "/l3-path", nil)
	reqL3.Header.Set("X-Forwarded-For", "198.51.100.73")
	tarpitProxy.ServeHTTP(recL3, reqL3)
	elapsedL3 := time.Since(tStartL3)
	if recL3.Header().Get("X-Backend") != "decoy" || elapsedL3 < 25*time.Millisecond {
		t.Fatalf("L3 tarpit failed: backend=%q elapsed=%s", recL3.Header().Get("X-Backend"), elapsedL3)
	}
	msAfterL3 := tarpitProxy.Stats().TarpitTotalMS
	if msAfterL3 < 25 {
		t.Fatalf("expected TarpitTotalMS >= 25 after L3, got %d", msAfterL3)
	}

	tStartL4 := time.Now()
	recL4 := httptest.NewRecorder()
	reqL4 := httptest.NewRequest(http.MethodGet, "/l4-path", nil)
	reqL4.Header.Set("X-Forwarded-For", "198.51.100.74")
	tarpitProxy.ServeHTTP(recL4, reqL4)
	elapsedL4 := time.Since(tStartL4)
	if recL4.Header().Get("X-Backend") != "decoy" || elapsedL4 < 55*time.Millisecond {
		t.Fatalf("L4 tarpit failed: backend=%q elapsed=%s", recL4.Header().Get("X-Backend"), elapsedL4)
	}
	msAfterL4 := tarpitProxy.Stats().TarpitTotalMS
	if msAfterL4-msAfterL3 < 55 {
		t.Fatalf("expected L4 tarpit delta >= 55ms, got %d (total=%d)", msAfterL4-msAfterL3, msAfterL4)
	}

	// Sub-millisecond positive delay records at least 1ms.
	subMSProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     pol,
		Mode:       ModeEnforce,
		TrustProxy: true,
		TarpitMin:  200 * time.Microsecond,
		TarpitMax:  200 * time.Microsecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	recSub := httptest.NewRecorder()
	reqSub := httptest.NewRequest(http.MethodGet, "/sd", nil)
	reqSub.Header.Set("X-Forwarded-For", "198.51.100.75")
	subMSProxy.ServeHTTP(recSub, reqSub)
	if stSub := subMSProxy.Stats(); stSub.TarpitTotalMS < 1 {
		t.Fatalf("expected sub-ms tarpit to record >= 1ms, got %+v", stSub)
	}

	// 5. Context cancellation aborts tarpit immediately and does NOT forward to decoy!
	decoyHitsBefore := decoyHits.Load()
	cancelProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Policy:     pol,
		Mode:       ModeEnforce,
		TrustProxy: true,
		TarpitMin:  2 * time.Second,
		TarpitMax:  3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	cancelStart := time.Now()
	recCancel := httptest.NewRecorder()
	reqCancel := httptest.NewRequest(http.MethodGet, "/sd", nil).WithContext(ctx)
	reqCancel.Header.Set("X-Forwarded-For", "198.51.100.79")
	cancelProxy.ServeHTTP(recCancel, reqCancel)
	cancelElapsed := time.Since(cancelStart)

	if cancelElapsed > 300*time.Millisecond {
		t.Fatalf("tarpit did not abort promptly on context cancel: elapsed=%s", cancelElapsed)
	}
	if decoyHits.Load() != decoyHitsBefore {
		t.Fatalf("canceled tarpit request MUST NOT forward to decoy (hits=%d -> %d)", decoyHitsBefore, decoyHits.Load())
	}
	stCancel := cancelProxy.Stats()
	if stCancel.ShadowDiverted != 1 || stCancel.OriginForwarded != 0 || stCancel.TarpitTotalMS == 0 || stCancel.TarpitTotalMS > 500 {
		t.Fatalf("unexpected canceled tarpit stats: %+v", stCancel)
	}
}

func TestMultiDecoyFailoverAndTarpitConcurrentRace(t *testing.T) {
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer originSrv.Close()

	deadDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadDecoy.URL
	deadDecoy.Close()

	alive1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer alive1.Close()

	alive2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer alive2.Close()

	pol, err := LoadPolicyBytes([]byte(`{
		"schema_version": "defense-plan-v1.0",
		"uafg": {
			"findings": [{
				"finding_id": "SD-1",
				"disposition": "accepted",
				"action_class": "shadow_divert",
				"route_path": "/sd",
				"vuln_type": "secret_leak"
			}]
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   deadURL + "," + alive1.URL + "," + alive2.URL,
		Policy:     pol,
		Mode:       ModeEnforce,
		TrustProxy: true,
		TarpitMin:  time.Millisecond,
		TarpitMax:  3 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := NewAdminHandler(proxy)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/sd", strings.NewReader(`{"probe":true}`))
				req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", (id*16+i)%24+1))
				proxy.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent /sd status=%d", rec.Code)
				}
				mRec := httptest.NewRecorder()
				admin.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/edge/metrics", nil))
				if mRec.Code != http.StatusOK {
					t.Errorf("concurrent /edge/metrics status=%d", mRec.Code)
				}
			}
		}(g)
	}
	wg.Wait()

	st := proxy.Stats()
	if st.DecoyPoolSize != 3 || st.ShadowDiverted != 120 || st.FailOpenFallbacks != 0 || st.TarpitTotalMS < 120 {
		t.Fatalf("unexpected concurrent multi-decoy/tarpit stats: %+v", st)
	}
}

func TestAuthorizationApiKeyExtractionAndDiversion(t *testing.T) {
	rawTok := "hlk_" + strings.Repeat("aB12", 8)
	akPrefixTok := "ak_" + strings.Repeat("cD34", 8)

	// Force '-' and '_' into URL-safe Base64 output so RawURLEncoding/URLEncoding
	// paths are deterministically exercised (StdEncoding/RawStdEncoding reject '-','_').
	rawURLPayload := "id>>>???:ak_" + rawTok
	b64RawURL := base64.RawURLEncoding.EncodeToString([]byte(rawURLPayload))
	if !strings.ContainsAny(b64RawURL, "-_") {
		t.Fatalf("expected URL-safe base64 payload %q to contain '-' or '_'", b64RawURL)
	}
	b64PaddedURL := base64.URLEncoding.EncodeToString([]byte(rawURLPayload))

	unitCases := []struct {
		name   string
		prefix string
		auth   string
		want   string
	}{
		{
			name:   "direct_raw_prefixed",
			prefix: "hlk",
			auth:   "ApiKey " + rawTok,
			want:   rawTok,
		},
		{
			name:   "direct_raw_case_insensitive",
			prefix: "hlk",
			auth:   "apikey   " + rawTok,
			want:   rawTok,
		},
		{
			name:   "direct_ak_prefixed",
			prefix: "hlk",
			auth:   "APIKEY ak_" + rawTok,
			want:   rawTok,
		},
		{
			name:   "direct_ak_generic",
			prefix: "",
			auth:   "ApiKey ak_" + rawTok,
			want:   rawTok,
		},
		{
			name:   "b64_std_id_secret",
			prefix: "hlk",
			auth:   "ApiKey " + base64.StdEncoding.EncodeToString([]byte("es-key-01:"+rawTok)),
			want:   rawTok,
		},
		{
			name:   "b64_std_id_ak_secret",
			prefix: "hlk",
			auth:   "ApiKey " + base64.StdEncoding.EncodeToString([]byte("es-key-02:ak_"+rawTok)),
			want:   rawTok,
		},
		{
			name:   "b64_rawstd_id_ak_secret",
			prefix: "hlk",
			auth:   "apikey " + base64.RawStdEncoding.EncodeToString([]byte("es-key-03:ak_"+rawTok)),
			want:   rawTok,
		},
		{
			name:   "b64_rawurl_id_ak_secret_prefixed",
			prefix: "hlk",
			auth:   "ApiKey " + b64RawURL,
			want:   rawTok,
		},
		{
			name:   "b64_rawurl_id_ak_secret_generic",
			prefix: "",
			auth:   "ApiKey " + b64RawURL,
			want:   rawTok,
		},
		{
			name:   "b64_padded_url_id_ak_secret",
			prefix: "hlk",
			auth:   "ApiKey " + b64PaddedURL,
			want:   rawTok,
		},
		{
			name:   "b64_token_in_left_field",
			prefix: "hlk",
			auth:   "ApiKey " + base64.StdEncoding.EncodeToString([]byte("ak_"+rawTok+":meta")),
			want:   rawTok,
		},
		{
			name:   "b64_no_colon",
			prefix: "hlk",
			auth:   "ApiKey " + base64.RawStdEncoding.EncodeToString([]byte("ak_"+rawTok)),
			want:   rawTok,
		},
		{
			name:   "token_prefix_ak_not_overstripped",
			prefix: "ak",
			auth:   "ApiKey " + akPrefixTok,
			want:   akPrefixTok,
		},
		{
			name:   "token_prefix_ak_with_ak_wrapper",
			prefix: "ak",
			auth:   "ApiKey " + base64.StdEncoding.EncodeToString([]byte("key1:ak_"+akPrefixTok)),
			want:   akPrefixTok,
		},
		{
			name:   "empty_apikey_value",
			prefix: "hlk",
			auth:   "ApiKey    ",
			want:   "",
		},
		{
			name:   "non_token_b64",
			prefix: "hlk",
			auth:   "ApiKey " + base64.StdEncoding.EncodeToString([]byte("es-key:not-a-honeytoken")),
			want:   "",
		},
		{
			name:   "oversized_apikey_rejected",
			prefix: "hlk",
			auth:   "ApiKey " + strings.Repeat("A", maxTokenCandidateBytes+64),
			want:   "",
		},
	}

	for _, tc := range unitCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://search.example.test/_search", nil)
			req.Header.Set("Authorization", tc.auth)
			got := extractTokenCandidate(req, tc.prefix)
			if got != tc.want {
				t.Fatalf("extractTokenCandidate(auth=%q, prefix=%q) = %q, want %q", tc.auth, tc.prefix, got, tc.want)
			}
		})
	}

	// End-to-end verification: ApiKey HoneyToken extraction triggers Console /control/verify-token
	// and silently shadow-diverts fresh attacker IPs to the decoy while forged keys pass to origin.
	store, decoySrv, consoleSrv, world := newTestDecoyAndConsole(t)

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "prod-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer originSrv.Close()

	var mintedToken string
	_, err := store.Execute(engine.RequestMeta{
		IP:        "198.51.100.60",
		UserAgent: "search-lure-worker",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		raw, _, _ := tx.MintLureToken(scene.ChannelEnv, "env-lure", 0)
		mintedToken = raw
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil || mintedToken == "" {
		t.Fatalf("failed to mint HoneyToken: err=%v tok=%q", err, mintedToken)
	}

	consClient, err := NewConsoleClient(consoleSrv.URL, testConsoleKey, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer consClient.CloseIdleConnections()

	proxy, err := NewProxy(ProxyConfig{
		OriginURL:   originSrv.URL,
		DecoyURL:    decoySrv.URL,
		Console:     consClient,
		Mode:        ModeEnforce,
		TokenPrefix: world.TokenPrefix(),
		TrustProxy:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeSrv := httptest.NewServer(proxy)
	defer edgeSrv.Close()

	send := func(urlBase, ip, auth string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, urlBase+"/_search", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("Authorization", auth)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	divertAuths := []struct {
		name string
		ip   string
		auth string
	}{
		{"direct", "203.0.113.101", "ApiKey " + mintedToken},
		{"ak_prefixed", "203.0.113.102", "apikey ak_" + mintedToken},
		{"b64_std_id_ak", "203.0.113.103", "ApiKey " + base64.StdEncoding.EncodeToString([]byte("es-id-1:ak_"+mintedToken))},
		{"b64_rawstd_id_raw", "203.0.113.104", "ApiKey " + base64.RawStdEncoding.EncodeToString([]byte("es-id-2:"+mintedToken))},
		{"b64_rawurl_id_ak", "203.0.113.105", "APIKEY " + base64.RawURLEncoding.EncodeToString([]byte("id>>>???:ak_"+mintedToken))},
	}
	for _, tc := range divertAuths {
		resp := send(edgeSrv.URL, tc.ip, tc.auth)
		if resp.Header.Get("X-Backend") == "prod-origin" {
			t.Fatalf("%s: expected ApiKey HoneyToken to divert to decoy, but hit origin", tc.name)
		}
	}

	// Forged key matching token shape must fail Console verification and pass through to origin.
	forged := world.TokenPrefix() + "_" + strings.Repeat("Z", 32)
	forgedResp := send(edgeSrv.URL, "203.0.113.106", "ApiKey "+base64.StdEncoding.EncodeToString([]byte("es-bad:ak_"+forged)))
	if forgedResp.Header.Get("X-Backend") != "prod-origin" {
		t.Fatalf("expected forged ApiKey token to pass through to origin")
	}

	st := proxy.Stats()
	if st.ShadowDiverted != 5 || st.OriginForwarded != 1 || st.FailOpenFallbacks != 0 {
		t.Fatalf("unexpected ApiKey diversion stats: %+v", st)
	}

	// Also verify generic mode (TokenPrefix unset) auto-detects Base64(id:ak_<tok>).
	genericProxy, err := NewProxy(ProxyConfig{
		OriginURL:  originSrv.URL,
		DecoyURL:   decoySrv.URL,
		Console:    consClient,
		Mode:       ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	genericSrv := httptest.NewServer(genericProxy)
	defer genericSrv.Close()

	genResp := send(genericSrv.URL, "203.0.113.107", "ApiKey "+base64.RawURLEncoding.EncodeToString([]byte("id>>>???:ak_"+mintedToken)))
	if genResp.Header.Get("X-Backend") == "prod-origin" {
		t.Fatalf("expected generic-mode ApiKey Base64(id:ak_tok) to divert to decoy")
	}
}
