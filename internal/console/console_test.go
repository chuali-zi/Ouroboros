package console

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const testKey = "only-tests-not-a-secret-000000000000000000000"
const consoleHost = "127.0.0.1:12345"

func newTestConsole(t testing.TB) (*Console, *engine.Store, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("console-test-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	c, err := New(store, "http://127.0.0.1:12344/", testKey, "v1.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	return c, store, &now
}

func doGet(c *Console, method, path string, h http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = consoleHost
	if h != nil {
		req.Header = h.Clone()
	}
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)
	return rec
}

func TestConsoleAuthCSPAndBoundaries(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/snapshot", nil, 401},
		{"GET", "/control/snapshot?key=bad", auth, 400},
		{"GET", "/control/snapshot?", auth, 400},
		{"POST", "/control/snapshot", auth, 405},
		{"GET", "/control/snapshot", http.Header{"Authorization": {testKey}}, 401},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, 401},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, 403},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}}, 200},
		{"GET", "/nonexistent", auth, 404},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
		if rec.Code != 200 && rec.Header().Get("ETag") != "" {
			t.Errorf("%s %s disclosed ETag before auth/success", tc.method, tc.path)
		}
	}

	// Verify static shell CSP sha256 matches embedded app.js and embeds ARTEX-01 without leaking live data or key.
	home := doGet(c, "GET", "/", nil)
	h := sha256.Sum256(script)
	wantHash := "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	if home.Code != 200 || !strings.Contains(home.Header().Get("Content-Security-Policy"), wantHash) {
		t.Fatalf("unexpected CSP header: %q", home.Header().Get("Content-Security-Policy"))
	}
	body := home.Body.String()
	if strings.Contains(body, testKey) || strings.Contains(body, "@@") || !strings.Contains(body, "ARTEX-01") || !strings.Contains(body, "SCAN-02") {
		t.Fatal("static shell missing replay data or contains template/key leakage")
	}
	if !strings.Contains(body, "OUROBOROS v5.2") {
		t.Fatal("static shell footer missing OUROBOROS v5.2")
	}
	pageText := string(page)
	for _, forbidden := range []string{"onclick=", "onchange=", "oninput=", "onsubmit=", "onerror=", "onload=", "http://", "https://"} {
		if strings.Contains(strings.ToLower(pageText), forbidden) {
			t.Fatalf("page.html violates strict CSP/offline invariant (%q found)", forbidden)
		}
	}
	scriptText := string(script)
	for _, mustHave := range []string{
		"/control/verdicts/stream",
		"/control/export/stix21",
		"/control/export/sigma",
		"/control/export/iocs.json",
		"/control/export/iocs.csv",
		"/control/metrics",
		"DNS OOB Canary",
		"SMTP / ESMTP 中继",
		"smtp_probes",
		"smtp_decoy",
		"MySQL v10 诱饵",
		"mysql_probes",
		"mysql_decoy",
		"LDAPv3 目录诱饵",
		"ldap_probes",
		"ldap_decoy",
		"Memcached 缓存诱饵",
		"memcached_probes",
		"memcached_decoy",
		"Docker / OCI 容器 API",
		"container_api_probes",
		"container_api_",
		"云密钥面 (Vault/Consul/etcd)",
		"vault_probes",
		"consul_probes",
		"etcd_probes",
		"vault_",
		"consul_",
		"etcd_",
		"WebSocket 双向诱饵",
		"TLS JA4 指纹",
		"websocket_sessions",
		"tls_fingerprints",
		"log_rotations",
		"c.ja4s",
		"ws_decoy",
		"AI Gateway / RAG",
		"联邦裁决同步",
		"60 族 / 66 序列",
		"v.federated",
		`by("metricsPre").textContent`,
	} {
		if !strings.Contains(scriptText, mustHave) {
			t.Fatalf("app.js missing expected v5.2 feature marker %q", mustHave)
		}
	}
}

func TestSnapshotAndSignalsETag304(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Initial snapshot returns 200 with snap-v2 ETag.
	r1 := doGet(c, "GET", "/control/snapshot", auth)
	tag1 := r1.Header().Get("ETag")
	if r1.Code != 200 || !strings.HasPrefix(tag1, `W/"snap-v2-`) {
		t.Fatalf("unexpected initial snapshot: code=%d etag=%q", r1.Code, tag1)
	}

	// Repeat with If-None-Match returns 304 Not Modified.
	auth.Set("If-None-Match", tag1)
	*now = now.Add(time.Second)
	r2 := doGet(c, "GET", "/control/snapshot", auth)
	if r2.Code != 304 || r2.Body.Len() != 0 || r2.Header().Get("ETag") != tag1 {
		t.Fatalf("expected 304 Not Modified, got %d etag=%q", r2.Code, r2.Header().Get("ETag"))
	}

	// Record a live signal -> snapshot ETag changes & /control/signals returns signals-v2 ETag.
	_, err := s.Execute(engine.RequestMeta{IP: "198.51.100.1", UserAgent: "u", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	r3 := doGet(c, "GET", "/control/snapshot", auth)
	if r3.Code != 200 || r3.Header().Get("ETag") == tag1 {
		t.Fatalf("expected fresh snapshot after event, got %d etag=%q", r3.Code, r3.Header().Get("ETag"))
	}

	sigAuth := http.Header{"Authorization": {"Bearer " + testKey}}
	s1 := doGet(c, "GET", "/control/signals?after=0", sigAuth)
	sigTag := s1.Header().Get("ETag")
	if s1.Code != 200 || !strings.HasPrefix(sigTag, `W/"signals-v2-`) {
		t.Fatalf("unexpected signals response: code=%d etag=%q", s1.Code, sigTag)
	}
	var feed engine.SignalFeed
	if err := json.Unmarshal(s1.Body.Bytes(), &feed); err != nil || feed.Capacity != engine.SignalLimit || len(feed.Items) != 2 {
		t.Fatalf("unexpected signal feed: err=%v feed=%+v", err, feed)
	}

	sigAuth.Set("If-None-Match", sigTag)
	s2 := doGet(c, "GET", "/control/signals?after=0", sigAuth)
	if s2.Code != 304 {
		t.Fatalf("expected 304 on unchanged signals feed, got %d", s2.Code)
	}

	// Bad after params rejected with 400.
	for _, bad := range []string{"/control/signals?after=01", "/control/signals?after=-1", "/control/signals?foo=bar"} {
		if w := doGet(c, "GET", bad, http.Header{"Authorization": {"Bearer " + testKey}}); w.Code != 400 {
			t.Errorf("%s: got %d, want 400", bad, w.Code)
		}
	}
}

func doReqBody(c *Console, method, path string, h http.Header, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = consoleHost
	if h != nil {
		req.Header = h.Clone()
	}
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)
	return rec
}

func TestVerdictAndVerifyTokenEndpoints(t *testing.T) {
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// /control/verdict boundaries: auth, origin, method, strict single ip query param.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/verdict?ip=198.51.100.1", nil, 401},
		{"GET", "/control/verdict?ip=198.51.100.1", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"POST", "/control/verdict?ip=198.51.100.1", auth, 405},
		{"GET", "/control/verdict", auth, 400},
		{"GET", "/control/verdict?ip=not-an-ip", auth, 400},
		{"GET", "/control/verdict?ip=198.51.100.1&extra=1", auth, 400},
		{"GET", "/control/verdict?foo=198.51.100.1", auth, 400},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}

	// Unknown IP returns Found=false, L1/observe.
	v0 := doGet(c, "GET", "/control/verdict?ip=198.51.100.99", auth)
	if v0.Code != 200 {
		t.Fatalf("verdict unknown IP: code=%d", v0.Code)
	}
	var verd0 engine.Verdict
	if err := json.Unmarshal(v0.Body.Bytes(), &verd0); err != nil || verd0.Found || verd0.Action != "observe" {
		t.Fatalf("unexpected unknown verdict: err=%v v=%+v", err, verd0)
	}

	// Seed a multi-worker campaign and mint a JWT HoneyToken.
	var jwtTok string
	_, _ = s.Execute(engine.RequestMeta{IP: "198.51.100.10", UserAgent: "wA", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		raw, _, _ := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		jwtTok = tx.FormatToken(scene.TokenFormatJWT, raw, "svc-a")
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	_, _ = s.Execute(engine.RequestMeta{IP: "203.0.113.20", UserAgent: "wB", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: jwtTok}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})

	v1 := doGet(c, "GET", "/control/verdict?ip=203.0.113.20", auth)
	if v1.Code != 200 {
		t.Fatalf("verdict correlated IP: code=%d", v1.Code)
	}
	var verd1 engine.Verdict
	if err := json.Unmarshal(v1.Body.Bytes(), &verd1); err != nil || !verd1.Found || verd1.RecommendedTier != "L4" || verd1.Action != "contain" {
		t.Fatalf("unexpected L4 verdict: err=%v v=%+v", err, verd1)
	}

	// /control/verify-token boundaries: Allow: POST (405 on GET), no query (400), auth (401/403), bounded valid JSON (400).
	getVT := doGet(c, "GET", "/control/verify-token", auth)
	if getVT.Code != 405 || getVT.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET /control/verify-token: code=%d allow=%q", getVT.Code, getVT.Header().Get("Allow"))
	}
	for _, tc := range []struct {
		path string
		hdr  http.Header
		body string
		want int
	}{
		{"/control/verify-token", nil, `{"token":"x"}`, 401},
		{"/control/verify-token", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, `{"token":"x"}`, 403},
		{"/control/verify-token?foo=1", auth, `{"token":"x"}`, 400},
		{"/control/verify-token", auth, ``, 400},
		{"/control/verify-token", auth, `{"token":""}`, 400},
		{"/control/verify-token", auth, `{"token":"x","extra":1}`, 400},
		{"/control/verify-token", auth, `{"token":"` + strings.Repeat("a", 5000) + `"}`, 400},
	} {
		rec := doReqBody(c, "POST", tc.path, tc.hdr, tc.body)
		if rec.Code != tc.want {
			t.Errorf("POST %s bodylen=%d: got %d, want %d", tc.path, len(tc.body), rec.Code, tc.want)
		}
	}

	// Valid JWT token verification returns 200 with Valid=true, Format=jwt, Redeemed=true.
	vtOK := doReqBody(c, "POST", "/control/verify-token", auth, `{"token":"`+jwtTok+`"}`)
	if vtOK.Code != 200 {
		t.Fatalf("POST /control/verify-token valid: code=%d", vtOK.Code)
	}
	var tv engine.TokenVerification
	if err := json.Unmarshal(vtOK.Body.Bytes(), &tv); err != nil || !tv.Valid || tv.Format != scene.TokenFormatJWT || !tv.Redeemed || tv.RedeemedCount != 1 {
		t.Fatalf("unexpected verify-token result: err=%v tv=%+v", err, tv)
	}

	// Invalid token returns 200 with Valid=false.
	vtBad := doReqBody(c, "POST", "/control/verify-token", auth, `{"token":"hlk_forged"}`)
	if vtBad.Code != 200 {
		t.Fatalf("POST /control/verify-token forged: code=%d", vtBad.Code)
	}
	var tvBad engine.TokenVerification
	if err := json.Unmarshal(vtBad.Body.Bytes(), &tvBad); err != nil || tvBad.Valid {
		t.Fatalf("unexpected forged verify-token result: err=%v tv=%+v", err, tvBad)
	}
}

func TestExportSTIX21Endpoint(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Boundary checks: auth, origin, method, no query params.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/export/stix21", nil, 401},
		{"GET", "/control/export/stix21", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"POST", "/control/export/stix21", auth, 405},
		{"GET", "/control/export/stix21?foo=1", auth, 400},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if rec.Code != 200 && rec.Header().Get("ETag") != "" {
			t.Errorf("%s %s disclosed ETag on error", tc.method, tc.path)
		}
	}

	// Initial export -> 200 with STIX 2.1 Content-Type and ETag W/"stix-snap-v2-...".
	r1 := doGet(c, "GET", "/control/export/stix21", auth)
	tag1 := r1.Header().Get("ETag")
	if r1.Code != 200 || r1.Header().Get("Content-Type") != engine.STIXMediaType || !strings.HasPrefix(tag1, `W/"stix-snap-v2-`) {
		t.Fatalf("unexpected initial STIX response: code=%d ct=%q etag=%q", r1.Code, r1.Header().Get("Content-Type"), tag1)
	}
	var b1 engine.STIXBundle
	if err := json.Unmarshal(r1.Body.Bytes(), &b1); err != nil || b1.Type != "bundle" || !strings.HasPrefix(b1.ID, "bundle--") {
		t.Fatalf("invalid STIX bundle: err=%v b=%+v", err, b1)
	}

	// Unchanged state with If-None-Match -> 304 Not Modified.
	auth304 := http.Header{"Authorization": {"Bearer " + testKey}, "If-None-Match": {tag1}}
	*now = now.Add(time.Second)
	r2 := doGet(c, "GET", "/control/export/stix21", auth304)
	if r2.Code != 304 || r2.Body.Len() != 0 || r2.Header().Get("ETag") != tag1 {
		t.Fatalf("expected 304 on unchanged STIX bundle, got %d etag=%q", r2.Code, r2.Header().Get("ETag"))
	}

	// Activity updates ETag and populates campaign indicators & SCOs.
	_, err := s.Execute(engine.RequestMeta{IP: "198.51.100.55", UserAgent: "agent", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	r3 := doGet(c, "GET", "/control/export/stix21", auth304)
	if r3.Code != 200 || r3.Header().Get("ETag") == tag1 {
		t.Fatalf("expected fresh 200 STIX bundle after event, got code=%d etag=%q", r3.Code, r3.Header().Get("ETag"))
	}
	var b3 engine.STIXBundle
	if err := json.Unmarshal(r3.Body.Bytes(), &b3); err != nil || len(b3.Objects) <= len(b1.Objects) {
		t.Fatalf("expected additional STIX objects after campaign activity: err=%v old=%d new=%d", err, len(b1.Objects), len(b3.Objects))
	}
}

func TestControlMetricsEndpoint(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// 1. Security & HTTP boundaries.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		body         string
		want         int
	}{
		{"GET", "/control/metrics", nil, "", 401},
		{"GET", "/control/metrics", http.Header{"Authorization": {testKey}}, "", 401},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, "", 401},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, "", 403},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, "", 403},
		{"POST", "/control/metrics", auth, "", 405},
		{"PUT", "/control/metrics", auth, "", 405},
		{"HEAD", "/control/metrics", auth, "", 405},
		{"GET", "/control/metrics?foo=bar", auth, "", 400},
		{"GET", "/control/metrics?", auth, "", 400},
		{"GET", "/control/metrics", auth, "unexpected-body", 400},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}}, "", 200},
	} {
		var rec *httptest.ResponseRecorder
		if tc.body != "" {
			rec = doReqBody(c, tc.method, tc.path, tc.hdr, tc.body)
		} else {
			rec = doGet(c, tc.method, tc.path, tc.hdr)
		}
		if rec.Code != tc.want {
			t.Errorf("%s %s (body=%q): got %d, want %d", tc.method, tc.path, tc.body, rec.Code, tc.want)
		}
		if tc.want == 405 && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.path, rec.Header().Get("Allow"))
		}
		if tc.want == 401 && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("%s %s: WWW-Authenticate=%q", tc.method, tc.path, rec.Header().Get("WWW-Authenticate"))
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
	}

	// 2. Verify headers, no ETag/304 even with If-None-Match, exact 44 families & 50 series order.
	scrapeHdr := http.Header{
		"Authorization": {"Bearer " + testKey},
		"If-None-Match": {`W/"anything"`},
	}
	r0 := doGet(c, "GET", "/control/metrics", scrapeHdr)
	if r0.Code != 200 {
		t.Fatalf("GET /control/metrics: code=%d", r0.Code)
	}
	if got := r0.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("Content-Type=%q", got)
	}
	if got := r0.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control=%q", got)
	}
	if got := r0.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
	if got := r0.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
	if got := r0.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy=%q", got)
	}
	if got := r0.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("Cross-Origin-Resource-Policy=%q", got)
	}
	if etag := r0.Header().Get("ETag"); etag != "" {
		t.Fatalf("expected no ETag on /control/metrics, got %q", etag)
	}

	wantFamilies := []struct {
		name string
		typ  string
	}{
		{"ouroboros_info", "gauge"},
		{"ouroboros_start_time_seconds", "gauge"},
		{"ouroboros_requests_total", "counter"},
		{"ouroboros_outbound_bytes_total", "counter"},
		{"ouroboros_events_total", "counter"},
		{"ouroboros_events_retained", "gauge"},
		{"ouroboros_events_overwritten_total", "counter"},
		{"ouroboros_campaigns_total", "counter"},
		{"ouroboros_campaigns_active", "gauge"},
		{"ouroboros_campaigns_expired_total", "counter"},
		{"ouroboros_campaigns_evicted_total", "counter"},
		{"ouroboros_workers_total", "counter"},
		{"ouroboros_workers_active", "gauge"},
		{"ouroboros_honeytokens_issued_total", "counter"},
		{"ouroboros_honeytokens_redeemed_total", "counter"},
		{"ouroboros_correlations_total", "counter"},
		{"ouroboros_pivots_total", "counter"},
		{"ouroboros_deep_loops_total", "counter"},
		{"ouroboros_cycles_total", "counter"},
		{"ouroboros_probes_total", "counter"},
		{"ouroboros_lure_hits_total", "counter"},
		{"ouroboros_mutations_total", "counter"},
		{"ouroboros_ssh_probes_total", "counter"},
		{"ouroboros_signals_total", "counter"},
		{"ouroboros_signals_retained", "gauge"},
		{"ouroboros_campaign_max_depth", "gauge"},
		{"ouroboros_meter_tokens_burned_total", "counter"},
		{"ouroboros_meter_tarpit_ms_total", "counter"},
		{"ouroboros_meter_defender_exec_us_total", "counter"},
		{"ouroboros_meter_client_aborts_total", "counter"},
		{"ouroboros_meter_avg_adcr", "gauge"},
		{"ouroboros_verdict_stream_subscribers", "gauge"},
		{"ouroboros_verdict_stream_capacity", "gauge"},
		{"ouroboros_verdict_stream_dropped_total", "counter"},
		{"ouroboros_sink_log_written_total", "counter"},
		{"ouroboros_sink_log_dropped_total", "counter"},
		{"ouroboros_sink_webhook_sent_total", "counter"},
		{"ouroboros_sink_webhook_errors_total", "counter"},
		{"ouroboros_sink_webhook_dropped_total", "counter"},
		{"ouroboros_epoch_enabled", "gauge"},
		{"ouroboros_epoch_current_index", "gauge"},
		{"ouroboros_epoch_grace_slots", "gauge"},
		{"ouroboros_redis_probes_total", "counter"},
		{"ouroboros_pg_probes_total", "counter"},
		{"ouroboros_dns_probes_total", "counter"},
		{"ouroboros_ai_gateway_probes_total", "counter"},
		{"ouroboros_friction_tokens_inflated_total", "counter"},
		{"ouroboros_federation_verdicts_ingested_total", "counter"},
		{"ouroboros_federation_verdicts_active", "gauge"},
		{"ouroboros_smtp_probes_total", "counter"},
		{"ouroboros_tls_fingerprints_total", "counter"},
		{"ouroboros_websocket_sessions_total", "counter"},
		{"ouroboros_sink_log_rotations_total", "counter"},
		{"ouroboros_mysql_probes_total", "counter"},
		{"ouroboros_container_api_probes_total", "counter"},
		{"ouroboros_ldap_probes_total", "counter"},
		{"ouroboros_memcached_probes_total", "counter"},
		{"ouroboros_vault_probes_total", "counter"},
		{"ouroboros_consul_probes_total", "counter"},
		{"ouroboros_etcd_probes_total", "counter"},
	}

	parseMetrics := func(t *testing.T, body string) map[string]string {
		t.Helper()
		if !strings.HasSuffix(body, "\n") {
			t.Fatal("metrics body must end with newline")
		}
		if strings.Contains(body, "\r") {
			t.Fatal("metrics body must not contain carriage returns")
		}
		lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
		var gotHelps, gotTypes []string
		samples := make(map[string]string)
		sampleOrder := make([]string, 0, 66)
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "# HELP "):
				fields := strings.SplitN(strings.TrimPrefix(line, "# HELP "), " ", 2)
				if len(fields) != 2 || fields[1] == "" {
					t.Fatalf("malformed HELP line: %q", line)
				}
				gotHelps = append(gotHelps, fields[0])
			case strings.HasPrefix(line, "# TYPE "):
				fields := strings.SplitN(strings.TrimPrefix(line, "# TYPE "), " ", 2)
				if len(fields) != 2 {
					t.Fatalf("malformed TYPE line: %q", line)
				}
				gotTypes = append(gotTypes, fields[0]+":"+fields[1])
			default:
				fields := strings.SplitN(line, " ", 2)
				if len(fields) != 2 || fields[0] == "" || fields[1] == "" {
					t.Fatalf("malformed sample line: %q", line)
				}
				samples[fields[0]] = fields[1]
				sampleOrder = append(sampleOrder, fields[0])
			}
		}
		if len(gotHelps) != 60 || len(gotTypes) != 60 || len(sampleOrder) != 66 {
			t.Fatalf("counts mismatch: helps=%d types=%d samples=%d (want 60/60/66)", len(gotHelps), len(gotTypes), len(sampleOrder))
		}
		for i, wf := range wantFamilies {
			if gotHelps[i] != wf.name {
				t.Errorf("HELP[%d]=%q, want %q", i, gotHelps[i], wf.name)
			}
			wantType := wf.name + ":" + wf.typ
			if gotTypes[i] != wantType {
				t.Errorf("TYPE[%d]=%q, want %q", i, gotTypes[i], wantType)
			}
		}
		// Verify the 7 canonical rules appear in the exact frozen order under ouroboros_signals_total.
		var gotSignalSamples []string
		for _, k := range sampleOrder {
			if strings.HasPrefix(k, "ouroboros_signals_total{") {
				gotSignalSamples = append(gotSignalSamples, k)
			}
		}
		rules := engine.CanonicalSignalRules()
		if len(gotSignalSamples) != len(rules) {
			t.Fatalf("signal series count=%d, want %d", len(gotSignalSamples), len(rules))
		}
		for i, rule := range rules {
			wantKey := `ouroboros_signals_total{rule="` + rule + `"}`
			if gotSignalSamples[i] != wantKey {
				t.Errorf("signal sample[%d]=%q, want %q", i, gotSignalSamples[i], wantKey)
			}
		}
		return samples
	}

	s0 := parseMetrics(t, r0.Body.String())
	wantInfoKey := `ouroboros_info{version="v1.0.0-test",profile="` + s.World().ID() + `",scenario_version="` + s.World().Version() + `"}`
	if s0[wantInfoKey] != "1" {
		t.Fatalf("unexpected ouroboros_info sample (want %s=1): %+v", wantInfoKey, s0)
	}
	if s0[`ouroboros_verdict_stream_capacity`] != "16" {
		t.Fatalf("verdict_stream_capacity=%q, want 16", s0[`ouroboros_verdict_stream_capacity`])
	}
	if s0[`ouroboros_meter_avg_adcr`] != "0.00" {
		t.Fatalf("initial avg_adcr=%q, want 0.00", s0[`ouroboros_meter_avg_adcr`])
	}
	if s0[`ouroboros_redis_probes_total`] != "0" || s0[`ouroboros_pg_probes_total`] != "0" || s0[`ouroboros_dns_probes_total`] != "0" || s0[`ouroboros_smtp_probes_total`] != "0" || s0[`ouroboros_mysql_probes_total`] != "0" || s0[`ouroboros_ldap_probes_total`] != "0" || s0[`ouroboros_memcached_probes_total`] != "0" || s0[`ouroboros_vault_probes_total`] != "0" || s0[`ouroboros_consul_probes_total`] != "0" || s0[`ouroboros_etcd_probes_total`] != "0" {
		t.Fatalf("expected initial decoy probes at 0, got redis=%s pg=%s dns=%s smtp=%s mysql=%s ldap=%s memcached=%s vault=%s consul=%s etcd=%s",
			s0[`ouroboros_redis_probes_total`], s0[`ouroboros_pg_probes_total`], s0[`ouroboros_dns_probes_total`], s0[`ouroboros_smtp_probes_total`], s0[`ouroboros_mysql_probes_total`], s0[`ouroboros_ldap_probes_total`], s0[`ouroboros_memcached_probes_total`], s0[`ouroboros_vault_probes_total`], s0[`ouroboros_consul_probes_total`], s0[`ouroboros_etcd_probes_total`])
	}
	if s0[`ouroboros_ai_gateway_probes_total`] != "0" ||
		s0[`ouroboros_container_api_probes_total`] != "0" ||
		s0[`ouroboros_friction_tokens_inflated_total`] != "0" ||
		s0[`ouroboros_federation_verdicts_ingested_total`] != "0" ||
		s0[`ouroboros_federation_verdicts_active`] != "0" ||
		s0[`ouroboros_tls_fingerprints_total`] != "0" ||
		s0[`ouroboros_websocket_sessions_total`] != "0" ||
		s0[`ouroboros_sink_log_rotations_total`] != "0" {
		t.Fatalf("expected initial v4.0..v5.2 metrics at 0, got ai=%s container=%s friction=%s fedIn=%s fedAct=%s tls=%s ws=%s rot=%s",
			s0[`ouroboros_ai_gateway_probes_total`], s0[`ouroboros_container_api_probes_total`], s0[`ouroboros_friction_tokens_inflated_total`],
			s0[`ouroboros_federation_verdicts_ingested_total`], s0[`ouroboros_federation_verdicts_active`],
			s0[`ouroboros_tls_fingerprints_total`], s0[`ouroboros_websocket_sessions_total`], s0[`ouroboros_sink_log_rotations_total`])
	}
	if s0[`ouroboros_epoch_enabled`] != "0" || s0[`ouroboros_epoch_current_index`] != "0" || s0[`ouroboros_epoch_grace_slots`] != "0" {
		t.Fatalf("expected disabled epoch metrics at 0, got enabled=%s idx=%s grace=%s",
			s0[`ouroboros_epoch_enabled`], s0[`ouroboros_epoch_current_index`], s0[`ouroboros_epoch_grace_slots`])
	}
	for _, rule := range engine.CanonicalSignalRules() {
		if s0[`ouroboros_signals_total{rule="`+rule+`"}`] != "0" {
			t.Errorf("initial signal %s=%q, want 0", rule, s0[`ouroboros_signals_total{rule="`+rule+`"}`])
		}
	}

	// 3. Generate live HTTP + TLS JA4 + WebSocket + Container API + Vault/Consul/etcd + cross-worker + AI Gateway + Federation + SSH + Redis + PG + MySQL + DNS + SMTP + stall telemetry, then verify metrics & zero PII/secret leaks.
	const testJA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	var rawTok string
	out1, err := s.Execute(engine.RequestMeta{IP: "198.51.100.88", UserAgent: "SecretAgentUA/9.9", Method: "GET", Path: "/.env", JA4: testJA4}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		rawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte(strings.Repeat("x", 200))}
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Execute(engine.RequestMeta{IP: "203.0.113.77", UserAgent: "WorkerTwoUA/1.0", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: rawTok, JA4: testJA4}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "svc-1")
		tx.MarkAIGatewayProbe()
		tx.MarkContainerAPIProbe()
		tx.MarkVaultProbe()
		tx.MarkConsulProbe()
		tx.MarkEtcdProbe()
		tx.MarkWebSocketSession()
		tx.RecordFrictionInflation(88)
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(strings.Repeat("y", 200))}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.IngestFederatedVerdict(engine.FederatedVerdict{
		IP:              "192.0.2.99",
		CampaignID:      "fed9988776655",
		OriginNodeID:    "secret-peer-node-01",
		RecommendedTier: "L4",
	}) {
		t.Fatal("expected federated verdict ingestion to promote")
	}
	_, err = s.RecordSSHProbe(engine.SSHProbe{
		IP:           "198.51.100.88",
		ClientBanner: "SSH-2.0-OpenSSH_9.6",
		HASSH:        "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
		BytesRead:    128,
		StallMS:      25,
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), rawTok)
	if !ok {
		t.Fatal("failed to verify rawTok for data decoy probes")
	}
	_, err = s.RecordRedisProbe(engine.RedisProbe{
		IP:            "192.0.2.41",
		ClientName:    "PrivateRedisClient/7",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Commands:      []string{"AUTH", "GET"},
		SensitiveKeys: []string{"session:secret_pii"},
		BytesWritten:  180,
		StallMS:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordPGProbe(engine.PGProbe{
		IP:              "192.0.2.42",
		User:            "PrivatePGUser",
		Database:        "secret_pii_db",
		ApplicationName: "PrivatePsqlApp",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Queries:         []string{"SELECT * FROM api_keys"},
		SensitiveTables: []string{"api_keys"},
		BytesWritten:    220,
		StallMS:         15,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordDNSProbe(engine.DNSProbe{
		IP:            "192.0.2.43",
		QName:         "secret_pii_exfil.oast.helios-ops.internal",
		QType:         "TXT",
		RCode:         "NOERROR",
		IsCanary:      true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		ExfilLabel:    "secret_pii_exfil",
		BytesWritten:  140,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordSMTPProbe(engine.SMTPProbe{
		IP:            "192.0.2.44",
		HeloHost:      "PrivateSmtpRelay.local",
		AuthMechanism: "PLAIN",
		AuthUser:      "PrivateSmtpUser",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Commands:      []string{"EHLO", "AUTH", "VRFY", "DATA", "QUIT"},
		MailFrom:      "secret_pii@helios-ops.internal",
		RcptTo:        []string{"ops@helios-ops.internal"},
		VrfyQueries:   []string{"ops"},
		DataReceived:  true,
		DataBytes:     192,
		MessageID:     "msg-secret-pii",
		BytesWritten:  160,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordMySQLProbe(engine.MySQLProbe{
		IP:              "192.0.2.45",
		User:            "PrivateMySQLUser",
		Database:        "secret_pii_mysql",
		ProgramName:     "PrivateMySQLApp",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Queries:         []string{"SELECT * FROM secrets"},
		SensitiveTables: []string{"secrets"},
		BytesWritten:    190,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordLDAPProbe(engine.LDAPProbe{
		IP:            "192.0.2.46",
		BindDN:        "cn=PrivateLDAPBindDN,dc=secret_pii_ldap,dc=internal",
		AuthMethod:    "simple",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Operations:    []string{"bind", "search"},
		SearchBases:   []string{"dc=secret_pii_ldap,dc=internal"},
		BytesWritten:  210,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordMemcachedProbe(engine.MemcachedProbe{
		IP:              "192.0.2.47",
		ClientTag:       "PrivateMemcachedTag",
		TokenValid:      true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Commands:        []string{"stats", "get"},
		SensitiveKeys:   []string{"secret_pii_mc"},
		StatsEnumerated: true,
		BytesWritten:    175,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.RecordStall(out1.CampaignID, 50, true)

	r1 := doGet(c, "GET", "/control/metrics", auth)
	if r1.Code != 200 {
		t.Fatalf("second scrape code=%d", r1.Code)
	}
	body1 := r1.Body.String()
	// Ensure zero high-cardinality or sensitive values (including JA4) leak into metrics output.
	for _, forbidden := range []string{
		testKey, testJA4, "198.51.100.88", "203.0.113.77", "192.0.2.41", "192.0.2.42", "192.0.2.43", "192.0.2.44", "192.0.2.45", "192.0.2.46", "192.0.2.47", "192.0.2.99",
		"SecretAgentUA", "WorkerTwoUA", "PrivateRedisClient", "PrivatePGUser", "PrivatePsqlApp",
		"PrivateSmtpRelay", "PrivateSmtpUser", "PrivateMySQLUser", "PrivateMySQLApp",
		"PrivateLDAPBindDN", "PrivateMemcachedTag",
		"secret_pii", "secret-peer-node-01", "fed9988776655", out1.CampaignID, out1.WorkerID, rawTok,
	} {
		if strings.Contains(body1, forbidden) {
			t.Fatalf("metrics leaked high-cardinality/sensitive string %q", forbidden)
		}
	}
	s1 := parseMetrics(t, body1)
	if s1["ouroboros_requests_total"] != "10" || s1["ouroboros_ssh_probes_total"] != "1" ||
		s1["ouroboros_redis_probes_total"] != "1" || s1["ouroboros_pg_probes_total"] != "1" ||
		s1["ouroboros_mysql_probes_total"] != "1" ||
		s1["ouroboros_ldap_probes_total"] != "1" || s1["ouroboros_memcached_probes_total"] != "1" ||
		s1["ouroboros_vault_probes_total"] != "1" || s1["ouroboros_consul_probes_total"] != "1" || s1["ouroboros_etcd_probes_total"] != "1" ||
		s1["ouroboros_dns_probes_total"] != "1" || s1["ouroboros_smtp_probes_total"] != "1" ||
		s1["ouroboros_ai_gateway_probes_total"] != "1" ||
		s1["ouroboros_container_api_probes_total"] != "1" ||
		s1["ouroboros_tls_fingerprints_total"] != "2" || s1["ouroboros_websocket_sessions_total"] != "1" ||
		s1["ouroboros_federation_verdicts_ingested_total"] != "1" || s1["ouroboros_federation_verdicts_active"] != "1" ||
		s1["ouroboros_campaigns_active"] != "1" || s1["ouroboros_workers_active"] != "10" ||
		s1["ouroboros_correlations_total"] != "8" || s1["ouroboros_meter_tarpit_ms_total"] != "100" ||
		s1["ouroboros_meter_client_aborts_total"] != "1" {
		t.Fatalf("unexpected live metric values: req=%s ssh=%s redis=%s pg=%s mysql=%s ldap=%s mc=%s vault=%s consul=%s etcd=%s dns=%s smtp=%s ai=%s container=%s tls=%s ws=%s fedIn=%s fedAct=%s camp=%s wk=%s corr=%s stall=%s aborts=%s",
			s1["ouroboros_requests_total"], s1["ouroboros_ssh_probes_total"],
			s1["ouroboros_redis_probes_total"], s1["ouroboros_pg_probes_total"], s1["ouroboros_mysql_probes_total"],
			s1["ouroboros_ldap_probes_total"], s1["ouroboros_memcached_probes_total"],
			s1["ouroboros_vault_probes_total"], s1["ouroboros_consul_probes_total"], s1["ouroboros_etcd_probes_total"],
			s1["ouroboros_dns_probes_total"], s1["ouroboros_smtp_probes_total"],
			s1["ouroboros_ai_gateway_probes_total"], s1["ouroboros_container_api_probes_total"], s1["ouroboros_tls_fingerprints_total"], s1["ouroboros_websocket_sessions_total"],
			s1["ouroboros_federation_verdicts_ingested_total"], s1["ouroboros_federation_verdicts_active"],
			s1["ouroboros_campaigns_active"], s1["ouroboros_workers_active"],
			s1["ouroboros_correlations_total"], s1["ouroboros_meter_tarpit_ms_total"],
			s1["ouroboros_meter_client_aborts_total"])
	}
	if s1["ouroboros_friction_tokens_inflated_total"] == "0" {
		t.Fatal("expected positive ouroboros_friction_tokens_inflated_total")
	}
	if s1[`ouroboros_signals_total{rule="multi_worker_correlation"}`] != "8" ||
		s1[`ouroboros_signals_total{rule="exploit_probe_captured"}`] != "8" {
		t.Fatalf("unexpected signal counters: corr=%s probe=%s",
			s1[`ouroboros_signals_total{rule="multi_worker_correlation"}`],
			s1[`ouroboros_signals_total{rule="exploit_probe_captured"}`])
	}
	if s1["ouroboros_meter_tokens_burned_total"] == "0" || s1["ouroboros_meter_avg_adcr"] == "0.00" {
		t.Fatalf("expected positive meter burn & ADCR: tokens=%s adcr=%s",
			s1["ouroboros_meter_tokens_burned_total"], s1["ouroboros_meter_avg_adcr"])
	}

	// 4. Expire campaign & federated verdicts -> active gauges drop to 0, monotonic counters never decrease.
	*now = now.Add(2 * time.Hour)
	r2 := doGet(c, "GET", "/control/metrics", auth)
	s2 := parseMetrics(t, r2.Body.String())
	if s2["ouroboros_campaigns_active"] != "0" || s2["ouroboros_workers_active"] != "0" ||
		s2["ouroboros_meter_avg_adcr"] != "0.00" || s2["ouroboros_federation_verdicts_active"] != "0" {
		t.Fatalf("expected zero active gauges post-expiry: camp=%s wk=%s adcr=%s fedAct=%s",
			s2["ouroboros_campaigns_active"], s2["ouroboros_workers_active"], s2["ouroboros_meter_avg_adcr"], s2["ouroboros_federation_verdicts_active"])
	}
	if s2["ouroboros_campaigns_expired_total"] != "1" ||
		s2["ouroboros_meter_tokens_burned_total"] != s1["ouroboros_meter_tokens_burned_total"] ||
		s2["ouroboros_ssh_probes_total"] != s1["ouroboros_ssh_probes_total"] ||
		s2["ouroboros_redis_probes_total"] != s1["ouroboros_redis_probes_total"] ||
		s2["ouroboros_pg_probes_total"] != s1["ouroboros_pg_probes_total"] ||
		s2["ouroboros_mysql_probes_total"] != s1["ouroboros_mysql_probes_total"] ||
		s2["ouroboros_ldap_probes_total"] != s1["ouroboros_ldap_probes_total"] ||
		s2["ouroboros_memcached_probes_total"] != s1["ouroboros_memcached_probes_total"] ||
		s2["ouroboros_vault_probes_total"] != s1["ouroboros_vault_probes_total"] ||
		s2["ouroboros_consul_probes_total"] != s1["ouroboros_consul_probes_total"] ||
		s2["ouroboros_etcd_probes_total"] != s1["ouroboros_etcd_probes_total"] ||
		s2["ouroboros_dns_probes_total"] != s1["ouroboros_dns_probes_total"] ||
		s2["ouroboros_smtp_probes_total"] != s1["ouroboros_smtp_probes_total"] ||
		s2["ouroboros_ai_gateway_probes_total"] != s1["ouroboros_ai_gateway_probes_total"] ||
		s2["ouroboros_container_api_probes_total"] != s1["ouroboros_container_api_probes_total"] ||
		s2["ouroboros_friction_tokens_inflated_total"] != s1["ouroboros_friction_tokens_inflated_total"] ||
		s2["ouroboros_federation_verdicts_ingested_total"] != s1["ouroboros_federation_verdicts_ingested_total"] ||
		s2["ouroboros_tls_fingerprints_total"] != s1["ouroboros_tls_fingerprints_total"] ||
		s2["ouroboros_websocket_sessions_total"] != s1["ouroboros_websocket_sessions_total"] ||
		s2["ouroboros_sink_log_rotations_total"] != s1["ouroboros_sink_log_rotations_total"] {
		t.Fatalf("monotonicity violated across expiry: before=%v after=%v", s1, s2)
	}
}

func TestMetricsLabelEscapingAndConcurrency(t *testing.T) {
	// Verify Prometheus 0.0.4 label escaping (\, ", \n, strip \r) and NaN/Inf/negative clamping.
	rendered := string(renderMetrics(engine.MetricsSnapshot{
		Profile:                     "prof\"a\\b\nc\rd",
		ScenarioVersion:             "1.0",
		AvgEstADCR:                  -42.5,
		SignalsByRule:               map[string]uint64{},
		EpochEnabled:                true,
		EpochCurrentIndex:           123456,
		EpochGraceSlots:             3,
		TotalRedisProbes:            7,
		TotalPGProbes:               9,
		TotalDNSProbes:              11,
		TotalSMTPProbes:             19,
		TotalAIGatewayProbes:        13,
		TotalFrictionTokensInflated: 2048,
		TotalFedVerdictsIngested:    17,
		ActiveFedVerdicts:           5,
		TotalTLSFingerprints:        23,
		TotalWebSocketSessions:      29,
		TotalMySQLProbes:            37,
		TotalContainerAPIProbes:     41,
		TotalLDAPProbes:             43,
		TotalMemcachedProbes:        47,
		TotalVaultProbes:            53,
		TotalConsulProbes:           59,
		TotalEtcdProbes:             61,
		LogRotations:                31,
	}, "v5.2.0\"\\\n\r"))
	wantInfo := `ouroboros_info{version="v5.2.0\"\\\n",profile="prof\"a\\b\ncd",scenario_version="1.0"} 1`
	if !strings.Contains(rendered, wantInfo) {
		t.Fatalf("label escaping mismatch:\nwant substring: %s\ngot:\n%s", wantInfo, rendered)
	}
	if strings.Contains(rendered, "\r") {
		t.Fatal("rendered metrics must strip CR")
	}
	if !strings.Contains(rendered, "ouroboros_meter_avg_adcr 0.00\n") {
		t.Fatalf("negative avg_adcr not clamped to 0.00:\n%s", rendered)
	}
	if !strings.Contains(rendered, "ouroboros_epoch_enabled 1\n") ||
		!strings.Contains(rendered, "ouroboros_epoch_current_index 123456\n") ||
		!strings.Contains(rendered, "ouroboros_epoch_grace_slots 3\n") ||
		!strings.Contains(rendered, "ouroboros_redis_probes_total 7\n") ||
		!strings.Contains(rendered, "ouroboros_pg_probes_total 9\n") ||
		!strings.Contains(rendered, "ouroboros_dns_probes_total 11\n") ||
		!strings.Contains(rendered, "ouroboros_smtp_probes_total 19\n") ||
		!strings.Contains(rendered, "ouroboros_ai_gateway_probes_total 13\n") ||
		!strings.Contains(rendered, "ouroboros_friction_tokens_inflated_total 2048\n") ||
		!strings.Contains(rendered, "ouroboros_federation_verdicts_ingested_total 17\n") ||
		!strings.Contains(rendered, "ouroboros_federation_verdicts_active 5\n") ||
		!strings.Contains(rendered, "ouroboros_tls_fingerprints_total 23\n") ||
		!strings.Contains(rendered, "ouroboros_websocket_sessions_total 29\n") ||
		!strings.Contains(rendered, "ouroboros_sink_log_rotations_total 31\n") ||
		!strings.Contains(rendered, "ouroboros_mysql_probes_total 37\n") ||
		!strings.Contains(rendered, "ouroboros_container_api_probes_total 41\n") ||
		!strings.Contains(rendered, "ouroboros_ldap_probes_total 43\n") ||
		!strings.Contains(rendered, "ouroboros_memcached_probes_total 47\n") ||
		!strings.Contains(rendered, "ouroboros_vault_probes_total 53\n") ||
		!strings.Contains(rendered, "ouroboros_consul_probes_total 59\n") ||
		!strings.Contains(rendered, "ouroboros_etcd_probes_total 61\n") {
		t.Fatalf("enabled epoch/data/v5.2 decoy metrics mismatch:\n%s", rendered)
	}

	// Verify NaN and +Inf are clamped to 0.00.
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		out := string(renderMetrics(engine.MetricsSnapshot{AvgEstADCR: bad}, "v5.2.0"))
		if !strings.Contains(out, "ouroboros_meter_avg_adcr 0.00\n") {
			t.Fatalf("non-finite avg_adcr (%v) not clamped to 0.00", bad)
		}
	}

	// Concurrent scrape + live engine mutations under -race.
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			_, _ = s.Execute(engine.RequestMeta{IP: "198.51.100.5", UserAgent: "race", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
				tx.MarkReconLure("/.env")
				return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
			})
		}
	}()
	for i := 0; i < 20; i++ {
		rec := doGet(c, "GET", "/control/metrics", auth)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ouroboros_requests_total ") {
			t.Fatalf("concurrent scrape failed: code=%d", rec.Code)
		}
	}
	<-done
}

func TestSOCExportEndpointsSecurityAndETag304(t *testing.T) {
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	endpoints := []struct {
		path      string
		wantCT    string
		wantDisp  string
		etagPref  string
		checkBody func(t *testing.T, body string, populated bool)
	}{
		{
			path:     "/control/export/sigma",
			wantCT:   engine.SigmaYAMLContentType,
			wantDisp: `attachment; filename="ouroboros-sigma-rules.yml"`,
			etagPref: `W/"sigma-`,
			checkBody: func(t *testing.T, body string, populated bool) {
				if !strings.Contains(body, "title:") || !strings.Contains(body, `"hlk_"`) {
					t.Fatalf("sigma YAML missing expected headers/prefix:\n%s", body)
				}
				if populated && !strings.Contains(body, `"198.51.100.91"`) {
					t.Fatalf("populated sigma YAML missing campaign IP:\n%s", body)
				}
			},
		},
		{
			path:     "/control/export/iocs.json",
			wantCT:   engine.IOCJSONContentType,
			wantDisp: `attachment; filename="ouroboros-iocs.json"`,
			etagPref: `W/"iocs-json-`,
			checkBody: func(t *testing.T, body string, populated bool) {
				var bundle engine.IOCBundle
				if err := json.Unmarshal([]byte(body), &bundle); err != nil {
					t.Fatalf("invalid iocs.json: %v", err)
				}
				if bundle.SchemaVersion != engine.IOCSchemaVersion {
					t.Fatalf("schema_version=%q want %q", bundle.SchemaVersion, engine.IOCSchemaVersion)
				}
				if populated && bundle.Total < 2 {
					t.Fatalf("expected >=2 IOCs after live activity, got %d", bundle.Total)
				}
			},
		},
		{
			path:     "/control/export/iocs.csv",
			wantCT:   engine.IOCCSVContentType,
			wantDisp: `attachment; filename="ouroboros-iocs.csv"`,
			etagPref: `W/"iocs-csv-`,
			checkBody: func(t *testing.T, body string, populated bool) {
				if !strings.HasPrefix(body, "type,value,campaign_id,") {
					t.Fatalf("unexpected iocs.csv header:\n%s", body)
				}
				if populated && !strings.Contains(body, "198.51.100.91") {
					t.Fatalf("populated iocs.csv missing campaign IP:\n%s", body)
				}
			},
		},
	}

	// 1. Security boundaries + initial 200 + ETag/304 before live traffic.
	initialTags := make([]string, len(endpoints))
	for i, ep := range endpoints {
		// Unauthenticated -> 401 without ETag.
		r401 := doGet(c, "GET", ep.path, nil)
		if r401.Code != http.StatusUnauthorized || r401.Header().Get("ETag") != "" {
			t.Fatalf("GET %s unauth: code=%d etag=%q", ep.path, r401.Code, r401.Header().Get("ETag"))
		}
		// Cross-origin -> 403.
		r403 := doGet(c, "GET", ep.path, http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}})
		if r403.Code != http.StatusForbidden {
			t.Fatalf("GET %s cross-origin: code=%d want 403", ep.path, r403.Code)
		}
		// Cross-site -> 403.
		r403s := doGet(c, "GET", ep.path, http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}})
		if r403s.Code != http.StatusForbidden {
			t.Fatalf("GET %s cross-site: code=%d want 403", ep.path, r403s.Code)
		}
		// Non-GET -> 405 Allow: GET.
		r405 := doGet(c, "POST", ep.path, auth)
		if r405.Code != http.StatusMethodNotAllowed || r405.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("POST %s: code=%d allow=%q", ep.path, r405.Code, r405.Header().Get("Allow"))
		}
		// Query strings rejected -> 400.
		for _, qPath := range []string{ep.path + "?format=raw", ep.path + "?"} {
			r400 := doGet(c, "GET", qPath, auth)
			if r400.Code != http.StatusBadRequest {
				t.Fatalf("GET %s: code=%d want 400", qPath, r400.Code)
			}
		}

		// Valid GET -> 200 with exact headers + ETag.
		r200 := doGet(c, "GET", ep.path, auth)
		if r200.Code != http.StatusOK {
			t.Fatalf("GET %s: code=%d", ep.path, r200.Code)
		}
		if r200.Header().Get("Content-Type") != ep.wantCT {
			t.Fatalf("GET %s Content-Type=%q want %q", ep.path, r200.Header().Get("Content-Type"), ep.wantCT)
		}
		if r200.Header().Get("Content-Disposition") != ep.wantDisp {
			t.Fatalf("GET %s Content-Disposition=%q want %q", ep.path, r200.Header().Get("Content-Disposition"), ep.wantDisp)
		}
		tag := r200.Header().Get("ETag")
		if !strings.HasPrefix(tag, ep.etagPref) {
			t.Fatalf("GET %s ETag=%q want prefix %q", ep.path, tag, ep.etagPref)
		}
		initialTags[i] = tag
		ep.checkBody(t, r200.Body.String(), false)

		// Repeat with If-None-Match -> 304 Not Modified.
		h304 := auth.Clone()
		h304.Set("If-None-Match", tag)
		r304 := doGet(c, "GET", ep.path, h304)
		if r304.Code != http.StatusNotModified || r304.Body.Len() != 0 || r304.Header().Get("ETag") != tag {
			t.Fatalf("GET %s conditional: code=%d len=%d etag=%q", ep.path, r304.Code, r304.Body.Len(), r304.Header().Get("ETag"))
		}
	}

	// 2. Record live HTTP + DNS activity -> ETag rotates and exports include fresh IOCs/rules.
	var oobTok string
	_, err := s.Execute(engine.RequestMeta{IP: "198.51.100.91", UserAgent: "curl/8.7.1", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		oobTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "oob-dns", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), oobTok)
	if !ok {
		t.Fatal("verify oobTok failed")
	}
	_, err = s.RecordDNSProbe(engine.DNSProbe{
		IP:            "203.0.113.95",
		QName:         "exfil." + strings.ToLower(oobTok) + ".oast.helios-ops.internal",
		QType:         "TXT",
		RCode:         "NOERROR",
		IsCanary:      true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   cl,
		ExfilLabel:    "exfil",
		BytesWritten:  128,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i, ep := range endpoints {
		h := auth.Clone()
		h.Set("If-None-Match", initialTags[i])
		rec := doGet(c, "GET", ep.path, h)
		if rec.Code != http.StatusOK || rec.Header().Get("ETag") == initialTags[i] {
			t.Fatalf("GET %s after activity: code=%d oldTag=%q newTag=%q", ep.path, rec.Code, initialTags[i], rec.Header().Get("ETag"))
		}
		ep.checkBody(t, rec.Body.String(), true)
	}
}
