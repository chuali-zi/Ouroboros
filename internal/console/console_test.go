package console

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
