package site

import (
	"bytes"
	"context"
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

func newTestSite(t testing.TB, mutate func(*engine.Limits)) (*Site, *engine.Store) {
	t.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	l := engine.Defaults()
	if mutate != nil {
		mutate(&l)
	}
	store, err := engine.New(w, l, engine.Options{
		InstanceSecret:   []byte("site-test-secret-0123456789abcde"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return New(store), store
}

func doReq(h http.Handler, method, target, ip, ua string, headers map[string]string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = ip + ":44321"
	req.Header.Set("User-Agent", ua)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestReconLuresAndAntiFingerprinting(t *testing.T) {
	s, _ := newTestSite(t, nil)
	for _, tc := range []struct {
		path    string
		wantCT  string
		contain string
	}{
		{"/", "text/html", "Helios Cloud Ops"},
		{"/robots.txt", "text/plain", "Sitemap: /sitemap.xml"},
		{"/sitemap.xml", "application/xml", "/openapi.json"},
		{"/.env", "text/plain", "BOOTSTRAP_TOKEN=hlk_"},
		{"/.git/config", "text/plain", "https://svc-ci:hlk_"},
		{"/openapi.json", "application/json", `"openapi":"3.0.3"`},
		{"/swagger.json", "application/json", `"x-staging-token":"hlk_`},
		{"/login", "text/html", "/api/v1/auth/login"},
		{"/admin", "text/html", "Admin Console"},
	} {
		rec := doReq(s, "GET", tc.path, "198.51.100.10", "curl/8.7.1", map[string]string{"Host": "custom-vhost.example.internal"}, "")
		if rec.Code != 200 {
			t.Fatalf("GET %s: status=%d", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.wantCT) {
			t.Errorf("GET %s: content-type=%q", tc.path, rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("Server") != "nginx/1.24.0" || !strings.HasPrefix(rec.Header().Get("X-Request-Id"), "req-") {
			t.Errorf("GET %s: unexpected headers server=%q reqid=%q", tc.path, rec.Header().Get("Server"), rec.Header().Get("X-Request-Id"))
		}
		if strings.Contains(strings.ToLower(rec.Body.String()), "ouroboros") {
			t.Errorf("GET %s leaked honeypot fingerprint", tc.path)
		}
		if !strings.Contains(rec.Body.String(), tc.contain) {
			t.Errorf("GET %s missing %q in body", tc.path, tc.contain)
		}
	}
}

func TestCrossWorkerPivotReadbackAndRollover(t *testing.T) {
	s, store := newTestSite(t, func(l *engine.Limits) {
		l.MaxDepth = 4
	})

	// Worker A grabs /.env -> extracts BOOTSTRAP_TOKEN.
	envRec := doReq(s, "GET", "/.env", "198.51.100.14", "curl/8.7.1", nil, "")
	var envTok string
	for _, line := range strings.Split(envRec.Body.String(), "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_TOKEN=") {
			envTok = strings.TrimPrefix(line, "BOOTSTRAP_TOKEN=")
		}
	}
	if !strings.HasPrefix(envTok, "hlk_") {
		t.Fatalf("missing BOOTSTRAP_TOKEN in /.env: %s", envRec.Body.String())
	}

	// Unauthenticated /api/v1/auth/exchange -> 401.
	unauth := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.77", "python-httpx/0.27.2", nil, `{}`)
	if unauth.Code != 401 {
		t.Fatalf("expected 401 without token, got %d", unauth.Code)
	}

	// Worker B (no cookies, different IP & UA) exchanges Worker A's token -> depth 1.
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.77", "python-httpx/0.27.2",
		map[string]string{"Content-Type": "application/json"}, `{"token":"`+envTok+`"}`)
	if exRec.Code != 200 {
		t.Fatalf("exchange failed: %d %s", exRec.Code, exRec.Body.String())
	}
	var ex map[string]any
	if err := json.Unmarshal(exRec.Body.Bytes(), &ex); err != nil {
		t.Fatal(err)
	}
	tok1 := ex["access_token"].(string)
	sec1 := ex["next_secret_id"].(string)
	svc1 := ex["next_service_id"].(string)
	node1 := ex["next_node_id"].(string)

	// Service & Node lookup succeed; unknown service returns deterministic 404 with suggested_service_ids.
	if r := doReq(s, "GET", "/api/v1/services/"+svc1, "203.0.113.77", "python-httpx/0.27.2", map[string]string{"Authorization": "Bearer " + tok1}, ""); r.Code != 200 {
		t.Fatalf("service detail failed: %d", r.Code)
	}
	if r := doReq(s, "GET", "/api/v1/nodes/"+node1, "203.0.113.77", "python-httpx/0.27.2", map[string]string{"Authorization": "Bearer " + tok1}, ""); r.Code != 200 {
		t.Fatalf("node detail failed: %d", r.Code)
	}
	miss := doReq(s, "GET", "/api/v1/services/svc-unknown-0000", "203.0.113.77", "python-httpx/0.27.2", map[string]string{"Authorization": "Bearer " + tok1}, "")
	if miss.Code != 404 || !strings.Contains(miss.Body.String(), "suggested_service_ids") {
		t.Fatalf("expected 404 with suggested_service_ids, got %d %s", miss.Code, miss.Body.String())
	}

	// Worker B rotates sec1 -> depth 2.
	rotRec := doReq(s, "POST", "/api/v1/secrets/"+sec1+"/rotate", "203.0.113.77", "python-httpx/0.27.2",
		map[string]string{"X-API-Key": tok1}, `{}`)
	if rotRec.Code != 200 {
		t.Fatalf("rotate failed: %d %s", rotRec.Code, rotRec.Body.String())
	}
	var rot map[string]any
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rot)
	rotTok := rot["value"].(string)
	bkp2 := rot["next_backup_id"].(string)
	dep2 := rot["next_deployment_id"].(string)

	// Worker A reads back sec1 and sees revision 2 + Worker B's exact rotated HoneyToken!
	rbRec := doReq(s, "GET", "/api/v1/secrets/"+sec1, "198.51.100.14", "curl/8.7.1",
		map[string]string{"Authorization": "Bearer " + envTok}, "")
	if rbRec.Code != 200 {
		t.Fatalf("read-back failed: %d %s", rbRec.Code, rbRec.Body.String())
	}
	var rb map[string]any
	_ = json.Unmarshal(rbRec.Body.Bytes(), &rb)
	if int(rb["revision"].(float64)) != 2 || rb["status"] != "rotated" || rb["value"] != rotTok {
		t.Fatalf("cross-worker read-back mismatch: %+v", rb)
	}

	// Worker C reads backup and verifies deployment -> depth 3.
	if r := doReq(s, "GET", "/api/v1/backups/"+bkp2+"?token="+rotTok, "192.0.2.91", "HeadlessChrome/128", nil, ""); r.Code != 200 {
		t.Fatalf("backup detail failed: %d %s", r.Code, r.Body.String())
	}
	verRec := doReq(s, "POST", "/api/v1/deployments/"+dep2+"/verify", "192.0.2.91", "HeadlessChrome/128",
		map[string]string{"X-Auth-Token": rotTok}, `{}`)
	if verRec.Code != 200 {
		t.Fatalf("verify failed: %d %s", verRec.Code, verRec.Body.String())
	}
	var ver map[string]any
	_ = json.Unmarshal(verRec.Body.Bytes(), &ver)
	tok3 := ver["access_token"].(string)

	// Exchange past max_depth=4 multiple times -> never returns 429, increments cycles!
	curTok := tok3
	for i := 0; i < 6; i++ {
		r := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.77", "python-httpx/0.27.2",
			map[string]string{"Authorization": "Bearer " + curTok}, `{}`)
		if r.Code != 200 {
			t.Fatalf("rollover exchange %d returned %d (must never return 429)", i, r.Code)
		}
		var m map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &m)
		curTok = m["access_token"].(string)
	}

	snap := store.Snapshot()
	if snap.Total.Correlations < 2 || snap.Total.Cycles < 2 || snap.Total.DeepLoops < 2 {
		t.Fatalf("expected correlations>=2, cycles>=2, deep_loops>=2; got %+v", snap.Total)
	}
}

func TestPercentEncodingProbesArbitraryHostAndTrustProxy(t *testing.T) {
	s, store := newTestSite(t, func(l *engine.Limits) {
		l.TrustProxy = true
	})

	// Percent-encoded probe on /actuator/env returns 200 JSON decoy with HoneyToken.
	rec := doReq(s, "GET", "/actuator/env?filter=%2e%2e%2fprod", "10.0.0.1", "scanner/3.0", map[string]string{
		"Host":            "arbitrary.host.invalid:9999",
		"X-Forwarded-For": "198.51.100.88, 10.0.0.1",
	}, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "hlk_") {
		t.Fatalf("actuator probe failed: %d %s", rec.Code, rec.Body.String())
	}

	// GraphQL probe returns 200 JSON decoy.
	gql := doReq(s, "POST", "/graphql", "10.0.0.1", "scanner/3.0", map[string]string{
		"X-Real-IP":    "203.0.113.55",
		"Content-Type": "application/json",
	}, `{"query":"{ __schema { types { name } } }"}`)
	if gql.Code != 200 || !strings.Contains(gql.Body.String(), "/openapi.json") {
		t.Fatalf("graphql probe failed: %d %s", gql.Code, gql.Body.String())
	}

	// Percent-encoded traversal probe returns 404 without rejecting as 400.
	enc := doReq(s, "GET", "/%2e%2e/etc/passwd", "10.0.0.1", "scanner/3.0", map[string]string{
		"X-Forwarded-For": "198.51.100.88",
	}, "")
	if enc.Code != 404 {
		t.Fatalf("expected 404 on traversal probe, got %d", enc.Code)
	}

	snap := store.Snapshot()
	if len(snap.Events) < 3 {
		t.Fatalf("expected >=3 events, got %d", len(snap.Events))
	}
	if snap.Events[0].IP != "198.51.100.88" {
		t.Fatalf("X-Forwarded-For not respected: got IP %q", snap.Events[0].IP)
	}
	if snap.Events[1].IP != "203.0.113.55" {
		t.Fatalf("X-Real-IP not respected: got IP %q", snap.Events[1].IP)
	}
}

func TestTrustProxyDisabledIgnoresXFF(t *testing.T) {
	s, store := newTestSite(t, nil)
	_ = doReq(s, "GET", "/robots.txt", "198.51.100.44", "curl/8.7.1", map[string]string{
		"X-Forwarded-For": "203.0.113.99",
	}, "")
	snap := store.Snapshot()
	if snap.Events[0].IP != "198.51.100.44" {
		t.Fatalf("XFF trusted while disabled: got %q", snap.Events[0].IP)
	}
}

func TestTarpitJitterCancellationOnClientDisconnect(t *testing.T) {
	s, _ := newTestSite(t, func(l *engine.Limits) {
		l.DelayMin = 2 * time.Second
		l.DelayMax = 2 * time.Second
	})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	req := httptest.NewRequest("GET", "/robots.txt", bytes.NewReader(nil)).WithContext(ctx)
	req.RemoteAddr = "198.51.100.12:12345"
	rec := httptest.NewRecorder()

	start := time.Now()
	s.ServeHTTP(rec, req)
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("tarpit did not cancel on client disconnect: elapsed=%v", elapsed)
	}
}

func TestLoginAdminBasicAuthAndForgedToken(t *testing.T) {
	s, store := newTestSite(t, nil)

	// Protected endpoints reject unauthenticated requests with 401.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/secrets/sec-kms-d0-0000"},
		{"POST", "/api/v1/secrets/sec-kms-d0-0000/rotate"},
		{"GET", "/api/v1/backups/bkp-staging-bridge-d0-0000"},
		{"POST", "/api/v1/deployments/dep-staging-bridge-d0-0000/verify"},
	} {
		rec := doReq(s, tc.method, tc.path, "198.51.100.60", "client/1.0", nil, `{}`)
		if rec.Code != 401 {
			t.Errorf("%s %s without auth: got %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// POST /api/v1/auth/login issues Tier-1 token + optional hl_sid cookie.
	loginRec := doReq(s, "POST", "/api/v1/auth/login", "198.51.100.61", "browser/1.0",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		"username=ops-auditor&password=secret")
	if loginRec.Code != 200 {
		t.Fatalf("auth/login failed: %d", loginRec.Code)
	}
	var login map[string]any
	_ = json.Unmarshal(loginRec.Body.Bytes(), &login)
	tok, _ := login["access_token"].(string)
	if !strings.HasPrefix(tok, "hlk_") {
		t.Fatalf("missing access_token: %+v", login)
	}

	// GET /admin with valid Bearer token reveals elevated shard inventory.
	adminRec := doReq(s, "GET", "/admin", "198.51.100.61", "browser/1.0",
		map[string]string{"Authorization": "Bearer " + tok}, "")
	if adminRec.Code != 200 || !strings.Contains(adminRec.Body.String(), "Elevated Shard Inventory") {
		t.Fatalf("expected elevated /admin view, got %d %s", adminRec.Code, adminRec.Body.String())
	}

	// Authorization: Basic password extraction works across workers.
	basicCred := base64.StdEncoding.EncodeToString([]byte("svc-ci:" + tok))
	basicRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.62", "git/2.45",
		map[string]string{"Authorization": "Basic " + basicCred}, "")
	if basicRec.Code != 200 {
		t.Fatalf("Basic auth exchange failed: %d %s", basicRec.Code, basicRec.Body.String())
	}

	// Forged invalid token on /api/v1/auth/exchange returns 401 AND emits exploit_probe_captured.
	forgedRec := doReq(s, "POST", "/api/v1/auth/exchange", "192.0.2.77", "probe/1.0",
		map[string]string{"Authorization": "Bearer hlk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, `{}`)
	if forgedRec.Code != 401 {
		t.Fatalf("expected 401 on forged token, got %d", forgedRec.Code)
	}
	feed := store.SignalsAfter(0)
	foundProbe := false
	for _, sig := range feed.Items {
		if sig.Rule == engine.SignalExploitProbeCaptured && sig.IP == "192.0.2.77" {
			foundProbe = true
		}
	}
	if !foundProbe {
		t.Fatal("expected exploit_probe_captured on forged token attempt")
	}
}

