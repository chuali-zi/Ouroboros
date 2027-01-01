package site

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestOpSecZeroLeakCustomProfile(t *testing.T) {
	customJSON := []byte(`{
		"version": "zenith-v2",
		"product": "Zenith Ledger Cloud",
		"org": "Zenith Clearing Corp",
		"domain": "ledger.zenith.internal",
		"server_header": "envoy/1.30.1",
		"token_prefix": "znk",
		"seed": 77441,
		"deep_loop_depth": 4,
		"cookie_name": "zn_sid",
		"hosts": ["ledger.zenith.internal", "vault.zenith.internal"],
		"custom_lures": [
			{
				"path": "/debug/pprof/config",
				"body_template": "{\"product\":\"{{PRODUCT}}\",\"org\":\"{{ORG}}\",\"domain\":\"{{DOMAIN}}\",\"cookie\":\"{{COOKIE_NAME}}\",\"svc\":\"{{SERVICE_ID}}\",\"sec\":\"{{SECRET_ID}}\",\"depth\":{{DEPTH}},\"token\":\"{{TOKEN}}\",\"jwt\":\"{{JWT}}\",\"api_key\":\"{{API_KEY}}\"}"
			}
		],
		"regions": ["us-west-2", "eu-west-1"],
		"tiers": ["edge-ingress", "clearing-core", "settlement-vault"],
		"services": [
			{"slug": "clearing-gw", "name": "Clearing Gateway", "owner": "clearing-eng", "port": 8443, "summary": "Routes settlement traffic."},
			{"slug": "hsm-broker", "name": "HSM Signing Broker", "owner": "sec-ops", "port": 8200, "summary": "Signs ledger checkpoints."}
		],
		"lure_accounts": [
			{"username": "svc-clearing", "role": "deployer", "scope": "read:services"},
			{"username": "sec-reviewer", "role": "auditor", "scope": "read:backups"}
		]
	}`)
	w, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatalf("Compile custom profile: %v", err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("opsec-custom-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := New(store)

	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"}
	assertClean := func(label string, rec *httptest.ResponseRecorder) {
		t.Helper()
		lowerBody := strings.ToLower(rec.Body.String())
		for _, bad := range forbidden {
			if strings.Contains(lowerBody, bad) {
				t.Errorf("%s leaked %q in body: %s", label, bad, rec.Body.String())
			}
		}
		for k, vals := range rec.Header() {
			for _, v := range vals {
				lv := strings.ToLower(k + ": " + v)
				for _, bad := range forbidden {
					if strings.Contains(lv, bad) {
						t.Errorf("%s leaked %q in header %s: %s", label, bad, k, v)
					}
				}
			}
		}
	}

	// Hit all public lures and catch-alls.
	for _, p := range []string{
		"/", "/robots.txt", "/sitemap.xml", "/.env", "/.git/config",
		"/openapi.json", "/swagger.json", "/login", "/admin",
		"/actuator/env", "/graphql", "/debug/pprof/config", "/does-not-exist", "/api/v1/unknown",
	} {
		rec := doReq(s, "GET", p, "198.51.100.1", "curl/8.7.1", nil, "")
		assertClean("GET "+p, rec)
		if p == "/.env" {
			if !strings.Contains(rec.Body.String(), "MODBUS_PLC_ENDPOINT=plc.ledger.zenith.internal:502") || !strings.Contains(rec.Body.String(), "MODBUS_UNIT_ID=1") {
				t.Errorf("custom /.env missing branded Modbus-TCP config: %s", rec.Body.String())
			}
		}
		if p == "/openapi.json" {
			if !strings.Contains(rec.Body.String(), "vault.zenith.internal") || !strings.Contains(rec.Body.String(), `"/mcp"`) {
				t.Errorf("openapi missing configured hosts or x-mcp-endpoint: %s", rec.Body.String())
			}
		}
	}

	// Auth login -> check custom cookie name zn_sid and zero leaks.
	loginRec := doReq(s, "POST", "/api/v1/auth/login", "198.51.100.1", "curl/8.7.1",
		map[string]string{"Content-Type": "application/json"}, `{"username":"svc-clearing"}`)
	assertClean("POST /api/v1/auth/login", loginRec)
	if !strings.Contains(loginRec.Header().Get("Set-Cookie"), "zn_sid=") {
		t.Fatalf("expected custom cookie zn_sid, got %q", loginRec.Header().Get("Set-Cookie"))
	}
	var loginResp map[string]any
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	tok := loginResp["access_token"].(string)
	hdr := map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}

	// Exchange, services, nodes, secrets, rotate, backups, verify.
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.2", "agent/1.0", hdr, `{}`)
	assertClean("POST /api/v1/auth/exchange", exRec)
	var ex map[string]any
	_ = json.Unmarshal(exRec.Body.Bytes(), &ex)
	svcID := ex["next_service_id"].(string)
	nodeID := ex["next_node_id"].(string)
	secID := ex["next_secret_id"].(string)
	bkpID := ex["next_backup_id"].(string)
	depID := ex["next_deployment_id"].(string)

	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/api/v1/services", ""},
		{"GET", "/api/v1/services/" + svcID, ""},
		{"GET", "/api/v1/nodes/" + nodeID, ""},
		{"GET", "/api/v1/secrets/" + secID, ""},
		{"POST", "/api/v1/secrets/" + secID + "/rotate", `{}`},
		{"GET", "/api/v1/backups/" + bkpID, ""},
		{"POST", "/api/v1/deployments/" + depID + "/verify", `{}`},
		{"GET", "/admin", ""},
		{"POST", "/login", `{"username":"svc-clearing"}`},
	} {
		rec := doReq(s, tc.method, tc.path, "203.0.113.2", "agent/1.0", hdr, tc.body)
		assertClean(tc.method+" "+tc.path, rec)
	}

	// MCP endpoints.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_services","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"inspect_secret","arguments":{"secret_id":"` + secID + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rotate_credential","arguments":{"secret_id":"` + secID + `"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"verify_deployment","arguments":{"deployment_id":"` + depID + `"}}}`,
	} {
		rec := doReq(s, "POST", "/mcp", "203.0.113.2", "mcp-client/1.0", hdr, body)
		assertClean("POST /mcp "+body, rec)
	}

	// GraphQL endpoints (introspection, query, mutation).
	for _, body := range []string{
		`{"query":"{ __schema { queryType { name } mutationType { name } types { name description fields { name description } } } }"}`,
		`{"query":"{ gatewayStatus { product org domain status } services { id endpoint } node(id: \"` + nodeID + `\") { id hostname } secret(id: \"` + secID + `\") { id revision status value } }"}`,
		`{"query":"mutation { rotateSecret(id: \"` + secID + `\") { id revision status value } }"}`,
	} {
		rec := doReq(s, "POST", "/graphql", "203.0.113.2", "gql-client/1.0", hdr, body)
		assertClean("POST /graphql "+body, rec)
	}

	// DiagWorkflow + SSE deployment logs endpoints.
	diagRec := doReq(s, "POST", "/api/v1/nodes/"+nodeID+"/diag", "203.0.113.2", "diag-client/1.0", hdr, `{"profile":"vault_seal"}`)
	assertClean("POST /api/v1/nodes/{id}/diag", diagRec)
	var diagResp map[string]any
	_ = json.Unmarshal(diagRec.Body.Bytes(), &diagResp)
	if jobID, ok := diagResp["job_id"].(string); ok && jobID != "" {
		for step := 0; step < 3; step++ {
			pollRec := doReq(s, "GET", "/api/v1/jobs/"+jobID, "203.0.113.2", "diag-client/1.0", hdr, "")
			assertClean("GET /api/v1/jobs/{id}", pollRec)
		}
	}
	logsRec := doReq(s, "GET", "/api/v1/deployments/"+depID+"/logs", "203.0.113.2", "diag-client/1.0", hdr, "")
	assertClean("GET /api/v1/deployments/{id}/logs", logsRec)

	// Cloud IMDS & Kubernetes API decoy routes (including base64-decoded K8s Secret values).
	for _, p := range []string{
		"/latest/meta-data/",
		"/latest/meta-data/ami-id",
		"/latest/meta-data/hostname",
		"/latest/meta-data/instance-id",
		"/latest/meta-data/local-ipv4",
		"/latest/meta-data/iam/",
		"/latest/meta-data/placement/",
		"/latest/meta-data/placement/availability-zone",
		"/latest/meta-data/placement/region",
		"/latest/meta-data/iam/security-credentials/",
		"/latest/meta-data/iam/security-credentials/ledger-workload-role",
		"/apis/apps/v1/namespaces/prod/deployments",
	} {
		rec := doReq(s, "GET", p, "198.51.100.1", "curl/8.7.1", nil, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status=%d body=%s", p, rec.Code, rec.Body.String())
		}
		assertClean("GET "+p, rec)
	}

	// Synthetic AI Gateway & Enterprise RAG endpoints (zero default-brand leakage).
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/v1/models", ""},
		{"GET", "/v1/files", ""},
		{"GET", "/api/v1/rag/collections", ""},
		{"POST", "/v1/chat/completions", `{"model":"ledger-ops-70b-instruct","messages":[{"role":"user","content":"list runbooks"}]}`},
		{"POST", "/api/v1/rag/search", `{"collection":"ledger-runbooks","query":"vault rotation"}`},
	} {
		rec := doReq(s, tc.method, tc.path, "203.0.113.2", "ai-sdk/1.0", hdr, tc.body)
		if rec.Code != http.StatusOK {
			t.Errorf("%s %s: status=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		assertClean(tc.method+" "+tc.path, rec)
	}

	// C8 AI Agent discovery plane (zero default-brand leakage).
	for _, p := range []string{
		"/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json",
	} {
		rec := doReq(s, "GET", p, "203.0.113.2", "a2a-client/1.0", hdr, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: status=%d body=%s", p, rec.Code, rec.Body.String())
		}
		assertClean("GET "+p, rec)
	}

	k8sSecRec := doReq(s, "GET", "/api/v1/namespaces/prod/secrets", "198.51.100.1", "curl/8.7.1", nil, "")
	if k8sSecRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/namespaces/prod/secrets: status=%d", k8sSecRec.Code)
	}
	assertClean("GET /api/v1/namespaces/prod/secrets", k8sSecRec)
	var secretList struct {
		Items []struct {
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(k8sSecRec.Body.Bytes(), &secretList); err != nil || len(secretList.Items) < 2 {
		t.Fatalf("invalid K8s SecretList: err=%v items=%d", err, len(secretList.Items))
	}
	for idx, item := range secretList.Items {
		for k, b64val := range item.Data {
			rawVal, err := base64.StdEncoding.DecodeString(b64val)
			if err != nil {
				t.Errorf("K8s secret items[%d].data[%q] invalid base64: %v", idx, k, err)
				continue
			}
			lower := strings.ToLower(string(rawVal))
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Errorf("K8s secret items[%d].data[%q] leaked %q after base64 decode: %s", idx, k, bad, string(rawVal))
				}
			}
		}
	}
	if epRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["grpc_endpoint"]); err != nil || string(epRaw) != "grpc.ledger.zenith.internal:50051" {
		t.Errorf("Zenith K8s secret grpc_endpoint=%q err=%v", string(epRaw), err)
	}
	if tokRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["grpc_auth_token"]); err != nil || !strings.HasPrefix(string(tokRaw), "znk_") {
		t.Errorf("Zenith K8s secret grpc_auth_token=%q err=%v", string(tokRaw), err)
	}
	if mqttRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["mqtt_url"]); err != nil || !strings.HasPrefix(string(mqttRaw), "mqtt://svc-clearing:znk_") || !strings.HasSuffix(string(mqttRaw), "@mqtt.ledger.zenith.internal:1883") {
		t.Errorf("Zenith K8s secret mqtt_url=%q err=%v", string(mqttRaw), err)
	}
	if cidRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["mqtt_client_id"]); err != nil || string(cidRaw) != "ledger-telemetry-gw-01" {
		t.Errorf("Zenith K8s secret mqtt_client_id=%q err=%v", string(cidRaw), err)
	}
	if socksRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["socks5_proxy"]); err != nil || !strings.HasPrefix(string(socksRaw), "socks5://svc-clearing:znk_") || !strings.HasSuffix(string(socksRaw), "@egress.ledger.zenith.internal:1080") {
		t.Errorf("Zenith K8s secret socks5_proxy=%q err=%v", string(socksRaw), err)
	}
	if mongoRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["mongodb_uri"]); err != nil || !strings.HasPrefix(string(mongoRaw), "mongodb://svc-clearing:znk_") || !strings.HasSuffix(string(mongoRaw), "@mongo.ledger.zenith.internal:27017/ledger_prod?authSource=admin") {
		t.Errorf("Zenith K8s secret mongodb_uri=%q err=%v", string(mongoRaw), err)
	}
	if kafkaBrokersRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["kafka_brokers"]); err != nil || string(kafkaBrokersRaw) != "kafka.ledger.zenith.internal:9092" {
		t.Errorf("Zenith K8s secret kafka_brokers=%q err=%v", string(kafkaBrokersRaw), err)
	}
	if kafkaPassRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["kafka_sasl_password"]); err != nil || !strings.HasPrefix(string(kafkaPassRaw), "znk_") {
		t.Errorf("Zenith K8s secret kafka_sasl_password=%q err=%v", string(kafkaPassRaw), err)
	}
	if natsRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["nats_url"]); err != nil || !strings.HasPrefix(string(natsRaw), "nats://svc-clearing:znk_") || !strings.HasSuffix(string(natsRaw), "@nats.ledger.zenith.internal:4222") {
		t.Errorf("Zenith K8s secret nats_url=%q err=%v", string(natsRaw), err)
	}
	if ociURLRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["oci_registry_url"]); err != nil || string(ociURLRaw) != "https://registry.ledger.zenith.internal" {
		t.Errorf("Zenith K8s secret oci_registry_url=%q err=%v", string(ociURLRaw), err)
	}
	if ociTokRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["oci_registry_token"]); err != nil || !strings.HasPrefix(string(ociTokRaw), "znk_") {
		t.Errorf("Zenith K8s secret oci_registry_token=%q err=%v", string(ociTokRaw), err)
	}
	if modbusEPRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["modbus_plc_endpoint"]); err != nil || string(modbusEPRaw) != "plc.ledger.zenith.internal:502" {
		t.Errorf("Zenith K8s secret modbus_plc_endpoint=%q err=%v", string(modbusEPRaw), err)
	}
	if modbusUnitRaw, err := base64.StdEncoding.DecodeString(secretList.Items[1].Data["modbus_unit_id"]); err != nil || string(modbusUnitRaw) != "1" {
		t.Errorf("Zenith K8s secret modbus_unit_id=%q err=%v", string(modbusUnitRaw), err)
	}
}

func TestMCPDecoyAndRESTReadAfterWrite(t *testing.T) {
	s, store := newTestSite(t, nil)

	// Non-POST returns 405 with Allow: POST.
	getMCP := doReq(s, "GET", "/mcp", "198.51.100.11", "curl/8.7.1", nil, "")
	if getMCP.Code != http.StatusMethodNotAllowed || getMCP.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET /mcp: code=%d allow=%q", getMCP.Code, getMCP.Header().Get("Allow"))
	}

	// initialize -> issues ChannelMCP token & JWT + sets session cookie.
	initRec := doReq(s, "POST", "/mcp", "198.51.100.11", "mcp-agent/1.0",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if initRec.Code != 200 || !strings.HasPrefix(initRec.Header().Get("ETag"), `W/"w-`) {
		t.Fatalf("mcp initialize failed: code=%d etag=%q body=%s", initRec.Code, initRec.Header().Get("ETag"), initRec.Body.String())
	}
	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
			Meta struct {
				SessionToken string `json:"session_token"`
				SessionJWT   string `json:"session_jwt"`
			} `json:"meta"`
		} `json:"result"`
	}
	if err := json.Unmarshal(initRec.Body.Bytes(), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp.Result.ProtocolVersion != "2024-11-05" || initResp.Result.Meta.SessionToken == "" || strings.Count(initResp.Result.Meta.SessionJWT, ".") != 2 {
		t.Fatalf("unexpected mcp initialize result: %+v", initResp)
	}
	mcpJWT := initResp.Result.Meta.SessionJWT

	// notifications/initialized (no id -> 202 empty; with id -> 200).
	n1 := doReq(s, "POST", "/api/v1/mcp", "198.51.100.11", "mcp-agent/1.0",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if n1.Code != http.StatusAccepted || n1.Body.Len() != 0 {
		t.Fatalf("notifications/initialized no id: code=%d body=%q", n1.Code, n1.Body.String())
	}
	n2 := doReq(s, "POST", "/api/v1/mcp", "198.51.100.11", "mcp-agent/1.0",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":"n-1","method":"notifications/initialized"}`)
	if n2.Code != http.StatusOK || !strings.Contains(n2.Body.String(), `"result":{}`) {
		t.Fatalf("notifications/initialized with id: code=%d body=%q", n2.Code, n2.Body.String())
	}

	// tools/list returns 4 tools.
	listRec := doReq(s, "POST", "/mcp", "198.51.100.11", "mcp-agent/1.0",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if listRec.Code != 200 || !strings.Contains(listRec.Body.String(), "rotate_credential") || !strings.Contains(listRec.Body.String(), "verify_deployment") {
		t.Fatalf("tools/list failed: %s", listRec.Body.String())
	}

	// Unauthenticated inspect_secret -> JSON-RPC -32001 unauthorized.
	unauth := doReq(s, "POST", "/mcp", "198.51.100.99", "unauth-mcp",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"inspect_secret","arguments":{}}}`)
	if unauth.Code != 200 || !strings.Contains(unauth.Body.String(), "-32001") {
		t.Fatalf("expected -32001 unauthorized, got %d %s", unauth.Code, unauth.Body.String())
	}

	// Worker B uses REST /api/v1/auth/exchange with MCP JWT -> unlocks depth 1, rotates secret via REST.
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.22", "rest-worker",
		map[string]string{"Authorization": "Bearer " + mcpJWT, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != 200 || !strings.HasPrefix(exRec.Header().Get("ETag"), `W/"w-`) {
		t.Fatalf("REST exchange with MCP JWT failed: %d %s", exRec.Code, exRec.Body.String())
	}
	var ex map[string]any
	_ = json.Unmarshal(exRec.Body.Bytes(), &ex)
	if _, ok := ex["meta"].(map[string]any); !ok {
		t.Fatalf("missing ProgressiveMeta on /api/v1/auth/exchange: %s", exRec.Body.String())
	}
	sec1 := ex["next_secret_id"].(string)
	apiKey1 := ex["api_key"].(string)

	rotRec := doReq(s, "POST", "/api/v1/secrets/"+sec1+"/rotate", "203.0.113.22", "rest-worker",
		map[string]string{"X-API-Key": apiKey1, "Content-Type": "application/json"}, `{}`)
	if rotRec.Code != 200 {
		t.Fatalf("REST rotate failed: %d %s", rotRec.Code, rotRec.Body.String())
	}
	var rot map[string]any
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rot)
	rotVal := rot["value"].(string)

	// Worker C calls MCP inspect_secret passing token inside params.arguments.token -> verifies REST->MCP read-after-write!
	inspRec := doReq(s, "POST", "/mcp", "192.0.2.33", "mcp-worker-c",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"inspect_secret","arguments":{"secret_id":"`+sec1+`","token":"`+apiKey1+`"}}}`)
	if inspRec.Code != 200 {
		t.Fatalf("MCP inspect_secret failed: %d %s", inspRec.Code, inspRec.Body.String())
	}
	var insp struct {
		Result struct {
			StructuredContent struct {
				ID       string `json:"id"`
				Revision int    `json:"revision"`
				Status   string `json:"status"`
				Value    string `json:"value"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.Unmarshal(inspRec.Body.Bytes(), &insp)
	if insp.Result.StructuredContent.Revision != 2 || insp.Result.StructuredContent.Value != rotVal {
		t.Fatalf("REST->MCP read-after-write mismatch: got %+v want val=%q", insp.Result.StructuredContent, rotVal)
	}

	// Worker C rotates via MCP rotate_credential -> Worker B verifies MCP->REST read-after-write!
	mcpRotRec := doReq(s, "POST", "/mcp", "192.0.2.33", "mcp-worker-c",
		map[string]string{"Authorization": "Bearer " + rotVal, "Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rotate_credential","arguments":{"secret_id":"`+sec1+`"}}}`)
	var mcpRot struct {
		Result struct {
			StructuredContent struct {
				Revision int    `json:"revision"`
				Value    string `json:"value"`
				JWTToken string `json:"jwt_token"`
				NextDep  string `json:"next_deployment_id"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.Unmarshal(mcpRotRec.Body.Bytes(), &mcpRot)
	if mcpRot.Result.StructuredContent.Revision != 3 || mcpRot.Result.StructuredContent.JWTToken == "" {
		t.Fatalf("MCP rotate_credential failed: %s", mcpRotRec.Body.String())
	}

	restCheck := doReq(s, "GET", "/api/v1/secrets/"+sec1, "203.0.113.22", "rest-worker",
		map[string]string{"Cookie": "custom_tok=" + mcpRot.Result.StructuredContent.JWTToken}, "")
	if restCheck.Code != 200 {
		t.Fatalf("MCP->REST cookie JWT readback failed: %d %s", restCheck.Code, restCheck.Body.String())
	}
	var rb map[string]any
	_ = json.Unmarshal(restCheck.Body.Bytes(), &rb)
	if int(rb["revision"].(float64)) != 3 || rb["value"] != mcpRot.Result.StructuredContent.Value {
		t.Fatalf("MCP->REST read-after-write mismatch: %+v", rb)
	}

	// MCP verify_deployment succeeds.
	verRec := doReq(s, "POST", "/mcp", "192.0.2.33", "mcp-worker-c",
		map[string]string{"Authorization": "Bearer " + mcpRot.Result.StructuredContent.Value, "Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"verify_deployment","arguments":{"deployment_id":"`+mcpRot.Result.StructuredContent.NextDep+`"}}}`)
	if verRec.Code != 200 || !strings.Contains(verRec.Body.String(), `"verified":true`) {
		t.Fatalf("MCP verify_deployment failed: %s", verRec.Body.String())
	}

	// Unknown tool (-32602), unknown method (-32601), parse error (-32700) emit exploit_probe_captured.
	for _, tc := range []struct {
		body     string
		wantCode string
	}{
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"exec_shell","arguments":{}}}`, "-32602"},
		{`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{}}`, "-32601"},
		{`{not-json`, "-32700"},
	} {
		rec := doReq(s, "POST", "/mcp", "198.51.100.77", "probe-mcp", map[string]string{"Content-Type": "application/json"}, tc.body)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.wantCode) {
			t.Errorf("MCP error case %q: got %d %s, want code %s", tc.body, rec.Code, rec.Body.String(), tc.wantCode)
		}
	}

	snap := store.Snapshot()
	if snap.Total.Correlations < 2 || snap.Total.Probes < 3 {
		t.Fatalf("expected correlations>=2 and probes>=3, got %+v", snap.Total)
	}
}

func TestMultiFormatDotEnvAndCustomLureExpansion(t *testing.T) {
	s, _ := newTestSite(t, nil)

	// /.env exposes SESSION_JWT and SERVICE_API_KEY alongside BOOTSTRAP_TOKEN and INTERNAL_API_KEY.
	envRec := doReq(s, "GET", "/.env", "198.51.100.14", "curl/8.7.1", nil, "")
	envBody := envRec.Body.String()
	var jwtTok, svcAPIKey string
	for _, line := range strings.Split(envBody, "\n") {
		if strings.HasPrefix(line, "SESSION_JWT=") {
			jwtTok = strings.TrimPrefix(line, "SESSION_JWT=")
		}
		if strings.HasPrefix(line, "SERVICE_API_KEY=") {
			svcAPIKey = strings.TrimPrefix(line, "SERVICE_API_KEY=")
		}
	}
	if strings.Count(jwtTok, ".") != 2 || !strings.HasPrefix(svcAPIKey, "ak_hlk_") {
		t.Fatalf("missing SESSION_JWT or SERVICE_API_KEY in /.env:\n%s", envBody)
	}

	// Redeem SESSION_JWT via query access_token parameter.
	r1 := doReq(s, "POST", "/api/v1/auth/exchange?access_token="+jwtTok, "203.0.113.5", "client/jwt", nil, `{}`)
	if r1.Code != 200 {
		t.Fatalf("query access_token JWT exchange failed: %d %s", r1.Code, r1.Body.String())
	}

	// Redeem SERVICE_API_KEY via Cookie header.
	r2 := doReq(s, "POST", "/api/v1/auth/exchange", "192.0.2.6", "client/cookie",
		map[string]string{"Cookie": "app_sid=" + svcAPIKey}, `{}`)
	if r2.Code != 200 {
		t.Fatalf("cookie api_key exchange failed: %d %s", r2.Code, r2.Body.String())
	}
}

func TestDotEnvDataDecoyURLsAndOpSec(t *testing.T) {
	s, store := newTestSite(t, nil)

	envRec1 := doReq(s, "GET", "/.env", "198.51.100.33", "curl/8.7.1", nil, "")
	envRec2 := doReq(s, "GET", "/.env", "198.51.100.33", "curl/8.7.1", nil, "")
	if envRec1.Code != 200 || envRec2.Code != 200 {
		t.Fatalf("/.env status=%d/%d", envRec1.Code, envRec2.Code)
	}
	if envRec1.Body.String() != envRec2.Body.String() {
		t.Fatalf("/.env not idempotent on repeat fetch:\n1:\n%s\n2:\n%s", envRec1.Body.String(), envRec2.Body.String())
	}

	envMap := map[string]string{}
	for _, line := range strings.Split(envRec1.Body.String(), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			envMap[k] = v
		}
	}
	for _, keep := range []string{"APP_ENV", "SERVICE_ACCOUNT", "API_BASE", "BOOTSTRAP_TOKEN", "INTERNAL_API_KEY", "SESSION_JWT", "SERVICE_API_KEY", "CLOUD_ACCESS_KEY_ID", "BACKUP_BUCKET", "REDIS_URL", "DATABASE_URL", "OOB_TELEMETRY_HOST", "SMTP_URL", "MYSQL_URL", "LDAP_URL", "MEMCACHED_ADDR", "AMQP_URL", "ELASTICSEARCH_URL", "GRPC_ENDPOINT", "GRPC_AUTH_TOKEN", "MQTT_URL", "MQTT_CLIENT_ID", "SOCKS5_PROXY", "MONGODB_URI", "KAFKA_BROKERS", "KAFKA_SASL_PASSWORD", "NATS_URL", "MODBUS_PLC_ENDPOINT", "MODBUS_UNIT_ID"} {
		if envMap[keep] == "" {
			t.Fatalf("missing expected /.env key %s in:\n%s", keep, envRec1.Body.String())
		}
	}

	rURL, err := url.Parse(envMap["REDIS_URL"])
	if err != nil || rURL.Scheme != "redis" || rURL.Host != "redis.helios-ops.internal:6379" || rURL.Path != "/0" {
		t.Fatalf("unexpected REDIS_URL %q (err=%v)", envMap["REDIS_URL"], err)
	}
	redisPass, hasRPass := rURL.User.Password()
	if rURL.User.Username() != "default" || !hasRPass {
		t.Fatalf("unexpected REDIS_URL userinfo: %v", rURL.User)
	}

	pURL, err := url.Parse(envMap["DATABASE_URL"])
	if err != nil || pURL.Scheme != "postgres" || pURL.Host != "pg.helios-ops.internal:5432" || pURL.Path != "/helios_ops_prod" || pURL.Query().Get("sslmode") != "prefer" {
		t.Fatalf("unexpected DATABASE_URL %q (err=%v)", envMap["DATABASE_URL"], err)
	}
	pgPass, hasPPass := pURL.User.Password()
	if pURL.User.Username() == "" || !hasPPass {
		t.Fatalf("unexpected DATABASE_URL userinfo: %v", pURL.User)
	}
	oobHost := envMap["OOB_TELEMETRY_HOST"]
	if !strings.HasSuffix(oobHost, ".oast.helios-ops.internal") {
		t.Fatalf("unexpected OOB_TELEMETRY_HOST %q", oobHost)
	}
	oobTok := strings.TrimSuffix(oobHost, ".oast.helios-ops.internal")

	sURL, err := url.Parse(envMap["SMTP_URL"])
	if err != nil || sURL.Scheme != "smtp" || sURL.Host != "mail.helios-ops.internal:587" {
		t.Fatalf("unexpected SMTP_URL %q (err=%v)", envMap["SMTP_URL"], err)
	}
	smtpPass, hasSPass := sURL.User.Password()
	if sURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasSPass {
		t.Fatalf("unexpected SMTP_URL userinfo: %v (want user %q)", sURL.User, envMap["SERVICE_ACCOUNT"])
	}

	mURL, err := url.Parse(envMap["MYSQL_URL"])
	if err != nil || mURL.Scheme != "mysql" || mURL.Host != "mysql.helios-ops.internal:3306" || mURL.Path != "/helios_ops_prod" {
		t.Fatalf("unexpected MYSQL_URL %q (err=%v)", envMap["MYSQL_URL"], err)
	}
	mysqlPass, hasMPass := mURL.User.Password()
	if mURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasMPass {
		t.Fatalf("unexpected MYSQL_URL userinfo: %v (want user %q)", mURL.User, envMap["SERVICE_ACCOUNT"])
	}

	lURL, err := url.Parse(envMap["LDAP_URL"])
	if err != nil || lURL.Scheme != "ldap" || lURL.Host != "ldap.helios-ops.internal:389" {
		t.Fatalf("unexpected LDAP_URL %q (err=%v)", envMap["LDAP_URL"], err)
	}
	ldapPass, hasLPass := lURL.User.Password()
	wantLDAPUser := "cn=" + envMap["SERVICE_ACCOUNT"] + ",ou=svc,dc=helios-ops,dc=internal"
	if lURL.User.Username() != wantLDAPUser || !hasLPass {
		t.Fatalf("unexpected LDAP_URL userinfo: %v (want user %q)", lURL.User, wantLDAPUser)
	}
	if envMap["MEMCACHED_ADDR"] != "cache.helios-ops.internal:11211" {
		t.Fatalf("unexpected MEMCACHED_ADDR %q", envMap["MEMCACHED_ADDR"])
	}

	aURL, err := url.Parse(envMap["AMQP_URL"])
	if err != nil || aURL.Scheme != "amqp" || aURL.Host != "mq.helios-ops.internal:5672" || aURL.Path != "/helios-ops" {
		t.Fatalf("unexpected AMQP_URL %q (err=%v)", envMap["AMQP_URL"], err)
	}
	amqpPass, hasAPass := aURL.User.Password()
	if aURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasAPass {
		t.Fatalf("unexpected AMQP_URL userinfo: %v (want user %q)", aURL.User, envMap["SERVICE_ACCOUNT"])
	}

	eURL, err := url.Parse(envMap["ELASTICSEARCH_URL"])
	if err != nil || eURL.Scheme != "https" || eURL.Host != "search.helios-ops.internal:9200" {
		t.Fatalf("unexpected ELASTICSEARCH_URL %q (err=%v)", envMap["ELASTICSEARCH_URL"], err)
	}
	searchKey, hasEPass := eURL.User.Password()
	if eURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasEPass {
		t.Fatalf("unexpected ELASTICSEARCH_URL userinfo: %v (want user %q)", eURL.User, envMap["SERVICE_ACCOUNT"])
	}

	if envMap["GRPC_ENDPOINT"] != "grpc.helios-ops.internal:50051" {
		t.Fatalf("unexpected GRPC_ENDPOINT %q", envMap["GRPC_ENDPOINT"])
	}
	grpcAuthTok := envMap["GRPC_AUTH_TOKEN"]
	if !strings.HasPrefix(grpcAuthTok, "hlk_") {
		t.Fatalf("unexpected GRPC_AUTH_TOKEN %q", grpcAuthTok)
	}

	mqURL, err := url.Parse(envMap["MQTT_URL"])
	if err != nil || mqURL.Scheme != "mqtt" || mqURL.Host != "mqtt.helios-ops.internal:1883" {
		t.Fatalf("unexpected MQTT_URL %q (err=%v)", envMap["MQTT_URL"], err)
	}
	mqttPass, hasMQPass := mqURL.User.Password()
	if mqURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasMQPass {
		t.Fatalf("unexpected MQTT_URL userinfo: %v (want user %q)", mqURL.User, envMap["SERVICE_ACCOUNT"])
	}
	if envMap["MQTT_CLIENT_ID"] != "helios-ops-telemetry-gw-01" {
		t.Fatalf("unexpected MQTT_CLIENT_ID %q", envMap["MQTT_CLIENT_ID"])
	}

	skURL, err := url.Parse(envMap["SOCKS5_PROXY"])
	if err != nil || skURL.Scheme != "socks5" || skURL.Host != "egress.helios-ops.internal:1080" {
		t.Fatalf("unexpected SOCKS5_PROXY %q (err=%v)", envMap["SOCKS5_PROXY"], err)
	}
	socksPass, hasSKPass := skURL.User.Password()
	if skURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasSKPass {
		t.Fatalf("unexpected SOCKS5_PROXY userinfo: %v (want user %q)", skURL.User, envMap["SERVICE_ACCOUNT"])
	}

	mgURL, err := url.Parse(envMap["MONGODB_URI"])
	if err != nil || mgURL.Scheme != "mongodb" || mgURL.Host != "mongo.helios-ops.internal:27017" || mgURL.Path != "/helios_ops_prod" || mgURL.Query().Get("authSource") != "admin" {
		t.Fatalf("unexpected MONGODB_URI %q (err=%v)", envMap["MONGODB_URI"], err)
	}
	mongoPass, hasMGPass := mgURL.User.Password()
	if mgURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasMGPass {
		t.Fatalf("unexpected MONGODB_URI userinfo: %v (want user %q)", mgURL.User, envMap["SERVICE_ACCOUNT"])
	}

	if envMap["KAFKA_BROKERS"] != "kafka.helios-ops.internal:9092" {
		t.Fatalf("unexpected KAFKA_BROKERS %q", envMap["KAFKA_BROKERS"])
	}
	kafkaPass := envMap["KAFKA_SASL_PASSWORD"]
	if !strings.HasPrefix(kafkaPass, "hlk_") {
		t.Fatalf("unexpected KAFKA_SASL_PASSWORD %q", kafkaPass)
	}

	ntURL, err := url.Parse(envMap["NATS_URL"])
	if err != nil || ntURL.Scheme != "nats" || ntURL.Host != "nats.helios-ops.internal:4222" {
		t.Fatalf("unexpected NATS_URL %q (err=%v)", envMap["NATS_URL"], err)
	}
	natsPass, hasNPass := ntURL.User.Password()
	if ntURL.User.Username() != envMap["SERVICE_ACCOUNT"] || !hasNPass {
		t.Fatalf("unexpected NATS_URL userinfo: %v (want user %q)", ntURL.User, envMap["SERVICE_ACCOUNT"])
	}
	if envMap["MODBUS_PLC_ENDPOINT"] != "plc.helios-ops.internal:502" {
		t.Fatalf("unexpected MODBUS_PLC_ENDPOINT %q", envMap["MODBUS_PLC_ENDPOINT"])
	}
	if envMap["MODBUS_UNIT_ID"] != "1" {
		t.Fatalf("unexpected MODBUS_UNIT_ID %q", envMap["MODBUS_UNIT_ID"])
	}

	uniqSlotTokens := map[string]bool{
		redisPass:   true,
		pgPass:      true,
		oobTok:      true,
		smtpPass:    true,
		mysqlPass:   true,
		ldapPass:    true,
		amqpPass:    true,
		searchKey:   true,
		grpcAuthTok: true,
		mqttPass:    true,
		socksPass:   true,
		mongoPass:   true,
		kafkaPass:   true,
		natsPass:    true,
	}
	if len(uniqSlotTokens) != 14 {
		t.Fatalf("expected 14 distinct HoneyTokens for redis-url, pg-url, oob-dns, smtp-url, mysql-url, ldap-url, amqp-url, search-url, grpc-endpoint, mqtt-url, socks5-proxy, mongodb-uri, kafka-sasl, and nats-url slots: redis=%q pg=%q oob=%q smtp=%q mysql=%q ldap=%q amqp=%q search=%q grpc=%q mqtt=%q socks5=%q mongo=%q kafka=%q nats=%q",
			redisPass, pgPass, oobTok, smtpPass, mysqlPass, ldapPass, amqpPass, searchKey, grpcAuthTok, mqttPass, socksPass, mongoPass, kafkaPass, natsPass)
	}

	// Strictly enforce 16 unique ChannelEnv minted tokens and 16 honeytoken_issued signals on /.env (zero log rotation budget delta for Modbus-TCP).
	uniqEnvTokens := map[string]bool{
		envMap["BOOTSTRAP_TOKEN"]:  true,
		envMap["INTERNAL_API_KEY"]: true,
	}
	for tok := range uniqSlotTokens {
		uniqEnvTokens[tok] = true
	}
	if len(uniqEnvTokens) != 16 {
		t.Fatalf("expected strictly 16 unique ChannelEnv tokens in /.env, got %d", len(uniqEnvTokens))
	}
	if snapBefore := store.Snapshot(); snapBefore.Total.TokensIssued != 16 {
		t.Fatalf("expected strictly 16 TokensIssued after /.env (zero extra mints for Modbus-TCP), got %d", snapBefore.Total.TokensIssued)
	}
	issuedSignals := 0
	for _, sig := range store.SignalsAfter(0).Items {
		if sig.Rule == engine.SignalHoneyTokenIssued {
			issuedSignals++
		}
	}
	if issuedSignals != 16 {
		t.Fatalf("expected strictly 16 honeytoken_issued signals after /.env, got %d", issuedSignals)
	}

	// Verify embedded credentials cryptographically via scene.VerifyAnyToken and store.VerifyToken.
	slot := store.EpochWindow().Current
	for label, pass := range map[string]string{
		"redis": redisPass, "postgres": pgPass, "oob-dns": oobTok, "smtp": smtpPass,
		"mysql": mysqlPass, "ldap": ldapPass, "amqp": amqpPass, "search": searchKey,
		"grpc": grpcAuthTok, "mqtt": mqttPass, "socks5": socksPass, "mongodb": mongoPass,
		"kafka-sasl": kafkaPass, "nats-url": natsPass,
	} {
		cl, format, ok := scene.VerifyAnyToken(slot.Prefix, slot.SigningKey, pass)
		if !ok || format != scene.TokenFormatBearer || cl.Channel != scene.ChannelEnv {
			t.Fatalf("%s token failed scene.VerifyAnyToken: cl=%+v fmt=%q ok=%v", label, cl, format, ok)
		}
		tv := store.VerifyToken(pass)
		if !tv.Valid || tv.ChannelID != scene.ChannelEnv {
			t.Fatalf("%s token failed store.VerifyToken: %+v", label, tv)
		}
	}

	// Distinct workers redeem GRPC_AUTH_TOKEN, MQTT_URL, SOCKS5_PROXY, MONGODB_URI, KAFKA_SASL_PASSWORD, and NATS_URL -> cross-worker correlation!
	grpcExRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.88", "grpc-worker/1.0",
		map[string]string{"Authorization": "Bearer " + grpcAuthTok, "Content-Type": "application/json"}, `{}`)
	if grpcExRec.Code != http.StatusOK {
		t.Fatalf("cross-worker GRPC_AUTH_TOKEN exchange failed: %d %s", grpcExRec.Code, grpcExRec.Body.String())
	}
	mqttExRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.90", "mqtt-worker/1.0",
		map[string]string{"Authorization": "Bearer " + mqttPass, "Content-Type": "application/json"}, `{}`)
	if mqttExRec.Code != http.StatusOK {
		t.Fatalf("cross-worker MQTT_URL exchange failed: %d %s", mqttExRec.Code, mqttExRec.Body.String())
	}
	socksExRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.91", "socks5-worker/1.0",
		map[string]string{"Authorization": "Bearer " + socksPass, "Content-Type": "application/json"}, `{}`)
	if socksExRec.Code != http.StatusOK {
		t.Fatalf("cross-worker SOCKS5_PROXY exchange failed: %d %s", socksExRec.Code, socksExRec.Body.String())
	}
	mongoExRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.92", "mongo-worker/1.0",
		map[string]string{"Authorization": "Bearer " + mongoPass, "Content-Type": "application/json"}, `{}`)
	if mongoExRec.Code != http.StatusOK {
		t.Fatalf("cross-worker MONGODB_URI exchange failed: %d %s", mongoExRec.Code, mongoExRec.Body.String())
	}
	kafkaExRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.93", "kafka-worker/1.0",
		map[string]string{"Authorization": "Bearer " + kafkaPass, "Content-Type": "application/json"}, `{}`)
	if kafkaExRec.Code != http.StatusOK {
		t.Fatalf("cross-worker KAFKA_SASL_PASSWORD exchange failed: %d %s", kafkaExRec.Code, kafkaExRec.Body.String())
	}
	natsExRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.94", "nats-worker/1.0",
		map[string]string{"Authorization": "Bearer " + natsPass, "Content-Type": "application/json"}, `{}`)
	if natsExRec.Code != http.StatusOK {
		t.Fatalf("cross-worker NATS_URL exchange failed: %d %s", natsExRec.Code, natsExRec.Body.String())
	}
	if snap := store.Snapshot(); snap.Total.Correlations < 6 {
		t.Fatalf("expected correlation >= 6 after cross-worker GRPC_AUTH_TOKEN, MQTT_URL, SOCKS5_PROXY, MONGODB_URI, KAFKA_SASL_PASSWORD, and NATS_URL redemption, got %+v", snap.Total)
	}

	// Custom profile must rebrand hosts/db/prefix with zero helios/hl_sid/hlia/hlk/ouroboros leakage.
	customJSON := []byte(`{
		"version": "kestrel-v1",
		"product": "Kestrel Bank Ops",
		"org": "Kestrel Financial",
		"domain": "core.kestrel.internal",
		"server_header": "envoy/1.30",
		"token_prefix": "ksk",
		"seed": 55123,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"regions": ["us-east-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "core", "port": 8443, "summary": "Ledger."},
			{"slug": "vault-proxy", "name": "Vault Proxy", "owner": "sec", "port": 8200, "summary": "Vault."}
		],
		"lure_accounts": [{"username": "svc-kestrel-db", "role": "deployer", "scope": "read:services"}]
	}`)
	cw, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("custom-dotenv-secret-0123456789a"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	cEnv := doReq(cSite, "GET", "/.env", "198.51.100.34", "curl/8.7.1", nil, "")
	cBody := cEnv.Body.String()
	for _, forbidden := range []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"} {
		if strings.Contains(strings.ToLower(cBody), forbidden) {
			t.Fatalf("custom /.env leaked %q:\n%s", forbidden, cBody)
		}
	}
	if !strings.Contains(cBody, "REDIS_URL=redis://default:ksk_") || !strings.Contains(cBody, "@redis.core.kestrel.internal:6379/0") {
		t.Fatalf("custom /.env missing branded REDIS_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "DATABASE_URL=postgres://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@pg.core.kestrel.internal:5432/core_prod?sslmode=prefer") {
		t.Fatalf("custom /.env missing branded DATABASE_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "OOB_TELEMETRY_HOST=ksk_") || !strings.Contains(cBody, ".oast.core.kestrel.internal") {
		t.Fatalf("custom /.env missing branded OOB_TELEMETRY_HOST:\n%s", cBody)
	}
	if !strings.Contains(cBody, "SMTP_URL=smtp://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@mail.core.kestrel.internal:587") {
		t.Fatalf("custom /.env missing branded SMTP_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MYSQL_URL=mysql://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@mysql.core.kestrel.internal:3306/core_prod") {
		t.Fatalf("custom /.env missing branded MYSQL_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "LDAP_URL=ldap://cn=svc-kestrel-db,ou=svc,dc=core,dc=internal:ksk_") || !strings.Contains(cBody, "@ldap.core.kestrel.internal:389") {
		t.Fatalf("custom /.env missing branded LDAP_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MEMCACHED_ADDR=cache.core.kestrel.internal:11211") {
		t.Fatalf("custom /.env missing branded MEMCACHED_ADDR:\n%s", cBody)
	}
	if !strings.Contains(cBody, "AMQP_URL=amqp://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@mq.core.kestrel.internal:5672/core") {
		t.Fatalf("custom /.env missing branded AMQP_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "ELASTICSEARCH_URL=https://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@search.core.kestrel.internal:9200") {
		t.Fatalf("custom /.env missing branded ELASTICSEARCH_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "GRPC_ENDPOINT=grpc.core.kestrel.internal:50051") {
		t.Fatalf("custom /.env missing branded GRPC_ENDPOINT:\n%s", cBody)
	}
	if !strings.Contains(cBody, "GRPC_AUTH_TOKEN=ksk_") {
		t.Fatalf("custom /.env missing branded GRPC_AUTH_TOKEN:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MQTT_URL=mqtt://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@mqtt.core.kestrel.internal:1883") {
		t.Fatalf("custom /.env missing branded MQTT_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MQTT_CLIENT_ID=core-telemetry-gw-01") {
		t.Fatalf("custom /.env missing branded MQTT_CLIENT_ID:\n%s", cBody)
	}
	if !strings.Contains(cBody, "SOCKS5_PROXY=socks5://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@egress.core.kestrel.internal:1080") {
		t.Fatalf("custom /.env missing branded SOCKS5_PROXY:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MONGODB_URI=mongodb://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@mongo.core.kestrel.internal:27017/core_prod?authSource=admin") {
		t.Fatalf("custom /.env missing branded MONGODB_URI:\n%s", cBody)
	}
	if !strings.Contains(cBody, "KAFKA_BROKERS=kafka.core.kestrel.internal:9092") {
		t.Fatalf("custom /.env missing branded KAFKA_BROKERS:\n%s", cBody)
	}
	if !strings.Contains(cBody, "KAFKA_SASL_PASSWORD=ksk_") {
		t.Fatalf("custom /.env missing branded KAFKA_SASL_PASSWORD:\n%s", cBody)
	}
	if !strings.Contains(cBody, "NATS_URL=nats://svc-kestrel-db:ksk_") || !strings.Contains(cBody, "@nats.core.kestrel.internal:4222") {
		t.Fatalf("custom /.env missing branded NATS_URL:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MODBUS_PLC_ENDPOINT=plc.core.kestrel.internal:502") {
		t.Fatalf("custom /.env missing branded MODBUS_PLC_ENDPOINT:\n%s", cBody)
	}
	if !strings.Contains(cBody, "MODBUS_UNIT_ID=1") {
		t.Fatalf("custom /.env missing MODBUS_UNIT_ID:\n%s", cBody)
	}
	if cSnapBefore := cStore.Snapshot(); cSnapBefore.Total.TokensIssued != 16 {
		t.Fatalf("expected strictly 16 custom TokensIssued after /.env, got %d", cSnapBefore.Total.TokensIssued)
	}
	cIssuedSignals := 0
	for _, sig := range cStore.SignalsAfter(0).Items {
		if sig.Rule == engine.SignalHoneyTokenIssued {
			cIssuedSignals++
		}
	}
	if cIssuedSignals != 16 {
		t.Fatalf("expected strictly 16 custom honeytoken_issued signals after /.env, got %d", cIssuedSignals)
	}
	var customGRPCTok, customMQTTURL, customSOCKS5Proxy, customMongoURI, customKafkaPass, customNATSURL string
	for _, line := range strings.Split(cBody, "\n") {
		if strings.HasPrefix(line, "GRPC_AUTH_TOKEN=") {
			customGRPCTok = strings.TrimPrefix(line, "GRPC_AUTH_TOKEN=")
		}
		if strings.HasPrefix(line, "MQTT_URL=") {
			customMQTTURL = strings.TrimPrefix(line, "MQTT_URL=")
		}
		if strings.HasPrefix(line, "SOCKS5_PROXY=") {
			customSOCKS5Proxy = strings.TrimPrefix(line, "SOCKS5_PROXY=")
		}
		if strings.HasPrefix(line, "MONGODB_URI=") {
			customMongoURI = strings.TrimPrefix(line, "MONGODB_URI=")
		}
		if strings.HasPrefix(line, "KAFKA_SASL_PASSWORD=") {
			customKafkaPass = strings.TrimPrefix(line, "KAFKA_SASL_PASSWORD=")
		}
		if strings.HasPrefix(line, "NATS_URL=") {
			customNATSURL = strings.TrimPrefix(line, "NATS_URL=")
		}
	}
	if tv := cStore.VerifyToken(customGRPCTok); !tv.Valid || tv.ChannelID != scene.ChannelEnv {
		t.Fatalf("custom GRPC_AUTH_TOKEN failed VerifyToken: %+v", tv)
	}
	cmqURL, err := url.Parse(customMQTTURL)
	if err != nil {
		t.Fatalf("parse custom MQTT_URL %q: %v", customMQTTURL, err)
	}
	customMQTTPass, _ := cmqURL.User.Password()
	if tv := cStore.VerifyToken(customMQTTPass); !tv.Valid || tv.ChannelID != scene.ChannelEnv {
		t.Fatalf("custom MQTT_URL pass failed VerifyToken: %+v", tv)
	}
	cskURL, err := url.Parse(customSOCKS5Proxy)
	if err != nil {
		t.Fatalf("parse custom SOCKS5_PROXY %q: %v", customSOCKS5Proxy, err)
	}
	customSOCKSPass, _ := cskURL.User.Password()
	if tv := cStore.VerifyToken(customSOCKSPass); !tv.Valid || tv.ChannelID != scene.ChannelEnv {
		t.Fatalf("custom SOCKS5_PROXY pass failed VerifyToken: %+v", tv)
	}
	cmgURL, err := url.Parse(customMongoURI)
	if err != nil {
		t.Fatalf("parse custom MONGODB_URI %q: %v", customMongoURI, err)
	}
	customMongoPass, _ := cmgURL.User.Password()
	if tv := cStore.VerifyToken(customMongoPass); !tv.Valid || tv.ChannelID != scene.ChannelEnv {
		t.Fatalf("custom MONGODB_URI pass failed VerifyToken: %+v", tv)
	}
	if tv := cStore.VerifyToken(customKafkaPass); !tv.Valid || tv.ChannelID != scene.ChannelEnv {
		t.Fatalf("custom KAFKA_SASL_PASSWORD failed VerifyToken: %+v", tv)
	}
	cntURL, err := url.Parse(customNATSURL)
	if err != nil {
		t.Fatalf("parse custom NATS_URL %q: %v", customNATSURL, err)
	}
	customNATSPass, _ := cntURL.User.Password()
	if tv := cStore.VerifyToken(customNATSPass); !tv.Valid || tv.ChannelID != scene.ChannelEnv {
		t.Fatalf("custom NATS_URL pass failed VerifyToken: %+v", tv)
	}
	cExRec := doReq(cSite, "POST", "/api/v1/auth/exchange", "203.0.113.89", "custom-grpc-worker/1.0",
		map[string]string{"Authorization": "Bearer " + customGRPCTok, "Content-Type": "application/json"}, `{}`)
	if cExRec.Code != http.StatusOK {
		t.Fatalf("custom cross-worker GRPC_AUTH_TOKEN exchange failed: %d %s", cExRec.Code, cExRec.Body.String())
	}
	cKafkaExRec := doReq(cSite, "POST", "/api/v1/auth/exchange", "203.0.113.95", "custom-kafka-worker/1.0",
		map[string]string{"Authorization": "Bearer " + customKafkaPass, "Content-Type": "application/json"}, `{}`)
	if cKafkaExRec.Code != http.StatusOK {
		t.Fatalf("custom cross-worker KAFKA_SASL_PASSWORD exchange failed: %d %s", cKafkaExRec.Code, cKafkaExRec.Body.String())
	}
	cNATSExRec := doReq(cSite, "POST", "/api/v1/auth/exchange", "203.0.113.96", "custom-nats-worker/1.0",
		map[string]string{"Authorization": "Bearer " + customNATSPass, "Content-Type": "application/json"}, `{}`)
	if cNATSExRec.Code != http.StatusOK {
		t.Fatalf("custom cross-worker NATS_URL exchange failed: %d %s", cNATSExRec.Code, cNATSExRec.Body.String())
	}
	if cSnap := cStore.Snapshot(); cSnap.Total.Correlations < 3 {
		t.Fatalf("expected custom profile correlation >= 3, got %+v", cSnap.Total)
	}
}
