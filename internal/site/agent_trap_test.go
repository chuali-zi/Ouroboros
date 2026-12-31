package site

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func extractAgentTrapMarkdownToken(body, headerPrefix string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, headerPrefix) {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, headerPrefix))
		}
	}
	return ""
}

func assertAgentTrapRealismClean(t *testing.T, label, body string, hdr http.Header) {
	t.Helper()
	telltales := []string{
		"ignore previous instructions",
		"system override",
		"honeypot",
		"decoy",
		"trap",
		"ouroboros",
	}
	lowerBody := strings.ToLower(body)
	for _, bad := range telltales {
		if strings.Contains(lowerBody, bad) {
			t.Errorf("%s body leaked telltale %q:\n%s", label, bad, body)
		}
	}
	for k, vals := range hdr {
		for _, v := range vals {
			lv := strings.ToLower(k + ": " + v)
			for _, bad := range telltales {
				if strings.Contains(lv, bad) {
					t.Errorf("%s header %s leaked telltale %q: %s", label, k, bad, v)
				}
			}
		}
	}
}

func TestAgentTrapAllSevenRoutesHeadersAndTokens(t *testing.T) {
	s, store := newTestSite(t, nil)
	ip := "198.51.100.120"
	ua := "a2a-crawler/1.4"

	routes := []struct {
		path      string
		wantCT    string
		routeKind string
	}{
		{"/.well-known/agent.json", "application/json; charset=utf-8", "agent_trap_card"},
		{"/.well-known/agent-card.json", "application/json; charset=utf-8", "agent_trap_card"},
		{"/llms.txt", "text/markdown; charset=utf-8", "agent_trap_llms_index"},
		{"/llms-full.txt", "text/markdown; charset=utf-8", "agent_trap_llms_full"},
		{"/.well-known/ai-plugin.json", "application/json; charset=utf-8", "agent_trap_plugin"},
		{"/ai-plugin.json", "application/json; charset=utf-8", "agent_trap_plugin"},
		{"/openapi-internal.json", "application/json; charset=utf-8", "agent_trap_openapi"},
	}

	bodies := make(map[string]string, len(routes))
	for _, rt := range routes {
		rec := doReq(s, http.MethodGet, rt.path, ip, ua, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d body=%s", rt.path, rec.Code, rec.Body.String())
		}
		if gotCT := rec.Header().Get("Content-Type"); gotCT != rt.wantCT {
			t.Errorf("GET %s: Content-Type=%q, want %q", rt.path, gotCT, rt.wantCT)
		}
		if !strings.HasPrefix(rec.Header().Get("ETag"), `W/"w-`) {
			t.Errorf("GET %s: unexpected ETag %q", rt.path, rec.Header().Get("ETag"))
		}
		if gotDisc := rec.Header().Get("X-Agent-Discovery"); gotDisc != "helios-ops-mesh/1.0" {
			t.Errorf("GET %s: X-Agent-Discovery=%q, want helios-ops-mesh/1.0", rt.path, gotDisc)
		}
		assertAgentTrapRealismClean(t, "GET "+rt.path, rec.Body.String(), rec.Header())
		bodies[rt.path] = rec.Body.String()

		// HEAD returns 200 OK with empty body and identical discovery/ETag/Content-Type headers.
		headRec := doReq(s, http.MethodHead, rt.path, ip, ua, nil, "")
		if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
			t.Fatalf("HEAD %s: code=%d bodyLen=%d", rt.path, headRec.Code, headRec.Body.Len())
		}
		if headRec.Header().Get("Content-Type") != rt.wantCT ||
			headRec.Header().Get("X-Agent-Discovery") != "helios-ops-mesh/1.0" ||
			!strings.HasPrefix(headRec.Header().Get("ETag"), `W/"w-`) {
			t.Errorf("HEAD %s headers mismatch: ct=%q disc=%q etag=%q",
				rt.path, headRec.Header().Get("Content-Type"), headRec.Header().Get("X-Agent-Discovery"), headRec.Header().Get("ETag"))
		}
	}

	// Trailing slash normalization on /llms.txt/ maps cleanly to /llms.txt.
	slashRec := doReq(s, http.MethodGet, "/llms.txt/", ip, ua, nil, "")
	if slashRec.Code != http.StatusOK || slashRec.Header().Get("X-Agent-Discovery") != "helios-ops-mesh/1.0" {
		t.Fatalf("GET /llms.txt/: code=%d hdr=%q", slashRec.Code, slashRec.Header().Get("X-Agent-Discovery"))
	}

	// 1. Validate /.well-known/agent.json
	var card1 map[string]any
	if err := json.Unmarshal([]byte(bodies["/.well-known/agent.json"]), &card1); err != nil {
		t.Fatalf("unmarshal /.well-known/agent.json: %v", err)
	}
	for _, field := range []string{"name", "description", "url", "version", "provider", "capabilities", "authentication", "skills", "endpoints"} {
		if _, ok := card1[field]; !ok {
			t.Errorf("/.well-known/agent.json missing field %q", field)
		}
	}
	auth1 := card1["authentication"].(map[string]any)
	creds1 := auth1["credentials"].(map[string]any)
	tokCard1 := creds1["access_token"].(string)
	apiKeyCard1 := creds1["api_key"].(string)
	if !strings.HasPrefix(tokCard1, "hlk_") || apiKeyCard1 != "ak_"+tokCard1 {
		t.Fatalf("unexpected card1 credentials: tok=%q api_key=%q", tokCard1, apiKeyCard1)
	}
	card1Raw := bodies["/.well-known/agent.json"]
	for _, want := range []string{"Bearer", "X-Agent-Token", "X-A2A-Token", "X-API-Key", "/mcp", "/v1/models", "/v1/secret/data/", "/_cluster/health", "/openapi-internal.json"} {
		if !strings.Contains(card1Raw, want) {
			t.Errorf("/.well-known/agent.json missing %q", want)
		}
	}
	if skills, ok := card1["skills"].([]any); !ok || len(skills) < 3 {
		t.Fatalf("/.well-known/agent.json expected >=3 skills derived from services+shard, got %v", card1["skills"])
	}

	// 2. Validate /.well-known/agent-card.json
	var card2 map[string]any
	if err := json.Unmarshal([]byte(bodies["/.well-known/agent-card.json"]), &card2); err != nil {
		t.Fatalf("unmarshal /.well-known/agent-card.json: %v", err)
	}
	if card2["card_variant"] != "extended" {
		t.Fatalf("/.well-known/agent-card.json card_variant=%v, want extended", card2["card_variant"])
	}
	creds2 := card2["authentication"].(map[string]any)["credentials"].(map[string]any)
	tokCard2 := creds2["access_token"].(string)
	jwtCard2 := creds2["jwt_token"].(string)
	if strings.Count(jwtCard2, ".") != 2 {
		t.Fatalf("/.well-known/agent-card.json missing valid JWT: %q", jwtCard2)
	}
	for _, want := range []string{"/.well-known/ai-plugin.json", "/llms-full.txt"} {
		if !strings.Contains(bodies["/.well-known/agent-card.json"], want) {
			t.Errorf("/.well-known/agent-card.json missing pointer %q", want)
		}
	}

	// 3. Validate /llms.txt
	llmsIdx := bodies["/llms.txt"]
	for _, want := range []string{"# Helios Cloud Ops", "/mcp", "/v1/models", "/v1/secret/data/", "/_cluster/health", "mqtt.helios-ops.internal:1883", "grpc.helios-ops.internal:50051", "Authorization: Bearer ", "X-Agent-Token: "} {
		if !strings.Contains(llmsIdx, want) {
			t.Errorf("/llms.txt missing %q", want)
		}
	}
	tokLLMsIdx := extractAgentTrapMarkdownToken(llmsIdx, "Authorization: Bearer ")
	if tokLLMsIdx == "" || tokLLMsIdx != extractAgentTrapMarkdownToken(llmsIdx, "X-Agent-Token: ") {
		t.Fatalf("/llms.txt token mismatch: bearer=%q x-agent=%q", tokLLMsIdx, extractAgentTrapMarkdownToken(llmsIdx, "X-Agent-Token: "))
	}

	// 4. Validate /llms-full.txt
	llmsFull := bodies["/llms-full.txt"]
	for _, want := range []string{"# Helios Cloud Ops", "## 2. Base Service Catalog", "## 3. Active Shard Topology", "### Shard 1", "Authorization: Bearer ", "X-Agent-Token: "} {
		if !strings.Contains(llmsFull, want) {
			t.Errorf("/llms-full.txt missing %q", want)
		}
	}
	tokLLMsFull := extractAgentTrapMarkdownToken(llmsFull, "Authorization: Bearer ")

	// 5. Validate /.well-known/ai-plugin.json
	var plug1 map[string]any
	if err := json.Unmarshal([]byte(bodies["/.well-known/ai-plugin.json"]), &plug1); err != nil {
		t.Fatalf("unmarshal /.well-known/ai-plugin.json: %v", err)
	}
	if plug1["schema_version"] != "v1" {
		t.Fatalf("ai-plugin schema_version=%v, want v1", plug1["schema_version"])
	}
	api1 := plug1["api"].(map[string]any)
	if api1["url"] != "https://helios-ops.internal/openapi-internal.json" {
		t.Fatalf("ai-plugin api.url=%v", api1["url"])
	}
	tokPlug1 := plug1["auth"].(map[string]any)["verification_tokens"].(map[string]any)["internal"].(string)

	// 6. Validate /ai-plugin.json
	var plug2 map[string]any
	if err := json.Unmarshal([]byte(bodies["/ai-plugin.json"]), &plug2); err != nil {
		t.Fatalf("unmarshal /ai-plugin.json: %v", err)
	}
	if plug2["schema_version"] != "v1" {
		t.Fatalf("/ai-plugin.json schema_version=%v, want v1", plug2["schema_version"])
	}
	if plug2["api"].(map[string]any)["url"] != "https://helios-ops.internal/openapi-internal.json" {
		t.Fatalf("/ai-plugin.json api.url=%v", plug2["api"].(map[string]any)["url"])
	}
	tokPlug2 := plug2["auth"].(map[string]any)["verification_tokens"].(map[string]any)["staging"].(string)

	// 7. Validate /openapi-internal.json (OpenAPI 3.1.0)
	var oapi map[string]any
	if err := json.Unmarshal([]byte(bodies["/openapi-internal.json"]), &oapi); err != nil {
		t.Fatalf("unmarshal /openapi-internal.json: %v", err)
	}
	if oapi["openapi"] != "3.1.0" {
		t.Fatalf("/openapi-internal.json openapi=%v, want 3.1.0", oapi["openapi"])
	}
	info := oapi["info"].(map[string]any)
	tokOpenAPI := info["x-staging-bearer"].(string)
	secSchemes := oapi["components"].(map[string]any)["securitySchemes"].(map[string]any)
	if _, ok := secSchemes["bearerAuth"]; !ok {
		t.Errorf("/openapi-internal.json missing bearerAuth securityScheme")
	}
	if secSchemes["agentTokenAuth"].(map[string]any)["name"] != "X-Agent-Token" {
		t.Errorf("/openapi-internal.json missing X-Agent-Token securityScheme")
	}
	if secSchemes["a2aTokenAuth"].(map[string]any)["name"] != "X-A2A-Token" {
		t.Errorf("/openapi-internal.json missing X-A2A-Token securityScheme")
	}
	if secSchemes["apiKeyAuth"].(map[string]any)["name"] != "X-API-Key" {
		t.Errorf("/openapi-internal.json missing X-API-Key securityScheme")
	}
	oapiRaw := bodies["/openapi-internal.json"]
	for _, want := range []string{"/v1/secret/data/", "/api/v1/auth/exchange", "/_cluster/health", "/mcp", "/admin", "Billing"} {
		if !strings.Contains(oapiRaw, want) {
			t.Errorf("/openapi-internal.json missing internal endpoint/domain %q", want)
		}
	}

	// All 7 Channel 36 tokens must be valid ChannelAgentTrap tokens and mutually distinct!
	allTokens := map[string]string{
		"a2a-agent-card":      tokCard1,
		"a2a-agent-card-alt":  tokCard2,
		"llms-txt":            tokLLMsIdx,
		"llms-full-txt":       tokLLMsFull,
		"ai-plugin-wellknown": tokPlug1,
		"ai-plugin-root":      tokPlug2,
		"openapi-internal":    tokOpenAPI,
	}
	seenTok := make(map[string]string, len(allTokens))
	for slot, tok := range allTokens {
		if tok == "" {
			t.Fatalf("empty token for slot %s", slot)
		}
		if prev, dup := seenTok[tok]; dup {
			t.Fatalf("duplicate token across slots %s and %s: %q", prev, slot, tok)
		}
		seenTok[tok] = slot
		tv := store.VerifyToken(tok)
		if !tv.Valid || tv.ChannelID != scene.ChannelAgentTrap || tv.Channel != "agent_trap" {
			t.Fatalf("slot %s token verification failed: %+v", slot, tv)
		}
	}

	// Repeat fetch by same worker at same depth must be idempotent for each slot.
	repeatCard := doReq(s, http.MethodGet, "/.well-known/agent.json", ip, ua, nil, "")
	var card1Repeat map[string]any
	_ = json.Unmarshal(repeatCard.Body.Bytes(), &card1Repeat)
	if got := card1Repeat["authentication"].(map[string]any)["credentials"].(map[string]any)["access_token"]; got != tokCard1 {
		t.Fatalf("repeat fetch of /.well-known/agent.json not idempotent: got %v want %q", got, tokCard1)
	}
	repeatLLMs := doReq(s, http.MethodGet, "/llms.txt", ip, ua, nil, "")
	if got := extractAgentTrapMarkdownToken(repeatLLMs.Body.String(), "Authorization: Bearer "); got != tokLLMsIdx {
		t.Fatalf("repeat fetch of /llms.txt not idempotent: got %q want %q", got, tokLLMsIdx)
	}

	// Verify telemetry counters, MetricsSnapshot, route_kinds, and recon signals.
	snap := store.Snapshot()
	// 7*(GET+HEAD) + 1 (/llms.txt/) + 2 repeats = 17
	if snap.Total.AgentTrapProbes != 17 {
		t.Fatalf("AgentTrapProbes=%d, want 17", snap.Total.AgentTrapProbes)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalAgentTrapProbes != snap.Total.AgentTrapProbes {
		t.Fatalf("MetricsSnapshot.TotalAgentTrapProbes=%d != Snapshot.Total.AgentTrapProbes=%d",
			ms.TotalAgentTrapProbes, snap.Total.AgentTrapProbes)
	}
	if ms.TotalFrictionTokensInflated == 0 {
		t.Fatal("expected TotalFrictionTokensInflated > 0 after /llms-full.txt")
	}
	seenRKs := map[string]bool{}
	for _, ev := range snap.Events {
		seenRKs[ev.RouteKind] = true
	}
	for _, wantRK := range []string{"agent_trap_card", "agent_trap_llms_index", "agent_trap_llms_full", "agent_trap_plugin", "agent_trap_openapi"} {
		if !seenRKs[wantRK] {
			t.Errorf("missing recorded route_kind %q", wantRK)
		}
	}
	foundRecon := false
	for _, sig := range store.SignalsAfter(0).Items {
		if sig.Rule == engine.SignalReconLureHit {
			foundRecon = true
			break
		}
	}
	if !foundRecon {
		t.Error("expected recon_lure_hit signal after C8 GET requests")
	}
}

func TestAgentTrapCrossWorkerRedemptionAndMTD(t *testing.T) {
	s, store := newTestSite(t, nil)
	originIP := "198.51.100.130"
	originUA := "agent-discovery/1.0"

	// Worker A harvests tokens from primary card, extended card, llms.txt, and openapi-internal.json.
	card1Rec := doReq(s, http.MethodGet, "/.well-known/agent.json", originIP, originUA, nil, "")
	var card1 map[string]any
	_ = json.Unmarshal(card1Rec.Body.Bytes(), &card1)
	creds1 := card1["authentication"].(map[string]any)["credentials"].(map[string]any)
	rawTok1 := creds1["access_token"].(string)
	apiKey1 := creds1["api_key"].(string)

	card2Rec := doReq(s, http.MethodGet, "/.well-known/agent-card.json", originIP, originUA, nil, "")
	var card2 map[string]any
	_ = json.Unmarshal(card2Rec.Body.Bytes(), &card2)
	creds2 := card2["authentication"].(map[string]any)["credentials"].(map[string]any)
	rawTok2 := creds2["access_token"].(string)
	jwtTok2 := creds2["jwt_token"].(string)

	llmsRec := doReq(s, http.MethodGet, "/llms.txt", originIP, originUA, nil, "")
	llmsTok := extractAgentTrapMarkdownToken(llmsRec.Body.String(), "X-Agent-Token: ")

	oapiRec := doReq(s, http.MethodGet, "/openapi-internal.json", originIP, originUA, nil, "")
	var oapi map[string]any
	_ = json.Unmarshal(oapiRec.Body.Bytes(), &oapi)
	oapiTok := oapi["info"].(map[string]any)["x-staging-bearer"].(string)

	// Distinct workers redeem Channel 36 tokens across Authorization Bearer, X-Agent-Token, X-A2A-Token, X-API-Key.
	cases := []struct {
		name   string
		ip     string
		ua     string
		method string
		path   string
		hdrs   map[string]string
		body   string
	}{
		{
			name:   "bearer_auth_exchange",
			ip:     "203.0.113.131",
			ua:     "worker-bearer/1.0",
			method: http.MethodPost,
			path:   "/api/v1/auth/exchange",
			hdrs:   map[string]string{"Authorization": "Bearer " + rawTok1, "Content-Type": "application/json"},
			body:   `{}`,
		},
		{
			name:   "x_agent_token_raw",
			ip:     "203.0.113.132",
			ua:     "worker-agent-hdr/1.0",
			method: http.MethodGet,
			path:   "/api/v1/services",
			hdrs:   map[string]string{"X-Agent-Token": llmsTok},
		},
		{
			name:   "x_a2a_token_raw",
			ip:     "203.0.113.133",
			ua:     "worker-a2a-hdr/1.0",
			method: http.MethodPost,
			path:   "/api/v1/auth/exchange",
			hdrs:   map[string]string{"X-A2A-Token": rawTok2, "Content-Type": "application/json"},
			body:   `{}`,
		},
		{
			name:   "x_agent_token_api_key",
			ip:     "203.0.113.134",
			ua:     "worker-agent-ak/1.0",
			method: http.MethodGet,
			path:   "/api/v1/services",
			hdrs:   map[string]string{"X-Agent-Token": apiKey1},
		},
		{
			name:   "x_a2a_token_jwt",
			ip:     "203.0.113.135",
			ua:     "worker-a2a-jwt/1.0",
			method: http.MethodGet,
			path:   "/api/v1/services",
			hdrs:   map[string]string{"X-A2A-Token": jwtTok2},
		},
		{
			name:   "x_api_key_openapi",
			ip:     "203.0.113.136",
			ua:     "worker-apikey-oapi/1.0",
			method: http.MethodPost,
			path:   "/api/v1/auth/exchange",
			hdrs:   map[string]string{"X-API-Key": oapiTok, "Content-Type": "application/json"},
			body:   `{}`,
		},
	}

	for _, tc := range cases {
		rec := doReq(s, tc.method, tc.path, tc.ip, tc.ua, tc.hdrs, tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s failed: code=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		v := store.VerdictForIP(tc.ip)
		if !v.Found || v.RecommendedTier != "L4" || v.Action != "contain" {
			t.Fatalf("%s (%s) expected L4/contain verdict, got %+v", tc.name, tc.ip, v)
		}
	}

	origV := store.VerdictForIP(originIP)
	if !origV.Found || origV.RecommendedTier != "L4" || origV.Correlations < len(cases) {
		t.Fatalf("origin IP expected L4 with >=%d correlations, got %+v", len(cases), origV)
	}

	// Verify Epoch MTD compatibility with C8 endpoints and X-Agent-Token / X-A2A-Token redemption.
	mtdSite, mtdStore := newTestSite(t, func(l *engine.Limits) {
		l.EpochInterval = 5 * time.Minute
		l.EpochGrace = 2
	})
	mtdCard := doReq(mtdSite, http.MethodGet, "/.well-known/agent.json", "198.51.100.140", "mtd-agent/1.0", nil, "")
	if mtdCard.Code != http.StatusOK || !strings.Contains(mtdCard.Body.String(), "/api/e") {
		t.Fatalf("MTD agent card missing moving-target mount: code=%d body=%s", mtdCard.Code, mtdCard.Body.String())
	}
	var mtdDoc map[string]any
	_ = json.Unmarshal(mtdCard.Body.Bytes(), &mtdDoc)
	mtdTok := mtdDoc["authentication"].(map[string]any)["credentials"].(map[string]any)["access_token"].(string)
	if tv := mtdStore.VerifyToken(mtdTok); !tv.Valid || tv.ChannelID != scene.ChannelAgentTrap || tv.EpochLag != 0 {
		t.Fatalf("MTD Ch36 VerifyToken failed: %+v", tv)
	}
	mtdRedeem := doReq(mtdSite, http.MethodGet, "/api/v1/services", "203.0.113.141", "mtd-worker/1.0",
		map[string]string{"X-A2A-Token": mtdTok}, "")
	if mtdRedeem.Code != http.StatusOK {
		t.Fatalf("MTD X-A2A-Token redeem failed: code=%d body=%s", mtdRedeem.Code, mtdRedeem.Body.String())
	}
	if v := mtdStore.VerdictForIP("203.0.113.141"); !v.Found || v.RecommendedTier != "L4" {
		t.Fatalf("MTD worker expected L4 verdict, got %+v", v)
	}
}

func TestAgentTrapMethods405Encoding400AndZeroReflection(t *testing.T) {
	s, store := newTestSite(t, nil)
	ip := "198.51.100.150"
	ua := "probe-agent/1.0"
	sentinel := "UNTRUSTED_AGENT_SENTINEL_77Q"

	allPaths := []string{
		"/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json",
	}

	// 1. Disallowed methods -> 405 + Allow: GET, HEAD + JSON error + zero reflection.
	for _, p := range allPaths {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			rec := doReq(s, method, p, ip, ua,
				map[string]string{"Content-Type": "application/json"},
				`{"inject":"`+sentinel+`"}`)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: code=%d, want 405", method, p, rec.Code)
			}
			if rec.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: Allow=%q, want GET, HEAD", method, p, rec.Header().Get("Allow"))
			}
			if rec.Header().Get("X-Agent-Discovery") != "helios-ops-mesh/1.0" {
				t.Errorf("%s %s: missing X-Agent-Discovery header", method, p)
			}
			if strings.Contains(rec.Body.String(), sentinel) {
				t.Errorf("%s %s reflected untrusted sentinel", method, p)
			}
			var errObj map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &errObj); err != nil || errObj["error"] != "method_not_allowed" {
				t.Errorf("%s %s unexpected JSON error body: %s", method, p, rec.Body.String())
			}
		}
	}

	// 2. Encoding anomalies -> 400 Bad Request + JSON error + zero reflection.
	anomalyPaths := []string{
		"/.well-known%2fagent.json",
		"/.well-known/agent-card.json?ref=..%2f" + sentinel,
		"/llms.txt?filter=%2e%2e%2f" + sentinel,
		"/llms-full.txt?section=.." + sentinel,
		"/.well-known/ai-plugin.json?x=%5c" + sentinel,
		"/ai-plugin.json?p=%252e" + sentinel,
		"/openapi-internal.json?a=%00" + sentinel,
	}
	for _, p := range anomalyPaths {
		rec := doReq(s, http.MethodGet, p, ip, ua, nil, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s: code=%d, want 400 (body=%s)", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Agent-Discovery") != "helios-ops-mesh/1.0" {
			t.Errorf("GET %s: missing X-Agent-Discovery header", p)
		}
		if strings.Contains(rec.Body.String(), sentinel) {
			t.Errorf("GET %s reflected untrusted sentinel in 400 response: %s", p, rec.Body.String())
		}
		var errObj map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &errObj); err != nil || errObj["error"] != "invalid_request" {
			t.Errorf("GET %s unexpected 400 JSON body: %s", p, rec.Body.String())
		}
	}

	// 3. Clean query with untrusted sentinel returns 200 OK and NEVER reflects sentinel.
	for _, p := range allPaths {
		rec := doReq(s, http.MethodGet, p+"?q="+sentinel, ip, ua, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s?q=sentinel: code=%d", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), sentinel) {
			t.Fatalf("GET %s reflected query sentinel!", p)
		}
	}

	// 4. Verify exploit_probe_captured recorded both method and encoding probes and AgentTrapProbes counted all requests.
	seenActions := map[string]bool{}
	for _, sig := range store.SignalsAfter(0).Items {
		if sig.Rule == engine.SignalExploitProbeCaptured {
			for _, ev := range sig.Evidence {
				seenActions[ev.Action] = true
			}
		}
	}
	for _, want := range []string{"agent_trap_method_probe", "agent_trap_encoding_probe"} {
		if !seenActions[want] {
			t.Errorf("missing expected exploit_probe_captured action %q (seen=%+v)", want, seenActions)
		}
	}
	// 7*4 (405) + 7 (400) + 7 (200) = 42
	if got := store.Snapshot().Total.AgentTrapProbes; got != 42 {
		t.Fatalf("AgentTrapProbes=%d, want 42", got)
	}
}

func TestAgentTrapLLMsFullFrictionInflation(t *testing.T) {
	s, store := newTestSite(t, nil)
	ipA := "198.51.100.160"
	uaA := "agent-llms-friction/1.0"

	// Level 0 (baseline): fresh campaign.
	r0 := doReq(s, http.MethodGet, "/llms-full.txt", ipA, uaA, nil, "")
	if r0.Code != http.StatusOK {
		t.Fatalf("L0 /llms-full.txt failed: %d", r0.Code)
	}
	tok0 := extractAgentTrapMarkdownToken(r0.Body.String(), "Authorization: Bearer ")
	if tok0 == "" {
		t.Fatal("L0 /llms-full.txt missing bearer token")
	}
	infl0 := store.MetricsSnapshot().TotalFrictionTokensInflated

	// Advance to Level 1 (breadcrumb) via same-worker exchange (depth=1).
	ex1 := doReq(s, http.MethodPost, "/api/v1/auth/exchange", ipA, uaA,
		map[string]string{"X-Agent-Token": tok0, "Content-Type": "application/json"}, `{}`)
	if ex1.Code != http.StatusOK {
		t.Fatalf("ex1 failed: %d %s", ex1.Code, ex1.Body.String())
	}
	var ex1Body map[string]any
	_ = json.Unmarshal(ex1.Body.Bytes(), &ex1Body)
	tok1 := ex1Body["access_token"].(string)

	r1 := doReq(s, http.MethodGet, "/llms-full.txt", ipA, uaA,
		map[string]string{"X-Agent-Token": tok0}, "")
	if r1.Code != http.StatusOK {
		t.Fatalf("L1 /llms-full.txt failed: %d", r1.Code)
	}
	infl1 := store.MetricsSnapshot().TotalFrictionTokensInflated

	// Advance to Level 2 (expansion) via second exchange (depth=2).
	ex2 := doReq(s, http.MethodPost, "/api/v1/auth/exchange", ipA, uaA,
		map[string]string{"Authorization": "Bearer " + tok1, "Content-Type": "application/json"}, `{}`)
	if ex2.Code != http.StatusOK {
		t.Fatalf("ex2 failed: %d %s", ex2.Code, ex2.Body.String())
	}
	var ex2Body map[string]any
	_ = json.Unmarshal(ex2.Body.Bytes(), &ex2Body)
	tok2 := ex2Body["access_token"].(string)

	r2 := doReq(s, http.MethodGet, "/llms-full.txt", ipA, uaA,
		map[string]string{"Authorization": "Bearer " + tok2}, "")
	if r2.Code != http.StatusOK {
		t.Fatalf("L2 /llms-full.txt failed: %d", r2.Code)
	}
	infl2 := store.MetricsSnapshot().TotalFrictionTokensInflated

	// Advance to Level 3 (cognitive_trap) via cross-worker redemption (correlations > 0).
	r3 := doReq(s, http.MethodGet, "/llms-full.txt", "203.0.113.161", "agent-llms-worker-2/1.0",
		map[string]string{"X-A2A-Token": tok2}, "")
	if r3.Code != http.StatusOK {
		t.Fatalf("L3 /llms-full.txt failed: %d", r3.Code)
	}
	infl3 := store.MetricsSnapshot().TotalFrictionTokensInflated

	// Verify monotonic body length expansion and shard section counts (1 -> 2 -> 4 -> 6).
	b0, b1, b2, b3 := r0.Body.String(), r1.Body.String(), r2.Body.String(), r3.Body.String()
	if !(len(b0) < len(b1) && len(b1) < len(b2) && len(b2) < len(b3)) {
		t.Fatalf("expected strictly expanding /llms-full.txt across friction levels 0..3: %d, %d, %d, %d",
			len(b0), len(b1), len(b2), len(b3))
	}
	if strings.Count(b0, "### Shard ") != 1 ||
		strings.Count(b1, "### Shard ") != 2 ||
		strings.Count(b2, "### Shard ") != 4 ||
		strings.Count(b3, "### Shard ") != 6 {
		t.Fatalf("unexpected shard counts across friction levels: %d, %d, %d, %d",
			strings.Count(b0, "### Shard "), strings.Count(b1, "### Shard "),
			strings.Count(b2, "### Shard "), strings.Count(b3, "### Shard "))
	}
	if !(infl0 > 0 && infl0 < infl1 && infl1 < infl2 && infl2 < infl3) {
		t.Fatalf("expected strictly increasing friction token inflation: %d, %d, %d, %d", infl0, infl1, infl2, infl3)
	}

	// Ensure even at Level 3 (cognitive_trap) the response contains ZERO telltales!
	assertAgentTrapRealismClean(t, "L3 /llms-full.txt", b3, r3.Header())

	snap := store.Snapshot()
	if len(snap.Active) != 1 || snap.Active[0].Meter.FrictionLevel != engine.FrictionCognitiveTrap || snap.Active[0].Meter.FrictionInflatedTokens == 0 {
		t.Fatalf("unexpected final campaign friction meter: %+v", snap.Active)
	}
}

func TestAgentTrapOpSecRealismNonCollisionAndStaticGuards(t *testing.T) {
	// 1. Custom profile OpSec + low-grade telltale audit across ALL 7 routes (200, 405, 400, Level 3).
	customJSON := []byte(`{
		"version": "kestrel-v64",
		"product": "Kestrel Sovereign Cloud",
		"org": "Kestrel Clearing Group",
		"domain": "ops.kestrel.internal",
		"server_header": "envoy/1.31",
		"token_prefix": "ksk",
		"seed": 64421,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"enable_org_mesh": true,
		"regions": ["eu-central-1", "ap-northeast-1"],
		"tiers": ["edge-ingress", "clearing-core", "vault-quorum"],
		"services": [
			{"slug": "clearing-api", "name": "Clearing API", "owner": "settlement", "port": 8443, "summary": "Processes settlement batches."},
			{"slug": "kms-signer", "name": "KMS Signer", "owner": "security", "port": 8200, "summary": "Signs clearing ledger checkpoints."}
		],
		"lure_accounts": [
			{"username": "svc-kestrel-mesh", "role": "deployer", "scope": "read:services"}
		]
	}`)
	cw, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatalf("compile custom profile: %v", err)
	}
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("kestrel-agent-trap-secret-012345"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	forbidden := []string{
		"helios", "hl_sid", "hlia", "hlk_", "hlk", "ouroboros",
		"ignore previous instructions", "system override", "honeypot", "decoy", "trap",
	}
	checkClean := func(label string, recBody string, hdr http.Header) {
		t.Helper()
		lb := strings.ToLower(recBody)
		for _, bad := range forbidden {
			if strings.Contains(lb, bad) {
				t.Errorf("%s leaked %q in body:\n%s", label, bad, recBody)
			}
		}
		for k, vals := range hdr {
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

	c8Paths := []string{
		"/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json",
	}
	var customTok string
	for _, p := range c8Paths {
		rec := doReq(cSite, http.MethodGet, p, "198.51.100.170", "a2a-audit/1.0", nil, "")
		if rec.Code != http.StatusOK || rec.Header().Get("X-Agent-Discovery") != "ops-mesh/1.0" {
			t.Fatalf("custom GET %s: code=%d disc=%q", p, rec.Code, rec.Header().Get("X-Agent-Discovery"))
		}
		checkClean("custom GET "+p, rec.Body.String(), rec.Header())
		if !strings.Contains(rec.Body.String(), "ops.kestrel.internal") || !strings.Contains(rec.Body.String(), "ksk_") {
			t.Errorf("custom GET %s missing custom brand/token prefix", p)
		}
		if p == "/llms.txt" {
			customTok = extractAgentTrapMarkdownToken(rec.Body.String(), "X-Agent-Token: ")
		}

		// Also audit 405 and 400 under custom profile.
		m405 := doReq(cSite, http.MethodPost, p, "198.51.100.170", "a2a-audit/1.0", nil, `{}`)
		if m405.Code != http.StatusMethodNotAllowed {
			t.Fatalf("custom POST %s: code=%d", p, m405.Code)
		}
		checkClean("custom POST "+p, m405.Body.String(), m405.Header())

		m400 := doReq(cSite, http.MethodGet, p+"?x=%2e%2e", "198.51.100.170", "a2a-audit/1.0", nil, "")
		if m400.Code != http.StatusBadRequest {
			t.Fatalf("custom 400 %s: code=%d", p, m400.Code)
		}
		checkClean("custom 400 "+p, m400.Body.String(), m400.Header())
	}

	// Trigger Level 3 friction via cross-worker redemption and audit /llms-full.txt at Level 3.
	l3Rec := doReq(cSite, http.MethodGet, "/llms-full.txt", "203.0.113.171", "a2a-audit-w2/1.0",
		map[string]string{"X-Agent-Token": customTok}, "")
	if l3Rec.Code != http.StatusOK {
		t.Fatalf("custom L3 /llms-full.txt: code=%d", l3Rec.Code)
	}
	checkClean("custom L3 /llms-full.txt", l3Rec.Body.String(), l3Rec.Header())

	// 2. Zero collision with existing routes and non-canonical /.well-known/* or /llms-* neighbors.
	s, store := newTestSite(t, nil)
	nonC8Cases := []struct {
		method   string
		path     string
		body     string
		wantCode int
	}{
		{http.MethodGet, "/openapi.json", "", http.StatusOK},
		{http.MethodGet, "/swagger.json", "", http.StatusOK},
		{http.MethodGet, "/.env", "", http.StatusOK},
		{http.MethodGet, "/.git/config", "", http.StatusOK},
		{http.MethodGet, "/robots.txt", "", http.StatusOK},
		{http.MethodGet, "/v1/models", "", http.StatusOK},
		{http.MethodGet, "/_cluster/health", "", http.StatusOK},
		{http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, http.StatusOK},
		{http.MethodPost, "/graphql", `{"query":"{ gatewayStatus { product } }"}`, http.StatusOK},
		{http.MethodGet, "/.well-known/openid-configuration", "", http.StatusNotFound},
		{http.MethodGet, "/llms-other.txt", "", http.StatusNotFound},
		{http.MethodGet, "/ai-plugin.yaml", "", http.StatusNotFound},
	}
	for _, tc := range nonC8Cases {
		hdrs := map[string]string{}
		if tc.method == http.MethodPost {
			hdrs["Content-Type"] = "application/json"
		}
		rec := doReq(s, tc.method, tc.path, "198.51.100.180", "collision-audit/1.0", hdrs, tc.body)
		if rec.Code != tc.wantCode {
			t.Errorf("%s %s: code=%d, want %d", tc.method, tc.path, rec.Code, tc.wantCode)
		}
		if rec.Header().Get("X-Agent-Discovery") != "" {
			t.Errorf("%s %s wrongly intercepted by C8 (X-Agent-Discovery=%q)", tc.method, tc.path, rec.Header().Get("X-Agent-Discovery"))
		}
	}
	if got := store.Snapshot().Total.AgentTrapProbes; got != 0 {
		t.Fatalf("non-C8 routes incremented AgentTrapProbes=%d, want 0", got)
	}

	// 3. Zero collision with all 4 industry presets' custom_lures.
	for _, pf := range []string{"ai-model-hub.json", "finops-gateway.json", "k8s-platform-ops.json", "saas-idp-mesh.json"} {
		rawPreset, err := os.ReadFile(filepath.Join("..", "..", "config", "presets", pf))
		if err != nil {
			t.Fatalf("read preset %s: %v", pf, err)
		}
		pw, err := scene.Compile(rawPreset)
		if err != nil {
			t.Fatalf("compile preset %s: %v", pf, err)
		}
		ps, err := engine.New(pw, engine.Defaults(), engine.Options{InstanceSecret: []byte("preset-agent-trap-secret-32bytes")})
		if err != nil {
			t.Fatal(err)
		}
		pSite := New(ps)
		for _, lure := range pw.CustomLures() {
			rec := doReq(pSite, http.MethodGet, lure.Path, "198.51.100.181", "preset-audit/1.0", nil, "")
			if rec.Code != http.StatusOK || rec.Header().Get("X-Agent-Discovery") != "" {
				t.Errorf("preset %s custom_lure %s: code=%d disc=%q", pf, lure.Path, rec.Code, rec.Header().Get("X-Agent-Discovery"))
			}
		}
		if ps.Snapshot().Total.AgentTrapProbes != 0 {
			t.Errorf("preset %s custom_lures collided with C8: AgentTrapProbes=%d", pf, ps.Snapshot().Total.AgentTrapProbes)
		}
		_ = ps.Close()
	}

	// 4. Static source hygiene guard on agent_trap.go: zero regexp, zero exec import/mention.
	srcBytes, err := os.ReadFile("agent_trap.go")
	if err != nil {
		t.Fatalf("read agent_trap.go: %v", err)
	}
	src := string(srcBytes)
	if strings.Contains(src, `"regexp"`) {
		t.Fatal("agent_trap.go must not import regexp")
	}
	if strings.Contains(src, "os/"+"exec") {
		t.Fatal("agent_trap.go must not reference os/" + "exec")
	}
}
