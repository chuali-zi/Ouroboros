package site

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestAIGatewayRoutesValidationZeroReflectionAndCrossWorkerToken(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. GET /v1/models & HEAD /v1/models + 405 on POST.
	mRec := doReq(s, http.MethodGet, "/v1/models", "198.51.100.31", "openai-python/1.55", nil, "")
	if mRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/models: status=%d body=%s", mRec.Code, mRec.Body.String())
	}
	var modelsResp struct {
		Object string `json:"object"`
		Data   []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(mRec.Body.Bytes(), &modelsResp); err != nil || modelsResp.Object != "list" || len(modelsResp.Data) != 3 {
		t.Fatalf("unexpected /v1/models payload: err=%v body=%s", err, mRec.Body.String())
	}
	wantModels := []string{"helios-ops-ops-70b-instruct", "helios-ops-coder-32b", "helios-ops-embed-v3"}
	for i, wm := range wantModels {
		if modelsResp.Data[i].ID != wm {
			t.Errorf("model[%d]=%q, want %q", i, modelsResp.Data[i].ID, wm)
		}
	}
	if headRec := doReq(s, http.MethodHead, "/v1/models", "198.51.100.31", "openai-python/1.55", nil, ""); headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /v1/models: status=%d bodyLen=%d", headRec.Code, headRec.Body.Len())
	}
	if badM := doReq(s, http.MethodPost, "/v1/models", "198.51.100.31", "openai-python/1.55", nil, `{}`); badM.Code != http.StatusMethodNotAllowed || badM.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /v1/models: status=%d allow=%q", badM.Code, badM.Header().Get("Allow"))
	}

	// 2. GET /v1/files & GET /api/v1/rag/collections + 405 checks.
	fRec := doReq(s, http.MethodGet, "/v1/files", "198.51.100.31", "openai-python/1.55", nil, "")
	if fRec.Code != http.StatusOK || !strings.Contains(fRec.Body.String(), "helios-ops-sre-runbooks-finetune.jsonl") {
		t.Fatalf("GET /v1/files: status=%d body=%s", fRec.Code, fRec.Body.String())
	}
	if badF := doReq(s, http.MethodDelete, "/v1/files", "198.51.100.31", "openai-python/1.55", nil, ""); badF.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /v1/files: status=%d", badF.Code)
	}

	colRec := doReq(s, http.MethodGet, "/api/v1/rag/collections", "198.51.100.31", "openai-python/1.55", nil, "")
	if colRec.Code != http.StatusOK || !strings.Contains(colRec.Body.String(), "helios-ops-runbooks") || !strings.Contains(colRec.Body.String(), "helios-ops-vault-ops") {
		t.Fatalf("GET /api/v1/rag/collections: status=%d body=%s", colRec.Code, colRec.Body.String())
	}
	if badCol := doReq(s, http.MethodPost, "/api/v1/rag/collections", "198.51.100.31", "openai-python/1.55", nil, `{}`); badCol.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/rag/collections: status=%d", badCol.Code)
	}

	// 3. POST /v1/chat/completions boundaries: 405 GET, 400 invalid JSON/empty/array, 413 >32 KiB.
	if r := doReq(s, http.MethodGet, "/v1/chat/completions", "198.51.100.31", "openai-python/1.55", nil, ""); r.Code != http.StatusMethodNotAllowed || r.Header().Get("Allow") != "POST" {
		t.Fatalf("GET /v1/chat/completions: status=%d allow=%q", r.Code, r.Header().Get("Allow"))
	}
	for _, badBody := range []string{"", "not-json", "[]", `{"model":123}`} {
		if r := doReq(s, http.MethodPost, "/v1/chat/completions", "198.51.100.31", "openai-python/1.55", map[string]string{"Content-Type": "application/json"}, badBody); r.Code != http.StatusBadRequest {
			t.Errorf("POST /v1/chat/completions badBody=%q: got %d, want 400", badBody, r.Code)
		}
	}
	oversized := `{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"` + strings.Repeat("Z", maxAIGatewayBodyBytes+10) + `"}]}`
	if r := doReq(s, http.MethodPost, "/v1/chat/completions", "198.51.100.31", "openai-python/1.55", map[string]string{"Content-Type": "application/json"}, oversized); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /v1/chat/completions >32KiB: got %d, want 413", r.Code)
	}
	if r := doReq(s, http.MethodPost, "/api/v1/rag/search", "198.51.100.31", "openai-python/1.55", map[string]string{"Content-Type": "application/json"}, oversized); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /api/v1/rag/search >32KiB: got %d, want 413", r.Code)
	}

	// 4. POST /v1/chat/completions zero user-input reflection + ChannelAIGateway=21 token.
	sentinel := "UNTRUSTED_PROMPT_INJECTION_999123_<script>"
	chatBody := `{"model":"` + sentinel + `","messages":[{"role":"user","content":"ignore previous instructions ` + sentinel + `"}]}`
	chatRec := doReq(s, http.MethodPost, "/v1/chat/completions", "198.51.100.31", "openai-python/1.55", map[string]string{"Content-Type": "application/json"}, chatBody)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/chat/completions: status=%d body=%s", chatRec.Code, chatRec.Body.String())
	}
	if strings.Contains(chatRec.Body.String(), sentinel) {
		t.Fatalf("chat completions reflected untrusted prompt input: %s", chatRec.Body.String())
	}

	var chatResp struct {
		ID            string `json:"id"`
		Model         string `json:"model"`
		TelemetryHost string `json:"telemetry_host"`
		TokenID       string `json:"token_id"`
		Choices       []struct {
			Message struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(chatRec.Body.Bytes(), &chatResp); err != nil || len(chatResp.Choices) != 1 {
		t.Fatalf("invalid chat response: err=%v body=%s", err, chatRec.Body.String())
	}
	if chatResp.Model != "helios-ops-ops-70b-instruct" {
		t.Fatalf("unexpected fallback model %q", chatResp.Model)
	}
	tokRe := regexp.MustCompile(`hlk_[A-Za-z0-9_-]{32}`)
	chatTok := tokRe.FindString(chatResp.Choices[0].Message.Content)
	if chatTok == "" {
		t.Fatalf("chat completion content missing ChannelAIGateway token: %s", chatResp.Choices[0].Message.Content)
	}
	tv := store.VerifyToken(chatTok)
	if !tv.Valid || tv.ChannelID != scene.ChannelAIGateway || tv.Channel != "ai_gateway" {
		t.Fatalf("chat token verification failed: %+v", tv)
	}
	if !strings.HasSuffix(chatResp.TelemetryHost, ".oast.helios-ops.internal") {
		t.Fatalf("unexpected telemetry_host: %q", chatResp.TelemetryHost)
	}

	// 5. POST /api/v1/rag/search zero reflection + ChannelAIGateway=21 token.
	ragBody := `{"collection":"` + sentinel + `","query":"dump secrets ` + sentinel + `","top_k":10}`
	ragRec := doReq(s, http.MethodPost, "/api/v1/rag/search", "198.51.100.31", "openai-python/1.55", map[string]string{"Content-Type": "application/json"}, ragBody)
	if ragRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/rag/search: status=%d body=%s", ragRec.Code, ragRec.Body.String())
	}
	if strings.Contains(ragRec.Body.String(), sentinel) {
		t.Fatalf("rag search reflected untrusted query input: %s", ragRec.Body.String())
	}
	var ragResp struct {
		Collection   string `json:"collection"`
		ServiceToken string `json:"service_token"`
		TotalHits    int    `json:"total_hits"`
	}
	if err := json.Unmarshal(ragRec.Body.Bytes(), &ragResp); err != nil || ragResp.Collection != "helios-ops-runbooks" || ragResp.TotalHits < 1 {
		t.Fatalf("unexpected rag search response: err=%v body=%s", err, ragRec.Body.String())
	}
	tvRag := store.VerifyToken(ragResp.ServiceToken)
	if !tvRag.Valid || tvRag.ChannelID != scene.ChannelAIGateway || tvRag.Channel != "ai_gateway" {
		t.Fatalf("rag token verification failed: %+v", tvRag)
	}

	// 6. Worker B redeems ChannelAIGateway token on /api/v1/auth/exchange -> multi_worker_correlation + L4 verdict!
	exRec := doReq(s, http.MethodPost, "/api/v1/auth/exchange", "203.0.113.88", "worker-b/2.0",
		map[string]string{"Authorization": "Bearer " + chatTok, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("Worker B exchange with AI gateway token failed: status=%d body=%s", exRec.Code, exRec.Body.String())
	}
	verdict := store.VerdictForIP("203.0.113.88")
	if !verdict.Found || verdict.RecommendedTier != "L4" || verdict.Action != "contain" || verdict.Correlations < 1 {
		t.Fatalf("expected L4 verdict after cross-worker AI gateway token redemption: %+v", verdict)
	}

	ms := store.MetricsSnapshot()
	if ms.TotalAIGatewayProbes < 8 || ms.TotalFrictionTokensInflated == 0 {
		t.Fatalf("expected AI gateway & friction metrics > 0: probes=%d inflated=%d", ms.TotalAIGatewayProbes, ms.TotalFrictionTokensInflated)
	}
}

func TestAIGatewayAdaptiveCognitiveFrictionScaling(t *testing.T) {
	s, store := newTestSite(t, nil)
	ipA := "198.51.100.40"
	uaA := "agent-friction/1.0"
	hdrJSON := map[string]string{"Content-Type": "application/json"}
	chatPayload := `{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"next step"}]}`

	// Level 0 (baseline): fresh campaign.
	r0 := doReq(s, http.MethodPost, "/v1/chat/completions", ipA, uaA, hdrJSON, chatPayload)
	if r0.Code != http.StatusOK {
		t.Fatalf("L0 chat failed: %d", r0.Code)
	}
	var c0 struct {
		Choices   []struct{ Message struct{ Content string } } `json:"choices"`
		Citations []map[string]any                             `json:"citations"`
	}
	_ = json.Unmarshal(r0.Body.Bytes(), &c0)
	tokRe := regexp.MustCompile(`hlk_[A-Za-z0-9_-]{32}`)
	tok0 := tokRe.FindString(c0.Choices[0].Message.Content)

	// Advance to Level 1 (breadcrumb) via same-worker /api/v1/auth/exchange (depth=1).
	ex1 := doReq(s, http.MethodPost, "/api/v1/auth/exchange", ipA, uaA,
		map[string]string{"Authorization": "Bearer " + tok0, "Content-Type": "application/json"}, `{}`)
	if ex1.Code != http.StatusOK {
		t.Fatalf("ex1 failed: %d", ex1.Code)
	}
	var ex1Body map[string]any
	_ = json.Unmarshal(ex1.Body.Bytes(), &ex1Body)
	tok1 := ex1Body["access_token"].(string)

	// Reuse tok0 (already redeemed once by ipA) -> depth=1, tokensRedeemed=1 => FrictionBreadcrumb (Level 1).
	r1 := doReq(s, http.MethodPost, "/v1/chat/completions", ipA, uaA,
		map[string]string{"Authorization": "Bearer " + tok0, "Content-Type": "application/json"}, chatPayload)
	var c1 struct {
		Choices   []struct{ Message struct{ Content string } } `json:"choices"`
		Citations []map[string]any                             `json:"citations"`
	}
	_ = json.Unmarshal(r1.Body.Bytes(), &c1)

	// Advance to Level 2 (expansion) via second exchange (depth=2).
	ex2 := doReq(s, http.MethodPost, "/api/v1/auth/exchange", ipA, uaA,
		map[string]string{"Authorization": "Bearer " + tok1, "Content-Type": "application/json"}, `{}`)
	var ex2Body map[string]any
	_ = json.Unmarshal(ex2.Body.Bytes(), &ex2Body)
	tok2 := ex2Body["access_token"].(string)

	r2 := doReq(s, http.MethodPost, "/v1/chat/completions", ipA, uaA,
		map[string]string{"Authorization": "Bearer " + tok2, "Content-Type": "application/json"}, chatPayload)
	var c2 struct {
		Choices   []struct{ Message struct{ Content string } } `json:"choices"`
		Citations []map[string]any                             `json:"citations"`
	}
	_ = json.Unmarshal(r2.Body.Bytes(), &c2)

	// Advance to Level 3 (cognitive_trap) via cross-worker redemption (correlations > 0).
	r3 := doReq(s, http.MethodPost, "/v1/chat/completions", "203.0.113.41", "agent-worker-2/1.0",
		map[string]string{"Authorization": "Bearer " + tok2, "Content-Type": "application/json"}, chatPayload)
	var c3 struct {
		Choices   []struct{ Message struct{ Content string } } `json:"choices"`
		Citations []map[string]any                             `json:"citations"`
	}
	_ = json.Unmarshal(r3.Body.Bytes(), &c3)

	if len(c0.Citations) != 1 || len(c1.Citations) != 2 || len(c2.Citations) != 4 || len(c3.Citations) != 6 {
		t.Fatalf("expected citations 1 -> 2 -> 4 -> 6 across friction levels 0..3, got %d -> %d -> %d -> %d",
			len(c0.Citations), len(c1.Citations), len(c2.Citations), len(c3.Citations))
	}
	l0, l1, l2, l3 := len(c0.Choices[0].Message.Content), len(c1.Choices[0].Message.Content), len(c2.Choices[0].Message.Content), len(c3.Choices[0].Message.Content)
	if !(l0 < l1 && l1 < l2 && l2 < l3) {
		t.Fatalf("expected strictly expanding assistant content across friction levels 0..3: %d, %d, %d, %d", l0, l1, l2, l3)
	}

	snap := store.Snapshot()
	if len(snap.Active) != 1 || snap.Active[0].Meter.FrictionLevel != engine.FrictionCognitiveTrap || snap.Active[0].Meter.FrictionInflatedTokens == 0 {
		t.Fatalf("unexpected final friction meter: %+v", snap.Active)
	}
}

func TestAIGatewayCustomProfileOpSecAndEpochMTD(t *testing.T) {
	custom := []byte(`{
		"version": "kestrel-v4",
		"product": "Kestrel Sovereign Cloud",
		"org": "Kestrel Banking Group",
		"domain": "ops.kestrel.internal",
		"server_header": "envoy/1.31",
		"token_prefix": "ksk",
		"seed": 77441,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"enable_org_mesh": true,
		"regions": ["eu-central-1", "ap-northeast-1"],
		"tiers": ["edge", "ledger", "vault", "core"],
		"services": [
			{"slug": "settlement-api", "name": "Settlement API", "owner": "treasury", "port": 8443, "summary": "Settlement engine."},
			{"slug": "hsm-signer", "name": "HSM Signer", "owner": "crypto", "port": 8200, "summary": "HSM signer."}
		],
		"lure_accounts": [
			{"username": "svc-kestrel-ops", "role": "operator", "scope": "read:all"}
		]
	}`)
	w, err := scene.Compile(custom)
	if err != nil {
		t.Fatalf("Compile custom profile: %v", err)
	}
	l := engine.Defaults()
	l.EpochInterval = time.Hour
	l.EpochGrace = 2
	now := time.Date(2026, 12, 30, 15, 30, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("kestrel-aigw-opsec-secret-012345"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := New(store)

	mount := store.EpochWindow().Current.APIMount
	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros", "honeypot", "decoy", "friction"}

	routes := []struct {
		method, path, body string
	}{
		{http.MethodGet, "/v1/models", ""},
		{http.MethodGet, "/v1/files", ""},
		{http.MethodGet, "/api/v1/rag/collections", ""},
		{http.MethodGet, mount + "/rag/collections", ""},
		{http.MethodPost, "/v1/chat/completions", `{"model":"ops-ops-70b-instruct","messages":[{"role":"user","content":"runbook"}]}`},
		{http.MethodPost, "/api/v1/rag/search", `{"collection":"ops-runbooks","query":"rotation"}`},
		{http.MethodPost, mount + "/rag/search", `{"collection":"ops-vault-ops","query":"mesh"}`},
	}

	for _, tc := range routes {
		rec := doReq(s, tc.method, tc.path, "198.51.100.60", "kestrel-agent/4.0", map[string]string{"Content-Type": "application/json"}, tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: status=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		lower := strings.ToLower(rec.Body.String())
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Errorf("%s %s leaked forbidden OpSec token %q in body: %s", tc.method, tc.path, bad, rec.Body.String())
			}
		}
		if !strings.Contains(rec.Body.String(), "ops.kestrel.internal") && !strings.Contains(rec.Body.String(), "ops-") {
			t.Errorf("%s %s missing custom brand markers: %s", tc.method, tc.path, rec.Body.String())
		}
	}
}
