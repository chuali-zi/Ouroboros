package site

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestContainerAPIRoutesEscapePromotionAndCrossWorkerRedemption(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. GET/HEAD /_ping
	pingRec := doReq(s, http.MethodGet, "/_ping", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if pingRec.Code != http.StatusOK || pingRec.Body.String() != "OK" || pingRec.Header().Get("Api-Version") != "1.45" {
		t.Fatalf("GET /_ping: code=%d api=%q body=%q", pingRec.Code, pingRec.Header().Get("Api-Version"), pingRec.Body.String())
	}
	headPing := doReq(s, http.MethodHead, "/_ping", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if headPing.Code != http.StatusOK || headPing.Body.Len() != 0 {
		t.Fatalf("HEAD /_ping: code=%d len=%d", headPing.Code, headPing.Body.Len())
	}

	// 2. GET /version
	verRec := doReq(s, http.MethodGet, "/version", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if verRec.Code != http.StatusOK || verRec.Header().Get("Api-Version") != "1.45" {
		t.Fatalf("GET /version: code=%d api=%q body=%s", verRec.Code, verRec.Header().Get("Api-Version"), verRec.Body.String())
	}
	var verDoc map[string]any
	if err := json.Unmarshal(verRec.Body.Bytes(), &verDoc); err != nil {
		t.Fatalf("unmarshal /version: %v", err)
	}
	if verDoc["Version"] != "26.1.4" || verDoc["ApiVersion"] != "1.45" || verDoc["MinAPIVersion"] != "1.24" || verDoc["Os"] != "linux" || verDoc["Arch"] != "amd64" {
		t.Fatalf("unexpected /version payload: %+v", verDoc)
	}

	// 3. GET /containers/json -> 3 branded running containers with ChannelContainerAPI=25 HoneyToken in Env
	ctRec := doReq(s, http.MethodGet, "/containers/json", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if ctRec.Code != http.StatusOK || ctRec.Header().Get("Api-Version") != "1.45" {
		t.Fatalf("GET /containers/json: code=%d body=%s", ctRec.Code, ctRec.Body.String())
	}
	var containers []struct {
		ID    string   `json:"Id"`
		Names []string `json:"Names"`
		Image string   `json:"Image"`
		State string   `json:"State"`
		Env   []string `json:"Env"`
	}
	if err := json.Unmarshal(ctRec.Body.Bytes(), &containers); err != nil {
		t.Fatalf("unmarshal /containers/json: %v", err)
	}
	if len(containers) != 3 {
		t.Fatalf("expected 3 containers, got %d", len(containers))
	}
	var listToken string
	for i, c := range containers {
		if len(c.ID) != 64 || c.State != "running" || len(c.Names) == 0 || !strings.Contains(c.Image, "helios-ops.internal") {
			t.Fatalf("container[%d] unexpected: %+v", i, c)
		}
		for _, envLine := range c.Env {
			if k, v, ok := strings.Cut(envLine, "="); ok && strings.HasSuffix(k, "_BOOTSTRAP_TOKEN") {
				listToken = v
			}
		}
	}
	if listToken == "" {
		t.Fatalf("missing ChannelContainerAPI token in /containers/json Env: %s", ctRec.Body.String())
	}
	tvList := store.VerifyToken(listToken)
	if !tvList.Valid || tvList.ChannelID != scene.ChannelContainerAPI || tvList.Channel != "container_api" {
		t.Fatalf("VerifyToken(containers/json token) = %+v", tvList)
	}

	// 4. GET /images/json
	imgRec := doReq(s, http.MethodGet, "/images/json", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if imgRec.Code != http.StatusOK || imgRec.Header().Get("Api-Version") != "1.45" {
		t.Fatalf("GET /images/json: code=%d body=%s", imgRec.Code, imgRec.Body.String())
	}
	var images []struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
	}
	if err := json.Unmarshal(imgRec.Body.Bytes(), &images); err != nil || len(images) < 2 {
		t.Fatalf("unexpected /images/json: err=%v len=%d", err, len(images))
	}
	if !strings.HasPrefix(images[0].ID, "sha256:") || len(images[0].RepoTags) == 0 {
		t.Fatalf("unexpected image[0]: %+v", images[0])
	}

	// 5. GET /v2 AND GET /v2/ (normalizeRoutePath strips trailing slash!)
	for _, p := range []string{"/v2", "/v2/"} {
		v2Rec := doReq(s, http.MethodGet, p, "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
		if v2Rec.Code != http.StatusOK || v2Rec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
			t.Fatalf("GET %s: code=%d hdr=%q body=%s", p, v2Rec.Code, v2Rec.Header().Get("Docker-Distribution-Api-Version"), v2Rec.Body.String())
		}
		if strings.TrimSpace(v2Rec.Body.String()) != "{}" {
			t.Fatalf("GET %s body=%q, want {}", p, v2Rec.Body.String())
		}
	}

	// 6. GET /v2/_catalog
	catRec := doReq(s, http.MethodGet, "/v2/_catalog", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if catRec.Code != http.StatusOK || catRec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("GET /v2/_catalog: code=%d hdr=%q body=%s", catRec.Code, catRec.Header().Get("Docker-Distribution-Api-Version"), catRec.Body.String())
	}
	var catDoc struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal(catRec.Body.Bytes(), &catDoc); err != nil || len(catDoc.Repositories) < 2 {
		t.Fatalf("unexpected /v2/_catalog: err=%v doc=%+v", err, catDoc)
	}

	// 7. GET /v2/<repo>/tags/list — exact repo, arbitrary valid repo (zero reflection!), and invalid repos (400 NAME_INVALID, zero reflection!)
	exactTags := doReq(s, http.MethodGet, "/v2/"+catDoc.Repositories[0]+"/tags/list", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if exactTags.Code != http.StatusOK || exactTags.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("GET tags/list exact: code=%d body=%s", exactTags.Code, exactTags.Body.String())
	}
	var tagsDoc struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(exactTags.Body.Bytes(), &tagsDoc); err != nil || tagsDoc.Name != catDoc.Repositories[0] || len(tagsDoc.Tags) == 0 {
		t.Fatalf("unexpected tags/list doc: err=%v doc=%+v", err, tagsDoc)
	}

	// Arbitrary valid repo must map to canonical world repo without reflecting caller input!
	arbRepo := "attacker-probe-xyz/secret-img"
	arbTags := doReq(s, http.MethodGet, "/v2/"+arbRepo+"/tags/list", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if arbTags.Code != http.StatusOK {
		t.Fatalf("GET tags/list arbitrary valid repo: code=%d body=%s", arbTags.Code, arbTags.Body.String())
	}
	if strings.Contains(arbTags.Body.String(), "attacker-probe-xyz") || strings.Contains(arbTags.Body.String(), "secret-img") {
		t.Fatalf("tags/list reflected caller repo %q: %s", arbRepo, arbTags.Body.String())
	}

	for _, badRepo := range []string{"UPPER/case", "-leading", "_catalog", "a..b/img", "a/b/c/d/e", strings.Repeat("a", 129)} {
		badRec := doReq(s, http.MethodGet, "/v2/"+badRepo+"/tags/list", "198.51.100.41", "probe/1.0", nil, "")
		if badRec.Code != http.StatusBadRequest {
			t.Errorf("GET /v2/%s/tags/list: code=%d, want 400", badRepo, badRec.Code)
		}
		if !strings.Contains(badRec.Body.String(), "NAME_INVALID") {
			t.Errorf("GET /v2/%s/tags/list missing NAME_INVALID: %s", badRepo, badRec.Body.String())
		}
		if strings.Contains(badRec.Body.String(), badRepo) {
			t.Errorf("GET /v2/%s/tags/list reflected badRepo in body: %s", badRepo, badRec.Body.String())
		}
	}
	// Empty repo segment /v2/tags/list -> 400 NAME_INVALID
	emptyRepoRec := doReq(s, http.MethodGet, "/v2/tags/list", "198.51.100.41", "probe/1.0", nil, "")
	if emptyRepoRec.Code != http.StatusBadRequest || !strings.Contains(emptyRepoRec.Body.String(), "NAME_INVALID") {
		t.Fatalf("GET /v2/tags/list: code=%d body=%s", emptyRepoRec.Code, emptyRepoRec.Body.String())
	}

	// 8. POST /containers/create — 405, 400, 413, and 201 Created + L3 promotion + zero reflection + ChannelContainerAPI=25 token
	getCreate := doReq(s, http.MethodGet, "/containers/create", "198.51.100.40", "Docker-Client/26.1.4 (linux)", nil, "")
	if getCreate.Code != http.StatusMethodNotAllowed || getCreate.Header().Get("Allow") != "POST" {
		t.Fatalf("GET /containers/create: code=%d allow=%q", getCreate.Code, getCreate.Header().Get("Allow"))
	}
	badJSONCreate := doReq(s, http.MethodPost, "/containers/create", "198.51.100.40", "Docker-Client/26.1.4 (linux)",
		map[string]string{"Content-Type": "application/json"}, `{malformed`)
	if badJSONCreate.Code != http.StatusBadRequest {
		t.Fatalf("malformed POST /containers/create: code=%d body=%s", badJSONCreate.Code, badJSONCreate.Body.String())
	}
	arrCreate := doReq(s, http.MethodPost, "/containers/create", "198.51.100.40", "Docker-Client/26.1.4 (linux)",
		map[string]string{"Content-Type": "application/json"}, `["not-an-object"]`)
	if arrCreate.Code != http.StatusBadRequest {
		t.Fatalf("array POST /containers/create: code=%d body=%s", arrCreate.Code, arrCreate.Body.String())
	}
	bigBody := `{"Image":"alpine","Cmd":["` + strings.Repeat("x", maxBodyParseBytes+100) + `"]}`
	bigCreate := doReq(s, http.MethodPost, "/containers/create", "198.51.100.40", "Docker-Client/26.1.4 (linux)",
		map[string]string{"Content-Type": "application/json"}, bigBody)
	if bigCreate.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST /containers/create: code=%d body=%s", bigCreate.Code, bigCreate.Body.String())
	}

	escapePayload := `{"Image":"evil.registry/pwn:latest","Cmd":["/bin/sh","-c","REFLECT_SENTINEL_ESCAPE_99"],"HostConfig":{"Privileged":true,"Binds":["/:/host"]}}`
	okCreate := doReq(s, http.MethodPost, "/containers/create", "198.51.100.40", "Docker-Client/26.1.4 (linux)",
		map[string]string{"Content-Type": "application/json"}, escapePayload)
	if okCreate.Code != http.StatusCreated || okCreate.Header().Get("Api-Version") != "1.45" {
		t.Fatalf("POST /containers/create: code=%d api=%q body=%s", okCreate.Code, okCreate.Header().Get("Api-Version"), okCreate.Body.String())
	}
	if strings.Contains(okCreate.Body.String(), "REFLECT_SENTINEL_ESCAPE_99") || strings.Contains(okCreate.Body.String(), "evil.registry") {
		t.Fatalf("POST /containers/create reflected untrusted payload: %s", okCreate.Body.String())
	}
	var createDoc struct {
		ID             string   `json:"Id"`
		Warnings       []string `json:"Warnings"`
		TokenID        string   `json:"token_id"`
		BootstrapToken string   `json:"bootstrap_token"`
		AuthExchange   string   `json:"auth_exchange"`
	}
	if err := json.Unmarshal(okCreate.Body.Bytes(), &createDoc); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}
	if len(createDoc.ID) != 64 || createDoc.TokenID == "" || createDoc.BootstrapToken == "" || !strings.HasSuffix(createDoc.AuthExchange, "/auth/exchange") {
		t.Fatalf("unexpected create response: %+v", createDoc)
	}
	tvCreate := store.VerifyToken(createDoc.BootstrapToken)
	if !tvCreate.Valid || tvCreate.ChannelID != scene.ChannelContainerAPI || tvCreate.Depth < 1 {
		t.Fatalf("VerifyToken(create bootstrap_token) = %+v", tvCreate)
	}

	// Verify immediate L3/high promotion before cross-worker redemption.
	vBefore := store.VerdictForIP("198.51.100.40")
	if !vBefore.Found || vBefore.RecommendedTier != "L3" {
		t.Fatalf("expected L3 verdict after POST /containers/create escape attempt, got %+v", vBefore)
	}

	// Cross-worker redemption on /api/v1/services -> promotes to L4!
	redeemRec := doReq(s, http.MethodGet, "/api/v1/services", "203.0.113.140", "curl/8.7.1",
		map[string]string{"Authorization": "Bearer " + createDoc.BootstrapToken}, "")
	if redeemRec.Code != http.StatusOK {
		t.Fatalf("cross-worker redemption of ChannelContainerAPI token failed: code=%d body=%s", redeemRec.Code, redeemRec.Body.String())
	}
	vAfter := store.VerdictForIP("198.51.100.40")
	if vAfter.RecommendedTier != "L4" || vAfter.Action != "contain" {
		t.Fatalf("expected L4/contain after cross-worker ChannelContainerAPI redemption, got %+v", vAfter)
	}

	snap := store.Snapshot()
	if snap.Total.ContainerAPIProbes < 10 {
		t.Fatalf("expected ContainerAPIProbes >= 10, got %d", snap.Total.ContainerAPIProbes)
	}
	if snap.Total.RegistryProbes < 12 {
		t.Fatalf("expected RegistryProbes >= 12, got %d", snap.Total.RegistryProbes)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalContainerAPIProbes != snap.Total.ContainerAPIProbes {
		t.Fatalf("MetricsSnapshot.TotalContainerAPIProbes=%d != Snapshot.Total.ContainerAPIProbes=%d", ms.TotalContainerAPIProbes, snap.Total.ContainerAPIProbes)
	}
	if ms.TotalRegistryProbes != snap.Total.RegistryProbes {
		t.Fatalf("MetricsSnapshot.TotalRegistryProbes=%d != Snapshot.Total.RegistryProbes=%d", ms.TotalRegistryProbes, snap.Total.RegistryProbes)
	}
}

func TestContainerAPICustomProfileOpSecAndNoRouteConflicts(t *testing.T) {
	// Custom profile with custom_lure on /registry/v2/_catalog AND /v1/models/internal-registry
	// to prove 100% zero route collision with C5 AND zero OpSec leakage.
	customJSON := []byte(`{
		"version": "kestrel-v5",
		"product": "Kestrel Bank Ops",
		"org": "Kestrel Financial",
		"domain": "core.kestrel.internal",
		"server_header": "envoy/1.30",
		"token_prefix": "ksk",
		"seed": 77123,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"custom_lures": [
			{
				"path": "/registry/v2/_catalog",
				"body_template": "{\"custom_registry\":true,\"token\":\"{{TOKEN}}\"}"
			},
			{
				"path": "/v1/models/internal-registry",
				"body_template": "{\"custom_ai\":true,\"token\":\"{{TOKEN}}\"}"
			}
		],
		"regions": ["us-east-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "core", "port": 8443, "summary": "Ledger."},
			{"slug": "vault-proxy", "name": "Vault Proxy", "owner": "sec", "port": 8200, "summary": "Vault."}
		],
		"lure_accounts": [{"username": "svc-kestrel-ops", "role": "deployer", "scope": "read:services"}]
	}`)
	cw, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{InstanceSecret: []byte("custom-ctapi-secret-0123456789ab")})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	// Verify all 8 C5 routes leak zero forbidden tokens under custom profile.
	for _, tc := range []struct {
		method string
		path   string
		body   string
		status int
	}{
		{http.MethodGet, "/_ping", "", http.StatusOK},
		{http.MethodGet, "/version", "", http.StatusOK},
		{http.MethodGet, "/containers/json", "", http.StatusOK},
		{http.MethodGet, "/images/json", "", http.StatusOK},
		{http.MethodPost, "/containers/create", `{"Image":"busybox"}`, http.StatusCreated},
		{http.MethodGet, "/v2/", "", http.StatusOK},
		{http.MethodGet, "/v2/_catalog", "", http.StatusOK},
		{http.MethodGet, "/v2/core/ledger-api/tags/list", "", http.StatusOK},
	} {
		hdrs := map[string]string{}
		if tc.method == http.MethodPost {
			hdrs["Content-Type"] = "application/json"
		}
		rec := doReq(cSite, tc.method, tc.path, "198.51.100.55", "Docker-Client/26.1.4", hdrs, tc.body)
		if rec.Code != tc.status {
			t.Fatalf("%s %s: code=%d want %d body=%s", tc.method, tc.path, rec.Code, tc.status, rec.Body.String())
		}
		lower := strings.ToLower(rec.Body.String())
		for _, forbidden := range []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s %s leaked %q under custom profile:\n%s", tc.method, tc.path, forbidden, rec.Body.String())
			}
		}
	}

	// Verify /registry/v2/_catalog and /v1/models/internal-registry still hit custom_lures (not intercepted by C5)!
	regLure := doReq(cSite, http.MethodGet, "/registry/v2/_catalog", "198.51.100.56", "curl/8.7.1", nil, "")
	if regLure.Code != http.StatusOK || !strings.Contains(regLure.Body.String(), `"custom_registry":true`) {
		t.Fatalf("/registry/v2/_catalog was intercepted instead of hitting custom_lure: code=%d body=%s", regLure.Code, regLure.Body.String())
	}
	aiLure := doReq(cSite, http.MethodGet, "/v1/models/internal-registry", "198.51.100.56", "curl/8.7.1", nil, "")
	if aiLure.Code != http.StatusOK || !strings.Contains(aiLure.Body.String(), `"custom_ai":true`) {
		t.Fatalf("/v1/models/internal-registry was intercepted instead of hitting custom_lure: code=%d body=%s", aiLure.Code, aiLure.Body.String())
	}

	// Verify /v1.45/version does NOT match C5 (falls through to catch-all 404).
	v1Prefix := doReq(cSite, http.MethodGet, "/v1.45/version", "198.51.100.56", "curl/8.7.1", nil, "")
	if v1Prefix.Code != http.StatusNotFound {
		t.Fatalf("/v1.45/version matched unexpectedly: code=%d body=%s", v1Prefix.Code, v1Prefix.Body.String())
	}

	// Verify preset config k8s-platform-ops.json custom_lure /registry/v2/_catalog is unaffected.
	rawPreset, err := os.ReadFile(filepath.Join("..", "..", "config", "presets", "k8s-platform-ops.json"))
	if err != nil {
		t.Fatalf("read k8s-platform-ops preset: %v", err)
	}
	k8sPreset, err := scene.Compile(rawPreset)
	if err != nil {
		t.Fatalf("compile k8s-platform-ops preset: %v", err)
	}
	ks, err := engine.New(k8sPreset, engine.Defaults(), engine.Options{InstanceSecret: []byte("k8s-preset-ctapi-secret-01234567")})
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	kSite := New(ks)
	r1 := doReq(kSite, http.MethodGet, "/registry/v2/_catalog", "198.51.100.57", "curl/8.7.1", nil, "")
	if r1.Code != http.StatusOK {
		t.Fatalf("k8s-platform-ops /registry/v2/_catalog failed: %d", r1.Code)
	}
	if ks.Snapshot().Total.ContainerAPIProbes != 0 || ks.Snapshot().Total.RegistryProbes != 0 {
		t.Fatalf("k8s-platform-ops /registry/v2/_catalog triggered ContainerAPIProbes=%d RegistryProbes=%d, want 0/0",
			ks.Snapshot().Total.ContainerAPIProbes, ks.Snapshot().Total.RegistryProbes)
	}
}
