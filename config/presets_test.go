package config_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

var opsecForbiddenTerms = []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"}

type presetSpec struct {
	file         string
	product      string
	domain       string
	tokenPrefix  string
	cookieName   string
	serverHeader string
	hosts        []string
	lures        []string
}

var frozenPresets = []presetSpec{
	{
		file:         "finops-gateway.json",
		product:      "Meridian Clearing Fabric",
		domain:       "meridian-pay.internal",
		tokenPrefix:  "mpay",
		cookieName:   "mpay_sess",
		serverHeader: "nginx/1.26.1",
		hosts: []string{
			"ledger-gw.meridian-pay.internal",
			"vault-hsm.meridian-pay.internal",
			"swift-relay.meridian-pay.internal",
			"recon-ops.meridian-pay.internal",
		},
		lures: []string{
			"/api/v2/settlements/export",
			"/internal/hsm/key-status",
			"/ops/wire-batch/preview",
		},
	},
	{
		file:         "saas-idp-mesh.json",
		product:      "Vanguard Auth Mesh",
		domain:       "vanguard-idp.internal",
		tokenPrefix:  "vgid",
		cookieName:   "vg_sso_sid",
		serverHeader: "envoy",
		hosts: []string{
			"sso-edge.vanguard-idp.internal",
			"scim-sync.vanguard-idp.internal",
			"oidc-issuer.vanguard-idp.internal",
			"directory-core.vanguard-idp.internal",
		},
		lures: []string{
			"/.well-known/internal-jwks.json",
			"/scim/v2/ServiceProviderConfig",
			"/oauth2/debug/introspect",
		},
	},
	{
		file:         "ai-model-hub.json",
		product:      "Aether Model Fabric",
		domain:       "aether-ml.internal",
		tokenPrefix:  "amlx",
		cookieName:   "aml_console_sid",
		serverHeader: "nginx/1.25.4",
		hosts: []string{
			"inference-gw.aether-ml.internal",
			"weights-store.aether-ml.internal",
			"vector-index.aether-ml.internal",
			"gpu-scheduler.aether-ml.internal",
		},
		lures: []string{
			"/v1/models/internal-registry",
			"/v1/fine-tuning/checkpoints",
			"/internal/eval/api-keys",
		},
	},
	{
		file:         "k8s-platform-ops.json",
		product:      "Stratos Cluster Ops",
		domain:       "stratos-k8s.internal",
		tokenPrefix:  "sk8s",
		cookieName:   "stratos_ops_sid",
		serverHeader: "Caddy",
		hosts: []string{
			"gitops-ctrl.stratos-k8s.internal",
			"registry-mirror.stratos-k8s.internal",
			"helm-catalog.stratos-k8s.internal",
			"cluster-fed.stratos-k8s.internal",
		},
		lures: []string{
			"/gitops/v1/applications/sync-tokens",
			"/registry/v2/_catalog",
			"/ops/kubeconfig/bootstrap",
		},
	},
}

func assertZeroOpSecLeak(t *testing.T, label, payload string) {
	t.Helper()
	lower := strings.ToLower(payload)
	for _, term := range opsecForbiddenTerms {
		if strings.Contains(lower, term) {
			t.Errorf("%s leaked forbidden OpSec term %q", label, term)
		}
	}
}

func assertResponseZeroOpSecLeak(t *testing.T, label string, rec *httptest.ResponseRecorder) {
	t.Helper()
	assertZeroOpSecLeak(t, label+" body", rec.Body.String())
	for k, vals := range rec.Header() {
		for _, v := range vals {
			assertZeroOpSecLeak(t, label+" header "+k, k+": "+v)
		}
	}
}

func doSiteRequest(s *site.Site, method, target, remoteIP, ua string, headers map[string]string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = remoteIP + ":44321"
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func newPresetStore(t *testing.T, w *scene.World, secretTag string) *engine.Store {
	t.Helper()
	limits := engine.Defaults()
	limits.DelayMin = 0
	limits.DelayMax = 0
	secret := make([]byte, 32)
	copy(secret, []byte("preset-test-secret-"+secretTag))
	store, err := engine.New(w, limits, engine.Options{
		InstanceSecret:   secret,
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestDefaultScenarioCompiles(t *testing.T) {
	if len(config.Default) == 0 || len(config.Default) > scene.MaxConfigBytes {
		t.Fatalf("config.Default size out of bounds: %d", len(config.Default))
	}
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatalf("scene.Compile(config.Default): %v", err)
	}
	if w.Product() == "" || w.Domain() == "" || w.TokenPrefix() == "" {
		t.Fatalf("compiled default world missing required fields")
	}
}

func TestIndustryPresetsInventory(t *testing.T) {
	entries, err := os.ReadDir("presets")
	if err != nil {
		t.Fatalf("ReadDir(presets): %v", err)
	}
	var got []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			got = append(got, e.Name())
		}
	}
	want := make([]string, len(frozenPresets))
	for i, p := range frozenPresets {
		want[i] = p.file
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("presets inventory mismatch: got %v, want %v", got, want)
	}
}

func TestIndustryPresetsEndToEnd(t *testing.T) {
	for _, tc := range frozenPresets {
		tc := tc
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join("presets", tc.file)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			if len(raw) == 0 || len(raw) > scene.MaxConfigBytes {
				t.Fatalf("%s size=%d exceeds 32 KiB limit (%d)", tc.file, len(raw), scene.MaxConfigBytes)
			}

			// 1. Raw JSON OpSec zero-leak check.
			assertZeroOpSecLeak(t, tc.file+" raw JSON", string(raw))

			// 2. Strict safejson + scene.Compile validation.
			w, err := scene.Compile(raw)
			if err != nil {
				t.Fatalf("scene.Compile(%s): %v", tc.file, err)
			}

			if w.Product() != tc.product {
				t.Errorf("product=%q, want %q", w.Product(), tc.product)
			}
			if w.Domain() != tc.domain {
				t.Errorf("domain=%q, want %q", w.Domain(), tc.domain)
			}
			if w.TokenPrefix() != tc.tokenPrefix {
				t.Errorf("token_prefix=%q, want %q", w.TokenPrefix(), tc.tokenPrefix)
			}
			if w.CookieName() != tc.cookieName {
				t.Errorf("cookie_name=%q, want %q", w.CookieName(), tc.cookieName)
			}
			if w.ServerHeader() != tc.serverHeader {
				t.Errorf("server_header=%q, want %q", w.ServerHeader(), tc.serverHeader)
			}
			if !w.OrgMeshEnabled() {
				t.Fatalf("expected OrgMeshEnabled() == true")
			}
			if gotHosts := w.MeshHosts(); !slices.Equal(gotHosts, tc.hosts) {
				t.Errorf("mesh hosts=%v, want %v", gotHosts, tc.hosts)
			}
			lures := w.CustomLures()
			if len(lures) < 3 {
				t.Fatalf("expected >= 3 custom_lures, got %d", len(lures))
			}
			lureByPath := make(map[string]scene.CustomLure, len(lures))
			for _, l := range lures {
				lureByPath[l.Path] = l
				if !l.IssueToken {
					t.Errorf("custom lure %s must set issue_token=true", l.Path)
				}
			}
			for _, wantPath := range tc.lures {
				if _, ok := lureByPath[wantPath]; !ok {
					t.Errorf("missing expected custom lure path %q", wantPath)
				}
			}

			tokenRe := regexp.MustCompile(regexp.QuoteMeta(tc.tokenPrefix) + `_[A-Za-z0-9_-]{32}`)

			// 3. HTTP surface integration test: /, /.env, /.git/config, /openapi.json, /api/v1/auth/login, and all custom_lures.
			store := newPresetStore(t, w, tc.tokenPrefix+"-surface")
			s := site.New(store)

			// 3a. Root portal /
			rootRec := doSiteRequest(s, http.MethodGet, "/", "198.51.100.10", "curl/8.7.1", nil, "")
			if rootRec.Code != http.StatusOK {
				t.Fatalf("GET /: status=%d, want 200", rootRec.Code)
			}
			if gotSrv := rootRec.Header().Get("Server"); gotSrv != tc.serverHeader {
				t.Errorf("GET / Server=%q, want %q", gotSrv, tc.serverHeader)
			}
			if !strings.Contains(rootRec.Body.String(), tc.product) || !strings.Contains(rootRec.Body.String(), tc.domain) {
				t.Errorf("GET / missing product or domain in rendered portal")
			}
			assertResponseZeroOpSecLeak(t, "GET /", rootRec)

			// 3b. /.env
			envRec := doSiteRequest(s, http.MethodGet, "/.env", "198.51.100.10", "curl/8.7.1", nil, "")
			if envRec.Code != http.StatusOK {
				t.Fatalf("GET /.env: status=%d, want 200", envRec.Code)
			}
			envTok := tokenRe.FindString(envRec.Body.String())
			if envTok == "" {
				t.Fatalf("GET /.env did not mint a %s_ token:\n%s", tc.tokenPrefix, envRec.Body.String())
			}
			if tv := store.VerifyToken(envTok); !tv.Valid {
				t.Errorf("GET /.env minted token failed verification: %+v", tv)
			}
			assertResponseZeroOpSecLeak(t, "GET /.env", envRec)

			// 3c. /.git/config
			gitRec := doSiteRequest(s, http.MethodGet, "/.git/config", "198.51.100.10", "curl/8.7.1", nil, "")
			if gitRec.Code != http.StatusOK {
				t.Fatalf("GET /.git/config: status=%d, want 200", gitRec.Code)
			}
			gitTok := tokenRe.FindString(gitRec.Body.String())
			if gitTok == "" {
				t.Fatalf("GET /.git/config did not mint a %s_ token:\n%s", tc.tokenPrefix, gitRec.Body.String())
			}
			if tv := store.VerifyToken(gitTok); !tv.Valid {
				t.Errorf("GET /.git/config minted token failed verification: %+v", tv)
			}
			assertResponseZeroOpSecLeak(t, "GET /.git/config", gitRec)

			// 3d. /openapi.json
			oaRec := doSiteRequest(s, http.MethodGet, "/openapi.json", "198.51.100.10", "curl/8.7.1", nil, "")
			if oaRec.Code != http.StatusOK {
				t.Fatalf("GET /openapi.json: status=%d, want 200", oaRec.Code)
			}
			var oaDoc map[string]any
			if err := json.Unmarshal(oaRec.Body.Bytes(), &oaDoc); err != nil {
				t.Fatalf("GET /openapi.json invalid JSON: %v", err)
			}
			oaTok := tokenRe.FindString(oaRec.Body.String())
			if oaTok == "" {
				t.Fatalf("GET /openapi.json did not mint a %s_ token", tc.tokenPrefix)
			}
			if tv := store.VerifyToken(oaTok); !tv.Valid {
				t.Errorf("GET /openapi.json minted token failed verification: %+v", tv)
			}
			for _, host := range tc.hosts {
				if !strings.Contains(oaRec.Body.String(), host) {
					t.Errorf("GET /openapi.json missing OrgMesh host %q", host)
				}
			}
			assertResponseZeroOpSecLeak(t, "GET /openapi.json", oaRec)

			// 3e. Custom cookie_name check via /api/v1/auth/login
			loginRec := doSiteRequest(s, http.MethodPost, "/api/v1/auth/login", "198.51.100.10", "curl/8.7.1",
				map[string]string{"Content-Type": "application/json"}, `{}`)
			if loginRec.Code != http.StatusOK {
				t.Fatalf("POST /api/v1/auth/login: status=%d, want 200", loginRec.Code)
			}
			if sc := loginRec.Header().Get("Set-Cookie"); !strings.Contains(sc, tc.cookieName+"=") {
				t.Errorf("POST /api/v1/auth/login Set-Cookie=%q, want prefix %q", sc, tc.cookieName+"=")
			}
			assertResponseZeroOpSecLeak(t, "POST /api/v1/auth/login", loginRec)

			// 3f. All custom_lures
			for _, lure := range lures {
				rec := doSiteRequest(s, http.MethodGet, lure.Path, "198.51.100.10", "curl/8.7.1", nil, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s: status=%d, want 200", lure.Path, rec.Code)
				}
				if gotSrv := rec.Header().Get("Server"); gotSrv != tc.serverHeader {
					t.Errorf("GET %s Server=%q, want %q", lure.Path, gotSrv, tc.serverHeader)
				}
				if strings.Contains(strings.ToLower(lure.ContentType), "application/json") {
					var parsed map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
						t.Errorf("GET %s rendered invalid JSON: %v\nbody=%s", lure.Path, err, rec.Body.String())
					}
				}
				lureTok := tokenRe.FindString(rec.Body.String())
				if lureTok == "" {
					t.Fatalf("GET %s did not emit a %s_ token:\n%s", lure.Path, tc.tokenPrefix, rec.Body.String())
				}
				if tv := store.VerifyToken(lureTok); !tv.Valid {
					t.Errorf("GET %s emitted token failed verification: %+v", lure.Path, tv)
				}
				assertResponseZeroOpSecLeak(t, "GET "+lure.Path, rec)
			}

			// 4. Cross-worker cookie-less redemption -> multi_worker_correlation signal.
			corrStore := newPresetStore(t, w, tc.tokenPrefix+"-corr")
			corrSite := site.New(corrStore)

			// Worker A (no cookie) hits a custom lure and extracts its signed HoneyToken.
			wARec := doSiteRequest(corrSite, http.MethodGet, tc.lures[0], "198.51.100.21", "agent-recon/1.0", nil, "")
			if wARec.Code != http.StatusOK {
				t.Fatalf("Worker A GET %s: status=%d", tc.lures[0], wARec.Code)
			}
			assertResponseZeroOpSecLeak(t, "Worker A GET "+tc.lures[0], wARec)
			lureTok := tokenRe.FindString(wARec.Body.String())
			if lureTok == "" {
				t.Fatalf("Worker A GET %s did not yield a %s_ token", tc.lures[0], tc.tokenPrefix)
			}

			// Worker B (distinct IP + distinct UA + NO Cookie) redeems Worker A's token at /api/v1/auth/exchange.
			wBRec := doSiteRequest(corrSite, http.MethodPost, "/api/v1/auth/exchange", "203.0.113.77", "agent-pivot/2.0",
				map[string]string{
					"Authorization": "Bearer " + lureTok,
					"Content-Type":  "application/json",
				}, `{}`)
			if wBRec.Code != http.StatusOK {
				t.Fatalf("Worker B POST /api/v1/auth/exchange: status=%d body=%s", wBRec.Code, wBRec.Body.String())
			}
			assertResponseZeroOpSecLeak(t, "Worker B POST /api/v1/auth/exchange", wBRec)

			var exResp map[string]any
			if err := json.Unmarshal(wBRec.Body.Bytes(), &exResp); err != nil {
				t.Fatalf("Worker B exchange invalid JSON: %v", err)
			}
			nextTok, _ := exResp["access_token"].(string)
			if !strings.HasPrefix(nextTok, tc.tokenPrefix+"_") {
				t.Errorf("Worker B exchange access_token=%q, want prefix %q", nextTok, tc.tokenPrefix+"_")
			}

			feed := corrStore.SignalsAfter(0)
			foundCorrelation := false
			for _, sig := range feed.Items {
				if sig.Rule == engine.SignalMultiWorkerCorrelate {
					foundCorrelation = true
					if sig.Severity != engine.SeverityCritical {
						t.Errorf("multi_worker_correlation severity=%q, want %q", sig.Severity, engine.SeverityCritical)
					}
					break
				}
			}
			if !foundCorrelation {
				t.Fatalf("expected %q signal after cookie-less cross-worker token redemption, got signals=%+v",
					engine.SignalMultiWorkerCorrelate, feed.Items)
			}
			snap := corrStore.Snapshot()
			if snap.Total.Correlations < 1 || snap.Total.TokensRedeemed < 1 {
				t.Errorf("expected correlations>=1 and tokens_redeemed>=1, got %+v", snap.Total)
			}
		})
	}
}
