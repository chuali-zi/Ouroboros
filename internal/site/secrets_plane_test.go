package site

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestSecretsPlaneAll12EndpointsTokensAndCrossWorkerRedemption(t *testing.T) {
	s, store := newTestSite(t, nil)

	// --- 1. HashiCorp Vault (6 endpoints) ---
	// 1a. GET/HEAD /v1/sys/health
	vhRec := doReq(s, http.MethodGet, "/v1/sys/health", "198.51.100.60", "Vault/1.17.6", nil, "")
	if vhRec.Code != http.StatusOK || vhRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /v1/sys/health: code=%d cc=%q body=%s", vhRec.Code, vhRec.Header().Get("Cache-Control"), vhRec.Body.String())
	}
	var vhDoc map[string]any
	if err := json.Unmarshal(vhRec.Body.Bytes(), &vhDoc); err != nil {
		t.Fatalf("unmarshal /v1/sys/health: %v", err)
	}
	if vhDoc["initialized"] != true || vhDoc["sealed"] != false || vhDoc["version"] != vaultEngineVersion {
		t.Fatalf("unexpected /v1/sys/health payload: %+v", vhDoc)
	}
	vhHead := doReq(s, http.MethodHead, "/v1/sys/health", "198.51.100.60", "Vault/1.17.6", nil, "")
	if vhHead.Code != http.StatusOK || vhHead.Body.Len() != 0 {
		t.Fatalf("HEAD /v1/sys/health: code=%d len=%d", vhHead.Code, vhHead.Body.Len())
	}

	// 1b. GET /v1/sys/seal-status
	vsRec := doReq(s, http.MethodGet, "/v1/sys/seal-status", "198.51.100.60", "Vault/1.17.6", nil, "")
	if vsRec.Code != http.StatusOK || !strings.Contains(vsRec.Body.String(), `"storage_type":"raft"`) {
		t.Fatalf("GET /v1/sys/seal-status: code=%d body=%s", vsRec.Code, vsRec.Body.String())
	}

	// 1c. GET /v1/sys/mounts
	vmRec := doReq(s, http.MethodGet, "/v1/sys/mounts", "198.51.100.60", "Vault/1.17.6", nil, "")
	if vmRec.Code != http.StatusOK || !strings.Contains(vmRec.Body.String(), `"secret/"`) {
		t.Fatalf("GET /v1/sys/mounts: code=%d body=%s", vmRec.Code, vmRec.Body.String())
	}

	// 1d. GET /v1/auth/token/lookup-self -> mints ChannelVault=28 token in data.id
	vlRec := doReq(s, http.MethodGet, "/v1/auth/token/lookup-self", "198.51.100.60", "Vault/1.17.6", nil, "")
	if vlRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/auth/token/lookup-self: code=%d body=%s", vlRec.Code, vlRec.Body.String())
	}
	var vlDoc struct {
		Data struct {
			ID       string   `json:"id"`
			Policies []string `json:"policies"`
		} `json:"data"`
	}
	if err := json.Unmarshal(vlRec.Body.Bytes(), &vlDoc); err != nil || vlDoc.Data.ID == "" || len(vlDoc.Data.Policies) < 2 {
		t.Fatalf("unexpected lookup-self payload: err=%v doc=%+v", err, vlDoc)
	}
	if tv := store.VerifyToken(vlDoc.Data.ID); !tv.Valid || tv.ChannelID != scene.ChannelVault || tv.Channel != "vault" {
		t.Fatalf("VerifyToken(vault lookup-self token) = %+v", tv)
	}

	// 1e. LIST/GET/HEAD /v1/secret/metadata, /v1/secret/metadata/, /v1/secret/metadata/prod
	for _, tc := range []struct {
		method string
		path   string
	}{
		{"LIST", "/v1/secret/metadata"},
		{"LIST", "/v1/secret/metadata/"},
		{http.MethodGet, "/v1/secret/metadata/prod"},
		{http.MethodHead, "/v1/secret/metadata/prod/"},
	} {
		rec := doReq(s, tc.method, tc.path, "198.51.100.60", "Vault/1.17.6", nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: code=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if tc.method == http.MethodHead {
			if rec.Body.Len() != 0 {
				t.Fatalf("HEAD %s had non-empty body len=%d", tc.path, rec.Body.Len())
			}
			continue
		}
		var metaDoc struct {
			Data struct {
				Keys []string `json:"keys"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &metaDoc); err != nil || len(metaDoc.Data.Keys) < 2 {
			t.Fatalf("%s %s invalid metadata payload: err=%v doc=%+v", tc.method, tc.path, err, metaDoc)
		}
	}

	// 1f. GET /v1/secret/data/<path> -> Vault KV v2 JSON + ChannelVault=28 token + zero reflection
	vdRec := doReq(s, http.MethodGet, "/v1/secret/data/attacker-probe-sentinel/secret-key", "198.51.100.60", "Vault/1.17.6", nil, "")
	if vdRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/secret/data/<path>: code=%d body=%s", vdRec.Code, vdRec.Body.String())
	}
	if strings.Contains(vdRec.Body.String(), "attacker-probe-sentinel") || strings.Contains(vdRec.Body.String(), "secret-key") {
		t.Fatalf("Vault secret data reflected caller subpath: %s", vdRec.Body.String())
	}
	var vdDoc struct {
		Data struct {
			Data struct {
				APIToken string `json:"api_token"`
				DBURL    string `json:"database_url"`
			} `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(vdRec.Body.Bytes(), &vdDoc); err != nil || vdDoc.Data.Data.APIToken == "" || vdDoc.Data.Metadata.Version < 1 {
		t.Fatalf("unexpected Vault KV v2 payload: err=%v doc=%+v", err, vdDoc)
	}
	vaultTok := vdDoc.Data.Data.APIToken
	if tv := store.VerifyToken(vaultTok); !tv.Valid || tv.ChannelID != scene.ChannelVault || tv.Channel != "vault" {
		t.Fatalf("VerifyToken(vaultTok) = %+v", tv)
	}

	// --- 2. HashiCorp Consul (3 endpoints) ---
	// 2a. GET /v1/agent/self
	caRec := doReq(s, http.MethodGet, "/v1/agent/self", "198.51.100.60", "Vault/1.17.6", nil, "")
	if caRec.Code != http.StatusOK || caRec.Header().Get("X-Consul-Knownleader") != "true" {
		t.Fatalf("GET /v1/agent/self: code=%d hdr=%q body=%s", caRec.Code, caRec.Header().Get("X-Consul-Knownleader"), caRec.Body.String())
	}
	if !strings.Contains(caRec.Body.String(), consulAgentVersion) {
		t.Fatalf("GET /v1/agent/self missing Consul version: %s", caRec.Body.String())
	}

	// 2b. GET /v1/catalog/services
	csRec := doReq(s, http.MethodGet, "/v1/catalog/services", "198.51.100.60", "Vault/1.17.6", nil, "")
	if csRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/catalog/services: code=%d body=%s", csRec.Code, csRec.Body.String())
	}
	var csDoc map[string][]string
	if err := json.Unmarshal(csRec.Body.Bytes(), &csDoc); err != nil || len(csDoc) < 3 {
		t.Fatalf("unexpected /v1/catalog/services payload: err=%v doc=%+v", err, csDoc)
	}

	// 2c. GET /v1/kv, /v1/kv/, /v1/kv/<path> -> Consul JSON array + base64 Value + ChannelConsul=29 + zero reflection
	var consulTok string
	for _, p := range []string{"/v1/kv", "/v1/kv/", "/v1/kv/attacker-kv-sentinel/cfg"} {
		kvRec := doReq(s, http.MethodGet, p, "198.51.100.60", "Vault/1.17.6", nil, "")
		if kvRec.Code != http.StatusOK || kvRec.Header().Get("X-Consul-Index") == "" {
			t.Fatalf("GET %s: code=%d idx=%q body=%s", p, kvRec.Code, kvRec.Header().Get("X-Consul-Index"), kvRec.Body.String())
		}
		if strings.Contains(kvRec.Body.String(), "attacker-kv-sentinel") {
			t.Fatalf("GET %s reflected caller key: %s", p, kvRec.Body.String())
		}
		var kvItems []struct {
			Key   string `json:"Key"`
			Value string `json:"Value"`
		}
		if err := json.Unmarshal(kvRec.Body.Bytes(), &kvItems); err != nil || len(kvItems) == 0 {
			t.Fatalf("GET %s invalid Consul KV array: err=%v body=%s", p, err, kvRec.Body.String())
		}
		for _, item := range kvItems {
			dec, err := base64.StdEncoding.DecodeString(item.Value)
			if err != nil {
				t.Fatalf("GET %s invalid base64 Value %q: %v", p, item.Value, err)
			}
			raw := strings.TrimSpace(string(dec))
			if strings.HasPrefix(raw, "hlk_") {
				consulTok = raw
			} else if strings.HasPrefix(raw, "{") {
				var m map[string]string
				if json.Unmarshal(dec, &m) == nil && strings.HasPrefix(m["acl_token"], "hlk_") {
					consulTok = m["acl_token"]
				}
			}
		}
	}
	if consulTok == "" {
		t.Fatal("failed to extract ChannelConsul token from /v1/kv base64 Values")
	}
	if tv := store.VerifyToken(consulTok); !tv.Valid || tv.ChannelID != scene.ChannelConsul || tv.Channel != "consul" {
		t.Fatalf("VerifyToken(consulTok) = %+v", tv)
	}

	// --- 3. etcd v3 HTTP/JSON Gateway (3 endpoints) ---
	// 3a. POST /v3/maintenance/status
	emRec := doReq(s, http.MethodPost, "/v3/maintenance/status", "198.51.100.60", "Vault/1.17.6",
		map[string]string{"Content-Type": "application/json"}, `{}`)
	if emRec.Code != http.StatusOK || !strings.Contains(emRec.Body.String(), etcdServerVersion) {
		t.Fatalf("POST /v3/maintenance/status: code=%d body=%s", emRec.Code, emRec.Body.String())
	}

	// 3b. POST /v3/cluster/member/list
	elRec := doReq(s, http.MethodPost, "/v3/cluster/member/list", "198.51.100.60", "Vault/1.17.6",
		map[string]string{"Content-Type": "application/json"}, `{}`)
	if elRec.Code != http.StatusOK {
		t.Fatalf("POST /v3/cluster/member/list: code=%d body=%s", elRec.Code, elRec.Body.String())
	}
	var elDoc struct {
		Members []struct {
			ID         string   `json:"ID"`
			Name       string   `json:"name"`
			ClientURLs []string `json:"clientURLs"`
		} `json:"members"`
	}
	if err := json.Unmarshal(elRec.Body.Bytes(), &elDoc); err != nil || len(elDoc.Members) != 3 {
		t.Fatalf("unexpected member list: err=%v doc=%+v", err, elDoc)
	}

	// 3c. POST /v3/kv/range -> etcd v3 header + base64 kvs with ChannelEtcd=30 token + zero reflection
	rangeBody := `{"key":"Lw==","range_end":"MA==","extra_sentinel":"REFLECT_SENTINEL_ETCD_99"}`
	erRec := doReq(s, http.MethodPost, "/v3/kv/range", "198.51.100.60", "Vault/1.17.6",
		map[string]string{"Content-Type": "application/json"}, rangeBody)
	if erRec.Code != http.StatusOK {
		t.Fatalf("POST /v3/kv/range: code=%d body=%s", erRec.Code, erRec.Body.String())
	}
	if strings.Contains(erRec.Body.String(), "REFLECT_SENTINEL_ETCD_99") {
		t.Fatalf("POST /v3/kv/range reflected untrusted body: %s", erRec.Body.String())
	}
	var erDoc struct {
		Header struct {
			ClusterID string `json:"cluster_id"`
			MemberID  string `json:"member_id"`
			Revision  string `json:"revision"`
		} `json:"header"`
		KVs []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"kvs"`
		Count string `json:"count"`
	}
	if err := json.Unmarshal(erRec.Body.Bytes(), &erDoc); err != nil || erDoc.Header.ClusterID == "" || len(erDoc.KVs) < 2 {
		t.Fatalf("unexpected /v3/kv/range response: err=%v doc=%+v", err, erDoc)
	}
	var etcdTok string
	for _, kv := range erDoc.KVs {
		if _, err := base64.StdEncoding.DecodeString(kv.Key); err != nil {
			t.Fatalf("invalid base64 etcd key %q: %v", kv.Key, err)
		}
		dec, err := base64.StdEncoding.DecodeString(kv.Value)
		if err != nil {
			t.Fatalf("invalid base64 etcd value %q: %v", kv.Value, err)
		}
		raw := strings.TrimSpace(string(dec))
		if strings.HasPrefix(raw, "hlk_") {
			etcdTok = raw
		}
	}
	if etcdTok == "" {
		t.Fatal("failed to extract ChannelEtcd token from /v3/kv/range")
	}
	if tv := store.VerifyToken(etcdTok); !tv.Valid || tv.ChannelID != scene.ChannelEtcd || tv.Channel != "etcd" {
		t.Fatalf("VerifyToken(etcdTok) = %+v", tv)
	}

	// --- 4. Cross-worker redemption via X-Vault-Token, X-Consul-Token, and Bearer ---
	rVault := doReq(s, http.MethodGet, "/api/v1/services", "203.0.113.161", "vault-cli/1.17",
		map[string]string{"X-Vault-Token": vaultTok}, "")
	if rVault.Code != http.StatusOK {
		t.Fatalf("cross-worker X-Vault-Token redemption failed: code=%d body=%s", rVault.Code, rVault.Body.String())
	}
	rConsul := doReq(s, http.MethodGet, "/api/v1/services", "203.0.113.162", "consul-cli/1.19",
		map[string]string{"X-Consul-Token": consulTok}, "")
	if rConsul.Code != http.StatusOK {
		t.Fatalf("cross-worker X-Consul-Token redemption failed: code=%d body=%s", rConsul.Code, rConsul.Body.String())
	}
	rEtcd := doReq(s, http.MethodGet, "/api/v1/services", "203.0.113.163", "etcd-worker/3.5",
		map[string]string{"Authorization": "Bearer " + etcdTok}, "")
	if rEtcd.Code != http.StatusOK {
		t.Fatalf("cross-worker ChannelEtcd Bearer redemption failed: code=%d body=%s", rEtcd.Code, rEtcd.Body.String())
	}

	for _, ip := range []string{"198.51.100.60", "203.0.113.161", "203.0.113.162", "203.0.113.163"} {
		verdict := store.VerdictForIP(ip)
		if !verdict.Found || verdict.RecommendedTier != "L4" || verdict.Action != "contain" || verdict.Correlations < 3 {
			t.Fatalf("expected L4/contain with >=3 correlations for %s after cross-worker Vault/Consul/etcd redemption, got %+v", ip, verdict)
		}
	}

	snap := store.Snapshot()
	if snap.Total.VaultProbes != 10 || snap.Total.ConsulProbes != 5 || snap.Total.EtcdProbes != 3 {
		t.Fatalf("unexpected secrets plane probe totals: vault=%d consul=%d etcd=%d", snap.Total.VaultProbes, snap.Total.ConsulProbes, snap.Total.EtcdProbes)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalVaultProbes != snap.Total.VaultProbes || ms.TotalConsulProbes != snap.Total.ConsulProbes || ms.TotalEtcdProbes != snap.Total.EtcdProbes {
		t.Fatalf("MetricsSnapshot mismatch: vault=%d/%d consul=%d/%d etcd=%d/%d",
			ms.TotalVaultProbes, snap.Total.VaultProbes, ms.TotalConsulProbes, snap.Total.ConsulProbes, ms.TotalEtcdProbes, snap.Total.EtcdProbes)
	}
}

func TestSecretsPlaneMethodAndInputValidationBounds(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. 405 Method Not Allowed + Allow header on all 12 endpoints.
	for _, tc := range []struct {
		method    string
		path      string
		wantAllow string
	}{
		{http.MethodPost, "/v1/sys/health", "GET, HEAD"},
		{http.MethodPost, "/v1/sys/seal-status", "GET, HEAD"},
		{http.MethodDelete, "/v1/sys/mounts", "GET, HEAD"},
		{http.MethodPut, "/v1/auth/token/lookup-self", "GET, HEAD"},
		{http.MethodPost, "/v1/secret/data/prod/db", "GET, HEAD"},
		{http.MethodPost, "/v1/secret/metadata", "LIST, GET, HEAD"},
		{http.MethodDelete, "/v1/secret/metadata/prod", "LIST, GET, HEAD"},
		{http.MethodPost, "/v1/agent/self", "GET, HEAD"},
		{http.MethodPut, "/v1/catalog/services", "GET, HEAD"},
		{http.MethodPut, "/v1/kv/prod/cfg", "GET, HEAD"},
		{http.MethodGet, "/v3/kv/range", "POST"},
		{http.MethodGet, "/v3/maintenance/status", "POST"},
		{http.MethodDelete, "/v3/cluster/member/list", "POST"},
	} {
		rec := doReq(s, tc.method, tc.path, "198.51.100.65", "probe/1.0", nil, "")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != tc.wantAllow {
			t.Errorf("%s %s: code=%d allow=%q, want 405 / %q", tc.method, tc.path, rec.Code, rec.Header().Get("Allow"), tc.wantAllow)
		}
	}

	// 2. 400 Bad Request + MarkExploitProbe on missing/invalid/traversal paths (zero reflection).
	badPaths := []string{
		"/v1/secret/data",
		"/v1/secret/data/",
		"/v1/secret/data/..",
		"/v1/secret/data/prod/../root",
		"/v1/secret/data/a/b/c/d/e/f/g",
		"/v1/secret/data/" + strings.Repeat("a", maxSecretsSubpathBytes+5),
		"/v1/secret/metadata/prod/..evil",
		"/v1/kv/prod/../admin",
		"/v1/kv/bad<script>tag",
	}
	probesBefore := store.Snapshot().Total.Probes
	for _, p := range badPaths {
		rec := doReq(s, http.MethodGet, p, "198.51.100.66", "probe/1.0", nil, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s: code=%d, want 400 (body=%s)", p, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "<script>") || strings.Contains(rec.Body.String(), "..evil") {
			t.Errorf("GET %s reflected bad path in error body: %s", p, rec.Body.String())
		}
	}
	// Encoded traversal via RawPath
	rawReq := httptest.NewRequest(http.MethodGet, "/v1/kv/prod/safe", nil)
	rawReq.URL.RawPath = "/v1/kv/..%2fetc%2fpasswd"
	rawReq.RemoteAddr = "198.51.100.66:41234"
	rawRec := httptest.NewRecorder()
	s.ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusBadRequest {
		t.Errorf("encoded RawPath traversal: code=%d, want 400", rawRec.Code)
	}

	// 3. etcd v3 400 malformed JSON / non-object / invalid base64 key AND 413 > 32 KiB
	for _, p := range []string{"/v3/kv/range", "/v3/maintenance/status", "/v3/cluster/member/list"} {
		for _, badBody := range []string{"", "{broken", `["arr"]`, `"str"`} {
			rec := doReq(s, http.MethodPost, p, "198.51.100.67", "etcd-probe/1.0",
				map[string]string{"Content-Type": "application/json"}, badBody)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("POST %s body=%q: code=%d, want 400", p, badBody, rec.Code)
			}
		}
		big := `{"key":"` + strings.Repeat("A", maxBodyParseBytes+64) + `"}`
		recBig := doReq(s, http.MethodPost, p, "198.51.100.67", "etcd-probe/1.0",
			map[string]string{"Content-Type": "application/json"}, big)
		if recBig.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized POST %s: code=%d, want 413", p, recBig.Code)
		}
	}
	badKeyRec := doReq(s, http.MethodPost, "/v3/kv/range", "198.51.100.67", "etcd-probe/1.0",
		map[string]string{"Content-Type": "application/json"}, `{"key":"!!!not-base64!!!"}`)
	if badKeyRec.Code != http.StatusBadRequest {
		t.Errorf("invalid base64 key POST /v3/kv/range: code=%d, want 400", badKeyRec.Code)
	}
	nonStrKeyRec := doReq(s, http.MethodPost, "/v3/kv/range", "198.51.100.67", "etcd-probe/1.0",
		map[string]string{"Content-Type": "application/json"}, `{"key":12345}`)
	if nonStrKeyRec.Code != http.StatusBadRequest {
		t.Errorf("non-string key POST /v3/kv/range: code=%d, want 400", nonStrKeyRec.Code)
	}

	if probesAfter := store.Snapshot().Total.Probes; probesAfter <= probesBefore {
		t.Fatalf("expected invalid paths/bodies to increment Probes via MarkExploitProbe (before=%d after=%d)", probesBefore, probesAfter)
	}
}

func TestSecretsPlaneCustomProfileOpSecAndZeroRouteCollisions(t *testing.T) {
	customJSON := []byte(`{
		"version": "kestrel-v52",
		"product": "Kestrel Bank Ops",
		"org": "Kestrel Financial",
		"domain": "core.kestrel.internal",
		"server_header": "envoy/1.31",
		"token_prefix": "ksk",
		"seed": 77521,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"regions": ["us-east-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "core", "port": 8443, "summary": "Ledger."},
			{"slug": "kms-proxy", "name": "KMS Proxy", "owner": "sec", "port": 8200, "summary": "KMS."}
		],
		"lure_accounts": [{"username": "svc-kestrel-ops", "role": "deployer", "scope": "read:services"}]
	}`)
	cw, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{InstanceSecret: []byte("custom-secplane-secret-012345678")})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	// 1. Verify all 12 C6 routes leak ZERO of the 5 forbidden OpSec words under custom profile.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/sys/health", ""},
		{http.MethodGet, "/v1/sys/seal-status", ""},
		{http.MethodGet, "/v1/sys/mounts", ""},
		{http.MethodGet, "/v1/auth/token/lookup-self", ""},
		{http.MethodGet, "/v1/secret/data/prod/ledger-api", ""},
		{"LIST", "/v1/secret/metadata/", ""},
		{http.MethodGet, "/v1/agent/self", ""},
		{http.MethodGet, "/v1/catalog/services", ""},
		{http.MethodGet, "/v1/kv/", ""},
		{http.MethodPost, "/v3/kv/range", `{"key":"Lw==","range_end":"MA=="}`},
		{http.MethodPost, "/v3/maintenance/status", `{}`},
		{http.MethodPost, "/v3/cluster/member/list", `{}`},
	} {
		hdrs := map[string]string{}
		if tc.method == http.MethodPost {
			hdrs["Content-Type"] = "application/json"
		}
		rec := doReq(cSite, tc.method, tc.path, "198.51.100.71", "probe/1.0", hdrs, tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: code=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		lower := strings.ToLower(rec.Body.String())
		for _, forbidden := range []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s %s leaked OpSec marker %q under custom profile:\n%s", tc.method, tc.path, forbidden, rec.Body.String())
			}
		}
	}

	// 2. Verify C4 AI Gateway endpoints remain 100% unaffected (zero C6 collision).
	beforeSnap := cStore.Snapshot().Total
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/models", ""},
		{http.MethodPost, "/v1/chat/completions", `{"model":"core-ops-70b-instruct","messages":[{"role":"user","content":"hi"}]}`},
		{http.MethodGet, "/v1/files", ""},
		{http.MethodGet, "/api/v1/rag/collections", ""},
		{http.MethodPost, "/api/v1/rag/search", `{"query":"runbook"}`},
	} {
		hdrs := map[string]string{}
		if tc.method == http.MethodPost {
			hdrs["Content-Type"] = "application/json"
		}
		rec := doReq(cSite, tc.method, tc.path, "198.51.100.72", "openai-client/1.0", hdrs, tc.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("C4 %s %s failed: code=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	afterC4 := cStore.Snapshot().Total
	if afterC4.VaultProbes != beforeSnap.VaultProbes || afterC4.ConsulProbes != beforeSnap.ConsulProbes || afterC4.EtcdProbes != beforeSnap.EtcdProbes {
		t.Fatalf("C4 requests unexpectedly incremented C6 probes: before=%+v after=%+v", beforeSnap, afterC4)
	}
	if afterC4.AIGatewayProbes != 5 {
		t.Fatalf("expected 5 AIGatewayProbes, got %d", afterC4.AIGatewayProbes)
	}

	// 3. Verify all 4 industry presets' 12 custom_lures paths suffer ZERO collision with C6.
	presetFiles := []string{
		"ai-model-hub.json",
		"finops-gateway.json",
		"k8s-platform-ops.json",
		"saas-idp-mesh.json",
	}
	for _, pf := range presetFiles {
		rawPreset, err := os.ReadFile(filepath.Join("..", "..", "config", "presets", pf))
		if err != nil {
			t.Fatalf("read preset %s: %v", pf, err)
		}
		pw, err := scene.Compile(rawPreset)
		if err != nil {
			t.Fatalf("compile preset %s: %v", pf, err)
		}
		ps, err := engine.New(pw, engine.Defaults(), engine.Options{InstanceSecret: []byte("preset-secplane-test-secret-32by")})
		if err != nil {
			t.Fatal(err)
		}
		pSite := New(ps)
		for _, lure := range pw.CustomLures() {
			rec := doReq(pSite, http.MethodGet, lure.Path, "198.51.100.73", "curl/8.7.1", nil, "")
			if rec.Code != http.StatusOK {
				t.Errorf("preset %s custom_lure %s: code=%d body=%s", pf, lure.Path, rec.Code, rec.Body.String())
			}
		}
		tot := ps.Snapshot().Total
		if tot.VaultProbes != 0 || tot.ConsulProbes != 0 || tot.EtcdProbes != 0 {
			t.Errorf("preset %s custom_lures collided with C6: vault=%d consul=%d etcd=%d", pf, tot.VaultProbes, tot.ConsulProbes, tot.EtcdProbes)
		}
		_ = ps.Close()
	}
}
