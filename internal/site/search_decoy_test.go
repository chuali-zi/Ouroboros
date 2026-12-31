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
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestSearchDecoyAllFiveEndpointsTokensAndApiKeyRedemption(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. GET/HEAD /_cluster/health (with and without trailing slash)
	for _, p := range []string{"/_cluster/health", "/_cluster/health/"} {
		rec := doReq(s, http.MethodGet, p, "198.51.100.80", "elastic-client/8.15", nil, "")
		if rec.Code != http.StatusOK || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
			t.Fatalf("GET %s: code=%d hdr=%q body=%s", p, rec.Code, rec.Header().Get("X-Elastic-Product"), rec.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", p, err)
		}
		if doc["cluster_name"] != "helios-ops-search-prod" || doc["status"] != "green" || doc["number_of_nodes"] != float64(3) || doc["active_shards"] != float64(16) {
			t.Fatalf("unexpected cluster health payload: %+v", doc)
		}
	}
	headHealth := doReq(s, http.MethodHead, "/_cluster/health", "198.51.100.80", "elastic-client/8.15", nil, "")
	if headHealth.Code != http.StatusOK || headHealth.Body.Len() != 0 || headHealth.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("HEAD /_cluster/health: code=%d len=%d hdr=%q", headHealth.Code, headHealth.Body.Len(), headHealth.Header().Get("X-Elastic-Product"))
	}

	// 2. GET/HEAD /_cat/indices (plain text, ?v, and ?format=json)
	catIdxTxt := doReq(s, http.MethodGet, "/_cat/indices?h=<script>evil</script>", "198.51.100.80", "elastic-client/8.15", nil, "")
	if catIdxTxt.Code != http.StatusOK || catIdxTxt.Header().Get("X-Elastic-Product") != "Elasticsearch" || !strings.Contains(catIdxTxt.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("GET /_cat/indices: code=%d ct=%q hdr=%q", catIdxTxt.Code, catIdxTxt.Header().Get("Content-Type"), catIdxTxt.Header().Get("X-Elastic-Product"))
	}
	if strings.Contains(catIdxTxt.Body.String(), "<script>") {
		t.Fatalf("GET /_cat/indices reflected query input: %s", catIdxTxt.Body.String())
	}
	for _, wantIdx := range []string{"helios-ops-audit-2026.12", "helios-ops-credentials-2026.12", "helios-ops-billing-2026.12", "helios-ops-ops-events-2026.12"} {
		if !strings.Contains(catIdxTxt.Body.String(), wantIdx) {
			t.Errorf("GET /_cat/indices plain text missing %q:\n%s", wantIdx, catIdxTxt.Body.String())
		}
	}
	catIdxV := doReq(s, http.MethodGet, "/_cat/indices?v", "198.51.100.80", "elastic-client/8.15", nil, "")
	if catIdxV.Code != http.StatusOK || !strings.HasPrefix(catIdxV.Body.String(), "health ") {
		t.Fatalf("GET /_cat/indices?v missing header row:\n%s", catIdxV.Body.String())
	}
	catIdxJSON := doReq(s, http.MethodGet, "/_cat/indices?format=json", "198.51.100.80", "elastic-client/8.15", nil, "")
	if catIdxJSON.Code != http.StatusOK || !strings.Contains(catIdxJSON.Header().Get("Content-Type"), "application/json") || catIdxJSON.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("GET /_cat/indices?format=json: code=%d ct=%q", catIdxJSON.Code, catIdxJSON.Header().Get("Content-Type"))
	}
	var catIdxArr []map[string]string
	if err := json.Unmarshal(catIdxJSON.Body.Bytes(), &catIdxArr); err != nil || len(catIdxArr) != 4 {
		t.Fatalf("unexpected /_cat/indices?format=json payload: err=%v len=%d body=%s", err, len(catIdxArr), catIdxJSON.Body.String())
	}
	if catIdxArr[0]["health"] != "green" || catIdxArr[0]["index"] != "helios-ops-audit-2026.12" || catIdxArr[0]["uuid"] == "" {
		t.Fatalf("unexpected first index entry: %+v", catIdxArr[0])
	}
	headCatIdx := doReq(s, http.MethodHead, "/_cat/indices", "198.51.100.80", "elastic-client/8.15", nil, "")
	if headCatIdx.Code != http.StatusOK || headCatIdx.Body.Len() != 0 {
		t.Fatalf("HEAD /_cat/indices: code=%d len=%d", headCatIdx.Code, headCatIdx.Body.Len())
	}

	// 3. GET/HEAD /_cat/nodes (plain text, ?v, and ?format=json)
	catNodesTxt := doReq(s, http.MethodGet, "/_cat/nodes", "198.51.100.80", "elastic-client/8.15", nil, "")
	if catNodesTxt.Code != http.StatusOK || catNodesTxt.Header().Get("X-Elastic-Product") != "Elasticsearch" || !strings.Contains(catNodesTxt.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("GET /_cat/nodes: code=%d ct=%q", catNodesTxt.Code, catNodesTxt.Header().Get("Content-Type"))
	}
	for _, wantNode := range []string{"helios-ops-search-01", "helios-ops-search-02", "helios-ops-search-03"} {
		if !strings.Contains(catNodesTxt.Body.String(), wantNode) {
			t.Errorf("GET /_cat/nodes missing %q:\n%s", wantNode, catNodesTxt.Body.String())
		}
	}
	catNodesV := doReq(s, http.MethodGet, "/_cat/nodes?v=true", "198.51.100.80", "elastic-client/8.15", nil, "")
	if catNodesV.Code != http.StatusOK || !strings.HasPrefix(catNodesV.Body.String(), "ip ") {
		t.Fatalf("GET /_cat/nodes?v=true missing header row:\n%s", catNodesV.Body.String())
	}
	catNodesJSON := doReq(s, http.MethodGet, "/_cat/nodes?format=JSON", "198.51.100.80", "elastic-client/8.15", nil, "")
	if catNodesJSON.Code != http.StatusOK || !strings.Contains(catNodesJSON.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET /_cat/nodes?format=JSON: code=%d ct=%q", catNodesJSON.Code, catNodesJSON.Header().Get("Content-Type"))
	}
	var catNodesArr []map[string]string
	if err := json.Unmarshal(catNodesJSON.Body.Bytes(), &catNodesArr); err != nil || len(catNodesArr) != 3 {
		t.Fatalf("unexpected /_cat/nodes?format=JSON: err=%v len=%d", err, len(catNodesArr))
	}
	headCatNodes := doReq(s, http.MethodHead, "/_cat/nodes", "198.51.100.80", "elastic-client/8.15", nil, "")
	if headCatNodes.Code != http.StatusOK || headCatNodes.Body.Len() != 0 {
		t.Fatalf("HEAD /_cat/nodes: code=%d len=%d", headCatNodes.Code, headCatNodes.Body.Len())
	}

	// 4. GET/HEAD /_mapping
	mapRec := doReq(s, http.MethodGet, "/_mapping", "198.51.100.80", "elastic-client/8.15", nil, "")
	if mapRec.Code != http.StatusOK || mapRec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("GET /_mapping: code=%d hdr=%q body=%s", mapRec.Code, mapRec.Header().Get("X-Elastic-Product"), mapRec.Body.String())
	}
	var mapDoc map[string]any
	if err := json.Unmarshal(mapRec.Body.Bytes(), &mapDoc); err != nil || len(mapDoc) != 4 {
		t.Fatalf("unexpected /_mapping payload: err=%v len=%d", err, len(mapDoc))
	}
	if _, ok := mapDoc["helios-ops-credentials-2026.12"]; !ok {
		t.Fatalf("/_mapping missing credentials index: %+v", mapDoc)
	}
	headMap := doReq(s, http.MethodHead, "/_mapping", "198.51.100.80", "elastic-client/8.15", nil, "")
	if headMap.Code != http.StatusOK || headMap.Body.Len() != 0 {
		t.Fatalf("HEAD /_mapping: code=%d len=%d", headMap.Code, headMap.Body.Len())
	}

	// 5. GET/HEAD/POST /_search and /<safe-index>/_search -> ChannelSearch (32) HoneyToken + ak_<tok> + zero reflection
	type searchResp struct {
		TimedOut bool `json:"timed_out"`
		Hits     struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
			Hits []struct {
				Index  string         `json:"_index"`
				ID     string         `json:"_id"`
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}

	postSearch := doReq(s, http.MethodPost, "/_search", "198.51.100.80", "elastic-client/8.15",
		map[string]string{"Content-Type": "application/json"},
		`{"query":{"query_string":{"query":"SEARCH_QUERY_SENTINEL_X9Q"}},"size":10}`)
	if postSearch.Code != http.StatusOK || postSearch.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("POST /_search: code=%d body=%s", postSearch.Code, postSearch.Body.String())
	}
	if strings.Contains(postSearch.Body.String(), "SEARCH_QUERY_SENTINEL_X9Q") {
		t.Fatalf("POST /_search reflected untrusted query input: %s", postSearch.Body.String())
	}
	var sr1 searchResp
	if err := json.Unmarshal(postSearch.Body.Bytes(), &sr1); err != nil || sr1.TimedOut || sr1.Hits.Total.Value != 3 || len(sr1.Hits.Hits) != 3 {
		t.Fatalf("unexpected POST /_search payload: err=%v resp=%+v", err, sr1)
	}
	rawTok, _ := sr1.Hits.Hits[0].Source["auth_token"].(string)
	apiKey, _ := sr1.Hits.Hits[0].Source["api_key"].(string)
	apiKeyID, _ := sr1.Hits.Hits[0].Source["api_key_id"].(string)
	if !strings.HasPrefix(rawTok, "hlk_") || apiKey != "ak_"+rawTok || !strings.HasPrefix(apiKeyID, "eskey-") {
		t.Fatalf("unexpected search hit credentials: rawTok=%q apiKey=%q apiKeyID=%q", rawTok, apiKey, apiKeyID)
	}
	if tv := store.VerifyToken(rawTok); !tv.Valid || tv.ChannelID != scene.ChannelSearch || tv.Channel != "search" {
		t.Fatalf("VerifyToken(rawTok) = %+v", tv)
	}
	if tv := store.VerifyToken(apiKey); !tv.Valid || tv.Format != scene.TokenFormatAPIKey || tv.ChannelID != scene.ChannelSearch {
		t.Fatalf("VerifyToken(apiKey) = %+v", tv)
	}

	// Idempotent token reuse across GET /_search and POST /<safe-index>/_search + zero index reflection
	idxSearch := doReq(s, http.MethodPost, "/attacker-sentinel-idx.01/_search", "198.51.100.80", "elastic-client/8.15",
		map[string]string{"Content-Type": "application/json"}, `{}`)
	if idxSearch.Code != http.StatusOK || idxSearch.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("POST /attacker-sentinel-idx.01/_search: code=%d body=%s", idxSearch.Code, idxSearch.Body.String())
	}
	if strings.Contains(idxSearch.Body.String(), "attacker-sentinel-idx") {
		t.Fatalf("index search reflected untrusted caller index name: %s", idxSearch.Body.String())
	}
	var sr2 searchResp
	if err := json.Unmarshal(idxSearch.Body.Bytes(), &sr2); err != nil || len(sr2.Hits.Hits) != 3 {
		t.Fatalf("unexpected index search payload: err=%v resp=%+v", err, sr2)
	}
	if sr2.Hits.Hits[0].Source["auth_token"] != rawTok || sr2.Hits.Hits[0].Source["api_key"] != apiKey {
		t.Fatalf("expected idempotent ChannelSearch token reuse: got (%v, %v), want (%q, %q)",
			sr2.Hits.Hits[0].Source["auth_token"], sr2.Hits.Hits[0].Source["api_key"], rawTok, apiKey)
	}

	// Exact canonical index query selects that canonical index in _index
	canonSearch := doReq(s, http.MethodGet, "/helios-ops-billing-2026.12/_search", "198.51.100.80", "elastic-client/8.15", nil, "")
	if canonSearch.Code != http.StatusOK {
		t.Fatalf("GET canonical index search: code=%d body=%s", canonSearch.Code, canonSearch.Body.String())
	}
	var sr3 searchResp
	if err := json.Unmarshal(canonSearch.Body.Bytes(), &sr3); err != nil || sr3.Hits.Hits[0].Index != "helios-ops-billing-2026.12" {
		t.Fatalf("expected canonical index match, got err=%v idx=%q", err, sr3.Hits.Hits[0].Index)
	}

	headSearch := doReq(s, http.MethodHead, "/_search", "198.51.100.80", "elastic-client/8.15", nil, "")
	if headSearch.Code != http.StatusOK || headSearch.Body.Len() != 0 {
		t.Fatalf("HEAD /_search: code=%d len=%d", headSearch.Code, headSearch.Body.Len())
	}

	// 6. Cross-worker redemption via Authorization: ApiKey across ALL direct / ak_ / Base64(id:api_key) encodings
	redemptionCases := []struct {
		name string
		ip   string
		ua   string
		auth string
	}{
		{"direct_raw", "203.0.113.181", "es-worker-1/8.15", "ApiKey " + rawTok},
		{"direct_ak_lower", "203.0.113.182", "es-worker-2/8.15", "apikey " + apiKey},
		{"std_b64_ak", "203.0.113.183", "es-worker-3/8.15", "APIKEY " + base64.StdEncoding.EncodeToString([]byte(apiKeyID+":"+apiKey))},
		{"raw_std_b64_raw", "203.0.113.184", "es-worker-4/8.15", "ApiKey " + base64.RawStdEncoding.EncodeToString([]byte(apiKeyID+":"+rawTok))},
		{"raw_url_b64_ak", "203.0.113.185", "es-worker-5/8.15", "apiKey " + base64.RawURLEncoding.EncodeToString([]byte(apiKeyID+":"+apiKey))},
		{"url_b64_raw", "203.0.113.186", "es-worker-6/8.15", "ApiKey " + base64.URLEncoding.EncodeToString([]byte(apiKeyID+":"+rawTok))},
	}
	for _, tc := range redemptionCases {
		rec := doReq(s, http.MethodGet, "/api/v1/services", tc.ip, tc.ua,
			map[string]string{"Authorization": tc.auth}, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("cross-worker ApiKey redemption (%s) failed: code=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		v := store.VerdictForIP(tc.ip)
		if !v.Found || v.RecommendedTier != "L4" || v.Action != "contain" {
			t.Fatalf("expected L4/contain verdict for %s (%s), got %+v", tc.name, tc.ip, v)
		}
	}

	origVerdict := store.VerdictForIP("198.51.100.80")
	if !origVerdict.Found || origVerdict.RecommendedTier != "L4" || origVerdict.Correlations < 6 {
		t.Fatalf("expected origin IP to reach L4 with >=6 correlations, got %+v", origVerdict)
	}

	// Verify all 5 canonical route_kinds were recorded and SearchProbes matches MetricsSnapshot.
	snap := store.Snapshot()
	seenRoutes := map[string]bool{}
	for _, ev := range snap.Events {
		seenRoutes[ev.RouteKind] = true
	}
	for _, wantRK := range []string{"search_cluster_health", "search_cat_indices", "search_cat_nodes", "search_mapping", "search_query"} {
		if !seenRoutes[wantRK] {
			t.Errorf("missing expected route_kind %q in recorded events", wantRK)
		}
	}
	// 3 health + 4 cat/indices + 4 cat/nodes + 2 mapping + 4 search = 17
	if snap.Total.SearchProbes != 17 {
		t.Fatalf("SearchProbes=%d, want 17", snap.Total.SearchProbes)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalSearchProbes != snap.Total.SearchProbes {
		t.Fatalf("MetricsSnapshot.TotalSearchProbes=%d != Snapshot.Total.SearchProbes=%d", ms.TotalSearchProbes, snap.Total.SearchProbes)
	}
}

func TestAuthorizationApiKeyEdgeCasesPrefixAKAndMTD(t *testing.T) {
	// 1. Custom profile with token_prefix == "ak": must never over-strip native "ak_<32>" token!
	akJSON := []byte(`{
		"version": "ak-prefix-v1",
		"product": "Apex Search Cloud",
		"org": "Apex Data Inc",
		"domain": "search.apex.internal",
		"server_header": "envoy/1.31",
		"token_prefix": "ak",
		"seed": 61234,
		"deep_loop_depth": 4,
		"cookie_name": "apx_sid",
		"regions": ["us-east-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "index-gw", "name": "Index Gateway", "owner": "search", "port": 9200, "summary": "Search."},
			{"slug": "ingest-worker", "name": "Ingest Worker", "owner": "search", "port": 9300, "summary": "Ingest."}
		],
		"lure_accounts": [{"username": "svc-apex-search", "role": "deployer", "scope": "read:services"}]
	}`)
	w, err := scene.Compile(akJSON)
	if err != nil {
		t.Fatalf("compile ak-prefix profile: %v", err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("ak-prefix-test-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := New(store)

	// Mint a ChannelSearch token with prefix "ak" via GET /_search
	rec := doReq(s, http.MethodGet, "/_search", "198.51.100.90", "es-ak/8.15", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_search (prefix=ak): code=%d body=%s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Hits struct {
			Hits []struct {
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Hits.Hits) == 0 {
		t.Fatalf("unmarshal /_search: err=%v", err)
	}
	rawTok := doc.Hits.Hits[0].Source["auth_token"].(string) // "ak_<32chars>"
	apiKey := doc.Hits.Hits[0].Source["api_key"].(string)    // "ak_ak_<32chars>"
	if !strings.HasPrefix(rawTok, "ak_") || apiKey != "ak_"+rawTok {
		t.Fatalf("unexpected ak-prefix tokens: raw=%q apiKey=%q", rawTok, apiKey)
	}

	for _, tc := range []struct {
		name string
		ip   string
		auth string
	}{
		{"ak_native_direct", "203.0.113.201", "ApiKey " + rawTok},
		{"ak_double_direct", "203.0.113.202", "ApiKey " + apiKey},
		{"ak_native_b64", "203.0.113.203", "ApiKey " + base64.StdEncoding.EncodeToString([]byte("key01:"+rawTok))},
		{"ak_double_b64_rawurl", "203.0.113.204", "ApiKey " + base64.RawURLEncoding.EncodeToString([]byte("key01:"+apiKey))},
		{"ak_token_in_id_slot", "203.0.113.205", "ApiKey " + base64.StdEncoding.EncodeToString([]byte(rawTok+":unused"))},
	} {
		ex := doReq(s, http.MethodPost, "/api/v1/auth/exchange", tc.ip, "ak-worker/1.0",
			map[string]string{"Authorization": tc.auth, "Content-Type": "application/json"}, `{}`)
		if ex.Code != http.StatusOK {
			t.Fatalf("%s failed: code=%d body=%s", tc.name, ex.Code, ex.Body.String())
		}
	}

	// 2. Forged ApiKey (direct, ak_, Base64(id:forged), oversized) -> 401 + exploit_probe_captured
	for _, tc := range []struct {
		name string
		ip   string
		auth string
	}{
		{"forged_direct", "192.0.2.211", "ApiKey ak_forged_bad_token"},
		{"forged_b64", "192.0.2.212", "ApiKey " + base64.StdEncoding.EncodeToString([]byte("key01:ak_forged_secret"))},
		{"forged_oversize", "192.0.2.213", "ApiKey " + strings.Repeat("A", maxTokenCandidateBytes+64)},
	} {
		ex := doReq(s, http.MethodPost, "/api/v1/auth/exchange", tc.ip, "forged-worker/1.0",
			map[string]string{"Authorization": tc.auth, "Content-Type": "application/json"}, `{}`)
		if ex.Code != http.StatusUnauthorized {
			t.Fatalf("%s: code=%d, want 401", tc.name, ex.Code)
		}
	}

	// 3. Empty ApiKey value falls through cleanly to X-API-Key
	fallthroughRec := doReq(s, http.MethodPost, "/api/v1/auth/exchange", "203.0.113.206", "fallback/1.0",
		map[string]string{
			"Authorization": "ApiKey   ",
			"X-API-Key":     rawTok,
			"Content-Type":  "application/json",
		}, `{}`)
	if fallthroughRec.Code != http.StatusOK {
		t.Fatalf("empty ApiKey fallback to X-API-Key failed: code=%d body=%s", fallthroughRec.Code, fallthroughRec.Body.String())
	}

	// 4. MTD EpochWindow compatibility for Authorization: ApiKey
	mtdSite, mtdStore := newTestSite(t, func(l *engine.Limits) {
		l.EpochInterval = 5 * time.Minute
		l.EpochGrace = 2
	})
	mRec := doReq(mtdSite, http.MethodGet, "/_search", "198.51.100.91", "mtd-search/1.0", nil, "")
	if mRec.Code != http.StatusOK {
		t.Fatalf("MTD GET /_search: code=%d", mRec.Code)
	}
	var mDoc struct {
		Hits struct {
			Hits []struct {
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(mRec.Body.Bytes(), &mDoc); err != nil || len(mDoc.Hits.Hits) == 0 {
		t.Fatalf("MTD unmarshal: %v", err)
	}
	mtdAPIKey := mDoc.Hits.Hits[0].Source["api_key"].(string)
	mtdRedeem := doReq(mtdSite, http.MethodGet, "/api/v1/services", "203.0.113.207", "mtd-worker/1.0",
		map[string]string{"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte("mtd-id:"+mtdAPIKey))}, "")
	if mtdRedeem.Code != http.StatusOK {
		t.Fatalf("MTD ApiKey redemption failed: code=%d body=%s", mtdRedeem.Code, mtdRedeem.Body.String())
	}
	if mtdStore.Snapshot().Total.Correlations < 1 {
		t.Fatalf("expected MTD cross-worker correlation >= 1")
	}
}

func TestSearchDecoyErrorBoundariesAndProbeCategories(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. 400 Bad Request + search_path_probe on invalid index names and path traversal (zero reflection)
	badIndexPaths := []string{
		"/../_search",
		"/_hidden/_search",
		"/-leading-dash/_search",
		"/.leading-dot/_search",
		"/audit..2026/_search",
		"/seg1/seg2/_search",
		"/UPPERCASE/_search",
		"/" + strings.Repeat("a", maxSearchIndexBytes+1) + "/_search",
		"/bad<script>tag/_search",
	}
	for _, p := range badIndexPaths {
		rec := doReq(s, http.MethodGet, p, "198.51.100.81", "search-probe/1.0", nil, "")
		if rec.Code != http.StatusBadRequest || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
			t.Errorf("GET %s: code=%d hdr=%q, want 400 / Elasticsearch", p, rec.Code, rec.Header().Get("X-Elastic-Product"))
		}
		if strings.Contains(rec.Body.String(), "<script>") || strings.Contains(rec.Body.String(), "UPPERCASE") || strings.Contains(rec.Body.String(), "_hidden") {
			t.Errorf("GET %s reflected invalid index in error body: %s", p, rec.Body.String())
		}
	}

	// Encoded RawPath traversal on fixed and index search routes -> 400 + search_path_probe
	for _, tc := range []struct {
		path    string
		rawPath string
	}{
		{"/_cluster/health", "/_cluster/..%2fhealth"},
		{"/audit-logs/_search", "/..%2faudit-logs/_search"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.URL.RawPath = tc.rawPath
		req.RemoteAddr = "198.51.100.81:51234"
		req.Header.Set("User-Agent", "search-probe/1.0")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
			t.Errorf("encoded RawPath %s (%s): code=%d hdr=%q, want 400 / Elasticsearch", tc.path, tc.rawPath, rec.Code, rec.Header().Get("X-Elastic-Product"))
		}
	}

	// 2. 405 Method Not Allowed + Allow header + search_decoy_probe
	for _, tc := range []struct {
		method    string
		path      string
		wantAllow string
	}{
		{http.MethodPost, "/_cluster/health", "GET, HEAD"},
		{http.MethodDelete, "/_cat/indices", "GET, HEAD"},
		{http.MethodPut, "/_cat/nodes", "GET, HEAD"},
		{http.MethodPost, "/_mapping", "GET, HEAD"},
		{http.MethodDelete, "/_search", "GET, HEAD, POST"},
		{http.MethodPut, "/audit-2026/_search", "GET, HEAD, POST"},
	} {
		rec := doReq(s, tc.method, tc.path, "198.51.100.82", "search-probe/1.0", nil, "")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != tc.wantAllow || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
			t.Errorf("%s %s: code=%d allow=%q hdr=%q, want 405 / %q / Elasticsearch",
				tc.method, tc.path, rec.Code, rec.Header().Get("Allow"), rec.Header().Get("X-Elastic-Product"), tc.wantAllow)
		}
	}

	// 3. 413 Request Entity Too Large (> 32 KiB) + search_body_oversize
	oversizeBody := `{"query":{"match":{"msg":"` + strings.Repeat("A", maxBodyParseBytes+128) + `"}}}`
	for _, p := range []string{"/_search", "/audit-2026/_search"} {
		rec := doReq(s, http.MethodPost, p, "198.51.100.83", "search-probe/1.0",
			map[string]string{"Content-Type": "application/json"}, oversizeBody)
		if rec.Code != http.StatusRequestEntityTooLarge || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
			t.Errorf("oversized POST %s: code=%d hdr=%q, want 413 / Elasticsearch", p, rec.Code, rec.Header().Get("X-Elastic-Product"))
		}
	}

	// 4. 400 Non-JSON-object POST body + search_query_probe
	for _, p := range []string{"/_search", "/audit-2026/_search"} {
		for _, badBody := range []string{"", "{broken-json", `["array"]`, `"just-a-string"`, `12345`, `null`} {
			rec := doReq(s, http.MethodPost, p, "198.51.100.84", "search-probe/1.0",
				map[string]string{"Content-Type": "application/json"}, badBody)
			if rec.Code != http.StatusBadRequest || rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
				t.Errorf("POST %s body=%q: code=%d hdr=%q, want 400 / Elasticsearch", p, badBody, rec.Code, rec.Header().Get("X-Elastic-Product"))
			}
		}
	}

	// 5. Verify all 4 exploit probe categories were emitted as signals
	seenActions := map[string]bool{}
	for _, sig := range store.SignalsAfter(0).Items {
		if sig.Rule == engine.SignalExploitProbeCaptured {
			for _, ev := range sig.Evidence {
				seenActions[ev.Action] = true
			}
		}
	}
	for _, wantAction := range []string{"search_path_probe", "search_decoy_probe", "search_body_oversize", "search_query_probe"} {
		if !seenActions[wantAction] {
			t.Errorf("missing expected exploit_probe_captured action %q (seen: %+v)", wantAction, seenActions)
		}
	}
}

func TestSearchDecoyReservedSegmentsPresetsZeroCollisionAndOpSec(t *testing.T) {
	// 1. All 12 reserved top-level segments MUST be rejected by validSearchIndex and NEVER intercepted by C7!
	s, store := newTestSite(t, nil)
	reserved := []string{"s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws"}
	for _, seg := range reserved {
		if validSearchIndex(seg) {
			t.Fatalf("validSearchIndex(%q) = true, want false", seg)
		}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			body := ""
			hdrs := map[string]string(nil)
			if method == http.MethodPost {
				body = `{}`
				hdrs = map[string]string{"Content-Type": "application/json"}
			}
			rec := doReq(s, method, "/"+seg+"/_search", "198.51.100.85", "collision-check/1.0", hdrs, body)
			if rec.Header().Get("X-Elastic-Product") != "" {
				t.Errorf("%s /%s/_search was wrongly intercepted by C7 search decoy (hdr=%q body=%s)",
					method, seg, rec.Header().Get("X-Elastic-Product"), rec.Body.String())
			}
			if seg == "s3" && method == http.MethodGet {
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Header().Get("Content-Type"), "application/xml") || !strings.Contains(rec.Body.String(), "InvalidBucketName") {
					t.Errorf("GET /s3/_search should stay in C3 S3 labyrinth: code=%d ct=%q body=%s",
						rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
				}
			}
		}
	}
	// Multi-segment under reserved prefixes must also never increment SearchProbes.
	for _, p := range []string{"/s3/helios-ops-vault-prod-01/_search", "/api/v1/_search", "/v1/secret/_search"} {
		rec := doReq(s, http.MethodGet, p, "198.51.100.85", "collision-check/1.0", nil, "")
		if rec.Header().Get("X-Elastic-Product") != "" {
			t.Errorf("GET %s was wrongly intercepted by C7", p)
		}
	}
	if got := store.Snapshot().Total.SearchProbes; got != 0 {
		t.Fatalf("reserved top-level segments incremented SearchProbes=%d, want 0", got)
	}

	// 2. All 4 industry presets' custom_lures suffer ZERO collision with C7.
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
		ps, err := engine.New(pw, engine.Defaults(), engine.Options{InstanceSecret: []byte("preset-search-test-secret-32byte")})
		if err != nil {
			t.Fatal(err)
		}
		pSite := New(ps)
		for _, lure := range pw.CustomLures() {
			rec := doReq(pSite, http.MethodGet, lure.Path, "198.51.100.86", "curl/8.7.1", nil, "")
			if rec.Code != http.StatusOK || rec.Header().Get("X-Elastic-Product") != "" {
				t.Errorf("preset %s custom_lure %s: code=%d esHdr=%q", pf, lure.Path, rec.Code, rec.Header().Get("X-Elastic-Product"))
			}
		}
		if ps.Snapshot().Total.SearchProbes != 0 {
			t.Errorf("preset %s custom_lures collided with C7: SearchProbes=%d", pf, ps.Snapshot().Total.SearchProbes)
		}
		_ = ps.Close()
	}

	// 3. Custom profile OpSec: ZERO leakage of the 5 forbidden words across all C7 endpoints and error paths.
	customJSON := []byte(`{
		"version": "kestrel-v61",
		"product": "Kestrel Bank Ops",
		"org": "Kestrel Financial",
		"domain": "core.kestrel.internal",
		"server_header": "envoy/1.31",
		"token_prefix": "ksk",
		"seed": 88610,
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
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("custom-search-opsec-secret-01234"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	forbidden := []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"}
	for _, tc := range []struct {
		method   string
		path     string
		body     string
		wantCode int
	}{
		{http.MethodGet, "/_cluster/health", "", http.StatusOK},
		{http.MethodGet, "/_cat/indices", "", http.StatusOK},
		{http.MethodGet, "/_cat/indices?v", "", http.StatusOK},
		{http.MethodGet, "/_cat/indices?format=json", "", http.StatusOK},
		{http.MethodGet, "/_cat/nodes", "", http.StatusOK},
		{http.MethodGet, "/_cat/nodes?format=json", "", http.StatusOK},
		{http.MethodGet, "/_mapping", "", http.StatusOK},
		{http.MethodGet, "/_search", "", http.StatusOK},
		{http.MethodPost, "/_search", `{"query":{"match_all":{}}}`, http.StatusOK},
		{http.MethodPost, "/core-audit-2026.12/_search", `{}`, http.StatusOK},
		{http.MethodGet, "/../_search", "", http.StatusBadRequest},
		{http.MethodDelete, "/_cluster/health", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_search", `{bad`, http.StatusBadRequest},
	} {
		hdrs := map[string]string{}
		if tc.method == http.MethodPost {
			hdrs["Content-Type"] = "application/json"
		}
		rec := doReq(cSite, tc.method, tc.path, "198.51.100.87", "probe/1.0", hdrs, tc.body)
		if rec.Code != tc.wantCode {
			t.Fatalf("%s %s: code=%d, want %d (body=%s)", tc.method, tc.path, rec.Code, tc.wantCode, rec.Body.String())
		}
		lowerBody := strings.ToLower(rec.Body.String())
		for _, bad := range forbidden {
			if strings.Contains(lowerBody, bad) {
				t.Fatalf("%s %s leaked OpSec marker %q under custom profile:\n%s", tc.method, tc.path, bad, rec.Body.String())
			}
		}
		for k, vals := range rec.Header() {
			for _, v := range vals {
				lv := strings.ToLower(k + ": " + v)
				for _, bad := range forbidden {
					if strings.Contains(lv, bad) {
						t.Fatalf("%s %s leaked OpSec marker %q in header %s: %s", tc.method, tc.path, bad, k, v)
					}
				}
			}
		}
	}
}
