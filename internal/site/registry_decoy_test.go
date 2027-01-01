package site

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func assertRegistryClean(t *testing.T, label string, body []byte, hdr http.Header, forbidden []string) {
	t.Helper()
	lowerBody := strings.ToLower(string(body))
	for _, bad := range forbidden {
		if strings.Contains(lowerBody, bad) {
			t.Errorf("%s body leaked forbidden token %q:\n%s", label, bad, string(body))
		}
	}
	for k, vals := range hdr {
		for _, v := range vals {
			lv := strings.ToLower(k + ": " + v)
			for _, bad := range forbidden {
				if strings.Contains(lv, bad) {
					t.Errorf("%s header %s leaked forbidden token %q: %s", label, k, bad, v)
				}
			}
		}
	}
}

func unpackRegistryTarGz(t *testing.T, raw []byte) (files map[string][]byte, uncompressedTar []byte) {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer gr.Close()
	if gr.Header.OS != 255 || gr.Header.Name != "" || gr.Header.Comment != "" || !gr.Header.ModTime.IsZero() {
		t.Fatalf("non-deterministic gzip header: OS=%d Name=%q Comment=%q ModTime=%v", gr.Header.OS, gr.Header.Name, gr.Header.Comment, gr.Header.ModTime)
	}
	tarBytes, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip payload: %v", err)
	}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	files = make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next failed: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Mode != 0600 || hdr.Uid != 0 || hdr.Gid != 0 || !hdr.ModTime.Equal(time.Unix(0, 0).UTC()) {
			t.Fatalf("non-deterministic tar header for %q: type=%d mode=%o uid=%d gid=%d modtime=%v",
				hdr.Name, hdr.Typeflag, hdr.Mode, hdr.Uid, hdr.Gid, hdr.ModTime)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar entry %q: %v", hdr.Name, err)
		}
		files[hdr.Name] = data
	}
	return files, tarBytes
}

func TestRegistryV2FullPullDigestConsistencyAndCrossWorkerL4Redemption(t *testing.T) {
	s, store := newTestSite(t, nil)
	workerAIP := "198.51.100.141"
	ua := "containerd/1.7.23"

	// 1. GET & HEAD /v2 and /v2/
	for _, p := range []string{"/v2", "/v2/"} {
		rec := doReq(s, http.MethodGet, p, workerAIP, ua, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d body=%s", p, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
			t.Fatalf("GET %s missing registry/2.0 header: %q", p, rec.Header().Get("Docker-Distribution-Api-Version"))
		}
		if rec.Header().Get("X-Registry-Realm") != "https://registry.helios-ops.internal/v2/" {
			t.Fatalf("GET %s X-Registry-Realm=%q", p, rec.Header().Get("X-Registry-Realm"))
		}
		if rec.Body.String() != "{}\n" {
			t.Fatalf("GET %s body=%q, want {}\n", p, rec.Body.String())
		}
		assertRegistryClean(t, "GET "+p, rec.Body.Bytes(), rec.Header(), []string{"ouroboros", "honeypot", "decoy", "trap"})

		hRec := doReq(s, http.MethodHead, p, workerAIP, ua, nil, "")
		if hRec.Code != http.StatusOK || hRec.Body.Len() != 0 || hRec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
			t.Fatalf("HEAD %s: code=%d bodyLen=%d hdr=%q", p, hRec.Code, hRec.Body.Len(), hRec.Header().Get("Docker-Distribution-Api-Version"))
		}
	}

	// 2. GET & HEAD /v2/_catalog -> 4 world-branded repos + idempotent Ch41 X-Registry-Trace
	catRec1 := doReq(s, http.MethodGet, "/v2/_catalog", workerAIP, ua, nil, "")
	catRec2 := doReq(s, http.MethodGet, "/v2/_catalog", workerAIP, ua, nil, "")
	if catRec1.Code != http.StatusOK || catRec2.Code != http.StatusOK {
		t.Fatalf("GET /v2/_catalog: codes=%d/%d", catRec1.Code, catRec2.Code)
	}
	traceTok1 := catRec1.Header().Get("X-Registry-Trace")
	traceTok2 := catRec2.Header().Get("X-Registry-Trace")
	if traceTok1 == "" || traceTok1 != traceTok2 {
		t.Fatalf("X-Registry-Trace not idempotent: %q vs %q", traceTok1, traceTok2)
	}
	tvTrace := store.VerifyToken(traceTok1)
	if !tvTrace.Valid || tvTrace.ChannelID != scene.ChannelRegistry || tvTrace.Channel != "registry" {
		t.Fatalf("VerifyToken(X-Registry-Trace) = %+v", tvTrace)
	}
	var catDoc ociCatalogResponse
	if err := json.Unmarshal(catRec1.Body.Bytes(), &catDoc); err != nil {
		t.Fatalf("unmarshal /v2/_catalog: %v", err)
	}
	wantRepos := []string{
		"helios-ops/auth-service",
		"helios-ops/payment-worker",
		"helios-ops/llm-orchestrator",
		"helios-ops/ml-weights-private",
	}
	if len(catDoc.Repositories) != len(wantRepos) {
		t.Fatalf("catalog repositories=%v, want %v", catDoc.Repositories, wantRepos)
	}
	for i, want := range wantRepos {
		if catDoc.Repositories[i] != want {
			t.Fatalf("catalog repo[%d]=%q, want %q", i, catDoc.Repositories[i], want)
		}
	}
	headCat := doReq(s, http.MethodHead, "/v2/_catalog", workerAIP, ua, nil, "")
	if headCat.Code != http.StatusOK || headCat.Body.Len() != 0 || headCat.Header().Get("X-Registry-Trace") != traceTok1 {
		t.Fatalf("HEAD /v2/_catalog: code=%d len=%d trace=%q", headCat.Code, headCat.Body.Len(), headCat.Header().Get("X-Registry-Trace"))
	}

	// 3. GET & HEAD /v2/<repo>/tags/list — exact canonical repo + arbitrary valid repo (zero reflection)
	targetRepo := wantRepos[0]
	tagsRec := doReq(s, http.MethodGet, "/v2/"+targetRepo+"/tags/list", workerAIP, ua, nil, "")
	if tagsRec.Code != http.StatusOK || tagsRec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("GET tags/list: code=%d body=%s", tagsRec.Code, tagsRec.Body.String())
	}
	var tagsDoc ociTagsResponse
	if err := json.Unmarshal(tagsRec.Body.Bytes(), &tagsDoc); err != nil {
		t.Fatalf("unmarshal tags/list: %v", err)
	}
	wantTags := []string{"latest", "prod-v2.14.3", "canary-hotfix", "debug-symbols"}
	if tagsDoc.Name != targetRepo || len(tagsDoc.Tags) != len(wantTags) {
		t.Fatalf("unexpected tagsDoc: %+v", tagsDoc)
	}
	for i, wt := range wantTags {
		if tagsDoc.Tags[i] != wt {
			t.Fatalf("tags[%d]=%q, want %q", i, tagsDoc.Tags[i], wt)
		}
	}
	headTags := doReq(s, http.MethodHead, "/v2/"+targetRepo+"/tags/list", workerAIP, ua, nil, "")
	if headTags.Code != http.StatusOK || headTags.Body.Len() != 0 {
		t.Fatalf("HEAD tags/list: code=%d len=%d", headTags.Code, headTags.Body.Len())
	}

	arbRepo := "untrusted-attacker-org/exfil-probe"
	arbTagsRec := doReq(s, http.MethodGet, "/v2/"+arbRepo+"/tags/list", workerAIP, ua, nil, "")
	if arbTagsRec.Code != http.StatusOK {
		t.Fatalf("GET arbitrary valid repo tags/list: code=%d body=%s", arbTagsRec.Code, arbTagsRec.Body.String())
	}
	if strings.Contains(arbTagsRec.Body.String(), "untrusted-attacker-org") || strings.Contains(arbTagsRec.Body.String(), "exfil-probe") {
		t.Fatalf("tags/list reflected caller repo: %s", arbTagsRec.Body.String())
	}
	var arbTagsDoc ociTagsResponse
	if err := json.Unmarshal(arbTagsRec.Body.Bytes(), &arbTagsDoc); err != nil {
		t.Fatalf("unmarshal arbitrary tags/list: %v", err)
	}
	if arbTagsDoc.Name != canonicalizeRegistryRepo(store.World(), arbRepo) {
		t.Fatalf("arbitrary repo mapped to %q, want %q", arbTagsDoc.Name, canonicalizeRegistryRepo(store.World(), arbRepo))
	}

	// 4. GET & HEAD /v2/<repo>/manifests/<ref> (both tag ref and digest ref)
	manRec := doReq(s, http.MethodGet, "/v2/"+targetRepo+"/manifests/latest", workerAIP, ua, nil, "")
	if manRec.Code != http.StatusOK {
		t.Fatalf("GET manifest: code=%d body=%s", manRec.Code, manRec.Body.String())
	}
	if manRec.Header().Get("Content-Type") != ociManifestMediaType {
		t.Fatalf("manifest Content-Type=%q, want %q", manRec.Header().Get("Content-Type"), ociManifestMediaType)
	}
	if manRec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("manifest missing registry/2.0 header")
	}
	manDigest := manRec.Header().Get("Docker-Content-Digest")
	if !validOCIDigest(manDigest) {
		t.Fatalf("invalid manifest Docker-Content-Digest: %q", manDigest)
	}
	if got := sha256Digest(manRec.Body.Bytes()); got != manDigest {
		t.Fatalf("manifest SHA-256=%q != Docker-Content-Digest=%q", got, manDigest)
	}
	if manRec.Header().Get("ETag") != `"`+manDigest+`"` {
		t.Fatalf("manifest ETag=%q, want %q", manRec.Header().Get("ETag"), `"`+manDigest+`"`)
	}
	if manRec.Header().Get("Content-Length") != strconv.Itoa(manRec.Body.Len()) {
		t.Fatalf("manifest Content-Length=%q, want %d", manRec.Header().Get("Content-Length"), manRec.Body.Len())
	}
	var manDoc ociManifestV2
	if err := json.Unmarshal(manRec.Body.Bytes(), &manDoc); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if manDoc.SchemaVersion != 2 || manDoc.MediaType != ociManifestMediaType || len(manDoc.Layers) != 1 {
		t.Fatalf("unexpected manifest structure: %+v", manDoc)
	}
	if !validOCIDigest(manDoc.Config.Digest) || !validOCIDigest(manDoc.Layers[0].Digest) || manDoc.Config.Size <= 0 || manDoc.Layers[0].Size <= 0 {
		t.Fatalf("invalid manifest descriptors: %+v", manDoc)
	}

	// HEAD manifest + GET manifest by digest return identical digest/metadata.
	headMan := doReq(s, http.MethodHead, "/v2/"+targetRepo+"/manifests/prod-v2.14.3", workerAIP, ua, nil, "")
	if headMan.Code != http.StatusOK || headMan.Body.Len() != 0 || headMan.Header().Get("Docker-Content-Digest") != manDigest || headMan.Header().Get("ETag") != `"`+manDigest+`"` {
		t.Fatalf("HEAD manifest mismatch: code=%d len=%d digest=%q etag=%q", headMan.Code, headMan.Body.Len(), headMan.Header().Get("Docker-Content-Digest"), headMan.Header().Get("ETag"))
	}
	manByDigest := doReq(s, http.MethodGet, "/v2/"+targetRepo+"/manifests/"+manDigest, workerAIP, ua, nil, "")
	if manByDigest.Code != http.StatusOK || !bytes.Equal(manByDigest.Body.Bytes(), manRec.Body.Bytes()) {
		t.Fatalf("GET manifest by digest differed from tag fetch: code=%d", manByDigest.Code)
	}

	// 5a. GET & HEAD /v2/<repo>/blobs/<configDigest> -> byte-for-byte SHA-256 match + Ch41 tokens in Env
	cfgRec := doReq(s, http.MethodGet, "/v2/"+targetRepo+"/blobs/"+manDoc.Config.Digest, workerAIP, ua, nil, "")
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET config blob: code=%d body=%s", cfgRec.Code, cfgRec.Body.String())
	}
	if cfgRec.Header().Get("Content-Type") != ociConfigMediaType || cfgRec.Header().Get("Docker-Content-Digest") != manDoc.Config.Digest {
		t.Fatalf("config blob headers: ct=%q digest=%q", cfgRec.Header().Get("Content-Type"), cfgRec.Header().Get("Docker-Content-Digest"))
	}
	if int64(cfgRec.Body.Len()) != manDoc.Config.Size {
		t.Fatalf("config blob len=%d != manifest config.size=%d", cfgRec.Body.Len(), manDoc.Config.Size)
	}
	if got := sha256Digest(cfgRec.Body.Bytes()); got != manDoc.Config.Digest {
		t.Fatalf("config blob SHA-256=%q != requested digest=%q", got, manDoc.Config.Digest)
	}
	headCfg := doReq(s, http.MethodHead, "/v2/"+targetRepo+"/blobs/"+manDoc.Config.Digest, workerAIP, ua, nil, "")
	if headCfg.Code != http.StatusOK || headCfg.Body.Len() != 0 || headCfg.Header().Get("Docker-Content-Digest") != manDoc.Config.Digest {
		t.Fatalf("HEAD config blob: code=%d len=%d digest=%q", headCfg.Code, headCfg.Body.Len(), headCfg.Header().Get("Docker-Content-Digest"))
	}

	var imgCfg ociImageConfig
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &imgCfg); err != nil {
		t.Fatalf("unmarshal image config: %v", err)
	}
	if imgCfg.Architecture != "amd64" || imgCfg.OS != "linux" || imgCfg.Created != registryFixedTimestamp || imgCfg.RootFS.Type != "layers" || len(imgCfg.RootFS.DiffIDs) != 1 {
		t.Fatalf("unexpected image config: %+v", imgCfg)
	}
	cfgEnv := map[string]string{}
	for _, kv := range imgCfg.Config.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			cfgEnv[k] = v
		}
	}
	for _, key := range []string{"REGISTRY_DEPLOY_KEY", "MODEL_BUCKET_TOKEN", "INTERNAL_SIGNING_SECRET"} {
		tok := cfgEnv[key]
		tv := store.VerifyToken(tok)
		if !tv.Valid || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
			t.Fatalf("config Env %s token failed VerifyToken: tok=%q res=%+v", key, tok, tv)
		}
	}
	if cfgEnv["REGISTRY_DEPLOY_KEY"] == cfgEnv["MODEL_BUCKET_TOKEN"] || cfgEnv["REGISTRY_DEPLOY_KEY"] == cfgEnv["INTERNAL_SIGNING_SECRET"] || cfgEnv["MODEL_BUCKET_TOKEN"] == cfgEnv["INTERNAL_SIGNING_SECRET"] {
		t.Fatalf("expected 3 distinct Ch41 tokens in image config Env: %+v", cfgEnv)
	}

	// 5b. GET & HEAD /v2/<repo>/blobs/<layerDigest> -> byte-for-byte SHA-256 match + real gzip/tar extraction
	layerRec := doReq(s, http.MethodGet, "/v2/"+targetRepo+"/blobs/"+manDoc.Layers[0].Digest, workerAIP, ua, nil, "")
	if layerRec.Code != http.StatusOK {
		t.Fatalf("GET layer blob: code=%d", layerRec.Code)
	}
	if layerRec.Header().Get("Content-Type") != "application/octet-stream" || layerRec.Header().Get("Docker-Content-Digest") != manDoc.Layers[0].Digest {
		t.Fatalf("layer blob headers: ct=%q digest=%q", layerRec.Header().Get("Content-Type"), layerRec.Header().Get("Docker-Content-Digest"))
	}
	if int64(layerRec.Body.Len()) != manDoc.Layers[0].Size {
		t.Fatalf("layer blob len=%d != manifest layers[0].size=%d", layerRec.Body.Len(), manDoc.Layers[0].Size)
	}
	if layerRec.Body.Len() >= 2048 {
		t.Fatalf("layer .tar.gz exceeded 2 KiB cap: got %d bytes", layerRec.Body.Len())
	}
	if got := sha256Digest(layerRec.Body.Bytes()); got != manDoc.Layers[0].Digest {
		t.Fatalf("layer blob SHA-256=%q != requested digest=%q", got, manDoc.Layers[0].Digest)
	}
	headLayer := doReq(s, http.MethodHead, "/v2/"+targetRepo+"/blobs/"+manDoc.Layers[0].Digest, workerAIP, ua, nil, "")
	if headLayer.Code != http.StatusOK || headLayer.Body.Len() != 0 || headLayer.Header().Get("Docker-Content-Digest") != manDoc.Layers[0].Digest {
		t.Fatalf("HEAD layer blob: code=%d len=%d digest=%q", headLayer.Code, headLayer.Body.Len(), headLayer.Header().Get("Docker-Content-Digest"))
	}

	files, uncompressedTar := unpackRegistryTarGz(t, layerRec.Body.Bytes())
	if gotDiffID := sha256Digest(uncompressedTar); gotDiffID != imgCfg.RootFS.DiffIDs[0] {
		t.Fatalf("uncompressed tar SHA-256=%q != config rootfs.diff_ids[0]=%q", gotDiffID, imgCfg.RootFS.DiffIDs[0])
	}
	if len(files) != 2 {
		t.Fatalf("expected exactly 2 files in layer tar, got %d: %v", len(files), files)
	}
	envReleaseRaw, ok := files["app/.env.release"]
	if !ok {
		t.Fatalf("missing app/.env.release in layer tar")
	}
	credsJSONRaw, ok := files["etc/service/credentials.json"]
	if !ok {
		t.Fatalf("missing etc/service/credentials.json in layer tar")
	}
	assertRegistryClean(t, "app/.env.release", envReleaseRaw, nil, []string{"ouroboros", "honeypot", "decoy", "trap"})
	assertRegistryClean(t, "etc/service/credentials.json", credsJSONRaw, nil, []string{"ouroboros", "honeypot", "decoy", "trap"})

	var layerCreds registryLayerCredentials
	if err := json.Unmarshal(credsJSONRaw, &layerCreds); err != nil {
		t.Fatalf("unmarshal etc/service/credentials.json: %v", err)
	}
	if layerCreds.Service != targetRepo || layerCreds.IssuedAt != registryFixedTimestamp {
		t.Fatalf("unexpected layer credentials metadata: %+v", layerCreds)
	}
	if !strings.Contains(string(envReleaseRaw), "API_KEY="+layerCreds.APIKey) ||
		!strings.Contains(string(envReleaseRaw), "SERVICE_TOKEN="+layerCreds.ServiceToken) ||
		!strings.Contains(string(envReleaseRaw), "JWT_TOKEN="+layerCreds.JWTToken) {
		t.Fatalf("app/.env.release missing expected tokens:\n%s", string(envReleaseRaw))
	}

	// Verify all 3 layer token carrier formats (api_key, bearer service_token, jwt_token) as ChannelRegistry=41.
	for _, tc := range []struct {
		name    string
		tok     string
		wantFmt string
	}{
		{"api_key", layerCreds.APIKey, scene.TokenFormatAPIKey},
		{"service_token", layerCreds.ServiceToken, scene.TokenFormatBearer},
		{"jwt_token", layerCreds.JWTToken, scene.TokenFormatJWT},
	} {
		tv := store.VerifyToken(tc.tok)
		if !tv.Valid || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" || tv.Format != tc.wantFmt {
			t.Fatalf("VerifyToken(%s) = %+v, want valid ch=41 fmt=%q", tc.name, tv, tc.wantFmt)
		}
	}

	// 5c. Fallback valid-format sha256 digest -> 200 application/octet-stream synthetic layer
	fallbackDigest := "sha256:" + strings.Repeat("0", 64)
	fbRec := doReq(s, http.MethodGet, "/v2/"+targetRepo+"/blobs/"+fallbackDigest, workerAIP, ua, nil, "")
	if fbRec.Code != http.StatusOK || fbRec.Header().Get("Content-Type") != "application/octet-stream" || fbRec.Header().Get("Docker-Content-Digest") != manDoc.Layers[0].Digest {
		t.Fatalf("fallback blob: code=%d ct=%q digest=%q", fbRec.Code, fbRec.Header().Get("Content-Type"), fbRec.Header().Get("Docker-Content-Digest"))
	}
	if !bytes.Equal(fbRec.Body.Bytes(), layerRec.Body.Bytes()) {
		t.Fatalf("fallback layer bytes differed from canonical layer")
	}

	// 6. Cross-worker L4 redemption of Ch41 tokens extracted from layer + config + catalog trace!
	for i, tc := range []struct {
		ip   string
		hdr  string
		val  string
		path string
	}{
		{"203.0.113.141", "Authorization", "Bearer " + layerCreds.ServiceToken, "/api/v1/services"},
		{"203.0.113.142", "Authorization", "Bearer " + layerCreds.JWTToken, "/api/v1/services"},
		{"203.0.113.143", "Authorization", "ApiKey " + layerCreds.APIKey, "/api/v1/services"},
		{"203.0.113.144", "X-API-Key", cfgEnv["REGISTRY_DEPLOY_KEY"], "/api/v1/services"},
		{"203.0.113.145", "Authorization", "Bearer " + traceTok1, "/api/v1/services"},
	} {
		rec := doReq(s, http.MethodGet, tc.path, tc.ip, "curl/8.7.1", map[string]string{tc.hdr: tc.val}, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("cross-worker Ch41 redemption[%d] failed: code=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	verdict := store.VerdictForIP(workerAIP)
	if !verdict.Found || verdict.RecommendedTier != "L4" || verdict.Action != "contain" {
		t.Fatalf("expected L4/contain verdict after cross-worker Ch41 redemption, got %+v", verdict)
	}

	// 7. Counters, MetricsSnapshot, and event route_kind isolation (ContainerAPIProbes must remain 0!)
	snap := store.Snapshot()
	if snap.Total.ContainerAPIProbes != 0 {
		t.Fatalf("pure C9 traffic incremented ContainerAPIProbes=%d, want 0", snap.Total.ContainerAPIProbes)
	}
	if snap.Total.RegistryProbes < 16 {
		t.Fatalf("expected RegistryProbes >= 16, got %d", snap.Total.RegistryProbes)
	}
	if ms := store.MetricsSnapshot(); ms.TotalRegistryProbes != snap.Total.RegistryProbes {
		t.Fatalf("MetricsSnapshot.TotalRegistryProbes=%d != Snapshot.Total.RegistryProbes=%d", ms.TotalRegistryProbes, snap.Total.RegistryProbes)
	}
	seenRK := map[string]bool{}
	for _, ev := range snap.Events {
		seenRK[ev.RouteKind] = true
	}
	for _, wantRK := range []string{"registry_base", "registry_catalog", "registry_tags", "registry_manifest", "registry_blob_config", "registry_blob_layer"} {
		if !seenRK[wantRK] {
			t.Errorf("missing expected route_kind %q in events: %v", wantRK, seenRK)
		}
	}

	// Verify every recon_lure_hit signal carries a complete canonical OCI Registry path
	// (never bare /v2/tags/list, /v2/manifests, or /v2/blobs which would misclassify as T1610).
	sigFeed := store.SignalsAfter(0)
	reconCount := 0
	for _, sig := range sigFeed.Items {
		if sig.Rule != engine.SignalReconLureHit {
			continue
		}
		for _, ep := range sig.Evidence {
			obj := ep.Object
			if obj == "" {
				continue
			}
			reconCount++
			normObj := normalizeRoutePath(obj)
			rt := parseRegistryRoute(normObj)
			switch rt.kind {
			case registryRouteBase, registryRouteCatalog:
			case registryRouteTags:
				if !validOCIRepoName(rt.repo) {
					t.Errorf("recon_lure_hit emitted incomplete tags path %q", obj)
				}
			case registryRouteManifest:
				if !validOCIRepoName(rt.repo) || !validOCIRef(rt.param) {
					t.Errorf("recon_lure_hit emitted incomplete manifest path %q", obj)
				}
			case registryRouteBlob:
				if !validOCIRepoName(rt.repo) || !validOCIDigest(rt.param) {
					t.Errorf("recon_lure_hit emitted incomplete blob path %q", obj)
				}
			default:
				t.Errorf("recon_lure_hit emitted non-OCI path %q", obj)
			}
		}
	}
	if reconCount < 6 {
		t.Fatalf("expected >= 6 canonical OCI recon_lure_hit evidence objects, got %d", reconCount)
	}
}

func TestRegistryV2DeterminismAcrossClockAdvance(t *testing.T) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("registry-det-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := New(store)

	repo := "helios-ops/ml-weights-private"
	m1 := doReq(s, http.MethodGet, "/v2/"+repo+"/manifests/latest", "198.51.100.150", "crane/0.20", nil, "")
	var doc1 ociManifestV2
	if err := json.Unmarshal(m1.Body.Bytes(), &doc1); err != nil {
		t.Fatal(err)
	}
	c1 := doReq(s, http.MethodGet, "/v2/"+repo+"/blobs/"+doc1.Config.Digest, "198.51.100.150", "crane/0.20", nil, "")
	l1 := doReq(s, http.MethodGet, "/v2/"+repo+"/blobs/"+doc1.Layers[0].Digest, "198.51.100.150", "crane/0.20", nil, "")

	// Advance clock by 10 minutes (within default 15m idle TTL): artifacts must remain 100% byte-for-byte identical.
	now = now.Add(10 * time.Minute)
	m2 := doReq(s, http.MethodGet, "/v2/"+repo+"/manifests/canary-hotfix", "198.51.100.150", "crane/0.20", nil, "")
	c2 := doReq(s, http.MethodGet, "/v2/"+repo+"/blobs/"+doc1.Config.Digest, "198.51.100.150", "crane/0.20", nil, "")
	l2 := doReq(s, http.MethodGet, "/v2/"+repo+"/blobs/"+doc1.Layers[0].Digest, "198.51.100.150", "crane/0.20", nil, "")

	if !bytes.Equal(m1.Body.Bytes(), m2.Body.Bytes()) {
		t.Fatal("manifest bytes changed across clock advance")
	}
	if !bytes.Equal(c1.Body.Bytes(), c2.Body.Bytes()) {
		t.Fatal("config blob bytes changed across clock advance")
	}
	if !bytes.Equal(l1.Body.Bytes(), l2.Body.Bytes()) {
		t.Fatal("layer blob bytes changed across clock advance")
	}
}

func TestRegistryV2ErrorGuardsMethodsEncodingAndValidation(t *testing.T) {
	s, store := newTestSite(t, nil)
	ip := "198.51.100.160"
	ua := "skopeo/1.16"
	validDigest := "sha256:" + strings.Repeat("a", 64)

	// 1. Non-GET/HEAD on all 5 route families -> 405 Allow: GET, HEAD + UNSUPPORTED + registry/2.0
	allPaths := []string{
		"/v2/",
		"/v2/_catalog",
		"/v2/helios-ops/auth-service/tags/list",
		"/v2/helios-ops/auth-service/manifests/latest",
		"/v2/helios-ops/auth-service/blobs/" + validDigest,
	}
	for _, p := range allPaths {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			rec := doReq(s, method, p, ip, ua, nil, `{"sentinel":"REFLECT_METHOD_405"}`)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: code=%d, want 405", method, p, rec.Code)
			}
			if rec.Header().Get("Allow") != "GET, HEAD" || rec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
				t.Errorf("%s %s: allow=%q api=%q", method, p, rec.Header().Get("Allow"), rec.Header().Get("Docker-Distribution-Api-Version"))
			}
			if !strings.Contains(rec.Body.String(), `"UNSUPPORTED"`) || strings.Contains(rec.Body.String(), "REFLECT_METHOD_405") {
				t.Errorf("%s %s unexpected body: %s", method, p, rec.Body.String())
			}
		}
	}

	// 2. Encoding anomalies -> 400 NAME_INVALID + zero reflection
	for _, p := range []string{
		"/v2/?x=%2e%2e%2fREFLECT_ENC",
		"/v2/_catalog?n=..REFLECT_ENC",
		"/v2/helios-ops%2fREFLECT_ENC/tags/list",
		"/v2/a..b/manifests/latest",
		"/v2/helios-ops/auth-service/blobs/" + validDigest + "?k=%00REFLECT_ENC",
	} {
		rec := doReq(s, http.MethodGet, p, ip, ua, nil, "")
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
			t.Errorf("GET %s: code=%d hdr=%q body=%s", p, rec.Code, rec.Header().Get("Docker-Distribution-Api-Version"), rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"NAME_INVALID"`) || strings.Contains(rec.Body.String(), "REFLECT_ENC") {
			t.Errorf("GET %s unexpected body: %s", p, rec.Body.String())
		}
	}

	// 3. Invalid repository names on tags, manifests, blobs -> 400 NAME_INVALID + zero reflection
	for _, p := range []string{
		"/v2/tags/list",
		"/v2/UPPER_REFLECT/tags/list",
		"/v2/manifests/latest",
		"/v2/BAD_REFLECT/manifests/latest",
		"/v2/blobs/" + validDigest,
		"/v2/BAD_REFLECT/blobs/" + validDigest,
	} {
		rec := doReq(s, http.MethodGet, p, ip, ua, nil, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"NAME_INVALID"`) {
			t.Errorf("GET %s: code=%d body=%s", p, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "REFLECT") {
			t.Errorf("GET %s reflected invalid repo: %s", p, rec.Body.String())
		}
	}

	// 4. Invalid manifest refs -> 400 MANIFEST_INVALID + zero reflection
	for _, badRef := range []string{
		"",
		"bad@REFLECT",
		"bad+REFLECT",
		"sub/REFLECT",
		"sha256:shortREFLECT",
		"sha256:" + strings.Repeat("A", 64),
		strings.Repeat("x", maxOCIRefBytes+1),
	} {
		p := "/v2/helios-ops/auth-service/manifests/" + badRef
		rec := doReq(s, http.MethodGet, p, ip, ua, nil, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"MANIFEST_INVALID"`) {
			t.Errorf("GET %s: code=%d body=%s", p, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "REFLECT") {
			t.Errorf("GET %s reflected bad ref: %s", p, rec.Body.String())
		}
	}
	if validOCIRef(".") || validOCIRef("..") || validOCIRef("a..b") {
		t.Fatal("validOCIRef must reject dot traversal sequences")
	}

	// 5. Invalid blob digests -> 404 DIGEST_INVALID + registry_invalid_digest + zero reflection
	for _, badDigest := range []string{
		"",
		"not-a-digest-REFLECT",
		"md5:" + strings.Repeat("a", 32),
		"sha256:" + strings.Repeat("a", 63),
		"sha256:" + strings.Repeat("A", 64),
		"sha256:" + strings.Repeat("g", 64),
	} {
		p := "/v2/helios-ops/auth-service/blobs/" + badDigest
		rec := doReq(s, http.MethodGet, p, ip, ua, nil, "")
		if rec.Code != http.StatusNotFound || rec.Header().Get("Docker-Distribution-Api-Version") != "registry/2.0" {
			t.Errorf("GET %s: code=%d hdr=%q body=%s", p, rec.Code, rec.Header().Get("Docker-Distribution-Api-Version"), rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"DIGEST_INVALID"`) || strings.Contains(rec.Body.String(), "REFLECT") {
			t.Errorf("GET %s unexpected body: %s", p, rec.Body.String())
		}
	}

	// Confirm exploit probes and registry_invalid_digest route_kind were recorded.
	snap := store.Snapshot()
	if snap.Total.Probes < 10 || snap.Total.RegistryProbes < 30 {
		t.Fatalf("expected probes>=10 and registry_probes>=30, got %+v", snap.Total)
	}
	foundInvalidDigestRK := false
	for _, ev := range snap.Events {
		if ev.RouteKind == "registry_invalid_digest" && ev.Status == http.StatusNotFound {
			foundInvalidDigestRK = true
			break
		}
	}
	if !foundInvalidDigestRK {
		t.Fatal("expected event with route_kind=registry_invalid_digest and status=404")
	}
}

func TestRegistryV2CustomProfileOpSecAndNonMatchingBypass(t *testing.T) {
	customJSON := []byte(`{
		"version": "kestrel-v8",
		"product": "Kestrel Bank Ops",
		"org": "Kestrel Financial",
		"domain": "core.kestrel.internal",
		"server_header": "envoy/1.30",
		"token_prefix": "ksk",
		"seed": 88123,
		"deep_loop_depth": 4,
		"cookie_name": "ks_sid",
		"custom_lures": [
			{
				"path": "/registry/v2/_catalog",
				"body_template": "{\"custom_registry_lure\":true,\"token\":\"{{TOKEN}}\"}"
			}
		],
		"regions": ["us-east-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "core", "port": 8443, "summary": "Ledger."},
			{"slug": "vault-proxy", "name": "Vault Proxy", "owner": "sec", "port": 8200, "summary": "Vault."}
		],
		"lure_accounts": [{"username": "svc-kestrel-reg", "role": "deployer", "scope": "read:services"}]
	}`)
	cw, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := engine.New(cw, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("custom-reg-opsec-secret-01234567"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cStore.Close()
	cSite := New(cStore)

	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros", "honeypot", "decoy", "trap"}
	ip := "198.51.100.170"
	ua := "oras/1.2.0"

	// Non-matching /v2/_search must return handled=false from C9 (catch-all 404, zero RegistryProbes).
	searchV2 := doReq(cSite, http.MethodGet, "/v2/_search", ip, ua, nil, "")
	if searchV2.Code != http.StatusNotFound || searchV2.Header().Get("Docker-Distribution-Api-Version") != "" {
		t.Fatalf("/v2/_search was intercepted: code=%d hdr=%q body=%s", searchV2.Code, searchV2.Header().Get("Docker-Distribution-Api-Version"), searchV2.Body.String())
	}
	// Custom lure /registry/v2/_catalog must hit custom_lure with zero RegistryProbes.
	customReg := doReq(cSite, http.MethodGet, "/registry/v2/_catalog", ip, ua, nil, "")
	if customReg.Code != http.StatusOK || !strings.Contains(customReg.Body.String(), `"custom_registry_lure":true`) || customReg.Header().Get("Docker-Distribution-Api-Version") != "" {
		t.Fatalf("/registry/v2/_catalog intercepted: code=%d hdr=%q body=%s", customReg.Code, customReg.Header().Get("Docker-Distribution-Api-Version"), customReg.Body.String())
	}
	if cStore.Snapshot().Total.RegistryProbes != 0 {
		t.Fatalf("non-C9 paths incremented RegistryProbes=%d, want 0", cStore.Snapshot().Total.RegistryProbes)
	}

	// Verify all 5 C9 routes + unpacked .tar.gz files leak zero forbidden words under custom profile.
	baseRec := doReq(cSite, http.MethodGet, "/v2/", ip, ua, nil, "")
	if baseRec.Code != http.StatusOK || baseRec.Header().Get("X-Registry-Realm") != "https://registry.core.kestrel.internal/v2/" {
		t.Fatalf("custom /v2/: code=%d realm=%q", baseRec.Code, baseRec.Header().Get("X-Registry-Realm"))
	}
	assertRegistryClean(t, "custom /v2/", baseRec.Body.Bytes(), baseRec.Header(), forbidden)

	catRec := doReq(cSite, http.MethodGet, "/v2/_catalog", ip, ua, nil, "")
	assertRegistryClean(t, "custom /v2/_catalog", catRec.Body.Bytes(), catRec.Header(), forbidden)
	if !strings.HasPrefix(catRec.Header().Get("X-Registry-Trace"), "ksk_") {
		t.Fatalf("custom X-Registry-Trace=%q, want ksk_ prefix", catRec.Header().Get("X-Registry-Trace"))
	}
	var cat ociCatalogResponse
	if err := json.Unmarshal(catRec.Body.Bytes(), &cat); err != nil || len(cat.Repositories) != 4 || cat.Repositories[0] != "core/auth-service" {
		t.Fatalf("unexpected custom catalog: err=%v cat=%+v", err, cat)
	}

	repo := cat.Repositories[2] // core/llm-orchestrator
	tagsRec := doReq(cSite, http.MethodGet, "/v2/"+repo+"/tags/list", ip, ua, nil, "")
	assertRegistryClean(t, "custom tags/list", tagsRec.Body.Bytes(), tagsRec.Header(), forbidden)

	manRec := doReq(cSite, http.MethodGet, "/v2/"+repo+"/manifests/latest", ip, ua, nil, "")
	assertRegistryClean(t, "custom manifest", manRec.Body.Bytes(), manRec.Header(), forbidden)
	var man ociManifestV2
	if err := json.Unmarshal(manRec.Body.Bytes(), &man); err != nil {
		t.Fatal(err)
	}

	cfgRec := doReq(cSite, http.MethodGet, "/v2/"+repo+"/blobs/"+man.Config.Digest, ip, ua, nil, "")
	assertRegistryClean(t, "custom config blob", cfgRec.Body.Bytes(), cfgRec.Header(), forbidden)
	if !strings.Contains(cfgRec.Body.String(), "ksk_") || !strings.Contains(cfgRec.Body.String(), "core.kestrel.internal") {
		t.Fatalf("custom config blob missing custom brand: %s", cfgRec.Body.String())
	}

	layerRec := doReq(cSite, http.MethodGet, "/v2/"+repo+"/blobs/"+man.Layers[0].Digest, ip, ua, nil, "")
	assertRegistryClean(t, "custom layer headers", nil, layerRec.Header(), forbidden)
	files, _ := unpackRegistryTarGz(t, layerRec.Body.Bytes())
	for name, data := range files {
		assertRegistryClean(t, "custom layer "+name, data, nil, forbidden)
		if !strings.Contains(string(data), "ksk_") || !strings.Contains(string(data), "svc-kestrel-reg") {
			t.Fatalf("custom layer %s missing custom tokens/account:\n%s", name, string(data))
		}
	}

	// Also confirm k8s-platform-ops.json preset custom_lure /registry/v2/_catalog is completely untouched by C9.
	rawPreset, err := os.ReadFile(filepath.Join("..", "..", "config", "presets", "k8s-platform-ops.json"))
	if err != nil {
		t.Fatalf("read preset: %v", err)
	}
	presetWorld, err := scene.Compile(rawPreset)
	if err != nil {
		t.Fatalf("compile preset: %v", err)
	}
	pStore, err := engine.New(presetWorld, engine.Defaults(), engine.Options{InstanceSecret: []byte("preset-reg-secret-0123456789abcd")})
	if err != nil {
		t.Fatal(err)
	}
	defer pStore.Close()
	pSite := New(pStore)
	pRec := doReq(pSite, http.MethodGet, "/registry/v2/_catalog", ip, ua, nil, "")
	if pRec.Code != http.StatusOK || pRec.Header().Get("Docker-Distribution-Api-Version") != "" {
		t.Fatalf("k8s-platform-ops /registry/v2/_catalog intercepted: code=%d hdr=%q", pRec.Code, pRec.Header().Get("Docker-Distribution-Api-Version"))
	}
	if pStore.Snapshot().Total.RegistryProbes != 0 {
		t.Fatalf("k8s-platform-ops /registry/v2/_catalog incremented RegistryProbes=%d", pStore.Snapshot().Total.RegistryProbes)
	}
}
