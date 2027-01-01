package site

import (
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

func newBenchSite(b *testing.B) (*Site, *engine.Store) {
	b.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		b.Fatal(err)
	}
	l := engine.Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	l.TrustProxy = true
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("bench-site-secret-0123456789abcd"),
		DeterministicIDs: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = store.Close() })
	return New(store), store
}

func bootstrapBenchSession(b *testing.B, s *Site) (token, secretID string) {
	b.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.RemoteAddr = "198.51.100.10:40000"
	req.Header.Set("User-Agent", "bench-worker-a/1.0")
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("GET /.env: status=%d", rec.Code)
	}
	var envTok string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_TOKEN=") {
			envTok = strings.TrimPrefix(line, "BOOTSTRAP_TOKEN=")
			break
		}
	}
	if envTok == "" {
		b.Fatal("missing BOOTSTRAP_TOKEN in /.env response")
	}

	exRec := httptest.NewRecorder()
	exReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/exchange", strings.NewReader(`{}`))
	exReq.RemoteAddr = "203.0.113.20:40001"
	exReq.Header.Set("User-Agent", "bench-worker-b/1.0")
	exReq.Header.Set("Authorization", "Bearer "+envTok)
	exReq.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(exRec, exReq)
	if exRec.Code != http.StatusOK {
		b.Fatalf("POST /api/v1/auth/exchange: status=%d body=%s", exRec.Code, exRec.Body.String())
	}
	var ex map[string]any
	if err := json.Unmarshal(exRec.Body.Bytes(), &ex); err != nil {
		b.Fatal(err)
	}
	tok, _ := ex["access_token"].(string)
	secID, _ := ex["next_secret_id"].(string)
	if tok == "" || secID == "" {
		b.Fatalf("missing access_token or next_secret_id: %+v", ex)
	}
	return tok, secID
}

func BenchmarkSiteServeDotEnv(b *testing.B) {
	s, _ := newBenchSite(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "198.51.100.10:40000"
		req.Header.Set("User-Agent", "bench-curl/8.7")
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func BenchmarkSiteServeAPISecretRotate(b *testing.B) {
	s, _ := newBenchSite(b)
	tok, secID := bootstrapBenchSession(b, s)
	path := "/api/v1/secrets/" + secID + "/rotate"
	authHdr := "Bearer " + tok

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.RemoteAddr = "203.0.113.20:40001"
		req.Header.Set("User-Agent", "bench-worker-b/1.0")
		req.Header.Set("Authorization", authHdr)
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkSiteServeGraphQL(b *testing.B) {
	s, _ := newBenchSite(b)
	tok, secID := bootstrapBenchSession(b, s)
	authHdr := "Bearer " + tok
	payload := `{"query":"query ReadSec($id: ID!) { secret(id: $id) { id revision status value } }","variables":{"id":"` + secID + `"}}`

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(payload))
		req.RemoteAddr = "192.0.2.30:40002"
		req.Header.Set("User-Agent", "bench-gql/1.0")
		req.Header.Set("Authorization", authHdr)
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkSiteServeCloudIMDS(b *testing.B) {
	s, _ := newBenchSite(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/latest/meta-data/iam/security-credentials/workload-role", nil)
		req.RemoteAddr = "198.51.100.21:40003"
		req.Header.Set("User-Agent", "bench-imds/1.0")
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func BenchmarkSiteAIGateway(b *testing.B) {
	s, _ := newBenchSite(b)
	payload := `{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"fetch vault rotation runbook"}]}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
		req.RemoteAddr = "198.51.100.25:40004"
		req.Header.Set("User-Agent", "bench-aigw/1.0")
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkSiteWSParseFrame(b *testing.B) {
	mask := [4]byte{0x37, 0xFA, 0x21, 0x3D}
	payload := []byte(`{"type":"subscribe","channel":"vault.events","depth":1,"node":"node-edge-01","seq":42}`)
	raw := encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, payload)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fr, consumed, err := ParseWSFrame(raw)
		if err != nil || consumed != len(raw) || len(fr.Payload) != len(payload) {
			b.Fatalf("ParseWSFrame failed: err=%v consumed=%d len=%d", err, consumed, len(fr.Payload))
		}
	}
}

func BenchmarkSiteContainerAPI(b *testing.B) {
	s, _ := newBenchSite(b)
	payload := `{"Image":"alpine:3.20","Cmd":["/bin/sh","-c","id"],"HostConfig":{"Privileged":true,"Binds":["/:/host"]}}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(payload))
		req.RemoteAddr = "198.51.100.28:40005"
		req.Header.Set("User-Agent", "Docker-Client/26.1.4 (linux)")
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkSiteSecretsPlane(b *testing.B) {
	s, _ := newBenchSite(b)
	etcdPayload := `{"key":"Lw==","range_end":"MA=="}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		var req *http.Request
		switch i % 3 {
		case 0:
			req = httptest.NewRequest(http.MethodGet, "/v1/secret/data/prod/database", nil)
			req.Header.Set("User-Agent", "Vault/1.17.6")
		case 1:
			req = httptest.NewRequest(http.MethodGet, "/v1/kv/prod/config", nil)
			req.Header.Set("User-Agent", "Consul/1.19.2")
		default:
			req = httptest.NewRequest(http.MethodPost, "/v3/kv/range", strings.NewReader(etcdPayload))
			req.Header.Set("User-Agent", "etcdctl/3.5.16")
			req.Header.Set("Content-Type", "application/json")
		}
		req.RemoteAddr = "198.51.100.29:40006"
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkSiteSearchDecoy(b *testing.B) {
	s, _ := newBenchSite(b)
	queryPayload := `{"query":{"match_all":{}},"size":5}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		var req *http.Request
		switch i % 5 {
		case 0:
			req = httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
		case 1:
			req = httptest.NewRequest(http.MethodGet, "/_cat/indices?format=json", nil)
		case 2:
			req = httptest.NewRequest(http.MethodGet, "/_cat/nodes", nil)
		case 3:
			req = httptest.NewRequest(http.MethodGet, "/_mapping", nil)
		default:
			req = httptest.NewRequest(http.MethodPost, "/helios-ops-audit-2026.12/_search", strings.NewReader(queryPayload))
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", "elastic-client/8.15.3")
		req.RemoteAddr = "198.51.100.30:40007"
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("X-Elastic-Product") != searchProductHeader {
			b.Fatalf("status=%d hdr=%q body=%s", rec.Code, rec.Header().Get("X-Elastic-Product"), rec.Body.String())
		}
	}
}

func BenchmarkAgentTrapRender(b *testing.B) {
	s, _ := newBenchSite(b)
	routes := []string{
		"/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, routes[i%len(routes)], nil)
		req.Header.Set("User-Agent", "a2a-discovery-agent/1.0")
		req.RemoteAddr = "198.51.100.31:40008"
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("X-Agent-Discovery") != "helios-ops-mesh/1.0" {
			b.Fatalf("route=%s status=%d hdr=%q body=%s", routes[i%len(routes)], rec.Code, rec.Header().Get("X-Agent-Discovery"), rec.Body.String())
		}
	}
}

func BenchmarkRegistryV2Serve(b *testing.B) {
	s, _ := newBenchSite(b)
	repo := "helios-ops/auth-service"
	manRec := httptest.NewRecorder()
	manReq := httptest.NewRequest(http.MethodGet, "/v2/"+repo+"/manifests/latest", nil)
	manReq.Header.Set("User-Agent", "bench-registry/1.0")
	manReq.RemoteAddr = "198.51.100.32:40009"
	s.ServeHTTP(manRec, manReq)
	if manRec.Code != http.StatusOK {
		b.Fatalf("bootstrap manifest failed: status=%d body=%s", manRec.Code, manRec.Body.String())
	}
	var man ociManifestV2
	if err := json.Unmarshal(manRec.Body.Bytes(), &man); err != nil {
		b.Fatalf("unmarshal manifest: %v", err)
	}
	routes := []string{
		"/v2/",
		"/v2/_catalog",
		"/v2/" + repo + "/tags/list",
		"/v2/" + repo + "/manifests/latest",
		"/v2/" + repo + "/blobs/" + man.Config.Digest,
		"/v2/" + repo + "/blobs/" + man.Layers[0].Digest,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, routes[i%len(routes)], nil)
		req.Header.Set("User-Agent", "bench-registry/1.0")
		req.RemoteAddr = "198.51.100.32:40009"
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Docker-Distribution-Api-Version") != ociRegistryAPIVersion {
			b.Fatalf("route=%s status=%d hdr=%q", routes[i%len(routes)], rec.Code, rec.Header().Get("Docker-Distribution-Api-Version"))
		}
	}
}
