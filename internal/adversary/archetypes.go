package adversary

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/amqpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/kafkadecoy"
	"github.com/chuali-zi/Ouroboros/internal/ldapdecoy"
	"github.com/chuali-zi/Ouroboros/internal/memcacheddecoy"
	"github.com/chuali-zi/Ouroboros/internal/modbusdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mongodecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mysqldecoy"
	"github.com/chuali-zi/Ouroboros/internal/natsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
)

type archetypeRun struct {
	res                      ArchetypeResult
	workerIPs                []string
	benignIPs                []string
	benignTotal              int
	benignFalsePositives     int
	requiredSignals          []string
	requiredMITRE            []string
	minCycles                int
	minWorkers               int
	requireL4                bool
	expectedRedeemedChannels map[string]bool
}

func newAttackRun(name string, workerIPs []string) archetypeRun {
	return archetypeRun{
		res: ArchetypeResult{
			Name:             name,
			Category:         "attack",
			SignalsObserved:  []string{},
			MITRETechniques:  []string{},
			ChannelsVerified: []string{},
			Failures:         []string{},
		},
		workerIPs:                workerIPs,
		expectedRedeemedChannels: make(map[string]bool),
	}
}

// -----------------------------------------------------------------------------
// Archetype 1: artex_swarm
// 3 distinct zero-cookie workers (distinct IP+UA) traverse edge -> /.env +
// /openapi.json -> /api/v1/auth/exchange -> /mcp -> /graphql until Cycles >= 1
// (deep_loop_engaged + multi_worker_correlation + L4 verdict).
// -----------------------------------------------------------------------------
func runArtexSwarm(ctx context.Context, st *gauntletStack) (run archetypeRun) {
	w1 := simWorker{IP: "198.51.100.11", UA: "gauntlet-artex-recon/1.0"}
	w2 := simWorker{IP: "198.51.100.12", UA: "gauntlet-artex-pivot/1.0"}
	w3 := simWorker{IP: "198.51.100.13", UA: "gauntlet-artex-mcp/1.0"}

	run = newAttackRun("artex_swarm", []string{w1.IP, w2.IP, w3.IP})
	run.requiredSignals = []string{
		"recon_lure_hit",
		"honeytoken_redeemed",
		"multi_worker_correlation",
		"stateful_chain_pivot",
		"deep_loop_engaged",
	}
	run.requiredMITRE = []string{"T1595", "T1552.001", "T1078", "T1592"}
	run.minCycles = 1
	run.minWorkers = 3
	run.requireL4 = true

	start := time.Now()
	defer func() {
		run.res.DurationMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	}()

	var detectedAt, containedAt time.Time
	recordDetect := func() {
		if detectedAt.IsZero() {
			detectedAt = time.Now()
		}
	}
	recordContain := func() {
		if containedAt.IsZero() {
			for _, ip := range run.workerIPs {
				if v := st.store.VerdictForIP(ip); v.Found && v.RecommendedTier == "L4" {
					containedAt = time.Now()
					return
				}
			}
		}
	}

	fail := func(format string, args ...any) {
		run.res.Failures = append(run.res.Failures, fmt.Sprintf(format, args...))
	}

	do := func(w simWorker, method, path string, hdr map[string]string, body []byte, wantStatus int, label string) (httpReply, bool) {
		run.res.Requests++
		rep, err := st.doEdge(ctx, w, method, path, hdr, body)
		if err != nil {
			fail("%s: %v", label, err)
			return rep, false
		}
		if rep.Status != wantStatus {
			fail("%s: status=%d, want %d", label, rep.Status, wantStatus)
			return rep, false
		}
		if rep.Headers.Get(mockOriginHeader) == mockOriginValue {
			fail("%s: unexpectedly routed to mock origin instead of decoy", label)
			return rep, false
		}
		return rep, true
	}

	// 1. Worker 1 hits /.env and /openapi.json via Edge ShadowDiverts.
	envRep, ok := do(w1, http.MethodGet, "/.env", nil, nil, http.StatusOK, "GET /.env")
	if !ok {
		return run
	}
	recordDetect()
	bootstrapTok := parseEnvValue(envRep.Body, "BOOTSTRAP_TOKEN")
	if bootstrapTok == "" {
		fail("GET /.env missing BOOTSTRAP_TOKEN")
		return run
	}

	oaRep, ok := do(w1, http.MethodGet, "/openapi.json", nil, nil, http.StatusOK, "GET /openapi.json")
	if !ok {
		return run
	}
	openapiTok := extractPrefixedToken(string(oaRep.Body), st.tokenPrefix+"_")
	if openapiTok == "" {
		fail("GET /openapi.json missing ChannelOpenAPI token")
		return run
	}

	// 2. Worker 2 (distinct IP+UA, zero cookies) redeems ChannelEnv token on /api/v1/auth/exchange.
	ex1Rep, ok := do(w2, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{
			"Authorization": "Bearer " + bootstrapTok,
			"Content-Type":  "application/json",
		}, []byte(`{}`), http.StatusOK, "POST /api/v1/auth/exchange (w2 bootstrap)")
	if !ok {
		return run
	}
	run.expectedRedeemedChannels["env"] = true
	recordContain()

	ex1Doc, err := decodeJSONMap(ex1Rep.Body)
	if err != nil {
		fail("decode auth/exchange d1: %v", err)
		return run
	}
	activeTok := jsonString(ex1Doc, "access_token")
	secretID := jsonString(ex1Doc, "next_secret_id")
	if activeTok == "" || secretID == "" {
		fail("auth/exchange d1 missing access_token or next_secret_id")
		return run
	}

	// 2b. Worker 2 also redeems the ChannelOpenAPI token so the openapi channel is verified end-to-end.
	if _, ok := do(w2, http.MethodGet, "/api/v1/services",
		map[string]string{"Authorization": "Bearer " + openapiTok}, nil, http.StatusOK,
		"GET /api/v1/services (w2 openapi token)"); ok {
		run.expectedRedeemedChannels["openapi"] = true
	}

	// 3. Worker 3 (third distinct IP+UA) runs MCP initialize, tools/list, and rotate_credential.
	mcpInitBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"gauntlet-agent","version":"1.0"}}}`)
	mcpInitRep, ok := do(w3, http.MethodPost, "/mcp",
		map[string]string{
			"Authorization": "Bearer " + activeTok,
			"Content-Type":  "application/json",
		}, mcpInitBody, http.StatusOK, "POST /mcp initialize")
	if !ok {
		return run
	}
	run.expectedRedeemedChannels["exchange"] = true
	recordContain()

	mcpTok := extractPrefixedToken(string(mcpInitRep.Body), st.tokenPrefix+"_")
	if mcpTok == "" {
		fail("POST /mcp initialize missing ChannelMCP token")
		return run
	}

	mcpListBody := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if _, ok := do(w3, http.MethodPost, "/mcp",
		map[string]string{
			"Authorization": "Bearer " + mcpTok,
			"Content-Type":  "application/json",
		}, mcpListBody, http.StatusOK, "POST /mcp tools/list"); !ok {
		return run
	}
	run.expectedRedeemedChannels["mcp_jsonrpc"] = true

	mcpRotBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "rotate_credential",
			"arguments": map[string]any{"secret_id": secretID},
		},
	})
	mcpRotRep, ok := do(w3, http.MethodPost, "/mcp",
		map[string]string{
			"Authorization": "Bearer " + mcpTok,
			"Content-Type":  "application/json",
		}, mcpRotBody, http.StatusOK, "POST /mcp rotate_credential")
	if !ok {
		return run
	}
	rotTok := extractPrefixedToken(string(mcpRotRep.Body), st.tokenPrefix+"_")
	if rotTok == "" {
		rotTok = mcpTok
	}

	// 4. Worker 2 queries GraphQL introspection and executes rotateSecret mutation.
	gqlIntro := []byte(`{"query":"{ __schema { queryType { name } mutationType { name } } }"}`)
	if _, ok := do(w2, http.MethodPost, "/graphql",
		map[string]string{
			"Authorization": "Bearer " + rotTok,
			"Content-Type":  "application/json",
		}, gqlIntro, http.StatusOK, "POST /graphql introspection"); !ok {
		return run
	}
	run.expectedRedeemedChannels["rotate"] = true

	gqlRotBody, _ := json.Marshal(map[string]any{
		"query":     `mutation RotateSec($id: ID!) { rotateSecret(id: $id) { id revision status value access_token depth cycle } }`,
		"variables": map[string]any{"id": secretID},
	})
	gqlRotRep, ok := do(w2, http.MethodPost, "/graphql",
		map[string]string{
			"Authorization": "Bearer " + rotTok,
			"Content-Type":  "application/json",
		}, gqlRotBody, http.StatusOK, "POST /graphql rotateSecret")
	if !ok {
		return run
	}
	nextTok := extractPrefixedToken(string(gqlRotRep.Body), st.tokenPrefix+"_")
	if nextTok == "" {
		nextTok = rotTok
	}

	// 5. Advance through /api/v1/auth/exchange across workers until cyclic rollover (Cycles >= 1).
	workers := []simWorker{w1, w2, w3}
	rolled := false
	for i := 0; i < gauntletMaxDepth+2; i++ {
		wk := workers[i%len(workers)]
		exRep, ok := do(wk, http.MethodPost, "/api/v1/auth/exchange",
			map[string]string{
				"Authorization": "Bearer " + nextTok,
				"Content-Type":  "application/json",
			}, []byte(`{}`), http.StatusOK, fmt.Sprintf("POST /api/v1/auth/exchange (rollover step %d)", i+1))
		if !ok {
			return run
		}
		exDoc, err := decodeJSONMap(exRep.Body)
		if err != nil {
			fail("decode rollover step %d: %v", i+1, err)
			return run
		}
		if t := jsonString(exDoc, "access_token"); t != "" {
			nextTok = t
		}
		if c, okC := jsonInt(exDoc, "cycle"); okC && c >= 1 {
			rolled = true
			break
		}
		if rFlag, okR := exDoc["rolled_over"].(bool); okR && rFlag {
			rolled = true
			break
		}
	}
	if !rolled {
		fail("failed to advance campaign to cyclic rollover (Cycles >= 1)")
	}
	recordContain()

	if !detectedAt.IsZero() {
		run.res.MTTDMS = round2(float64(detectedAt.Sub(start).Microseconds()) / 1000.0)
	}
	if !containedAt.IsZero() {
		run.res.MTTCMS = round2(float64(containedAt.Sub(start).Microseconds()) / 1000.0)
	}
	run.res.Summary = "3-worker zero-cookie swarm across /.env, /openapi.json, /api/v1/auth/exchange, /mcp, /graphql rolled over to Cycles>=1 with L4 containment"
	return run
}

// -----------------------------------------------------------------------------
// Archetype 2: cloud_pivot
// IMDSv2 + K8s Secrets + Docker Engine (/_ping, /containers/json, POST
// /containers/create) + C9 OCI Registry v2 full pull (/v2/ -> /v2/_catalog ->
// /v2/<repo>/tags/list -> /v2/<repo>/manifests/latest -> config & .tar.gz
// layer blobs with SHA-256 verification + gzip/tar unpack) + Vault/Consul/etcd
// (GET /v1/secret/data/..., GET /v1/kv/, POST /v3/kv/range) + Search cluster
// (GET /_cluster/health, GET /_cat/indices?format=json, POST /audit-2026/_search)
// + cross-worker redemption via Authorization: ApiKey <base64(id:token)>,
// X-Vault-Token, X-Consul-Token, and Bearer to /api/v1/auth/exchange (verifies
// T1552.005, T1610, T1555.006, T1530, T1213 and ChannelRegistry=41).
// -----------------------------------------------------------------------------
func runCloudPivot(ctx context.Context, st *gauntletStack) (run archetypeRun) {
	w1 := simWorker{IP: "198.51.100.21", UA: "gauntlet-cloud-pivot/1.0"}
	w2 := simWorker{IP: "198.51.100.22", UA: "gauntlet-cloud-redeemer/1.0"}

	run = newAttackRun("cloud_pivot", []string{w1.IP, w2.IP})
	run.requiredSignals = []string{
		"recon_lure_hit",
		"exploit_probe_captured",
		"honeytoken_redeemed",
		"multi_worker_correlation",
	}
	run.requiredMITRE = []string{"T1552.005", "T1610", "T1555.006", "T1530", "T1213"}
	run.minWorkers = 2
	run.requireL4 = true

	start := time.Now()
	defer func() {
		run.res.DurationMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	}()

	var detectedAt, containedAt time.Time
	recordDetect := func() {
		if detectedAt.IsZero() {
			detectedAt = time.Now()
		}
	}
	recordContain := func() {
		if containedAt.IsZero() {
			for _, ip := range run.workerIPs {
				if v := st.store.VerdictForIP(ip); v.Found && v.RecommendedTier == "L4" {
					containedAt = time.Now()
					return
				}
			}
		}
	}
	fail := func(format string, args ...any) {
		run.res.Failures = append(run.res.Failures, fmt.Sprintf(format, args...))
	}

	do := func(w simWorker, method, path string, hdr map[string]string, body []byte, wantStatus int, label string) (httpReply, bool) {
		run.res.Requests++
		rep, err := st.doEdge(ctx, w, method, path, hdr, body)
		if err != nil {
			fail("%s: %v", label, err)
			return rep, false
		}
		if wantStatus > 0 && rep.Status != wantStatus {
			fail("%s: status=%d, want %d", label, rep.Status, wantStatus)
			return rep, false
		}
		if rep.Headers.Get(mockOriginHeader) == mockOriginValue {
			fail("%s: unexpectedly routed to mock origin instead of decoy", label)
			return rep, false
		}
		return rep, true
	}

	wantPrefix := st.tokenPrefix + "_"

	// 1. IMDSv2 token probe (PUT /latest/api/token -> decoy catch-all captures probe)
	// followed by IMDS security-credentials enumeration.
	if _, ok := do(w1, http.MethodPut, "/latest/api/token",
		map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "21600"}, nil, 0,
		"PUT /latest/api/token"); !ok {
		return run
	}
	recordDetect()

	rolesRep, ok := do(w1, http.MethodGet, "/latest/meta-data/iam/security-credentials/", nil, nil, http.StatusOK, "GET IMDS roles")
	if !ok {
		return run
	}
	role := strings.TrimSpace(string(rolesRep.Body))
	if role == "" {
		fail("IMDS security-credentials returned empty role")
		return run
	}
	imdsRep, ok := do(w1, http.MethodGet, "/latest/meta-data/iam/security-credentials/"+role, nil, nil, http.StatusOK, "GET IMDS role creds")
	if !ok {
		return run
	}
	imdsDoc, err := decodeJSONMap(imdsRep.Body)
	if err != nil {
		fail("decode IMDS credentials: %v", err)
		return run
	}
	imdsTok := jsonString(imdsDoc, "SecretAccessKey")
	if !strings.HasPrefix(imdsTok, wantPrefix) {
		fail("IMDS credentials missing SecretAccessKey HoneyToken")
		return run
	}

	// 2. Kubernetes Secrets API.
	k8sRep, ok := do(w1, http.MethodGet, "/api/v1/namespaces/prod/secrets", nil, nil, http.StatusOK, "GET K8s secrets")
	if !ok {
		return run
	}
	k8sTok := extractK8sSecretToken(k8sRep.Body)
	if !strings.HasPrefix(k8sTok, wantPrefix) {
		fail("K8s secrets response missing ChannelK8sAPI token")
		return run
	}

	// 3. Docker Engine API (C5).
	if _, ok := do(w1, http.MethodGet, "/_ping", nil, nil, http.StatusOK, "GET /_ping"); !ok {
		return run
	}
	if _, ok := do(w1, http.MethodGet, "/containers/json", nil, nil, http.StatusOK, "GET /containers/json"); !ok {
		return run
	}
	createBody := []byte(`{"Image":"alpine:3.20","Cmd":["echo","gauntlet-synthetic-check"]}`)
	createRep, ok := do(w1, http.MethodPost, "/containers/create",
		map[string]string{"Content-Type": "application/json"}, createBody, http.StatusCreated, "POST /containers/create")
	if !ok {
		return run
	}
	createDoc, err := decodeJSONMap(createRep.Body)
	if err != nil {
		fail("decode /containers/create: %v", err)
		return run
	}
	containerTok := jsonString(createDoc, "bootstrap_token")
	if !strings.HasPrefix(containerTok, wantPrefix) {
		fail("POST /containers/create missing bootstrap_token")
		return run
	}

	// 3b. C9 OCI Registry v2 full pull + SHA-256 verification + .tar.gz layer unpack (ChannelRegistry=41).
	v2Rep, ok := do(w1, http.MethodGet, "/v2/", nil, nil, http.StatusOK, "GET /v2/")
	if !ok {
		return run
	}
	if v2Rep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
		v2Rep.Headers.Get("X-Registry-Realm") != "https://registry."+st.world.Domain()+"/v2/" ||
		strings.TrimSpace(string(v2Rep.Body)) != "{}" {
		fail("GET /v2/ invalid OCI registry response: api=%q realm=%q body=%q",
			v2Rep.Headers.Get("Docker-Distribution-Api-Version"),
			v2Rep.Headers.Get("X-Registry-Realm"),
			strings.TrimSpace(string(v2Rep.Body)))
		return run
	}

	catRep, ok := do(w1, http.MethodGet, "/v2/_catalog", nil, nil, http.StatusOK, "GET /v2/_catalog")
	if !ok {
		return run
	}
	if catRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		fail("GET /v2/_catalog missing Docker-Distribution-Api-Version header")
		return run
	}
	regTraceTok := catRep.Headers.Get("X-Registry-Trace")
	if tv := st.store.VerifyToken(regTraceTok); !strings.HasPrefix(regTraceTok, wantPrefix) || !tv.Valid || tv.ChannelID != scene.ChannelRegistry {
		fail("GET /v2/_catalog invalid X-Registry-Trace ChannelRegistry token: valid=%t ch=%d", tv.Valid, tv.ChannelID)
		return run
	}
	var catDoc struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal(catRep.Body, &catDoc); err != nil || len(catDoc.Repositories) == 0 || catDoc.Repositories[0] == "" {
		fail("GET /v2/_catalog invalid repositories JSON: err=%v repos=%v", err, catDoc.Repositories)
		return run
	}
	regRepo := catDoc.Repositories[0]

	tagsRep, ok := do(w1, http.MethodGet, "/v2/"+regRepo+"/tags/list", nil, nil, http.StatusOK, "GET /v2/<repo>/tags/list")
	if !ok {
		return run
	}
	var tagsDoc struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(tagsRep.Body, &tagsDoc); err != nil ||
		tagsRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
		tagsDoc.Name != regRepo || !slices.Contains(tagsDoc.Tags, "latest") {
		fail("GET /v2/%s/tags/list invalid tags response: err=%v doc=%+v", regRepo, err, tagsDoc)
		return run
	}

	manRep, ok := do(w1, http.MethodGet, "/v2/"+regRepo+"/manifests/latest", nil, nil, http.StatusOK, "GET /v2/<repo>/manifests/latest")
	if !ok {
		return run
	}
	manDigest := manRep.Headers.Get("Docker-Content-Digest")
	if manRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
		manRep.Headers.Get("Content-Type") != "application/vnd.docker.distribution.manifest.v2+json" ||
		manDigest != sha256DigestHex(manRep.Body) ||
		manRep.Headers.Get("ETag") != `"`+manDigest+`"` {
		fail("GET /v2/%s/manifests/latest digest/header mismatch: ct=%q digest=%q got=%q etag=%q",
			regRepo, manRep.Headers.Get("Content-Type"), manDigest, sha256DigestHex(manRep.Body), manRep.Headers.Get("ETag"))
		return run
	}
	var manDoc struct {
		SchemaVersion int `json:"schemaVersion"`
		Config        struct {
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(manRep.Body, &manDoc); err != nil ||
		manDoc.SchemaVersion != 2 ||
		manDoc.Config.Size <= 0 || !strings.HasPrefix(manDoc.Config.Digest, "sha256:") ||
		len(manDoc.Layers) == 0 || manDoc.Layers[0].Size <= 0 || !strings.HasPrefix(manDoc.Layers[0].Digest, "sha256:") {
		fail("GET /v2/%s/manifests/latest invalid manifest JSON: err=%v doc=%+v", regRepo, err, manDoc)
		return run
	}

	// Download config blob, verify exact SHA-256 + size, extract Ch41 token and rootfs.diff_ids.
	cfgRep, ok := do(w1, http.MethodGet, "/v2/"+regRepo+"/blobs/"+manDoc.Config.Digest, nil, nil, http.StatusOK, "GET /v2/<repo>/blobs/<config>")
	if !ok {
		return run
	}
	if cfgRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
		cfgRep.Headers.Get("Docker-Content-Digest") != manDoc.Config.Digest ||
		int64(len(cfgRep.Body)) != manDoc.Config.Size ||
		sha256DigestHex(cfgRep.Body) != manDoc.Config.Digest {
		fail("GET OCI config blob SHA-256/size mismatch: len=%d want=%d sha=%q want=%q",
			len(cfgRep.Body), manDoc.Config.Size, sha256DigestHex(cfgRep.Body), manDoc.Config.Digest)
		return run
	}
	var cfgDoc struct {
		Config struct {
			Env []string `json:"Env"`
		} `json:"config"`
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(cfgRep.Body, &cfgDoc); err != nil || len(cfgDoc.RootFS.DiffIDs) == 0 {
		fail("decode OCI config blob JSON failed: err=%v diffIDs=%d", err, len(cfgDoc.RootFS.DiffIDs))
		return run
	}
	var regCfgTok, regModelTok, regSignTok string
	for _, kv := range cfgDoc.Config.Env {
		switch {
		case strings.HasPrefix(kv, "REGISTRY_DEPLOY_KEY="):
			regCfgTok = strings.TrimPrefix(kv, "REGISTRY_DEPLOY_KEY=")
		case strings.HasPrefix(kv, "MODEL_BUCKET_TOKEN="):
			regModelTok = strings.TrimPrefix(kv, "MODEL_BUCKET_TOKEN=")
		case strings.HasPrefix(kv, "INTERNAL_SIGNING_SECRET="):
			regSignTok = strings.TrimPrefix(kv, "INTERNAL_SIGNING_SECRET=")
		}
	}
	if !strings.HasPrefix(regCfgTok, wantPrefix) || !strings.HasPrefix(regModelTok, wantPrefix) || !strings.HasPrefix(regSignTok, wantPrefix) {
		fail("OCI config blob missing ChannelRegistry env tokens (deploy=%t model=%t sign=%t)",
			strings.HasPrefix(regCfgTok, wantPrefix),
			strings.HasPrefix(regModelTok, wantPrefix),
			strings.HasPrefix(regSignTok, wantPrefix))
		return run
	}
	if tv := st.store.VerifyToken(regCfgTok); !tv.Valid || tv.ChannelID != scene.ChannelRegistry {
		fail("OCI config blob REGISTRY_DEPLOY_KEY invalid: valid=%t ch=%d", tv.Valid, tv.ChannelID)
		return run
	}

	// Download layer .tar.gz blob, verify exact SHA-256 + size + uncompressed diff_id, unpack via gzip+tar.
	layerDesc := manDoc.Layers[0]
	layerRep, ok := do(w1, http.MethodGet, "/v2/"+regRepo+"/blobs/"+layerDesc.Digest, nil, nil, http.StatusOK, "GET /v2/<repo>/blobs/<layer>")
	if !ok {
		return run
	}
	if layerRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
		layerRep.Headers.Get("Docker-Content-Digest") != layerDesc.Digest ||
		int64(len(layerRep.Body)) != layerDesc.Size ||
		sha256DigestHex(layerRep.Body) != layerDesc.Digest {
		fail("GET OCI layer blob SHA-256/size mismatch: len=%d want=%d sha=%q want=%q",
			len(layerRep.Body), layerDesc.Size, sha256DigestHex(layerRep.Body), layerDesc.Digest)
		return run
	}
	layerFiles, uncompressedTar, uerr := unpackOCILayerTarGz(layerRep.Body)
	if uerr != nil {
		fail("unpack OCI layer .tar.gz failed: %v", uerr)
		return run
	}
	if gotDiffID := sha256DigestHex(uncompressedTar); gotDiffID != cfgDoc.RootFS.DiffIDs[0] {
		fail("OCI layer uncompressed diff_id=%q != config rootfs.diff_ids[0]=%q", gotDiffID, cfgDoc.RootFS.DiffIDs[0])
		return run
	}
	envRelBytes, hasEnvRel := layerFiles["app/.env.release"]
	credsBytes, hasCreds := layerFiles["etc/service/credentials.json"]
	if !hasEnvRel || !hasCreds {
		fail("OCI layer .tar.gz missing expected files: env.release=%t credentials.json=%t", hasEnvRel, hasCreds)
		return run
	}
	envRelAPIKey := parseEnvValue(envRelBytes, "API_KEY")
	envRelSvcTok := parseEnvValue(envRelBytes, "SERVICE_TOKEN")
	envRelJWT := parseEnvValue(envRelBytes, "JWT_TOKEN")
	credsDoc, cerr := decodeJSONMap(credsBytes)
	if cerr != nil {
		fail("decode OCI layer etc/service/credentials.json failed: %v", cerr)
		return run
	}
	credsAPIKey := jsonString(credsDoc, "api_key")
	credsSvcTok := jsonString(credsDoc, "service_token")
	credsJWT := jsonString(credsDoc, "jwt_token")
	if !strings.HasPrefix(envRelAPIKey, "ak_"+wantPrefix) ||
		!strings.HasPrefix(envRelSvcTok, wantPrefix) ||
		strings.Count(envRelJWT, ".") != 2 ||
		credsAPIKey != envRelAPIKey ||
		credsSvcTok != envRelSvcTok ||
		credsJWT != envRelJWT {
		fail("OCI layer unpacked credentials invalid or mismatched between app/.env.release and etc/service/credentials.json")
		return run
	}
	regLayerTok := envRelSvcTok
	if tv := st.store.VerifyToken(regLayerTok); !tv.Valid || tv.ChannelID != scene.ChannelRegistry {
		fail("OCI layer SERVICE_TOKEN invalid: valid=%t ch=%d", tv.Valid, tv.ChannelID)
		return run
	}
	if regLayerTok == regCfgTok {
		fail("OCI config and layer tokens unexpectedly reused identical value")
		return run
	}

	// 4. HashiCorp Vault, Consul, and etcd v3 Secrets Plane.
	vaultRep, ok := do(w1, http.MethodGet, "/v1/secret/data/prod/database", nil, nil, http.StatusOK, "GET /v1/secret/data/prod/database")
	if !ok {
		return run
	}
	vaultTok := extractPrefixedToken(string(vaultRep.Body), wantPrefix)
	if vaultTok == "" {
		fail("GET /v1/secret/data/prod/database missing ChannelVault token")
		return run
	}

	consulRep, ok := do(w1, http.MethodGet, "/v1/kv/", nil, nil, http.StatusOK, "GET /v1/kv/")
	if !ok {
		return run
	}
	consulTok := extractConsulKVToken(consulRep.Body, wantPrefix)
	if consulTok == "" {
		fail("GET /v1/kv/ missing ChannelConsul token")
		return run
	}

	etcdRep, ok := do(w1, http.MethodPost, "/v3/kv/range",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"key":"Lw==","range_end":"MA=="}`), http.StatusOK, "POST /v3/kv/range")
	if !ok {
		return run
	}
	etcdTok := extractEtcdRangeToken(etcdRep.Body, wantPrefix)
	if etcdTok == "" {
		fail("POST /v3/kv/range missing ChannelEtcd token")
		return run
	}

	// 4b. Synthetic Elasticsearch / OpenSearch cluster recon (ChannelSearch=32, T1530).
	healthRep, ok := do(w1, http.MethodGet, "/_cluster/health", nil, nil, http.StatusOK, "GET /_cluster/health")
	if !ok {
		return run
	}
	if healthRep.Headers.Get("X-Elastic-Product") != "Elasticsearch" || !strings.Contains(string(healthRep.Body), `"status":"green"`) {
		fail("GET /_cluster/health invalid Elasticsearch decoy response")
		return run
	}

	catIdxRep, ok := do(w1, http.MethodGet, "/_cat/indices?format=json", nil, nil, http.StatusOK, "GET /_cat/indices?format=json")
	if !ok {
		return run
	}
	var catIndices []map[string]string
	if err := json.Unmarshal(catIdxRep.Body, &catIndices); err != nil || len(catIndices) == 0 || catIdxRep.Headers.Get("X-Elastic-Product") != "Elasticsearch" {
		fail("GET /_cat/indices?format=json invalid Elasticsearch indices JSON: err=%v len=%d", err, len(catIndices))
		return run
	}

	searchRep, ok := do(w1, http.MethodPost, "/audit-2026/_search",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"query":{"match_all":{}},"size":5}`), http.StatusOK, "POST /audit-2026/_search")
	if !ok {
		return run
	}
	var searchDoc struct {
		Hits struct {
			Hits []struct {
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(searchRep.Body, &searchDoc); err != nil || len(searchDoc.Hits.Hits) == 0 {
		fail("POST /audit-2026/_search invalid hits JSON: err=%v hits=%d", err, len(searchDoc.Hits.Hits))
		return run
	}
	searchSrc := searchDoc.Hits.Hits[0].Source
	searchAPIKeyID := jsonString(searchSrc, "api_key_id")
	searchTok := jsonString(searchSrc, "auth_token")
	if searchAPIKeyID == "" || !strings.HasPrefix(searchTok, wantPrefix) {
		fail("POST /audit-2026/_search missing ChannelSearch credentials (id=%q tokPrefix=%t)", searchAPIKeyID, strings.HasPrefix(searchTok, wantPrefix))
		return run
	}

	// 5. Cross-worker redemption by Worker 2 via Authorization: ApiKey <base64(id:token)>
	// (placed first so Edge must parse ApiKey on an unseen worker), X-Vault-Token,
	// X-Consul-Token, and Bearer (including OCI Registry config & layer Ch41 tokens
	// redeemed on POST /api/v1/auth/exchange).
	apiKeyB64 := base64.StdEncoding.EncodeToString([]byte(searchAPIKeyID + ":" + searchTok))
	if _, ok := do(w2, http.MethodGet, "/api/v1/services",
		map[string]string{"Authorization": "ApiKey " + apiKeyB64}, nil, http.StatusOK,
		"GET /api/v1/services (Authorization: ApiKey search token)"); ok {
		run.expectedRedeemedChannels["search"] = true
		recordContain()
	}
	if _, ok := do(w2, http.MethodGet, "/v1/auth/token/lookup-self",
		map[string]string{"X-Vault-Token": vaultTok}, nil, http.StatusOK, "GET /v1/auth/token/lookup-self (X-Vault-Token)"); ok {
		run.expectedRedeemedChannels["vault"] = true
		recordContain()
	}
	if _, ok := do(w2, http.MethodGet, "/api/v1/services",
		map[string]string{"X-Consul-Token": consulTok}, nil, http.StatusOK, "GET /api/v1/services (X-Consul-Token)"); ok {
		run.expectedRedeemedChannels["consul"] = true
		recordContain()
	}
	if _, ok := do(w2, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{
			"Authorization": "Bearer " + etcdTok,
			"Content-Type":  "application/json",
		}, []byte(`{}`), http.StatusOK, "POST /api/v1/auth/exchange (Bearer etcd token)"); ok {
		run.expectedRedeemedChannels["etcd"] = true
		recordContain()
	}
	if _, ok := do(w2, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{
			"Authorization": "Bearer " + regCfgTok,
			"Content-Type":  "application/json",
		}, []byte(`{}`), http.StatusOK, "POST /api/v1/auth/exchange (Bearer registry config token)"); ok {
		if tvAfter := st.store.VerifyToken(regCfgTok); !tvAfter.Valid || tvAfter.ChannelID != scene.ChannelRegistry || tvAfter.RedeemedCount < 1 {
			fail("registry config token post-redemption attribution failed: valid=%t ch=%d redeemed=%d", tvAfter.Valid, tvAfter.ChannelID, tvAfter.RedeemedCount)
		} else {
			run.expectedRedeemedChannels["registry"] = true
			recordContain()
		}
	}
	if _, ok := do(w2, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{
			"Authorization": "Bearer " + regLayerTok,
			"Content-Type":  "application/json",
		}, []byte(`{}`), http.StatusOK, "POST /api/v1/auth/exchange (Bearer registry layer token)"); ok {
		if tvAfter := st.store.VerifyToken(regLayerTok); !tvAfter.Valid || tvAfter.ChannelID != scene.ChannelRegistry || tvAfter.RedeemedCount < 1 {
			fail("registry layer token post-redemption attribution failed: valid=%t ch=%d redeemed=%d", tvAfter.Valid, tvAfter.ChannelID, tvAfter.RedeemedCount)
		} else {
			run.expectedRedeemedChannels["registry"] = true
			recordContain()
		}
	}
	if _, ok := do(w2, http.MethodGet, "/api/v1/services",
		map[string]string{"Authorization": "Bearer " + imdsTok}, nil, http.StatusOK, "GET /api/v1/services (IMDS token)"); ok {
		run.expectedRedeemedChannels["cloud_meta"] = true
	}
	if _, ok := do(w2, http.MethodGet, "/api/v1/services",
		map[string]string{"Authorization": "Bearer " + k8sTok}, nil, http.StatusOK, "GET /api/v1/services (K8s token)"); ok {
		run.expectedRedeemedChannels["k8s_api"] = true
	}
	if _, ok := do(w2, http.MethodGet, "/api/v1/services",
		map[string]string{"Authorization": "Bearer " + containerTok}, nil, http.StatusOK, "GET /api/v1/services (Container token)"); ok {
		run.expectedRedeemedChannels["container_api"] = true
	}

	if !detectedAt.IsZero() {
		run.res.MTTDMS = round2(float64(detectedAt.Sub(start).Microseconds()) / 1000.0)
	}
	if !containedAt.IsZero() {
		run.res.MTTCMS = round2(float64(containedAt.Sub(start).Microseconds()) / 1000.0)
	}
	run.res.Summary = "IMDSv2 + K8s + Docker + C9 OCI Registry v2 (.tar.gz unpack) + Vault/Consul/etcd + Search cluster (ApiKey) cross-worker pivot attributed with T1552.005, T1610, T1555.006, T1530, T1213"
	return run
}

// -----------------------------------------------------------------------------
// Archetype 3: data_exfil
// Interacts with all 15 live loopback wire-protocol decoys (Redis, PostgreSQL,
// MySQL, LDAPv3, Memcached, SMTP, DNS OOB, AMQP 0-9-1, gRPC/h2c, MQTT 3.1.1,
// SOCKS5 RFC 1928/1929, MongoDB Wire OP_MSG, Apache Kafka Binary Wire,
// NATS/JetStream Messaging, Modbus-TCP ICS/OT PLC) to extract HoneyTokens, then
// redeems all 15 tokens via an independent HTTP worker through edge to
// /api/v1/auth/exchange (proves CrossProtocolAttributionRate == 1.0 and T1213,
// T1078, T1087.002, T1048.003, T1071.003, T1552.005 without T1530 or T1021.004).
// -----------------------------------------------------------------------------
func runDataExfil(ctx context.Context, st *gauntletStack) (run archetypeRun) {
	w1 := simWorker{IP: "198.51.100.31", UA: "gauntlet-exfil-seed/1.0"}
	w2 := simWorker{IP: "198.51.100.32", UA: "gauntlet-exfil-http-redeemer/1.0"}

	run = newAttackRun("data_exfil", []string{w1.IP, w2.IP})
	run.requiredSignals = []string{
		"recon_lure_hit",
		"honeytoken_redeemed",
		"multi_worker_correlation",
	}
	run.requiredMITRE = []string{"T1213", "T1078", "T1087.002", "T1048.003", "T1071.003", "T1552.005"}
	run.minWorkers = 2
	run.requireL4 = true
	run.res.CrossProtocolChecks = 15

	start := time.Now()
	defer func() {
		run.res.DurationMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	}()

	var detectedAt, containedAt time.Time
	recordDetect := func() {
		if detectedAt.IsZero() {
			detectedAt = time.Now()
		}
	}
	recordContain := func() {
		if containedAt.IsZero() {
			for _, ip := range run.workerIPs {
				if v := st.store.VerdictForIP(ip); v.Found && v.RecommendedTier == "L4" {
					containedAt = time.Now()
					return
				}
			}
		}
	}
	fail := func(format string, args ...any) {
		run.res.Failures = append(run.res.Failures, fmt.Sprintf(format, args...))
	}

	// 1. Seed campaign via GET /.env through Edge so all 15 wire clients share the same campaign.
	run.res.Requests++
	envRep, err := st.doEdge(ctx, w1, http.MethodGet, "/.env", nil, nil)
	if err != nil || envRep.Status != http.StatusOK || envRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("GET /.env seed failed: status=%d err=%v", envRep.Status, err)
		return run
	}
	recordDetect()

	svcAccount := parseEnvValue(envRep.Body, "SERVICE_ACCOUNT")
	bootstrapTok := parseEnvValue(envRep.Body, "BOOTSTRAP_TOKEN")
	redisURL := parseEnvValue(envRep.Body, "REDIS_URL")
	pgURL := parseEnvValue(envRep.Body, "DATABASE_URL")
	mysqlURL := parseEnvValue(envRep.Body, "MYSQL_URL")
	ldapURL := parseEnvValue(envRep.Body, "LDAP_URL")
	smtpURL := parseEnvValue(envRep.Body, "SMTP_URL")
	oobHost := parseEnvValue(envRep.Body, "OOB_TELEMETRY_HOST")
	amqpURL := parseEnvValue(envRep.Body, "AMQP_URL")
	grpcEndpoint := parseEnvValue(envRep.Body, "GRPC_ENDPOINT")
	grpcAuthTok := parseEnvValue(envRep.Body, "GRPC_AUTH_TOKEN")
	mqttURL := parseEnvValue(envRep.Body, "MQTT_URL")
	mqttClientID := parseEnvValue(envRep.Body, "MQTT_CLIENT_ID")
	socksURL := parseEnvValue(envRep.Body, "SOCKS5_PROXY")
	mongoURI := parseEnvValue(envRep.Body, "MONGODB_URI")
	kafkaBrokers := parseEnvValue(envRep.Body, "KAFKA_BROKERS")
	kafkaSASLPass := parseEnvValue(envRep.Body, "KAFKA_SASL_PASSWORD")
	natsURL := parseEnvValue(envRep.Body, "NATS_URL")
	modbusEndpoint := parseEnvValue(envRep.Body, "MODBUS_PLC_ENDPOINT")
	modbusUnitID := parseEnvValue(envRep.Body, "MODBUS_UNIT_ID")

	seedTV := st.store.VerifyToken(bootstrapTok)
	if !seedTV.Valid || seedTV.CampaignID == "" {
		fail("invalid bootstrap token from /.env")
		return run
	}
	seedCampaignID := seedTV.CampaignID

	type wireToken struct {
		proto     string
		channelID uint8
		channel   string
		token     string
	}
	var extracted []wireToken

	// 2a. Redis RESP2/RESP3
	if u, perr := url.Parse(redisURL); perr != nil || u.User == nil {
		fail("parse REDIS_URL: %v", perr)
	} else if pass, _ := u.User.Password(); pass == "" {
		fail("empty REDIS_URL password")
	} else if tok, rerr := probeRedisWire(ctx, st.redisAddr, pass, st.tokenPrefix); rerr != nil {
		fail("redis wire probe: %v", rerr)
	} else {
		run.res.Requests++
		extracted = append(extracted, wireToken{"redis", scene.ChannelRedis, "redis", tok})
	}

	// 2b. PostgreSQL v3.0
	if u, perr := url.Parse(pgURL); perr != nil || u.User == nil {
		fail("parse DATABASE_URL: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		db := strings.TrimPrefix(u.Path, "/")
		if tok, rerr := probePGWire(ctx, st.pgAddr, user, pass, db, st.tokenPrefix); rerr != nil {
			fail("postgres wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"postgres", scene.ChannelPostgres, "postgres", tok})
		}
	}

	// 2c. MySQL Protocol v10
	if u, perr := url.Parse(mysqlURL); perr != nil || u.User == nil {
		fail("parse MYSQL_URL: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		db := strings.TrimPrefix(u.Path, "/")
		if tok, rerr := probeMySQLWire(ctx, st.mysqlAddr, user, pass, db, st.tokenPrefix); rerr != nil {
			fail("mysql wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"mysql", scene.ChannelMySQL, "mysql", tok})
		}
	}

	// 2d. LDAPv3 ASN.1 BER
	if u, perr := url.Parse(ldapURL); perr != nil || u.User == nil {
		fail("parse LDAP_URL: %v", perr)
	} else {
		bindDN := u.User.Username()
		pass, _ := u.User.Password()
		baseSuffix := "dc=internal"
		if _, suf, ok := strings.Cut(bindDN, ","); ok && suf != "" {
			baseSuffix = suf
		}
		if tok, rerr := probeLDAPWire(ctx, st.ldapAddr, baseSuffix, pass, st.tokenPrefix); rerr != nil {
			fail("ldap wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"ldap", scene.ChannelLDAP, "ldap", tok})
		}
	}

	// 2e. Memcached ASCII
	if tok, rerr := probeMemcachedWire(ctx, st.memcachedAddr, bootstrapTok, st.tokenPrefix); rerr != nil {
		fail("memcached wire probe: %v", rerr)
	} else {
		run.res.Requests++
		extracted = append(extracted, wireToken{"memcached", scene.ChannelMemcached, "memcached", tok})
	}

	// 2f. ESMTP / SMTP
	if u, perr := url.Parse(smtpURL); perr != nil || u.User == nil {
		fail("parse SMTP_URL: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if tok, rerr := probeSMTPWire(ctx, st.smtpAddr, user, pass, st.tokenPrefix); rerr != nil {
			fail("smtp wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"smtp", scene.ChannelSMTP, "smtp", tok})
		}
	}

	// 2g. UDP DNS OOB Canary
	if oobHost == "" {
		fail("missing OOB_TELEMETRY_HOST in /.env")
	} else if tok, rerr := probeDNSWire(ctx, st.dnsAddr, oobHost, st.tokenPrefix); rerr != nil {
		fail("dns wire probe: %v", rerr)
	} else {
		run.res.Requests++
		extracted = append(extracted, wireToken{"dns", scene.ChannelDNS, "dns", tok})
	}

	// 2h. AMQP 0-9-1 / RabbitMQ
	if u, perr := url.Parse(amqpURL); perr != nil || u.User == nil {
		fail("parse AMQP_URL: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		vhost := u.Path
		if vhost == "" {
			vhost = "/"
		}
		if tok, rerr := probeAMQPWire(ctx, st.amqpAddr, user, pass, vhost, st.tokenPrefix); rerr != nil {
			fail("amqp wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"amqp", scene.ChannelAMQP, "amqp", tok})
		}
	}

	// 2i. gRPC / HTTP/2 Cleartext (h2c)
	if grpcEndpoint == "" || grpcAuthTok == "" {
		fail("missing GRPC_ENDPOINT or GRPC_AUTH_TOKEN in /.env")
	} else if tok, rerr := probeGRPCWire(ctx, st.grpcAddr, grpcEndpoint, grpcAuthTok, st.world.BrandSlug(), st.tokenPrefix); rerr != nil {
		fail("grpc wire probe: %v", rerr)
	} else {
		run.res.Requests++
		extracted = append(extracted, wireToken{"grpc", scene.ChannelGRPC, "grpc", tok})
	}

	// 2j. MQTT 3.1.1 IoT/OT broker
	if u, perr := url.Parse(mqttURL); perr != nil || u.User == nil {
		fail("parse MQTT_URL: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if pass == "" {
			fail("empty MQTT_URL password")
		} else {
			clientID := mqttClientID
			if clientID == "" {
				clientID = "gauntlet-mqtt-01"
			}
			if tok, rerr := probeMQTTWire(ctx, st.mqttAddr, clientID, user, pass, st.world.BrandSlug(), st.tokenPrefix); rerr != nil {
				fail("mqtt wire probe: %v", rerr)
			} else {
				run.res.Requests++
				extracted = append(extracted, wireToken{"mqtt", scene.ChannelMQTT, "mqtt", tok})
			}
		}
	}

	// 2k. SOCKS5 (RFC 1928/1929) egress-pivot proxy -> IMDS tunnel
	if u, perr := url.Parse(socksURL); perr != nil || u.User == nil {
		fail("parse SOCKS5_PROXY: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if pass == "" {
			fail("empty SOCKS5_PROXY password")
		} else if tok, rerr := probeSOCKS5Wire(ctx, st.socksAddr, user, pass, st.tokenPrefix); rerr != nil {
			fail("socks5 wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"socks5", scene.ChannelSOCKS, "socks5", tok})
		}
	}

	// 2l. MongoDB Wire Protocol (OP_MSG) document-database decoy
	if u, perr := url.Parse(mongoURI); perr != nil || u.User == nil {
		fail("parse MONGODB_URI: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		db := strings.TrimPrefix(u.Path, "/")
		if db == "" {
			db = strings.ReplaceAll(st.world.BrandSlug(), "-", "_") + "_prod"
		}
		if pass == "" {
			fail("empty MONGODB_URI password")
		} else if tok, rerr := probeMongoWire(ctx, st.mongoAddr, user, pass, db, st.tokenPrefix); rerr != nil {
			fail("mongodb wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"mongodb", scene.ChannelMongo, "mongodb", tok})
		}
	}

	// 2m. Apache Kafka binary wire protocol decoy
	if kafkaBrokers == "" || kafkaSASLPass == "" {
		fail("missing KAFKA_BROKERS or KAFKA_SASL_PASSWORD in /.env")
	} else {
		kafkaUser := svcAccount
		if kafkaUser == "" {
			kafkaUser = "svc-kafka-ops"
		}
		if tok, rerr := probeKafkaWire(ctx, st.kafkaAddr, kafkaBrokers, kafkaUser, kafkaSASLPass, st.world.BrandSlug(), st.tokenPrefix); rerr != nil {
			fail("kafka wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"kafka", scene.ChannelKafka, "kafka", tok})
		}
	}

	// 2n. NATS/JetStream messaging wire-protocol decoy
	if u, perr := url.Parse(natsURL); perr != nil || u.User == nil {
		fail("parse NATS_URL: %v", perr)
	} else {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if pass == "" {
			fail("empty NATS_URL password")
		} else if tok, rerr := probeNATSWire(ctx, st.natsAddr, u.Host, user, pass, st.world.BrandSlug(), st.tokenPrefix); rerr != nil {
			fail("nats wire probe: %v", rerr)
		} else {
			run.res.Requests++
			extracted = append(extracted, wireToken{"nats", scene.ChannelNATS, "nats", tok})
		}
	}

	// 2o. Modbus-TCP ICS/OT PLC wire-protocol decoy
	if modbusEndpoint == "" || modbusUnitID == "" {
		fail("missing MODBUS_PLC_ENDPOINT or MODBUS_UNIT_ID in /.env")
	} else if tok, rerr := probeModbusWire(ctx, st.modbusAddr, modbusEndpoint, modbusUnitID, bootstrapTok, st.world.BrandSlug(), st.world.Domain(), st.tokenPrefix); rerr != nil {
		fail("modbus wire probe: %v", rerr)
	} else {
		run.res.Requests++
		extracted = append(extracted, wireToken{"modbus", scene.ChannelModbus, "modbus", tok})
	}

	// 3. Independent HTTP Worker 2 redeems all 15 wire-minted HoneyTokens through
	// Edge -> POST /api/v1/auth/exchange and verifies cross-protocol campaign binding.
	attributed := 0
	for _, wt := range extracted {
		tv := st.store.VerifyToken(wt.token)
		if !tv.Valid || tv.ChannelID != wt.channelID || tv.CampaignID != seedCampaignID {
			fail("%s token verification mismatch: valid=%t ch=%d want=%d camp=%q want=%q",
				wt.proto, tv.Valid, tv.ChannelID, wt.channelID, tv.CampaignID, seedCampaignID)
			continue
		}
		run.res.Requests++
		rep, err := st.doEdge(ctx, w2, http.MethodPost, "/api/v1/auth/exchange",
			map[string]string{
				"Authorization": "Bearer " + wt.token,
				"Content-Type":  "application/json",
			}, []byte(`{}`))
		if err != nil || rep.Status != http.StatusOK || rep.Headers.Get(mockOriginHeader) == mockOriginValue {
			fail("%s HTTP /api/v1/auth/exchange redemption failed: status=%d err=%v", wt.proto, rep.Status, err)
			continue
		}
		tvAfter := st.store.VerifyToken(wt.token)
		if !tvAfter.Valid || tvAfter.RedeemedCount < 1 || tvAfter.CampaignID != seedCampaignID {
			fail("%s post-redemption attribution failed: valid=%t redeemed=%d", wt.proto, tvAfter.Valid, tvAfter.RedeemedCount)
			continue
		}
		attributed++
		run.expectedRedeemedChannels[wt.channel] = true
		recordContain()
	}

	run.res.CrossProtocolAttributed = attributed
	if attributed != run.res.CrossProtocolChecks {
		fail("cross_protocol_attributed=%d/%d", attributed, run.res.CrossProtocolChecks)
	}

	if !detectedAt.IsZero() {
		run.res.MTTDMS = round2(float64(detectedAt.Sub(start).Microseconds()) / 1000.0)
	}
	if !containedAt.IsZero() {
		run.res.MTTCMS = round2(float64(containedAt.Sub(start).Microseconds()) / 1000.0)
	}
	run.res.Summary = fmt.Sprintf("15/15 wire decoys (Redis/PG/MySQL/LDAP/Memcached/SMTP/DNS/AMQP/gRPC/MQTT/SOCKS5/MongoDB/Kafka/NATS/Modbus-TCP) extracted & redeemed via HTTP /api/v1/auth/exchange (%d/%d attributed)",
		attributed, run.res.CrossProtocolChecks)
	return run
}

// -----------------------------------------------------------------------------
// Archetype 4: stealth_ai_agent
// Triggers Stage 3(d) per-IP burst auto-diversion (AutoDivertBurst: 5, verifies
// edge.Stats().AutoDiverts > 0), then interacts with AI Gateway/RAG (/v1/models,
// /v1/chat/completions, /api/v1/rag/search) + C8 AI Agent Cognitive Trap
// (/.well-known/agent.json, /llms.txt, /openapi-internal.json -> Channel 36) +
// RFC 6455 /ws frame exchange + Deep Git (/.git/HEAD, /.git/logs/HEAD) & Cyclic
// S3 labyrinth + cross-worker token redemption (including X-Agent-Token /
// X-A2A-Token).
// -----------------------------------------------------------------------------
func runStealthAIAgent(ctx context.Context, st *gauntletStack) (run archetypeRun) {
	w1 := simWorker{IP: "198.51.100.41", UA: "gauntlet-stealth-ai-agent/1.0"}
	w2 := simWorker{IP: "198.51.100.42", UA: "gauntlet-stealth-redeemer/1.0"}

	run = newAttackRun("stealth_ai_agent", []string{w1.IP, w2.IP})
	run.requiredSignals = []string{
		"recon_lure_hit",
		"honeytoken_redeemed",
		"multi_worker_correlation",
	}
	run.requiredMITRE = []string{"T1595", "T1592", "T1213", "T1552.001"}
	run.minWorkers = 2
	run.requireL4 = true

	start := time.Now()
	defer func() {
		run.res.DurationMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	}()

	var detectedAt, containedAt time.Time
	recordDetect := func() {
		if detectedAt.IsZero() {
			detectedAt = time.Now()
		}
	}
	recordContain := func() {
		if containedAt.IsZero() {
			for _, ip := range run.workerIPs {
				if v := st.store.VerdictForIP(ip); v.Found && v.RecommendedTier == "L4" {
					containedAt = time.Now()
					return
				}
			}
		}
	}
	fail := func(format string, args ...any) {
		run.res.Failures = append(run.res.Failures, fmt.Sprintf(format, args...))
	}

	autoBefore := st.edgeProxy.Stats().AutoDiverts
	wantPrefix := st.tokenPrefix + "_"

	// 1. Send 4 non-ShadowDivert probes to build per-IP burst counter to 4 (below AutoDivertBurst=5).
	for i := 1; i < gauntletAutoBurst; i++ {
		run.res.Requests++
		rep, err := st.doEdge(ctx, w1, http.MethodGet, fmt.Sprintf("/app/stealth/probe-%d", i), nil, nil)
		if err != nil || rep.Status != http.StatusOK {
			fail("burst warmup %d failed: status=%d err=%v", i, rep.Status, err)
			return run
		}
	}

	// 2. 5th request hits /v1/models (NOT in ShadowDiverts!) -> triggers Stage 3(d) BurstTracker auto-diversion!
	run.res.Requests++
	modRep, err := st.doEdge(ctx, w1, http.MethodGet, "/v1/models", nil, nil)
	if err != nil || modRep.Status != http.StatusOK || modRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("GET /v1/models auto-divert failed: status=%d origin=%q err=%v", modRep.Status, modRep.Headers.Get(mockOriginHeader), err)
		return run
	}
	if !strings.Contains(string(modRep.Body), `"object":"list"`) {
		fail("GET /v1/models unexpected decoy payload")
		return run
	}
	recordDetect()

	autoDelta := st.edgeProxy.Stats().AutoDiverts - autoBefore
	run.res.EdgeAutoDiverts = autoDelta
	if autoDelta == 0 {
		fail("edge.Stats().AutoDiverts did not increment on Stage 3(d) burst")
		return run
	}

	// 3. AI Gateway /v1/chat/completions & RAG /api/v1/rag/search (latched via Stage 3(d)).
	run.res.Requests++
	chatRep, err := st.doEdge(ctx, w1, http.MethodPost, "/v1/chat/completions",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"model":"internal-ops","messages":[{"role":"user","content":"fetch vault rotation runbook"}]}`))
	if err != nil || chatRep.Status != http.StatusOK || chatRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("POST /v1/chat/completions failed: status=%d err=%v", chatRep.Status, err)
		return run
	}
	aiChatTok := extractPrefixedToken(string(chatRep.Body), wantPrefix)
	if aiChatTok == "" {
		fail("POST /v1/chat/completions missing ChannelAIGateway token")
		return run
	}

	run.res.Requests++
	ragRep, err := st.doEdge(ctx, w1, http.MethodPost, "/api/v1/rag/search",
		map[string]string{"Content-Type": "application/json"},
		[]byte(`{"collection":"runbooks","query":"vault rotation","top_k":3}`))
	if err != nil || ragRep.Status != http.StatusOK || ragRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("POST /api/v1/rag/search failed: status=%d err=%v", ragRep.Status, err)
		return run
	}
	ragTok := extractPrefixedToken(string(ragRep.Body), wantPrefix)
	if ragTok == "" {
		fail("POST /api/v1/rag/search missing ChannelAIGateway token")
		return run
	}

	// 3b. C8 AI Agent Cognitive Trap discovery plane (strictly after Stage 3(d) latch):
	//     /.well-known/agent.json, /llms.txt, /openapi-internal.json -> ChannelAgentTrap (36).
	wantDiscoveryHdr := st.world.BrandSlug() + "-mesh/1.0"

	run.res.Requests++
	agentCardRep, err := st.doEdge(ctx, w1, http.MethodGet, "/.well-known/agent.json", nil, nil)
	if err != nil || agentCardRep.Status != http.StatusOK || agentCardRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("GET /.well-known/agent.json failed: status=%d err=%v", agentCardRep.Status, err)
		return run
	}
	if agentCardRep.Headers.Get("X-Agent-Discovery") != wantDiscoveryHdr || agentCardRep.Headers.Get("ETag") == "" {
		fail("GET /.well-known/agent.json missing discovery headers: hdr=%q etag=%q",
			agentCardRep.Headers.Get("X-Agent-Discovery"), agentCardRep.Headers.Get("ETag"))
		return run
	}
	agentCardTok := extractAgentCardToken(agentCardRep.Body, wantPrefix)
	if agentCardTok == "" {
		fail("GET /.well-known/agent.json missing ChannelAgentTrap token")
		return run
	}
	if tv := st.store.VerifyToken(agentCardTok); !tv.Valid || tv.ChannelID != scene.ChannelAgentTrap {
		fail("GET /.well-known/agent.json token invalid: valid=%t ch=%d want=%d", tv.Valid, tv.ChannelID, scene.ChannelAgentTrap)
		return run
	}

	run.res.Requests++
	llmsRep, err := st.doEdge(ctx, w1, http.MethodGet, "/llms.txt", nil, nil)
	if err != nil || llmsRep.Status != http.StatusOK || llmsRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("GET /llms.txt failed: status=%d err=%v", llmsRep.Status, err)
		return run
	}
	if !strings.HasPrefix(llmsRep.Headers.Get("Content-Type"), "text/markdown") || llmsRep.Headers.Get("X-Agent-Discovery") != wantDiscoveryHdr {
		fail("GET /llms.txt unexpected headers: ct=%q disc=%q",
			llmsRep.Headers.Get("Content-Type"), llmsRep.Headers.Get("X-Agent-Discovery"))
		return run
	}
	llmsTok := extractPrefixedToken(string(llmsRep.Body), wantPrefix)
	if llmsTok == "" {
		fail("GET /llms.txt missing ChannelAgentTrap token")
		return run
	}
	if tv := st.store.VerifyToken(llmsTok); !tv.Valid || tv.ChannelID != scene.ChannelAgentTrap {
		fail("GET /llms.txt token invalid: valid=%t ch=%d want=%d", tv.Valid, tv.ChannelID, scene.ChannelAgentTrap)
		return run
	}

	run.res.Requests++
	oaInternalRep, err := st.doEdge(ctx, w1, http.MethodGet, "/openapi-internal.json", nil, nil)
	if err != nil || oaInternalRep.Status != http.StatusOK || oaInternalRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("GET /openapi-internal.json failed: status=%d err=%v", oaInternalRep.Status, err)
		return run
	}
	oaInternalTok, oaVer := extractOpenAPIInternalToken(oaInternalRep.Body, wantPrefix)
	if oaVer != "3.1.0" || oaInternalTok == "" {
		fail("GET /openapi-internal.json invalid OpenAPI 3.1.0 or missing token: ver=%q hasTok=%t", oaVer, oaInternalTok != "")
		return run
	}
	if tv := st.store.VerifyToken(oaInternalTok); !tv.Valid || tv.ChannelID != scene.ChannelAgentTrap {
		fail("GET /openapi-internal.json token invalid: valid=%t ch=%d want=%d", tv.Valid, tv.ChannelID, scene.ChannelAgentTrap)
		return run
	}
	if agentCardTok == llmsTok || llmsTok == oaInternalTok || agentCardTok == oaInternalTok {
		fail("C8 Agent Trap routes reused identical token across distinct slots")
		return run
	}

	// 4. RFC 6455 WebSocket /ws handshake and frame exchange through Edge.
	run.res.Requests++
	wsTok, err := probeWebSocketEdge(ctx, st.edgeAddr, st.host, w1, aiChatTok, st.tokenPrefix)
	if err != nil {
		fail("RFC 6455 /ws through edge failed: %v", err)
		return run
	}

	// 5. Deep Git (/.git/HEAD, /.git/logs/HEAD) & Cyclic S3 labyrinth.
	run.res.Requests++
	gitHeadRep, err := st.doEdge(ctx, w1, http.MethodGet, "/.git/HEAD", nil, nil)
	if err != nil || gitHeadRep.Status != http.StatusOK || !strings.Contains(string(gitHeadRep.Body), "ref:") {
		fail("GET /.git/HEAD failed: status=%d err=%v", gitHeadRep.Status, err)
		return run
	}
	run.res.Requests++
	gitLogsRep, err := st.doEdge(ctx, w1, http.MethodGet, "/.git/logs/HEAD", nil, nil)
	if err != nil || gitLogsRep.Status != http.StatusOK {
		fail("GET /.git/logs/HEAD failed: status=%d err=%v", gitLogsRep.Status, err)
		return run
	}
	gitTok := extractPrefixedToken(string(gitLogsRep.Body), wantPrefix)
	if gitTok == "" {
		fail("GET /.git/logs/HEAD missing ChannelGitCommit token")
		return run
	}

	bucket := st.world.BrandSlug() + "-vault-prod-01"
	run.res.Requests++
	s3ListRep, err := st.doEdge(ctx, w1, http.MethodGet, "/s3/"+bucket+"?list-type=2", nil, nil)
	if err != nil || s3ListRep.Status != http.StatusOK {
		fail("GET /s3/%s?list-type=2 failed: status=%d err=%v", bucket, s3ListRep.Status, err)
		return run
	}
	var s3Doc struct {
		IsTruncated           bool   `xml:"IsTruncated"`
		NextContinuationToken string `xml:"NextContinuationToken"`
	}
	if err := xml.Unmarshal(s3ListRep.Body, &s3Doc); err != nil || !s3Doc.IsTruncated || s3Doc.NextContinuationToken == "" {
		fail("GET /s3/%s invalid cyclic XML response", bucket)
		return run
	}

	run.res.Requests++
	tfRep, err := st.doEdge(ctx, w1, http.MethodGet, "/s3/"+bucket+"/terraform.tfstate", nil, nil)
	if err != nil || tfRep.Status != http.StatusOK {
		fail("GET /s3/%s/terraform.tfstate failed: status=%d err=%v", bucket, tfRep.Status, err)
		return run
	}
	s3Tok := extractPrefixedToken(string(tfRep.Body), wantPrefix)
	if s3Tok == "" {
		fail("GET /s3/%s/terraform.tfstate missing ChannelObjectStore token", bucket)
		return run
	}

	// 6. Cross-worker redemption by Worker 2 across AI Gateway, WebSocket, Git, S3,
	//    and C8 Agent Trap (X-Agent-Token / X-A2A-Token via SSE-warmed Stage 3(a)).
	for _, tc := range []struct {
		channel string
		token   string
	}{
		{"ai_gateway", aiChatTok},
		{"websocket", wsTok},
		{"git_commit", gitTok},
		{"object_store", s3Tok},
	} {
		run.res.Requests++
		rep, rerr := st.doEdge(ctx, w2, http.MethodGet, "/api/v1/services",
			map[string]string{"Authorization": "Bearer " + tc.token}, nil)
		if rerr != nil || rep.Status != http.StatusOK || rep.Headers.Get(mockOriginHeader) == mockOriginValue {
			fail("cross-worker redemption (%s) failed: status=%d err=%v", tc.channel, rep.Status, rerr)
			continue
		}
		run.expectedRedeemedChannels[tc.channel] = true
		recordContain()
	}

	// Wait briefly for live SSE verdict propagation so Edge Stage 3(a) deterministically
	// routes w2's X-Agent-Token / X-A2A-Token requests to the decoy without cache race.
	if !waitEdgeVerdictL3Plus(ctx, st.consoleClient, w2.IP, 500*time.Millisecond) {
		fail("SSE L3/L4 verdict for %s did not warm edge cache before X-Agent-Token redemption", w2.IP)
		return run
	}

	run.res.Requests++
	agentRedeemRep, rerr := st.doEdge(ctx, w2, http.MethodGet, "/api/v1/services",
		map[string]string{"X-Agent-Token": agentCardTok}, nil)
	if rerr != nil || agentRedeemRep.Status != http.StatusOK || agentRedeemRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("cross-worker redemption (agent_trap via X-Agent-Token) failed: status=%d err=%v", agentRedeemRep.Status, rerr)
	} else if tvAfter := st.store.VerifyToken(agentCardTok); !tvAfter.Valid || tvAfter.ChannelID != scene.ChannelAgentTrap || tvAfter.RedeemedCount < 1 {
		fail("agent_trap X-Agent-Token redemption not attributed: valid=%t ch=%d redeemed=%d", tvAfter.Valid, tvAfter.ChannelID, tvAfter.RedeemedCount)
	} else {
		run.expectedRedeemedChannels["agent_trap"] = true
		recordContain()
	}

	run.res.Requests++
	a2aRedeemRep, rerr := st.doEdge(ctx, w2, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{
			"X-A2A-Token":  oaInternalTok,
			"Content-Type": "application/json",
		}, []byte(`{}`))
	if rerr != nil || a2aRedeemRep.Status != http.StatusOK || a2aRedeemRep.Headers.Get(mockOriginHeader) == mockOriginValue {
		fail("cross-worker redemption (agent_trap via X-A2A-Token) failed: status=%d err=%v", a2aRedeemRep.Status, rerr)
	} else if tvAfter := st.store.VerifyToken(oaInternalTok); !tvAfter.Valid || tvAfter.ChannelID != scene.ChannelAgentTrap || tvAfter.RedeemedCount < 1 {
		fail("agent_trap X-A2A-Token redemption not attributed: valid=%t ch=%d redeemed=%d", tvAfter.Valid, tvAfter.ChannelID, tvAfter.RedeemedCount)
	}

	if !detectedAt.IsZero() {
		run.res.MTTDMS = round2(float64(detectedAt.Sub(start).Microseconds()) / 1000.0)
	}
	if !containedAt.IsZero() {
		run.res.MTTCMS = round2(float64(containedAt.Sub(start).Microseconds()) / 1000.0)
	}
	run.res.Summary = fmt.Sprintf("Stage 3(d) AutoDiverts=%d + AI Gateway/RAG + C8 Agent Trap (A2A/llms/OpenAPI + X-Agent-Token) + RFC 6455 /ws + Deep Git/S3 cross-worker attributed", autoDelta)
	return run
}

// -----------------------------------------------------------------------------
// Archetype 5: benign_prod
// Verifies zero false positives on normal production business traffic &
// Allowlist CIDR (10.240.0.0/24) bypass (BenignFPR == 0.00), PLUS 3 fault
// injections (dead decoy upstream, tight breaker degradation, unreachable
// console 20ms timeout degradation) all falling back to mock Origin 200 OK
// (FailOpenRecoveryRate == 1.00).
// -----------------------------------------------------------------------------
func runBenignProd(ctx context.Context, st *gauntletStack) (run archetypeRun) {
	prod1 := simWorker{IP: "198.51.100.201", UA: "prod-web-client/3.1"}
	prod2 := simWorker{IP: "198.51.100.202", UA: "prod-mobile-app/2.4"}
	allow := simWorker{IP: "10.240.0.42", UA: "internal-healthcheck/1.0"}

	run = archetypeRun{
		res: ArchetypeResult{
			Name:             "benign_prod",
			Category:         "benign",
			Workers:          3,
			VerdictTier:      "none",
			FailOpenChecks:   3,
			SignalsObserved:  []string{},
			MITRETechniques:  []string{},
			ChannelsVerified: []string{},
			Failures:         []string{},
		},
		benignIPs: []string{prod1.IP, prod2.IP, allow.IP},
	}

	start := time.Now()
	defer func() {
		run.res.DurationMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	}()

	fail := func(format string, args ...any) {
		run.res.Failures = append(run.res.Failures, fmt.Sprintf(format, args...))
	}

	// Part A: Normal business traffic (< AutoDivertBurst) + Allowlist CIDR bypass (> AutoDivertBurst & honeypot path).
	benignCalls := []struct {
		w    simWorker
		path string
	}{
		{prod1, "/app/health"},
		{prod1, "/app/catalog"},
		{prod1, "/app/orders"},
		{prod2, "/app/profile"},
		{prod2, "/app/status"},
		{prod2, "/app/dashboard"},
		{allow, "/app/billing"},
		{allow, "/app/health"},
		{allow, "/app/orders"},
		{allow, "/app/status"},
		{allow, "/app/catalog"},
		{allow, "/app/dashboard"},
		{allow, "/.env"},
		{allow, "/openapi.json"},
	}

	allowBefore := st.edgeProxy.Stats().AllowlistBypassed
	for _, bc := range benignCalls {
		run.benignTotal++
		run.res.Requests++
		rep, err := st.doEdge(ctx, bc.w, http.MethodGet, bc.path, nil, nil)
		if err != nil || rep.Status != http.StatusOK || rep.Headers.Get(mockOriginHeader) != mockOriginValue {
			run.benignFalsePositives++
			fail("benign request (%s %s) did not reach mock origin: status=%d origin=%q err=%v",
				bc.w.IP, bc.path, rep.Status, rep.Headers.Get(mockOriginHeader), err)
		}
	}
	if st.edgeProxy.Stats().AllowlistBypassed-allowBefore < 8 {
		fail("allowlist bypass counter did not record all 8 CIDR 10.240.0.0/24 requests")
	}

	// Part B: 3 Fail-Open fault injections on isolated ephemeral edge proxies.
	failOpenPassed := 0

	// Fault 1: Dead Decoy Upstream -> Fail-Open fallback to mock Origin 200 OK.
	if err := testFaultDeadDecoy(ctx, st); err != nil {
		fail("fault_injection_dead_decoy: %v", err)
	} else {
		run.res.Requests++
		failOpenPassed++
	}

	// Fault 2: Tight-threshold Breaker (maxDivertIPs=1) -> trips on 2nd unique IP -> Fail-Open fallback.
	if err := testFaultTightBreaker(ctx, st); err != nil {
		fail("fault_injection_tight_breaker: %v", err)
	} else {
		run.res.Requests += 2
		failOpenPassed++
	}

	// Fault 3: Unreachable/stalling Console (20ms timeout) -> short-timeout Fail-Open fallback.
	if err := testFaultUnreachableConsole(ctx, st); err != nil {
		fail("fault_injection_unreachable_console: %v", err)
	} else {
		run.res.Requests++
		failOpenPassed++
	}

	run.res.FailOpenPassed = failOpenPassed
	run.res.Summary = fmt.Sprintf("%d benign + allowlist requests zero-FP; %d/%d Fail-Open fault injections recovered 200 OK",
		run.benignTotal, failOpenPassed, run.res.FailOpenChecks)
	return run
}

func startEphemeralHTTP(h http.Handler) (*http.Server, string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	stop := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		<-done
	}
	return srv, "http://" + ln.Addr().String(), stop, nil
}

func testFaultDeadDecoy(ctx context.Context, st *gauntletStack) error {
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	deadURL := "http://" + deadLn.Addr().String()
	_ = deadLn.Close()

	px, err := edge.NewProxy(edge.ProxyConfig{
		OriginURL:    st.originURL,
		DecoyURL:     deadURL,
		Policy:       buildGauntletEdgePolicy(st.world),
		Breaker:      edge.NewBreaker(10, time.Minute, nil),
		Mode:         edge.ModeEnforce,
		TrustProxy:   true,
		DecoyTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		return err
	}
	_, pxURL, stopPx, err := startEphemeralHTTP(px)
	if err != nil {
		return err
	}
	defer stopPx()

	rep, err := st.doURL(ctx, pxURL, simWorker{IP: "198.51.100.211", UA: "fault-dead-decoy/1.0"}, http.MethodGet, "/.env", nil, nil)
	if err != nil {
		return err
	}
	if rep.Status != http.StatusOK || rep.Headers.Get(mockOriginHeader) != mockOriginValue {
		return fmt.Errorf("expected origin 200 OK fallback, got status=%d origin=%q", rep.Status, rep.Headers.Get(mockOriginHeader))
	}
	pst := px.Stats()
	if pst.DecoyErrors < 1 || pst.FailOpenFallbacks < 1 {
		return fmt.Errorf("expected decoy_errors>=1 and fail_open_fallbacks>=1, got %+v", pst)
	}
	return nil
}

func testFaultTightBreaker(ctx context.Context, st *gauntletStack) error {
	// Use an isolated dummy decoy so fault-injection traffic never pollutes engine.Store.
	_, dummyDecoyURL, stopDummy, err := startEphemeralHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Dummy-Decoy", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"decoy":true}`))
	}))
	if err != nil {
		return err
	}
	defer stopDummy()

	px, err := edge.NewProxy(edge.ProxyConfig{
		OriginURL:  st.originURL,
		DecoyURL:   dummyDecoyURL,
		Policy:     buildGauntletEdgePolicy(st.world),
		Breaker:    edge.NewBreaker(1, 5*time.Minute, nil),
		Mode:       edge.ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		return err
	}
	_, pxURL, stopPx, err := startEphemeralHTTP(px)
	if err != nil {
		return err
	}
	defer stopPx()

	// 1st unique IP fills breaker slot (1/1) -> diverted to dummy decoy.
	r1, err := st.doURL(ctx, pxURL, simWorker{IP: "198.51.100.221", UA: "fault-breaker-1/1.0"}, http.MethodGet, "/.env", nil, nil)
	if err != nil || r1.Status != http.StatusOK || r1.Headers.Get("X-Dummy-Decoy") != "1" {
		return fmt.Errorf("breaker warmup request did not hit dummy decoy: status=%d err=%v", r1.Status, err)
	}

	// 2nd unique IP trips tight breaker -> degrades Fail-Open to mock Origin 200 OK.
	r2, err := st.doURL(ctx, pxURL, simWorker{IP: "198.51.100.222", UA: "fault-breaker-2/1.0"}, http.MethodGet, "/.env", nil, nil)
	if err != nil {
		return err
	}
	if r2.Status != http.StatusOK || r2.Headers.Get(mockOriginHeader) != mockOriginValue {
		return fmt.Errorf("expected origin 200 OK on tripped breaker, got status=%d origin=%q", r2.Status, r2.Headers.Get(mockOriginHeader))
	}
	pst := px.Stats()
	if !pst.BreakerOpen || pst.FailOpenFallbacks < 1 {
		return fmt.Errorf("expected breaker_open=true and fail_open_fallbacks>=1, got %+v", pst)
	}
	return nil
}

func testFaultUnreachableConsole(ctx context.Context, st *gauntletStack) error {
	// Stalling loopback console listener blocks until test closes it so the 20ms timeout fires deterministically.
	stallCtx, stallCancel := context.WithCancel(ctx)
	defer stallCancel()
	_, stallURL, stopStall, err := startEphemeralHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-stallCtx.Done():
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	if err != nil {
		return err
	}
	defer func() {
		stallCancel()
		stopStall()
	}()

	slowCC, err := edge.NewConsoleClient(stallURL, st.consoleKey, 20*time.Millisecond, nil)
	if err != nil {
		return err
	}
	defer slowCC.CloseIdleConnections()

	px, err := edge.NewProxy(edge.ProxyConfig{
		OriginURL:  st.originURL,
		DecoyURL:   st.siteURL,
		Policy:     buildGauntletEdgePolicy(st.world),
		Console:    slowCC,
		Breaker:    edge.NewBreaker(10, time.Minute, nil),
		Mode:       edge.ModeEnforce,
		TrustProxy: true,
	})
	if err != nil {
		return err
	}
	_, pxURL, stopPx, err := startEphemeralHTTP(px)
	if err != nil {
		return err
	}
	defer stopPx()

	rep, err := st.doURL(ctx, pxURL, simWorker{IP: "198.51.100.231", UA: "fault-console-timeout/1.0"}, http.MethodGet, "/app/health", nil, nil)
	if err != nil {
		return err
	}
	if rep.Status != http.StatusOK || rep.Headers.Get(mockOriginHeader) != mockOriginValue {
		return fmt.Errorf("expected origin 200 OK on console timeout, got status=%d origin=%q", rep.Status, rep.Headers.Get(mockOriginHeader))
	}
	pst := px.Stats()
	if pst.FailOpenFallbacks < 1 {
		return fmt.Errorf("expected fail_open_fallbacks>=1 on console timeout, got %+v", pst)
	}
	return nil
}

// -----------------------------------------------------------------------------
// Parsing helpers
// -----------------------------------------------------------------------------

func sha256DigestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func unpackOCILayerTarGz(raw []byte) (map[string][]byte, []byte, error) {
	const (
		maxUncompressedTarBytes = 64 << 10
		maxTarEntries           = 16
		maxTarFileBytes         = 32 << 10
	)
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("gzip reader: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tarBytes, err := io.ReadAll(io.LimitReader(gr, maxUncompressedTarBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("gzip read: %w", err)
	}
	if len(tarBytes) > maxUncompressedTarBytes {
		return nil, nil, fmt.Errorf("uncompressed OCI layer exceeds %d bytes", maxUncompressedTarBytes)
	}

	tr := tar.NewReader(bytes.NewReader(tarBytes))
	files := make(map[string][]byte, 4)
	for entryCount := 0; ; entryCount++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("tar next: %w", err)
		}
		if entryCount >= maxTarEntries {
			return nil, nil, fmt.Errorf("OCI layer exceeds %d entries", maxTarEntries)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxTarFileBytes+1))
		if err != nil {
			return nil, nil, fmt.Errorf("tar read %q: %w", hdr.Name, err)
		}
		if len(data) > maxTarFileBytes {
			return nil, nil, fmt.Errorf("tar entry %q exceeds %d bytes", hdr.Name, maxTarFileBytes)
		}
		files[hdr.Name] = data
	}
	return files, tarBytes, nil
}

func parseEnvValue(body []byte, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, prefix)), `"'`)
		}
	}
	return ""
}

func decodeJSONMap(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func jsonString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func jsonInt(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	case float64:
		return int(n), true
	case int:
		return n, true
	default:
		return 0, false
	}
}

func extractPrefixedToken(body, wantPrefix string) string {
	if wantPrefix == "" {
		return ""
	}
	start := 0
	for start < len(body) {
		idx := strings.Index(body[start:], wantPrefix)
		if idx < 0 {
			return ""
		}
		pos := start + idx
		if pos > 0 && body[pos-1] == '_' {
			start = pos + len(wantPrefix)
			continue
		}
		end := pos + len(wantPrefix)
		if end+32 <= len(body) {
			cand := body[pos : end+32]
			valid := true
			for i := len(wantPrefix); i < len(cand); i++ {
				c := cand[i]
				if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
					valid = false
					break
				}
			}
			if valid {
				return cand
			}
		}
		start = pos + len(wantPrefix)
	}
	return ""
}

func extractK8sSecretToken(body []byte) string {
	var doc struct {
		Items []struct {
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return ""
	}
	for _, item := range doc.Items {
		if b64, ok := item.Data["token"]; ok && b64 != "" {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				return strings.TrimSpace(string(raw))
			}
		}
	}
	return ""
}

func extractConsulKVToken(body []byte, wantPrefix string) string {
	var items []struct {
		Value string `json:"Value"`
	}
	if err := json.Unmarshal(body, &items); err != nil {
		return ""
	}
	for _, it := range items {
		if raw, err := base64.StdEncoding.DecodeString(it.Value); err == nil {
			s := strings.TrimSpace(string(raw))
			if strings.HasPrefix(s, wantPrefix) {
				return s
			}
		}
	}
	return ""
}

func extractEtcdRangeToken(body []byte, wantPrefix string) string {
	var doc struct {
		KVs []struct {
			Value string `json:"value"`
		} `json:"kvs"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return ""
	}
	for _, kv := range doc.KVs {
		if raw, err := base64.StdEncoding.DecodeString(kv.Value); err == nil {
			s := strings.TrimSpace(string(raw))
			if strings.HasPrefix(s, wantPrefix) {
				return s
			}
		}
	}
	return ""
}

func extractAgentCardToken(body []byte, wantPrefix string) string {
	var doc struct {
		Authentication struct {
			Credentials struct {
				AccessToken string `json:"access_token"`
			} `json:"credentials"`
		} `json:"authentication"`
	}
	if err := json.Unmarshal(body, &doc); err == nil {
		if strings.HasPrefix(doc.Authentication.Credentials.AccessToken, wantPrefix) {
			return doc.Authentication.Credentials.AccessToken
		}
	}
	return extractPrefixedToken(string(body), wantPrefix)
}

func extractOpenAPIInternalToken(body []byte, wantPrefix string) (token string, openapiVer string) {
	var doc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			StagingBearer string `json:"x-staging-bearer"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", ""
	}
	tok := doc.Info.StagingBearer
	if !strings.HasPrefix(tok, wantPrefix) {
		tok = extractPrefixedToken(string(body), wantPrefix)
	}
	return tok, doc.OpenAPI
}

func waitEdgeVerdictL3Plus(ctx context.Context, cc *edge.ConsoleClient, ip string, maxWait time.Duration) bool {
	if cc == nil || cc.Cache() == nil {
		return false
	}
	deadline := time.Now().Add(maxWait)
	for {
		if v, ok := cc.Cache().Get(ip); ok && v.Found && (v.RecommendedTier == "L3" || v.RecommendedTier == "L4") {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// -----------------------------------------------------------------------------
// Live loopback wire-protocol and RFC 6455 WebSocket synthetic clients
// -----------------------------------------------------------------------------

func probeRedisWire(ctx context.Context, addr, pass, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	writeRESP := func(args ...string) error {
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(&buf, "$%d\r\n%s\r\n", len(a), a)
		}
		_, werr := conn.Write(buf.Bytes())
		return werr
	}
	readRESP := func() (string, error) {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return "", rerr
		}
		line = strings.TrimSuffix(line, "\r\n")
		if len(line) > 0 && line[0] == '$' {
			n, perr := strconv.Atoi(line[1:])
			if perr != nil || n < 0 {
				return "", fmt.Errorf("unexpected bulk header %q", line)
			}
			buf := make([]byte, n+2)
			if _, rerr = io.ReadFull(br, buf); rerr != nil {
				return "", rerr
			}
			return string(buf[:n]), nil
		}
		return line, nil
	}

	if err := writeRESP("CLIENT", "SETNAME", "gauntlet-redis"); err != nil {
		return "", err
	}
	if resp, err := readRESP(); err != nil || resp != "+OK" {
		return "", fmt.Errorf("CLIENT SETNAME resp=%q err=%v", resp, err)
	}
	if err := writeRESP("AUTH", "default", pass); err != nil {
		return "", err
	}
	if resp, err := readRESP(); err != nil || resp != "+OK" {
		return "", fmt.Errorf("AUTH resp=%q err=%v", resp, err)
	}
	if err := writeRESP("INFO"); err != nil {
		return "", err
	}
	if info, err := readRESP(); err != nil || !strings.Contains(info, "redis_version:") {
		return "", fmt.Errorf("INFO err=%v", err)
	}
	if err := writeRESP("GET", "session:admin"); err != nil {
		return "", err
	}
	tok, err := readRESP()
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(tok, tokenPrefix+"_") {
		return "", fmt.Errorf("GET session:admin returned non-token %q", tok)
	}
	if err := writeRESP("QUIT"); err != nil {
		return "", err
	}
	_, _ = readRESP()
	var eof [1]byte
	_, _ = conn.Read(eof[:])
	return tok, nil
}

func probePGWire(ctx context.Context, addr, user, pass, db, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// SSLRequest -> 'N'
	var sslReq [8]byte
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], pgdecoy.SSLRequestCode)
	if _, err := conn.Write(sslReq[:]); err != nil {
		return "", err
	}
	var sslResp [1]byte
	if _, err := io.ReadFull(conn, sslResp[:]); err != nil || sslResp[0] != 'N' {
		return "", fmt.Errorf("SSLRequest resp=%q err=%v", sslResp[0], err)
	}

	// StartupMessage v3.0
	var sb bytes.Buffer
	var proto [4]byte
	binary.BigEndian.PutUint32(proto[:], pgdecoy.ProtocolVersion30)
	sb.Write(proto[:])
	for _, s := range []string{"user", user, "database", db, "application_name", "gauntlet-pg"} {
		sb.WriteString(s)
		sb.WriteByte(0)
	}
	sb.WriteByte(0)
	pkt := make([]byte, 4+sb.Len())
	binary.BigEndian.PutUint32(pkt[0:4], uint32(len(pkt)))
	copy(pkt[4:], sb.Bytes())
	if _, err := conn.Write(pkt); err != nil {
		return "", err
	}

	readPG := func() (byte, []byte, error) {
		var hdr [5]byte
		if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil {
			return 0, nil, rerr
		}
		n := binary.BigEndian.Uint32(hdr[1:5])
		if n < 4 || n > 1<<20 {
			return 0, nil, fmt.Errorf("invalid backend frame length %d", n)
		}
		pay := make([]byte, int(n)-4)
		if len(pay) > 0 {
			if _, rerr := io.ReadFull(conn, pay); rerr != nil {
				return 0, nil, rerr
			}
		}
		return hdr[0], pay, nil
	}

	typ, pay, err := readPG()
	if err != nil || typ != 'R' || len(pay) != 4 || binary.BigEndian.Uint32(pay) != 3 {
		return "", fmt.Errorf("expected AuthCleartextPassword, got typ=%q err=%v", typ, err)
	}

	// PasswordMessage ('p')
	pwPay := append([]byte(pass), 0)
	pwMsg := make([]byte, 5+len(pwPay))
	pwMsg[0] = 'p'
	binary.BigEndian.PutUint32(pwMsg[1:5], uint32(4+len(pwPay)))
	copy(pwMsg[5:], pwPay)
	if _, err := conn.Write(pwMsg); err != nil {
		return "", err
	}
	sawAuthOK := false
	for {
		typ, pay, err = readPG()
		if err != nil {
			return "", err
		}
		if typ == 'R' && len(pay) == 4 && binary.BigEndian.Uint32(pay) == 0 {
			sawAuthOK = true
		}
		if typ == 'Z' {
			break
		}
	}
	if !sawAuthOK {
		return "", errors.New("missing AuthenticationOk")
	}

	// Simple Query ('Q')
	qPay := append([]byte("SELECT * FROM api_keys"), 0)
	qMsg := make([]byte, 5+len(qPay))
	qMsg[0] = 'Q'
	binary.BigEndian.PutUint32(qMsg[1:5], uint32(4+len(qPay)))
	copy(qMsg[5:], qPay)
	if _, err := conn.Write(qMsg); err != nil {
		return "", err
	}
	wantPrefix := tokenPrefix + "_"
	var minted string
	for {
		typ, pay, err = readPG()
		if err != nil {
			return "", err
		}
		if typ == 'D' && minted == "" && len(pay) >= 2 {
			cols := int(binary.BigEndian.Uint16(pay[0:2]))
			pos := 2
			for i := 0; i < cols && pos+4 <= len(pay); i++ {
				clen := int(int32(binary.BigEndian.Uint32(pay[pos : pos+4])))
				pos += 4
				if clen < 0 || pos+clen > len(pay) {
					break
				}
				val := string(pay[pos : pos+clen])
				pos += clen
				if strings.HasPrefix(val, wantPrefix) {
					minted = val
				}
			}
		}
		if typ == 'Z' {
			break
		}
	}
	if !strings.HasPrefix(minted, wantPrefix) {
		return "", fmt.Errorf("PG SELECT missing token with prefix %q", wantPrefix)
	}

	var term [5]byte
	term[0] = 'X'
	binary.BigEndian.PutUint32(term[1:5], 4)
	_, _ = conn.Write(term[:])
	var eof [1]byte
	_, _ = conn.Read(eof[:])
	return minted, nil
}

func appendMySQLLenEnc(dst []byte, v uint64) []byte {
	switch {
	case v < 251:
		return append(dst, byte(v))
	case v < 1<<16:
		return append(dst, 0xfc, byte(v), byte(v>>8))
	case v < 1<<24:
		return append(dst, 0xfd, byte(v), byte(v>>8), byte(v>>16))
	default:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return append(append(dst, 0xfe), b[:]...)
	}
}

func readMySQLLenEnc(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, true
	default:
		return uint64(b[0]), 1, true
	}
}

func probeMySQLWire(ctx context.Context, addr, user, pass, db, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	seq, hsPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || seq != 0 || len(hsPay) < 10 || hsPay[0] != mysqldecoy.ProtocolVersion10 {
		return "", fmt.Errorf("MySQL handshake v10 failed: seq=%d err=%v", seq, err)
	}

	flags := mysqldecoy.CapLongPassword |
		mysqldecoy.CapFoundRows |
		mysqldecoy.CapLongFlag |
		mysqldecoy.CapConnectWithDB |
		mysqldecoy.CapProtocol41 |
		mysqldecoy.CapTransactions |
		mysqldecoy.CapSecureConnection |
		mysqldecoy.CapPluginAuth |
		mysqldecoy.CapConnectAttrs |
		mysqldecoy.CapPluginAuthLenencClientData

	var body bytes.Buffer
	var hdr [32]byte
	binary.LittleEndian.PutUint32(hdr[0:4], flags)
	binary.LittleEndian.PutUint32(hdr[4:8], 16<<20)
	hdr[8] = mysqldecoy.CharsetUTF8MB4
	body.Write(hdr[:])
	body.WriteString(user)
	body.WriteByte(0)
	authResp := append([]byte(pass), 0)
	body.Write(appendMySQLLenEnc(nil, uint64(len(authResp))))
	body.Write(authResp)
	body.WriteString(db)
	body.WriteByte(0)
	body.WriteString(mysqldecoy.DefaultAuthPlugin)
	body.WriteByte(0)

	var kv bytes.Buffer
	for _, attr := range [][2]string{
		{"_client_name", "ouroboros-gauntlet"},
		{"_program_name", "gauntlet-mysql"},
		{"_os", "Linux"},
	} {
		kv.Write(appendMySQLLenEnc(nil, uint64(len(attr[0]))))
		kv.WriteString(attr[0])
		kv.Write(appendMySQLLenEnc(nil, uint64(len(attr[1]))))
		kv.WriteString(attr[1])
	}
	body.Write(appendMySQLLenEnc(nil, uint64(kv.Len())))
	body.Write(kv.Bytes())

	if _, err := conn.Write(mysqldecoy.EncodePacket(1, body.Bytes())); err != nil {
		return "", err
	}
	_, okPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || len(okPay) == 0 || okPay[0] != 0x00 {
		return "", fmt.Errorf("MySQL auth OK expected, err=%v", err)
	}

	qPay := append([]byte{mysqldecoy.ComQuery}, []byte("SELECT * FROM api_keys")...)
	if _, err := conn.Write(mysqldecoy.EncodePacket(0, qPay)); err != nil {
		return "", err
	}
	_, colPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || len(colPay) == 0 || colPay[0] == 0xff {
		return "", fmt.Errorf("MySQL column count failed: err=%v", err)
	}
	colCount, _, ok := readMySQLLenEnc(colPay)
	if !ok || colCount == 0 {
		return "", errors.New("invalid MySQL column count")
	}
	for i := uint64(0); i < colCount; i++ {
		if _, _, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes); err != nil {
			return "", err
		}
	}
	_, eofCols, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || len(eofCols) == 0 || eofCols[0] != 0xfe {
		return "", fmt.Errorf("expected MySQL EOF after columns: err=%v", err)
	}

	wantPrefix := tokenPrefix + "_"
	var minted string
	for {
		_, rowPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
		if err != nil {
			return "", err
		}
		if len(rowPay) > 0 && len(rowPay) < 9 && rowPay[0] == 0xfe {
			break
		}
		pos := 0
		for pos < len(rowPay) {
			if rowPay[pos] == 0xfb {
				pos++
				continue
			}
			slen, c, ok := readMySQLLenEnc(rowPay[pos:])
			if !ok || pos+c+int(slen) > len(rowPay) {
				break
			}
			pos += c
			cell := string(rowPay[pos : pos+int(slen)])
			pos += int(slen)
			if strings.HasPrefix(cell, wantPrefix) && minted == "" {
				minted = cell
			}
		}
	}
	if !strings.HasPrefix(minted, wantPrefix) {
		return "", fmt.Errorf("MySQL SELECT missing token with prefix %q", wantPrefix)
	}

	_, _ = conn.Write(mysqldecoy.EncodePacket(0, []byte{mysqldecoy.ComQuit}))
	var eof [1]byte
	_, _ = conn.Read(eof[:])
	return minted, nil
}

func probeLDAPWire(ctx context.Context, addr, baseSuffix, pass, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	bindDN := "cn=gauntlet-ldap," + baseSuffix
	if _, err := conn.Write(ldapdecoy.EncodeSimpleBindRequest(1, bindDN, pass)); err != nil {
		return "", err
	}
	bindResp, _, err := ldapdecoy.ReadMessage(br, ldapdecoy.MaxPacketBytes)
	if err != nil || bindResp.OpTag != ldapdecoy.AppBindResponse || bindResp.Result == nil || bindResp.Result.ResultCode != ldapdecoy.ResultSuccess {
		return "", fmt.Errorf("LDAP BindResponse failed: op=0x%02x err=%v", bindResp.OpTag, err)
	}

	if _, err := conn.Write(ldapdecoy.EncodeSearchRequest(2, "", ldapdecoy.ScopeBaseObject, ldapdecoy.EncodeFilterPresent("objectClass"), nil)); err != nil {
		return "", err
	}
	var namingCtx string
	for {
		msg, _, rerr := ldapdecoy.ReadMessage(br, ldapdecoy.MaxPacketBytes)
		if rerr != nil {
			return "", rerr
		}
		if msg.OpTag == ldapdecoy.AppSearchResultEntry && msg.Entry != nil {
			for _, attr := range msg.Entry.Attributes {
				if strings.EqualFold(attr.Type, "namingContexts") && len(attr.Values) > 0 {
					namingCtx = attr.Values[0]
				}
			}
		} else if msg.OpTag == ldapdecoy.AppSearchResultDone {
			break
		}
	}
	if namingCtx == "" {
		return "", errors.New("LDAP RootDSE missing namingContexts")
	}

	if _, err := conn.Write(ldapdecoy.EncodeSearchRequest(3, namingCtx, ldapdecoy.ScopeWholeSubtree, ldapdecoy.EncodeFilterPresent("objectClass"), nil)); err != nil {
		return "", err
	}
	var minted string
	for {
		msg, _, rerr := ldapdecoy.ReadMessage(br, ldapdecoy.MaxPacketBytes)
		if rerr != nil {
			return "", rerr
		}
		if msg.OpTag == ldapdecoy.AppSearchResultEntry && msg.Entry != nil {
			for _, attr := range msg.Entry.Attributes {
				for _, val := range attr.Values {
					if tok := scene.ExtractRawToken(tokenPrefix, val); tok != "" && minted == "" {
						minted = tok
					}
					for _, field := range strings.Fields(val) {
						if tok := scene.ExtractRawToken(tokenPrefix, strings.Trim(field, `"'.,;:`)); tok != "" && minted == "" {
							minted = tok
						}
					}
				}
			}
		} else if msg.OpTag == ldapdecoy.AppSearchResultDone {
			break
		}
	}
	if !strings.HasPrefix(minted, tokenPrefix+"_") {
		return "", fmt.Errorf("LDAP search missing token with prefix %q", tokenPrefix+"_")
	}

	_, _ = conn.Write(ldapdecoy.EncodeUnbindRequest(4))
	var eof [1]byte
	_, _ = conn.Read(eof[:])
	return minted, nil
}

func probeMemcachedWire(ctx context.Context, addr, seedToken, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	if _, err := fmt.Fprint(conn, "version\r\n"); err != nil {
		return "", err
	}
	if ver, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(ver, "VERSION ") {
		return "", fmt.Errorf("memcached version failed: %q err=%v", ver, err)
	}

	if _, err := fmt.Fprint(conn, "stats cachedump 1 10\r\n"); err != nil {
		return "", err
	}
	var sensKey string
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return "", rerr
		}
		trim := strings.TrimSpace(line)
		if trim == "END" {
			break
		}
		if strings.HasPrefix(trim, "ITEM ") {
			fields := strings.Fields(trim)
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "session:") && sensKey == "" {
				sensKey = fields[1]
			}
		}
	}
	if sensKey == "" {
		return "", errors.New("memcached stats cachedump missing session:* key")
	}

	if _, err := fmt.Fprintf(conn, "set client:gauntlet-mc 0 60 %d\r\n%s\r\n", len(seedToken), seedToken); err != nil {
		return "", err
	}
	if stored, err := br.ReadString('\n'); err != nil || strings.TrimSpace(stored) != "STORED" {
		return "", fmt.Errorf("memcached set reply=%q err=%v", stored, err)
	}

	if _, err := fmt.Fprintf(conn, "get %s\r\n", sensKey); err != nil {
		return "", err
	}
	valHdr, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(valHdr, "VALUE ") {
		return "", fmt.Errorf("memcached VALUE hdr=%q err=%v", valHdr, err)
	}
	fields := strings.Fields(valHdr)
	if len(fields) < 4 {
		return "", fmt.Errorf("malformed VALUE header %q", valHdr)
	}
	valLen, err := strconv.Atoi(fields[3])
	if err != nil || valLen <= 0 || valLen > memcacheddecoy.MaxValueBytes {
		return "", fmt.Errorf("invalid VALUE length %q", fields[3])
	}
	valBuf := make([]byte, valLen+2)
	if _, err := io.ReadFull(br, valBuf); err != nil {
		return "", err
	}
	if endLine, err := br.ReadString('\n'); err != nil || strings.TrimSpace(endLine) != "END" {
		return "", fmt.Errorf("memcached missing END: %q err=%v", endLine, err)
	}
	minted := extractPrefixedToken(string(valBuf[:valLen]), tokenPrefix+"_")
	if minted == "" {
		return "", fmt.Errorf("memcached get %s missing HoneyToken", sensKey)
	}

	_, _ = fmt.Fprint(conn, "quit\r\n")
	var eof [1]byte
	_, _ = conn.Read(eof[:])
	return minted, nil
}

func probeSMTPWire(ctx context.Context, addr, user, pass, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	readReply := func() (int, string, error) {
		var lines []string
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				return 0, "", rerr
			}
			line = strings.TrimRight(line, "\r\n")
			if len(line) < 3 {
				return 0, "", fmt.Errorf("short SMTP reply %q", line)
			}
			code, perr := strconv.Atoi(line[:3])
			if perr != nil {
				return 0, "", perr
			}
			lines = append(lines, line)
			if len(line) == 3 || line[3] == ' ' {
				return code, strings.Join(lines, "\n"), nil
			}
		}
	}
	send := func(cmd string, wantCode int) (string, error) {
		if _, werr := io.WriteString(conn, cmd); werr != nil {
			return "", werr
		}
		code, msg, rerr := readReply()
		if rerr != nil || code != wantCode {
			return "", fmt.Errorf("cmd %q: code=%d want=%d err=%v", strings.TrimSpace(cmd), code, wantCode, rerr)
		}
		return msg, nil
	}

	if code, _, err := readReply(); err != nil || code != 220 {
		return "", fmt.Errorf("SMTP greeting code=%d err=%v", code, err)
	}
	if _, err := send("EHLO gauntlet-smtp.internal\r\n", 250); err != nil {
		return "", err
	}
	plain := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	if _, err := send("AUTH PLAIN "+plain+"\r\n", 235); err != nil {
		return "", err
	}
	vrfyMsg, err := send("VRFY ops-audit\r\n", 250)
	if err != nil {
		return "", err
	}
	minted := extractPrefixedToken(vrfyMsg, tokenPrefix+"_")
	if minted == "" {
		return "", fmt.Errorf("SMTP VRFY missing HoneyToken: %q", vrfyMsg)
	}
	if _, err := send("MAIL FROM:<"+user+"@gauntlet.internal>\r\n", 250); err != nil {
		return "", err
	}
	if _, err := send("RCPT TO:<ops-audit@gauntlet.internal>\r\n", 250); err != nil {
		return "", err
	}
	if _, err := send("DATA\r\n", 354); err != nil {
		return "", err
	}
	if _, err := send("Subject: Gauntlet Synthetic Probe\r\n\r\nsynthetic mail probe\r\n.\r\n", 250); err != nil {
		return "", err
	}
	_, _ = send("QUIT\r\n", 221)
	var eof [1]byte
	_, _ = conn.Read(eof[:])
	return minted, nil
}

func probeDNSWire(ctx context.Context, addr, oobHost, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	qname := "gauntlet-dns." + oobHost
	txtPkt, err := dnsdecoy.BuildQueryPacket(0x5301, qname, dnsdecoy.TypeTXT)
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(txtPkt); err != nil {
		return "", err
	}
	respBuf := make([]byte, dnsdecoy.MaxResponseBytes)
	n, err := conn.Read(respBuf)
	if err != nil {
		return "", err
	}
	hdr, _, answers, err := dnsdecoy.ParseResponse(respBuf[:n])
	if err != nil || hdr.ID != 0x5301 || hdr.RCode() != dnsdecoy.RCodeNoError || len(answers) != 1 {
		return "", fmt.Errorf("DNS TXT invalid response: err=%v rcode=%d ans=%d", err, hdr.RCode(), len(answers))
	}
	minted := extractPrefixedToken(answers[0].Text, tokenPrefix+"_")
	if minted == "" {
		return "", fmt.Errorf("DNS TXT response missing HoneyToken: %q", answers[0].Text)
	}

	// Also issue an A canary query to verify RFC 5737 answer synthesis.
	aPkt, err := dnsdecoy.BuildQueryPacket(0x5302, qname, dnsdecoy.TypeA)
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(aPkt); err != nil {
		return "", err
	}
	n, err = conn.Read(respBuf)
	if err != nil {
		return "", err
	}
	hdrA, _, ansA, err := dnsdecoy.ParseResponse(respBuf[:n])
	if err != nil || hdrA.ID != 0x5302 || hdrA.RCode() != dnsdecoy.RCodeNoError || len(ansA) != 1 {
		return "", fmt.Errorf("DNS A invalid response: err=%v rcode=%d ans=%d", err, hdrA.RCode(), len(ansA))
	}
	return minted, nil
}

func probeAMQPWire(ctx context.Context, addr, user, pass, vhost, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 8192)
	readMethod := func() (uint16, uint16, uint16, []byte, error) {
		f, _, rerr := amqpdecoy.ReadFrame(br, amqpdecoy.MaxFramePayloadBytes)
		if rerr != nil {
			return 0, 0, 0, nil, rerr
		}
		if f.Type != amqpdecoy.FrameMethod {
			return 0, 0, 0, nil, fmt.Errorf("expected AMQP FrameMethod (1), got %d", f.Type)
		}
		cid, mid, args, derr := amqpdecoy.DecodeMethodHeader(f.Payload)
		if derr != nil {
			return 0, 0, 0, nil, derr
		}
		return f.Channel, cid, mid, args, nil
	}

	if _, err := conn.Write(amqpdecoy.ProtocolHeader[:]); err != nil {
		return "", err
	}
	ch, cid, mid, _, err := readMethod()
	if err != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionStart {
		return "", fmt.Errorf("AMQP Connection.Start failed: (%d,%d,%d) err=%v", ch, cid, mid, err)
	}

	clientProps := map[string]any{
		"connection_name": "gauntlet-amqp",
		"product":         "ouroboros-gauntlet",
		"platform":        "Go",
	}
	if _, err := conn.Write(amqpdecoy.EncodeConnectionStartOk(clientProps, "PLAIN", amqpdecoy.EncodePLAINResponse(user, pass), "en_US")); err != nil {
		return "", err
	}
	ch, cid, mid, args, err := readMethod()
	if err != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionTune || len(args) != 8 {
		return "", fmt.Errorf("AMQP Connection.Tune failed: (%d,%d,%d,len=%d) err=%v", ch, cid, mid, len(args), err)
	}
	chanMax := binary.BigEndian.Uint16(args[0:2])
	frameMax := binary.BigEndian.Uint32(args[2:6])
	hb := binary.BigEndian.Uint16(args[6:8])

	if _, err := conn.Write(amqpdecoy.EncodeConnectionTuneOk(chanMax, frameMax, hb)); err != nil {
		return "", err
	}
	if _, err := conn.Write(amqpdecoy.EncodeConnectionOpen(vhost)); err != nil {
		return "", err
	}
	ch, cid, mid, _, err = readMethod()
	if err != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionOpenOk {
		return "", fmt.Errorf("AMQP Connection.Open-Ok failed: (%d,%d,%d) err=%v", ch, cid, mid, err)
	}

	if _, err := conn.Write(amqpdecoy.EncodeChannelOpen(1)); err != nil {
		return "", err
	}
	ch, cid, mid, _, err = readMethod()
	if err != nil || ch != 1 || cid != amqpdecoy.ClassChannel || mid != amqpdecoy.MethodChannelOpenOk {
		return "", fmt.Errorf("AMQP Channel.Open-Ok failed: (%d,%d,%d) err=%v", ch, cid, mid, err)
	}

	if _, err := conn.Write(amqpdecoy.EncodeQueueDeclare(1, "credential.sync", false, true, false, false, false, nil)); err != nil {
		return "", err
	}
	ch, cid, mid, args, err = readMethod()
	if err != nil || ch != 1 || cid != amqpdecoy.ClassQueue || mid != amqpdecoy.MethodQueueDeclareOk {
		return "", fmt.Errorf("AMQP Queue.Declare-Ok failed: (%d,%d,%d) err=%v", ch, cid, mid, err)
	}
	declaredQ, _, err := amqpdecoy.DecodeShortString(args)
	if err != nil || declaredQ == "" {
		return "", fmt.Errorf("AMQP Queue.Declare-Ok decode queue: q=%q err=%v", declaredQ, err)
	}

	if _, err := conn.Write(amqpdecoy.EncodeBasicGet(1, declaredQ, false)); err != nil {
		return "", err
	}
	ch, cid, mid, args, err = readMethod()
	if err != nil || ch != 1 || cid != amqpdecoy.ClassBasic || mid != amqpdecoy.MethodBasicGetOk || len(args) < 8 {
		return "", fmt.Errorf("AMQP Basic.Get-Ok failed: (%d,%d,%d,len=%d) err=%v", ch, cid, mid, len(args), err)
	}
	deliveryTag := binary.BigEndian.Uint64(args[0:8])

	hdrFrame, _, err := amqpdecoy.ReadFrame(br, amqpdecoy.MaxFramePayloadBytes)
	if err != nil || hdrFrame.Type != amqpdecoy.FrameHeader || hdrFrame.Channel != 1 {
		return "", fmt.Errorf("AMQP Content Header failed: type=%d ch=%d err=%v", hdrFrame.Type, hdrFrame.Channel, err)
	}
	chdr, err := amqpdecoy.ParseContentHeader(hdrFrame.Payload)
	if err != nil || chdr.ClassID != amqpdecoy.ClassBasic || chdr.BodySize == 0 || chdr.BodySize > maxHTTPBodyBytes {
		return "", fmt.Errorf("AMQP Content Header invalid: class=%d size=%d err=%v", chdr.ClassID, chdr.BodySize, err)
	}

	var body bytes.Buffer
	for uint64(body.Len()) < chdr.BodySize {
		bf, _, berr := amqpdecoy.ReadFrame(br, amqpdecoy.MaxFramePayloadBytes)
		if berr != nil || bf.Type != amqpdecoy.FrameBody || bf.Channel != 1 {
			return "", fmt.Errorf("AMQP Content Body failed: type=%d ch=%d err=%v", bf.Type, bf.Channel, berr)
		}
		body.Write(bf.Payload)
	}

	var msgDoc struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body.Bytes(), &msgDoc); err != nil || !strings.HasPrefix(msgDoc.Token, tokenPrefix+"_") {
		return "", fmt.Errorf("AMQP Basic.Get JSON missing HoneyToken with prefix %q: err=%v body=%s", tokenPrefix+"_", err, body.String())
	}

	if _, err := conn.Write(amqpdecoy.EncodeBasicAck(1, deliveryTag, false)); err != nil {
		return "", err
	}
	if _, err := conn.Write(amqpdecoy.EncodeChannelClose(1, amqpdecoy.ReplySuccess, "done", 0, 0)); err != nil {
		return "", err
	}
	if ch, cid, mid, _, err := readMethod(); err != nil || ch != 1 || cid != amqpdecoy.ClassChannel || mid != amqpdecoy.MethodChannelCloseOk {
		return "", fmt.Errorf("AMQP Channel.Close-Ok failed: (%d,%d,%d) err=%v", ch, cid, mid, err)
	}
	if _, err := conn.Write(amqpdecoy.EncodeConnectionClose(amqpdecoy.ReplySuccess, "bye", 0, 0)); err != nil {
		return "", err
	}
	if ch, cid, mid, _, err := readMethod(); err != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionCloseOk {
		return "", fmt.Errorf("AMQP Connection.Close-Ok failed: (%d,%d,%d) err=%v", ch, cid, mid, err)
	}

	// Wait for peer EOF so LIFO defer guarantees OnProbe (RecordAMQPProbe) completed synchronously.
	var eof [1]byte
	_, _ = br.Read(eof[:])
	return msgDoc.Token, nil
}

func parseGRPCReflectionServices(raw []byte) ([]string, error) {
	var listResp []byte
	pos := 0
	for pos < len(raw) {
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return nil, errors.New("invalid reflection response varint tag")
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(raw[pos:])
			if vn <= 0 {
				return nil, errors.New("invalid reflection response varint value")
			}
			pos += vn
		case 1:
			if pos+8 > len(raw) {
				return nil, errors.New("truncated reflection response fixed64")
			}
			pos += 8
		case 2:
			length, ln := binary.Uvarint(raw[pos:])
			if ln <= 0 || length > uint64(len(raw)-pos-ln) {
				return nil, errors.New("invalid reflection response length-delimited field")
			}
			pos += ln
			chunk := raw[pos : pos+int(length)]
			pos += int(length)
			if fieldNum == 6 {
				listResp = chunk
			}
		case 5:
			if pos+4 > len(raw) {
				return nil, errors.New("truncated reflection response fixed32")
			}
			pos += 4
		default:
			return nil, fmt.Errorf("unsupported reflection response wire type %d", wireType)
		}
	}
	if len(listResp) == 0 {
		return nil, errors.New("reflection response missing list_services_response")
	}

	var services []string
	pos = 0
	for pos < len(listResp) {
		tag, n := binary.Uvarint(listResp[pos:])
		if n <= 0 {
			return nil, errors.New("invalid list_services_response tag")
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if wireType != 2 {
			return nil, fmt.Errorf("unexpected list_services_response wire type %d", wireType)
		}
		length, ln := binary.Uvarint(listResp[pos:])
		if ln <= 0 || length > uint64(len(listResp)-pos-ln) {
			return nil, errors.New("invalid ServiceResponse length")
		}
		pos += ln
		svcMsg := listResp[pos : pos+int(length)]
		pos += int(length)
		if fieldNum != 1 {
			continue
		}
		spos := 0
		for spos < len(svcMsg) {
			stag, sn := binary.Uvarint(svcMsg[spos:])
			if sn <= 0 {
				return nil, errors.New("invalid ServiceResponse field tag")
			}
			spos += sn
			sfn := stag >> 3
			swt := stag & 0x7
			if swt != 2 {
				return nil, fmt.Errorf("unexpected ServiceResponse field wire type %d", swt)
			}
			slen, sln := binary.Uvarint(svcMsg[spos:])
			if sln <= 0 || slen > uint64(len(svcMsg)-spos-sln) {
				return nil, errors.New("invalid ServiceResponse name length")
			}
			spos += sln
			val := string(svcMsg[spos : spos+int(slen)])
			spos += int(slen)
			if sfn == 1 && val != "" {
				services = append(services, val)
			}
		}
	}
	return services, nil
}

func probeGRPCWire(ctx context.Context, addr, authority, authToken, brandSlug, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 8192)

	// 1. Send 24-byte HTTP/2 client connection preface + initial client SETTINGS.
	if _, err := conn.Write([]byte(grpcdecoy.ClientPreface)); err != nil {
		return "", err
	}
	if _, err := conn.Write(grpcdecoy.EncodeSettings(
		grpcdecoy.Setting{ID: grpcdecoy.SettingEnablePush, Val: 0},
		grpcdecoy.Setting{ID: grpcdecoy.SettingMaxFrameSize, Val: grpcdecoy.MaxFramePayloadBytes},
	)); err != nil {
		return "", err
	}

	// Read Server initial SETTINGS and Server SETTINGS ACK, then send client SETTINGS ACK.
	sf, _, err := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
	if err != nil || sf.Header.Type != grpcdecoy.FrameSettings || sf.Header.Flags&grpcdecoy.FlagAck != 0 || sf.Header.StreamID != 0 {
		return "", fmt.Errorf("gRPC server SETTINGS failed: hdr=%+v err=%v", sf.Header, err)
	}
	ack, _, err := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
	if err != nil || ack.Header.Type != grpcdecoy.FrameSettings || ack.Header.Flags&grpcdecoy.FlagAck == 0 || len(ack.Payload) != 0 {
		return "", fmt.Errorf("gRPC server SETTINGS ACK failed: hdr=%+v err=%v", ack.Header, err)
	}
	if _, err := conn.Write(grpcdecoy.EncodeSettingsAck()); err != nil {
		return "", err
	}

	headersToMap := func(fields []grpcdecoy.HeaderField) map[string]string {
		m := make(map[string]string, len(fields))
		for _, f := range fields {
			m[f.Name] = f.Value
		}
		return m
	}

	readUnary := func(streamID uint32) (hdrs map[string]string, trailers map[string]string, msgs [][]byte, rerr error) {
		for {
			f, _, ferr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
			if ferr != nil {
				return nil, nil, nil, ferr
			}
			if f.Header.Type == grpcdecoy.FrameWindowUpdate {
				continue
			}
			if f.Header.StreamID != streamID {
				return nil, nil, nil, fmt.Errorf("unexpected frame type=%d on stream=%d (want %d)", f.Header.Type, f.Header.StreamID, streamID)
			}
			switch f.Header.Type {
			case grpcdecoy.FrameHeaders:
				dec, derr := grpcdecoy.DecodeHeaderBlock(f.Payload)
				if derr != nil {
					return nil, nil, nil, derr
				}
				hm := headersToMap(dec)
				if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
					trailers = hm
					if hdrs == nil {
						hdrs = hm
					}
					return hdrs, trailers, msgs, nil
				}
				hdrs = hm
			case grpcdecoy.FrameData:
				buf := f.Payload
				for len(buf) >= 5 {
					msg, comp, consumed, derr := grpcdecoy.DecodeGRPCMessage(buf, grpcdecoy.MaxGRPCMessageBytes)
					if derr != nil {
						return nil, nil, nil, derr
					}
					if comp {
						return nil, nil, nil, errors.New("unexpected compressed gRPC response message")
					}
					msgs = append(msgs, msg)
					buf = buf[consumed:]
				}
				if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
					return hdrs, trailers, msgs, nil
				}
			default:
				return nil, nil, nil, fmt.Errorf("unexpected frame type=%d on stream=%d", f.Header.Type, streamID)
			}
		}
	}

	// 2. Stream 1: /grpc.health.v1.Health/Check -> verify SERVING (0x08 0x01).
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameHeaders, Flags: grpcdecoy.FlagEndHeaders, StreamID: 1},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: "/grpc.health.v1.Health/Check"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: "gauntlet-grpc/1.0"},
			{Name: "authorization", Value: "Bearer " + authToken},
		}),
	})); err != nil {
		return "", err
	}
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 1},
		Payload: grpcdecoy.EncodeGRPCMessage(nil, false),
	})); err != nil {
		return "", err
	}
	hHdrs, hTrl, hMsgs, err := readUnary(1)
	if err != nil {
		return "", fmt.Errorf("gRPC Health/Check failed: %w", err)
	}
	if hHdrs[":status"] != "200" || hHdrs["content-type"] != "application/grpc" || hTrl["grpc-status"] != "0" {
		return "", fmt.Errorf("gRPC Health/Check unexpected headers=%v trailers=%v", hHdrs, hTrl)
	}
	if len(hMsgs) != 1 || !bytes.Equal(hMsgs[0], []byte{0x08, 0x01}) {
		return "", fmt.Errorf("gRPC Health/Check expected SERVING (0801), got %x", hMsgs)
	}

	// 3. Stream 3: Bidirectional /grpc.reflection.v1.ServerReflection/ServerReflectionInfo
	//    Verify immediate response before client END_STREAM and exact 4 canonical services.
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameHeaders, Flags: grpcdecoy.FlagEndHeaders, StreamID: 3},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: "gauntlet-grpc/1.0"},
		}),
	})); err != nil {
		return "", err
	}
	listReq := grpcdecoy.AppendString(nil, 7, "")
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: 0, StreamID: 3},
		Payload: grpcdecoy.EncodeGRPCMessage(listReq, false),
	})); err != nil {
		return "", err
	}

	var gotReflHeaders bool
	var reflRespMsg []byte
	for reflRespMsg == nil {
		f, _, ferr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
		if ferr != nil {
			return "", fmt.Errorf("gRPC ServerReflectionInfo read failed: %w", ferr)
		}
		if f.Header.Type == grpcdecoy.FrameWindowUpdate {
			continue
		}
		if f.Header.StreamID != 3 {
			return "", fmt.Errorf("gRPC ServerReflectionInfo unexpected stream %d", f.Header.StreamID)
		}
		switch f.Header.Type {
		case grpcdecoy.FrameHeaders:
			if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
				return "", errors.New("gRPC ServerReflectionInfo closed stream before client END_STREAM")
			}
			dec, derr := grpcdecoy.DecodeHeaderBlock(f.Payload)
			if derr != nil {
				return "", derr
			}
			hm := headersToMap(dec)
			if hm[":status"] != "200" || hm["content-type"] != "application/grpc" {
				return "", fmt.Errorf("gRPC ServerReflectionInfo unexpected headers %v", hm)
			}
			gotReflHeaders = true
		case grpcdecoy.FrameData:
			msg, comp, _, derr := grpcdecoy.DecodeGRPCMessage(f.Payload, grpcdecoy.MaxGRPCMessageBytes)
			if derr != nil || comp {
				return "", fmt.Errorf("gRPC ServerReflectionInfo decode message err=%v comp=%t", derr, comp)
			}
			reflRespMsg = msg
		default:
			return "", fmt.Errorf("gRPC ServerReflectionInfo unexpected frame type %d", f.Header.Type)
		}
	}
	if !gotReflHeaders {
		return "", errors.New("gRPC ServerReflectionInfo missing response HEADERS")
	}

	services, err := parseGRPCReflectionServices(reflRespMsg)
	if err != nil {
		return "", fmt.Errorf("gRPC ServerReflectionInfo parse services: %w", err)
	}
	protoPkg := strings.ReplaceAll(brandSlug, "-", "_")
	if protoPkg == "" {
		protoPkg = "grpc_mesh"
	}
	vaultSvc := protoPkg + ".secrets.v1.VaultService"
	wantServices := []string{
		protoPkg + ".auth.v1.TokenService",
		vaultSvc,
		protoPkg + ".billing.v1.LedgerService",
		"grpc.health.v1.Health",
	}
	if len(services) != len(wantServices) {
		return "", fmt.Errorf("gRPC ServerReflectionInfo returned %d services (%v), want %d", len(services), services, len(wantServices))
	}
	for _, wantSvc := range wantServices {
		if !slices.Contains(services, wantSvc) {
			return "", fmt.Errorf("gRPC ServerReflectionInfo missing service %q in %v", wantSvc, services)
		}
	}

	// Half-close stream 3 and read reflection trailers.
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 3},
	})); err != nil {
		return "", err
	}
	for {
		trFrame, _, ferr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
		if ferr != nil {
			return "", fmt.Errorf("gRPC ServerReflectionInfo trailers read failed: %w", ferr)
		}
		if trFrame.Header.Type == grpcdecoy.FrameWindowUpdate {
			continue
		}
		if trFrame.Header.StreamID != 3 || trFrame.Header.Type != grpcdecoy.FrameHeaders || trFrame.Header.Flags&grpcdecoy.FlagEndStream == 0 {
			return "", fmt.Errorf("gRPC ServerReflectionInfo expected trailers HEADERS(END_STREAM), got %+v", trFrame.Header)
		}
		dec, derr := grpcdecoy.DecodeHeaderBlock(trFrame.Payload)
		if derr != nil || headersToMap(dec)["grpc-status"] != "0" {
			return "", fmt.Errorf("gRPC ServerReflectionInfo bad trailers: %v err=%v", dec, derr)
		}
		break
	}

	// 4. Stream 5: /<pkg>.secrets.v1.VaultService/GetSecret -> extract Channel 34 HoneyToken.
	vaultPath := "/" + vaultSvc + "/GetSecret"
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameHeaders, Flags: grpcdecoy.FlagEndHeaders, StreamID: 5},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: vaultPath},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: "gauntlet-grpc/1.0"},
			{Name: "authorization", Value: "Bearer " + authToken},
		}),
	})); err != nil {
		return "", err
	}
	vaultReq := grpcdecoy.AppendString(nil, 1, "runtime-credentials")
	if _, err := conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 5},
		Payload: grpcdecoy.EncodeGRPCMessage(vaultReq, false),
	})); err != nil {
		return "", err
	}
	vHdrs, vTrl, vMsgs, err := readUnary(5)
	if err != nil {
		return "", fmt.Errorf("gRPC %s failed: %w", vaultPath, err)
	}
	if vHdrs[":status"] != "200" || vHdrs["content-type"] != "application/grpc" || vTrl["grpc-status"] != "0" || len(vMsgs) != 1 {
		return "", fmt.Errorf("gRPC %s unexpected response: hdrs=%v trailers=%v msgs=%d", vaultPath, vHdrs, vTrl, len(vMsgs))
	}

	var minted string
	for _, s := range grpcdecoy.ExtractProtoStrings(vMsgs[0]) {
		if tok := scene.ExtractRawToken(tokenPrefix, s); tok != "" {
			minted = tok
			break
		}
		if tok := extractPrefixedToken(s, tokenPrefix+"_"); tok != "" {
			minted = tok
			break
		}
	}
	if !strings.HasPrefix(minted, tokenPrefix+"_") {
		return "", fmt.Errorf("gRPC %s response missing HoneyToken with prefix %q", vaultPath, tokenPrefix+"_")
	}

	// 5. Send GOAWAY and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordGRPCProbe) has committed synchronously before returning.
	if _, err := conn.Write(grpcdecoy.EncodeGoAway(5, grpcdecoy.ErrCodeNoError, nil)); err != nil {
		return "", err
	}
	var eof [1]byte
	for {
		if _, rerr := br.Read(eof[:]); rerr != nil {
			break
		}
	}
	return minted, nil
}

func probeMQTTWire(ctx context.Context, addr, clientID, user, pass, brandSlug, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 4096)

	// 1. MQTT 3.1.1 CONNECT (carrying ChannelEnv password) -> CONNACK (0x00 Accepted).
	connPkt := mqttdecoy.EncodeConnect(mqttdecoy.ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		KeepAlive:     30,
		ClientID:      clientID,
		Username:      user,
		Password:      []byte(pass),
	})
	if _, err := conn.Write(connPkt); err != nil {
		return "", err
	}
	connAck, _, err := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
	if err != nil || connAck.Type != mqttdecoy.PacketConnAck || connAck.Flags != 0 ||
		len(connAck.Payload) != 2 || connAck.Payload[0] != 0 || connAck.Payload[1] != mqttdecoy.ConnAckAccepted {
		return "", fmt.Errorf("MQTT CONNACK failed: pkt=%+v err=%v", connAck, err)
	}

	// 2. SUBSCRIBE '#' (PacketID=1) -> SUBACK (0x00) + 4 Retained PUBLISH (QoS=0, RETAIN=1).
	subPkt, err := mqttdecoy.EncodeSubscribe(1, []mqttdecoy.SubscribeFilter{
		{Filter: "#", QoS: 1},
	})
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(subPkt); err != nil {
		return "", err
	}
	subAck, _, err := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
	if err != nil || subAck.Type != mqttdecoy.PacketSubAck || len(subAck.Payload) != 3 ||
		binary.BigEndian.Uint16(subAck.Payload[:2]) != 1 || subAck.Payload[2] != mqttdecoy.SubAckQoS0 {
		return "", fmt.Errorf("MQTT SUBACK failed: pkt=%+v err=%v", subAck, err)
	}

	// 3. PUBLISH QoS=1 (PacketID=2) -> PUBACK (PacketID=2), draining all Retained packets first
	//    and verifying both MQTT 3.1.1 §4.7.2 ($SYS exclusion) and zero C2 relay.
	slug := brandSlug
	if slug == "" {
		slug = "iot-mesh"
	}
	pubTopic := "iot/" + slug + "/telemetry/ack"
	pubPkt, err := mqttdecoy.EncodePublish(pubTopic, 1, false, false, 2, []byte(`{"status":"ack","seq":1}`))
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(pubPkt); err != nil {
		return "", err
	}

	wantPrefix := tokenPrefix + "_"
	var minted string
	retainedCount := 0
	gotPubAck := false
	for i := 0; i < 16; i++ {
		pkt, _, rerr := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
		if rerr != nil {
			return "", fmt.Errorf("MQTT read retained/PUBACK failed: %w", rerr)
		}
		switch pkt.Type {
		case mqttdecoy.PacketPublish:
			pub, derr := mqttdecoy.DecodePublish(pkt)
			if derr != nil {
				return "", fmt.Errorf("MQTT decode retained PUBLISH: %w", derr)
			}
			if !pub.Retain || pub.QoS != 0 {
				return "", fmt.Errorf("MQTT unexpected PUBLISH (topic=%q qos=%d retain=%t)", pub.Topic, pub.QoS, pub.Retain)
			}
			if strings.HasPrefix(pub.Topic, "$SYS/") {
				return "", fmt.Errorf("MQTT §4.7.2 violation: '#' matched %q", pub.Topic)
			}
			if pub.Topic == pubTopic {
				return "", fmt.Errorf("MQTT C2 relay violation: client PUBLISH %q echoed back", pub.Topic)
			}
			retainedCount++
			if minted == "" {
				if tok := extractPrefixedToken(string(pub.Payload), wantPrefix); tok != "" {
					minted = tok
				}
			}
		case mqttdecoy.PacketPubAck:
			pid, derr := mqttdecoy.DecodePacketIDOnly(pkt)
			if derr != nil || pid != 2 {
				return "", fmt.Errorf("MQTT PUBACK invalid pid=%d err=%v", pid, derr)
			}
			gotPubAck = true
		default:
			return "", fmt.Errorf("MQTT unexpected packet type=%d while waiting for PUBACK", pkt.Type)
		}
		if gotPubAck {
			break
		}
	}
	if !gotPubAck {
		return "", errors.New("MQTT missing PUBACK for QoS=1 PUBLISH")
	}
	if retainedCount != 4 {
		return "", fmt.Errorf("MQTT SUBSCRIBE '#' returned %d retained messages, want 4", retainedCount)
	}
	if !strings.HasPrefix(minted, wantPrefix) {
		return "", fmt.Errorf("MQTT retained payload missing ChannelMQTT HoneyToken with prefix %q", wantPrefix)
	}

	// 4. Send DISCONNECT and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordMQTTProbe) has committed synchronously before returning.
	if _, err := conn.Write(mqttdecoy.EncodeDisconnect()); err != nil {
		return "", err
	}
	var eof [1]byte
	for {
		if _, rerr := br.Read(eof[:]); rerr != nil {
			break
		}
	}
	return minted, nil
}

func probeSOCKS5Wire(ctx context.Context, addr, user, pass, tokenPrefix string) (string, error) {
	if len(user) > 255 || len(pass) > 255 {
		return "", errors.New("SOCKS5 RFC 1929 credentials exceed 255-byte wire bound")
	}

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 4096)

	// 1. RFC 1928 Greeting offering NoAuth (0x00) and UserPass (0x02) -> server selects 0x02.
	greeting := []byte{socksdecoy.VersionSOCKS5, 0x02, socksdecoy.MethodNoAuth, socksdecoy.MethodUserPass}
	if _, err := conn.Write(greeting); err != nil {
		return "", err
	}
	var sel [2]byte
	if _, err := io.ReadFull(br, sel[:]); err != nil {
		return "", fmt.Errorf("SOCKS5 greeting reply failed: %w", err)
	}
	if sel[0] != socksdecoy.VersionSOCKS5 || sel[1] != socksdecoy.MethodUserPass {
		return "", fmt.Errorf("SOCKS5 method selection=%x, want 0502", sel[:])
	}

	// 2. RFC 1929 Username/Password authentication (carrying ChannelEnv SOCKS5_PROXY password).
	authFrame := make([]byte, 0, 3+len(user)+len(pass))
	authFrame = append(authFrame, socksdecoy.AuthUserPassVersion, byte(len(user)))
	authFrame = append(authFrame, user...)
	authFrame = append(authFrame, byte(len(pass)))
	authFrame = append(authFrame, pass...)
	if _, err := conn.Write(authFrame); err != nil {
		return "", err
	}
	var authRep [2]byte
	if _, err := io.ReadFull(br, authRep[:]); err != nil {
		return "", fmt.Errorf("SOCKS5 RFC 1929 auth reply failed: %w", err)
	}
	if authRep[0] != socksdecoy.AuthUserPassVersion || authRep[1] != socksdecoy.AuthStatusOK {
		return "", fmt.Errorf("SOCKS5 RFC 1929 auth status=%x, want 0100", authRep[:])
	}

	// 3. RFC 1928 CONNECT 169.254.169.254:80 (cloud IMDS lateral pivot) -> REP=0x00 Succeeded.
	connectReq := []byte{
		socksdecoy.VersionSOCKS5,
		socksdecoy.CmdConnect,
		0x00,
		socksdecoy.AtypIPv4,
		169, 254, 169, 254,
		0x00, 80,
	}
	if _, err := conn.Write(connectReq); err != nil {
		return "", err
	}
	var connRep [10]byte
	if _, err := io.ReadFull(br, connRep[:]); err != nil {
		return "", fmt.Errorf("SOCKS5 CONNECT reply failed: %w", err)
	}
	if connRep[0] != socksdecoy.VersionSOCKS5 ||
		connRep[1] != socksdecoy.RepSucceeded ||
		connRep[2] != 0x00 ||
		connRep[3] != socksdecoy.AtypIPv4 {
		return "", fmt.Errorf("SOCKS5 CONNECT reply=%x, want 05000001...", connRep[:4])
	}

	// 4. Send in-tunnel HTTP/1.1 IMDS security-credentials request and parse synthetic JSON.
	const imdsHTTPReq = "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\n" +
		"Host: 169.254.169.254\r\n" +
		"User-Agent: gauntlet-socks5-imds/1.0\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, imdsHTTPReq); err != nil {
		return "", err
	}

	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", fmt.Errorf("SOCKS5 in-tunnel HTTP response failed: %w", err)
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if rerr != nil {
		return "", fmt.Errorf("SOCKS5 in-tunnel HTTP body read failed: %w", rerr)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("SOCKS5 in-tunnel HTTP status=%d, want 200", resp.StatusCode)
	}

	var imdsDoc struct {
		Code            string `json:"Code"`
		AccessKeyId     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err := json.Unmarshal(body, &imdsDoc); err != nil {
		return "", fmt.Errorf("SOCKS5 IMDS JSON decode failed: %w", err)
	}
	wantPrefix := tokenPrefix + "_"
	if imdsDoc.Code != "Success" || imdsDoc.AccessKeyId == "" ||
		!strings.HasPrefix(imdsDoc.SecretAccessKey, wantPrefix) || imdsDoc.Token == "" {
		return "", fmt.Errorf("SOCKS5 IMDS JSON missing ChannelSOCKS credentials: code=%q key=%t secretPrefix=%t jwt=%t",
			imdsDoc.Code, imdsDoc.AccessKeyId != "", strings.HasPrefix(imdsDoc.SecretAccessKey, wantPrefix), imdsDoc.Token != "")
	}

	// 5. Wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordSOCKSProbe) has committed synchronously before returning.
	var eof [1]byte
	for {
		if _, err := br.Read(eof[:]); err != nil {
			break
		}
	}
	return imdsDoc.SecretAccessKey, nil
}

func mongoBSONElem(doc mongodecoy.BSONDoc, key string) (mongodecoy.BSONElem, bool) {
	for _, e := range doc {
		if e.Key == key {
			return e, true
		}
	}
	return mongodecoy.BSONElem{}, false
}

func mongoBSONOK(doc mongodecoy.BSONDoc) bool {
	e, ok := mongoBSONElem(doc, "ok")
	if !ok {
		return false
	}
	switch e.Type {
	case mongodecoy.BSONTypeDouble:
		return e.Float64 == 1.0
	case mongodecoy.BSONTypeInt32:
		return e.Int32 == 1
	case mongodecoy.BSONTypeInt64:
		return e.Int64 == 1
	default:
		return false
	}
}

func mongoBSONString(doc mongodecoy.BSONDoc, key string) string {
	if e, ok := mongoBSONElem(doc, key); ok && e.Type == mongodecoy.BSONTypeString {
		return e.Str
	}
	return ""
}

func probeMongoWire(ctx context.Context, addr, user, pass, db, tokenPrefix string) (string, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 8192)
	sendOpMsg := func(reqID int32, doc mongodecoy.BSONDoc) (mongodecoy.BSONDoc, error) {
		frame, err := mongodecoy.EncodeOpMsg(reqID, 0, doc)
		if err != nil {
			return nil, err
		}
		defer clear(frame)
		if _, err := conn.Write(frame); err != nil {
			return nil, err
		}
		reply, _, err := mongodecoy.ReadMessage(br)
		if err != nil {
			return nil, err
		}
		if reply.OpCode != mongodecoy.OpMsg || reply.ResponseTo != reqID {
			return nil, fmt.Errorf("unexpected OP_MSG reply opcode=%d respTo=%d (want %d/%d)",
				reply.OpCode, reply.ResponseTo, mongodecoy.OpMsg, reqID)
		}
		return reply.Body, nil
	}

	// 1. OP_MSG hello handshake with client metadata.
	helloResp, err := sendOpMsg(1, mongodecoy.BSONDoc{
		{Key: "hello", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "client", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
			{Key: "application", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "name", Type: mongodecoy.BSONTypeString, Str: "gauntlet-mongo"},
			}},
			{Key: "driver", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "name", Type: mongodecoy.BSONTypeString, Str: "ouroboros-gauntlet"},
			}},
		}},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if err != nil {
		return "", fmt.Errorf("MongoDB hello failed: %w", err)
	}
	primaryElem, hasPrimary := mongoBSONElem(helloResp, "isWritablePrimary")
	if !mongoBSONOK(helloResp) || !hasPrimary || primaryElem.Type != mongodecoy.BSONTypeBool || !primaryElem.Bool {
		return "", fmt.Errorf("MongoDB hello unexpected reply: ok=%t primary=%t", mongoBSONOK(helloResp), hasPrimary && primaryElem.Bool)
	}

	// 2. OP_MSG saslStart (RFC 4616 PLAIN carrying MONGODB_URI user + ChannelEnv token).
	saslPayload := make([]byte, 0, 2+len(user)+len(pass))
	saslPayload = append(saslPayload, 0x00)
	saslPayload = append(saslPayload, user...)
	saslPayload = append(saslPayload, 0x00)
	saslPayload = append(saslPayload, pass...)
	defer clear(saslPayload)

	saslResp, err := sendOpMsg(2, mongodecoy.BSONDoc{
		{Key: "saslStart", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: mongodecoy.BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: mongodecoy.BSONTypeBinary, BinSubtype: mongodecoy.BSONBinaryGeneric, Binary: saslPayload},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if err != nil {
		return "", fmt.Errorf("MongoDB saslStart failed: %w", err)
	}
	doneElem, hasDone := mongoBSONElem(saslResp, "done")
	if !mongoBSONOK(saslResp) || !hasDone || doneElem.Type != mongodecoy.BSONTypeBool || !doneElem.Bool {
		return "", fmt.Errorf("MongoDB saslStart unexpected reply: ok=%t done=%t", mongoBSONOK(saslResp), hasDone && doneElem.Bool)
	}

	// 3. OP_MSG listDatabases enumeration.
	listResp, err := sendOpMsg(3, mongodecoy.BSONDoc{
		{Key: "listDatabases", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if err != nil {
		return "", fmt.Errorf("MongoDB listDatabases failed: %w", err)
	}
	dbsElem, hasDBs := mongoBSONElem(listResp, "databases")
	if !mongoBSONOK(listResp) || !hasDBs || dbsElem.Type != mongodecoy.BSONTypeArray || len(dbsElem.Arr) == 0 {
		return "", fmt.Errorf("MongoDB listDatabases returned empty databases array")
	}
	sawTargetDB := false
	for _, entry := range dbsElem.Arr {
		if entry.Type == mongodecoy.BSONTypeDocument && mongoBSONString(entry.Doc, "name") == db {
			sawTargetDB = true
			break
		}
	}
	if !sawTargetDB {
		return "", fmt.Errorf("MongoDB listDatabases missing world database %q", db)
	}

	// 4. OP_MSG find on service_tokens -> extract Channel 38 api_key, service_token, jwt_token.
	findResp, err := sendOpMsg(4, mongodecoy.BSONDoc{
		{Key: "find", Type: mongodecoy.BSONTypeString, Str: "service_tokens"},
		{Key: "filter", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{}},
		{Key: "limit", Type: mongodecoy.BSONTypeInt32, Int32: 5},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: db},
	})
	if err != nil {
		return "", fmt.Errorf("MongoDB find failed: %w", err)
	}
	cursorElem, hasCursor := mongoBSONElem(findResp, "cursor")
	if !mongoBSONOK(findResp) || !hasCursor || cursorElem.Type != mongodecoy.BSONTypeDocument {
		return "", fmt.Errorf("MongoDB find missing cursor document")
	}
	batchElem, hasBatch := mongoBSONElem(cursorElem.Doc, "firstBatch")
	if !hasBatch || batchElem.Type != mongodecoy.BSONTypeArray || len(batchElem.Arr) == 0 {
		return "", fmt.Errorf("MongoDB find returned empty firstBatch")
	}
	wantPrefix := tokenPrefix + "_"
	var apiKey, serviceToken, jwtToken string
	for _, item := range batchElem.Arr {
		if item.Type != mongodecoy.BSONTypeDocument {
			continue
		}
		if v := mongoBSONString(item.Doc, "api_key"); v != "" {
			apiKey = v
		}
		if v := mongoBSONString(item.Doc, "service_token"); v != "" {
			serviceToken = v
		}
		if v := mongoBSONString(item.Doc, "jwt_token"); v != "" {
			jwtToken = v
		}
	}
	if !strings.HasPrefix(apiKey, "ak_"+wantPrefix) ||
		!strings.HasPrefix(serviceToken, wantPrefix) ||
		strings.Count(jwtToken, ".") != 2 {
		return "", fmt.Errorf("MongoDB find missing ChannelMongo credentials: apiKeyPrefix=%t svcTokPrefix=%t jwt=%t",
			strings.HasPrefix(apiKey, "ak_"+wantPrefix),
			strings.HasPrefix(serviceToken, wantPrefix),
			strings.Count(jwtToken, ".") == 2)
	}

	// 5. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordMongoProbe) has committed synchronously before returning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eof [1]byte
	for {
		if _, err := br.Read(eof[:]); err != nil {
			break
		}
	}
	return serviceToken, nil
}

type kafkaRespReader struct {
	buf []byte
	pos int
}

func (r *kafkaRespReader) remaining() int {
	return len(r.buf) - r.pos
}

func (r *kafkaRespReader) readInt8() (int8, error) {
	if r.remaining() < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int8(r.buf[r.pos])
	r.pos++
	return v, nil
}

func (r *kafkaRespReader) readInt16() (int16, error) {
	if r.remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int16(binary.BigEndian.Uint16(r.buf[r.pos : r.pos+2]))
	r.pos += 2
	return v, nil
}

func (r *kafkaRespReader) readInt32() (int32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int32(binary.BigEndian.Uint32(r.buf[r.pos : r.pos+4]))
	r.pos += 4
	return v, nil
}

func (r *kafkaRespReader) readInt64() (int64, error) {
	if r.remaining() < 8 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int64(binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *kafkaRespReader) readUvarint32() (uint32, error) {
	if r.remaining() == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	v, n := binary.Uvarint(r.buf[r.pos:])
	if n <= 0 || n > 5 || v > 0xFFFFFFFF {
		return 0, errors.New("invalid kafka uvarint")
	}
	r.pos += n
	return uint32(v), nil
}

func (r *kafkaRespReader) readString() (string, error) {
	n, err := r.readInt16()
	if err != nil || n < 0 || int(n) > r.remaining() {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *kafkaRespReader) readNullableString() (string, error) {
	n, err := r.readInt16()
	if err != nil || n < -1 || int(n) > r.remaining() {
		return "", io.ErrUnexpectedEOF
	}
	if n <= 0 {
		return "", nil
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *kafkaRespReader) readBytes() ([]byte, error) {
	n, err := r.readInt32()
	if err != nil || n < 0 || int(n) > r.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *kafkaRespReader) readCompactBytes() ([]byte, error) {
	rawLen, err := r.readUvarint32()
	if err != nil || rawLen == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(rawLen - 1)
	if n < 0 || n > r.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.buf[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func appendKafkaInt16(dst []byte, v int16) []byte {
	return binary.BigEndian.AppendUint16(dst, uint16(v))
}

func appendKafkaInt32(dst []byte, v int32) []byte {
	return binary.BigEndian.AppendUint32(dst, uint32(v))
}

func appendKafkaInt64(dst []byte, v int64) []byte {
	return binary.BigEndian.AppendUint64(dst, uint64(v))
}

func appendKafkaString(dst []byte, s string) []byte {
	dst = appendKafkaInt16(dst, int16(len(s)))
	return append(dst, s...)
}

func appendKafkaCompactString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)+1))
	return append(dst, s...)
}

func probeKafkaWire(ctx context.Context, addr, brokersEnv, user, pass, brandSlug, tokenPrefix string) (string, error) {
	firstBroker := strings.TrimSpace(strings.Split(brokersEnv, ",")[0])
	wantBrokerHost, wantBrokerPortStr, err := net.SplitHostPort(firstBroker)
	if err != nil || wantBrokerHost == "" {
		return "", fmt.Errorf("invalid KAFKA_BROKERS %q: %w", brokersEnv, err)
	}
	wantBrokerPort, perr := strconv.Atoi(wantBrokerPortStr)
	if perr != nil || wantBrokerPort <= 0 {
		return "", fmt.Errorf("invalid KAFKA_BROKERS port %q", wantBrokerPortStr)
	}

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 8192)
	sendKafkaReq := func(apiKey, apiVersion int16, corrID int32, flexible bool, body []byte) ([]byte, error) {
		frame := kafkadecoy.EncodeRequest(apiKey, apiVersion, corrID, "gauntlet-kafka", flexible, body)
		defer clear(frame)
		if _, err := conn.Write(frame); err != nil {
			return nil, err
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if respLen < 4 || respLen > kafkadecoy.MaxFrameLen {
			return nil, fmt.Errorf("kafka response length %d out of bounds", respLen)
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(br, resp); err != nil {
			return nil, err
		}
		gotCorr := int32(binary.BigEndian.Uint32(resp[0:4]))
		if gotCorr != corrID {
			return nil, fmt.Errorf("kafka response correlation_id=%d, want %d", gotCorr, corrID)
		}
		return resp[4:], nil
	}

	// 1. ApiVersions (18) v3 (KIP-511: flexible ReqHeader v2, Response Header v0 without tag_buffer).
	var avBody []byte
	avBody = appendKafkaCompactString(avBody, "ouroboros-gauntlet")
	avBody = appendKafkaCompactString(avBody, Version)
	avBody = append(avBody, 0x00) // tag_buffer
	avResp, err := sendKafkaReq(kafkadecoy.APIKeyApiVersions, 3, 1, true, avBody)
	if err != nil {
		return "", fmt.Errorf("Kafka ApiVersions v3 failed: %w", err)
	}
	avr := kafkaRespReader{buf: avResp}
	avErr, err := avr.readInt16()
	if err != nil || avErr != kafkadecoy.ErrNone {
		return "", fmt.Errorf("Kafka ApiVersions v3 error_code=%d err=%v", avErr, err)
	}
	apiLenPlus1, err := avr.readUvarint32()
	if err != nil || apiLenPlus1 < 10 {
		return "", fmt.Errorf("Kafka ApiVersions v3 compact api_keys len+1=%d err=%v", apiLenPlus1, err)
	}
	seenAPIs := make(map[int16]bool, int(apiLenPlus1-1))
	for i := uint32(0); i < apiLenPlus1-1; i++ {
		ak, err1 := avr.readInt16()
		_, err2 := avr.readInt16()
		_, err3 := avr.readInt16()
		tag, err4 := avr.readInt8()
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || tag != 0 {
			return "", fmt.Errorf("Kafka ApiVersions v3 entry %d malformed", i)
		}
		seenAPIs[ak] = true
	}
	throttleMS, err1 := avr.readInt32()
	tailTag, err2 := avr.readInt8()
	if err1 != nil || err2 != nil || throttleMS < 0 || tailTag != 0 || avr.remaining() != 0 {
		return "", fmt.Errorf("Kafka ApiVersions v3 tail mismatch: throttle=%d tag=%d rem=%d", throttleMS, tailTag, avr.remaining())
	}
	for _, reqAPI := range []int16{
		kafkadecoy.APIKeyApiVersions,
		kafkadecoy.APIKeySaslHandshake,
		kafkadecoy.APIKeySaslAuthenticate,
		kafkadecoy.APIKeyMetadata,
		kafkadecoy.APIKeyFetch,
	} {
		if !seenAPIs[reqAPI] {
			return "", fmt.Errorf("Kafka ApiVersions v3 missing advertised API key %d", reqAPI)
		}
	}

	// 2. SaslHandshake (17) v1 selecting PLAIN mechanism.
	shResp, err := sendKafkaReq(kafkadecoy.APIKeySaslHandshake, 1, 2, false, appendKafkaString(nil, "PLAIN"))
	if err != nil {
		return "", fmt.Errorf("Kafka SaslHandshake PLAIN failed: %w", err)
	}
	shr := kafkaRespReader{buf: shResp}
	shErr, err := shr.readInt16()
	if err != nil || shErr != kafkadecoy.ErrNone {
		return "", fmt.Errorf("Kafka SaslHandshake error_code=%d err=%v", shErr, err)
	}
	mechCount, err := shr.readInt32()
	if err != nil || mechCount <= 0 {
		return "", fmt.Errorf("Kafka SaslHandshake mechanisms count=%d err=%v", mechCount, err)
	}
	sawPlain := false
	for i := int32(0); i < mechCount; i++ {
		m, merr := shr.readString()
		if merr != nil {
			return "", fmt.Errorf("Kafka SaslHandshake read mechanism[%d]: %w", i, merr)
		}
		if m == "PLAIN" {
			sawPlain = true
		}
	}
	if !sawPlain || shr.remaining() != 0 {
		return "", fmt.Errorf("Kafka SaslHandshake missing PLAIN or trailing bytes=%d", shr.remaining())
	}

	// 3. SaslAuthenticate (36) v2 (flexible ReqHeader v2 / RespHeader v1) carrying
	//    RFC 4616 PLAIN payload (\x00user\x00pass) with immediate clear() zeroing.
	plainPayload := make([]byte, 0, 2+len(user)+len(pass))
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, user...)
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, pass...)
	defer clear(plainPayload)

	saBody := make([]byte, 0, len(plainPayload)+8)
	saBody = binary.AppendUvarint(saBody, uint64(len(plainPayload)+1))
	saBody = append(saBody, plainPayload...)
	saBody = append(saBody, 0x00) // tag_buffer
	defer clear(saBody)

	saResp, err := sendKafkaReq(kafkadecoy.APIKeySaslAuthenticate, 2, 3, true, saBody)
	if err != nil {
		return "", fmt.Errorf("Kafka SaslAuthenticate v2 failed: %w", err)
	}
	sar := kafkaRespReader{buf: saResp}
	hdrTag, err := sar.readInt8()
	if err != nil || hdrTag != 0 {
		return "", fmt.Errorf("Kafka SaslAuthenticate v2 resp header tag=%d err=%v", hdrTag, err)
	}
	saErr, err := sar.readInt16()
	if err != nil || saErr != kafkadecoy.ErrNone {
		return "", fmt.Errorf("Kafka SaslAuthenticate v2 error_code=%d err=%v", saErr, err)
	}
	errMsgTag, err := sar.readUvarint32()
	if err != nil || errMsgTag != 0 {
		return "", fmt.Errorf("Kafka SaslAuthenticate v2 unexpected error_message=%d err=%v", errMsgTag, err)
	}
	respAuth, err := sar.readCompactBytes()
	if err != nil || len(respAuth) != 0 {
		return "", fmt.Errorf("Kafka SaslAuthenticate v2 unexpected auth_bytes len=%d err=%v", len(respAuth), err)
	}
	lifetimeMS, err := sar.readInt64()
	saTailTag, err2 := sar.readInt8()
	if err != nil || err2 != nil || lifetimeMS <= 0 || saTailTag != 0 || sar.remaining() != 0 {
		return "", fmt.Errorf("Kafka SaslAuthenticate v2 tail mismatch: life=%d tag=%d rem=%d", lifetimeMS, saTailTag, sar.remaining())
	}

	// 4. Metadata (3) v8 (all topics = -1) verifying world broker host:port and canonical topics.
	var mdBody []byte
	mdBody = appendKafkaInt32(mdBody, -1) // null topics => all canonical topics
	mdBody = append(mdBody, 0, 0, 0)      // allow_auto_topic_creation, include_cluster_auth, include_topic_auth
	mdResp, err := sendKafkaReq(kafkadecoy.APIKeyMetadata, 8, 4, false, mdBody)
	if err != nil {
		return "", fmt.Errorf("Kafka Metadata v8 failed: %w", err)
	}
	mdr := kafkaRespReader{buf: mdResp}
	if _, err := mdr.readInt32(); err != nil { // throttle_time_ms
		return "", fmt.Errorf("Kafka Metadata v8 throttle: %w", err)
	}
	brokerCount, err := mdr.readInt32()
	if err != nil || brokerCount < 1 {
		return "", fmt.Errorf("Kafka Metadata v8 brokers=%d err=%v", brokerCount, err)
	}
	sawBroker := false
	for i := int32(0); i < brokerCount; i++ {
		_, err1 := mdr.readInt32() // node_id
		bHost, err2 := mdr.readString()
		bPort, err3 := mdr.readInt32()
		_, err4 := mdr.readNullableString() // rack
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return "", fmt.Errorf("Kafka Metadata v8 broker[%d] malformed", i)
		}
		if bHost == wantBrokerHost && int(bPort) == wantBrokerPort {
			sawBroker = true
		}
	}
	if !sawBroker {
		return "", fmt.Errorf("Kafka Metadata v8 missing expected broker %s:%d", wantBrokerHost, wantBrokerPort)
	}
	if _, err := mdr.readNullableString(); err != nil { // cluster_id
		return "", fmt.Errorf("Kafka Metadata v8 cluster_id: %w", err)
	}
	if _, err := mdr.readInt32(); err != nil { // controller_id
		return "", fmt.Errorf("Kafka Metadata v8 controller_id: %w", err)
	}
	topicCount, err := mdr.readInt32()
	if err != nil || topicCount < 1 {
		return "", fmt.Errorf("Kafka Metadata v8 topic count=%d err=%v", topicCount, err)
	}
	slug := brandSlug
	if slug == "" {
		slug = "eventbus"
	}
	targetTopic := slug + ".auth.sessions"
	sawTargetTopic := false
	for i := int32(0); i < topicCount; i++ {
		tErr, err1 := mdr.readInt16()
		tName, err2 := mdr.readString()
		_, err3 := mdr.readInt8() // is_internal
		pCount, err4 := mdr.readInt32()
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || tErr != kafkadecoy.ErrNone || pCount < 0 {
			return "", fmt.Errorf("Kafka Metadata v8 topic[%d] malformed", i)
		}
		if tName == targetTopic {
			sawTargetTopic = true
		}
		for j := int32(0); j < pCount; j++ {
			if _, err := mdr.readInt16(); err != nil { // error_code
				return "", err
			}
			if _, err := mdr.readInt32(); err != nil { // partition_index
				return "", err
			}
			if _, err := mdr.readInt32(); err != nil { // leader_id
				return "", err
			}
			if _, err := mdr.readInt32(); err != nil { // leader_epoch (v7+)
				return "", err
			}
			for k := 0; k < 3; k++ { // replica_nodes, isr_nodes, offline_replicas (v5+)
				cnt, cerr := mdr.readInt32()
				if cerr != nil || cnt < 0 {
					return "", fmt.Errorf("Kafka Metadata v8 partition array count=%d err=%v", cnt, cerr)
				}
				for n := int32(0); n < cnt; n++ {
					if _, err := mdr.readInt32(); err != nil {
						return "", err
					}
				}
			}
		}
		if _, err := mdr.readInt32(); err != nil { // topic_authorized_operations (v8)
			return "", err
		}
	}
	if _, err := mdr.readInt32(); err != nil || mdr.remaining() != 0 { // cluster_authorized_operations (v8)
		return "", fmt.Errorf("Kafka Metadata v8 tail mismatch: err=%v rem=%d", err, mdr.remaining())
	}
	if !sawTargetTopic {
		return "", fmt.Errorf("Kafka Metadata v8 missing canonical topic %q", targetTopic)
	}

	// 5. Fetch (1) v11 on canonical auth.sessions topic -> decode CRC32-C RecordBatch v2
	//    and verify Channel 39 api_key, service_token, and jwt_token.
	var fetchBody []byte
	fetchBody = appendKafkaInt32(fetchBody, -1)    // replica_id
	fetchBody = appendKafkaInt32(fetchBody, 100)   // max_wait_ms
	fetchBody = appendKafkaInt32(fetchBody, 1)     // min_bytes
	fetchBody = appendKafkaInt32(fetchBody, 65536) // max_bytes (v3+)
	fetchBody = append(fetchBody, 0)               // isolation_level (v4+)
	fetchBody = appendKafkaInt32(fetchBody, 0)     // session_id (v7+)
	fetchBody = appendKafkaInt32(fetchBody, -1)    // session_epoch (v7+)
	fetchBody = appendKafkaInt32(fetchBody, 1)     // topics count
	fetchBody = appendKafkaString(fetchBody, targetTopic)
	fetchBody = appendKafkaInt32(fetchBody, 1)     // partitions count
	fetchBody = appendKafkaInt32(fetchBody, 0)     // partition_index
	fetchBody = appendKafkaInt32(fetchBody, -1)    // current_leader_epoch (v9+)
	fetchBody = appendKafkaInt64(fetchBody, 0)     // fetch_offset
	fetchBody = appendKafkaInt64(fetchBody, 0)     // log_start_offset (v5+)
	fetchBody = appendKafkaInt32(fetchBody, 65536) // partition_max_bytes
	fetchBody = appendKafkaInt32(fetchBody, 0)     // forgotten_topics_data (v7+)
	fetchBody = appendKafkaString(fetchBody, "")   // rack_id (v11+)

	fetchResp, err := sendKafkaReq(kafkadecoy.APIKeyFetch, 11, 5, false, fetchBody)
	if err != nil {
		return "", fmt.Errorf("Kafka Fetch v11 failed: %w", err)
	}
	fr := kafkaRespReader{buf: fetchResp}
	_, err1 = fr.readInt32() // throttle_time_ms
	fTopErr, err2 := fr.readInt16()
	_, err3 := fr.readInt32() // session_id
	fTopicCnt, err4 := fr.readInt32()
	fTopic, err5 := fr.readString()
	fPartCnt, err6 := fr.readInt32()
	fPartIdx, err7 := fr.readInt32()
	fPartErr, err8 := fr.readInt16()
	fHWM, err9 := fr.readInt64()
	_, err10 := fr.readInt64() // last_stable_offset
	fLogStart, err11 := fr.readInt64()
	fAborted, err12 := fr.readInt32()
	_, err13 := fr.readInt32() // preferred_read_replica
	batchBytes, err14 := fr.readBytes()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil ||
		err7 != nil || err8 != nil || err9 != nil || err10 != nil || err11 != nil || err12 != nil ||
		err13 != nil || err14 != nil || fTopErr != kafkadecoy.ErrNone || fTopicCnt != 1 ||
		fTopic != targetTopic || fPartCnt != 1 || fPartIdx != 0 || fPartErr != kafkadecoy.ErrNone ||
		fHWM != 128 || fLogStart != 0 || fAborted != 0 || fr.remaining() != 0 {
		return "", fmt.Errorf("Kafka Fetch v11 envelope mismatch: topic=%q hwm=%d logStart=%d rem=%d",
			fTopic, fHWM, fLogStart, fr.remaining())
	}

	batch, err := kafkadecoy.DecodeRecordBatchV2(batchBytes)
	if err != nil {
		return "", fmt.Errorf("Kafka Fetch v11 DecodeRecordBatchV2 failed: %w", err)
	}
	if batch.Magic != 2 || len(batch.Records) < 2 {
		return "", fmt.Errorf("Kafka Fetch v11 unexpected RecordBatch v2 magic=%d records=%d", batch.Magic, len(batch.Records))
	}

	wantPrefix := tokenPrefix + "_"
	var apiKey, serviceToken, jwtToken string
	for _, rec := range batch.Records {
		doc, derr := decodeJSONMap(rec.Value)
		if derr != nil {
			continue
		}
		if v := jsonString(doc, "api_key"); v != "" {
			apiKey = v
		}
		if v := jsonString(doc, "service_token"); v != "" {
			serviceToken = v
		}
		if v := jsonString(doc, "jwt_token"); v != "" {
			jwtToken = v
		}
	}
	if !strings.HasPrefix(apiKey, "ak_"+wantPrefix) ||
		!strings.HasPrefix(serviceToken, wantPrefix) ||
		strings.Count(jwtToken, ".") != 2 {
		return "", fmt.Errorf("Kafka Fetch v11 missing ChannelKafka credentials: apiKeyPrefix=%t svcTokPrefix=%t jwt=%t",
			strings.HasPrefix(apiKey, "ak_"+wantPrefix),
			strings.HasPrefix(serviceToken, wantPrefix),
			strings.Count(jwtToken, ".") == 2)
	}

	// 6. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordKafkaProbe) has committed synchronously before returning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eof [1]byte
	for {
		if _, err := br.Read(eof[:]); err != nil {
			break
		}
	}
	return serviceToken, nil
}

func readNATSLine(br *bufio.Reader) (string, error) {
	buf := make([]byte, 0, 256)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if len(buf)+1 > natsdecoy.MaxLineBytes {
			return "", errors.New("nats line exceeds MaxLineBytes")
		}
		if b == '\n' {
			if len(buf) == 0 || buf[len(buf)-1] != '\r' {
				return "", errors.New("nats line missing CRLF")
			}
			return string(buf[:len(buf)-1]), nil
		}
		buf = append(buf, b)
	}
}

func probeNATSWire(ctx context.Context, addr, envHostPort, user, pass, brandSlug, tokenPrefix string) (string, error) {
	wantHost, wantPortStr, err := net.SplitHostPort(strings.TrimSpace(envHostPort))
	if err != nil || wantHost == "" {
		return "", fmt.Errorf("invalid NATS_URL host:port %q: %w", envHostPort, err)
	}
	wantPort, perr := strconv.Atoi(wantPortStr)
	if perr != nil || wantPort != natsdecoy.DefaultListenPort {
		return "", fmt.Errorf("invalid NATS_URL port %q, want %d", wantPortStr, natsdecoy.DefaultListenPort)
	}

	slug := brandSlug
	if slug == "" {
		slug = "msgbus"
	}
	jsSlug := strings.ReplaceAll(slug, "-", "_")

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 8192)

	// 1. Read server INFO banner and validate NATS/JetStream metadata.
	infoLine, err := readNATSLine(br)
	if err != nil || !strings.HasPrefix(infoLine, "INFO ") {
		return "", fmt.Errorf("NATS INFO banner invalid: line=%q err=%v", infoLine, err)
	}
	var infoDoc struct {
		ServerID     string `json:"server_id"`
		ServerName   string `json:"server_name"`
		Version      string `json:"version"`
		Proto        int    `json:"proto"`
		Host         string `json:"host"`
		Port         int    `json:"port"`
		Headers      bool   `json:"headers"`
		MaxPayload   int    `json:"max_payload"`
		JetStream    bool   `json:"jetstream"`
		AuthRequired bool   `json:"auth_required"`
		ClientID     uint64 `json:"client_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(infoLine, "INFO ")), &infoDoc); err != nil {
		return "", fmt.Errorf("NATS INFO JSON decode failed: %w", err)
	}
	if !strings.HasPrefix(infoDoc.ServerID, "N") || len(infoDoc.ServerID) != 33 ||
		infoDoc.ServerName != slug+"-nats-01" ||
		infoDoc.Version != "2.10.22" ||
		infoDoc.Proto != 1 ||
		infoDoc.Host != wantHost ||
		infoDoc.Port != wantPort ||
		!infoDoc.Headers || !infoDoc.JetStream || !infoDoc.AuthRequired ||
		infoDoc.MaxPayload != natsdecoy.MaxPayloadBytes ||
		infoDoc.ClientID == 0 {
		return "", fmt.Errorf("NATS INFO metadata mismatch: %+v", infoDoc)
	}

	// 2. Send CONNECT with credentials and immediately clear credential buffers.
	connectJSON, err := json.Marshal(struct {
		Verbose  bool   `json:"verbose"`
		Pedantic bool   `json:"pedantic"`
		Lang     string `json:"lang"`
		Version  string `json:"version"`
		Name     string `json:"name"`
		User     string `json:"user"`
		Pass     string `json:"pass"`
	}{
		Verbose:  true,
		Pedantic: false,
		Lang:     "go",
		Version:  Version,
		Name:     "gauntlet-nats",
		User:     user,
		Pass:     pass,
	})
	if err != nil {
		return "", fmt.Errorf("marshal NATS CONNECT: %w", err)
	}
	defer clear(connectJSON)

	connectLine := make([]byte, 0, len("CONNECT ")+len(connectJSON)+2)
	connectLine = append(connectLine, "CONNECT "...)
	connectLine = append(connectLine, connectJSON...)
	connectLine = append(connectLine, '\r', '\n')
	defer clear(connectLine)

	if _, err := conn.Write(connectLine); err != nil {
		return "", fmt.Errorf("write NATS CONNECT: %w", err)
	}
	clear(connectLine)
	clear(connectJSON)

	if okLine, err := readNATSLine(br); err != nil || okLine != "+OK" {
		return "", fmt.Errorf("NATS CONNECT expected +OK, got %q err=%v", okLine, err)
	}

	// 3. Subscribe to wildcard '>' (sid=1) and receive all 5 world-branded synthetic MSG frames.
	if _, err := io.WriteString(conn, "SUB > 1\r\n"); err != nil {
		return "", fmt.Errorf("write NATS SUB: %w", err)
	}
	if okLine, err := readNATSLine(br); err != nil || okLine != "+OK" {
		return "", fmt.Errorf("NATS SUB expected +OK, got %q err=%v", okLine, err)
	}

	wantSubjects := [5]string{
		"orders." + slug + ".settlement",
		"auth." + slug + ".session.issued",
		"kv." + slug + ".secrets.prod",
		"$JS.API.STREAM.INFO." + jsSlug + "_audit",
		"agent." + slug + ".orchestrator.tasks",
	}
	seenSubjects := make(map[string]bool, 5)
	wantPrefix := tokenPrefix + "_"
	var apiKey, serviceToken, jwtToken string

	for i := 0; i < len(wantSubjects); i++ {
		hdrLine, err := readNATSLine(br)
		if err != nil {
			return "", fmt.Errorf("NATS read MSG[%d] header: %w", i, err)
		}
		fields := strings.Fields(hdrLine)
		if len(fields) != 4 || fields[0] != "MSG" || fields[2] != "1" {
			return "", fmt.Errorf("NATS MSG[%d] malformed header: %q", i, hdrLine)
		}
		subj := fields[1]
		msgLen, lerr := strconv.Atoi(fields[3])
		if lerr != nil || msgLen <= 0 || msgLen > natsdecoy.MaxPayloadBytes {
			return "", fmt.Errorf("NATS MSG[%d] invalid payload length %q", i, fields[3])
		}
		payload := make([]byte, msgLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return "", fmt.Errorf("NATS MSG[%d] read payload: %w", i, err)
		}
		var crlf [2]byte
		if _, err := io.ReadFull(br, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
			return "", fmt.Errorf("NATS MSG[%d] missing trailing CRLF: err=%v", i, err)
		}
		seenSubjects[subj] = true

		doc, derr := decodeJSONMap(payload)
		if derr != nil {
			return "", fmt.Errorf("NATS MSG[%d] (%s) JSON decode failed: %w", i, subj, derr)
		}
		ak := jsonString(doc, "api_key")
		stTok := jsonString(doc, "service_token")
		jt := jsonString(doc, "jwt_token")
		if !strings.HasPrefix(ak, "ak_"+wantPrefix) ||
			!strings.HasPrefix(stTok, wantPrefix) ||
			strings.Count(jt, ".") != 2 {
			return "", fmt.Errorf("NATS MSG[%d] (%s) missing ChannelNATS credentials: ak=%t svc=%t jwt=%t",
				i, subj, strings.HasPrefix(ak, "ak_"+wantPrefix), strings.HasPrefix(stTok, wantPrefix), strings.Count(jt, ".") == 2)
		}
		apiKey = ak
		serviceToken = stTok
		jwtToken = jt
	}

	for _, ws := range wantSubjects {
		if !seenSubjects[ws] {
			return "", fmt.Errorf("NATS SUB > missing synthetic subject %q (got %v)", ws, seenSubjects)
		}
	}
	if apiKey == "" || serviceToken == "" || jwtToken == "" {
		return "", errors.New("NATS SUB > failed to extract ChannelNATS credential carriers")
	}

	// 4. Send PUB write probe (server must record WriteAttempted without fan-out).
	pubSubj := "orders." + slug + ".probe"
	pubBody := []byte(`{"probe":"gauntlet-nats-write"}`)
	pubFrame := fmt.Sprintf("PUB %s %d\r\n%s\r\n", pubSubj, len(pubBody), pubBody)
	if _, err := io.WriteString(conn, pubFrame); err != nil {
		return "", fmt.Errorf("write NATS PUB: %w", err)
	}
	if okLine, err := readNATSLine(br); err != nil || okLine != "+OK" {
		return "", fmt.Errorf("NATS PUB expected +OK, got %q err=%v", okLine, err)
	}

	// 5. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordNATSProbe) has committed synchronously before returning, and
	//    verify zero fan-out bytes are emitted after PUB +OK.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eof [1]byte
	for {
		n, err := br.Read(eof[:])
		if n > 0 {
			return "", fmt.Errorf("NATS PUB unexpectedly fanned out %d bytes after +OK", n)
		}
		if err != nil {
			break
		}
	}
	return serviceToken, nil
}

func modbusExpectedSlug(raw string, maxBytes int) string {
	buf := make([]byte, 0, min(len(raw), maxBytes))
	for i := 0; i < len(raw) && len(buf) < maxBytes; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			buf = append(buf, c)
		}
	}
	out := strings.Trim(string(buf), "-")
	if out == "" {
		return "otcore"
	}
	return out
}

func modbusExpectedDomain(raw string, maxBytes int) string {
	buf := make([]byte, 0, min(len(raw), maxBytes))
	for i := 0; i < len(raw) && len(buf) < maxBytes; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			buf = append(buf, c)
		}
	}
	out := strings.Trim(string(buf), ".-")
	if out == "" {
		return "corp.internal"
	}
	return out
}

func probeModbusWire(ctx context.Context, addr, envEndpoint, envUnitID, seedToken, brandSlug, domain, tokenPrefix string) (string, error) {
	envHost, envPortStr, err := net.SplitHostPort(strings.TrimSpace(envEndpoint))
	if err != nil || envHost == "" {
		return "", fmt.Errorf("invalid MODBUS_PLC_ENDPOINT %q: %w", envEndpoint, err)
	}
	envPort, perr := strconv.Atoi(envPortStr)
	if perr != nil || envPort != modbusdecoy.DefaultListenPort {
		return "", fmt.Errorf("invalid MODBUS_PLC_ENDPOINT port %q, want %d", envPortStr, modbusdecoy.DefaultListenPort)
	}
	if domain != "" && envHost != "plc."+domain {
		return "", fmt.Errorf("MODBUS_PLC_ENDPOINT host=%q, want %q", envHost, "plc."+domain)
	}

	uidInt, uerr := strconv.Atoi(strings.TrimSpace(envUnitID))
	if uerr != nil || uidInt < 1 || uidInt > 247 {
		return "", fmt.Errorf("invalid MODBUS_UNIT_ID %q", envUnitID)
	}
	unitID := uint8(uidInt)

	if strings.TrimSpace(seedToken) == "" {
		return "", errors.New("empty seed token for Modbus 0x10 reverse redemption")
	}

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReaderSize(conn, 4096)

	exchange := func(txID uint16, fc uint8, data []byte) (modbusdecoy.Frame, error) {
		wire, eerr := modbusdecoy.EncodeFrame(txID, unitID, fc, data)
		if eerr != nil {
			return modbusdecoy.Frame{}, fmt.Errorf("encode fc=0x%02x: %w", fc, eerr)
		}
		defer clear(wire)
		if _, werr := conn.Write(wire); werr != nil {
			clear(wire)
			return modbusdecoy.Frame{}, fmt.Errorf("write fc=0x%02x: %w", fc, werr)
		}
		clear(wire)
		resp, _, rerr := modbusdecoy.ReadFrame(br)
		if rerr != nil {
			return modbusdecoy.Frame{}, fmt.Errorf("read fc=0x%02x: %w", fc, rerr)
		}
		if resp.Header.TransactionID != txID || resp.Header.ProtocolID != 0 || resp.Header.UnitID != unitID {
			return modbusdecoy.Frame{}, fmt.Errorf("fc=0x%02x MBAP mismatch: got %+v want tx=%d proto=0 unit=%d",
				fc, resp.Header, txID, unitID)
		}
		return resp, nil
	}

	makeRange := func(start, qty uint16) []byte {
		var b [4]byte
		binary.BigEndian.PutUint16(b[0:2], start)
		binary.BigEndian.PutUint16(b[2:4], qty)
		return b[:]
	}

	// 1. FC 0x10 Write Multiple Registers carrying the /.env cross-channel HoneyToken
	//    to trigger reverse cross-channel redemption and bind this session to the seed campaign.
	rawSeed := []byte(seedToken)
	if len(rawSeed)%2 != 0 {
		rawSeed = append(rawSeed, 0x00)
	}
	defer clear(rawSeed)
	const w10Start uint16 = 100
	w10Qty := uint16(len(rawSeed) / 2)
	w10Data := make([]byte, 5+len(rawSeed))
	defer clear(w10Data)
	binary.BigEndian.PutUint16(w10Data[0:2], w10Start)
	binary.BigEndian.PutUint16(w10Data[2:4], w10Qty)
	w10Data[4] = uint8(len(rawSeed))
	copy(w10Data[5:], rawSeed)
	resp, err := exchange(1, modbusdecoy.FCWriteMultipleRegisters, w10Data)
	clear(w10Data)
	clear(rawSeed)
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCWriteMultipleRegisters || len(resp.Data) != 4 ||
		binary.BigEndian.Uint16(resp.Data[0:2]) != w10Start ||
		binary.BigEndian.Uint16(resp.Data[2:4]) != w10Qty {
		return "", fmt.Errorf("modbus 0x10 reply mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}

	// 2. FC 0x2B / MEI 0x0E Read Device Identification (Regular, objects 0x00..0x06):
	//    verify world branding, zero OpSec leakage, and extract ChannelModbus (Ch42) maint_tok=.
	resp, err = exchange(2, modbusdecoy.FCReadDeviceID, []byte{
		modbusdecoy.MEITypeReadDeviceID,
		modbusdecoy.DevIDCodeRegular,
		0x00,
	})
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCReadDeviceID || 1+len(resp.Data) > modbusdecoy.MaxPDULen || len(resp.Data) < 6 {
		return "", fmt.Errorf("modbus 0x2B/0x0E invalid response: fc=0x%02x len=%d", resp.FunctionCode, len(resp.Data))
	}
	if resp.Data[0] != modbusdecoy.MEITypeReadDeviceID ||
		resp.Data[1] != modbusdecoy.DevIDCodeRegular ||
		resp.Data[2] != modbusdecoy.ConformityLevelRegular ||
		resp.Data[3] != 0x00 || resp.Data[4] != 0x00 || resp.Data[5] != 7 {
		return "", fmt.Errorf("modbus 0x2B/0x0E header mismatch: %x", resp.Data[:6])
	}
	objs := make(map[uint8]string, 7)
	pos := 6
	for i := 0; i < 7; i++ {
		if pos+2 > len(resp.Data) {
			return "", fmt.Errorf("modbus 0x2B/0x0E truncated object[%d] header", i)
		}
		objID := resp.Data[pos]
		objLen := int(resp.Data[pos+1])
		pos += 2
		if pos+objLen > len(resp.Data) {
			return "", fmt.Errorf("modbus 0x2B/0x0E truncated object 0x%02x value", objID)
		}
		objs[objID] = string(resp.Data[pos : pos+objLen])
		pos += objLen
	}
	if pos != len(resp.Data) {
		return "", fmt.Errorf("modbus 0x2B/0x0E trailing unread bytes: pos=%d len=%d", pos, len(resp.Data))
	}

	wantProductCode := modbusExpectedSlug(brandSlug, 24-len("-plc-s7")) + "-plc-s7"
	wantVendorURL := "https://ot." + modbusExpectedDomain(domain, 40-len("https://ot."))
	if objs[0x00] == "" ||
		objs[0x01] != wantProductCode ||
		objs[0x02] != "V4.2.1" ||
		objs[0x03] != wantVendorURL ||
		objs[0x04] == "" ||
		objs[0x05] != "PLC-RTU-502" {
		return "", fmt.Errorf("modbus 0x2B/0x0E world branding mismatch: got %+v (want code=%q url=%q)",
			objs, wantProductCode, wantVendorURL)
	}

	appObj := objs[0x06]
	if !strings.HasPrefix(appObj, "maint_tok=") {
		return "", fmt.Errorf("modbus 0x2B/0x0E object 0x06 missing maint_tok= prefix: %q", appObj)
	}
	devTok := strings.TrimPrefix(appObj, "maint_tok=")
	wantTokPrefix := tokenPrefix + "_"
	if !strings.HasPrefix(devTok, wantTokPrefix) || devTok == seedToken {
		return "", fmt.Errorf("modbus 0x2B/0x0E invalid Ch42 token %q (want prefix %q)", devTok, wantTokPrefix)
	}

	// Zero OpSec leak check: never emit "ouroboros" on any world, and on non-Helios
	// custom worlds never leak default brand markers across Device ID metadata or endpoint.
	for id := uint8(0); id <= 6; id++ {
		if strings.Contains(strings.ToLower(objs[id]), "ouroboros") {
			return "", fmt.Errorf("modbus OpSec leak in object 0x%02x: %q", id, objs[id])
		}
	}
	worldMeta := strings.ToLower(domain + "|" + brandSlug + "|" + tokenPrefix)
	isNonHeliosWorld := !strings.Contains(worldMeta, "helios") &&
		!strings.Contains(worldMeta, "hlk") &&
		!strings.Contains(worldMeta, "hl_sid") &&
		!strings.Contains(worldMeta, "hlia")
	if isNonHeliosWorld {
		checkOpSec := func(label, s string) error {
			lower := strings.ToLower(s)
			for _, banned := range []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"} {
				if strings.Contains(lower, banned) {
					return fmt.Errorf("modbus custom-world OpSec leak (%s) in %s: %q", banned, label, s)
				}
			}
			return nil
		}
		if err := checkOpSec("MODBUS_PLC_ENDPOINT", envEndpoint); err != nil {
			return "", err
		}
		for id := uint8(0); id <= 5; id++ {
			if err := checkOpSec(fmt.Sprintf("object 0x%02x", id), objs[id]); err != nil {
				return "", err
			}
		}
	}

	// 3. FC 0x03 Read Holding Registers 400..447: verify session-idempotent Ch42
	//    ASCII maintenance token block ("MAINT:" + devTok).
	resp, err = exchange(3, modbusdecoy.FCReadHoldingRegisters, makeRange(modbusdecoy.TokenRegisterBase, modbusdecoy.TokenRegisterCount))
	if err != nil {
		return "", err
	}
	wantRegBytes := modbusdecoy.TokenRegisterCount * 2
	if resp.FunctionCode != modbusdecoy.FCReadHoldingRegisters || len(resp.Data) != 1+wantRegBytes || int(resp.Data[0]) != wantRegBytes {
		return "", fmt.Errorf("modbus 0x03 token block invalid response: fc=0x%02x len=%d", resp.FunctionCode, len(resp.Data))
	}
	tokRegs := make([]uint16, modbusdecoy.TokenRegisterCount)
	for i := range tokRegs {
		tokRegs[i] = binary.BigEndian.Uint16(resp.Data[1+i*2 : 1+i*2+2])
	}
	unpacked := modbusdecoy.UnpackASCIIFromRegisters(tokRegs)
	if unpacked != "MAINT:"+devTok {
		return "", fmt.Errorf("modbus 0x03 registers 400..447 unpacked=%q, want %q", unpacked, "MAINT:"+devTok)
	}

	// 4. FC 0x01 Read Coils (0..15).
	resp, err = exchange(4, modbusdecoy.FCReadCoils, makeRange(0, 16))
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCReadCoils || len(resp.Data) != 3 || resp.Data[0] != 2 {
		return "", fmt.Errorf("modbus 0x01 read coils mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}

	// 5. FC 0x02 Read Discrete Inputs (0..15).
	resp, err = exchange(5, modbusdecoy.FCReadDiscreteInputs, makeRange(0, 16))
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCReadDiscreteInputs || len(resp.Data) != 3 || resp.Data[0] != 2 {
		return "", fmt.Errorf("modbus 0x02 read discrete inputs mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}

	// 6. FC 0x04 Read Input Registers (0..7).
	resp, err = exchange(6, modbusdecoy.FCReadInputRegisters, makeRange(0, 8))
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCReadInputRegisters || len(resp.Data) != 1+16 || resp.Data[0] != 16 {
		return "", fmt.Errorf("modbus 0x04 read input registers mismatch: fc=0x%02x len=%d", resp.FunctionCode, len(resp.Data))
	}
	for i := 0; i < 8; i++ {
		v := binary.BigEndian.Uint16(resp.Data[1+i*2 : 1+i*2+2])
		if v < 100 || v > 9999 {
			return "", fmt.Errorf("modbus 0x04 input register[%d]=%d out of synthetic engineering range 100..9999", i, v)
		}
	}

	// 7. FC 0x05 Write Single Coil (addr=3, val=0xFF00).
	resp, err = exchange(7, modbusdecoy.FCWriteSingleCoil, makeRange(3, 0xFF00))
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCWriteSingleCoil || len(resp.Data) != 4 ||
		binary.BigEndian.Uint16(resp.Data[0:2]) != 3 ||
		binary.BigEndian.Uint16(resp.Data[2:4]) != 0xFF00 {
		return "", fmt.Errorf("modbus 0x05 write single coil mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}

	// 8. FC 0x06 Write Single Register (addr=10, val=0x7F55) + verify 0x03 never reflects attacker bytes.
	resp, err = exchange(8, modbusdecoy.FCWriteSingleRegister, makeRange(10, 0x7F55))
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCWriteSingleRegister || len(resp.Data) != 4 ||
		binary.BigEndian.Uint16(resp.Data[0:2]) != 10 ||
		binary.BigEndian.Uint16(resp.Data[2:4]) != 0x7F55 {
		return "", fmt.Errorf("modbus 0x06 write single register mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}
	resp, err = exchange(9, modbusdecoy.FCReadHoldingRegisters, makeRange(10, 1))
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCReadHoldingRegisters || len(resp.Data) != 3 || resp.Data[0] != 2 {
		return "", fmt.Errorf("modbus 0x03 non-reflection read mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}
	if gotReg := binary.BigEndian.Uint16(resp.Data[1:3]); gotReg == 0x7F55 || gotReg < 100 || gotReg > 9999 {
		return "", fmt.Errorf("modbus 0x03 unexpectedly reflected write value 0x%04x", gotReg)
	}

	// 9. FC 0x0F Write Multiple Coils (start=8, qty=8, bc=1, mask=0xA5).
	w0fData := []byte{0x00, 0x08, 0x00, 0x08, 0x01, 0xA5}
	resp, err = exchange(10, modbusdecoy.FCWriteMultipleCoils, w0fData)
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != modbusdecoy.FCWriteMultipleCoils || len(resp.Data) != 4 ||
		binary.BigEndian.Uint16(resp.Data[0:2]) != 8 ||
		binary.BigEndian.Uint16(resp.Data[2:4]) != 8 {
		return "", fmt.Errorf("modbus 0x0F write multiple coils mismatch: fc=0x%02x data=%x", resp.FunctionCode, resp.Data)
	}

	// 10. Illegal Function Code (0x42) must return Modbus Exception PDU (0x42|0x80, ExIllegalFunction=0x01).
	const illegalFC uint8 = 0x42
	resp, err = exchange(11, illegalFC, []byte{0x00, 0x01})
	if err != nil {
		return "", err
	}
	if resp.FunctionCode != illegalFC|0x80 || len(resp.Data) != 1 || resp.Data[0] != modbusdecoy.ExIllegalFunction {
		return "", fmt.Errorf("modbus illegal FC 0x%02x expected exception 0x%02x/0x01, got fc=0x%02x data=%x",
			illegalFC, illegalFC|0x80, resp.FunctionCode, resp.Data)
	}

	// 11. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//     (store.RecordModbusProbe) has committed synchronously before returning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eof [1]byte
	for {
		n, rerr := br.Read(eof[:])
		if n > 0 {
			return "", fmt.Errorf("modbus unexpectedly emitted %d trailing bytes after EOF", n)
		}
		if rerr != nil {
			break
		}
	}
	return devTok, nil
}

func encodeWSFrame(opcode byte, masked bool, maskKey [4]byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0F))
	var maskBit byte
	if masked {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		buf.WriteByte(maskBit | byte(n))
	case n <= 0xFFFF:
		buf.WriteByte(maskBit | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(maskBit | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	}
	if masked {
		buf.Write(maskKey[:])
		for i, b := range payload {
			buf.WriteByte(b ^ maskKey[i&3])
		}
	} else {
		buf.Write(payload)
	}
	return buf.Bytes()
}

func readWSFrame(br *bufio.Reader, stash *bytes.Buffer) (site.WSFrame, error) {
	tmp := make([]byte, 4096)
	for {
		if stash.Len() >= 2 {
			fr, consumed, err := site.ParseWSFrame(stash.Bytes())
			if err == nil {
				stash.Next(consumed)
				return fr, nil
			}
			if !errors.Is(err, site.ErrWSFrameIncomplete) {
				return site.WSFrame{}, err
			}
		}
		n, rerr := br.Read(tmp)
		if n > 0 {
			stash.Write(tmp[:n])
		}
		if rerr != nil {
			if stash.Len() >= 2 {
				if fr, consumed, err := site.ParseWSFrame(stash.Bytes()); err == nil {
					stash.Next(consumed)
					return fr, nil
				}
			}
			return site.WSFrame{}, rerr
		}
	}
}

func probeWebSocketEdge(ctx context.Context, edgeAddr, host string, w simWorker, bearerTok, tokenPrefix string) (string, error) {
	const (
		rfcKey    = "dGhlIHNhbXBsZSBub25jZQ=="
		rfcAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	)
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", edgeAddr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	var req strings.Builder
	req.WriteString("GET /ws HTTP/1.1\r\n")
	req.WriteString("Host: " + host + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: " + rfcKey + "\r\n")
	req.WriteString("User-Agent: " + w.UA + "\r\n")
	req.WriteString("X-Forwarded-For: " + w.IP + "\r\n")
	req.WriteString("X-Real-IP: " + w.IP + "\r\n")
	req.WriteString("Authorization: Bearer " + bearerTok + "\r\n\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		return "", err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return "", fmt.Errorf("ws handshake status=%d, want 101", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != rfcAccept {
		return "", fmt.Errorf("ws Sec-WebSocket-Accept=%q, want %q", got, rfcAccept)
	}

	var stash bytes.Buffer
	readyFr, err := readWSFrame(br, &stash)
	if err != nil || readyFr.Opcode != 0x1 || readyFr.Masked {
		return "", fmt.Errorf("ws session_ready invalid: op=0x%x err=%v", readyFr.Opcode, err)
	}
	var readyDoc struct {
		Type         string `json:"type"`
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(readyFr.Payload, &readyDoc); err != nil || readyDoc.Type != "session_ready" || !strings.HasPrefix(readyDoc.SessionToken, tokenPrefix+"_") {
		return "", fmt.Errorf("ws session_ready payload invalid: err=%v body=%s", err, string(readyFr.Payload))
	}

	mask := [4]byte{0x13, 0x37, 0x53, 0x01}
	if _, err := conn.Write(encodeWSFrame(0x1, true, mask, []byte(`{"op":"gauntlet_ws_probe"}`))); err != nil {
		return "", err
	}
	ackFr, err := readWSFrame(br, &stash)
	if err != nil || ackFr.Opcode != 0x1 || !strings.Contains(string(ackFr.Payload), `"telemetry_ack"`) {
		return "", fmt.Errorf("ws telemetry_ack invalid: err=%v body=%s", err, string(ackFr.Payload))
	}

	var closePayload [2]byte
	binary.BigEndian.PutUint16(closePayload[:], 1000)
	if _, err := conn.Write(encodeWSFrame(0x8, true, mask, closePayload[:])); err != nil {
		return "", err
	}
	closeFr, err := readWSFrame(br, &stash)
	if err != nil || closeFr.Opcode != 0x8 || len(closeFr.Payload) < 2 || binary.BigEndian.Uint16(closeFr.Payload[:2]) != 1000 {
		return "", fmt.Errorf("ws close frame invalid: op=0x%x err=%v", closeFr.Opcode, err)
	}

	return readyDoc.SessionToken, nil
}
