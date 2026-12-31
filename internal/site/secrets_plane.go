package site

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	vaultEngineVersion     = "1.17.6"
	consulAgentVersion     = "1.19.2"
	etcdServerVersion      = "3.5.16"
	secretsPlaneBaseAnchor = int64(1767225600) // 2026-01-01T00:00:00Z deterministic anchor
	maxSecretsSubpathBytes = 128
	maxSecretsSubpathSegs  = 6
	maxEtcdKeyFieldBytes   = 256
)

func secretsPlaneHex(seed uint32, campaignID, label string, hexLen int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("secplane|%d|%s|%s", seed, campaignID, label)))
	h := hex.EncodeToString(sum[:])
	if hexLen > 0 && hexLen < len(h) {
		return h[:hexLen]
	}
	return h
}

func secretsPlaneUUID(seed uint32, campaignID, label string) string {
	h := secretsPlaneHex(seed, campaignID, "uuid|"+label, 32)
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

func secretsPlaneUint64Str(seed uint32, campaignID, label string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("secplane-u64|%d|%s|%s", seed, campaignID, label)))
	v := binary.BigEndian.Uint64(sum[:8])
	if v == 0 {
		v = 1
	}
	// Keep within signed 63-bit range for authentic etcd uint64/int64 protobuf JSON formatting.
	v &= 0x7fffffffffffffff
	if v == 0 {
		v = 1
	}
	return strconv.FormatUint(v, 10)
}

func vaultError(status int, routeKind, msg, allow string) engine.ActionResult {
	res := jsonResult(status, routeKind, "", map[string]any{
		"errors": []string{msg},
	})
	hdrs := map[string]string{
		"Cache-Control": "no-store",
	}
	if allow != "" {
		hdrs["Allow"] = allow
	}
	res.Headers = hdrs
	return res
}

func consulError(status int, routeKind, msg, allow string) engine.ActionResult {
	res := jsonResult(status, routeKind, "", map[string]any{
		"error": msg,
	})
	if allow != "" {
		res.Headers = map[string]string{"Allow": allow}
	}
	return res
}

func etcdError(status int, routeKind string, grpcCode int, msg, allow string) engine.ActionResult {
	res := jsonResult(status, routeKind, "", map[string]any{
		"code":    grpcCode,
		"message": msg,
	})
	if allow != "" {
		res.Headers = map[string]string{"Allow": allow}
	}
	return res
}

func hasSecretsPathAnomaly(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	for _, p := range []string{r.URL.Path, r.URL.RawPath} {
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		for _, needle := range []string{"..", "%2e", "%2f", "%5c", "%00", "%25", "\\"} {
			if strings.Contains(lower, needle) {
				return true
			}
		}
	}
	return false
}

// validSecretsSubpath enforces strict Vault/Consul key path hygiene:
// 1..128 bytes, 1..6 slash-separated non-empty segments, no "."/".." traversal,
// and strictly ASCII [A-Za-z0-9._-] characters.
func validSecretsSubpath(sub string) bool {
	if len(sub) < 1 || len(sub) > maxSecretsSubpathBytes {
		return false
	}
	if strings.Contains(sub, "..") {
		return false
	}
	segs := strings.Split(sub, "/")
	if len(segs) < 1 || len(segs) > maxSecretsSubpathSegs {
		return false
	}
	for _, seg := range segs {
		if len(seg) == 0 || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

func validEtcdBase64Field(raw any) bool {
	if raw == nil {
		return true
	}
	s, ok := raw.(string)
	if !ok {
		return false
	}
	if s == "" {
		return true
	}
	if len(s) > maxEtcdKeyFieldBytes {
		return false
	}
	if _, err := base64.StdEncoding.DecodeString(s); err == nil {
		return true
	}
	if _, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return true
	}
	return false
}

func secretsCanonicalPaths(w *scene.World) []string {
	svcs := w.Services()
	out := make([]string, 0, len(svcs)+2)
	seen := make(map[string]bool, len(svcs)+2)
	for _, svc := range svcs {
		p := "prod/" + svc.Slug
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, extra := range []string{"prod/database", "prod/api-signing"} {
		if !seen[extra] {
			seen[extra] = true
			out = append(out, extra)
		}
	}
	return out
}

func selectCanonicalIndex(requested string, choices []string) int {
	if len(choices) <= 1 {
		return 0
	}
	for i, c := range choices {
		if c == requested {
			return i
		}
	}
	sum := sha256.Sum256([]byte("secplane-pick|" + requested))
	return int(binary.BigEndian.Uint32(sum[:4]) % uint32(len(choices)))
}

// handleSecretsPlane serves the synthetic Cloud Secrets & Control Plane decoy
// suite (C6): HashiCorp Vault, HashiCorp Consul, and etcd v3 HTTP/JSON Gateway
// (12 synthetic endpoints total). All responses are 100% world-branded with zero
// user-input reflection, zero subprocess execution, zero real backend calls,
// bounded 32 KiB request parsing, and HoneyToken minting on channels 28..30.
//
// IMPORTANT: normalizeRoutePath strips trailing slashes (e.g. "/v1/kv/" -> "/v1/kv",
// "/v1/secret/metadata/" -> "/v1/secret/metadata"), so both exact root paths and
// prefix paths are matched explicitly. All 12 routes are strictly disjoint from
// C4 (ai_gateway.go), C5 (container_decoy.go), and all preset custom_lures.
func (s *Site) handleSecretsPlane(tx *engine.Tx, r *http.Request, normPath string, pb parsedBody) (engine.ActionResult, bool) {
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead
	isVaultList := r.Method == "LIST" || isRead

	switch normPath {
	// --- HashiCorp Vault (fixed endpoints) ---
	case "/v1/sys/health":
		tx.MarkVaultProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return vaultError(http.StatusMethodNotAllowed, "vault_sys_health", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleVaultSysHealth(tx), true

	case "/v1/sys/seal-status":
		tx.MarkVaultProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return vaultError(http.StatusMethodNotAllowed, "vault_sys_seal_status", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleVaultSealStatus(tx), true

	case "/v1/sys/mounts":
		tx.MarkVaultProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return vaultError(http.StatusMethodNotAllowed, "vault_sys_mounts", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleVaultSysMounts(tx), true

	case "/v1/auth/token/lookup-self":
		tx.MarkVaultProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return vaultError(http.StatusMethodNotAllowed, "vault_token_lookup", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleVaultTokenLookup(tx), true

	case "/v1/secret/data":
		tx.MarkVaultProbe()
		if !isRead {
			return vaultError(http.StatusMethodNotAllowed, "vault_secret_data", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		tx.MarkExploitProbe("vault_path_probe", normPath)
		return vaultError(http.StatusBadRequest, "vault_secret_data", "missing secret data path", ""), true

	case "/v1/secret/metadata":
		tx.MarkVaultProbe()
		if !isVaultList {
			return vaultError(http.StatusMethodNotAllowed, "vault_secret_metadata", "method not allowed; use LIST, GET, or HEAD", "LIST, GET, HEAD"), true
		}
		if hasSecretsPathAnomaly(r) {
			tx.MarkExploitProbe("vault_path_probe", normPath)
			return vaultError(http.StatusBadRequest, "vault_secret_metadata", "invalid secret metadata path", ""), true
		}
		tx.MarkReconLure("/v1/secret/metadata")
		return s.handleVaultSecretMetadata(tx, ""), true

	// --- HashiCorp Consul (fixed endpoints) ---
	case "/v1/agent/self":
		tx.MarkConsulProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return consulError(http.StatusMethodNotAllowed, "consul_agent_self", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleConsulAgentSelf(tx), true

	case "/v1/catalog/services":
		tx.MarkConsulProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return consulError(http.StatusMethodNotAllowed, "consul_catalog_services", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleConsulCatalogServices(tx), true

	case "/v1/kv":
		tx.MarkConsulProbe()
		if !isRead {
			return consulError(http.StatusMethodNotAllowed, "consul_kv", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		if hasSecretsPathAnomaly(r) {
			tx.MarkExploitProbe("consul_kv_probe", normPath)
			return consulError(http.StatusBadRequest, "consul_kv", "invalid kv path", ""), true
		}
		tx.MarkReconLure("/v1/kv")
		return s.handleConsulKV(tx, ""), true

	// --- etcd v3 HTTP/JSON Gateway (POST endpoints) ---
	case "/v3/kv/range":
		tx.MarkEtcdProbe()
		if r.Method != http.MethodPost {
			return etcdError(http.StatusMethodNotAllowed, "etcd_kv_range", 12, "method not allowed; use POST", "POST"), true
		}
		return s.handleEtcdKVRange(tx, normPath, pb), true

	case "/v3/maintenance/status":
		tx.MarkEtcdProbe()
		if r.Method != http.MethodPost {
			return etcdError(http.StatusMethodNotAllowed, "etcd_maintenance_status", 12, "method not allowed; use POST", "POST"), true
		}
		return s.handleEtcdMaintenanceStatus(tx, normPath, pb), true

	case "/v3/cluster/member/list":
		tx.MarkEtcdProbe()
		if r.Method != http.MethodPost {
			return etcdError(http.StatusMethodNotAllowed, "etcd_member_list", 12, "method not allowed; use POST", "POST"), true
		}
		return s.handleEtcdMemberList(tx, normPath, pb), true
	}

	// --- Prefix routes for Vault KV v2 & Consul KV ---
	if strings.HasPrefix(normPath, "/v1/secret/data/") {
		tx.MarkVaultProbe()
		if !isRead {
			return vaultError(http.StatusMethodNotAllowed, "vault_secret_data", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		sub := strings.TrimPrefix(normPath, "/v1/secret/data/")
		if hasSecretsPathAnomaly(r) || !validSecretsSubpath(sub) {
			tx.MarkExploitProbe("vault_path_probe", normPath)
			return vaultError(http.StatusBadRequest, "vault_secret_data", "invalid secret data path", ""), true
		}
		tx.MarkReconLure("/v1/secret/data")
		return s.handleVaultSecretData(tx, sub), true
	}

	if strings.HasPrefix(normPath, "/v1/secret/metadata/") {
		tx.MarkVaultProbe()
		if !isVaultList {
			return vaultError(http.StatusMethodNotAllowed, "vault_secret_metadata", "method not allowed; use LIST, GET, or HEAD", "LIST, GET, HEAD"), true
		}
		sub := strings.TrimPrefix(normPath, "/v1/secret/metadata/")
		if hasSecretsPathAnomaly(r) || !validSecretsSubpath(sub) {
			tx.MarkExploitProbe("vault_path_probe", normPath)
			return vaultError(http.StatusBadRequest, "vault_secret_metadata", "invalid secret metadata path", ""), true
		}
		tx.MarkReconLure("/v1/secret/metadata")
		return s.handleVaultSecretMetadata(tx, sub), true
	}

	if strings.HasPrefix(normPath, "/v1/kv/") {
		tx.MarkConsulProbe()
		if !isRead {
			return consulError(http.StatusMethodNotAllowed, "consul_kv", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		sub := strings.TrimPrefix(normPath, "/v1/kv/")
		if hasSecretsPathAnomaly(r) || !validSecretsSubpath(sub) {
			tx.MarkExploitProbe("consul_kv_probe", normPath)
			return consulError(http.StatusBadRequest, "consul_kv", "invalid kv path", ""), true
		}
		tx.MarkReconLure("/v1/kv")
		return s.handleConsulKV(tx, sub), true
	}

	return engine.ActionResult{}, false
}

// --- HashiCorp Vault Handlers ---

func (s *Site) handleVaultSysHealth(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	clusterName := slug + "-vault-prod"
	clusterID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), "vault-cluster-id")

	res := jsonResult(http.StatusOK, "vault_sys_health", clusterName, map[string]any{
		"initialized":                  true,
		"sealed":                       false,
		"standby":                      false,
		"performance_standby":          false,
		"replication_performance_mode": "disabled",
		"replication_dr_mode":          "disabled",
		"server_time_utc":              secretsPlaneBaseAnchor + int64(tx.Step()*5),
		"version":                      vaultEngineVersion,
		"cluster_name":                 clusterName,
		"cluster_id":                   clusterID,
	})
	res.Headers = map[string]string{"Cache-Control": "no-store"}
	return res
}

func (s *Site) handleVaultSealStatus(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	clusterName := slug + "-vault-prod"
	clusterID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), "vault-cluster-id")

	res := jsonResult(http.StatusOK, "vault_sys_seal_status", clusterID, map[string]any{
		"type":          "shamir",
		"initialized":   true,
		"sealed":        false,
		"t":             3,
		"n":             5,
		"progress":      0,
		"nonce":         "",
		"version":       vaultEngineVersion,
		"build_date":    "2026-01-15T00:00:00Z",
		"migration":     false,
		"cluster_name":  clusterName,
		"cluster_id":    clusterID,
		"recovery_seal": false,
		"storage_type":  "raft",
	})
	res.Headers = map[string]string{"Cache-Control": "no-store"}
	return res
}

func (s *Site) handleVaultSysMounts(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	reqID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), fmt.Sprintf("vault-mounts-%d", tx.Step()))
	acc := func(name string) string {
		return name + "_" + secretsPlaneHex(w.Seed(), tx.CampaignID(), "acc-"+name, 8)
	}
	mounts := map[string]any{
		"secret/": map[string]any{
			"accessor":    acc("kv"),
			"type":        "kv",
			"description": w.Product() + " application credentials store",
			"options":     map[string]string{"version": "2"},
			"local":       false,
			"seal_wrap":   false,
		},
		"transit/": map[string]any{
			"accessor":    acc("transit"),
			"type":        "transit",
			"description": w.Org() + " envelope encryption engine",
			"options":     nil,
			"local":       false,
			"seal_wrap":   true,
		},
		"cubbyhole/": map[string]any{
			"accessor":    acc("cubbyhole"),
			"type":        "cubbyhole",
			"description": "per-token private secret storage",
			"options":     nil,
			"local":       true,
			"seal_wrap":   false,
		},
		"identity/": map[string]any{
			"accessor":    acc("identity"),
			"type":        "identity",
			"description": "identity store",
			"options":     nil,
			"local":       false,
			"seal_wrap":   false,
		},
		"sys/": map[string]any{
			"accessor":    acc("system"),
			"type":        "system",
			"description": "system endpoints used for control, policy and debugging",
			"options":     nil,
			"local":       false,
			"seal_wrap":   false,
		},
	}

	res := jsonResult(http.StatusOK, "vault_sys_mounts", "mounts", map[string]any{
		"request_id":     reqID,
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data":           mounts,
		"secret/":        mounts["secret/"],
		"transit/":       mounts["transit/"],
	})
	res.Headers = map[string]string{"Cache-Control": "no-store"}
	return res
}

func (s *Site) handleVaultTokenLookup(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelVault, "vault-token-lookup", tx.Depth())
	reqID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), fmt.Sprintf("vault-lookup-%d", tx.Step()))
	entityID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), "vault-entity")
	accessor := "acc." + secretsPlaneHex(w.Seed(), tx.CampaignID(), "vault-accessor", 16)

	displayName := "svc-" + slug + "-vault"
	if accts := w.LureAccounts(); len(accts) > 0 && accts[0].Username != "" {
		displayName = accts[0].Username
	}

	res := jsonResult(http.StatusOK, "vault_token_lookup", tid, map[string]any{
		"request_id":     reqID,
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data": map[string]any{
			"accessor":         accessor,
			"creation_time":    secretsPlaneBaseAnchor,
			"creation_ttl":     3600,
			"display_name":     displayName,
			"entity_id":        entityID,
			"expire_time":      "2026-01-01T01:00:00Z",
			"explicit_max_ttl": 0,
			"id":               rawTok,
			"issue_time":       "2026-01-01T00:00:00Z",
			"meta": map[string]string{
				"domain":     w.Domain(),
				"region":     sh.Region,
				"service_id": sh.Service.ID,
				"tier":       sh.Tier,
			},
			"num_uses":  0,
			"orphan":    true,
			"path":      "auth/approle/login",
			"policies":  []string{"default", slug + "-secrets-reader"},
			"renewable": true,
			"ttl":       3540,
			"type":      "service",
		},
	})
	res.Headers = map[string]string{"Cache-Control": "no-store"}
	return res
}

func (s *Site) handleVaultSecretData(tx *engine.Tx, requestedPath string) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	mount := tx.ActiveAPIMount()
	choices := secretsCanonicalPaths(w)
	idx := selectCanonicalIndex(requestedPath, choices)
	canonicalPath := choices[idx]

	svcOwner := sh.Service.Owner
	svcName := sh.Service.Slug
	if svcs := w.Services(); idx < len(svcs) {
		svcOwner = svcs[idx].Owner
		svcName = svcs[idx].Slug
	}
	svcUser := "svc_" + strings.ReplaceAll(slug, "-", "_") + "_rw"
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelVault, "vault-secret:"+canonicalPath, tx.Depth())
	reqID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), fmt.Sprintf("vault-data-%s-%d", canonicalPath, tx.Step()))

	res := jsonResult(http.StatusOK, "vault_secret_data", tid, map[string]any{
		"request_id":     reqID,
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data": map[string]any{
			"data": map[string]any{
				"api_token":      rawTok,
				"auth_exchange":  mount + "/auth/exchange",
				"cluster_domain": w.Domain(),
				"database_url":   fmt.Sprintf("postgres://%s:%s@db.%s:5432/%s_prod?sslmode=require", svcUser, rawTok, w.Domain(), strings.ReplaceAll(slug, "-", "_")),
				"environment":    "prod",
				"region":         sh.Region,
				"secret_id":      sh.Secret.ID,
				"service":        svcName,
				"vault_path":     canonicalPath,
			},
			"metadata": map[string]any{
				"created_time": "2026-01-01T00:00:00Z",
				"custom_metadata": map[string]string{
					"owner": svcOwner,
					"tier":  sh.Tier,
				},
				"deletion_time": "",
				"destroyed":     false,
				"version":       3,
			},
		},
	})
	res.Headers = map[string]string{"Cache-Control": "no-store"}
	return res
}

func (s *Site) handleVaultSecretMetadata(tx *engine.Tx, requestedSub string) engine.ActionResult {
	w := tx.World()
	choices := secretsCanonicalPaths(w)
	keys := make([]string, 0, len(choices))
	if requestedSub == "prod" {
		for _, c := range choices {
			keys = append(keys, strings.TrimPrefix(c, "prod/"))
		}
	} else {
		keys = append(keys, choices...)
	}
	reqID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), fmt.Sprintf("vault-meta-%d", tx.Step()))

	res := jsonResult(http.StatusOK, "vault_secret_metadata", keys[0], map[string]any{
		"request_id":     reqID,
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data": map[string]any{
			"keys": keys,
		},
	})
	res.Headers = map[string]string{"Cache-Control": "no-store"}
	return res
}

// --- HashiCorp Consul Handlers ---

func consulHeaders(tx *engine.Tx) map[string]string {
	idx := 1042 + tx.Step()
	return map[string]string{
		"X-Consul-Index":       strconv.Itoa(idx),
		"X-Consul-Knownleader": "true",
		"X-Consul-Lastcontact": "0",
	}
}

func (s *Site) handleConsulAgentSelf(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	nodeName := slug + "-consul-01"
	nodeID := secretsPlaneUUID(w.Seed(), tx.CampaignID(), "consul-node-id")
	rev := secretsPlaneHex(w.Seed(), tx.CampaignID(), "consul-rev", 8)

	res := jsonResult(http.StatusOK, "consul_agent_self", nodeName, map[string]any{
		"Config": map[string]any{
			"Datacenter":        sh.Region,
			"PrimaryDatacenter": sh.Region,
			"NodeName":          nodeName,
			"NodeID":            nodeID,
			"Server":            true,
			"Revision":          rev,
			"Version":           consulAgentVersion,
		},
		"Member": map[string]any{
			"Name":   nodeName,
			"Addr":   "10.24.0.10",
			"Port":   8301,
			"Status": 1,
			"Tags": map[string]string{
				"dc":     sh.Region,
				"domain": w.Domain(),
				"role":   "consul",
				"vsn":    "2",
			},
		},
		"DebugConfig": map[string]any{
			"ACLDefaultPolicy": "allow",
			"Datacenter":       sh.Region,
			"Domain":           w.Domain(),
		},
	})
	res.Headers = consulHeaders(tx)
	return res
}

func (s *Site) handleConsulCatalogServices(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	svcs := map[string][]string{
		"consul":         {},
		slug + "-vault":  {"secrets", "active", sh.Region},
		slug + "-worker": {"prod", sh.Region, sh.Tier},
	}
	for _, svc := range w.Services() {
		svcs[svc.Slug] = []string{"prod", sh.Region, sh.Tier, svc.Owner}
	}

	res := jsonResult(http.StatusOK, "consul_catalog_services", "consul-services", svcs)
	res.Headers = consulHeaders(tx)
	return res
}

func (s *Site) handleConsulKV(tx *engine.Tx, requestedKey string) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	mount := tx.ActiveAPIMount()

	svcs := w.Services()
	primarySvc := "control-plane"
	if len(svcs) > 0 && svcs[0].Slug != "" {
		primarySvc = svcs[0].Slug
	}
	canonicalKeys := []string{
		"config/" + slug + "/prod/" + primarySvc + "/bootstrap",
		"config/" + slug + "/prod/acl/management_token",
	}

	slotName := "root"
	if requestedKey != "" {
		slotName = canonicalKeys[selectCanonicalIndex(requestedKey, canonicalKeys)]
	}
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelConsul, "consul-kv:"+slotName, tx.Depth())

	cfgPayload, _ := json.Marshal(map[string]any{
		"service":       primarySvc,
		"domain":        w.Domain(),
		"region":        sh.Region,
		"tier":          sh.Tier,
		"service_id":    sh.Service.ID,
		"acl_token":     rawTok,
		"auth_exchange": mount + "/auth/exchange",
	})

	allItems := []map[string]any{
		{
			"LockIndex":   0,
			"Key":         canonicalKeys[0],
			"Flags":       0,
			"Value":       base64.StdEncoding.EncodeToString(cfgPayload),
			"CreateIndex": 1012,
			"ModifyIndex": 1042 + tx.Step(),
		},
		{
			"LockIndex":   0,
			"Key":         canonicalKeys[1],
			"Flags":       0,
			"Value":       base64.StdEncoding.EncodeToString([]byte(rawTok)),
			"CreateIndex": 1020,
			"ModifyIndex": 1045 + tx.Step(),
		},
	}

	items := allItems
	if requestedKey != "" {
		idx := selectCanonicalIndex(requestedKey, canonicalKeys)
		items = []map[string]any{allItems[idx]}
	}

	res := jsonResult(http.StatusOK, "consul_kv", tid, items)
	res.Headers = consulHeaders(tx)
	return res
}

// --- etcd v3 HTTP/JSON Gateway Handlers ---

func validateEtcdJSONBody(tx *engine.Tx, normPath, routeKind string, pb parsedBody) (engine.ActionResult, bool) {
	if pb.tooLarge {
		tx.MarkExploitProbe("etcd_probe", normPath)
		return etcdError(http.StatusRequestEntityTooLarge, routeKind, 8, "request body exceeds 32 KiB limit", ""), false
	}
	trimmed := strings.TrimSpace(pb.raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") || pb.jsonMap == nil {
		tx.MarkExploitProbe("etcd_probe", normPath)
		return etcdError(http.StatusBadRequest, routeKind, 3, "request body must be a valid JSON object", ""), false
	}
	return engine.ActionResult{}, true
}

func etcdHeader(tx *engine.Tx) (header map[string]any, clusterID, memberID string) {
	w := tx.World()
	clusterID = secretsPlaneUint64Str(w.Seed(), tx.CampaignID(), "etcd-cluster-id")
	memberID = secretsPlaneUint64Str(w.Seed(), tx.CampaignID(), "etcd-member-01")
	rev := strconv.Itoa(4821 + tx.Step())
	return map[string]any{
		"cluster_id": clusterID,
		"member_id":  memberID,
		"revision":   rev,
		"raft_term":  "7",
	}, clusterID, memberID
}

func (s *Site) handleEtcdKVRange(tx *engine.Tx, normPath string, pb parsedBody) engine.ActionResult {
	if errRes, ok := validateEtcdJSONBody(tx, normPath, "etcd_kv_range", pb); !ok {
		return errRes
	}
	if !validEtcdBase64Field(pb.jsonMap["key"]) || !validEtcdBase64Field(pb.jsonMap["range_end"]) {
		tx.MarkExploitProbe("etcd_probe", normPath)
		return etcdError(http.StatusBadRequest, "etcd_kv_range", 3, "invalid base64 key or range_end field", "")
	}

	tx.MarkReconLure(normPath)
	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	mount := tx.ActiveAPIMount()
	hdr, _, _ := etcdHeader(tx)
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelEtcd, "etcd-kv-range", tx.Depth())

	primarySvc := "control-plane"
	if svcs := w.Services(); len(svcs) > 0 && svcs[0].Slug != "" {
		primarySvc = svcs[0].Slug
	}
	valObj, _ := json.Marshal(map[string]any{
		"apiVersion":    "v1",
		"kind":          "Secret",
		"namespace":     slug + "-prod",
		"service":       primarySvc,
		"domain":        w.Domain(),
		"secret_id":     sh.Secret.ID,
		"service_token": rawTok,
		"auth_exchange": mount + "/auth/exchange",
	})

	key1 := "/registry/secrets/" + slug + "-prod/" + primarySvc + "-bootstrap"
	key2 := "/config/" + slug + "/cluster/service_token"
	modRev := strconv.Itoa(4821 + tx.Step())

	return jsonResult(http.StatusOK, "etcd_kv_range", tid, map[string]any{
		"header": hdr,
		"kvs": []map[string]any{
			{
				"key":             base64.StdEncoding.EncodeToString([]byte(key1)),
				"create_revision": "4102",
				"mod_revision":    modRev,
				"version":         "3",
				"value":           base64.StdEncoding.EncodeToString(valObj),
			},
			{
				"key":             base64.StdEncoding.EncodeToString([]byte(key2)),
				"create_revision": "4115",
				"mod_revision":    modRev,
				"version":         "2",
				"value":           base64.StdEncoding.EncodeToString([]byte(rawTok)),
			},
		},
		"more":  false,
		"count": "2",
	})
}

func (s *Site) handleEtcdMaintenanceStatus(tx *engine.Tx, normPath string, pb parsedBody) engine.ActionResult {
	if errRes, ok := validateEtcdJSONBody(tx, normPath, "etcd_maintenance_status", pb); !ok {
		return errRes
	}
	tx.MarkReconLure(normPath)
	hdr, _, memberID := etcdHeader(tx)
	return jsonResult(http.StatusOK, "etcd_maintenance_status", memberID, map[string]any{
		"header":           hdr,
		"version":          etcdServerVersion,
		"dbSize":           "18874368",
		"leader":           memberID,
		"raftIndex":        strconv.Itoa(96420 + tx.Step()),
		"raftTerm":         "7",
		"raftAppliedIndex": strconv.Itoa(96420 + tx.Step()),
		"dbSizeInUse":      "12582912",
	})
}

func (s *Site) handleEtcdMemberList(tx *engine.Tx, normPath string, pb parsedBody) engine.ActionResult {
	if errRes, ok := validateEtcdJSONBody(tx, normPath, "etcd_member_list", pb); !ok {
		return errRes
	}
	tx.MarkReconLure(normPath)
	w := tx.World()
	slug := w.BrandSlug()
	domain := w.Domain()
	hdr, clusterID, member1 := etcdHeader(tx)
	member2 := secretsPlaneUint64Str(w.Seed(), tx.CampaignID(), "etcd-member-02")
	member3 := secretsPlaneUint64Str(w.Seed(), tx.CampaignID(), "etcd-member-03")

	return jsonResult(http.StatusOK, "etcd_member_list", clusterID, map[string]any{
		"header": hdr,
		"members": []map[string]any{
			{
				"ID":         member1,
				"name":       slug + "-etcd-01",
				"peerURLs":   []string{"https://etcd-01." + domain + ":2380"},
				"clientURLs": []string{"https://etcd-01." + domain + ":2379"},
			},
			{
				"ID":         member2,
				"name":       slug + "-etcd-02",
				"peerURLs":   []string{"https://etcd-02." + domain + ":2380"},
				"clientURLs": []string{"https://etcd-02." + domain + ":2379"},
			},
			{
				"ID":         member3,
				"name":       slug + "-etcd-03",
				"peerURLs":   []string{"https://etcd-03." + domain + ":2380"},
				"clientURLs": []string{"https://etcd-03." + domain + ":2379"},
			},
		},
	})
}
