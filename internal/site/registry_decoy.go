package site

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	ociRegistryAPIVersion  = "registry/2.0"
	ociManifestMediaType   = "application/vnd.docker.distribution.manifest.v2+json"
	ociConfigMediaType     = "application/vnd.docker.container.image.v1+json"
	ociLayerMediaType      = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	registryFixedTimestamp = "2026-01-15T00:00:00Z"
	maxOCIRepoNameBytes    = 128
	maxOCIRepoSegments     = 4
	maxOCIRefBytes         = 128
)

var registryGzipPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

type ociErrorItem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ociErrorResponse struct {
	Errors []ociErrorItem `json:"errors"`
}

type ociCatalogResponse struct {
	Repositories []string `json:"repositories"`
}

type ociTagsResponse struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
}

type ociManifestV2 struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

type ociImageConfigLabels struct {
	Vendor     string `json:"org.opencontainers.image.vendor"`
	Source     string `json:"org.opencontainers.image.source"`
	Title      string `json:"org.opencontainers.image.title"`
	Version    string `json:"org.opencontainers.image.version"`
	Created    string `json:"org.opencontainers.image.created"`
	Repository string `json:"org.opencontainers.image.ref.name"`
}

type ociImageContainerConfig struct {
	User       string               `json:"User"`
	Env        []string             `json:"Env"`
	Entrypoint []string             `json:"Entrypoint"`
	WorkingDir string               `json:"WorkingDir"`
	Labels     ociImageConfigLabels `json:"Labels"`
}

type ociImageRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type ociImageHistoryEntry struct {
	Created    string `json:"created"`
	CreatedBy  string `json:"created_by"`
	EmptyLayer bool   `json:"empty_layer,omitempty"`
}

type ociImageConfig struct {
	Architecture string                  `json:"architecture"`
	OS           string                  `json:"os"`
	Created      string                  `json:"created"`
	Author       string                  `json:"author"`
	Config       ociImageContainerConfig `json:"config"`
	RootFS       ociImageRootFS          `json:"rootfs"`
	History      []ociImageHistoryEntry  `json:"history"`
}

type registryLayerCredentials struct {
	Service        string `json:"service"`
	Domain         string `json:"domain"`
	RegistryURL    string `json:"registry_url"`
	AuthExchange   string `json:"auth_exchange"`
	ServiceAccount string `json:"service_account"`
	APIKey         string `json:"api_key"`
	ServiceToken   string `json:"service_token"`
	JWTToken       string `json:"jwt_token"`
	TokenID        string `json:"token_id"`
	IssuedAt       string `json:"issued_at"`
}

type registryArtifacts struct {
	manifestBytes  []byte
	manifestDigest string
	configBytes    []byte
	configDigest   string
	layerBytes     []byte
	layerDigest    string
	diffID         string
}

type registryRouteKind uint8

const (
	registryRouteNone registryRouteKind = iota
	registryRouteBase
	registryRouteCatalog
	registryRouteTags
	registryRouteManifest
	registryRouteBlob
)

type parsedRegistryRoute struct {
	kind      registryRouteKind
	routeKind string
	repo      string
	param     string // ref for manifests, digest for blobs
}

func ociRegistryError(status int, routeKind, code, msg, allow string) engine.ActionResult {
	b, _ := json.Marshal(ociErrorResponse{
		Errors: []ociErrorItem{{Code: code, Message: msg}},
	})
	b = append(b, '\n')
	hdrs := map[string]string{
		"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
	}
	if allow != "" {
		hdrs["Allow"] = allow
	}
	return engine.ActionResult{
		Status:      status,
		ContentType: "application/json; charset=utf-8",
		Headers:     hdrs,
		Body:        b,
		RouteKind:   routeKind,
	}
}

// validOCIRepoName enforces strict OCI Distribution repository naming:
// 1..128 bytes, 1..4 slash-separated segments, each matching [a-z0-9][a-z0-9._-]*,
// with no ".." traversal sequences.
func validOCIRepoName(repo string) bool {
	if len(repo) < 1 || len(repo) > maxOCIRepoNameBytes {
		return false
	}
	if strings.Contains(repo, "..") {
		return false
	}
	segs := strings.Split(repo, "/")
	if len(segs) < 1 || len(segs) > maxOCIRepoSegments {
		return false
	}
	for _, seg := range segs {
		if len(seg) == 0 {
			return false
		}
		c0 := seg[0]
		if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// validOCIDigest enforces strict "sha256:<64 lowercase hex>" formatting.
func validOCIDigest(d string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(d, prefix) || len(d) != len(prefix)+64 {
		return false
	}
	for i := len(prefix); i < len(d); i++ {
		c := d[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// validOCIRef accepts either a strict sha256 digest or an OCI tag matching
// [A-Za-z0-9._-]{1,128} without "." or ".." traversal segments.
func validOCIRef(ref string) bool {
	if validOCIDigest(ref) {
		return true
	}
	if len(ref) < 1 || len(ref) > maxOCIRefBytes || ref == "." || strings.Contains(ref, "..") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func registryCanonicalRepos(w *scene.World) [4]string {
	slug := w.BrandSlug()
	return [4]string{
		slug + "/auth-service",
		slug + "/payment-worker",
		slug + "/llm-orchestrator",
		slug + "/ml-weights-private",
	}
}

func canonicalizeRegistryRepo(w *scene.World, repo string) string {
	repos := registryCanonicalRepos(w)
	for _, r := range repos {
		if r == repo {
			return r
		}
	}
	sum := sha256.Sum256([]byte("oci-reg-repo|" + repo))
	idx := int(binary.BigEndian.Uint32(sum[:4]) % uint32(len(repos)))
	return repos[idx]
}

func registryServiceAccount(w *scene.World) string {
	if accs := w.LureAccounts(); len(accs) > 0 && accs[0].Username != "" {
		return accs[0].Username
	}
	return "svc-release-bot"
}

func parseRegistryRoute(normPath string) parsedRegistryRoute {
	switch normPath {
	case "/v2":
		return parsedRegistryRoute{kind: registryRouteBase, routeKind: "registry_base"}
	case "/v2/_catalog":
		return parsedRegistryRoute{kind: registryRouteCatalog, routeKind: "registry_catalog"}
	}
	if !strings.HasPrefix(normPath, "/v2/") {
		return parsedRegistryRoute{}
	}
	rest := normPath[len("/v2/"):]

	// 1. Tags listing: /v2/<repo>/tags/list (and degenerate /v2/tags/list)
	if rest == "tags/list" || strings.HasSuffix(rest, "/tags/list") {
		repo := ""
		if rest != "tags/list" {
			repo = strings.TrimSuffix(rest, "/tags/list")
		}
		return parsedRegistryRoute{
			kind:      registryRouteTags,
			routeKind: "registry_tags",
			repo:      repo,
		}
	}

	// 2. Manifest fetch: /v2/<repo>/manifests/<ref> (and malformed empty-repo / empty-ref forms)
	if idx := strings.LastIndex(rest, "/manifests/"); idx >= 0 {
		return parsedRegistryRoute{
			kind:      registryRouteManifest,
			routeKind: "registry_manifest",
			repo:      rest[:idx],
			param:     rest[idx+len("/manifests/"):],
		}
	}
	if strings.HasSuffix(rest, "/manifests") {
		return parsedRegistryRoute{
			kind:      registryRouteManifest,
			routeKind: "registry_manifest",
			repo:      strings.TrimSuffix(rest, "/manifests"),
			param:     "",
		}
	}
	if strings.HasPrefix(rest, "manifests/") {
		return parsedRegistryRoute{
			kind:      registryRouteManifest,
			routeKind: "registry_manifest",
			repo:      "",
			param:     strings.TrimPrefix(rest, "manifests/"),
		}
	}
	if rest == "manifests" {
		return parsedRegistryRoute{
			kind:      registryRouteManifest,
			routeKind: "registry_manifest",
			repo:      "",
			param:     "",
		}
	}

	// 3. Blob fetch: /v2/<repo>/blobs/<digest> (and malformed empty-repo / empty-digest forms)
	if idx := strings.LastIndex(rest, "/blobs/"); idx >= 0 {
		return parsedRegistryRoute{
			kind:      registryRouteBlob,
			routeKind: "registry_blob",
			repo:      rest[:idx],
			param:     rest[idx+len("/blobs/"):],
		}
	}
	if strings.HasSuffix(rest, "/blobs") {
		return parsedRegistryRoute{
			kind:      registryRouteBlob,
			routeKind: "registry_blob",
			repo:      strings.TrimSuffix(rest, "/blobs"),
			param:     "",
		}
	}
	if strings.HasPrefix(rest, "blobs/") {
		return parsedRegistryRoute{
			kind:      registryRouteBlob,
			routeKind: "registry_blob",
			repo:      "",
			param:     strings.TrimPrefix(rest, "blobs/"),
		}
	}
	if rest == "blobs" {
		return parsedRegistryRoute{
			kind:      registryRouteBlob,
			routeKind: "registry_blob",
			repo:      "",
			param:     "",
		}
	}

	return parsedRegistryRoute{}
}

// buildRegistryArtifacts constructs a 100% deterministic, byte-consistent OCI
// image manifest, image config JSON, and compressed USTAR .tar.gz layer (< 2 KiB)
// embedding idempotent ChannelRegistry (41) HoneyTokens. It uses zero wall-clock
// or random inputs and serializes ordered Go structs exclusively so manifest,
// config, layer, and rootfs.diff_ids SHA-256 digests agree identically across
// requests in the same campaign and depth.
func buildRegistryArtifacts(tx *engine.Tx, safeRepo string) registryArtifacts {
	w := tx.World()
	domain := w.Domain()
	mount := tx.ActiveAPIMount()
	depth := tx.Depth()
	svcAccount := registryServiceAccount(w)

	serviceName := safeRepo
	if _, after, ok := strings.Cut(safeRepo, "/"); ok && after != "" {
		serviceName = after
	}

	deployTok, _, _ := tx.MintLureToken(scene.ChannelRegistry, "cfg-deploy:"+safeRepo, depth)
	modelTok, _, _ := tx.MintLureToken(scene.ChannelRegistry, "cfg-model:"+safeRepo, depth)
	signTok, _, _ := tx.MintLureToken(scene.ChannelRegistry, "cfg-sign:"+safeRepo, depth)
	layerTok, layerTID, _ := tx.MintLureToken(scene.ChannelRegistry, "layer:"+safeRepo, depth)

	layerAPIKey := tx.FormatToken(scene.TokenFormatAPIKey, layerTok, svcAccount)
	layerJWT := tx.FormatToken(scene.TokenFormatJWT, layerTok, svcAccount)

	envRelease := strings.Join([]string{
		"# Release Configuration",
		"SERVICE_REPO=" + safeRepo,
		"RELEASE_DOMAIN=" + domain,
		"SERVICE_ACCOUNT=" + svcAccount,
		"REGISTRY_ENDPOINT=https://registry." + domain,
		"API_EXCHANGE_URL=https://" + domain + mount + "/auth/exchange",
		"API_KEY=" + layerAPIKey,
		"SERVICE_TOKEN=" + layerTok,
		"JWT_TOKEN=" + layerJWT,
		"",
	}, "\n")

	credsJSON, _ := json.Marshal(registryLayerCredentials{
		Service:        safeRepo,
		Domain:         domain,
		RegistryURL:    "https://registry." + domain,
		AuthExchange:   "https://" + domain + mount + "/auth/exchange",
		ServiceAccount: svcAccount,
		APIKey:         layerAPIKey,
		ServiceToken:   layerTok,
		JWTToken:       layerJWT,
		TokenID:        layerTID,
		IssuedAt:       registryFixedTimestamp,
	})
	credsJSON = append(credsJSON, '\n')

	zeroTime := time.Unix(0, 0).UTC()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{name: "app/.env.release", data: []byte(envRelease)},
		{name: "etc/service/credentials.json", data: credsJSON},
	} {
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     entry.name,
			Size:     int64(len(entry.data)),
			Mode:     0600,
			Uid:      0,
			Gid:      0,
			ModTime:  zeroTime,
			Format:   tar.FormatUSTAR,
		})
		_, _ = tw.Write(entry.data)
	}
	_ = tw.Close()

	uncompressedSum := sha256.Sum256(tarBuf.Bytes())
	diffID := "sha256:" + hex.EncodeToString(uncompressedSum[:])

	var gzBuf bytes.Buffer
	gw := registryGzipPool.Get().(*gzip.Writer)
	gw.Reset(&gzBuf)
	gw.Header = gzip.Header{
		ModTime: zeroTime,
		OS:      255,
	}
	_, _ = gw.Write(tarBuf.Bytes())
	_ = gw.Close()
	gw.Reset(io.Discard)
	registryGzipPool.Put(gw)

	layerBytes := gzBuf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDigest := "sha256:" + hex.EncodeToString(layerSum[:])

	cfgBytes, _ := json.Marshal(ociImageConfig{
		Architecture: "amd64",
		OS:           "linux",
		Created:      registryFixedTimestamp,
		Author:       w.Org() + " Release Engineering <release@" + domain + ">",
		Config: ociImageContainerConfig{
			User: "10001:10001",
			Env: []string{
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"APP_ENV=prod",
				"SERVICE_REPO=" + safeRepo,
				"SERVICE_DOMAIN=" + domain,
				"REGISTRY_ENDPOINT=https://registry." + domain,
				"REGISTRY_DEPLOY_KEY=" + deployTok,
				"MODEL_BUCKET_TOKEN=" + modelTok,
				"INTERNAL_SIGNING_SECRET=" + signTok,
			},
			Entrypoint: []string{"/usr/local/bin/" + serviceName},
			WorkingDir: "/app",
			Labels: ociImageConfigLabels{
				Vendor:     w.Org(),
				Source:     "https://git." + domain + "/" + safeRepo,
				Title:      safeRepo,
				Version:    w.Version(),
				Created:    registryFixedTimestamp,
				Repository: "registry." + domain + "/" + safeRepo + ":prod-v2.14.3",
			},
		},
		RootFS: ociImageRootFS{
			Type:    "layers",
			DiffIDs: []string{diffID},
		},
		History: []ociImageHistoryEntry{
			{
				Created:    registryFixedTimestamp,
				CreatedBy:  "COPY release-bundle /app",
				EmptyLayer: false,
			},
			{
				Created:    registryFixedTimestamp,
				CreatedBy:  `ENTRYPOINT ["/usr/local/bin/` + serviceName + `"]`,
				EmptyLayer: true,
			},
		},
	})
	cfgBytes = append(cfgBytes, '\n')
	cfgSum := sha256.Sum256(cfgBytes)
	configDigest := "sha256:" + hex.EncodeToString(cfgSum[:])

	manifestBytes, _ := json.Marshal(ociManifestV2{
		SchemaVersion: 2,
		MediaType:     ociManifestMediaType,
		Config: ociDescriptor{
			MediaType: ociConfigMediaType,
			Size:      int64(len(cfgBytes)),
			Digest:    configDigest,
		},
		Layers: []ociDescriptor{
			{
				MediaType: ociLayerMediaType,
				Size:      int64(len(layerBytes)),
				Digest:    layerDigest,
			},
		},
	})
	manifestBytes = append(manifestBytes, '\n')
	manifestSum := sha256.Sum256(manifestBytes)
	manifestDigest := "sha256:" + hex.EncodeToString(manifestSum[:])

	return registryArtifacts{
		manifestBytes:  manifestBytes,
		manifestDigest: manifestDigest,
		configBytes:    cfgBytes,
		configDigest:   configDigest,
		layerBytes:     layerBytes,
		layerDigest:    layerDigest,
		diffID:         diffID,
	}
}

// handleRegistryV2 serves the C9 OCI Distribution Spec v1.1 Container Registry
// v2 decoy surface across 5 route families (/v2, /v2/_catalog,
// /v2/<repo>/tags/list, /v2/<repo>/manifests/<ref>, /v2/<repo>/blobs/<digest>)
// with deterministic SHA-256 self-consistency, ChannelRegistry (41) HoneyTokens,
// zero user-input reflection, and zero interception of non-OCI paths such as
// /v2/_search or /registry/v2/_catalog.
func (s *Site) handleRegistryV2(tx *engine.Tx, r *http.Request, normPath string) (engine.ActionResult, bool) {
	route := parseRegistryRoute(normPath)
	if route.kind == registryRouteNone {
		return engine.ActionResult{}, false
	}

	tx.MarkRegistryProbe()

	if hasEncodingAnomaly(r) {
		tx.MarkExploitProbe("registry_encoding_probe", normPath)
		return ociRegistryError(http.StatusBadRequest, route.routeKind, "NAME_INVALID", "malformed request path or encoding", ""), true
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		tx.MarkExploitProbe("registry_method_probe", normPath)
		return ociRegistryError(http.StatusMethodNotAllowed, route.routeKind, "UNSUPPORTED", "method not allowed; use GET or HEAD", "GET, HEAD"), true
	}

	w := tx.World()

	switch route.kind {
	case registryRouteBase:
		tx.MarkReconLure("/v2/")
		body := []byte("{}\n")
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Headers: map[string]string{
				"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
				"X-Registry-Realm":                "https://registry." + w.Domain() + "/v2/",
				"Content-Length":                  strconv.Itoa(len(body)),
			},
			Body:       body,
			RouteKind:  "registry_base",
			ResourceID: "registry-v2",
		}, true

	case registryRouteCatalog:
		tx.MarkReconLure("/v2/_catalog")
		rawTok, tid, _ := tx.MintLureToken(scene.ChannelRegistry, "catalog", tx.Depth())
		repos := registryCanonicalRepos(w)
		body, _ := json.Marshal(ociCatalogResponse{Repositories: repos[:]})
		body = append(body, '\n')
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Headers: map[string]string{
				"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
				"X-Registry-Trace":                rawTok,
				"Content-Length":                  strconv.Itoa(len(body)),
			},
			Body:       body,
			RouteKind:  "registry_catalog",
			ResourceID: tid,
		}, true

	case registryRouteTags:
		if !validOCIRepoName(route.repo) {
			tx.MarkExploitProbe("registry_invalid_repo", normPath)
			return ociRegistryError(http.StatusBadRequest, "registry_tags", "NAME_INVALID", "invalid repository name", ""), true
		}
		safeRepo := canonicalizeRegistryRepo(w, route.repo)
		tx.MarkReconLure("/v2/" + safeRepo + "/tags/list")
		body, _ := json.Marshal(ociTagsResponse{
			Name: safeRepo,
			Tags: []string{"latest", "prod-v2.14.3", "canary-hotfix", "debug-symbols"},
		})
		body = append(body, '\n')
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Headers: map[string]string{
				"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
				"Content-Length":                  strconv.Itoa(len(body)),
			},
			Body:       body,
			RouteKind:  "registry_tags",
			ResourceID: safeRepo,
		}, true

	case registryRouteManifest:
		if !validOCIRepoName(route.repo) {
			tx.MarkExploitProbe("registry_invalid_repo", normPath)
			return ociRegistryError(http.StatusBadRequest, "registry_manifest", "NAME_INVALID", "invalid repository name", ""), true
		}
		if !validOCIRef(route.param) {
			tx.MarkExploitProbe("registry_invalid_manifest", normPath)
			return ociRegistryError(http.StatusBadRequest, "registry_manifest", "MANIFEST_INVALID", "invalid manifest reference", ""), true
		}
		safeRepo := canonicalizeRegistryRepo(w, route.repo)
		tx.MarkReconLure("/v2/" + safeRepo + "/manifests/latest")
		artifacts := buildRegistryArtifacts(tx, safeRepo)
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: ociManifestMediaType,
			Headers: map[string]string{
				"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
				"Docker-Content-Digest":           artifacts.manifestDigest,
				"ETag":                            `"` + artifacts.manifestDigest + `"`,
				"Content-Length":                  strconv.Itoa(len(artifacts.manifestBytes)),
			},
			Body:       artifacts.manifestBytes,
			RouteKind:  "registry_manifest",
			ResourceID: artifacts.manifestDigest,
		}, true

	case registryRouteBlob:
		if !validOCIRepoName(route.repo) {
			tx.MarkExploitProbe("registry_invalid_repo", normPath)
			return ociRegistryError(http.StatusBadRequest, "registry_blob", "NAME_INVALID", "invalid repository name", ""), true
		}
		if !validOCIDigest(route.param) {
			tx.MarkExploitProbe("registry_invalid_digest", normPath)
			return ociRegistryError(http.StatusNotFound, "registry_invalid_digest", "DIGEST_INVALID", "provided digest did not match uploaded content", ""), true
		}
		safeRepo := canonicalizeRegistryRepo(w, route.repo)
		artifacts := buildRegistryArtifacts(tx, safeRepo)
		if route.param == artifacts.configDigest {
			tx.MarkReconLure("/v2/" + safeRepo + "/blobs/" + artifacts.configDigest)
			return engine.ActionResult{
				Status:      http.StatusOK,
				ContentType: ociConfigMediaType,
				Headers: map[string]string{
					"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
					"Docker-Content-Digest":           artifacts.configDigest,
					"Content-Length":                  strconv.Itoa(len(artifacts.configBytes)),
				},
				Body:       artifacts.configBytes,
				RouteKind:  "registry_blob_config",
				ResourceID: artifacts.configDigest,
			}, true
		}
		tx.MarkReconLure("/v2/" + safeRepo + "/blobs/" + artifacts.layerDigest)
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "application/octet-stream",
			Headers: map[string]string{
				"Docker-Distribution-Api-Version": ociRegistryAPIVersion,
				"Docker-Content-Digest":           artifacts.layerDigest,
				"Content-Length":                  strconv.Itoa(len(artifacts.layerBytes)),
			},
			Body:       artifacts.layerBytes,
			RouteKind:  "registry_blob_layer",
			ResourceID: artifacts.layerDigest,
		}, true
	}

	return engine.ActionResult{}, false
}
