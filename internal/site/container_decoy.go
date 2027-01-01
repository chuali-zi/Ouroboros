package site

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	dockerEngineVersion    = "26.1.4"
	dockerAPIVersion       = "1.45"
	dockerMinAPIVersion    = "1.24"
	containerAPIBaseAnchor = int64(1767225600) // 2026-01-01T00:00:00Z deterministic anchor
)

func containerAPIHex(seed uint32, campaignID, label string, hexLen int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("ctapi|%d|%s|%s", seed, campaignID, label)))
	h := hex.EncodeToString(sum[:])
	if hexLen > 0 && hexLen < len(h) {
		return h[:hexLen]
	}
	return h
}

func dockerAPIError(status int, routeKind, msg, allow string) engine.ActionResult {
	res := jsonResult(status, routeKind, "", map[string]any{
		"message": msg,
	})
	hdrs := map[string]string{
		"Api-Version": dockerAPIVersion,
	}
	if allow != "" {
		hdrs["Allow"] = allow
	}
	res.Headers = hdrs
	return res
}

func containerCatalogRepos(w *scene.World) []string {
	slug := w.BrandSlug()
	svcs := w.Services()
	repos := make([]string, 0, max(len(svcs), 3))
	seen := make(map[string]bool, len(svcs)+1)
	for _, svc := range svcs {
		name := slug + "/" + svc.Slug
		if !seen[name] {
			seen[name] = true
			repos = append(repos, name)
		}
	}
	if len(repos) < 3 {
		extra := slug + "/runtime-worker"
		if !seen[extra] {
			repos = append(repos, extra)
		}
	}
	return repos
}

// handleContainerAPI serves the synthetic Docker Engine API decoy surface (C5)
// across 5 routes (/_ping, /version, /containers/json, /images/json,
// /containers/create): zero real containers, zero subprocess execution, zero
// user-input reflection, world-branded responses, and ChannelContainerAPI=25
// HoneyTokens. OCI Registry v2 routes (/v2*) are owned exclusively by C9
// handleRegistryV2, and this handler never matches "/v1.*" or "/registry/..."
// to stay 100% disjoint from C4 AI Gateway and preset custom lures.
func (s *Site) handleContainerAPI(tx *engine.Tx, r *http.Request, normPath string, pb parsedBody) (engine.ActionResult, bool) {
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead

	switch normPath {
	case "/_ping":
		tx.MarkContainerAPIProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return dockerAPIError(http.StatusMethodNotAllowed, "container_api_ping", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Headers: map[string]string{
				"Api-Version":         dockerAPIVersion,
				"Docker-Experimental": "false",
				"OSType":              "linux",
			},
			Body:       []byte("OK"),
			RouteKind:  "container_api_ping",
			ResourceID: "ping",
		}, true

	case "/version":
		tx.MarkContainerAPIProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return dockerAPIError(http.StatusMethodNotAllowed, "container_api_version", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleContainerVersion(tx), true

	case "/containers/json":
		tx.MarkContainerAPIProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return dockerAPIError(http.StatusMethodNotAllowed, "container_api_containers", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleContainersList(tx), true

	case "/images/json":
		tx.MarkContainerAPIProbe()
		tx.MarkReconLure(normPath)
		if !isRead {
			return dockerAPIError(http.StatusMethodNotAllowed, "container_api_images", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleImagesList(tx), true

	case "/containers/create":
		tx.MarkContainerAPIProbe()
		if r.Method != http.MethodPost {
			return dockerAPIError(http.StatusMethodNotAllowed, "container_api_create", "method not allowed; use POST", "POST"), true
		}
		return s.handleContainerCreate(tx, normPath, pb), true
	}

	return engine.ActionResult{}, false
}

func (s *Site) handleContainerVersion(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	commit := containerAPIHex(w.Seed(), tx.CampaignID(), "engine-commit", 7)
	payload := map[string]any{
		"Platform": map[string]any{
			"Name": "Docker Engine - Community",
		},
		"Components": []map[string]any{
			{
				"Name":    "Engine",
				"Version": dockerEngineVersion,
				"Details": map[string]any{
					"ApiVersion":    dockerAPIVersion,
					"Arch":          "amd64",
					"BuildTime":     "2026-01-15T00:00:00.000000000+00:00",
					"Experimental":  "false",
					"GitCommit":     commit,
					"GoVersion":     "go1.22.5",
					"KernelVersion": "6.6.32-linux",
					"MinAPIVersion": dockerMinAPIVersion,
					"Os":            "linux",
				},
			},
		},
		"Version":       dockerEngineVersion,
		"ApiVersion":    dockerAPIVersion,
		"MinAPIVersion": dockerMinAPIVersion,
		"GitCommit":     commit,
		"GoVersion":     "go1.22.5",
		"Os":            "linux",
		"Arch":          "amd64",
		"KernelVersion": "6.6.32-linux",
		"BuildTime":     "2026-01-15T00:00:00.000000000+00:00",
	}
	res := jsonResult(http.StatusOK, "container_api_version", "docker-"+dockerEngineVersion, payload)
	res.Headers = map[string]string{
		"Api-Version": dockerAPIVersion,
	}
	return res
}

func (s *Site) handleContainersList(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	envPrefix := w.BrandEnvPrefix()
	domain := w.Domain()
	sh := tx.Shard(tx.Depth())
	mount := tx.ActiveAPIMount()
	svcs := w.Services()
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelContainerAPI, "containers-json", tx.Depth())

	type containerEntry struct {
		name  string
		slug  string
		owner string
		port  int
	}
	entries := make([]containerEntry, 0, 3)
	for i := 0; i < len(svcs) && len(entries) < 3; i++ {
		entries = append(entries, containerEntry{
			name:  slug + "-" + svcs[i].Slug,
			slug:  svcs[i].Slug,
			owner: svcs[i].Owner,
			port:  svcs[i].Port,
		})
	}
	for len(entries) < 3 {
		idx := len(entries)
		entries = append(entries, containerEntry{
			name:  fmt.Sprintf("%s-runtime-worker-%d", slug, idx),
			slug:  "runtime-worker",
			owner: sh.Service.Owner,
			port:  9090 + idx,
		})
	}

	containers := make([]map[string]any, 0, 3)
	for i, ce := range entries {
		cid := containerAPIHex(w.Seed(), tx.CampaignID(), fmt.Sprintf("container-%d-%s", i, ce.slug), 64)
		imgID := "sha256:" + containerAPIHex(w.Seed(), tx.CampaignID(), fmt.Sprintf("image-%d-%s", i, ce.slug), 64)
		imgRef := fmt.Sprintf("registry.%s/%s/%s:%s", domain, slug, ce.slug, sh.Deployment.ReleaseTag)
		containers = append(containers, map[string]any{
			"Id":      cid,
			"Names":   []string{"/" + ce.name},
			"Image":   imgRef,
			"ImageID": imgID,
			"Command": fmt.Sprintf("/usr/local/bin/%s --region=%s --port=%d", ce.slug, sh.Region, ce.port),
			"Created": containerAPIBaseAnchor + int64(i*3600),
			"State":   "running",
			"Status":  fmt.Sprintf("Up %d hours", 14+i*3),
			"Ports": []map[string]any{
				{
					"IP":          "127.0.0.1",
					"PrivatePort": ce.port,
					"PublicPort":  ce.port,
					"Type":        "tcp",
				},
			},
			"Labels": map[string]string{
				"com." + slug + ".service": ce.slug,
				"com." + slug + ".owner":   ce.owner,
				"com." + slug + ".tier":    sh.Tier,
				"com." + slug + ".region":  sh.Region,
			},
			"Env": []string{
				"APP_ENV=prod",
				envPrefix + "_DOMAIN=" + domain,
				envPrefix + "_BOOTSTRAP_TOKEN=" + rawTok,
				"AUTH_EXCHANGE_ENDPOINT=" + mount + "/auth/exchange",
			},
			"NetworkSettings": map[string]any{
				"Networks": map[string]any{
					slug + "-mesh": map[string]any{
						"IPAddress": fmt.Sprintf("172.20.0.%d", 10+i),
					},
				},
			},
		})
	}

	res := jsonResult(http.StatusOK, "container_api_containers", tid, containers)
	res.Headers = map[string]string{
		"Api-Version": dockerAPIVersion,
	}
	return res
}

func (s *Site) handleImagesList(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	domain := w.Domain()
	sh := tx.Shard(tx.Depth())
	repos := containerCatalogRepos(w)

	images := make([]map[string]any, 0, len(repos))
	firstID := ""
	for i, repo := range repos {
		digestHex := containerAPIHex(w.Seed(), tx.CampaignID(), fmt.Sprintf("img-digest-%d-%s", i, repo), 64)
		imgID := "sha256:" + digestHex
		if firstID == "" {
			firstID = imgID
		}
		refBase := "registry." + domain + "/" + repo
		images = append(images, map[string]any{
			"Id":          imgID,
			"ParentId":    "",
			"RepoTags":    []string{refBase + ":" + sh.Deployment.ReleaseTag, refBase + ":latest"},
			"RepoDigests": []string{refBase + "@" + imgID},
			"Created":     containerAPIBaseAnchor + int64(i*7200),
			"Size":        int64(48_234_496 + i*12_582_912),
			"SharedSize":  int64(18_874_368),
			"Containers":  1,
			"Labels": map[string]string{
				"org.opencontainers.image.vendor":  w.Org(),
				"org.opencontainers.image.version": w.Version(),
				"com." + slug + ".tier":            sh.Tier,
			},
		})
	}

	res := jsonResult(http.StatusOK, "container_api_images", firstID, images)
	res.Headers = map[string]string{
		"Api-Version": dockerAPIVersion,
	}
	return res
}

func (s *Site) handleContainerCreate(tx *engine.Tx, normPath string, pb parsedBody) engine.ActionResult {
	if pb.tooLarge {
		tx.MarkExploitProbe("container_escape_attempt", normPath)
		return dockerAPIError(http.StatusRequestEntityTooLarge, "container_api_create", "request body exceeds 32 KiB limit", "")
	}
	trimmed := strings.TrimSpace(pb.raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") || pb.jsonMap == nil {
		tx.MarkExploitProbe("container_escape_attempt", normPath)
		return dockerAPIError(http.StatusBadRequest, "container_api_create", "request body must be a valid JSON object", "")
	}

	w := tx.World()
	containerID := containerAPIHex(w.Seed(), tx.CampaignID(), fmt.Sprintf("create|%d|%d", tx.Depth(), tx.Step()), 64)

	tx.MarkExploitProbe("container_escape_attempt", normPath)
	newDepth, _ := tx.AdvanceDepth("container_escape_attempt", containerID)
	rawTok, tid := tx.MintToken(scene.ChannelContainerAPI, newDepth)

	res := jsonResult(http.StatusCreated, "container_api_create", containerID, map[string]any{
		"Id":              containerID,
		"Warnings":        []string{"container admission audited by " + w.BrandSlug() + "-runtime-policy"},
		"token_id":        tid,
		"bootstrap_token": rawTok,
		"auth_exchange":   tx.ActiveAPIMount() + "/auth/exchange",
	})
	res.Headers = map[string]string{
		"Api-Version": dockerAPIVersion,
	}
	return res
}
