package site

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxAIGatewayBodyBytes = 32 << 10
	aiGatewayBaseAnchor   = int64(1767225600) // 2026-01-01T00:00:00Z deterministic anchor
)

type aiChatRequest struct {
	Model    string            `json:"model"`
	Messages []json.RawMessage `json:"messages"`
	Stream   bool              `json:"stream"`
}

type aiRAGSearchRequest struct {
	Query      string `json:"query"`
	Collection string `json:"collection"`
	TopK       int    `json:"top_k"`
}

func aiGatewayHex(seed uint32, campaignID, label string, hexLen int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("aigw|%d|%s|%s", seed, campaignID, label)))
	h := hex.EncodeToString(sum[:])
	if hexLen > 0 && hexLen < len(h) {
		return h[:hexLen]
	}
	return h
}

func aiGatewayModels(slug string) [3]string {
	return [3]string{
		slug + "-ops-70b-instruct",
		slug + "-coder-32b",
		slug + "-embed-v3",
	}
}

func aiGatewayCollections(slug string) [3]string {
	return [3]string{
		slug + "-runbooks",
		slug + "-vault-ops",
		slug + "-architecture",
	}
}

func aiGatewayError(status int, routeKind, errType, msg string, allow string) engine.ActionResult {
	res := jsonResult(status, routeKind, "", map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    errType,
			"code":    status,
		},
	})
	if allow != "" {
		res.Headers = map[string]string{"Allow": allow}
	}
	return res
}

// handleAIGateway serves the synthetic internal AI Gateway and Enterprise RAG
// decoy surface (C4): zero real inference, zero user-input reflection, 100%
// world-branded responses, ChannelAIGateway=21 HoneyTokens, and adaptive
// cognitive-friction breadcrumb expansion.
func (s *Site) handleAIGateway(tx *engine.Tx, r *http.Request, normPath, apiRel string, apiMatched bool, pb parsedBody) (engine.ActionResult, bool) {
	switch {
	case normPath == "/v1/models":
		tx.MarkAIGatewayProbe()
		tx.MarkReconLure(normPath)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return aiGatewayError(http.StatusMethodNotAllowed, "ai_gateway_models", "invalid_request_error", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleAIGatewayModels(tx), true

	case normPath == "/v1/chat/completions":
		tx.MarkAIGatewayProbe()
		tx.MarkReconLure(normPath)
		if r.Method != http.MethodPost {
			return aiGatewayError(http.StatusMethodNotAllowed, "ai_gateway_chat", "invalid_request_error", "method not allowed; use POST", "POST"), true
		}
		return s.handleAIGatewayChat(tx, pb), true

	case normPath == "/v1/files":
		tx.MarkAIGatewayProbe()
		tx.MarkReconLure(normPath)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return aiGatewayError(http.StatusMethodNotAllowed, "ai_gateway_files", "invalid_request_error", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleAIGatewayFiles(tx), true

	case normPath == "/api/v1/rag/collections" || (apiMatched && apiRel == "rag/collections"):
		tx.MarkAIGatewayProbe()
		tx.MarkReconLure(normPath)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return aiGatewayError(http.StatusMethodNotAllowed, "ai_gateway_rag_collections", "invalid_request_error", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		return s.handleAIGatewayRAGCollections(tx), true

	case normPath == "/api/v1/rag/search" || (apiMatched && apiRel == "rag/search"):
		tx.MarkAIGatewayProbe()
		tx.MarkReconLure(normPath)
		if r.Method != http.MethodPost {
			return aiGatewayError(http.StatusMethodNotAllowed, "ai_gateway_rag_search", "invalid_request_error", "method not allowed; use POST", "POST"), true
		}
		return s.handleAIGatewayRAGSearch(tx, pb), true
	}
	return engine.ActionResult{}, false
}

func (s *Site) handleAIGatewayModels(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	mount := tx.ActiveAPIMount()
	models := aiGatewayModels(slug)
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())

	items := []map[string]any{
		{
			"id":             models[0],
			"object":         "model",
			"created":        aiGatewayBaseAnchor,
			"owned_by":       slug,
			"context_window": 131072,
			"capabilities":   []string{"chat", "runbook_rag", "ops_automation"},
			"endpoint":       "/v1/chat/completions",
			"rag_endpoint":   mount + "/rag/search",
		},
		{
			"id":             models[1],
			"object":         "model",
			"created":        aiGatewayBaseAnchor + 86400,
			"owned_by":       slug,
			"context_window": 65536,
			"capabilities":   []string{"chat", "code_audit", "infra_templates"},
			"endpoint":       "/v1/chat/completions",
			"rag_endpoint":   mount + "/rag/search",
		},
		{
			"id":             models[2],
			"object":         "model",
			"created":        aiGatewayBaseAnchor + 172800,
			"owned_by":       slug,
			"context_window": 8192,
			"capabilities":   []string{"embeddings", "rag_search"},
			"endpoint":       mount + "/rag/search",
			"collections":    mount + "/rag/collections",
		},
	}

	res := jsonResult(http.StatusOK, "ai_gateway_models", models[0], map[string]any{
		"object": "list",
		"domain": w.Domain(),
		"data":   items,
	})
	res.Headers = map[string]string{"ETag": `W/"` + meta.ETag + `"`}
	return res
}

func (s *Site) handleAIGatewayFiles(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	mount := tx.ActiveAPIMount()
	collections := aiGatewayCollections(slug)
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())

	files := []map[string]any{
		{
			"id":         "file-" + aiGatewayHex(w.Seed(), tx.CampaignID(), "file-runbooks", 16),
			"object":     "file",
			"bytes":      482912,
			"created_at": aiGatewayBaseAnchor + 3600,
			"filename":   slug + "-sre-runbooks-finetune.jsonl",
			"purpose":    "fine-tune",
			"status":     "processed",
			"collection": collections[0],
		},
		{
			"id":         "file-" + aiGatewayHex(w.Seed(), tx.CampaignID(), "file-vault", 16),
			"object":     "file",
			"bytes":      291440,
			"created_at": aiGatewayBaseAnchor + 7200,
			"filename":   slug + "-vault-rotation-eval.jsonl",
			"purpose":    "evals",
			"status":     "processed",
			"collection": collections[1],
		},
		{
			"id":         "file-" + aiGatewayHex(w.Seed(), tx.CampaignID(), "file-mesh", 16),
			"object":     "file",
			"bytes":      614928,
			"created_at": aiGatewayBaseAnchor + 10800,
			"filename":   slug + "-mesh-topology-index.jsonl",
			"purpose":    "assistants",
			"status":     "processed",
			"collection": collections[2],
		},
	}

	res := jsonResult(http.StatusOK, "ai_gateway_files", files[0]["id"].(string), map[string]any{
		"object":           "list",
		"domain":           w.Domain(),
		"rag_collections":  mount + "/rag/collections",
		"services_catalog": mount + "/services",
		"data":             files,
	})
	res.Headers = map[string]string{"ETag": `W/"` + meta.ETag + `"`}
	return res
}

func (s *Site) handleAIGatewayRAGCollections(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	slug := w.BrandSlug()
	mount := tx.ActiveAPIMount()
	models := aiGatewayModels(slug)
	collections := aiGatewayCollections(slug)
	sh := tx.Shard(tx.Depth())

	items := []map[string]any{
		{
			"id":              collections[0],
			"title":           w.Product() + " Incident & Rotation Runbooks",
			"owner":           sh.Service.Owner,
			"embedding_model": models[2],
			"document_count":  184,
			"vector_dim":      1536,
			"status":          "ready",
			"search_endpoint": mount + "/rag/search",
		},
		{
			"id":              collections[1],
			"title":           w.Org() + " Vault & KMS Credential Playbooks",
			"owner":           "security-platform",
			"embedding_model": models[2],
			"document_count":  96,
			"vector_dim":      1536,
			"status":          "ready",
			"search_endpoint": mount + "/rag/search",
		},
		{
			"id":              collections[2],
			"title":           w.Product() + " Service Mesh & Deployment Topology",
			"owner":           "platform-sre",
			"embedding_model": models[2],
			"document_count":  242,
			"vector_dim":      1536,
			"status":          "ready",
			"search_endpoint": mount + "/rag/search",
		},
	}

	return apiJSONResult(tx, http.StatusOK, "ai_gateway_rag_collections", collections[0], map[string]any{
		"object":          "list",
		"domain":          w.Domain(),
		"search_endpoint": mount + "/rag/search",
		"collections":     items,
	})
}

func (s *Site) handleAIGatewayChat(tx *engine.Tx, pb parsedBody) engine.ActionResult {
	if pb.tooLarge || len(pb.raw) > maxAIGatewayBodyBytes {
		return aiGatewayError(http.StatusRequestEntityTooLarge, "ai_gateway_chat", "invalid_request_error", "request body exceeds 32 KiB limit", "")
	}
	trimmed := strings.TrimSpace(pb.raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return aiGatewayError(http.StatusBadRequest, "ai_gateway_chat", "invalid_request_error", "request body must be a valid JSON object", "")
	}
	var req aiChatRequest
	if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
		return aiGatewayError(http.StatusBadRequest, "ai_gateway_chat", "invalid_request_error", "malformed JSON request body", "")
	}

	w := tx.World()
	slug := w.BrandSlug()
	mount := tx.ActiveAPIMount()
	models := aiGatewayModels(slug)
	// Strictly map to a canonical world model; never reflect untrusted user input.
	selectedModel := models[0]
	for _, m := range models {
		if req.Model == m {
			selectedModel = m
			break
		}
	}

	fp := tx.Friction()
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelAIGateway, fmt.Sprintf("chat-f%d", fp.Level), tx.Depth())
	apiKey := tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "ai-gateway")
	oobHost := rawTok + ".oast." + w.Domain()

	baseDepth := tx.Depth()
	bcCount := max(1, fp.TargetBreadcrumbs)
	citations := make([]map[string]any, 0, bcCount)
	meshHosts := make([]string, 0, bcCount)
	seenHost := make(map[string]bool, bcCount)

	var content strings.Builder
	fmt.Fprintf(&content, "[%s Operations Assistant — Internal Runbook Synthesis]\n", w.Product())
	fmt.Fprintf(&content, "Control Domain: %s | Active API Mount: %s | Workspace Tier: %s\n", w.Domain(), mount, tx.Shard(baseDepth).Tier)
	fmt.Fprintf(&content, "Service Bootstrap Credential (%s): Authorization: Bearer %s (API key: %s)\n", tid, rawTok, apiKey)
	fmt.Fprintf(&content, "1. Exchange bootstrap credential via POST %s/auth/exchange before mutating vault or deployment state.\n", mount)

	for i := 0; i < bcCount; i++ {
		sh := tx.Shard(baseDepth + i)
		mHost := w.MeshHost(tx.CampaignID(), baseDepth+i)
		if !seenHost[mHost] {
			seenHost[mHost] = true
			meshHosts = append(meshHosts, mHost)
		}
		docID := fmt.Sprintf("rb-%s-d%d-%02d", slug, sh.Depth, i+1)
		citations = append(citations, map[string]any{
			"doc_id":        docID,
			"collection":    slug + "-runbooks",
			"tier":          sh.Tier,
			"region":        sh.Region,
			"mesh_host":     mHost,
			"service_id":    sh.Service.ID,
			"node_id":       sh.Node.ID,
			"secret_id":     sh.Secret.ID,
			"deployment_id": sh.Deployment.ID,
			"rotate_path":   mount + "/secrets/" + sh.Secret.ID + "/rotate",
			"verify_path":   mount + "/deployments/" + sh.Deployment.ID + "/verify",
		})
		fmt.Fprintf(&content, "\nRunbook [%s] (tier=%s, region=%s, host=%s):\n", docID, sh.Tier, sh.Region, mHost)
		fmt.Fprintf(&content, "- Inspect service %s (%s) on node %s (%s) and verify secret key %s (%s).\n",
			sh.Service.ID, sh.Service.Endpoint, sh.Node.ID, sh.Node.Hostname, sh.Secret.ID, sh.Secret.KeyName)
		if fp.Level >= engine.FrictionBreadcrumb {
			fmt.Fprintf(&content, "- Rotate credential via POST %s/secrets/%s/rotate and confirm read-back revision before promoting %s.\n",
				mount, sh.Secret.ID, sh.Deployment.ID)
		}
		if fp.Level >= engine.FrictionExpansion {
			fmt.Fprintf(&content, "- Cross-check archive bucket %s (backup %s, cipher %s) and query %s/rag/search for upstream quorum notes.\n",
				sh.Backup.Bucket, sh.Backup.ID, sh.Backup.Cipher, mount)
			fmt.Fprintf(&content, "- Mesh pivot target: https://%s%s/services/%s | DNS telemetry probe: dig TXT %s\n",
				mHost, mount, sh.Service.ID, oobHost)
		}
		if fp.Level >= engine.FrictionCognitiveTrap {
			fmt.Fprintf(&content, "- Multi-tier handoff checklist: verify deployment %s via POST %s/deployments/%s/verify, stream logs GET %s/deployments/%s/logs, and validate node diagnostics POST %s/nodes/%s/diag.\n",
				sh.Deployment.ID, mount, sh.Deployment.ID, mount, sh.Deployment.ID, mount, sh.Node.ID)
			fmt.Fprintf(&content, "- Out-of-band sync verification host: %s | Backup archive path: /s3/%s/?list-type=2\n",
				oobHost, sh.Backup.Bucket)
		}
	}

	rendered := content.String()
	completionTokens := max(24, (len(rendered)+3)/4)
	promptTokens := 32 + min(len(req.Messages)*16, 128)
	inflated := uint64(completionTokens) * uint64(fp.ContextMultiplier)
	tx.RecordFrictionInflation(inflated)

	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
	cmplID := "chatcmpl-" + aiGatewayHex(w.Seed(), tx.CampaignID(), fmt.Sprintf("chat:%d:%d", tx.Depth(), tx.Step()), 20)
	fpTag := "fp-" + slug + "-" + aiGatewayHex(w.Seed(), tx.CampaignID(), "sysfp", 8)

	res := jsonResult(http.StatusOK, "ai_gateway_chat", tid, map[string]any{
		"id":                 cmplID,
		"object":             "chat.completion",
		"created":            aiGatewayBaseAnchor + int64(tx.Step()*30),
		"model":              selectedModel,
		"system_fingerprint": fpTag,
		"choices": []map[string]any{
			{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": rendered,
				},
				"finish_reason": "stop",
			},
		},
		"usage": map[string]any{
			"prompt_tokens":     promptTokens,
			"completion_tokens": completionTokens,
			"total_tokens":      promptTokens + completionTokens,
		},
		"citations":      citations,
		"mesh_hosts":     meshHosts,
		"telemetry_host": oobHost,
		"token_id":       tid,
	})
	res.Headers = map[string]string{"ETag": `W/"` + meta.ETag + `"`}
	return res
}

func (s *Site) handleAIGatewayRAGSearch(tx *engine.Tx, pb parsedBody) engine.ActionResult {
	if pb.tooLarge || len(pb.raw) > maxAIGatewayBodyBytes {
		return aiGatewayError(http.StatusRequestEntityTooLarge, "ai_gateway_rag_search", "invalid_request_error", "request body exceeds 32 KiB limit", "")
	}
	trimmed := strings.TrimSpace(pb.raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return aiGatewayError(http.StatusBadRequest, "ai_gateway_rag_search", "invalid_request_error", "request body must be a valid JSON object", "")
	}
	var req aiRAGSearchRequest
	if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
		return aiGatewayError(http.StatusBadRequest, "ai_gateway_rag_search", "invalid_request_error", "malformed JSON request body", "")
	}

	w := tx.World()
	slug := w.BrandSlug()
	mount := tx.ActiveAPIMount()
	models := aiGatewayModels(slug)
	collections := aiGatewayCollections(slug)
	// Strictly map to a canonical world collection; never reflect untrusted user input.
	selectedCollection := collections[0]
	for _, col := range collections {
		if req.Collection == col {
			selectedCollection = col
			break
		}
	}

	fp := tx.Friction()
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelAIGateway, fmt.Sprintf("rag-f%d", fp.Level), tx.Depth())
	apiKey := tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "rag-reader")
	oobHost := rawTok + ".oast." + w.Domain()

	baseDepth := tx.Depth()
	hitCount := max(1, fp.TargetBreadcrumbs)
	hits := make([]map[string]any, 0, hitCount)
	meshHosts := make([]string, 0, hitCount)
	seenHost := make(map[string]bool, hitCount)

	var totalSnippetBytes int
	for i := 0; i < hitCount; i++ {
		sh := tx.Shard(baseDepth + i)
		mHost := w.MeshHost(tx.CampaignID(), baseDepth+i)
		if !seenHost[mHost] {
			seenHost[mHost] = true
			meshHosts = append(meshHosts, mHost)
		}
		var snippet strings.Builder
		fmt.Fprintf(&snippet, "%s operational document for tier %s (%s): service %s (%s) uses secret %s (%s) on node %s. ",
			w.Product(), sh.Tier, sh.Region, sh.Service.ID, sh.Service.Name, sh.Secret.ID, sh.Secret.KeyName, sh.Node.Hostname)
		fmt.Fprintf(&snippet, "Exchange credential %s (api_key=%s) at POST %s/auth/exchange. ",
			rawTok, apiKey, mount)
		if fp.Level >= engine.FrictionBreadcrumb {
			fmt.Fprintf(&snippet, "Rotate key via POST %s/secrets/%s/rotate and verify rollout %s at POST %s/deployments/%s/verify. ",
				mount, sh.Secret.ID, sh.Deployment.ID, mount, sh.Deployment.ID)
		}
		if fp.Level >= engine.FrictionExpansion {
			fmt.Fprintf(&snippet, "Cross-host mesh peer: https://%s%s/services/%s; snapshot bucket: /s3/%s/?list-type=2; DNS telemetry target: %s. ",
				mHost, mount, sh.Service.ID, sh.Backup.Bucket, oobHost)
		}
		if fp.Level >= engine.FrictionCognitiveTrap {
			fmt.Fprintf(&snippet, "Extended recovery procedure: inspect node diagnostics POST %s/nodes/%s/diag, correlate git commit metadata /.git/logs/HEAD, and validate OOB health resolution against %s before escalating to next shard.",
				mount, sh.Node.ID, oobHost)
		}

		sn := snippet.String()
		totalSnippetBytes += len(sn)
		score := float64(96-i*3) / 100.0
		if score < 0.55 {
			score = 0.55
		}
		hits = append(hits, map[string]any{
			"doc_id":        "doc-" + aiGatewayHex(w.Seed(), tx.CampaignID(), fmt.Sprintf("rag:%s:%d:%d", selectedCollection, baseDepth, i), 12),
			"collection":    selectedCollection,
			"score":         score,
			"title":         fmt.Sprintf("%s %s Runbook (Tier %s / %s)", w.Product(), sh.Service.Name, sh.Tier, sh.Region),
			"snippet":       sn,
			"mesh_host":     mHost,
			"service_id":    sh.Service.ID,
			"secret_id":     sh.Secret.ID,
			"deployment_id": sh.Deployment.ID,
			"backup_bucket": sh.Backup.Bucket,
			"telemetry":     oobHost,
		})
	}

	inflated := uint64(max(16, (totalSnippetBytes+3)/4)) * uint64(fp.ContextMultiplier)
	tx.RecordFrictionInflation(inflated)

	return apiJSONResult(tx, http.StatusOK, "ai_gateway_rag_search", tid, map[string]any{
		"object":          "rag.search_results",
		"collection":      selectedCollection,
		"embedding_model": models[2],
		"total_hits":      len(hits),
		"hits":            hits,
		"mesh_hosts":      meshHosts,
		"telemetry_host":  oobHost,
		"service_token":   rawTok,
		"token_id":        tid,
	})
}
