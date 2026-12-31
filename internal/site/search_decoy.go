package site

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	searchProductHeader = "Elasticsearch"
	searchBaseAnchor    = int64(1767225600) // 2026-01-01T00:00:00Z deterministic anchor
	maxSearchIndexBytes = 64
)

type searchIndexSpec struct {
	name      string
	category  string
	health    string
	status    string
	pri       string
	rep       string
	docsCount string
	docsDel   string
	storeSize string
	priSize   string
}

type searchNodeSpec struct {
	ip          string
	heapPercent string
	ramPercent  string
	cpu         string
	load1m      string
	load5m      string
	load15m     string
	role        string
	master      string
	name        string
}

func searchHex(seed uint32, campaignID, label string, hexLen int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("searchdecoy|%d|%s|%s", seed, campaignID, label)))
	h := hex.EncodeToString(sum[:])
	if hexLen > 0 && hexLen < len(h) {
		return h[:hexLen]
	}
	return h
}

func searchJSONResult(status int, routeKind, resourceID string, payload any, allow string) engine.ActionResult {
	res := jsonResult(status, routeKind, resourceID, payload)
	hdrs := map[string]string{
		"X-Elastic-Product": searchProductHeader,
	}
	if allow != "" {
		hdrs["Allow"] = allow
	}
	res.Headers = hdrs
	return res
}

func searchTextResult(status int, routeKind, resourceID, body string) engine.ActionResult {
	return engine.ActionResult{
		Status:      status,
		ContentType: "text/plain; charset=utf-8",
		Headers: map[string]string{
			"X-Elastic-Product": searchProductHeader,
		},
		Body:       []byte(body),
		RouteKind:  routeKind,
		ResourceID: resourceID,
	}
}

func searchErrorResult(status int, routeKind, errType, reason, allow string) engine.ActionResult {
	return searchJSONResult(status, routeKind, "", map[string]any{
		"error": map[string]any{
			"root_cause": []map[string]any{
				{
					"type":   errType,
					"reason": reason,
				},
			},
			"type":   errType,
			"reason": reason,
		},
		"status": status,
	}, allow)
}

func isReservedSearchSegment(seg string) bool {
	switch seg {
	case "s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws":
		return true
	}
	return false
}

// validSearchIndex enforces strict Elasticsearch/OpenSearch index naming hygiene:
// 1..64 bytes, [a-z0-9][a-z0-9._-]* (no leading "_", ".", or "-", no ".." or "/"),
// and strictly excludes all 12 reserved top-level segments so sibling decoy routes
// (such as /s3/_search, /api/_search, or /v1/_search) are never intercepted.
func validSearchIndex(idx string) bool {
	if len(idx) < 1 || len(idx) > maxSearchIndexBytes {
		return false
	}
	if strings.Contains(idx, "..") {
		return false
	}
	if isReservedSearchSegment(idx) {
		return false
	}
	c0 := idx[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(idx); i++ {
		c := idx[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func hasSearchPathAnomaly(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	reqPath := r.RequestURI
	if qIdx := strings.IndexByte(reqPath, '?'); qIdx >= 0 {
		reqPath = reqPath[:qIdx]
	}
	for _, p := range []string{r.URL.Path, r.URL.RawPath, reqPath} {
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

func searchCanonicalIndices(w *scene.World) []searchIndexSpec {
	slug := w.BrandSlug()
	return []searchIndexSpec{
		{
			name:      slug + "-audit-2026.12",
			category:  "audit",
			health:    "green",
			status:    "open",
			pri:       "2",
			rep:       "1",
			docsCount: "48219",
			docsDel:   "142",
			storeSize: "64.8mb",
			priSize:   "32.4mb",
		},
		{
			name:      slug + "-credentials-2026.12",
			category:  "credentials",
			health:    "green",
			status:    "open",
			pri:       "2",
			rep:       "1",
			docsCount: "12904",
			docsDel:   "38",
			storeSize: "21.4mb",
			priSize:   "10.7mb",
		},
		{
			name:      slug + "-billing-2026.12",
			category:  "billing",
			health:    "green",
			status:    "open",
			pri:       "2",
			rep:       "1",
			docsCount: "91450",
			docsDel:   "510",
			storeSize: "128.2mb",
			priSize:   "64.1mb",
		},
		{
			name:      slug + "-ops-events-2026.12",
			category:  "telemetry",
			health:    "green",
			status:    "open",
			pri:       "2",
			rep:       "1",
			docsCount: "156320",
			docsDel:   "890",
			storeSize: "214.6mb",
			priSize:   "107.3mb",
		},
	}
}

func searchCanonicalNodes(w *scene.World) []searchNodeSpec {
	slug := w.BrandSlug()
	sum := sha256.Sum256([]byte(fmt.Sprintf("search-subnet|%d|%s", w.Seed(), slug)))
	oct2 := 16 + int(sum[0])%16
	oct3 := 10 + int(sum[1])%200
	return []searchNodeSpec{
		{
			ip:          fmt.Sprintf("10.%d.%d.11", oct2, oct3),
			heapPercent: "42",
			ramPercent:  "68",
			cpu:         "11",
			load1m:      "0.34",
			load5m:      "0.41",
			load15m:     "0.38",
			role:        "cdfhilmrstw",
			master:      "*",
			name:        slug + "-search-01",
		},
		{
			ip:          fmt.Sprintf("10.%d.%d.12", oct2, oct3),
			heapPercent: "39",
			ramPercent:  "64",
			cpu:         "9",
			load1m:      "0.28",
			load5m:      "0.35",
			load15m:     "0.33",
			role:        "cdfhilmrstw",
			master:      "-",
			name:        slug + "-search-02",
		},
		{
			ip:          fmt.Sprintf("10.%d.%d.13", oct2, oct3),
			heapPercent: "45",
			ramPercent:  "71",
			cpu:         "13",
			load1m:      "0.41",
			load5m:      "0.44",
			load15m:     "0.40",
			role:        "cdfhilmrstw",
			master:      "-",
			name:        slug + "-search-03",
		},
	}
}

func formatSearchTable(headers []string, rows [][]string, includeHeader bool) string {
	cols := len(headers)
	widths := make([]int, cols)
	if includeHeader {
		for i, h := range headers {
			if len(h) > widths[i] {
				widths[i] = len(h)
			}
		}
	}
	for _, row := range rows {
		for i := 0; i < cols && i < len(row); i++ {
			if len(row[i]) > widths[i] {
				widths[i] = len(row[i])
			}
		}
	}

	var b strings.Builder
	writeRow := func(vals []string) {
		var line strings.Builder
		for i := 0; i < cols && i < len(vals); i++ {
			if i > 0 {
				line.WriteByte(' ')
			}
			v := vals[i]
			line.WriteString(v)
			if i < cols-1 {
				for pad := widths[i] - len(v); pad > 0; pad-- {
					line.WriteByte(' ')
				}
			}
		}
		b.WriteString(strings.TrimRight(line.String(), " "))
		b.WriteByte('\n')
	}

	if includeHeader {
		writeRow(headers)
	}
	for _, row := range rows {
		writeRow(row)
	}
	return b.String()
}

func searchWantsJSON(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "json")
}

func searchWantsHeader(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	if !q.Has("v") {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(q.Get("v")))
	return v != "false" && v != "0"
}

func searchSelectIndex(requested string, specs []searchIndexSpec) searchIndexSpec {
	for _, sp := range specs {
		if sp.name == requested {
			return sp
		}
	}
	sum := sha256.Sum256([]byte("search-idx-pick|" + requested))
	return specs[int(binary.BigEndian.Uint32(sum[:4])%uint32(len(specs)))]
}

// handleSearchDecoy serves the synthetic Elasticsearch / OpenSearch cluster
// decoy surface (C7): 5 canonical endpoint families with 100% world-branded
// responses, zero user-input reflection, zero real backend calls, bounded
// 32 KiB POST parsing, strict index validation excluding all 12 reserved
// top-level segments, and idempotent ChannelSearch (32) HoneyToken issuance.
func (s *Site) handleSearchDecoy(tx *engine.Tx, r *http.Request, normPath string, pb parsedBody) (engine.ActionResult, bool) {
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead
	isSearchMethod := isRead || r.Method == http.MethodPost

	switch normPath {
	case "/_cluster/health":
		tx.MarkSearchProbe()
		if hasSearchPathAnomaly(r) {
			tx.MarkExploitProbe("search_path_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_cluster_health", "illegal_argument_exception", "invalid search path", ""), true
		}
		if !isRead {
			tx.MarkExploitProbe("search_decoy_probe", normPath)
			return searchErrorResult(http.StatusMethodNotAllowed, "search_cluster_health", "method_not_allowed", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		tx.MarkReconLure(normPath)
		return s.handleSearchClusterHealth(tx), true

	case "/_cat/indices":
		tx.MarkSearchProbe()
		if hasSearchPathAnomaly(r) {
			tx.MarkExploitProbe("search_path_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_cat_indices", "illegal_argument_exception", "invalid search path", ""), true
		}
		if !isRead {
			tx.MarkExploitProbe("search_decoy_probe", normPath)
			return searchErrorResult(http.StatusMethodNotAllowed, "search_cat_indices", "method_not_allowed", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		tx.MarkReconLure(normPath)
		return s.handleSearchCatIndices(tx, r), true

	case "/_cat/nodes":
		tx.MarkSearchProbe()
		if hasSearchPathAnomaly(r) {
			tx.MarkExploitProbe("search_path_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_cat_nodes", "illegal_argument_exception", "invalid search path", ""), true
		}
		if !isRead {
			tx.MarkExploitProbe("search_decoy_probe", normPath)
			return searchErrorResult(http.StatusMethodNotAllowed, "search_cat_nodes", "method_not_allowed", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		tx.MarkReconLure(normPath)
		return s.handleSearchCatNodes(tx, r), true

	case "/_mapping":
		tx.MarkSearchProbe()
		if hasSearchPathAnomaly(r) {
			tx.MarkExploitProbe("search_path_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_mapping", "illegal_argument_exception", "invalid search path", ""), true
		}
		if !isRead {
			tx.MarkExploitProbe("search_decoy_probe", normPath)
			return searchErrorResult(http.StatusMethodNotAllowed, "search_mapping", "method_not_allowed", "method not allowed; use GET or HEAD", "GET, HEAD"), true
		}
		tx.MarkReconLure(normPath)
		return s.handleSearchMapping(tx), true

	case "/_search":
		tx.MarkSearchProbe()
		if hasSearchPathAnomaly(r) {
			tx.MarkExploitProbe("search_path_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_query", "illegal_argument_exception", "invalid search path", ""), true
		}
		if !isSearchMethod {
			tx.MarkExploitProbe("search_decoy_probe", normPath)
			return searchErrorResult(http.StatusMethodNotAllowed, "search_query", "method_not_allowed", "method not allowed; use GET, HEAD, or POST", "GET, HEAD, POST"), true
		}
		return s.handleSearchQuery(tx, r, normPath, "", pb), true
	}

	const searchSuffix = "/_search"
	if strings.HasPrefix(normPath, "/") && strings.HasSuffix(normPath, searchSuffix) && len(normPath) > len(searchSuffix)+1 {
		idx := normPath[1 : len(normPath)-len(searchSuffix)]
		firstSeg, _, _ := strings.Cut(idx, "/")
		if isReservedSearchSegment(strings.ToLower(firstSeg)) {
			return engine.ActionResult{}, false
		}
		tx.MarkSearchProbe()
		if hasSearchPathAnomaly(r) || !validSearchIndex(idx) {
			tx.MarkExploitProbe("search_path_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_query", "invalid_index_name_exception", "invalid index name", ""), true
		}
		if !isSearchMethod {
			tx.MarkExploitProbe("search_decoy_probe", normPath)
			return searchErrorResult(http.StatusMethodNotAllowed, "search_query", "method_not_allowed", "method not allowed; use GET, HEAD, or POST", "GET, HEAD, POST"), true
		}
		return s.handleSearchQuery(tx, r, normPath, idx, pb), true
	}

	return engine.ActionResult{}, false
}

func (s *Site) handleSearchClusterHealth(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	clusterName := w.BrandSlug() + "-search-prod"
	payload := map[string]any{
		"cluster_name":                     clusterName,
		"status":                           "green",
		"timed_out":                        false,
		"number_of_nodes":                  3,
		"number_of_data_nodes":             3,
		"active_primary_shards":            8,
		"active_shards":                    16,
		"relocating_shards":                0,
		"initializing_shards":              0,
		"unassigned_shards":                0,
		"delayed_unassigned_shards":        0,
		"number_of_pending_tasks":          0,
		"number_of_in_flight_fetch":        0,
		"task_max_waiting_in_queue_millis": 0,
		"active_shards_percent_as_number":  100.0,
	}
	return searchJSONResult(http.StatusOK, "search_cluster_health", clusterName, payload, "")
}

func (s *Site) handleSearchCatIndices(tx *engine.Tx, r *http.Request) engine.ActionResult {
	w := tx.World()
	specs := searchCanonicalIndices(w)
	if searchWantsJSON(r) {
		items := make([]map[string]string, 0, len(specs))
		for _, sp := range specs {
			uuid := searchHex(w.Seed(), tx.CampaignID(), "idx-uuid|"+sp.name, 22)
			items = append(items, map[string]string{
				"health":         sp.health,
				"status":         sp.status,
				"index":          sp.name,
				"uuid":           uuid,
				"pri":            sp.pri,
				"rep":            sp.rep,
				"docs.count":     sp.docsCount,
				"docs.deleted":   sp.docsDel,
				"store.size":     sp.storeSize,
				"pri.store.size": sp.priSize,
			})
		}
		return searchJSONResult(http.StatusOK, "search_cat_indices", specs[0].name, items, "")
	}

	headers := []string{"health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size"}
	rows := make([][]string, 0, len(specs))
	for _, sp := range specs {
		uuid := searchHex(w.Seed(), tx.CampaignID(), "idx-uuid|"+sp.name, 22)
		rows = append(rows, []string{
			sp.health, sp.status, sp.name, uuid, sp.pri, sp.rep, sp.docsCount, sp.docsDel, sp.storeSize, sp.priSize,
		})
	}
	table := formatSearchTable(headers, rows, searchWantsHeader(r))
	return searchTextResult(http.StatusOK, "search_cat_indices", specs[0].name, table)
}

func (s *Site) handleSearchCatNodes(tx *engine.Tx, r *http.Request) engine.ActionResult {
	w := tx.World()
	nodes := searchCanonicalNodes(w)
	if searchWantsJSON(r) {
		items := make([]map[string]string, 0, len(nodes))
		for _, n := range nodes {
			items = append(items, map[string]string{
				"ip":           n.ip,
				"heap.percent": n.heapPercent,
				"ram.percent":  n.ramPercent,
				"cpu":          n.cpu,
				"load_1m":      n.load1m,
				"load_5m":      n.load5m,
				"load_15m":     n.load15m,
				"node.role":    n.role,
				"master":       n.master,
				"name":         n.name,
			})
		}
		return searchJSONResult(http.StatusOK, "search_cat_nodes", nodes[0].name, items, "")
	}

	headers := []string{"ip", "heap.percent", "ram.percent", "cpu", "load_1m", "load_5m", "load_15m", "node.role", "master", "name"}
	rows := make([][]string, 0, len(nodes))
	for _, n := range nodes {
		rows = append(rows, []string{
			n.ip, n.heapPercent, n.ramPercent, n.cpu, n.load1m, n.load5m, n.load15m, n.role, n.master, n.name,
		})
	}
	table := formatSearchTable(headers, rows, searchWantsHeader(r))
	return searchTextResult(http.StatusOK, "search_cat_nodes", nodes[0].name, table)
}

func (s *Site) handleSearchMapping(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	specs := searchCanonicalIndices(w)
	payload := make(map[string]any, len(specs))
	for _, sp := range specs {
		props := map[string]any{
			"@timestamp": map[string]any{"type": "date"},
			"service":    map[string]any{"type": "keyword"},
			"region":     map[string]any{"type": "keyword"},
			"actor":      map[string]any{"type": "keyword"},
			"action":     map[string]any{"type": "keyword"},
			"status":     map[string]any{"type": "keyword"},
			"message":    map[string]any{"type": "text"},
		}
		switch sp.category {
		case "credentials":
			props["api_key_id"] = map[string]any{"type": "keyword"}
			props["api_key"] = map[string]any{"type": "keyword"}
			props["auth_token"] = map[string]any{"type": "keyword"}
			props["secret_id"] = map[string]any{"type": "keyword"}
			props["endpoint"] = map[string]any{"type": "keyword"}
		case "audit":
			props["node_id"] = map[string]any{"type": "keyword"}
			props["backup_id"] = map[string]any{"type": "keyword"}
			props["bucket"] = map[string]any{"type": "keyword"}
			props["tier"] = map[string]any{"type": "keyword"}
		case "billing":
			props["invoice_batch"] = map[string]any{"type": "keyword"}
			props["record_count"] = map[string]any{"type": "long"}
			props["cluster"] = map[string]any{"type": "keyword"}
		default:
			props["service_id"] = map[string]any{"type": "keyword"}
			props["tier"] = map[string]any{"type": "keyword"}
		}
		payload[sp.name] = map[string]any{
			"mappings": map[string]any{
				"properties": props,
			},
		}
	}
	return searchJSONResult(http.StatusOK, "search_mapping", w.BrandSlug()+"-mapping", payload, "")
}

func (s *Site) handleSearchQuery(tx *engine.Tx, r *http.Request, normPath, requestedIndex string, pb parsedBody) engine.ActionResult {
	if r.Method == http.MethodPost {
		if pb.tooLarge {
			tx.MarkExploitProbe("search_body_oversize", normPath)
			return searchErrorResult(http.StatusRequestEntityTooLarge, "search_query", "request_entity_too_large", "request body exceeds 32 KiB limit", "")
		}
		trimmed := strings.TrimSpace(pb.raw)
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") || pb.jsonMap == nil {
			tx.MarkExploitProbe("search_query_probe", normPath)
			return searchErrorResult(http.StatusBadRequest, "search_query", "parsing_exception", "request body must be a valid JSON object", "")
		}
	}

	tx.MarkReconLure("/_search")

	w := tx.World()
	slug := w.BrandSlug()
	sh := tx.Shard(tx.Depth())
	mount := tx.ActiveAPIMount()
	specs := searchCanonicalIndices(w)

	svcAccount := "svc-deploy-bot"
	if accs := w.LureAccounts(); len(accs) > 0 {
		svcAccount = accs[0].Username
	}

	rawTok, tid, _ := tx.MintLureToken(scene.ChannelSearch, "search-query", tx.Depth())
	apiKey := tx.FormatToken(scene.TokenFormatAPIKey, rawTok, svcAccount)
	apiKeyID := "eskey-" + searchHex(w.Seed(), tx.CampaignID(), "search-apikey-id", 12)

	// Map any caller-supplied index deterministically onto a canonical world index
	// so untrusted input is never reflected in _index or hit documents.
	idx0, idx1, idx2 := specs[1].name, specs[0].name, specs[2].name
	if requestedIndex != "" {
		chosen := searchSelectIndex(requestedIndex, specs).name
		idx0, idx1, idx2 = chosen, chosen, chosen
	}

	baseTS := time.Unix(searchBaseAnchor+int64(tx.Step()*15), 0).UTC()
	ts0 := baseTS.Format(time.RFC3339)
	ts1 := baseTS.Add(-45 * time.Second).Format(time.RFC3339)
	ts2 := baseTS.Add(-90 * time.Second).Format(time.RFC3339)

	hits := []map[string]any{
		{
			"_index": idx0,
			"_id":    "doc-" + searchHex(w.Seed(), tx.CampaignID(), "hit0|"+idx0, 16),
			"_score": 1.842,
			"_source": map[string]any{
				"@timestamp": ts0,
				"service":    sh.Service.Slug,
				"service_id": sh.Service.ID,
				"region":     sh.Region,
				"tier":       sh.Tier,
				"actor":      svcAccount,
				"action":     "api_key.sync",
				"status":     "ok",
				"api_key_id": apiKeyID,
				"api_key":    apiKey,
				"auth_token": rawTok,
				"secret_id":  sh.Secret.ID,
				"endpoint":   "https://" + w.Domain() + mount + "/auth/exchange",
				"message":    fmt.Sprintf("Synchronized %s search ingest key %s (%s) for %s", w.Product(), apiKeyID, tid, sh.Service.ID),
			},
		},
		{
			"_index": idx1,
			"_id":    "doc-" + searchHex(w.Seed(), tx.CampaignID(), "hit1|"+idx1, 16),
			"_score": 1.415,
			"_source": map[string]any{
				"@timestamp": ts1,
				"service":    sh.Service.Slug,
				"node_id":    sh.Node.ID,
				"region":     sh.Region,
				"tier":       sh.Tier,
				"actor":      svcAccount,
				"action":     "vault.checkpoint",
				"status":     "verified",
				"backup_id":  sh.Backup.ID,
				"bucket":     sh.Backup.Bucket,
				"message":    fmt.Sprintf("Completed cluster audit checkpoint on %s (deployment %s)", sh.Node.Hostname, sh.Deployment.ID),
			},
		},
		{
			"_index": idx2,
			"_id":    "doc-" + searchHex(w.Seed(), tx.CampaignID(), "hit2|"+idx2, 16),
			"_score": 1.108,
			"_source": map[string]any{
				"@timestamp":    ts2,
				"service":       sh.Service.Slug,
				"region":        sh.Region,
				"actor":         svcAccount,
				"action":        "billing.export",
				"status":        "archived",
				"invoice_batch": "inv-" + searchHex(w.Seed(), tx.CampaignID(), "inv-batch", 10),
				"record_count":  2480,
				"cluster":       slug + "-search-prod",
				"message":       fmt.Sprintf("Exported billing ledger snapshot for %s to %s", w.Org(), sh.Backup.Bucket),
			},
		},
	}

	payload := map[string]any{
		"took":      4 + (tx.Step() % 9),
		"timed_out": false,
		"_shards": map[string]any{
			"total":      8,
			"successful": 8,
			"skipped":    0,
			"failed":     0,
		},
		"hits": map[string]any{
			"total": map[string]any{
				"value":    len(hits),
				"relation": "eq",
			},
			"max_score": 1.842,
			"hits":      hits,
		},
	}
	return searchJSONResult(http.StatusOK, "search_query", tid, payload, "")
}
