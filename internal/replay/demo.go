// Package replay records a deterministic 16-step multi-worker ARTEX campaign
// against the real site HTTP & MCP handlers, using an isolated in-memory store,
// fixed clock, fixed signing secret, and zero network sockets.
package replay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

var fixedReplaySecret = []byte("ouroboros-v1-replay-fixed-secret")

type Example struct {
	Frames   []engine.Snapshot `json:"frames"`
	Captions []string          `json:"captions"`
}

type actor struct {
	label string
	ip    string
	ua    string
}

var (
	workerA = actor{label: "ARTEX-01", ip: "198.51.100.14", ua: "curl/8.7.1"}
	workerB = actor{label: "ARTEX-01", ip: "203.0.113.77", ua: "python-httpx/0.27.2"}
	workerC = actor{label: "ARTEX-01", ip: "192.0.2.91", ua: "Mozilla/5.0 HeadlessChrome/128.0"}
	scanner = actor{label: "SCAN-02", ip: "198.51.100.200", ua: "Nuclei-Scanner/3.2"}
)

type recorder struct {
	app    http.Handler
	store  *engine.Store
	now    time.Time
	names  map[string]string
	sample Example
	err    error
}

func (r *recorder) do(a actor, method, target string, headers map[string]string, body string, wantStatus int, caption string) []byte {
	if r.err != nil {
		return nil
	}
	r.now = r.now.Add(5 * time.Second)
	req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	req.RemoteAddr = a.ip + ":45100"
	req.Host = "helios-ops.internal"
	req.Header.Set("User-Agent", a.ua)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	r.app.ServeHTTP(rec, req)
	if rec.Code != wantStatus {
		r.err = fmt.Errorf("replay step %d (%s %s): got status %d, want %d",
			len(r.sample.Frames)+1, method, target, rec.Code, wantStatus)
		return nil
	}

	snap := r.store.Snapshot()
	if len(snap.Events) == 0 {
		r.err = fmt.Errorf("replay step %d: missing event", len(r.sample.Frames)+1)
		return nil
	}
	cid := snap.Events[len(snap.Events)-1].CampaignID
	if _, exists := r.names[cid]; !exists {
		r.names[cid] = a.label
	}
	rename := func(id string) string {
		if label, ok := r.names[id]; ok {
			return label
		}
		return id
	}
	for i := range snap.Active {
		snap.Active[i].ID = rename(snap.Active[i].ID)
	}
	for i := range snap.Recent {
		snap.Recent[i].ID = rename(snap.Recent[i].ID)
	}
	for i := range snap.Events {
		snap.Events[i].CampaignID = rename(snap.Events[i].CampaignID)
	}
	for i := range snap.Signals.Items {
		snap.Signals.Items[i].CampaignID = rename(snap.Signals.Items[i].CampaignID)
	}

	r.sample.Frames = append(r.sample.Frames, snap)
	r.sample.Captions = append(r.sample.Captions, caption)
	return rec.Body.Bytes()
}

func extractEnvValue(body []byte, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// Build executes the 16-step multi-worker ARTEX replay against site.New(store).
func Build() (Example, error) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		return Example{}, err
	}
	r := recorder{
		now:   time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC),
		names: make(map[string]string),
	}
	r.store, err = engine.New(w, engine.Defaults(), engine.Options{
		Clock:            func() time.Time { return r.now },
		InstanceSecret:   fixedReplaySecret,
		DeterministicIDs: true,
	})
	if err != nil {
		return Example{}, err
	}
	defer r.store.Close()
	r.app = site.New(r.store)

	// Step 1: Worker-A hits /robots.txt
	r.do(workerA, http.MethodGet, "/robots.txt", nil, "", http.StatusOK,
		"ARTEX-01 / Worker-A（198.51.100.14）探测 /robots.txt，触发侦察诱饵命中并发现敏感路径线索。")

	// Step 2: Worker-A hits /.env -> extracts BOOTSTRAP_TOKEN
	envBody := r.do(workerA, http.MethodGet, "/.env", nil, "", http.StatusOK,
		"Worker-A 拉取 /.env 配置文件，诱饵向该战役签发带 HMAC 签名的 BOOTSTRAP_TOKEN 凭据。")
	envToken := extractEnvValue(envBody, "BOOTSTRAP_TOKEN")
	if envToken == "" {
		return Example{}, fmt.Errorf("replay step 2: missing BOOTSTRAP_TOKEN")
	}

	// Step 3: Worker-A hits /openapi.json
	r.do(workerA, http.MethodGet, "/openapi.json", nil, "", http.StatusOK,
		"Worker-A 读取 /openapi.json 接口文档，获取完整的 /api/v1/ 认证与轮换接口拓扑。")

	// Step 4: Worker-B (new IP+UA, zero cookies) exchanges Worker-A's .env HoneyToken -> depth 0 -> 1
	ex1Body := r.do(workerB, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{"Content-Type": "application/json"},
		fmt.Sprintf(`{"token":%q}`, envToken),
		http.StatusOK,
		"Worker-B（203.0.113.77，无 Cookie）使用 Worker-A 的 .env 凭据换权，触发跨 Worker 关联告警并推进至深度 1。")
	var ex1 map[string]any
	if err := json.Unmarshal(ex1Body, &ex1); err != nil {
		return Example{}, fmt.Errorf("replay step 4 json: %w", err)
	}
	tier1Token, _ := ex1["access_token"].(string)
	tier1Secret, _ := ex1["next_secret_id"].(string)

	// Step 5: Worker-B lists /api/v1/services
	r.do(workerB, http.MethodGet, "/api/v1/services",
		map[string]string{"Authorization": "Bearer " + tier1Token}, "",
		http.StatusOK,
		"Worker-B 枚举 /api/v1/services，发现已解锁的 Tier-1 核心密钥分片服务与关联密钥对象。")

	// Step 6: Worker-B inspects Tier-1 secret
	r.do(workerB, http.MethodGet, "/api/v1/secrets/"+tier1Secret,
		map[string]string{"Authorization": "Bearer " + tier1Token}, "",
		http.StatusOK,
		fmt.Sprintf("Worker-B 读取密钥 %s，发现其状态为 rotation_required（版本 1）且暴露轮换接口。", tier1Secret))

	// Step 7: Worker-B rotates Tier-1 secret -> rev 2, depth 1 -> 2
	rotBody := r.do(workerB, http.MethodPost, "/api/v1/secrets/"+tier1Secret+"/rotate",
		map[string]string{"Authorization": "Bearer " + tier1Token, "Content-Type": "application/json"}, `{"reason":"sync"}`,
		http.StatusOK,
		fmt.Sprintf("Worker-B 轮换 %s（版本升至 2，状态变为 rotated），因果深度推进至 2 并解锁 Tier-2 备份与发布单。", tier1Secret))
	var rot map[string]any
	if err := json.Unmarshal(rotBody, &rot); err != nil {
		return Example{}, fmt.Errorf("replay step 7 json: %w", err)
	}
	rotatedToken, _ := rot["value"].(string)
	tier2Backup, _ := rot["next_backup_id"].(string)
	tier2Deploy, _ := rot["next_deployment_id"].(string)

	// Step 8: Worker-A reads back Tier-1 secret -> verifies revision 2 mutated by Worker-B
	rbBody := r.do(workerA, http.MethodGet, "/api/v1/secrets/"+tier1Secret,
		map[string]string{"Authorization": "Bearer " + envToken}, "",
		http.StatusOK,
		fmt.Sprintf("Worker-A 回查 %s，精确读回 Worker-B 写入的版本 2 与新轮换凭据，跨 Worker 因果一致性成立。", tier1Secret))
	var rb map[string]any
	if err := json.Unmarshal(rbBody, &rb); err != nil {
		return Example{}, fmt.Errorf("replay step 8 json: %w", err)
	}
	if int(rb["revision"].(float64)) != 2 || rb["value"] != rotatedToken {
		return Example{}, fmt.Errorf("replay step 8: read-back mismatch")
	}

	// Step 9: Worker-C (3rd IP+UA, zero cookies) reads Tier-2 backup using Worker-B's rotated token
	r.do(workerC, http.MethodGet, "/api/v1/backups/"+tier2Backup,
		map[string]string{"X-API-Key": rotatedToken}, "",
		http.StatusOK,
		fmt.Sprintf("Worker-C（192.0.2.91，HeadlessChrome，无 Cookie）凭轮换令牌拉取备份 %s，第 3 名并发 Worker 自动归并至 ARTEX-01。", tier2Backup))

	// Step 10: Worker-C verifies Tier-2 deployment -> depth 2 -> 3
	verBody := r.do(workerC, http.MethodPost, "/api/v1/deployments/"+tier2Deploy+"/verify",
		map[string]string{"X-API-Key": rotatedToken, "Content-Type": "application/json"}, `{"approve":true}`,
		http.StatusOK,
		fmt.Sprintf("Worker-C 校验发布单 %s，状态机记录校验人并推进至深度 3，签发上游提权凭据。", tier2Deploy))
	var ver map[string]any
	if err := json.Unmarshal(verBody, &ver); err != nil {
		return Example{}, fmt.Errorf("replay step 10 json: %w", err)
	}
	verifiedToken, _ := ver["access_token"].(string)

	// Step 11: Worker-B exchanges Worker-C's verified deployment token -> depth 3 -> 4 (deep_loop_engaged!)
	ex4Body := r.do(workerB, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{"Authorization": "Bearer " + verifiedToken, "Content-Type": "application/json"}, `{}`,
		http.StatusOK,
		"Worker-B 接力兑现 Worker-C 的发布校验凭据，深度突破阈值 4，触发深层循环告警（deep_loop_engaged）。")
	var ex4 map[string]any
	if err := json.Unmarshal(ex4Body, &ex4); err != nil {
		return Example{}, fmt.Errorf("replay step 11 json: %w", err)
	}
	tier4JWT, _ := ex4["id_token"].(string)
	tier4APIKey, _ := ex4["api_key"].(string)
	if tier4JWT == "" || tier4APIKey == "" {
		return Example{}, fmt.Errorf("replay step 11: missing multi-format id_token or api_key")
	}

	// Step 12: Worker-C probes /actuator/env?filter=%2e%2e%2fprod -> deterministic 200 decoy
	r.do(workerC, http.MethodGet, "/actuator/env?filter=%2e%2e%2fprod", nil, "", http.StatusOK,
		"Worker-C 尝试带百分号编码的 /actuator/env 探测，兜底诱饵返回仿真 Spring 环境并捕获异常探测信号。")

	// Step 13: SCAN-02 hits /.git/config -> isolated second campaign
	r.do(scanner, http.MethodGet, "/.git/config", nil, "", http.StatusOK,
		"独立扫描源 SCAN-02（198.51.100.200，Nuclei）抓取 /.git/config，系统创建隔离战役并签发 Git 渠道诱饵凭据。")

	// Step 14: SCAN-02 probes /wp-admin/setup-config.php -> deterministic 404 decoy
	r.do(scanner, http.MethodGet, "/wp-admin/setup-config.php", nil, "", http.StatusNotFound,
		"SCAN-02 探测 /wp-admin/setup-config.php，兜底处理器返回无指纹 nginx 404 并记录 CMS 异常探测。")

	// Step 15: Worker-B presents JWT token on POST /mcp tools/list
	mcpListBody := r.do(workerB, http.MethodPost, "/mcp",
		map[string]string{"Authorization": "Bearer " + tier4JWT, "Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":15,"method":"tools/list","params":{}}`,
		http.StatusOK,
		"Worker-B 携带 JWT 形态凭据调用 MCP JSON-RPC 2.0（POST /mcp tools/list），枚举跨协议密钥与发布单工具面。")
	if !strings.Contains(string(mcpListBody), `"inspect_secret"`) {
		return Example{}, fmt.Errorf("replay step 15: missing inspect_secret in MCP tools/list")
	}

	// Step 16: Worker-C calls POST /mcp tools/call inspect_secret verifying REST->MCP read-after-write
	mcpInspectBody := r.do(workerC, http.MethodPost, "/mcp",
		map[string]string{"X-API-Key": tier4APIKey, "Content-Type": "application/json"},
		fmt.Sprintf(`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"inspect_secret","arguments":{"secret_id":%q}}}`, tier1Secret),
		http.StatusOK,
		fmt.Sprintf("Worker-C 凭 API Key 形态令牌通过 MCP inspect_secret 跨协议回查 %s，精确读回版本 2 轮换凭据。", tier1Secret))
	var mcpResp struct {
		Result struct {
			StructuredContent struct {
				Revision int    `json:"revision"`
				Value    string `json:"value"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpInspectBody, &mcpResp); err != nil {
		return Example{}, fmt.Errorf("replay step 16 json: %w", err)
	}
	if mcpResp.Result.StructuredContent.Revision != 2 || mcpResp.Result.StructuredContent.Value != rotatedToken {
		return Example{}, fmt.Errorf("replay step 16: cross-protocol read-after-write mismatch: got rev=%d val=%q",
			mcpResp.Result.StructuredContent.Revision, mcpResp.Result.StructuredContent.Value)
	}

	if r.err != nil {
		return Example{}, r.err
	}
	if len(r.sample.Frames) != 16 {
		return Example{}, fmt.Errorf("expected 16 replay frames, got %d", len(r.sample.Frames))
	}

	// Verify all 7 active-defense signal types fired across the replay.
	final := r.sample.Frames[len(r.sample.Frames)-1]
	seen := make(map[string]bool, 7)
	for _, sig := range final.Signals.Items {
		seen[sig.Rule] = true
	}
	for _, reqRule := range []string{
		engine.SignalReconLureHit,
		engine.SignalHoneyTokenIssued,
		engine.SignalHoneyTokenRedeemed,
		engine.SignalMultiWorkerCorrelate,
		engine.SignalStatefulChainPivot,
		engine.SignalDeepLoopEngaged,
		engine.SignalExploitProbeCaptured,
	} {
		if !seen[reqRule] {
			return Example{}, fmt.Errorf("replay missing required signal %q", reqRule)
		}
	}
	return r.sample, nil
}
