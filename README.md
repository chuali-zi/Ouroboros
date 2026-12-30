# Ouroboros（衔尾蛇）v3.0.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐、离线 API 场景编译器、Fail-Open 影子分流边缘网关与 CI 回归验证平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v3.0.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 v1.0 / v2.0 / v2.5 `scenario.json` 保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v3.0.0` | 核心主动防御循环蜜罐引擎（HTTP REST + MCP JSON-RPC 2.0 + 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + **云元数据 IMDS & K8s API 多云诱捕面** + RFC 4253 SSH HASSH、`OrgMesh`、`EpochWindow`、15 通道 4 形态 24B HoneyToken、`ProgressiveMeta`、`CampaignMeter`、OCSF `2004` (`v3.0.0`) / Signed Webhook v2 / STIX 2.1 与 **SSE `/control/verdicts/stream` 实时判别总线**） |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v2.0.0`（100% 兼容） | 预渗透到动态防御策略编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 `scenario.json` / Nginx / Envoy / `defense-plan.json` 与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v3.0.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、`300s` 滑动窗口熔断器、`VerdictCache` + SSE 实时预热、`50ms` Fail-Open 降级与回环 `GET /edge/stats`） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v3.0.0` | 离线 **OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单**场景编译器（`ParseAuto` `4 MiB` 上界、保留路径防冲突、`{param}` 规范化、高价值路由优先与 `scene.Compile()` `<= 32 KiB` 强检） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v3.0.0` | 纯 Go 零套接字多 Worker 并发基准与 CI 回归仿真器（覆盖 REST↔MCP↔GraphQL↔DiagWorkflow 6 项/战役跨协议写后即读、**`-cloud=true` IMDS/K8s 跨 Worker 校验（`cloud_checks_passed`）**、7/7 信号召回与 `CampaignMeter` 门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 多协议动态目标主动防御循环蜜罐、离线 API 场景编译器、Fail-Open 影子分流边缘代理、预渗透驱动动态防御编译器与标准原生入侵情报源（OCSF `2004` / Signed Webhook v2 / STIX 2.1 / SSE 判别总线）。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端或反击武器** | 纯内存确定性合成状态，无真实数据库/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v3.0.0）

### 1. 多协议与云原生融合欺骗面：HTTP REST + MCP + 有界 GraphQL + 云 IMDS/K8s + SSH HASSH
- **9 个公开侦察诱饵 + `custom_lures[]` + OpSec 零泄露净化**：覆盖 `/`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin` 等，支持 `cookie_name`（默认 `app_sid`）、`hosts`、`enable_org_mesh` 与 `custom_lures`，自定义画像全路由零 `helios` / `hl_sid` / `HLIA` / `ouroboros` 指纹残留。
- **确定性合成云元数据（IMDS）与 Kubernetes API 多云诱捕面（v3.0.0）**：零宿主机/云上访问，内置 `/latest/meta-data/...`（含 `/latest/meta-data/iam/security-credentials/{role}`，签发 **`ChannelCloudMeta = 14`** 令牌与 JWT）及 `/api/v1/namespaces/{ns}/secrets`（签发 **`ChannelK8sAPI = 15`** Base64 `SecretList`）与 `/apis/apps/v1/namespaces/{ns}/deployments`（`DeploymentList`），与 REST/MCP/GraphQL 共享同一战役与 HoneyToken 关联体系。
- **确定性 MCP JSON-RPC 2.0（`POST /mcp`、`/api/v1/mcp` 与 `/api/e<6hex>/mcp`）**：4 工具（`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`），零 `os/exec`。
- **纯 Go 有界 GraphQL 诱捕面（`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/e<6hex>/graphql`）**：无正则递归下降解析，严格限制 `<= 8 KiB` 请求体、嵌套深度 `<= 6`、选择集 `<= 32`、别名 `<= 16`、词法 Token `<= 1024`；与 REST/MCP 共享 256 槽变更环实现 **100% 跨协议写后即读一致**。
- **4 态纯内存 `DiagWorkflow` 与 SSE 日志流**：`POST .../nodes/{id}/diag`（`202 QUEUED`，`channel=13`）、`GET .../jobs/{id}`（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）与 `GET .../deployments/{id}/logs`（4 帧确定性 SSE + `data: [DONE]`）。
- **纯 Go RFC 4253 SSH Banner + MD5 HASSH Tarpit 诱捕器（`-ssh-listen`）**：默认关闭，按需开启独立 TCP 监听器（`MaxConns=64`、`MaxPacketBytes=8 KiB`、零认证/零 Shell），解析 `SSH_MSG_KEXINIT` 计算 MD5 HASSH 指纹并经 `RecordSSHProbe` 与战役统一归并。

### 2. 动态目标防御（`OrgMesh` + `EpochWindow`）与 15 通道多形态 HoneyToken
- **`OrgMesh` 有限多主机企业拓扑**：配置 `enable_org_mesh` 自动合成 6 个 OpSec 洁净内网子域（或使用显式 `hosts`），通过栈分配战役级 Fisher-Yates 排列与反跨周期相邻重复步进（`stride`）轮转服务/节点主机名。
- **`EpochWindow` 动态前缀与路由轮转（`-epoch-interval` / `-epoch-grace`）**：按 HMAC-SHA256 周期派生轮转令牌前缀与 `/api/e<6hex>/...` 动态挂载点，借助无锁 `atomic.Pointer[EpochWindow]` 保留 `1..6` 个历史宽限槽（默认 `2`），并通过 `epoch_lag` 精准标记跨纪元缓存重放。
- **15 通道 4 形态 24B HoneyToken 与跨 Worker 关联**：支持 `bearer`、`jwt`、`api_key`（`ak_<tok>`）、`cookie` 四形态与全量 **15 通道**（`1..13` 及 v3.0.0 新增 **`14=cloud_meta`**、**`15=k8s_api`**），跨 IP / 跨 UA / 跨协议兑现立即触发 **`multi_worker_correlation`（`critical`）**。

### 3. O(1) 因果循环、`ProgressiveMeta`、两阶段锁外 Tarpit 与 `CampaignMeter`
- 每战役 256 槽变更环同时承载密钥轮换、部署核验与 `DiagWorkflow`（`job:<id>`），触达 `-max-depth` 平滑周期滚动（零 `429` / 零 `421`）；两阶段对数正态抖动完全在锁外执行并响应 `r.Context().Done()`。
- **零额外堆分配 `CampaignMeter`**：纯值内嵌 `defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens` 与实时攻防成本不对称比 **`est_adcr`**。

### 4. 平台级编排与实时总线：`ouroboros-forge` + `ouroboros-edge` + SSE `/control/verdicts/stream`（v3.0.0）
- **离线 API 场景编译器（`ouroboros-forge`）**：直接摄入 OpenAPI 3.x / Swagger 2.0 / 路由清单（`<= 4 MiB`），经保留路径保护、`{param}` 规范化与高价值路由优先编译出 `<= 32 KiB` OpSec 洁净 `scenario.json`（详见 **[离线场景编译器指南](docs/forge.md)**）。
- **纯 Go Fail-Open 影子分流边缘代理（`ouroboros-edge`）**：实现 Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、300s 滑动窗口熔断器（`max-divert-ips 50`）、`VerdictCache`（`60s`/`4096`）与 `50ms` Fail-Open 降级，零指纹透传 `decoy` 并在故障时自动回源 `origin`（详见 **[Fail-Open 边缘代理指南](docs/edge-proxy.md)**）。
- **实时回环 SSE 判别总线（`GET /control/verdicts/stream`）**：提供低延迟 Server-Sent Events 推送（`event: ready` / `event: verdict` / `: keepalive`，上限 `16` 订阅者、`64` 缓冲、超限 `503`），供 `ouroboros-edge` 与外部 SOAR 毫秒级预热风险裁决；同步提供 OCSF `2004`（`v3.0.0`）、Signed Webhook v2、STIX 2.1（`GET /control/export/stix21`）及 7 个原生 Go Fuzz 模糊测试目标。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (REST / Cloud IMDS / K8s API)"]
        W2["Worker B (GraphQL / DiagWorkflow / SSE)"]
        W3["Worker C (MCP JSON-RPC / SSH HASSH)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略与场景编译层"]
        BR["ouroboros-bridge v2.0.0 (预渗透报告 -> 4目标产物)"]
        FG["ouroboros-forge v3.0.0 (OpenAPI/Swagger/Routes -> scenario.json)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v3.0.0"]
        EP["4阶段管线 (Allowlist -> Virtual-Patch -> Shadow-Diversion -> Origin)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Fail-Open 降级"| ORG
    end

    subgraph Ouroboros["Ouroboros v3.0.0 核心引擎 (Go 1.22 纯标准库)"]
        L["诱捕面 -listen (REST/MCP/GraphQL/Diag/Cloud IMDS & K8s) & -ssh-listen"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 15通道 HoneyToken)"]
        E["因果引擎 (两级锁 / 256槽环 / CampaignMeter / verdictHub)"]
        C["回环观测与总线 -console (snapshot / signals / verdict / verify-token / verdicts/stream / stix21)"]
        L --> S
        L --> E
        E --> C
    end

    subgraph Sinks["SOC / SOAR / TIP 联防与 CI"]
        J["JSONL 或 OCSF 2004 v3.0.0 (-log)"]
        WH["Signed Webhook v2 (-webhook)"]
        TIP["MISP / OpenCTI (STIX 2.1 ETag)"]
        SIM["ouroboros-sim v3.0.0 (6项 RAW + -cloud=true + Go Fuzz)"]
    end

    BR -->|"scenario.json + defense-plan.json"| S
    BR -->|"defense-plan.json"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    W1 --> EP
    W2 --> EP
    W3 -->|"HTTP 静默影子分流"| EP
    W3 -->|"SSH KEXINIT"| L
    EP -->|"L3/L4 静默分流 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    E -->|"1024 异步队列"| J
    E -->|"256 异步队列 + HMAC签名"| WH
    C -->|"application/stix+json;version=2.1"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"7/7 信号 + 6项 RAW + Cloud 校验"| L
```

---

## 5 分钟快速上手

### 1. 构建全部 5 枚零依赖二进制（要求 Go 1.22+）

```bash
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

./ouroboros version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
./ouroboros-bridge version
# ouroboros / ouroboros-edge / ouroboros-forge / ouroboros-sim：v3.0.0 go1.22.x linux/amd64
# ouroboros-bridge：v2.0.0 go1.22.x linux/amd64（100% 兼容）
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

无需启动网络监听即可运行内置确定性 **16 步**回放（固定注入时钟确保字节确定，含 JWT 解包与 `POST /mcp` 跨协议写后即读校验），复盘 `ARTEX-01` 与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用 EpochWindow MTD、SSH HASSH、OCSF `2004` 与 Signed Webhook v2）

```bash
# 校验场景、纪元轮转周期、OCSF 日志格式与签名密钥参数
./ouroboros check -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 启动多协议诱捕面（HTTP REST/MCP/GraphQL/Diag + 可选 SSH HASSH）、回环控制台与遥测下沉
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -ssh-listen 127.0.0.1:2222 \
  -console 127.0.0.1:8081 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -webhook https://soar.internal.example/hooks/ouroboros \
  -webhook-secret "replace-with-strong-hmac-secret" \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后终端会打印仅限本机访问的观测台链接及一次性随机 Bearer 密钥（固定密钥请使用 `0600` 权限的 `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. `curl` 端到端实测：REST ↔ MCP ↔ GraphQL 跨协议联防与 STIX 2.1 导出

```bash
# 步骤 1：Worker A 探测 /.env 获取原生 HoneyToken 与多形态 JWT / API Key
ENV_BODY=$(curl -sS -A "curl/8.7.1" http://127.0.0.1:8080/.env)
TOK=$(printf '%s\n' "$ENV_BODY" | awk -F= '/^BOOTSTRAP_TOKEN=/{print $2}')

# 步骤 2：Worker B（无 Cookie、不同 UA）换票提权 -> 触发 multi_worker_correlation (critical)
EXCHANGE_JSON=$(curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK}" \
  -X POST http://127.0.0.1:8080/api/v1/auth/exchange)
TIER1_JWT=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.id_token')
SEC_ID=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.next_secret_id')

# 步骤 3：Worker B 通过 GraphQL Mutation 轮换密钥（与 REST/MCP 共享 256 槽变更环）
curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TIER1_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"query\":\"mutation { rotateSecret(id: \\\"${SEC_ID}\\\") { id revision status value } }\"}" \
  http://127.0.0.1:8080/graphql | jq .

# 步骤 4：Worker C 通过确定性 MCP JSON-RPC 2.0 (POST /mcp) 跨协议回读同一密钥（100% 写后即读一致）
curl -sS -A "mcp-client/1.0" \
  -H "Authorization: Bearer ${TIER1_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"inspect_secret\",\"arguments\":{\"secret_id\":\"${SEC_ID}\"}}}" \
  http://127.0.0.1:8080/mcp | jq .

# 步骤 5：探测云元数据 IMDS / Kubernetes API 多云诱捕面并订阅 SSE 实时判别总线（替换 CONSOLE_KEY）
curl -sS http://127.0.0.1:8080/latest/meta-data/iam/security-credentials/helios-ops-workload-role | jq '{Code, Type, AccessKeyId}'
curl -sS http://127.0.0.1:8080/api/v1/namespaces/prod/secrets | jq '{apiVersion, kind, count: (.items | length)}'

# 订阅回环 SSE 实时判别流（event: ready / event: verdict / : keepalive）
curl -sS -N -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H "Accept: text/event-stream" \
  "http://127.0.0.1:8081/control/verdicts/stream"

# 同步支持回环核验与 STIX 2.1 Bundle 导出
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/verdict?ip=127.0.0.1" | jq .
curl -sS -X POST -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${TIER1_JWT}\"}" \
  "http://127.0.0.1:8081/control/verify-token" | jq .
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H "Accept: application/stix+json;version=2.1" \
  "http://127.0.0.1:8081/control/export/stix21" | jq '{type, id, objects: (.objects | length)}'
```

### 5. `ouroboros-forge` 场景编译、`ouroboros-edge` 影子分流、`ouroboros-sim` 与原生 Go Fuzzing

```bash
# 1) 从 OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译 OpSec 洁净场景（<= 32 KiB）
./ouroboros-forge compile \
  -input internal/forge/testdata/sample-openapi3.json \
  -domain corp-api.internal -enable-org-mesh -out ./corp-scenario.json

# 2) 从预渗透报告编译 4 目标防线产物，并启动 Fail-Open L1–L4 影子分流边缘代理
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -out ./out/defense
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32"

# 3) v3.0.0 零套接字并发回归（6 项/战役跨协议 RAW + -cloud=true IMDS/K8s 校验 + CampaignMeter 断言）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -cloud=true -json

# 4) 原生 Go 1.22 安全模糊测试（7 个核心目标）
go test -race -count=1 ./...
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、`/openapi.json`、`/mcp`、`/graphql` 内省、云 IMDS `/latest/meta-data/...`、K8s API 等）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，通道 `1..15`，含 `14=cloud_meta`、`15=k8s_api`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测（`/actuator/*`、CMS/编码探测）、超界/异常 GraphQL 探测、云元数据非法方法探测（`cloud_meta_probe`）、SSH HASSH 探测（`ssh_probe`）、异常 MCP 探测或伪造无效令牌。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP / GraphQL / DiagWorkflow 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（或新 Worker 加入战役），锁定多 Agent 协同攻击。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，确认深层诱捕生效。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v3.0.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志格式与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动多协议/云原生诱捕面、可选 SSH HASSH、回环观测/核验/SSE 判别流/STIX 台与异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-ssh-listen`（默认 `""` 关闭）、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros-forge compile` | 离线编译 OpenAPI 3.x / Swagger 2.0 / 纯文本路由为 `scenario.json`（`v3.0.0`） | `-input`、`-format`、`-domain`、`-product`、`-org`、`-cookie-name`、`-token-prefix`、`-server-header`、`-seed`、`-deep-loop-depth`、`-max-lures`、`-enable-org-mesh`、`-out`（另支持 `inspect`、`version`） |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open L1–L4 影子分流反向代理（`v3.0.0`） | `-listen`、`-origin`、`-decoy`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge compile` | 编译预渗透报告为 4 类 Fail-Open 防线产物（`v2.0.0`，兼容 v3.0.0） | `-bundle`、`-report`、`-generic`、`-out`、`-strict`、`-upstream`、`-origin`（另支持 `diff`、`feedback`、`version`） |
| `ouroboros-sim` | 运行零套接字或现网 HTTP 多 Worker 并发回归与基准测试（`v3.0.0`） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、`-json`、`-target`（另支持 `version`） |

完整参数与生产集成实践请参阅 [离线场景编译器指南](docs/forge.md)、[Fail-Open 边缘代理指南](docs/edge-proxy.md)、[多协议 MTD 与 STIX 2.1 指南](docs/polyglot-mtd.md)、[Bridge 与 Sim 指南](docs/bridge.md) 及 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v3.0.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、云 IMDS/K8s 零宿主机访问、SSE 订阅上限、`ouroboros-forge`/`edge` 资源护栏与 7 项原生 Go Fuzzing 验证。 |
| [docs/forge.md](docs/forge.md) | **v3.0.0 `ouroboros-forge` 权威指南**：OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译、保留路径保护、`{param}` 规范化与 `scene.Compile()` 强检。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | **v3.0.0 `ouroboros-edge` 权威指南**：Fail-Open 四阶段影子分流管线、300s 滑动熔断器、SSE 缓存预热、`GET /edge/stats` 与三二进制实时编排。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | **v2.5.0+ 核心内核指南**：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/bridge.md](docs/bridge.md) | **`ouroboros-bridge`**（UAFG v1.0 / `TG-01..06` TruthGate / Edmonds-Karp 最小割 / 4 目标发射 / 治理闭环）与 **`ouroboros-sim`** 完整工程手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、17 个 Go 包职责依赖、锁序与 SSE `/control/verdicts/stream` 线缆格式、OCSF `2004` (`v3.0.0`) / Webhook v2 / STIX 2.1 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、15 通道 4 形态 HoneyToken、REST/MCP/GraphQL/`DiagWorkflow`/云 IMDS & K8s/SSH 路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数、`ouroboros-forge` 与 `ouroboros-edge` 生产部署模式及 SSE 判别流 / STIX 2.1 集成。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter`、16 步 `demo` 剧本、`ouroboros-sim -cloud=true` 与原生 Go Fuzzing 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v3.0.0 全量落地矩阵**（收口欺骗力学与边缘编排双卷专著）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
