# Ouroboros（衔尾蛇）v2.5.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐、预渗透动态防御编译器与 CI 回归验证平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v2.5.0（*"Polyglot MTD, GraphQL/DiagWorkflow, SSH HASSH Decoy, STIX 2.1 & CampaignMeter"*）坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 v1.0 / v2.0 `scenario.json` 保持 100% 向后兼容，提供三枚协同工作的单文件静态二进制：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v2.5.0` | 核心主动防御循环蜜罐引擎（HTTP REST + MCP JSON-RPC 2.0 + 有界 GraphQL + RFC 4253 SSH HASSH 诱捕器、`OrgMesh` 多主机拓扑、`EpochWindow` 动态前缀轮转、4 态纯内存 `DiagWorkflow` + SSE、多形态 24B HoneyToken、`ProgressiveMeta`、两阶段锁外 Tarpit、`CampaignMeter`、OCSF `2004` / Signed Webhook v2 / STIX 2.1 与回环核验总线） |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v2.0.0`（100% 兼容） | 预渗透到动态防御策略编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 `scenario.json` / Nginx / Envoy / `defense-plan.json` 与 `feedback` 治理闭环） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v2.5.0` | 纯 Go 零套接字多 Worker 并发基准与 CI 回归仿真器（覆盖多形态凭据、REST↔MCP↔GraphQL↔DiagWorkflow 6 项/战役跨协议写后即读、`max_depth` 循环滚动、7/7 信号召回、`CampaignMeter` 与延迟/内存基线门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 多协议动态目标主动防御循环蜜罐、跨 Worker/跨协议攻击战役关联引擎、预渗透驱动动态防御编译器与标准原生入侵情报源（OCSF `2004` / Signed Webhook v2 / STIX 2.1）。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端或反击武器** | 纯内存确定性合成状态，无真实数据库/KMS/上游回源、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v2.5.0）

### 1. 多协议融合欺骗面：HTTP REST + MCP + 有界 GraphQL + SSH HASSH
- **9 个公开侦察诱饵 + `custom_lures[]` + OpSec 零泄露净化**：覆盖 `/`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin` 等，支持 `cookie_name`（默认 `app_sid`）、`hosts`、`enable_org_mesh` 与 `custom_lures`，自定义画像全路由零 `helios` / `hl_sid` / `HLIA` / `ouroboros` 指纹残留。
- **确定性 MCP JSON-RPC 2.0（`POST /mcp`、`/api/v1/mcp` 与 `/api/e<6hex>/mcp`）**：4 工具（`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`），零 `os/exec`。
- **纯 Go 有界 GraphQL 诱捕面（`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/e<6hex>/graphql`）**：无正则递归下降解析，严格限制 `<= 8 KiB` 请求体、嵌套深度 `<= 6`、选择集 `<= 32`、别名 `<= 16`、词法 Token `<= 1024`；支持 `__schema`/`__type`/`__typename` 内省（7 对象类型含 `GatewayStatus`）、6 类查询（含 `deployment(id)` 与 `secret(id)`）及 2 类变更（`rotateSecret`、`verifyDeployment`），与 REST/MCP 共享 256 槽变更环实现 **100% 跨协议写后即读一致**。
- **4 态纯内存 `DiagWorkflow` 与 SSE 日志流**：`POST .../nodes/{id}/diag`（`202 QUEUED`，签发 `channel=13` 令牌）、`GET .../jobs/{id}`（推进 `QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）与 `GET .../deployments/{id}/logs`（有界 4 帧确定性 SSE + `data: [DONE]`），零 `os/exec`、复用 256 槽 `mutationLRU`。
- **纯 Go RFC 4253 SSH Banner + MD5 HASSH Tarpit 诱捕器（`-ssh-listen`）**：默认关闭，按需开启独立 TCP 监听器（`MaxConns=64`、`MaxPacketBytes=8 KiB`、零认证/零 Shell），解析 `SSH_MSG_KEXINIT` 计算 Salesforce MD5 HASSH 指纹并经 `RecordSSHProbe` 与 HTTP/MCP/GraphQL 战役统一归并。

### 2. 动态目标防御（`OrgMesh` + `EpochWindow`）与多形态 HoneyToken
- **`OrgMesh` 有限多主机企业拓扑**：配置 `enable_org_mesh` 自动合成 6 个 OpSec 洁净内网子域（或使用显式 `hosts`），通过栈分配战役级 Fisher-Yates 排列与反跨周期相邻重复步进（`stride`）轮转服务/节点主机名，并追踪 `Event.vhost` 与 `CampaignSummary.vhosts`（`<= 16`）。
- **`EpochWindow` 动态前缀与路由轮转（`-epoch-interval` / `-epoch-grace`）**：按 HMAC-SHA256 周期派生轮转令牌前缀与 `/api/e<6hex>/...` 动态挂载点，借助无锁 `atomic.Pointer[EpochWindow]` 保留 `1..6` 个历史宽限槽（默认 `2`），并通过 `epoch_lag` 精准标记跨纪元缓存重放。
- **多形态 24B HoneyToken 与跨 Worker 关联**：支持 `bearer`、`jwt`、`api_key`（`ak_<tok>`）、`cookie` 四形态与全量 13 通道（含 `13=diag_verify`），提取链扩展覆盖 GraphQL `variables.{token,access_token,api_key,jwt}`，跨 IP / 跨 UA / 跨协议立即触发 **`multi_worker_correlation`（`critical`）**。

### 3. O(1) 因果循环、`ProgressiveMeta`、两阶段锁外 Tarpit 与 `CampaignMeter`
- 每战役 256 槽变更环同时承载密钥轮换、部署核验与 `DiagWorkflow`（`job:<id>`），触达 `-max-depth` 平滑周期滚动（零 `429` / 零 `421`）；所有 API / MCP / GraphQL / Diag 响应附带反冷却 `ProgressiveMeta` 与合成 `ETag`。
- 两阶段对数正态抖动（`depth < 2` 下四分位快响，`depth >= 2` 重尾拖延）完全在锁外执行并响应 `r.Context().Done()`。
- **零额外堆分配 `CampaignMeter`**：纯值内嵌 `defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens` 与实时攻防成本不对称比 **`est_adcr`**，直量化每场诱捕战役的经济消耗杠杆。

### 4. 标准原生遥测（OCSF `2004` / Signed Webhook v2 / STIX 2.1）与 Bridge/Sim 闭环
- **STIX 2.1 Bundle 导出（`GET /control/export/stix21`）**：回环观测台新增只读标准威胁情报导出（`application/stix+json;version=2.1`、确定性 RFC 4122 UUIDv5 `bundle--<uuidv5>`、ETag `W/"stix-..."` + `304 Not Modified`），开箱对接 MISP / OpenCTI。
- **OCSF `2004`（`v2.5.0`）+ Signed Webhook v2 + 回环核验 API**：同步提供 `-log-format ocsf`、HMAC-SHA256 签名 Webhook、`GET /control/verdict?ip=<ip>` 与 `POST /control/verify-token`（含 `epoch_lag`）。
- 详细工程设计、公式与接口契约请参阅专著 **[多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)**。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (侦察 / HTTP REST)"]
        W2["Worker B (GraphQL / DiagWorkflow / SSE)"]
        W3["Worker C (MCP JSON-RPC / SSH HASSH)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Bridge["离线编译与闭环: ouroboros-bridge (v2.0.0 兼容)"]
        BR["Ingest + 6规则 TruthGate + UAFG v1.0 + Edmonds-Karp Min-Cut"]
        ART["4目标产物: scenario / Nginx / Envoy / defense-plan"]
        BR --> ART
    end

    subgraph Ouroboros["Ouroboros v2.5.0 核心引擎 (Go 1.22 纯标准库)"]
        L["诱捕面 -listen (REST + MCP + GraphQL + DiagWorkflow/SSE) & -ssh-listen (HASSH)"]
        S["确定性世界 (OrgMesh / EpochWindow / ProgressiveMeta / 4形态 HoneyToken)"]
        E["因果引擎 (两级锁 / 256槽环 / 两阶段 Tarpit / RecordSSHProbe / CampaignMeter)"]
        C["回环观测与导出 -console (snapshot / signals / verdict / verify-token / export/stix21)"]
        L --> S
        L --> E
        E --> C
    end

    subgraph Sinks["SOC / SOAR / TIP 联防与 CI"]
        J["JSONL 或 OCSF 2004 日志 (-log -log-format)"]
        WH["Signed Webhook v2 (-webhook -webhook-secret)"]
        TIP["MISP / OpenCTI (STIX 2.1 ETag 轮询)"]
        SIM["ouroboros-sim v2.5.0 (6项 RAW + CampaignMeter 门禁)"]
    end

    ART -->|"scene.Compile 强检"| S
    W1 -->|"/.env, /api/e6hex/..."| L
    W2 -->|"/graphql, /nodes/id/diag"| L
    W3 -->|"POST /mcp & SSH KEXINIT"| L
    E -->|"1024 异步队列"| J
    E -->|"256 异步队列 + HMAC签名"| WH
    C -->|"application/stix+json;version=2.1"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"7/7 信号 + 6项 RAW + ADCR"| L
```

---

## 5 分钟快速上手

### 1. 构建全部三枚二进制（要求 Go 1.22+，零外部依赖）

```bash
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

./ouroboros version
./ouroboros-sim version
./ouroboros-bridge version
# ouroboros / ouroboros-sim 输出：v2.5.0 go1.22.x linux/amd64
# ouroboros-bridge 输出：v2.0.0 go1.22.x linux/amd64（100% 兼容）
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

# 步骤 5：边缘网关/TIP 调用回环核验与 STIX 2.1 Bundle 导出接口（替换 CONSOLE_KEY）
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

### 5. `ouroboros-bridge` 预渗透编译与 `ouroboros-sim` v2.5.0 回归压测

```bash
# 从内网预渗透报告编译 4 目标防线产物（scenario.json / nginx-defense.conf / envoy-routes.json / defense-plan.json）
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -out ./out/defense

# 零套接字并发回归与基准门禁（7/7 信号召回、6 项/战役 REST/MCP/GraphQL/Diag RAW 一致、CampaignMeter 断言）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -json
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、`/openapi.json`、`/mcp`、`/graphql` 内省等）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，通道 `1..13`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测（`/actuator/*`、CMS/编码探测）、超界/异常 GraphQL 探测、SSH HASSH 探测（`ssh_probe`）、异常 MCP 探测或伪造无效令牌。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP / GraphQL / DiagWorkflow 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（或新 Worker 加入战役），锁定多 Agent 协同攻击。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，确认深层诱捕生效。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v2.5.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志格式与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动多协议诱捕监听面、可选 SSH HASSH 诱捕器、回环观测/核验/STIX 台与异步遥测输出 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-ssh-listen`（默认 `""` 关闭）、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros-bridge compile` | 编译预渗透报告为 4 类 Fail-Open 防线产物（`v2.0.0`，兼容 v2.5.0） | `-bundle`、`-report`、`-generic`、`-out`、`-strict`、`-upstream`、`-origin`（另支持 `diff`、`feedback`、`version`） |
| `ouroboros-sim` | 运行零套接字或现网 HTTP 多 Worker 并发回归与基准测试（`v2.5.0`） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-json`、`-target`（另支持 `version`） |

完整参数与生产集成实践请参阅 [多协议 MTD 与 STIX 2.1 指南](docs/polyglot-mtd.md)、[Bridge 与 Sim 指南](docs/bridge.md) 及 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v2.5.0 三二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、零反击承诺、GraphQL / DiagWorkflow / SSH HASSH 硬上界、观测台鉴权（含 STIX 2.1）与抗 DoS 护栏。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | **v2.5.0 权威技术指南**：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/bridge.md](docs/bridge.md) | **`ouroboros-bridge`**（UAFG v1.0 / `TG-01..06` TruthGate / Edmonds-Karp 最小割 / 4 目标发射 / 治理闭环）与 **`ouroboros-sim`** 完整工程手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、13 个 Go 包（含 `internal/sshdecoy`）职责依赖、两级锁与无锁 `EpochWindow`、OCSF `2004` / Webhook v2 / STIX 2.1 与 `CampaignMeter` 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化与 `OrgMesh`/`EpochWindow`、`ProgressiveMeta`、4 形态 HoneyToken、REST/MCP/GraphQL/DiagWorkflow/SSH 路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 三二进制构建、全量 CLI 参数（含 `-ssh-listen`、`-epoch-interval`、`-epoch-grace`）、`enable_org_mesh` 配置规范、生产部署与 MISP/OpenCTI STIX 2.1 轮询集成。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter`（`est_adcr`）遥测解读、16 步 `demo` 剧本解析与 `ouroboros-sim` 6 项 RAW 校验 CI 门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 14 项原创核心技术总纲与 **v2.5.0 已交付 vs v3.0 演进**全景对照矩阵（收口欺骗力学与边缘编排双卷专著）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
