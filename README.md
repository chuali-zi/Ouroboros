# Ouroboros（衔尾蛇）v2.0.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的主动防御循环蜜罐、预渗透动态防御编译器与 CI 回归验证平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v2.0.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），提供三枚协同工作的单文件静态二进制：

| 二进制组件 | 源码路径 | 核心职责 |
| :--- | :--- | :--- |
| **`ouroboros`** | `cmd/ouroboros` | 核心主动防御循环蜜罐引擎（HTTP REST + 确定性 MCP JSON-RPC 2.0、多形态 24B HoneyToken、`ProgressiveMeta` 跨桶演化、两阶段锁外 Tarpit、OCSF `2004` / Signed Webhook v2 与回环核验总线） |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | 预渗透到动态防御策略编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 `scenario.json` / Nginx / Envoy / `defense-plan.json` 与 `feedback` 治理闭环） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | 纯 Go 零套接字多 Worker 并发基准与 CI 回归仿真器（覆盖多形态凭据、REST↔MCP 双向写后即读、`max_depth` 循环滚动、7/7 信号召回与延迟/内存基线门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 主动防御循环蜜罐、跨 Worker/跨协议攻击战役关联引擎、预渗透驱动动态防御编译器与高保真早期入侵告警源。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端或反击武器** | 纯内存确定性合成状态，无真实数据库/KMS/上游回源、无真实命令执行、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v2.0.0）

### 1. 高仿真企业 DevOps / MCP 多协议欺骗面与 OpSec 零泄露净化
- **9 个公开侦察诱饵 + 可配置 `custom_lures[]`**：保留 `/`、`/robots.txt`、`/sitemap.xml`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin`，新增 `cookie_name`（默认 `app_sid`）、`hosts`（0..16 多主机轮转）与 `custom_lures` 模板渲染（支持 `{{TOKEN}}`/`{{JWT}}`/`{{API_KEY}}` 等占位符），自定义企业画像下全路由零 `helios` / `hl_sid` / `HLIA` / `ouroboros` 指纹残留。
- **9 个状态化 `/api/v1/...` 认证与横向推进接口**：覆盖登录、凭据换票提权、服务与节点枚举、密钥读取与轮换、加密备份清单及发布核验；所有 JSON 响应内嵌反冷却 **`ProgressiveMeta`**（动态 `telemetry_epoch`、`etag`、`recent_sync` 驱动连续深度跨越 `b8..b12` 字节桶）与合成 `ETag` 响应头。
- **确定性 MCP JSON-RPC 2.0 诱捕面（`POST /mcp` & `POST /api/v1/mcp`）**：纯标准库实现 `initialize`、`notifications/initialized`、`tools/list`、`tools/call`（4 工具：`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`），零 `os/exec`，与 REST 共享同一 `Store` 与 256 槽变更环实现 **100% 跨协议写后即读一致**。
- **全路径 Catch-All 与反指纹伪装**：容忍 `%2e%2e%2f` 编码与任意 `Host` 头；零 `421 Misdirected Request`、零人为写配额 `429`。

### 2. 多形态 24 字节 HMAC-SHA256 HoneyToken 与跨 Worker / 跨协议关联
- 保持 24 字节无状态 HMAC-SHA256 真核，新增通道 `11=custom_lure`、`12=mcp_jsonrpc`、`13=diag_verify`，并支持 **4 种零依赖线缆形态**：原生 `bearer`、HS256 风格 `jwt`（`jti` 承载签名令牌）、`api_key`（`ak_<tok>`）与 `cookie`（`<cookie_name>=<tok>`）。
- 5 级多源提取链（`Authorization: Bearer/Basic`、`X-API-Key`/`X-Auth-Token`、全量 Cookie、查询参数、JSON/表单与 MCP `params.arguments`）以 O(1) 无状态验签精准还原 `CampaignID`——即便跨 IP、跨 UA、无 Cookie 或从 REST 切入 MCP，依然立即触发 **`multi_worker_correlation`（`critical`）**。

### 3. O(1) 因果循环与两阶段对数正态锁外 Tarpit
- 每战役 256 槽变更环保障跨 Worker / 跨协议写后即读强一致；触达 `-max-depth` 自动按 `effectiveTier = (depth % max_depth) + 1` 平滑滚动并递增 `Cycles`。
- 升级为深度感知**两阶段抖动**（`TarpitDelayForDepth`）：浅层（`depth < 2`）落在 `[DelayMin, DelayMin + span/4]` 确保攻击方极速提取传播令牌，深层（`depth >= 2`）切换至右偏对数正态分布耗干对手预算；全过程在释放全部引擎锁后执行并响应 `r.Context().Done()`。

### 4. 标准原生遥测、Signed Webhook v2、边缘核验 API 与 Bridge/Sim 闭环
- **OCSF `2004` + JSONL 双格式日志（`-log-format jsonl|ocsf`）**：开箱即用对接 Amazon Security Lake / Splunk / Elastic / Loki。
- **Signed Webhook v2（`-webhook-secret`）**：兼容平铺 `Signal` JSON，新增 `schema_version: "ouroboros.webhook.v2"`、`delivery_id`、`confidence_tier`（`L1..L4`）、`worker_count`、`correlated_ips` 与 `X-Ouroboros-Signature-256` HMAC-SHA256 签名。
- **亚毫秒回环核验 API**：独立回环观测台新增 `GET /control/verdict?ip=<ip>` 与 `POST /control/verify-token`，赋能生产网关零误报识别跨界 HoneyToken。
- **预渗透动态防御编译与 CI 回归**：`ouroboros-bridge` 将渗透报告编译为 Fail-Open 动态防线并闭环更新 `governance-updated.json`；`ouroboros-sim` 以零套接字并发仿真守住 7/7 信号与性能红线。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类)"]
        P["Planner 规划器与 Findings Graph"]
        W1["Worker A (侦察 / curl)"]
        W2["Worker B (提权轮换 / httpx)"]
        W3["Worker C (备份与 MCP / Browser)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Bridge["离线编译与闭环: ouroboros-bridge"]
        BR["Ingest + 6规则 TruthGate + UAFG v1.0 + Edmonds-Karp Min-Cut"]
        ART["4目标产物: scenario / Nginx / Envoy / defense-plan"]
        BR --> ART
    end

    subgraph Ouroboros["Ouroboros v2.0.0 核心引擎 (Go 1.22 纯标准库)"]
        L["诱捕面 -listen (REST + CustomLures + POST /mcp)"]
        S["确定性世界 (Hosts / ProgressiveMeta / 4形态 HoneyToken)"]
        E["因果引擎 (两级锁 / 256槽变更环 / 两阶段锁外 Tarpit)"]
        C["回环观测与核验 -console (snapshot / signals / verdict / verify-token)"]
        L --> S
        L --> E
        E --> C
    end

    subgraph Sinks["SOC / SOAR / 边缘联防与 CI"]
        J["JSONL 或 OCSF 2004 日志 (-log -log-format)"]
        WH["Signed Webhook v2 (-webhook -webhook-secret)"]
        SIM["ouroboros-sim (零套接字并发回归与基准)"]
    end

    ART -->|"scene.Compile 强检"| S
    W1 -->|"/.env, /openapi.json"| L
    W2 -->|"Bearer / JWT /api/v1/auth/exchange"| L
    W3 -->|"POST /mcp tools/call"| L
    E -->|"1024 异步队列"| J
    E -->|"256 异步队列 + HMAC签名"| WH
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"7/7 信号 + 跨协议 RAW 门禁"| L
```

---

## 5 分钟快速上手

### 1. 构建全部三枚二进制（要求 Go 1.22+，零外部依赖）

```bash
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

./ouroboros version
./ouroboros-bridge version
./ouroboros-sim version
# 输出示例：Ouroboros v2.0.0 go1.22.x linux/amd64
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

无需启动网络监听即可运行内置确定性 **16 步**回放（含步骤 15–16 JWT 解包与 `POST /mcp` 跨协议写后即读校验），复盘 `ARTEX-01` 与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用 OCSF `2004` 与 Signed Webhook v2）

```bash
# 校验场景、OCSF 日志格式与签名密钥参数
./ouroboros check -log-format ocsf

# 启动诱捕监听面（REST + MCP）、回环观测/核验台、OCSF 2004 日志与 Signed Webhook v2
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -webhook https://soar.internal.example/hooks/ouroboros \
  -webhook-secret "replace-with-strong-hmac-secret" \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后终端会打印仅限本机访问的观测台链接及一次性随机 Bearer 密钥（固定密钥请使用 `0600` 权限的 `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. `curl` 端到端实测：REST ↔ MCP 跨协议联防与回环核验 API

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

# 步骤 3：Worker B 用 JWT 轮换密钥（depth 1->2, revision->2）
curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TIER1_JWT}" \
  -X POST "http://127.0.0.1:8080/api/v1/secrets/${SEC_ID}/rotate" | jq .

# 步骤 4：Worker C 通过确定性 MCP JSON-RPC 2.0 (POST /mcp) 跨协议回读同一密钥（100% 写后即读一致）
curl -sS -A "mcp-client/1.0" \
  -H "Authorization: Bearer ${TIER1_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"inspect_secret\",\"arguments\":{\"secret_id\":\"${SEC_ID}\"}}}" \
  http://127.0.0.1:8080/mcp | jq .

# 步骤 5：边缘网关调用回环核验 API 实时查询 IP 裁决与跨界令牌真伪（替换 CONSOLE_KEY）
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/verdict?ip=127.0.0.1" | jq .

curl -sS -X POST -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${TIER1_JWT}\"}" \
  "http://127.0.0.1:8081/control/verify-token" | jq .
```

### 5. `ouroboros-bridge` 预渗透编译与 `ouroboros-sim` 回归压测

```bash
# 从内网预渗透报告编译 4 目标防线产物（scenario.json / nginx-defense.conf / envoy-routes.json / defense-plan.json）
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -out ./out/defense

# 零套接字并发回归与基准门禁（验证 7/7 信号召回、100% 跨协议 RAW 一致与 max_depth 滚动）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -json
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、`/openapi.json`、`/mcp` 等）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测（`/actuator/*`、`/graphql`、CMS/编码探测）、异常 MCP 探测或伪造无效令牌。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP 请求中提交了有效的 Ouroboros HoneyToken。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify` 或对应 MCP 工具）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（或新 Worker 加入战役），锁定多 Agent 协同攻击。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，确认深层诱捕生效。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v2.0.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、日志格式与引擎参数合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动诱捕监听面、回环观测/核验台与异步遥测输出 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros-bridge compile` | 编译预渗透报告为 4 类 Fail-Open 防线产物 | `-bundle`、`-report`、`-generic`、`-out`、`-strict`、`-upstream`、`-origin`（另支持 `diff`、`feedback`、`version`） |
| `ouroboros-sim` | 运行零套接字或现网 HTTP 多 Worker 并发回归与基准测试 | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-json`、`-target`（另支持 `version`） |

完整参数与生产集成实践请参阅 [Bridge 与 Sim 指南](docs/bridge.md) 及 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v2.0.0 三二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、零反击承诺、观测台鉴权、`-trust-proxy` 风险与抗 DoS 资源上界。 |
| [docs/bridge.md](docs/bridge.md) | **`ouroboros-bridge`**（UAFG v1.0 / `TG-01..06` TruthGate / Edmonds-Karp 最小割 / 4 目标发射 / 治理闭环）与 **`ouroboros-sim`** 完整工程手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、12 个 Go 包职责依赖、两级锁与两阶段 Tarpit、OCSF `2004`、Signed Webhook v2 与 `/control/verdict` 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化与 `custom_lures`/`hosts`、`ProgressiveMeta`、4 形态 HoneyToken、确定性 MCP JSON-RPC 2.0 与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 三二进制构建、全量 CLI 参数、v2.0 场景配置规范、生产部署、边缘核验 API 与 SIEM/SOAR 联动。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、16 步（含 MCP）`demo` 剧本解析与 `ouroboros-sim` CI 回归验证方法。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 14 项原创核心技术总纲与 **v2.0 已落地 vs v3.0 规划**全景对照矩阵（收口欺骗力学与边缘编排双卷专著）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
