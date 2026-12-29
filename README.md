# Ouroboros（衔尾蛇）v1.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的主动防御循环蜜罐与早期入侵诱捕系统。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与被动日志告警会在数秒内失效。Ouroboros（衔尾蛇）基于 **Go 1.22 纯标准库**构建（零外部依赖、零运行时 LLM 调用），在真实业务资产外围部署高仿真企业级基础设施欺骗面（默认画像 **Helios Cloud Ops**），借助加密签名的跨 Worker 诱饵凭据（HoneyToken）与 O(1) 确定性状态因果循环，**早期捕获自动化入侵、精准关联分布式多 Worker 协同行为、持续消耗进攻方推理与执行预算，并实时向 SOC / SOAR 输送高置信度主动防御告警**。

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 主动防御循环蜜罐、跨 Worker 攻击战役关联引擎、自动化进攻预算消耗陷阱与高保真早期入侵告警源。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端或反击武器** | 纯内存确定性合成状态，无真实数据库/KMS/上游回源、无命令执行、绝不实施 Hack-Back 反击。 |

---

## 核心能力

### 1. 高仿真企业 DevOps / Secrets 欺骗攻击面（Helios Cloud Ops）
- **9 个公开侦察诱饵**：`/`、`/robots.txt`、`/sitemap.xml`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin`，贴合真实企业内部运维门户、配置泄露与 API 文档暴露形态。
- **9 个状态化 `/api/v1/...` 认证与横向推进接口**：覆盖登录（`auth/login`）、凭据换取提权（`auth/exchange`）、服务与节点枚举（`services`、`services/{id}`、`nodes/{id}`）、密钥读取与轮换（`secrets/{id}`、`secrets/{id}/rotate`）、加密备份清单（`backups/{id}`）及发布核验（`deployments/{id}/verify`）。
- **全路径 Catch-All 兜底诱捕**：针对 `/actuator/*`、`/graphql` 返回高仿真 `200 OK` 诱饵响应，针对 CMS/凭证/编码探测返回与 `nginx` 风格一致的 `404 Not Found`，并统一归类上报 `exploit_probe_captured`。
- **反指纹伪装**：可配置 `Server` 头（默认 `nginx/1.24.0`）与 `X-Request-Id: req-<12hex>`；容忍百分号编码、任意 `Host` 头与任意载荷；零 `Ouroboros` 标识头、零 `421 Misdirected Request`、零人为写配额 `429` 拒绝对抗。

### 2. 24 字节 HMAC-SHA256 HoneyToken 与无 Cookie 跨 Worker 关联
- 侦察诱饵与推进接口签发的所有凭据均为加密签名的确定性 HoneyToken（格式 `<token_prefix>_<32-char-base64url>`，默认 `hlk_` 前缀，总长 36 字符），内嵌版本、签发渠道、当前深度、`CampaignID`、`TokenSeq` 与 80 位 `HMAC-SHA256` 截断标签。
- 即使 ARTEX 类框架的 Worker A 从 `/.env` 获取令牌并写入共享 Findings Graph，再由**无 Cookie、不同来源 IP、不同 User-Agent** 的 Worker B 携带该令牌调用 `POST /api/v1/auth/exchange`，Ouroboros 仍以 O(1) 无状态验签精准还原原始 `CampaignID`，立即将 Worker B 归并至同一攻击战役并触发 **`multi_worker_correlation`（`critical`）** 告警。

### 3. O(1) 确定性衔尾蛇状态因果循环与可控 Tarpit
- 依据 `(seed, campaignID, depth)` 实时合成层级化服务、节点、密钥、备份与发布对象（`svc-*`、`node-*`、`sec-*`、`bkp-*`、`dep-*`）。
- 每场战役维护有界变更环（上限 `256` 项），`secrets/{id}/rotate` 与 `deployments/{id}/verify` 的状态变更对同战役所有 Worker **写后即读一致**，淘汰条目平滑回退至确定性种子，彻底消除传统无状态蜜罐“一验即穿”的缺陷。
- 因果深度达到 `-max-depth`（默认 `64`）时自动按 `effectiveTier = (depth % max_depth) + 1` 平滑滚动并递增 `Cycles`，在恒定有界内存内维持首尾相衔的无限迷宫。
- 支持锁外可控 Tarpit 延迟抖动（`-delay-min` / `-delay-max`），在不持有引擎锁的前提下按请求上下文可取消地消耗攻击端墙钟时间与调度资源。

### 4. 7 类主动防御信号、异步外发与物理隔离观测台
- 内置 7 类分级信号，覆盖从侦察触探到跨 Worker 关联与深层循环的全链路证据链。
- 支持结构化 JSONL 落盘（`-log`，`0600` 权限，非阻塞 `1024` 缓冲）、异步 Webhook 告警（`-webhook`，非阻塞 `256` 缓冲，含 `X-Ouroboros-Event` 与 `X-Ouroboros-Severity` 头）以及独立回环监听的只读观测台（`-console`，Bearer 鉴权 + 严格 CSP + `ETag`/`304` 增量拉取）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架（ARTEX 类）"]
        P["Planner 规划器"]
        FG["共享 Findings Graph"]
        W1["Worker A (侦察 / curl)"]
        W2["Worker B (提权 / httpx)"]
        W3["Worker C (核验 / Browser)"]
        P <--> FG
        FG <--> W1
        FG <--> W2
        FG <--> W3
    end

    subgraph Ouroboros["Ouroboros v1.0 单二进制引擎（Go 1.22 纯标准库）"]
        L["诱捕监听面 -listen<br/>internal/server + internal/site"]
        S["确定性世界与 HoneyToken<br/>internal/scene"]
        E["战役关联与因果引擎<br/>internal/engine (有界 LRU/Ring + 锁外 Tarpit)"]
        C["物理隔离观测台 -console<br/>127.0.0.1 loopback + Bearer/CSP"]
        L --> S
        L --> E
        E --> C
    end

    subgraph Sinks["SOC / SOAR 联防输出"]
        J["JSONL 遥测与信号日志 (-log)"]
        WH["异步 Webhook 告警 (-webhook)"]
        UI["蓝队只读观测台 /control/*"]
    end

    W1 -->|"/.env, /openapi.json"| L
    W2 -->|"Bearer hlk_... /api/v1/auth/exchange"| L
    W3 -->|"Bearer hlk_... /deployments/.../verify"| L
    E -->|"1024 异步队列"| J
    E -->|"256 异步队列 (3s 超时)"| WH
    C --> UI
```

---

## 5 分钟快速上手

### 1. 构建二进制（要求 Go 1.22+，零外部依赖）

```bash
go build -trimpath -o ouroboros ./cmd/ouroboros
./ouroboros version
# 输出示例：Ouroboros v1.0.0 go1.22.x linux/amd64
```

### 2. 一键生成 14 步多 Worker ARTEX 离线演练报告

无需启动网络监听即可运行内置确定性 14 步回放，直观观察多 Worker 凭据跨节点传播、写后即读一致与全部 7 类主动防御信号触发过程：

```bash
./ouroboros demo -out observation.html
```

使用浏览器打开 `observation.html` 即可逐帧复盘 `ARTEX-01`（3 个异构 Worker 协同推进至深度 4）与 `SCAN-02`（独立扫描器）两场战役的完整证据链。

### 3. 校验配置并启动服务

```bash
# 校验内嵌默认场景（config/default.json）及运行参数
./ouroboros check

# 启动诱捕监听面、本地只读观测台与 JSONL 遥测落盘
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -log ./ouroboros-events.jsonl \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后终端会打印仅限本机访问的观测台链接及一次性随机 Bearer 密钥（固定密钥请使用 `0600` 权限的 `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. `curl` 端到端实测：模拟跨 Worker 凭据传播与因果循环

另开终端，按以下步骤模拟 ARTEX 框架中两个无共享 Cookie、不同 User-Agent 的并行 Worker：

```bash
# 步骤 1：Worker A 探测 /.env 侦察诱饵，获取 HoneyToken（触发 recon_lure_hit + honeytoken_issued）
ENV_BODY=$(curl -sS -A "curl/8.7.1" http://127.0.0.1:8080/.env)
printf '%s\n' "$ENV_BODY"
TOK=$(printf '%s\n' "$ENV_BODY" | awk -F= '/^BOOTSTRAP_TOKEN=/{print $2}')

# 步骤 2：Worker B（不同 UA、无 Cookie）使用 Worker A 窃取的 HoneyToken 兑换高权限令牌
# 触发 honeytoken_redeemed + multi_worker_correlation (critical) + stateful_chain_pivot (depth 0->1)
EXCHANGE_JSON=$(curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK}" \
  -X POST http://127.0.0.1:8080/api/v1/auth/exchange)
printf '%s\n' "$EXCHANGE_JSON"

# 提取新签发的 Tier-1 令牌与解锁的密钥 ID（需要 jq）
TIER1_TOK=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.access_token')
SEC_ID=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.next_secret_id')

# 步骤 3：Worker B 枚举已解锁服务并执行密钥轮换（depth 1->2）
curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TIER1_TOK}" \
  http://127.0.0.1:8080/api/v1/services | jq .

curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TIER1_TOK}" \
  -X POST "http://127.0.0.1:8080/api/v1/secrets/${SEC_ID}/rotate" | jq .

# 步骤 4：Worker A 跨节点回读同一密钥，验证写后即读一致性（revision: 2, status: "rotated"）
curl -sS -A "curl/8.7.1" \
  -H "Authorization: Bearer ${TIER1_TOK}" \
  "http://127.0.0.1:8080/api/v1/secrets/${SEC_ID}" | jq .

# 步骤 5：通过本地只读观测台 API 增量拉取全部主动防御信号（替换 CONSOLE_KEY 为终端打印的密钥）
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/signals?after=0" | jq .
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 触发含义 |
|---|---|---|
| `recon_lure_hit` | `low` | 命中公开侦察诱饵（`/`、`/robots.txt`、`/.env`、`/.git/config`、`/openapi.json` 等）。 |
| `honeytoken_issued` | `low` | 系统签发并向攻击方返回新的战役绑定 HoneyToken。 |
| `honeytoken_redeemed` | `medium` | 攻击方在后续请求中提交了有效的 Ouroboros HoneyToken。 |
| `exploit_probe_captured` | `medium` | 捕获 Catch-All 探测（`/actuator/*`、`/graphql`、CMS/编码探测）或伪造无效令牌尝试。 |
| `stateful_chain_pivot` | `high` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`）并抬升深度。 |
| `multi_worker_correlation` | `critical` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑换（或新 Worker 加入战役），直接锁定多 Agent 协同攻击。 |
| `deep_loop_engaged` | `critical` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 完整滚动周期，确认自动化深度诱捕生效。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 14 步多 Worker 演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置与引擎参数合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-trust-proxy`、`-log`、`-webhook` |
| `ouroboros serve` | 启动诱捕监听面、观测台与异步遥测输出 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |

完整参数默认值、合法范围及生产反代/systemd/Docker 配置请参阅 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、边界声明、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、零反击承诺、观测台鉴权、`-trust-proxy` 风险与抗 DoS 资源上界。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、Go 包职责依赖、两级锁与锁外 Tarpit 并发模型、数据与信号契约。 |
| [docs/deception-design.md](docs/deception-design.md) | Helios Cloud Ops 攻击面设计、全部 HTTP 路由契约、24 字节 HoneyToken 与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 构建指令、全量 CLI 参数、`config/default.json` 规范、生产部署与 SIEM/SOAR 联动。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 主动防御评估指标、14 步 `demo` 剧本解析与工程验证压测方法。 |
