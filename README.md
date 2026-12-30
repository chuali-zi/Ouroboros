# Ouroboros（衔尾蛇）v3.2.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐、数据面协议诱捕（Redis RESP + PostgreSQL Wire）、离线 API 场景编译器、Fail-Open 影子分流边缘网关、实时态势控制台、原生 OpenMetrics 可观测性与生产编排验证平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v3.2.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v3.2.0`**，**19/19 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v3.2.0` | 核心主动防御循环蜜罐引擎（HTTP REST + MCP JSON-RPC 2.0 + 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + RFC 4253 SSH HASSH + **Redis RESP2/RESP3（`-redis-listen`）& PostgreSQL v3.0 线缆协议（`-pg-listen`）数据面诱捕**、`OrgMesh`、`EpochWindow`、**17 通道** 4 形态 24B HoneyToken、`ProgressiveMeta`、`CampaignMeter`、OCSF `2004` (`v3.2.0`) / Signed Webhook v2 / STIX 2.1（含 `"redis-decoy"`/`"pg-decoy"` 标签）/ SSE `/control/verdicts/stream`、**原生 OpenMetrics `GET /control/metrics`（44 指标族、50 条低基数时间序列）** 与 **Console UI v3.2 实时态势面板**） |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v3.2.0` | 预渗透到动态防御策略编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 `scenario.json` / Nginx / Envoy / `defense-plan.json`，支持 `compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、`preflight` 7 项离线发布前闸门与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v3.2.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热、`50ms` Fail-Open 降级与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（11 指标族 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v3.2.0` | 离线 **OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单**场景编译器（`ParseAuto` `4 MiB` 上界、保留路径防冲突、`{param}` 规范化、高价值路由优先与 `scene.Compile()` `<= 32 KiB` 强检） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v3.2.0` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（覆盖 REST↔MCP↔GraphQL↔DiagWorkflow 6 项/战役跨协议写后即读、`-cloud=true` IMDS/K8s、**`-redis=true` & `-pg=true` 本地数据面跨协议双向归因（`redis_checks_passed` / `pg_checks_passed`）**、7/7 信号召回与 `CampaignMeter` `ADCR` 门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 多协议动态目标主动防御循环蜜罐（含 Redis/PostgreSQL 数据面诱捕）、离线 API 场景编译器、Fail-Open 影子分流边缘代理、预渗透驱动动态防御编译器、实时态势观测台、原生 OpenMetrics 可观测性总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端或反击武器** | 纯内存确定性合成状态，无真实数据库/Redis/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v3.2.0）

### 1. 全栈多协议与数据面融合欺骗：HTTP REST + MCP + GraphQL + 云 IMDS/K8s + SSH HASSH + Redis RESP + PostgreSQL Wire
- **纯 Go Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕（v3.2.0 新增，详见 [数据面协议诱捕手册](docs/data-decoys.md)）**：
  - `GET /.env` 与 K8s `SecretList` 在原样保留既有键值基础上自动投放含绑定 HoneyToken 的 `REDIS_URL` / `DATABASE_URL`（K8s Base64）；
  - **`internal/redisdecoy`（`-redis-listen`，默认关闭）**：严格零依赖 `internal/engine`，经 `VerifyToken`/`MintToken`/`OnProbe` 回调接入无锁 `EpochWindow` 与引擎归因；分配前强制校验 `MaxArgs=64`/`MaxLineBytes=4 KiB`/`MaxBulkBytes=16 KiB`/`MaxTotalCommandBytes=32 KiB`，支持 19 类命令、纯 Go DP Glob `KEYS`、循环游标状态机 `SCAN` 及敏感键幂等签发 **`ChannelRedis = 16`** HoneyToken；
  - **`internal/pgdecoy`（`-pg-listen`，默认关闭）**：同样零依赖 `internal/engine`，支持至多 1 次 `SSLRequest` 降级 `'N'`、`StartupMessage`、明文密码验签并一律放行 + 9 项 `ParameterStatus`，内置纯词法零正则 SQL 路由、**8 张世界品牌化敏感表**（`users`/`api_keys`/`secrets`/`credentials`/`deployments`/`service_accounts`/`tokens`/`sessions` 幂等签发 **`ChannelPostgres = 17`** HoneyToken）、写操作 `42501` 拒绝与事务状态机；
  - 跨协议命中立即以 `redis-client/*` / `pg-client/*` 触发 `honeytoken_redeemed` + `multi_worker_correlation` 并晋升 **`L4` / `contain`**，经锁外 SSE 毫秒级推流至 `ouroboros-edge` 与 Console UI，并在 STIX 2.1 中自动标记 `"redis-decoy"` / `"pg-decoy"`。
- **9 个公开侦察诱饵 + 4 套行业预设场景（`config/presets/`）+ `custom_lures[]` + OpSec 零泄露净化**：内置 `finops-gateway.json`、`saas-idp-mesh.json`、`ai-model-hub.json` 与 `k8s-platform-ops.json` 4 套 `OrgMesh` 预设，自定义画像全路由（含 Redis/PG）零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 指纹残留。
- **确定性合成云元数据（IMDS）与 Kubernetes API 多云诱捕面**：零宿主机/云上访问，内置 `/latest/meta-data/...`（签发 **`ChannelCloudMeta = 14`** 令牌与 JWT）及 `/api/v1/namespaces/{ns}/secrets`（签发 **`ChannelK8sAPI = 15`** Base64 `SecretList`，含 `redis_url`/`database_url`）与 `/apis/apps/v1/namespaces/{ns}/deployments`。
- **确定性 MCP JSON-RPC 2.0（`POST /mcp`、`/api/v1/mcp`、`/api/e<6hex>/mcp`）与纯 Go 有界 GraphQL（`/graphql` 等）**：无正则递归下降解析（`<= 8 KiB`、深度 `<= 6`、选择集 `<= 32`、别名 `<= 16`、词法 Token `<= 1024`），与 REST 共享 256 槽变更环实现 **100% 跨协议写后即读一致**。
- **4 态纯内存 `DiagWorkflow` + 4 帧 SSE 日志流 & RFC 4253 SSH HASSH Tarpit（`-ssh-listen`）**：零 `os/exec`、零真实认证/Shell，全协议归并至统一战役与 `CampaignMeter`。

### 2. 动态目标防御（`OrgMesh` + `EpochWindow`）与 17 通道多形态 HoneyToken
- **`OrgMesh` 有限多主机企业拓扑**：配置 `enable_org_mesh` 自动合成 6 个 OpSec 洁净内网子域（或显式 `hosts`），通过栈分配战役级 Fisher-Yates 排列与反跨周期相邻重复步进（`stride`）轮转服务/节点主机名。
- **`EpochWindow` 动态前缀与路由轮转（`-epoch-interval` / `-epoch-grace`）**：按 HMAC-SHA256 周期派生轮转令牌前缀与 `/api/e<6hex>/...` 动态挂载点，借助无锁 `atomic.Pointer[EpochWindow]` 保留 `1..6` 个历史宽限槽（默认 `2`），HTTP、Redis 与 PostgreSQL 统一跨宽限窗无锁验签并记录 `epoch_lag`。
- **17 通道 4 形态 24B HoneyToken 与跨 Worker 关联**：支持 `bearer`、`jwt`、`api_key`（`ak_<tok>`）、`cookie` 四形态与全量 **17 通道**（`1..17`，新增 `16=redis`、`17=postgres`），跨 IP / 跨 UA / 跨协议兑现立即触发 **`multi_worker_correlation`（`critical`）**。

### 3. O(1) 因果循环、`ProgressiveMeta`、两阶段锁外 Tarpit 与 `CampaignMeter`
- 每战役 256 槽变更环同时承载密钥轮换、部署核验与 `DiagWorkflow`（`job:<id>`），触达 `-max-depth` 平滑周期滚动（零 `429` / 零 `421`）；两阶段对数正态抖动完全在锁外执行并响应 `r.Context().Done()`。
- **零额外堆分配 `CampaignMeter`**：纯值内嵌 `defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens` 与实时攻防成本不对称比 **`est_adcr`**（`ouroboros-sim v3.2.0` 实测均值达 **`3,335.68×`**，详见 **[量化性能基准报告](docs/benchmarks.md)**）。

### 4. Console UI v3.2 实时态势面板、原生 OpenMetrics、治理闭环、生产编排与全栈基准测试
- **Console UI v3.2 实时态势与一键导出（`internal/console/{page.html,app.js,style.css}`）**：严守现有 CSP（`script-src 'sha256-...'`、零外链 CDN、零内联事件），Live 模式通过 `fetch('/control/verdicts/stream', {headers: {Authorization: 'Bearer ' + key}})` `ReadableStream` 流式读取实时裁决态势流（密钥绝不进入 URL），新增 **HTTP / SSH / Redis / PostgreSQL 四协议横向移动计数卡与活跃战役平均 ADCR 摘要**、**一键导出 STIX 2.1 JSON**（`/control/export/stix21`）及 **OpenMetrics 实时预览抽屉**（`/control/metrics` `.textContent` 安全渲染 + 复制/刷新）。
- **零依赖原生 OpenMetrics / Prometheus 指标总线**：`ouroboros` 回环 **`GET /control/metrics`** 扩展至 **44 个指标族、50 条固定低基数时间序列**（末尾追加 `ouroboros_redis_probes_total` 与 `ouroboros_pg_probes_total`，锁分离采集仅 `859.9 ns/op`）；`ouroboros-edge` 回环 **`GET /edge/metrics`**（**11 个指标族**，与 `/edge/stats` 严格 1:1 同源），彻底严守防高基数红线。
- **`ouroboros-bridge v3.2.0` 治理 Auto-Retire 与 `preflight` 离线闸门**：支持 `compile -governance <file>` 自动退役、`diff -retire-out <file>` 非破坏性合并与 `preflight` **7 项确定性离线发布前联检**（详见 **[Bridge 与 Sim 指南](docs/bridge.md)**）。
- **生产编排套件（`deploy/`）与 4 套行业预设（`config/presets/`）**：交付多阶段 Distroless `Dockerfile`、共享回环 `docker-compose.yml`（预留可选 `6379`/`5432` 配置）、Prometheus 采集与 **14 条告警规则**（新增 `OuroborosRedisDecoyProbed` 与 `OuroborosPGDecoyProbed`）、硬化 `systemd` 单元、**7 份 Kubernetes Kustomize 清单**与多架构可复现发版脚本 `deploy/scripts/build-release.sh`（详见 **[可观测性与生产部署手册](docs/observability-and-deploy.md)**）。
- **19/19 有测 Go 包、全仓 11 个原生 Go `func Fuzz*` 与 9 包 31 项微基准**：全仓包含 **10 枚专用 `fuzz_test.go` 目标**（新增 `FuzzRedisRESPParser` 与 `FuzzPGWireProtocol`）连同 `internal/safejson/decode_test.go` 的 `FuzzDecodeReview` 共 **11 个 `func Fuzz*` 跨 9 个包**；9 个核心包内置 **31 项 `b.ReportAllocs()` 微基准**（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (REST / Cloud IMDS / K8s API)"]
        W2["Worker B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker C (SSH HASSH / Redis RESP / PG Wire)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略与场景编译层 (v3.2.0)"]
        BR["ouroboros-bridge v3.2.0 (compile -governance / diff -retire-out / preflight 7项联检)"]
        FG["ouroboros-forge v3.2.0 (OpenAPI/Swagger/Routes -> scenario.json)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v3.2.0"]
        EP["4阶段管线 (Allowlist -> Virtual-Patch -> Shadow-Diversion -> Origin)"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 11指标族)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Fail-Open 降级"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v3.2.0 核心引擎 (Go 1.22 纯标准库)"]
        L["HTTP 诱捕面 -listen (REST/MCP/GraphQL/Diag/Cloud IMDS & K8s)"]
        D["协议诱捕面 (-ssh-listen / -redis-listen / -pg-listen 回调解耦)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 17通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 256槽环 / CampaignMeter / verdictHub / MetricsSnapshot)"]
        C["回环控制与 Console UI v3.2 :8081 (SSE 态势 / STIX 导出 / metrics 44指标族)"]
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / SOAR / TIP 联防与 CI"]
        PROM["Prometheus + 14条告警规则 (共享回环 Scrape)"]
        J["JSONL 或 OCSF 2004 v3.2.0 (-log)"]
        WH["Signed Webhook v2 (-webhook)"]
        TIP["MISP / OpenCTI (STIX 2.1 含 redis-decoy & pg-decoy)"]
        SIM["ouroboros-sim v3.2.0 (RAW + Cloud + Redis + PG + 11 Fuzz + 31 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json"| S
    BR -->|"defense-plan.json (preflight 闸门)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    W1 --> EP
    W2 --> EP
    W3 -->|"TCP SSH/Redis/PG 横向移动"| D
    EP -->|"L3/L4 静默分流 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列"| J
    E -->|"256 异步队列 + HMAC签名"| WH
    C -->|"application/stix+json;version=2.1"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"7/7 信号 + RAW + Cloud + Redis/PG"| L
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v3.2.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

无需启动网络监听即可运行内置确定性 **16 步**回放（固定注入时钟确保字节确定，含 JWT 解包与 `POST /mcp` 跨协议写后即读校验），复盘 `ARTEX-01` 与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用 EpochWindow MTD、SSH/Redis/PostgreSQL 诱捕、OCSF `2004` 与 Signed Webhook v2）

```bash
# 校验场景、纪元轮转周期、OCSF 日志格式与签名密钥参数
./ouroboros check -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 启动全栈多协议诱捕面（HTTP + 可选 SSH / Redis RESP / PostgreSQL Wire）、Console UI v3.2 回环台与遥测下沉
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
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

启动后终端会打印仅限本机访问的 **Console UI v3.2** 链接（支持实时 SSE 裁决流、四协议横向移动计数卡、一键导出 STIX 2.1 与 OpenMetrics 实时预览抽屉）及一次性随机 Bearer 密钥（固定密钥请使用 `0600` 权限的 `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. `curl` 端到端实测：REST ↔ MCP ↔ GraphQL 跨协议联防与 STIX 2.1 导出

```bash
# 步骤 1：Worker A 探测 /.env 获取原生 HoneyToken、多形态 JWT / API Key 及 REDIS_URL / DATABASE_URL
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

# 同步支持回环 OpenMetrics（44 指标族 50 序列）、核验与 STIX 2.1 Bundle 导出
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/metrics" | head -n 20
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

### 5. 行业预设、`ouroboros-bridge` 治理与 Preflight、`ouroboros-sim`、Fuzzing 与微基准

```bash
# 1) 直接使用 4 套开箱行业预设场景（config/presets/）之一启动
./ouroboros check -scenario config/presets/finops-gateway.json -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 2) 从 OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译 OpSec 洁净场景（<= 32 KiB）
./ouroboros-forge compile \
  -input internal/forge/testdata/sample-openapi3.json \
  -domain corp-api.internal -enable-org-mesh -out ./corp-scenario.json

# 3) 从预渗透报告结合治理退场编译 4 目标产物，执行 7 项离线 Preflight 闸门并检查 Edge 策略
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -governance ./assessments/team-run-1.governance.json
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32"

# 4) v3.2.0 全栈并发回归（6 项/战役跨协议 RAW + -cloud=true + -redis=true + -pg=true + ADCR 断言）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json

# 5) 19/19 包竞态回归、9 包 31 项微基准与原生 Go 1.22 安全模糊测试（10 枚专用 fuzz_test.go 目标 + FuzzDecodeReview 共 11 个 func Fuzz* 跨 9 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene ./internal/engine ./internal/site ./internal/edge \
  ./internal/forge ./internal/sshdecoy ./internal/bridge ./internal/redisdecoy ./internal/pgdecoy
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser       -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol        -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle   -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview          -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、`/openapi.json`、`/mcp`、`/graphql` 内省、云 IMDS `/latest/meta-data/...`、K8s API 等）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **17 通道** `1..17`，含 `14=cloud_meta`、`15=k8s_api`、`16=redis`、`17=postgres`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测（`/actuator/*`、CMS/编码探测）、超界/异常 GraphQL 探测、云元数据非法方法探测（`cloud_meta_probe`）、SSH HASSH（`ssh_probe`）、**Redis（`redis_probe`）**、**PostgreSQL（`pg_probe`）**、异常 MCP 探测或伪造无效令牌。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP / GraphQL / DiagWorkflow / **Redis / PostgreSQL** 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP ↔ Redis/PostgreSQL 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击并实时晋升 `L4`/`contain`。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，确认深层诱捕生效。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v3.2.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志格式与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动多协议/云原生诱捕面、可选 SSH / Redis / PostgreSQL 协议诱捕器、Console UI v3.2 回环台（含 44 族 OpenMetrics `/control/metrics`）与异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-ssh-listen`（默认 `""`）、**`-redis-listen`（默认 `""`）**、**`-pg-listen`（默认 `""`）**、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros-forge compile` | 离线编译 OpenAPI 3.x / Swagger 2.0 / 纯文本路由为 `scenario.json`（`v3.2.0`） | `-input`、`-format`、`-domain`、`-product`、`-org`、`-cookie-name`、`-token-prefix`、`-server-header`、`-seed`、`-deep-loop-depth`、`-max-lures`、`-enable-org-mesh`、`-out`（另支持 `inspect`、`version`） |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open L1–L4 影子分流反向代理（`v3.2.0`）与回环 `/edge/stats`、`/edge/metrics` | `-listen`、`-origin`、`-decoy`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场）、差异合并退场、7 项离线 `preflight` 联检与遥测 `feedback`（`v3.2.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行进程内或现网 HTTP 多 Worker 并发回归与基准测试（`v3.2.0`） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、**`-redis`**、**`-pg`**、`-json`、`-target`（另支持 `version`） |

完整参数与生产集成实践请参阅 [数据面协议诱捕手册](docs/data-decoys.md)、[可观测性与生产部署手册](docs/observability-and-deploy.md)、[量化性能基准报告](docs/benchmarks.md)、[离线场景编译器指南](docs/forge.md)、[Fail-Open 边缘代理指南](docs/edge-proxy.md)、[多协议 MTD 与 STIX 2.1 指南](docs/polyglot-mtd.md)、[Bridge 与 Sim 指南](docs/bridge.md) 及 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v3.2.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、Redis/PG 数据面协议边界、Console UI v3.2 CSP、OpenMetrics 低基数红线、容器/`systemd`/K8s `restricted` 硬化与全仓 11 个原生 Go `func Fuzz*` 验证。 |
| [docs/data-decoys.md](docs/data-decoys.md) | **v3.2.0 权威手册**：Redis RESP2/RESP3（`internal/redisdecoy`）与 PostgreSQL v3.0 线缆协议（`internal/pgdecoy`）数据面诱捕、反循环依赖架构、跨协议横向归因链路、19 命令/8 张敏感表矩阵与 Fuzz/基准验收。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v3.2.0 权威手册**：`/control/metrics`（44 指标族 50 序列）、`/edge/metrics`（11 指标族）、Console UI v3.2 实时态势面板、`deploy/` 全套生产编排（Distroless / 共享回环 Compose / Prometheus 14 告警 / `systemd` / 7 份 K8s Kustomize / `build-release.sh`）与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v3.2.0 量化基准报告**：实测硬件元数据、可复现命令、9 包 31 项微基准（`ns/op`/`B/op`/`allocs/op`）、`ouroboros-sim` 全栈吞吐与 `ADCR = 3,335.68×` 实测、零分配关键路径与 ARTEX 防御延迟预算对照。 |
| [docs/forge.md](docs/forge.md) | **`ouroboros-forge` 权威指南**：OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译、保留路径保护、`{param}` 规范化与 `scene.Compile()` 强检。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | **`ouroboros-edge` v3.2.0 权威指南**：Fail-Open 四阶段影子分流管线、300s 零分配滑动熔断器、SSE 缓存预热、`GET /edge/stats` & `GET /edge/metrics` 与三二进制实时编排。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | **核心内核指南**：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/bridge.md](docs/bridge.md) | **`ouroboros-bridge` v3.2.0**（UAFG v1.0 / `TG-01..06` / Min-Cut / `compile -governance` 退场 / `diff -retire-out` / `preflight` 7 项联检 / `feedback` / 5 项基准与 `FuzzBridgeCompileBundle`）与 **`ouroboros-sim`**（`-redis`/`-pg`）完整工程手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、19/19 有测 Go 包与严格反循环 Import DAG、三级锁序、Console UI v3.2、SSE `/control/verdicts/stream`、`GET /control/metrics`（44 族）& `/edge/metrics`（11 族）与 OCSF `2004` (`v3.2.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、17 通道 4 形态 HoneyToken、REST/MCP/GraphQL/`DiagWorkflow`/云 IMDS & K8s/SSH/Redis/PostgreSQL 路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-redis-listen`/`-pg-listen`）、4 套行业预设与 `deploy/` 生产编排入口、`v1.0..v3.1 -> v3.2.0` 向后兼容说明及 SSE / STIX / OCSF 集成。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter`、16 步 `demo` 剧本、`ouroboros-sim -redis=true -pg=true`、9 包 31 项微基准与全仓 11 个原生 Go `func Fuzz*` 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v3.2.0 全量落地矩阵**（收口欺骗力学、数据面诱捕、Console UI v3.2 与边缘编排双卷专著）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
