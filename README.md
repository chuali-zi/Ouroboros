# Ouroboros（衔尾蛇）v3.3.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐、跨协议数据面与外带 DNS 金丝雀诱捕（Redis RESP + PostgreSQL Wire + RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线 API 场景编译器、零停机热重载 Fail-Open 影子分流边缘网关、实时态势控制台与 SOC Sigma/IOC 导出平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v3.3.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v3.3.0`**，**20/20 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v3.3.0` | 核心主动防御循环蜜罐引擎（HTTP REST + MCP JSON-RPC 2.0 + 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + **深度 Git 6 路由 & 循环 S3 XML 迷宫** + RFC 4253 SSH HASSH + Redis RESP2/RESP3（`-redis-listen`）& PostgreSQL v3.0（`-pg-listen`）+ **RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）**、`OrgMesh`、`EpochWindow`、**20 通道** 4 形态 24B HoneyToken、`ProgressiveMeta`、`CampaignMeter`、OCSF `2004` (`v3.3.0`) / Signed Webhook v2 / STIX 2.1（含 `"dns-decoy"` 标签）/ **Sigma v2 YAML & IOC JSON/CSV 一键导出** / SSE `/control/verdicts/stream`、**原生 OpenMetrics `GET /control/metrics`（45 指标族、51 条低基数时间序列）** 与 **Console UI v3.3 实时态势面板**） |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v3.3.0` | 预渗透到动态防御策略编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 `scenario.json` / Nginx / Envoy / `defense-plan.json`，支持 `compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、`preflight` 7 项离线发布前闸门与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v3.3.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、**`atomic.Pointer[Policy]` 零停机原子策略热重载（`SIGHUP` + 回环 `POST /edge/reload`）**、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热、`50ms` Fail-Open 降级与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（13 指标族 13 序列 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v3.3.0` | 离线 **OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单**场景编译器（`ParseAuto` `4 MiB` 上界、保留路径防冲突、`{param}` 规范化、高价值路由优先与 `scene.Compile()` `<= 32 KiB` 强检） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v3.3.0` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（覆盖 REST↔MCP↔GraphQL↔DiagWorkflow 6 项/战役跨协议写后即读、`-cloud=true` IMDS/K8s、`-redis=true` & `-pg=true` 数据面、**`-dns=true` UDP DNS 外带金丝雀双向归因（`dns_checks_passed`）**、**`-labyrinth=true` 深度 Git/S3 循环迷宫（`labyrinth_checks_passed`）**、7/7 信号召回与 `CampaignMeter` `ADCR` 门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 多协议动态目标主动防御循环蜜罐（含 Redis/PostgreSQL 数据面、UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫）、离线 API 场景编译器、支持零停机热重载的 Fail-Open 影子分流边缘代理、预渗透驱动动态防御编译器、实时态势与 SOC 规则/IOC 导出观测台、原生 OpenMetrics 可观测性总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端或反击武器** | 纯内存确定性合成状态，无真实数据库/Redis/DNS 上游递归/S3 存储桶/Git 仓库/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v3.3.0）

### 1. 全栈多协议、外带 DNS 金丝雀与深度 Git/S3 循环迷宫
- **纯 Go RFC 1035 UDP DNS 外带金丝雀诱饵（v3.3.0 新增，详见 [外带 DNS 与迷宫手册](docs/dns-and-labyrinth.md)）**：
  - `GET /.env`（保留全部 11 既有键，追加 `OOB_TELEMETRY_HOST=<tok>.oast.<domain>`）、深度 Git 与 S3 工件统一投放带外金丝雀域名；
  - **`internal/dnsdecoy`（`-dns-listen`，默认关闭）**：严格零依赖 `internal/engine` / `regexp` / `os/exec`；硬性反放大上界（`MaxPacketBytes = 512`、`MaxResponseBytes = 512`、栈上 `[8]uint64` 位图 + `MaxCompressionJumps = 16` 零堆分配防指针环、`ANY`/`AXFR`/`IXFR` 回 `NOTIMP`、4096 桶 LRU 每 IP 令牌桶、`QR=1`/非标/超频包静默丢弃）；保留 `RawLabels` Base64url 原大小写提取令牌与 `ExfilLabel`；全记录合成 `A`/`AAAA`/`TXT`（敏感/金丝雀签发 **`ChannelDNS = 18`** 诱导回兑 HTTP）/`SRV`/`CNAME`/`MX`/`NS`；`Serve` 严格先于 `pc.WriteTo` 回调 `OnProbe` 消除 UDP 竞态；
  - `RecordDNSProbe` 为共享 NAT/回环 IP 按 `dns-client/<exfilLabel>` 隔离 WorkerID，跨协议命中即刻晋升 **`L4` / `contain`** 并向 STIX 2.1 追加 `"dns-decoy"` 标签。
- **深度 Git 侦察与循环 S3 XML 对象存储迷宫（v3.3.0 新增，详见 [外带 DNS 与迷宫手册 §3](docs/dns-and-labyrinth.md#3-深度-git-侦察与循环-s3-xml-对象存储迷宫internalsitelabyrinthgo)）**：
  - 6 条深度 Git 路由（`/.git/HEAD`、`/.git/packed-refs`、`/.git/refs/heads/main`、`/.git/logs/HEAD`、`/.git/COMMIT_EDITMSG`、`/.git/objects/info/packs`，后两者签发 **`ChannelGitCommit = 20`**），与既有 `/.git/config`（`ChannelGit = 2`）清晰区分；
  - 循环 S3 XML 迷宫：`/s3/<bucket>` 输出标准 `ListBucketResult` v2 XML，携带合法 `?continuation-token=` 时按页推进深度跨 `max_depth` 循环翻页**永不 `429`**；`/s3/<bucket>/<key>` 合成 `terraform.tfstate`、`backups/db-dump-meta.json`、`k8s/kubeconfig.yaml`、`audit/iam-keys.json` 及兜底对象，内嵌 **`ChannelObjectStore = 19`** 与 `<tok>.oast.<domain>`，全路由零输入反射防 `..` 穿越并由 `FuzzS3ContinuationCursor` 保护。
- **纯 Go Redis RESP2/RESP3（`-redis-listen`）与 PostgreSQL v3.0（`-pg-listen`）数据面诱捕（详见 [数据面协议诱捕手册](docs/data-decoys.md)）**：零依赖 `internal/engine`，分别签发 `ChannelRedis = 16`（19 类命令 + 12 品牌键）与 `ChannelPostgres = 17`（8 张敏感表纯词法零正则、写操作恒返 `42501`）。
- **云元数据 IMDS & K8s API、MCP JSON-RPC 2.0、有界 GraphQL、4 态 `DiagWorkflow`/SSE、RFC 4253 SSH HASSH 与 4 套行业预设（`config/presets/`）**：共享 256 槽变更环实现 **100% 跨协议写后即读一致**，自定义画像全路由零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 泄露。

### 2. 动态目标防御（`OrgMesh` + `EpochWindow`）与 20 通道多形态 HoneyToken
- **`OrgMesh` 有限多主机企业拓扑**：配置 `enable_org_mesh` 自动合成 6 个 OpSec 洁净内网子域（或显式 `hosts`），通过栈分配战役级 Fisher-Yates 排列与反跨周期相邻重复步进（`stride`）轮转服务/节点主机名。
- **`EpochWindow` 动态前缀与路由轮转（`-epoch-interval` / `-epoch-grace`）**：无锁 `atomic.Pointer[EpochWindow]` 保留 `1..6` 个历史宽限槽（默认 `2`），HTTP、Redis、PostgreSQL 与 UDP DNS 统一跨宽限窗无锁验签（`986.9 ns/op`）并记录 `epoch_lag`。
- **20 通道 4 形态 24B HoneyToken 与跨 Worker 关联**：支持 `bearer`、`jwt`、`api_key`（`ak_<tok>`）、`cookie` 四形态与全量 **20 通道**（`1..20`，在既有 `ChannelGit = 2` 与 `1..17` 基础上新增 `18=dns`、`19=object_store`、`20=git_commit`），跨 IP / 跨 UA / 跨协议兑现立即触发 **`multi_worker_correlation`（`critical`）**。

### 3. `ouroboros-edge v3.3.0` 零停机原子策略热重载与 Fail-Open 边缘代理
- **`atomic.Pointer[Policy]` 热路径零锁**：`ServeHTTP` 入口单次 `pol := p.policy.Load()` 复用全 4 阶段（并发热重载实测 `21,210 ns/op`，与静态透传 `21,212 ns/op` 持平）；`reloadMu` 串行化 `ReloadPolicyFile` 防 ABA，坏策略报错时旧策略无缝保活在线，不断裂 `VerdictCache`、`Breaker` 与 SSE 流。
- **双触发重载**：独立 `syscall.SIGHUP`（`deploy/systemd/ouroboros-edge.service` 配 `ExecReload=/bin/kill -HUP $MAINPID`）与回环管理面 **`POST /edge/reload`**（全状态码 `200`/`400`/`405`/`409`/`421`），新增 `#12 ouroboros_edge_policy_reloads_total` 与 `#13 ouroboros_edge_policy_reload_errors_total` 指标及 `OuroborosEdgePolicyReloadFailed` 告警。

### 4. SOC Sigma/IOC 导出套件、Console UI v3.3、原生 OpenMetrics、生产编排与全栈基准
- **SOC 检测规则与 IOC 一键导出（v3.3.0 新增）**：回环观测台新增 3 个严守零 query + `GET` + Bearer + Same-Origin + 弱 `ETag`/`304` 端点——`GET /control/export/sigma`（纯 Go Sigma v2 YAML，确定性 UUIDv5 + 严格 `yamlQuote` 防注入）、`GET /control/export/iocs.json`（`ouroboros-ioc-v1`）与 `GET /control/export/iocs.csv`（**OWASP CSV 公式注入防护**）。
- **Console UI v3.3 实时态势面板**：严守 `script-src 'sha256-...'` 严格 CSP、零外链 CDN、零内联事件；Live 模式通过 `fetch('/control/verdicts/stream')` 消费实时裁决流（密钥不入 URL），升级 **6 格跨协议与 ADCR 态势条**（HTTP/Labyrinth、SSH、Redis、PostgreSQL、**DNS OOB Canary**、活跃平均 ADCR）并内置一键导出 STIX 2.1 / Sigma YAML / IOC JSON / IOC CSV 与 OpenMetrics 预览抽屉。
- **零依赖原生 OpenMetrics / Prometheus 指标总线与 16 条告警**：`GET /control/metrics` 扩展至 **45 指标族 / 51 条固定低基数序列**（新增 `#45 ouroboros_dns_probes_total`，`854.4 ns/op`）；`GET /edge/metrics` 扩展至 **13 指标族 / 13 条固定序列**（`1,386 ns/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **16 条告警规则**（新增 `OuroborosDNSDecoyProbed` 与 `OuroborosEdgePolicyReloadFailed`）。
- **20/20 有测 Go 包、全仓 13 个原生 Go `func Fuzz*` 与 10 包 35 项微基准**：含 **12 枚专用 `fuzz_test.go` 目标**（新增 `FuzzDNSWirePacket` 与 `FuzzS3ContinuationCursor`）连同 `FuzzDecodeReview` 共 **13 个 `func Fuzz*` 跨 10 个包**；10 包内置 **35 项微基准**，`ouroboros-sim v3.3.0` 实测 `avg_est_adcr = 3,618.06×`（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (REST / Cloud IMDS / K8s / Git & S3 迷宫)"]
        W2["Worker B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker C (SSH HASSH / Redis / PG / UDP DNS OOB)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略与场景编译层 (v3.3.0)"]
        BR["ouroboros-bridge v3.3.0 (compile -governance / diff -retire-out / preflight 7项联检)"]
        FG["ouroboros-forge v3.3.0 (OpenAPI/Swagger/Routes -> scenario.json)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v3.3.0"]
        EP["4阶段管线 + atomic.Pointer 零停机热重载 (SIGHUP / POST /edge/reload)"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 13族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Fail-Open 降级"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v3.3.0 核心引擎 (Go 1.22 纯标准库)"]
        L["HTTP 诱捕面 -listen (REST/MCP/GraphQL/Diag/Cloud/Git & S3 迷宫)"]
        D["协议诱捕面 (-ssh/-redis/-pg/-dns-listen 回调解耦)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 20通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 256槽环 / CampaignMeter / verdictHub / MetricsSnapshot)"]
        C["回环控制与 Console UI v3.3 :8081 (SSE / STIX / Sigma / IOC / metrics 45族)"]
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / SOAR / TIP 联防与 CI"]
        PROM["Prometheus + 16条告警规则 (共享回环 Scrape)"]
        J["JSONL 或 OCSF 2004 v3.3.0 (-log)"]
        WH["Signed Webhook v2 (-webhook)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 + Sigma v2 YAML + IOC JSON/CSV)"]
        SIM["ouroboros-sim v3.3.0 (RAW + Cloud + Redis/PG + DNS + Labyrinth + 13 Fuzz + 35 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json"| S
    BR -->|"defense-plan.json (preflight 闸门 + 热重载)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    W1 --> EP
    W2 --> EP
    W3 -->|"TCP SSH/Redis/PG + UDP DNS OOB"| D
    EP -->|"L3/L4 静默分流 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列"| J
    E -->|"256 异步队列 + HMAC签名"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"7/7 信号 + RAW + Cloud + Redis/PG + DNS + Labyrinth"| L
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
# 全部 5 枚二进制统一输出：v3.3.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

无需启动网络监听即可运行内置确定性 **16 步**回放（固定注入时钟确保字节确定，含 JWT 解包与 `POST /mcp` 跨协议写后即读校验），复盘 `ARTEX-01` 与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用 EpochWindow MTD、SSH/Redis/PG/UDP DNS 诱捕、OCSF `2004` 与 Signed Webhook v2）

```bash
# 校验场景、纪元轮转周期、OCSF 日志格式与签名密钥参数
./ouroboros check -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 启动全栈多协议诱捕面（HTTP + 深度 Git/S3 迷宫 + 可选 SSH / Redis / PG / UDP DNS）、Console UI v3.3 回环台与遥测下沉
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -dns-listen 127.0.0.1:5353 \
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

启动后终端会打印仅限本机访问的 **Console UI v3.3** 链接（支持实时 SSE 裁决流、6 格协议与 ADCR 态势条、一键导出 STIX 2.1 / Sigma YAML / IOC JSON / IOC CSV 与 OpenMetrics 实时预览抽屉）及一次性随机 Bearer 密钥（固定密钥请使用 `0600` 权限的 `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. `curl` & `dig` 端到端实测：跨协议联防、外带 DNS 金丝雀、Git/S3 迷宫与 SOC 导出

```bash
# 步骤 1：Worker A 探测 /.env 获取 HoneyToken、REDIS_URL / DATABASE_URL 与 OOB_TELEMETRY_HOST
ENV_BODY=$(curl -sS -A "curl/8.7.1" http://127.0.0.1:8080/.env)
TOK=$(printf '%s\n' "$ENV_BODY" | awk -F= '/^BOOTSTRAP_TOKEN=/{print $2}')
OOB_HOST=$(printf '%s\n' "$ENV_BODY" | awk -F= '/^OOB_TELEMETRY_HOST=/{print $2}')

# 步骤 2：向 UDP 5353 发送外带金丝雀查询 -> 跨协议立即晋升 L4 并签发 ChannelDNS=18 TXT 令牌
dig @127.0.0.1 -p 5353 "stage1.${OOB_HOST}" TXT +short
dig @127.0.0.1 -p 5353 "stage1.${OOB_HOST}" A +short

# 步骤 3：探测深度 Git 与循环 S3 XML 迷宫（跨 max_depth 翻页永不 429）
curl -sS http://127.0.0.1:8080/.git/COMMIT_EDITMSG
curl -sS http://127.0.0.1:8080/s3/helios-vault-prod-01 | head -n 12
curl -sS http://127.0.0.1:8080/s3/helios-vault-prod-01/terraform.tfstate | jq '{version, serial, outputs}'

# 步骤 4：Worker B（无 Cookie、不同 UA）换票提权 + GraphQL 轮换 + MCP 跨协议回读
EXCHANGE_JSON=$(curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK}" \
  -X POST http://127.0.0.1:8080/api/v1/auth/exchange)
TIER1_JWT=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.id_token')
SEC_ID=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.next_secret_id')

curl -sS -A "python-httpx/0.27.2" -H "Authorization: Bearer ${TIER1_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"query\":\"mutation { rotateSecret(id: \\\"${SEC_ID}\\\") { id revision status value } }\"}" \
  http://127.0.0.1:8080/graphql | jq .

curl -sS -A "mcp-client/1.0" -H "Authorization: Bearer ${TIER1_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"inspect_secret\",\"arguments\":{\"secret_id\":\"${SEC_ID}\"}}}" \
  http://127.0.0.1:8080/mcp | jq .

# 步骤 5：回环观测台导出 OpenMetrics（45 族 51 序列）、STIX 2.1、Sigma v2 YAML 与 IOC JSON/CSV（替换 CONSOLE_KEY）
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/metrics" | tail -n 12
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/export/sigma" | head -n 20
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/export/iocs.json" | jq '{schema_version, total}'
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/export/iocs.csv" | head -n 5
```

### 5. 行业预设、`ouroboros-bridge` 治理与热重载、`ouroboros-sim`、Fuzzing 与微基准

```bash
# 1) 直接使用 4 套开箱行业预设场景（config/presets/）之一启动
./ouroboros check -scenario config/presets/finops-gateway.json -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 2) 从 OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译 OpSec 洁净场景（<= 32 KiB）
./ouroboros-forge compile \
  -input internal/forge/testdata/sample-openapi3.json \
  -domain corp-api.internal -enable-org-mesh -out ./corp-scenario.json

# 3) 从预渗透报告编译 4 目标产物、执行 7 项离线 Preflight 闸门并零停机热重载 ouroboros-edge
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -governance ./assessments/team-run-1.governance.json
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32"
# 零停机热重载正在运行的 ouroboros-edge（二选一）：
# curl -sS -X POST http://127.0.0.1:8001/edge/reload | jq .
# systemctl reload ouroboros-edge   # 或 kill -HUP <pid>

# 4) v3.3.0 全栈并发回归（6 项/战役跨协议 RAW + Cloud + Redis/PG + UDP DNS + Git/S3 迷宫 + ADCR 断言）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true -json

# 5) 20/20 包竞态回归、10 包 35 项微基准与原生 Go 1.22 安全模糊测试（12 枚专用 fuzz_test.go 目标 + FuzzDecodeReview 共 13 个 func Fuzz* 跨 10 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene ./internal/engine ./internal/site ./internal/edge \
  ./internal/forge ./internal/sshdecoy ./internal/bridge ./internal/redisdecoy ./internal/pgdecoy ./internal/dnsdecoy
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor  -fuzztime=5s ./internal/site
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser       -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol        -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzDNSWirePacket         -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle   -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview          -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp`、`/graphql` 内省、云 IMDS `/latest/meta-data/...`、K8s API 等）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **20 通道** `1..20`，含 `14=cloud_meta`、`15=k8s_api`、`16=redis`、`17=postgres`、**`18=dns`**、**`19=object_store`**、**`20=git_commit`**）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测（`/actuator/*`、CMS/编码探测）、超界/异常 GraphQL 探测、深度 Git/S3 非法方法或畸形游标/路径探测、云元数据非法方法探测（`cloud_meta_probe`）、SSH HASSH（`ssh_probe`）、Redis（`redis_probe`）、PostgreSQL（`pg_probe`）、**UDP DNS 外带探测（`dns_probe`）**、异常 MCP 探测或伪造无效令牌。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP / GraphQL / DiagWorkflow / Redis / PostgreSQL / **UDP DNS** 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、**S3 循环翻页 `s3_list_page`** 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP ↔ Redis/PostgreSQL/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击并实时晋升 `L4`/`contain`。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含 S3 迷宫翻页滚动），确认深层诱捕生效。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v3.3.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志格式与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动多协议/云原生/迷宫诱捕面、可选 SSH/Redis/PG/UDP DNS 诱捕器、Console UI v3.3 回环台（含 45 族 OpenMetrics `/control/metrics` 及 Sigma/IOC 导出）与异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-ssh-listen`（默认 `""`）、`-redis-listen`（默认 `""`）、`-pg-listen`（默认 `""`）、**`-dns-listen`（默认 `""`）**、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros-forge compile` | 离线编译 OpenAPI 3.x / Swagger 2.0 / 纯文本路由为 `scenario.json`（`v3.3.0`） | `-input`、`-format`、`-domain`、`-product`、`-org`、`-cookie-name`、`-token-prefix`、`-server-header`、`-seed`、`-deep-loop-depth`、`-max-lures`、`-enable-org-mesh`、`-out`（另支持 `inspect`、`version`） |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open L1–L4 影子分流反向代理（`v3.3.0`，支持 `SIGHUP` 与 `POST /edge/reload` 零停机热重载）及回环 `/edge/stats`、`/edge/metrics`（13 族） | `-listen`、`-origin`、`-decoy`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场）、差异合并退场、7 项离线 `preflight` 联检与遥测 `feedback`（`v3.3.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行进程内或现网 HTTP 多 Worker 并发回归与基准测试（`v3.3.0`） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、`-redis`、`-pg`、**`-dns`**、**`-labyrinth`**、`-json`、`-target`（另支持 `version`） |

完整参数与生产集成实践请参阅 [外带 DNS 与迷宫手册](docs/dns-and-labyrinth.md)、[数据面协议诱捕手册](docs/data-decoys.md)、[可观测性与生产部署手册](docs/observability-and-deploy.md)、[量化性能基准报告](docs/benchmarks.md)、[离线场景编译器指南](docs/forge.md)、[Fail-Open 边缘代理指南](docs/edge-proxy.md)、[多协议 MTD 与 STIX 2.1 指南](docs/polyglot-mtd.md)、[Bridge 与 Sim 指南](docs/bridge.md) 及 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v3.3.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、UDP DNS 反放大与 Git/S3 防穿越、Edge 热重载与 SOC CSV 防公式注入、Console UI v3.3 CSP、OpenMetrics 低基数红线与全仓 13 个原生 Go `func Fuzz*` 验证。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | **v3.3.0 权威手册**：纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、`ouroboros-edge` 原子热重载（`SIGHUP` + `POST /edge/reload`）与 SOC Sigma v2 / IOC 一键导出套件。 |
| [docs/data-decoys.md](docs/data-decoys.md) | **数据面权威手册**：Redis RESP2/RESP3（`internal/redisdecoy`）与 PostgreSQL v3.0 线缆协议（`internal/pgdecoy`）数据面诱捕、反循环依赖架构、跨协议横向归因链路、19 命令/8 张敏感表矩阵与 Fuzz/基准验收。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v3.3.0 权威手册**：`/control/metrics`（45 指标族 51 序列）、`/edge/metrics`（13 指标族 13 序列）、Console UI v3.3（6 格协议条 + Sigma/IOC 导出）、`deploy/` 生产编排（16 条 Prometheus 告警 / `ExecReload` / `5353/udp`）与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v3.3.0 量化基准报告**：实测硬件元数据、可复现命令、10 包 35 项微基准（含 `dnsdecoy` 3 项与 `BenchmarkEdgeProxyReloadConcurrent`）、`ouroboros-sim v3.3.0` 全栈吞吐与 `ADCR = 3,618.06×` 实测及 ARTEX 延迟预算对照。 |
| [docs/forge.md](docs/forge.md) | **`ouroboros-forge` 权威指南**：OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译、保留路径保护、`{param}` 规范化与 `scene.Compile()` 强检。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | **`ouroboros-edge` v3.3.0 权威指南**：Fail-Open 四阶段影子分流管线、`atomic.Pointer[Policy]` 零停机热重载（`SIGHUP` + `POST /edge/reload`）、300s 零分配熔断器、SSE 预热与 `GET /edge/stats` / `GET /edge/metrics`（13 族）。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | **核心内核指南**：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/bridge.md](docs/bridge.md) | **`ouroboros-bridge` v3.3.0**（UAFG v1.0 / `TG-01..06` / Min-Cut / `compile -governance` / `diff -retire-out` / `preflight` 7 项联检 / `feedback` / 5 项基准与 `FuzzBridgeCompileBundle`）与 **`ouroboros-sim`**（`-redis`/`-pg`/`-dns`/`-labyrinth`）完整工程手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、20/20 有测 Go 包与严格反循环 Import DAG、三级锁序、Console UI v3.3、SSE `/control/verdicts/stream`、Sigma/IOC 导出、`GET /control/metrics`（45 族）& `/edge/metrics`（13 族）与 OCSF `2004` (`v3.3.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、20 通道 4 形态 HoneyToken、REST/MCP/GraphQL/`DiagWorkflow`/云 IMDS & K8s/深度 Git & S3 迷宫/SSH/Redis/PostgreSQL/UDP DNS 路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-dns-listen`）、4 套行业预设与 `deploy/` 生产编排入口、`v1.0..v3.2 -> v3.3.0` 向后兼容说明及热重载 / Sigma / IOC / OCSF 集成。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter`、16 步 `demo` 剧本、`ouroboros-sim -dns=true -labyrinth=true`、10 包 35 项微基准与全仓 13 个原生 Go `func Fuzz*` 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v3.3.0 全量落地矩阵**（收口欺骗力学、数据面与外带 DNS 诱捕、循环迷宫、Edge 原子热重载与 SOC 导出双卷专著）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
