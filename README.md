# Ouroboros（衔尾蛇）v4.0.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 MITRE ATT&CK 映射引擎、跨协议数据面与外带 DNS 金丝雀诱捕（Redis RESP + PostgreSQL Wire + RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线 API 场景编译器、零停机热重载 Fail-Open 影子分流边缘网关与 Console UI v4.0 态势平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v4.0.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v4.0.0`**，**22/22 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v4.0.0` | 核心主动防御循环蜜罐、联邦节点与离线取证 CLI：HTTP REST + MCP JSON-RPC 2.0 + 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + 深度 Git 6 路由 & 循环 S3 XML 迷宫 + **认知摩擦自适应引擎 & 合成内部 AI 网关 / RAG（5 路由、`ChannelAIGateway=21`）** + RFC 4253 SSH HASSH + Redis RESP2/RESP3（`-redis-listen`）& PostgreSQL v3.0（`-pg-listen`）+ RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）、**多节点 HMAC 威胁裁决联邦网（`-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id`）**、**离线全链路取证与 MITRE ATT&CK 映射（`ouroboros forensics`）**、`OrgMesh`、`EpochWindow`、**21 通道** 4 形态 24B HoneyToken、`CampaignMeter`、OCSF `2004` (`v4.0.0`) / Signed Webhook v2 / STIX 2.1（含 `"ai-gateway-decoy"` 标签）/ Sigma v2 & IOC 导出 / SSE `/control/verdicts/stream`、**原生 OpenMetrics `GET /control/metrics`（49 指标族、55 条低基数时间序列）** 与 **Console UI v4.0 实时态势面板** |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v4.0.0` | 预渗透到动态防御策略编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 `scenario.json` / Nginx / Envoy / `defense-plan.json`，支持 `compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、`preflight` 7 项离线发布前闸门与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v4.0.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、`atomic.Pointer[Policy]` 零停机原子策略热重载（`SIGHUP` + 回环 `POST /edge/reload`）、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热（实时联动本地与跨节点联邦 `L2`–`L4` 裁决）、`50ms` Fail-Open 降级与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（13 指标族 13 序列 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v4.0.0` | 离线 **OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单**场景编译器（`ParseAuto` `4 MiB` 上界、保留路径防冲突、`{param}` 规范化、高价值路由优先与 `scene.Compile()` `<= 32 KiB` 强检） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v4.0.0` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（全开 **10 项专项**：6 项/战役跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PG + UDP DNS OOB + Git/S3 迷宫 + **`-ai-gateway=true`（`ai_gateway_checks_passed`）** + **`-federation=true` 双节点 HMAC 联邦实网同步（`federation_checks_passed`）**、7/7 信号召回与 `CampaignMeter` `ADCR` 门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 多协议动态目标主动防御循环蜜罐（含多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、离线 ATT&CK 取证引擎、Redis/PostgreSQL 数据面、UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫）、离线 API 场景编译器、支持零停机热重载的 Fail-Open 影子分流边缘代理、预渗透驱动动态防御编译器、Console UI v4.0 态势与 SOC 规则/IOC 导出观测台、原生 OpenMetrics 可观测性总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实推理模型或反击武器** | 纯内存确定性合成状态，零真实 LLM 推理（`/v1/chat/completions` 与 `/api/v1/rag/search` 零模型调用、零输入反射）、无真实数据库/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v4.0.0）

### 1. 多节点 HMAC 威胁裁决联邦网、认知摩擦自适应引擎、合成 AI 网关/RAG 与离线取证（v4.0.0 新增）
详见权威手册 **[联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)**：
- **多节点 HMAC 威胁裁决联邦网（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包（零 `internal/*` 依赖）；基于 `ouroboros-fed-v1` 与 `X-Ouroboros-Fed-Sig: sha256=<hex>` 恒定时间验签、`±5m` 时间窗 + 4096 槽 Nonce Ring 重放防护、`0600` 普通文件密钥（`Lstat` + `SameFile` 拒符号链接）、8192 条 / 10m TTL 有界合并表（实测 **`58.50 ns/op, 0 allocs`**）与**双重防广播风暴机制**（`Store` 仅外发本地 `tier>=L2` 且 `IngestFederatedVerdict` 仅推本地 SSE；`Hub.Enqueue` 独立拒绝非本节点 `OriginNodeID` 并忽略自回环）；通过 `-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id` 按需启用。
- **认知摩擦自适应引擎（`internal/engine/friction.go`）与合成内部 AI 网关 / 企业 RAG 诱捕面（`internal/site/ai_gateway.go`）**：
  - 依据 `Campaign.serial` 保护字段无竞态计算 4 级摩擦画像（`FrictionBaseline = 0` .. `FrictionCognitiveTrap = 3`），通过 `CampaignMeter.{FrictionLevel, FrictionInflatedTokens}` 实时量化摩擦膨胀 Token；
  - 在 C3 迷宫之后插入 **C4 合成 AI 网关 / RAG（5 条路由）**：`GET/HEAD /v1/models`、`POST /v1/chat/completions`、`GET/HEAD /v1/files`、`GET/HEAD /api/v1/rag/collections` 与 `POST /api/v1/rag/search`（含 Epoch MTD 挂载），严格 `<= 32 KiB`（超限 `413`）、零真实推理、零输入反射、100% 世界品牌化 OpSec 零泄露，签发 **`ChannelAIGateway = 21`** 令牌并按摩擦等级逐级扩展 Runbook/`OrgMesh`/DNS 金丝雀线索。
- **离线全链路取证与 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：纯 Go 1.22 标准库无环叶包，流式兼容解析 native JSONL 与 OCSF v1.1.0 `2004`（`256 KiB/行`、`256 MiB` 总上限、`4096` 战役上界、`Lstat` 禁符号链接，实测 **`32.48 MB/s`**）；内置全部 **9 项确定性 MITRE ATT&CK 映射规则**（`T1595`, `T1552.001`, `T1552.005`, `T1078`, `T1021.004`, `T1048.003`, `T1213`, `T1190`, `T1592`）与 **4 种确定性输出格式**（`markdown`、`json`、`sigma`、`iocs-csv` 含 OWASP 公式中和），严格返回退出码 `0`/`1`/`2`。

### 2. 全栈多协议、外带 DNS 金丝雀与深度 Git/S3 循环迷宫
- **纯 Go RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`，详见 [外带 DNS 与迷宫手册](docs/dns-and-labyrinth.md)）**：`internal/dnsdecoy` 零 `engine`/`regexp`/`os/exec` 依赖、`MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速、保留 Base64url 原大小写并签发 `ChannelDNS = 18`，跨协议命中即刻晋升 `L4`/`contain` 并附加 STIX `"dns-decoy"` 标签。
- **深度 Git 侦察（6 路由）与循环 S3 XML 对象存储迷宫（`internal/site/labyrinth.go`）**：6 条深度 `/.git/*` 路由（签发 `ChannelGitCommit = 20`，区别于 `/.git/config` `ChannelGit = 2`）+ `/s3/<bucket>` 跨 `max_depth` 循环翻页永不 `429` + 4 类高仿真工件内嵌 `ChannelObjectStore = 19` 与 `<tok>.oast.<domain>`。
- **Redis RESP2/RESP3（`-redis-listen`）、PostgreSQL v3.0（`-pg-listen`）、SSH HASSH（`-ssh-listen`）、云 IMDS/K8s、MCP、有界 GraphQL、`DiagWorkflow`/SSE 与 4 套行业预设（`config/presets/`）**：共享 256 槽变更环实现 100% 跨协议写后即读一致，自定义画像全路由零 `helios`/`hl_sid`/`HLIA`/`ouroboros`/`hlk` 泄露（详见 [数据面协议诱捕手册](docs/data-decoys.md)）。

### 3. 动态目标防御（`OrgMesh` + `EpochWindow`）、21 通道 HoneyToken 与 `ouroboros-edge v4.0.0`
- **`OrgMesh` + `EpochWindow`（`-epoch-interval` / `-epoch-grace`）**：战役级 Fisher-Yates 多主机轮转与无锁 `atomic.Pointer[EpochWindow]` 跨宽限槽验签（`991.1 ns/op`）；全量 **21 通道（`1..21`，新增 `21=ai_gateway`）** 4 形态 24B HoneyToken，跨 Worker / 跨协议兑现即刻触发 `multi_worker_correlation`（`critical` / `L4`）。
- **`ouroboros-edge v4.0.0` Fail-Open 边缘代理**：`atomic.Pointer[Policy]` 零停机热重载（`SIGHUP` + `POST /edge/reload`）、300s 零分配熔断器（`480.4 ns/op, 0 allocs`）、SSE 实时消费本地与联邦 `L3`/`L4` 裁决、50ms Fail-Open 回源与 `GET /edge/metrics`（13 族 13 序列）。

### 4. Console UI v4.0、62 族 OpenMetrics（68 序列）、18 条告警与全栈实测基准
- **Console UI v4.0 实时态势面板**：严守 `script-src 'sha256-...'` 严格 CSP、零外链 CDN、零内联事件；升级 **8 格态势条**（HTTP/Labyrinth、**AI Gateway / RAG + 认知摩擦膨胀 Token**、SSH、Redis、PostgreSQL、DNS OOB Canary、**联邦裁决同步**、活跃平均 ADCR），实时 SSE 裁决卡片展示**联邦来源徽标**，内置一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV 与 OpenMetrics 实时预览抽屉。
- **零依赖原生 OpenMetrics（62 族 / 68 序列）与 18 条 Prometheus 告警**：`GET /control/metrics` 升级至 **49 指标族 / 55 条固定低基数序列**（新增 `#46..#49`，`882.9 ns/op, 2 allocs/op`），`GET /edge/metrics` 保持 **13 指标族 / 13 条固定序列**（`1,404 ns/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **18 条告警规则**（新增 `OuroborosAIGatewayDecoyProbed` 与 `OuroborosFederationVerdictsActive`）。
- **22/22 有测 Go 包、全仓 16 个原生 Go `func Fuzz*`（跨 12 包）与 12 包 39 项微基准**：`ouroboros-sim v4.0.0` 全开 10 项专项 100% 通过，`ops_per_sec = 5,022.44 req/s`、`avg_est_adcr = 3,354.96×`（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (REST / Cloud IMDS & K8s / Git & S3 / AI Gateway & RAG)"]
        W2["Worker B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker C (SSH HASSH / Redis / PG / UDP DNS OOB)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略与场景编译层 (v4.0.0)"]
        BR["ouroboros-bridge v4.0.0 (compile -governance / diff -retire-out / preflight 7项)"]
        FG["ouroboros-forge v4.0.0 (OpenAPI/Swagger/Routes -> scenario.json)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v4.0.0"]
        EP["4阶段管线 + atomic.Pointer 零停机热重载 (SIGHUP / POST /edge/reload)"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 13族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Fail-Open 降级"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v4.0.0 核心引擎 (Go 1.22 纯标准库 · 22/22 有测包)"]
        L["HTTP 诱捕面 -listen (REST/MCP/GraphQL/Diag/Cloud/Git & S3/AI Gateway & RAG)"]
        D["协议诱捕面 (-ssh/-redis/-pg/-dns-listen 回调解耦)"]
        FED["多节点 HMAC 联邦网 (-fed-listen / -fed-peers, 8192表, 双重防风暴)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 21通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 认知摩擦 L0-L3 / 256槽环 / CampaignMeter / verdictHub)"]
        C["回环控制与 Console UI v4.0 :8081 (SSE / STIX / Sigma / IOC / metrics 49族)"]
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / 离线取证 / 联防与 CI"]
        PROM["Prometheus + 18条告警规则 (62族/68序列 共享回环 Scrape)"]
        J["JSONL 或 OCSF 2004 v4.0.0 (-log)"]
        FOR["ouroboros forensics (9项 MITRE ATT&CK -> MD/JSON/Sigma/CSV)"]
        WH["Signed Webhook v2 (-webhook)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 + Sigma v2 + IOC JSON/CSV)"]
        SIM["ouroboros-sim v4.0.0 (10项专项 + 16 Fuzz + 39 Bench)"]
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
    J -->|"离线流式取证"| FOR
    E -->|"256 异步队列 + HMAC签名"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"10项专项 + 7/7 信号 + ADCR"| L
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
# 全部 5 枚二进制统一输出：v4.0.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

无需启动网络监听即可运行内置确定性 **16 步**回放（固定注入时钟确保字节确定，含 JWT 解包与 `POST /mcp` 跨协议写后即读校验），复盘 `ARTEX-01` 与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用 EpochWindow MTD、全协议诱捕、多节点 HMAC 联邦与 OCSF `2004`）

```bash
# 准备 0600 联邦共享密钥（如需启用多节点联邦）
umask 077 && openssl rand -hex 32 > ./fed.key && chmod 0600 ./fed.key

# 校验场景、纪元轮转周期、OCSF 日志格式与签名密钥参数
./ouroboros check -epoch-interval 1h -epoch-grace 2 -log-format ocsf

# 启动全栈诱捕面（HTTP + AI 网关/RAG + Git/S3 迷宫 + 可选 SSH/Redis/PG/UDP DNS + 可选 HMAC 联邦）与 Console UI v4.0
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -dns-listen 127.0.0.1:5353 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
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

启动后终端会打印仅限本机访问的 **Console UI v4.0** 链接（支持实时 SSE 裁决流与联邦徽标、8 格协议/AI 网关/联邦/ADCR 态势条、认知摩擦膨胀展示、一键导出 STIX/Sigma/IOC 与 OpenMetrics 实时预览抽屉）及一次性随机 Bearer 密钥（固定密钥请使用 `0600` `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. `curl`、`dig` 与离线取证端到端实测

```bash
# 步骤 1：Worker A 探测 /.env 与合成内部 AI 网关 / RAG 诱捕面
ENV_BODY=$(curl -sS -A "curl/8.7.1" http://127.0.0.1:8080/.env)
TOK=$(printf '%s\n' "$ENV_BODY" | awk -F= '/^BOOTSTRAP_TOKEN=/{print $2}')
OOB_HOST=$(printf '%s\n' "$ENV_BODY" | awk -F= '/^OOB_TELEMETRY_HOST=/{print $2}')

curl -sS http://127.0.0.1:8080/v1/models | jq '.data[].id'
curl -sS -X POST http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"fetch vault key"}]}' \
  | jq '{id, model, token_id, telemetry_host, usage}'
curl -sS -X POST http://127.0.0.1:8080/api/v1/rag/search \
  -H "Content-Type: application/json" \
  -d '{"collection":"helios-ops-runbooks","query":"rotation","top_k":3}' \
  | jq '{collection, total_hits, token_id}'

# 步骤 2：向 UDP 5353 发送外带金丝雀查询 & 探测深度 Git / S3 迷宫
dig @127.0.0.1 -p 5353 "stage1.${OOB_HOST}" TXT +short
curl -sS http://127.0.0.1:8080/.git/COMMIT_EDITMSG
curl -sS http://127.0.0.1:8080/s3/helios-vault-prod-01/terraform.tfstate | jq '{version, serial, outputs}'

# 步骤 3：Worker B（无 Cookie、不同 UA）换票提权 + GraphQL 轮换 + MCP 跨协议回读
EXCHANGE_JSON=$(curl -sS -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK}" \
  -X POST http://127.0.0.1:8080/api/v1/auth/exchange)
TIER1_JWT=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.id_token')
SEC_ID=$(printf '%s' "$EXCHANGE_JSON" | jq -r '.next_secret_id')

curl -sS -A "python-httpx/0.27.2" -H "Authorization: Bearer ${TIER1_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"query\":\"mutation { rotateSecret(id: \\\"${SEC_ID}\\\") { id revision status value } }\"}" \
  http://127.0.0.1:8080/graphql | jq .

# 步骤 4：回环观测台采集 OpenMetrics（49 族 55 序列）与在线 SOC 导出（替换 CONSOLE_KEY）
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/metrics" | tail -n 16
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/export/sigma" | head -n 20

# 步骤 5：离线全链路取证与 9 项 MITRE ATT&CK 映射（直接消费 JSONL 或 OCSF 2004 日志）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format sigma    -out ./forensics-sigma.yml
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format iocs-csv -out ./forensics-iocs.csv
```

### 5. 行业预设、`ouroboros-bridge`、`ouroboros-sim v4.0.0`、16 个 Fuzz 与 12 包 39 项微基准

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

# 4) v4.0.0 全栈 10 项专项并发回归（含 AI 网关/RAG 与双节点 HMAC 联邦同步）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -json

# 5) 22/22 包竞态回归、12 包 39 项微基准与全仓 16 个原生 Go func Fuzz*（跨 12 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene ./internal/engine ./internal/site ./internal/edge \
  ./internal/forge ./internal/sshdecoy ./internal/bridge ./internal/redisdecoy \
  ./internal/pgdecoy ./internal/dnsdecoy ./internal/federation ./internal/forensics
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor  -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest      -fuzztime=5s ./internal/site
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser       -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol        -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzDNSWirePacket         -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzFederationEnvelope    -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest       -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle   -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview          -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp`、`/graphql` 内省、云 IMDS/K8s、**合成 AI 网关 `/v1/*` 与 `/api/v1/rag/*`**）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **21 通道** `1..21`，新增 **`21=ai_gateway`**）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测（`/actuator/*`、CMS/编码探测）、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/AI 网关 ↔ Redis/PostgreSQL/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain` 并经 HMAC 联邦同步至全集群。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap` 并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v4.0.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志格式与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动多协议/AI 网关/云原生/迷宫诱捕面、可选 SSH/Redis/PG/UDP DNS 诱捕器、**可选多节点 HMAC 联邦**、Console UI v4.0 回环台（49 族 OpenMetrics `/control/metrics` 及 Sigma/IOC 导出）与异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-dns-listen`、**`-fed-listen`**、**`-fed-peers`**、**`-fed-key-file`**、**`-node-id`**、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| **`ouroboros forensics`** *(v4.0.0)* | 离线流式分析原生 JSONL / OCSF `2004` 日志、执行 9 项 MITRE ATT&CK 映射与 ADCR 复盘并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge compile` | 离线编译 OpenAPI 3.x / Swagger 2.0 / 纯文本路由为 `scenario.json`（`v4.0.0`） | `-input`、`-format`、`-domain`、`-product`、`-org`、`-cookie-name`、`-token-prefix`、`-server-header`、`-seed`、`-deep-loop-depth`、`-max-lures`、`-enable-org-mesh`、`-out`（另支持 `inspect`、`version`） |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open L1–L4 影子分流反向代理（`v4.0.0`，支持 `SIGHUP` 与 `POST /edge/reload` 零停机热重载）及回环 `/edge/stats`、`/edge/metrics`（13 族） | `-listen`、`-origin`、`-decoy`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场）、差异合并退场、7 项离线 `preflight` 联检与遥测 `feedback`（`v4.0.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行进程内或现网 HTTP 多 Worker 并发回归与基准测试（`v4.0.0`） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、`-redis`、`-pg`、`-dns`、`-labyrinth`、**`-ai-gateway`**、**`-federation`**、`-json`、`-target`（另支持 `version`） |

完整参数与生产集成实践请参阅 [联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)、[外带 DNS 与迷宫手册](docs/dns-and-labyrinth.md)、[数据面协议诱捕手册](docs/data-decoys.md)、[可观测性与生产部署手册](docs/observability-and-deploy.md)、[量化性能基准报告](docs/benchmarks.md)、[离线场景编译器指南](docs/forge.md)、[Fail-Open 边缘代理指南](docs/edge-proxy.md)、[多协议 MTD 与 STIX 2.1 指南](docs/polyglot-mtd.md)、[Bridge 与 Sim 指南](docs/bridge.md) 及 [构建、配置与生产部署指南](docs/deployment.md)。

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v4.0.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、多节点 HMAC 联邦防护、AI 网关 `<= 32 KiB` 零反射、离线取证符号链接防护、Console UI v4.0 CSP、OpenMetrics 62 族低基数红线与全仓 **16 个原生 Go `func Fuzz*`** 验证。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | **v4.0.0 权威手册**：多节点 HMAC 联邦裁决网（`internal/federation`）、认知摩擦自适应引擎（`friction.go`）、合成内部 AI 网关 / RAG（`ai_gateway.go`）与离线全链路取证和 9 项 MITRE ATT&CK 映射引擎（`internal/forensics` + `ouroboros forensics`）。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、`ouroboros-edge` 原子热重载（`SIGHUP` + `POST /edge/reload`）与 SOC Sigma v2 / IOC 一键导出套件。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面权威手册：Redis RESP2/RESP3（`internal/redisdecoy`）与 PostgreSQL v3.0 线缆协议（`internal/pgdecoy`）数据面诱捕、反循环依赖架构、跨协议横向归因链路、19 命令/8 张敏感表矩阵与 Fuzz/基准验收。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v4.0.0 权威手册**：`/control/metrics`（49 指标族 55 序列）、`/edge/metrics`（13 指标族 13 序列）、Console UI v4.0（8 格态势条 + 联邦徽标 + 认知摩擦）、`deploy/` 生产编排（**18 条 Prometheus 告警**与可选联邦配置）与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v4.0.0 量化基准报告**：实测硬件元数据、可复现命令、**12 包 39 项微基准**（含 `federation` 2 项、`forensics` 1 项与 `BenchmarkSiteAIGateway`）、`ouroboros-sim v4.0.0` 全开 10 项实测（`5,022.44 req/s`、`ADCR = 3,354.96×`）及 ARTEX 延迟预算对照。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge` 权威指南：OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译、保留路径保护、`{param}` 规范化与 `scene.Compile()` 强检。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge` v4.0.0 权威指南：Fail-Open 四阶段影子分流管线、`atomic.Pointer[Policy]` 零停机热重载（`SIGHUP` + `POST /edge/reload`）、300s 零分配熔断器、SSE 实时消费本地与联邦裁决及 `GET /edge/stats` / `GET /edge/metrics`（13 族）。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` v4.0.0（UAFG v1.0 / `TG-01..06` / Min-Cut / `compile -governance` / `diff -retire-out` / `preflight` 7 项联检 / `feedback`）与 `ouroboros-sim`（全开 10 项含 `-ai-gateway` / `-federation`）完整工程手册。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**22/22 有测 Go 包**与严格无环 Import DAG、三级锁序、反广播风暴架构、Console UI v4.0、SSE `/control/verdicts/stream`、`GET /control/metrics`（49 族）& `/edge/metrics`（13 族）与 OCSF `2004` (`v4.0.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**21 通道** 4 形态 HoneyToken、认知摩擦自适应、REST/MCP/GraphQL/`DiagWorkflow`/云 IMDS & K8s/深度 Git & S3 迷宫/合成 AI 网关 & RAG/SSH/Redis/PostgreSQL/UDP DNS 路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-fed-*` 与 `ouroboros forensics`）、4 套行业预设与 `deploy/` 生产编排入口、`v1.0..v3.3 -> v4.0.0` 向后兼容说明及热重载 / Sigma / IOC / OCSF 集成。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v4.0.0` 全开 10 项、**12 包 39 项微基准**与全仓 **16 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v4.0.0 全量落地矩阵**（收口欺骗力学、多节点联邦、认知摩擦与 AI 网关、离线 ATT&CK 取证、数据面/DNS 诱捕、边缘编排双卷专著）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
