# Ouroboros（衔尾蛇）v4.1.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 10 项 MITRE ATT&CK 映射引擎、跨协议数据面 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕（Redis RESP + PostgreSQL Wire + RFC 5321/4954 SMTP + RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、多诱饵高可用池与 L3/L4 自适应 Tarpit 零停机热重载 Fail-Open 边缘网关及 Console UI v4.1 态势平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v4.1.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v4.1.0`**，**23/23 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v4.1.0` | 核心主动防御循环蜜罐、联邦节点与离线取证 CLI：HTTP REST + MCP JSON-RPC 2.0 + 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + 深度 Git 6 路由 & 循环 S3 XML 迷宫 + 认知摩擦自适应引擎 & 合成内部 AI 网关 / RAG（5 路由、`ChannelAIGateway=21`）+ RFC 4253 SSH HASSH + Redis RESP2/RESP3（`-redis-listen`）& PostgreSQL v3.0（`-pg-listen`）+ **RFC 5321/4954 ESMTP/SMTP 凭据诱捕与 32 KiB 零外发邮件黑洞（`-smtp-listen`、`ChannelSMTP=22`）** + RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）、多节点 HMAC 威胁裁决联邦网（`-fed-*`）、离线全链路取证与 **10 项 MITRE ATT&CK 映射（含 `T1071.003`）**、`OrgMesh`、`EpochWindow`、**22 通道** 4 形态 24B HoneyToken、`CampaignMeter`、OCSF `2004` (`v4.1.0`) / Signed Webhook v2 / STIX 2.1（含 `"smtp-decoy"` 标签）/ Sigma v2 & IOC 导出 / SSE `/control/verdicts/stream`、**原生 OpenMetrics `GET /control/metrics`（50 指标族、56 条低基数时间序列）** 与 **Console UI v4.1 实时态势面板（9 格态势条）** |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v4.1.0` | 预渗透到动态防御策略与联邦集群拓扑编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 4 产物及 **可选第 5 产物 `federation-mesh.json`（`compile -nodes`，`ouroboros-mesh-v1` 零密钥全互联 + `edge_decoy_pool`）**，支持 `compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、**`preflight` 8 项离线发布前闸门（新增 `federation_mesh_optional`）**与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v4.1.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、**多诱饵一致性哈希池（`-decoy` 上限 16 节点、0-alloc Jump Consistent Hash `18.03 ns/op`、5s 冷却健康故障转移与全死才 Fail-Open）**、**L3/L4 自适应分流 Tarpit（`-tarpit-min`/`-tarpit-max` 上界 `5s`、绝不作用于正常流量、断连即刻取消）**、`atomic.Pointer[Policy]` 零停机原子策略热重载、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（15 指标族 15 序列 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v4.1.0` | 离线 **五格式**场景编译器与语义 Diff 工具（`ParseAuto` `4 MiB` 上界支持 OpenAPI 3.x / Swagger 2.0 / **HAR 1.2 零密钥剥离** / **纯词法零正则 HTTP Access Log** / 纯文本路由清单，保留路径防冲突、纯词法 `{id}` 归一化、`scene.Compile()` `<= 32 KiB` 强检与 **`ouroboros-forge diff`** 语义差异对比退出码 `0`/`1`/`2`） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v4.1.0` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（全开 **11 项专项**：6 项/战役跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PG + UDP DNS OOB + Git/S3 迷宫 + AI 网关/RAG + 双节点 HMAC 联邦同步 + **`-smtp=true`（`smtp_checks_passed`）**、7/7 信号召回与 `CampaignMeter` `ADCR` 门禁） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 多协议动态目标主动防御循环蜜罐（含多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、离线 10 项 ATT&CK 取证引擎、Redis/PostgreSQL/ESMTP SMTP 数据与邮件凭据诱捕、UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫）、离线五格式场景编译器与语义 Diff、支持多诱饵高可用池与 L3/L4 Tarpit 的零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编译器、Console UI v4.1 态势平台、原生 65 族 OpenMetrics 总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实邮件中继、真实推理模型或反击武器** | 纯内存确定性合成状态，零真实 LLM 推理、零外发邮件（SMTP `DATA` 严格 `32 KiB` 内存黑洞接收，永不外发/落盘）、无真实数据库/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v4.1.0）

### 1. v4.1.0 全栈跃迁：ESMTP/SMTP 凭据黑洞、Edge 高可用池与 Tarpit、Forge 五格式与 Diff、Bridge 联邦拓扑
- **纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕与零外发黑洞（`internal/smtpdecoy/`，详见 [数据面与邮件凭据诱捕手册](docs/data-decoys.md)）**：零 `internal/engine`/`regexp`/`os/exec` 依赖；`MaxLineBytes = 2048` 防 SMTP Smuggling、`MaxDataBytes = 32 KiB` 零存储黑洞接收永不外发邮件；完整支持 `EHLO`/`AUTH PLAIN` & `LOGIN`（验签 + `235` 深入诱捕）/`VRFY` & `EXPN`（按槽位幂等签发 **`ChannelSMTP = 22`** 嵌入 `[relay-key=<tok>]`）/`MAIL`/`RCPT`/`DATA`/`STARTTLS`(`454`)；由 `/.env` `SMTP_URL` 与 K8s `SecretList` `smtp_url` 自然引导，经 `-smtp-listen` 启用；联动 STIX `"smtp-decoy"`、Sigma/Forensics **第 10 项 MITRE ATT&CK `T1071.003`**、OpenMetrics `#50 ouroboros_smtp_probes_total` 与告警 `OuroborosSMTPDecoyProbed`。
- **Edge 多诱饵一致性哈希高可用池与 L3/L4 自适应 Tarpit（`ouroboros-edge v4.1.0`，详见 [Fail-Open 边缘代理指南](docs/edge-proxy.md)）**：`-decoy` 支持逗号分隔上限 **`16`** 节点，采用无锁 0-alloc Jump Consistent Hash `SelectDecoyIndex`（实测 **`18.03 ns/op, 0 allocs`**）维持战役粘性，主节点故障自动 5s 冷却并环序故障转移（`<= 64 KiB` body 重放），**仅当全池不可用时才 Fail-Open 回源**；`-tarpit-min`/`-tarpit-max`（上限 `5s`）仅对 Stage 3 影子分流施加分层抖动（`L4` 上半区间、其余下半区间），**绝不作用于 Allowlist/Virtual-Patch/正常回源**，客户端断连即刻取消；`GET /edge/metrics` 升级至 **15 族 / 15 序列**（新增 `#14 decoy_failovers`, `#15 tarpit_ms`）并配告警 `OuroborosEdgeDecoyFailoverSpike`。
- **Forge 五格式输入与语义 `diff`（`ouroboros-forge v4.1.0`，详见 [离线场景编译器指南](docs/forge.md)）**：`ParseAuto` 扩展支持 **5 种格式**——新增 **HAR 1.2 零密钥剥离**（仅凭头名推断认证，零密钥值进入 `Spec`）与 **纯词法零正则 Access Log**（Common/Combined/Nginx/Envoy + 纯词法 `{id}` 归一化）；新增 **`ouroboros-forge diff -old <a.json> -new <b.json> [-json]`** 双边 `scene.Compile()` 语义对比（退出码 `0`=无差异、`1`=有差异、`2`=错误）。
- **Bridge `-nodes` 联邦拓扑编译与 8 项 `preflight`（`ouroboros-bridge v4.1.0`，详见 [Bridge 与 Sim 指南](docs/bridge.md)）**：`compile -nodes <comma-list>` 生成第 5 产物 **`federation-mesh.json`**（`ouroboros-mesh-v1`、`<= 16` 节点、零真实密钥 `shared_key_manifest`、全互联无自环 `fed_peers` 与 `edge_decoy_pool`）；`preflight` 升级至 **8 项**离线联检（新增第 8 项 `federation_mesh_optional`）。

### 2. 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 10 项 ATT&CK 离线取证
详见权威手册 **[联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)**：
- **多节点 HMAC 威胁裁决联邦网（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包、`ouroboros-fed-v1` 恒定时间验签、`±5m` + 4096 槽 Nonce Ring、8192/10m 零分配合并表（实测 **`52.46 ns/op, 0 allocs`**）与双重防广播风暴，与 Bridge `-nodes` 及 Edge 多诱饵池无缝协同。
- **认知摩擦自适应引擎（`friction.go`, L0–L3）与合成内部 AI 网关 / 企业 RAG（`ai_gateway.go`, 5 路由）**：`ChannelAIGateway = 21`、`<= 32 KiB`（超限 `413`）、零真实推理、零输入反射、按摩擦等级逐级扩展 Runbook/`OrgMesh`/DNS 金丝雀线索。
- **离线全链路取证与 10 项 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：流式兼容 native JSONL 与 OCSF v1.1.0 `2004`（`v4.1.0`，实测 **`33.93 MB/s`**），覆盖全部 **10 项确定性 ATT&CK 规则**（`T1595`, `T1552.001`, `T1552.005`, `T1078`, `T1021.004`, `T1048.003`, `T1213`, `T1190`, `T1592`, **`T1071.003`**）与 4 种确定性输出格式（`markdown`/`json`/`sigma`/`iocs-csv`）。

### 3. 全栈多协议、外带 DNS 金丝雀、深度 Git/S3 循环迷宫与 22 通道 HoneyToken
- **纯 Go RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`，详见 [外带 DNS 与迷宫手册](docs/dns-and-labyrinth.md)）**、**深度 Git（6 路由，`ChannelGitCommit = 20`）与循环 S3 XML 迷宫（`ChannelObjectStore = 19`）**、**Redis RESP2/RESP3（`ChannelRedis = 16`）**、**PostgreSQL v3.0（`ChannelPostgres = 17`）**、**ESMTP/SMTP（`ChannelSMTP = 22`）**、**SSH HASSH**、**云 IMDS/K8s**、**MCP**、**有界 GraphQL**、**`DiagWorkflow`/SSE** 与 **4 套行业预设（`config/presets/`）**。
- **`OrgMesh` + `EpochWindow` + 22 通道（`1..22`）4 形态 24B HoneyToken**：无锁跨宽限纪元验签，跨 Worker / 跨协议兑现即刻触发 `multi_worker_correlation`（`critical` / `L4`）。

### 4. Console UI v4.1、65 族 OpenMetrics（71 序列）、20 条告警与 13 包 43 项实测基准
- **Console UI v4.1 实时态势面板**：严格 SHA-256 CSP、零外链零内联；升级 **9 格态势条**（新增 **`SMTP / ESMTP 中继`** 卡片与 `smtp_decoy` 筛选），实时 SSE 裁决流带联邦徽标，支持一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV 与 OpenMetrics 预览抽屉（50 族 / 56 序列）。
- **零依赖原生 OpenMetrics（65 族 / 71 序列）与 20 条 Prometheus 告警**：`GET /control/metrics` 升级至 **50 指标族 / 56 序列**（`880.9 ns/op, 2 allocs/op`），`GET /edge/metrics` 升级至 **15 指标族 / 15 序列**（`2.14 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **20 条告警规则（9+4+7）**。
- **23/23 有测 Go 包、全仓 18 个原生 Go `func Fuzz*`（跨 13 包）与 13 包 43 项微基准**：`ouroboros-sim v4.1.0` 全开 11 项专项 100% 通过，`ops_per_sec = 5,138.51 req/s`、`avg_est_adcr = 3,341.34×`（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (REST / Cloud IMDS & K8s / Git & S3 / AI Gateway & RAG)"]
        W2["Worker B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker C (SSH / Redis / PG / SMTP / UDP DNS OOB)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略、拓扑与五格式场景编译层 (v4.1.0)"]
        BR["ouroboros-bridge v4.1.0 (compile -nodes / -governance / preflight 8项)"]
        FG["ouroboros-forge v4.1.0 (5格式含 HAR/AccessLog + diff 退出码 0/1/2)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v4.1.0"]
        EP["4阶段管线 + 16节点一致性哈希池 + L3/L4 Tarpit + 零停机热重载"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 15族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v4.1.0 核心引擎 (Go 1.22 纯标准库 · 23/23 有测包)"]
        L["HTTP 诱捕面 -listen (REST/MCP/GraphQL/Diag/Cloud/Git & S3/AI Gateway & RAG)"]
        D["协议诱捕面 (-ssh/-redis/-pg/-smtp/-dns-listen 回调解耦)"]
        FED["多节点 HMAC 联邦网 (-fed-listen / -fed-peers, 8192表, 双重防风暴)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 22通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 认知摩擦 L0-L3 / 256槽环 / CampaignMeter / verdictHub)"]
        C["回环控制与 Console UI v4.1 :8081 (9格条 / SSE / STIX / Sigma / metrics 50族)"]
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / 离线取证 / 联防与 CI"]
        PROM["Prometheus + 20条告警规则 (65族/71序列 共享回环 Scrape)"]
        J["JSONL 或 OCSF 2004 v4.1.0 (-log)"]
        FOR["ouroboros forensics (10项 MITRE ATT&CK 含 T1071.003 -> MD/JSON/Sigma/CSV)"]
        WH["Signed Webhook v2 (-webhook)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 + Sigma v2 + IOC JSON/CSV)"]
        SIM["ouroboros-sim v4.1.0 (11项专项 + 18 Fuzz + 43 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"defense-plan.json + edge_decoy_pool (8项 preflight)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    W1 --> EP
    W2 --> EP
    W3 -->|"TCP SSH/Redis/PG/SMTP + UDP DNS OOB"| D
    EP -->|"L3/L4 静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列"| J
    J -->|"离线流式取证"| FOR
    E -->|"256 异步队列 + HMAC签名"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"11项专项 + 7/7 信号 + ADCR"| L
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v4.1.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v4.1.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用全协议诱捕含 `-smtp-listen`、多节点 HMAC 联邦与 OCSF `2004`）

```bash
umask 077 && openssl rand -hex 32 > ./fed.key && chmod 0600 ./fed.key
./ouroboros check -epoch-interval 1h -epoch-grace 2 -log-format ocsf

./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -dns-listen 127.0.0.1:5353 \
  -smtp-listen 127.0.0.1:2525 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -console 127.0.0.1:8081 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后终端打印仅限本机访问的 **Console UI v4.1** 链接（9 格态势条含 `SMTP / ESMTP 中继`、联邦来源徽标、STIX/Sigma/IOC 一键导出与 50 族 OpenMetrics 实时预览抽屉）及一次性随机 Bearer 密钥（固定密钥请使用 `0600` `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. 五格式 Forge、语义 Diff、Bridge `-nodes` 拓扑、Edge 多诱饵池、11 项 Sim、18 Fuzz 与 43 基准

```bash
# 1) 从 HAR 1.2（零密钥剥离）或 Access Log 离线编译场景并语义对比（退出码 0/1/2）
./ouroboros-forge compile -input internal/forge/testdata/sample.har -domain corp-api.internal -enable-org-mesh -out ./har-scene.json
./ouroboros-forge compile -input internal/forge/testdata/sample-access.log -domain corp-api.internal -enable-org-mesh -out ./log-scene.json
./ouroboros-forge diff -old ./har-scene.json -new ./log-scene.json -json

# 2) 从预渗透报告编译 4+1 产物（含 federation-mesh.json）并执行 8 项离线 Preflight 闸门
./ouroboros-bridge compile \
  -bundle internal/bridge/testdata/sample.bundle.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -json

# 3) 启动多诱饵高可用池与 L3/L4 自适应 Tarpit 边缘代理（15 族 OpenMetrics）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge serve -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense -tarpit-min 200ms -tarpit-max 1200ms -admin 127.0.0.1:8001

# 4) 离线全链路取证与 10 项 MITRE ATT&CK 映射（含 T1071.003）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md

# 5) v4.1.0 全栈 11 项专项并发回归（含 -smtp=true）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -smtp=true -json

# 6) 23/23 包竞态回归、13 包 43 项微基准与全仓 18 个原生 Go func Fuzz*（跨 13 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...
go test -fuzz=FuzzExtractRawToken          -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken           -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario          -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser            -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor     -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest         -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope       -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest          -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket            -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH    -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser          -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol           -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzSMTPWireParser           -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzForgeParseAuto           -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad           -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle      -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview             -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp`、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/*` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **22 通道** `1..22`，新增 **`22=smtp`**）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、**ESMTP/SMTP**、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / **ESMTP/SMTP** / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/AI 网关 ↔ Redis/PostgreSQL/**SMTP**/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain` 并经 HMAC 联邦同步至全集群。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap` 并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v4.1.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志格式与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动多协议/AI 网关/云原生/迷宫诱捕面、可选 SSH/Redis/PG/**SMTP**/UDP DNS 诱捕器、可选多节点 HMAC 联邦、Console UI v4.1 回环台（50 族 OpenMetrics `/control/metrics` 及 Sigma/IOC 导出）与异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-ssh-listen`、`-redis-listen`、`-pg-listen`、**`-smtp-listen`**、`-dns-listen`、`-fed-listen`、`-fed-peers`、`-fed-key-file`、`-node-id`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004` 日志、执行 **10 项 MITRE ATT&CK 映射（含 `T1071.003`）**与 ADCR 复盘并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / **HAR 1.2** / **Access Log** / Routes）与语义 **`diff`**（`v4.1.0`） | `compile -input [-format auto\|openapi\|swagger\|har\|accesslog\|routes] ...`；`inspect -input [-format] [-json]`；**`diff -old -new [-json]`**；`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v4.1.0`：多诱饵池 `1..16`、L3/L4 自适应 Tarpit、零停机热重载与 **15 族** `/edge/metrics`） | `-listen`、`-origin`、**`-decoy <url[,url...]>`**、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、**`-tarpit-min`**、**`-tarpit-max`**、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场与可选 **`-nodes` 联邦拓扑**）、差异合并退场、**8 项**离线 `preflight` 联检与遥测 `feedback`（`v4.1.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-nodes] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行进程内或现网 HTTP 多 Worker 并发回归与基准测试（`v4.1.0`，全开 **11 项专项**） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、`-redis`、`-pg`、`-dns`、`-labyrinth`、`-ai-gateway`、`-federation`、**`-smtp`**、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v4.1.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、SMTP 32 KiB 零外发黑洞、Edge 多诱饵池与 Tarpit 边界、Forge HAR 零密钥剥离、多节点 HMAC 联邦防护、Console UI v4.1 CSP、OpenMetrics 65 族低基数红线与全仓 **18 个原生 Go `func Fuzz*`** 验证。 |
| [docs/data-decoys.md](docs/data-decoys.md) | **v4.1.0 数据面与邮件凭据诱捕手册**：Redis RESP2/RESP3（`internal/redisdecoy`）、PostgreSQL v3.0（`internal/pgdecoy`）与 **RFC 5321/4954 ESMTP/SMTP 凭据及零外发黑洞诱捕（`internal/smtpdecoy`, `ChannelSMTP=22`）**完整工程规范。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | **v4.1.0 `ouroboros-edge` 权威指南**：多诱饵一致性哈希高可用池（`1..16` 节点 + 5s 冷却故障转移）、L3/L4 自适应分流 Tarpit（`<= 5s`）、零停机原子策略热重载与 **15 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | **v4.1.0 `ouroboros-forge` 权威指南**：**5 格式**离线摄入（OpenAPI / Swagger / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`ouroboros-forge diff` 语义对比（`0`/`1`/`2`）与 `FuzzForgeParseHARAndAccessLog`。 |
| [docs/bridge.md](docs/bridge.md) | **v4.1.0 `ouroboros-bridge` & `ouroboros-sim` 权威指南**：`compile -nodes` 零密钥联邦拓扑 `federation-mesh.json`、**8 项 `preflight`**（含 `federation_mesh_optional`）与 `ouroboros-sim` 全开 **11 项专项（含 `-smtp`）**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | **v4.1.0 联邦与取证权威手册**：多节点 HMAC 联邦网（联动 Bridge `-nodes` / Edge 多诱饵池）、认知摩擦自适应、合成 AI 网关/RAG 与 **10 项 MITRE ATT&CK（含 `T1071.003`）离线取证**。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2 / IOC 一键导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v4.1.0 可观测性与编排手册**：`/control/metrics`（**50 族 56 序列**）、`/edge/metrics`（**15 族 15 序列**）、Console UI v4.1（**9 格态势条**）、`deploy/` 生产编排（**20 条 Prometheus 告警**）与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v4.1.0 量化基准报告**：实测硬件元数据、可复现命令、**13 包 43 项微基准**、`ouroboros-sim v4.1.0` 全开 11 项实测（`5,138.51 req/s`、`ADCR = 3,341.34×`）及 ARTEX 延迟预算对照。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**23/23 有测 Go 包**与严格无环 Import DAG、三级锁序、反广播风暴架构、Console UI v4.1、65 族 OpenMetrics 与 OCSF `2004` (`v4.1.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**22 通道** 4 形态 HoneyToken、认知摩擦自适应、全协议诱捕路由（含 SMTP/AI 网关/迷宫/云原生/数据面/DNS）与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-smtp-listen`、`-decoy` 池、`-tarpit-*`、`-nodes`、`forge diff`）、4 套预设、`deploy/` 编排与 `v1.0..v4.0 -> v4.1.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v4.1.0` 全开 11 项、**13 包 43 项微基准**与全仓 **18 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v4.1.0 全量落地矩阵**（含 SMTP 凭据诱捕、Edge 高可用池与 Tarpit、Forge 五格式与 Diff、Bridge `-nodes` 联邦拓扑交付状态）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
