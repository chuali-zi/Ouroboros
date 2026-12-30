# Ouroboros（衔尾蛇）v4.2.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的原生 TLS JA4 被动指纹与多协议动态目标（Polyglot MTD）主动防御循环蜜罐、纯 Go RFC 6455 WebSocket 双向诱捕与 `GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 10 项 MITRE ATT&CK 映射引擎、跨协议数据面 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕（Redis RESP + PostgreSQL Wire + RFC 5321/4954 SMTP + RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、原生 TLS 终结与多诱饵高可用 Fail-Open 边缘网关、CI/CD 基线回归闸门及 Console UI v4.2 态势平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v4.2.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v4.2.0`**，**24/24 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v4.2.0` | 核心主动防御循环蜜罐、原生 TLS JA4 诱捕、联邦节点与离线取证 CLI：**纯 Go 原生 HTTPS/WSS 与被动 TLS ClientHello JA4 指纹（`-tls-listen`/`-tls-cert`/`-tls-key`、`internal/tlsfp` 纯 stdlib 叶包）**、**纯 Go RFC 6455 WebSocket 双向诱捕（`/ws`、`/api/v1/ws`、`/api/e<6hex>/ws`、`ChannelWebSocket=23`）**、HTTP REST + MCP JSON-RPC 2.0（含 **`GET /mcp` 有界 3 帧 Streamable HTTP SSE**）+ 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + 深度 Git 6 路由 & 循环 S3 XML 迷宫 + 认知摩擦自适应 & 合成内部 AI 网关 / RAG（`ChannelAIGateway=21`）+ RFC 4253 SSH HASSH + Redis RESP2/RESP3（`-redis-listen`）& PostgreSQL v3.0（`-pg-listen`）+ RFC 5321/4954 ESMTP/SMTP 凭据与 32 KiB 零外发黑洞（`-smtp-listen`、`ChannelSMTP=22`）+ RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）、多节点 HMAC 联邦网（`-fed-*`）、离线全链路取证（10 项 MITRE ATT&CK + JA4 聚合）、**24/7 有界日志自动轮转（`-log-max-bytes`/`-log-max-backups` `0600` 原子轮转）与 Webhook 轻量退避重试（`50ms`/`150ms` 最多 2 次）**、**23 通道** 4 形态 24B HoneyToken、`CampaignMeter`、OCSF `2004` (`v4.2.0` + `unmapped.ja4`) / STIX 2.1（`x_ouroboros_ja4` + `"websocket-decoy"`）/ Sigma v2（`tls.ja4` + `ws_decoy`）& IOC（`type="ja4"`）导出 / SSE `/control/verdicts/stream`、**原生 OpenMetrics `GET /control/metrics`（53 指标族、59 条低基数时间序列）** 与 **Console UI v4.2 实时态势面板（11 格态势条）** |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v4.2.0` | 预渗透到动态防御策略与联邦集群拓扑编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 4 产物及可选第 5 产物 `federation-mesh.json`（`compile -nodes`，`ouroboros-mesh-v1` 零密钥全互联 + `edge_decoy_pool`），支持 `compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、`preflight` 8 项离线发布前闸门与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v4.2.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（**v4.2.0 新增原生 HTTPS 终结 `-tls-listen`/`-tls-cert`/`-tls-key`（零配置临时 ECDSA P-256 或 `0600` PEM 证书）**、Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、多诱饵一致性哈希池（`-decoy` 上限 16 节点、0-alloc Jump Consistent Hash `19.13 ns/op`、5s 冷却健康故障转移与全死才 Fail-Open）、L3/L4 自适应分流 Tarpit（`-tarpit-min`/`-tarpit-max` 上界 `5s`、绝不作用于正常流量、断连即刻取消）、`atomic.Pointer[Policy]` 零停机原子策略热重载、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（15 指标族 15 序列 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v4.2.0` | 离线 **五格式**场景编译器与语义 Diff 工具（`ParseAuto` `4 MiB` 上界支持 OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法零正则 HTTP Access Log / 纯文本路由清单，保留路径防冲突、纯词法 `{id}` 归一化、`scene.Compile()` `<= 32 KiB` 强检与 `ouroboros-forge diff` 语义差异对比退出码 `0`/`1`/`2`） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v4.2.0` | 纯 Go 多 Worker 并发基准与 **CI/CD 回归闸门**仿真器（全开 **13 项专项**：6 项/战役跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PG + UDP DNS OOB + Git/S3 迷宫 + AI 网关/RAG + 双节点 HMAC 联邦同步 + SMTP + **v4.2.0 新增 `-tls=true`（实网 `tls.Dial` JA4）与 `-ws=true`（实网 RFC 6455 + `ChannelWebSocket=23` 回兑）**，并内置 **`-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 性能与精度回归闸门**） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 原生 TLS JA4 指纹与多协议动态目标主动防御循环蜜罐（含 RFC 6455 WebSocket 双向诱捕与 `GET /mcp` SSE、24/7 日志自动轮转与 Webhook 退避重试、多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、离线 10 项 ATT&CK 取证引擎、Redis/PostgreSQL/ESMTP SMTP 数据与邮件凭据诱捕、UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫）、离线五格式场景编译器与语义 Diff、支持原生 TLS 终结与多诱饵高可用池的零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编译器、Console UI v4.2 态势平台、原生 68 族 OpenMetrics 总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实邮件中继、真实推理模型或反击武器** | 纯内存确定性合成状态，零真实 LLM 推理、零外发邮件（SMTP `DATA` 严格 `32 KiB` 内存黑洞接收，永不外发/落盘）、无真实数据库/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v4.2.0）

### 1. v4.2.0 全栈跃迁：原生 TLS JA4 指纹、RFC 6455 WebSocket & `GET /mcp` SSE、24/7 日志轮转与 CI/CD 回归闸门
详见权威手册 **[TLS JA4、WebSocket 与 24/7 韧性手册](docs/tls-ja4-and-websocket.md)**：
- **纯 Go TLS ClientHello JA4 被动指纹引擎（`internal/tlsfp/`，纯 Go 1.22 stdlib 叶包）**：零 `internal/*`/`regexp`/`os/exec` 依赖；通过 `server.Endpoint.{WrapListener,ConnContext}` + `tlsfp.WrapListener` + `prefixConn` 在 `Accept()` O(1) 零 I/O 返回真实混凝土 `*tls.Conn`（100% 兼容 Go `net/http` `r.TLS`、`Secure` Cookie 与 HTTP/2 `h2` ALPN 且免疫 Slowloris）；首次 `Read()` 有界 peek `<= 16 KiB`（`5s` 超时）剔除 RFC 8701 GREASE 并计算 36B 确定性 JA4（实测 **`710.6 ns/op, 122 B/op, 4 allocs`**）；`GenerateEphemeralCert` 零 OpSec 泄露（Org `"Internal Services"`），`LoadCertFiles` 严格 `Lstat` + `os.SameFile` + 私钥 `0600`；`ouroboros` 与 `ouroboros-edge` 同步支持 `-tls-listen`/`-tls-cert`/`-tls-key`；全链路透传至 STIX `x_ouroboros_ja4`、OCSF `v4.2.0` `unmapped.ja4`、Sigma `tls.ja4`、IOC `type="ja4"`、离线取证、`#51 ouroboros_tls_fingerprints_total` 与 Console UI v4.2。
- **纯 Go RFC 6455 WebSocket 双向诱捕与 `GET /mcp` Streamable HTTP SSE（`internal/site/{ws,mcp}.go`）**：覆盖 `/ws`、`/api/v1/ws`、`/api/e<6hex>/ws`；`MaxWSFrameBytes = 8 KiB`、`MaxWSFrames = 16`、`WSIdleTimeout = 10s`、`WSMaxDuration = 30s`；在 `Store.Execute` 释放全部锁后执行 Tarpit 与 `Hijack()` + 有界帧循环，非 Upgrade / 非 `http.Hijacker`（如 `h2`）优雅返回 `426 Upgrade Required`；严格校验客户端掩码与分配前长度（`1002`/`1009`/`1000` 关闭码），签发 **`ChannelWebSocket = 23`**（`"websocket"`）并输出零输入反射世界品牌化 `session_ready`/`telemetry_ack`；`GET /mcp` 仅当 `Accept` 含 `text/event-stream` 时返回有界 3 帧 SSE（`mcp_sse_stream`），其余非 `POST` 严格保持 `405 Allow: POST`；联动 STIX `"websocket-decoy"`、Sigma `ws_decoy`、`#52 ouroboros_websocket_sessions_total` 与告警 `OuroborosWebSocketDecoyProbed`。
- **24/7 有界日志自动轮转与 Webhook 轻量退避重试（`internal/engine/sinks.go`）**：`-log-max-bytes` 与 `-log-max-backups`（默认 `3`、上限 `16`）在单后台协程内执行 `Lstat` 防符号链接与 `0600` 原子 `.N-1 -> .N` 轮转 + `O_CREATE|O_EXCL` 新建（零 `Store.mu` 嵌套锁），联动 `#53 ouroboros_sink_log_rotations_total` 与 `OuroborosSinkLogRotationsHigh`；Webhook 对网络错误或 `5xx` 最多重试 2 次（`50ms`、`150ms`，受 `stopCtx` 控制绝不阻塞停机），`4xx` 不重试。
- **`ouroboros-sim v4.2.0` 全开 13 项专项与 CI/CD 回归闸门**：新增 `-tls=true` / `-ws=true` 实网回环校验，以及 `-baseline-out`（原子 `0644` 拒符号链接）、`-compare`、`-max-regression-pct`（默认 `40.0`）自动比对 `signal_recall`、`correlation_accuracy`、`status_429_count == 0`、`ops_per_sec` 与 `avg_est_adcr`，退化即退出 `1` 并打印结构化明细。

### 2. 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 10 项 ATT&CK 离线取证
详见权威手册 **[联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)**：
- **多节点 HMAC 威胁裁决联邦网（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包、`ouroboros-fed-v1` 恒定时间验签、`±5m` + 4096 槽 Nonce Ring、8192/10m 零分配合并表（实测 **`53.43 ns/op, 0 allocs`**）与双重防广播风暴，与 Bridge `-nodes` 及 Edge 多诱饵池无缝协同。
- **认知摩擦自适应引擎（`friction.go`, L0–L3）与合成内部 AI 网关 / 企业 RAG（`ai_gateway.go`, 5 路由）**：`ChannelAIGateway = 21`、`<= 32 KiB`（超限 `413`）、零真实推理、零输入反射、按摩擦等级逐级扩展 Runbook/`OrgMesh`/DNS 金丝雀线索。
- **离线全链路取证与 10 项 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：流式兼容 native JSONL 与 OCSF v1.1.0 `2004`（`v4.2.0`，实测 **`32.89 MB/s`**），覆盖全部 **10 项确定性 ATT&CK 规则**（含 `T1071.003`）、**TLS JA4 聚合与 WebSocket 协议识别**与 4 种确定性输出格式（`markdown`/`json`/`sigma`/`iocs-csv`）。

### 3. 全栈多协议、外带 DNS 金丝雀、深度 Git/S3 循环迷宫、高可用边缘与 23 通道 HoneyToken
- **多协议诱捕矩阵**：RFC 6455 **WebSocket（`ChannelWebSocket = 23`）**、`GET /mcp` SSE、RFC 5321/4954 **ESMTP/SMTP（`ChannelSMTP = 22`）**、RFC 1035 **UDP DNS 外带金丝雀（`ChannelDNS = 18`）**、**深度 Git（6 路由，`ChannelGitCommit = 20`）与循环 S3 XML 迷宫（`ChannelObjectStore = 19`）**、**Redis RESP2/RESP3（`ChannelRedis = 16`）**、**PostgreSQL v3.0（`ChannelPostgres = 17`）**、**SSH HASSH**、**云 IMDS/K8s**、**MCP**、**有界 GraphQL**、**`DiagWorkflow`/SSE** 与 **4 套行业预设（`config/presets/`）**。
- **Edge 多诱饵高可用池、Forge 五格式与 Bridge 联邦拓扑**：`ouroboros-edge` 支持原生 `-tls-listen`、16 节点 0-alloc 一致性哈希池（`19.13 ns/op`）、L3/L4 自适应 Tarpit 与原子热重载；`ouroboros-forge` 支持 5 格式（含 HAR 1.2 零密钥剥离 / Access Log）与语义 `diff`；`ouroboros-bridge` 支持 `-nodes` 联邦拓扑编译与 8 项 `preflight`。
- **`OrgMesh` + `EpochWindow` + 23 通道（`1..23`）4 形态 24B HoneyToken**：无锁跨宽限纪元验签（`993.1 ns/op`），跨 Worker / 跨协议兑现即刻触发 `multi_worker_correlation`（`critical` / `L4`）。

### 4. Console UI v4.2、68 族 OpenMetrics（74 序列）、22 条告警与 14 包 46 项实测基准
- **Console UI v4.2 实时态势面板**：严格 SHA-256 CSP、零外链零内联；升级 **11 格态势条**（新增 **`WebSocket 双向诱饵`** 与 **`TLS JA4 指纹`** 卡片、战役 JA4 列表、事件 `[ja4=...]` 标注及日志轮转统计），实时 SSE 裁决流带联邦徽标，支持一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV 与 OpenMetrics 预览抽屉（53 族 / 59 序列）。
- **零依赖原生 OpenMetrics（68 族 / 74 序列）与 22 条 Prometheus 告警**：`GET /control/metrics` 升级至 **53 指标族 / 59 序列**（`885.6 ns/op, 2 allocs/op`），`GET /edge/metrics` 为 **15 指标族 / 15 序列**（`2.06 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **22 条告警规则（10+5+7）**。
- **24/24 有测 Go 包、全仓 20 个原生 Go `func Fuzz*`（跨 14 包）与 14 包 46 项微基准**：`ouroboros-sim v4.2.0` 全开 13 项专项 100% 通过，`ops_per_sec = 5,330.42 req/s`、`avg_est_adcr = 3,357.77×`（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (HTTPS/WSS / Cloud IMDS & K8s / Git & S3 / AI Gateway & RAG)"]
        W2["Worker B (WebSocket / MCP SSE / GraphQL / DiagWorkflow)"]
        W3["Worker C (SSH / Redis / PG / SMTP / UDP DNS OOB)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略、拓扑与五格式场景编译层 (v4.2.0)"]
        BR["ouroboros-bridge v4.2.0 (compile -nodes / -governance / preflight 8项)"]
        FG["ouroboros-forge v4.2.0 (5格式含 HAR/AccessLog + diff 退出码 0/1/2)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v4.2.0"]
        EP["4阶段管线 + -tls-listen 原生HTTPS + 16节点一致性哈希池 + L3/L4 Tarpit + 原子热重载"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 15族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v4.2.0 核心引擎 (Go 1.22 纯标准库 · 24/24 有测包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / WebSocket / MCP SSE 诱捕面 -listen (REST/WS/MCP/GraphQL/Diag/Cloud/Git & S3/AI)"]
        D["协议诱捕面 (-ssh/-redis/-pg/-smtp/-dns-listen 回调解耦)"]
        FED["多节点 HMAC 联邦网 (-fed-listen / -fed-peers, 8192表, 双重防风暴)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 23通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 认知摩擦 L0-L3 / JA4 & WS 记账 / 256槽环 / CampaignMeter)"]
        C["回环控制与 Console UI v4.2 :8081 (11格条 / SSE / STIX / Sigma / metrics 53族)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / 离线取证 / 24/7 Sink 与 CI"]
        PROM["Prometheus + 22条告警规则 (68族/74序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (-log-max-bytes / -log-max-backups 0600, JSONL|OCSF v4.2.0)"]
        FOR["ouroboros forensics (10项 MITRE ATT&CK + JA4 聚合 -> MD/JSON/Sigma/CSV)"]
        WH["Signed Webhook v2 (-webhook, 50ms/150ms 最多2次重试)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 x_ouroboros_ja4 + Sigma tls.ja4 + IOC JSON/CSV)"]
        SIM["ouroboros-sim v4.2.0 (13项专项 + -compare 回归闸门 + 20 Fuzz + 46 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"defense-plan.json + edge_decoy_pool (8项 preflight)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    W1 --> EP
    W2 --> TLS
    W3 -->|"TCP SSH/Redis/PG/SMTP + UDP DNS OOB"| D
    EP -->|"L3/L4 静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列 + 0600 原子轮转"| J
    J -->|"离线流式取证"| FOR
    E -->|"256 异步队列 + 退避重试"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"13项专项 + 7/7 信号 + ADCR + 基线闸门"| TLS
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v4.2.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v4.2.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

```bash
./ouroboros demo -out observation.html
```

### 3. 校验配置并启动服务（启用原生 TLS JA4、WebSocket、全协议诱捕、联邦与 24/7 轮转日志）

```bash
umask 077 && openssl rand -hex 32 > ./fed.key && chmod 0600 ./fed.key
./ouroboros check -epoch-interval 1h -epoch-grace 2 -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5

./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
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
  -log-max-bytes 52428800 \
  -log-max-backups 5 \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后终端打印仅限本机访问的 **Console UI v4.2** 链接（**11 格态势条**含 `WebSocket 双向诱饵` 与 `TLS JA4 指纹`、联邦来源徽标、STIX/Sigma/IOC 一键导出与 **53 族 / 59 序列** OpenMetrics 实时预览抽屉）及一次性随机 Bearer 密钥（固定密钥请使用 `0600` `-key-file`，详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)）。

### 4. 五格式 Forge、Bridge 拓扑、原生 TLS Edge、13 项 Sim 回归闸门、20 Fuzz 与 46 基准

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

# 3) 启动带原生 HTTPS 终结与多诱饵高可用池的边缘代理（15 族 OpenMetrics）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -tls-listen 127.0.0.1:8445 \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense -tarpit-min 200ms -tarpit-max 1200ms -admin 127.0.0.1:8001

# 4) 离线全链路取证与 10 项 MITRE ATT&CK 映射（含 JA4 聚合与 WebSocket 识别）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md

# 5) v4.2.0 全栈 13 项专项并发回归与 CI/CD 基线闸门（含 -tls -ws -baseline-out -compare）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -baseline-out ./sim-baseline.json -json
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 6) 24/24 包竞态回归、14 包 46 项微基准与全仓 20 个原生 Go func Fuzz*（跨 14 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...
go test -fuzz=FuzzTLSClientHelloJA4         -fuzztime=5s ./internal/tlsfp
go test -fuzz=FuzzWSFrameParser             -fuzztime=5s ./internal/site
go test -fuzz=FuzzExtractRawToken           -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken            -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario           -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser             -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor      -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest          -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope        -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest           -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket             -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH     -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser           -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol            -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzSMTPWireParser            -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzForgeParseAuto            -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad            -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle       -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview              -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp` 与 `GET /mcp` SSE、**`/ws` / `/api/v1/ws` WebSocket 诱捕面**、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/*` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **23 通道** `1..23`，新增 **`23=websocket`**）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、ESMTP/SMTP、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / WebSocket / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / ESMTP/SMTP / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/WebSocket/AI 网关 ↔ Redis/PostgreSQL/SMTP/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain` 并经 HMAC 联邦同步至全集群。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap` 并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v4.2.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、**`-log-max-bytes`**、**`-log-max-backups`**、`-webhook`、`-webhook-secret` |
| `ouroboros serve` | 启动 HTTP/WebSocket/MCP SSE/AI 网关/云原生/迷宫诱捕面、**可选原生 TLS JA4（`-tls-listen`）**、可选 SSH/Redis/PG/SMTP/UDP DNS、可选多节点 HMAC 联邦、Console UI v4.2 回环台（**53 族** `/control/metrics` 及 Sigma/IOC 导出）与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、**`-tls-listen`**、**`-tls-cert`**、**`-tls-key`**、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-smtp-listen`、`-dns-listen`、`-fed-listen`、`-fed-peers`、`-fed-key-file`、`-node-id`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v4.2.0`）日志、执行 10 项 MITRE ATT&CK 映射 + **JA4 聚合与 WebSocket 识别**并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）与语义 `diff`（`v4.2.0`） | `compile -input [-format auto\|openapi\|swagger\|har\|accesslog\|routes] ...`；`inspect -input [-format] [-json]`；`diff -old -new [-json]`；`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v4.2.0`：**原生 `-tls-listen` HTTPS 终结**、多诱饵池 `1..16`、L3/L4 自适应 Tarpit、零停机热重载与 **15 族** `/edge/metrics`） | `-listen`、**`-tls-listen`**、**`-tls-cert`**、**`-tls-key`**、`-origin`、`-decoy <url[,url...]>`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-tarpit-min`、`-tarpit-max`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场与可选 `-nodes` 联邦拓扑）、差异合并退场、8 项离线 `preflight` 联检与遥测 `feedback`（`v4.2.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-nodes] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行进程内或现网 HTTP 多 Worker 并发回归、基准测试与 **CI/CD 基线回归闸门**（`v4.2.0`，全开 **13 项专项**） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、`-redis`、`-pg`、`-dns`、`-labyrinth`、`-ai-gateway`、`-federation`、`-smtp`、**`-tls`**、**`-ws`**、**`-baseline-out`**、**`-compare`**、**`-max-regression-pct`**、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v4.2.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、TLS 证书 `0600`/TOCTOU、WebSocket `8 KiB` 帧边界、24/7 日志防符号链接轮转、SMTP 32 KiB 零外发黑洞、Edge 多诱饵池与 Tarpit 边界、Console UI v4.2 CSP、OpenMetrics 68 族低基数红线与全仓 **20 个原生 Go `func Fuzz*`** 验证。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | **v4.2.0 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册**：`internal/tlsfp` 纯 stdlib 引擎、`WrapListener`/`prefixConn`/`ConnContext`、RFC 6455 WebSocket（`ChannelWebSocket=23`）、`GET /mcp` 有界 3 帧 SSE、24/7 日志自动轮转、Webhook 退避重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面与邮件凭据诱捕手册：Redis RESP2/RESP3（`internal/redisdecoy`）、PostgreSQL v3.0（`internal/pgdecoy`）与 RFC 5321/4954 ESMTP/SMTP 凭据及零外发黑洞诱捕（`internal/smtpdecoy`, `ChannelSMTP=22`）。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v4.2.0` 权威指南：原生 `-tls-listen` HTTPS 终结、多诱饵一致性哈希高可用池（`1..16` 节点 + 5s 冷却故障转移）、L3/L4 自适应分流 Tarpit（`<= 5s`）、零停机原子策略热重载与 **15 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v4.2.0` 权威指南：5 格式离线摄入（OpenAPI / Swagger / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`ouroboros-forge diff` 语义对比（`0`/`1`/`2`）与 `FuzzForgeParseHARAndAccessLog`。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v4.2.0` 权威指南：`compile -nodes` 零密钥联邦拓扑 `federation-mesh.json`、8 项 `preflight` 与 `ouroboros-sim` 全开 **13 项专项（含 `-tls`/`-ws`）及 `-baseline-out`/`-compare` 回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、认知摩擦自适应、合成 AI 网关/RAG 与 10 项 MITRE ATT&CK 离线取证（**v4.2.0 新增 TLS JA4 聚合与 WebSocket 协议识别**）。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2（含 `tls.ja4` & `ws_decoy`）/ IOC（含 `type="ja4"`）导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v4.2.0 可观测性与编排手册**：`/control/metrics`（**53 族 59 序列**）、`/edge/metrics`（**15 族 15 序列**）、Console UI v4.2（**11 格态势条**）、`deploy/` 生产编排（**22 条 Prometheus 告警**）与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v4.2.0 量化基准报告**：实测硬件元数据、可复现命令、**14 包 46 项微基准**、`ouroboros-sim v4.2.0` 全开 13 项实测（`5,330.42 req/s`、`ADCR = 3,357.77×`）与 CI/CD 回归闸门用法。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1（含 `x_ouroboros_ja4` 与 `"websocket-decoy"`）与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**24/24 有测 Go 包**与严格无环 Import DAG（+`internal/tlsfp` 纯 stdlib 叶包）、三级锁序、Console UI v4.2、68 族 OpenMetrics 与 OCSF `2004` (`v4.2.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**23 通道** 4 形态 HoneyToken（`+ChannelWebSocket=23`）、认知摩擦自适应、全协议诱捕路由（含 WebSocket / `GET /mcp` SSE / TLS JA4）与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-tls-*`、`-log-max-bytes`/`-log-max-backups`）、4 套预设、`deploy/` 编排与 `v1.0..v4.1 -> v4.2.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v4.2.0` 全开 13 项与 CI/CD 基线闸门、**14 包 46 项微基准**与全仓 **20 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v4.2.0 全量落地矩阵**（含 TLS JA4、WebSocket & `GET /mcp` SSE、24/7 日志轮转 + Webhook 重试及 Sim CI/CD 基线闸门交付状态）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
