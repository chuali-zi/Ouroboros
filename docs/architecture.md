# Ouroboros v4.2.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v4.2.0** 的系统拓扑、**24/24 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含纯 Go 1.22 标准库无环叶包 **`internal/tlsfp`（v4.2.0 新增）**、`internal/federation` 与 `internal/forensics`，以及 `internal/redisdecoy`/`internal/pgdecoy`/`internal/dnsdecoy`/`internal/smtpdecoy` 严禁依赖 `internal/engine`/`regexp`/`os/exec` 的反循环依赖边界）、三级锁序与锁外 WebSocket `Hijack()` / 24/7 后台日志轮转模型、有界内存常数上界，以及遥测事件（含 `Event.JA4`）、认知摩擦自适应与 `CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v4.2.0"`** + `unmapped["ja4"]`）、Signed Webhook v2（`50ms`/`150ms` 退避重试）、STIX 2.1（`x_ouroboros_ja4` + `"websocket-decoy"` 标签）、Sigma v2 YAML（`ws_decoy` + `tls.ja4`）& IOC JSON/CSV（`type="ja4"`）导出、SSE `GET /control/verdicts/stream`、**Console UI v4.2（11 格态势条）**、`ouroboros-edge` 原生 TLS 终结与多诱饵池、**原生 OpenMetrics `GET /control/metrics`（53 指标族 59 序列）/ `GET /edge/metrics`（15 指标族 15 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的原生 TLS JA4 指纹与多协议动态目标主动防御循环蜜罐、纯 Go RFC 6455 WebSocket 双向诱捕与 `GET /mcp` SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦与合成内部 AI 网关/RAG 诱捕面、离线 10 项 ATT&CK 取证引擎、数据面/邮件凭据与外带 DNS 协议诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器、原生 TLS 与多诱饵高可用零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编排平台及原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v4.2.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`、严禁外发邮件（SMTP 黑洞）或访问宿主机云元数据/K8s 服务账号或真实 LLM 模型。
2. **多端口物理与信任域隔离**：对外 HTTP/WebSocket/AI 网关/迷宫诱捕面（`-listen`）、**可选原生 HTTPS/WSS + TLS JA4 诱捕面（`-tls-listen`，经 `server.limited` → `tlsfp.WrapListener` 返回真实 `*tls.Conn`）**、可选 SSH HASSH（`-ssh-listen`）、可选 Redis RESP2/RESP3（`-redis-listen`）、可选 PostgreSQL v3.0（`-pg-listen`）、可选 RFC 5321/4954 ESMTP/SMTP（`-smtp-listen`）、可选 RFC 1035 UDP DNS（`-dns-listen`）、可选多节点 HMAC 联邦入站面（`-fed-listen`，连接槽 `32`）、对内回环观测/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI v4.2**）以及 `ouroboros-edge` HTTP/TLS 数据面与回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **10 个**敏感接口执行常时间 SHA-256 Bearer 鉴权。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP/TLS 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加 `tlsfp.GenerateEphemeralCert`（Org `"Internal Services"`）、WebSocket & `GET /mcp` SSE、`friction.go` 四级认知摩擦、AI 网关/RAG、云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/SMTP/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零品牌泄露。
4. **严格三级锁序、锁外 I/O、无锁原子指针与严格无环 Import DAG**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**严禁跨层反向或嵌套加锁**；WebSocket Tarpit/`Hijack()`/长连接帧循环与 `logSink.rotate()` 均严格运行于引擎锁外；热路径使用无锁 `atomic.Pointer[EpochWindow]`（Core）、`atomic.Pointer[tlsfp.Info]`（TLS JA4）与 `atomic.Pointer[Policy]`（Edge）及无锁 0-alloc Jump Consistent Hash `SelectDecoyIndex`；代码层严守无环 DAG：**`internal/tlsfp`、`internal/federation` 与 `internal/forensics` 为纯 Go 标准库叶包**，**`internal/engine` 仅依赖 `internal/scene`**，**`internal/bridge` 禁 import `internal/edge`**，**`internal/redisdecoy`/`pgdecoy`/`dnsdecoy`/`smtpdecoy` 禁 import `internal/engine`/`regexp`/`os/exec`**。
5. **非阻塞 24/7 韧性遥测、68 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 严格锁死 `53` 族 `59` 序列（Core）+ `15` 族 `15` 序列（Edge）= **`68` 族 / `74` 序列**低基数输出，配 **22 条 Prometheus 告警**；全仓 **24/24 Go 包**受 `go test -race`、**20 个原生 Go `func Fuzz*`（跨 14 包）**与 **14 包 46 项微基准**持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (HTTPS/WSS / Cloud IMDS & K8s / Git & S3 / AI Gateway & RAG)"]
        W2["Worker-B (WebSocket / MCP SSE / GraphQL / DiagWorkflow)"]
        W3["Worker-C (SSH / Redis / PG / SMTP / UDP DNS OOB)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v4.2.0"]
        EdgeProxy["ouroboros-edge (-tls-listen + 16节点一致性哈希池 + L3/L4 Tarpit + 原子热重载)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 15族, POST /edge/reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / 全池不可用 Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、TLS JA4、协议诱捕与多节点联邦层"]
        DecoyEP["HTTP -listen & 原生 TLS -tls-listen (server.limited -> tlsfp.WrapListener *tls.Conn)"]
        ProtoEP["SSH -ssh | Redis -redis | PG -pg | SMTP -smtp | UDP DNS -dns-listen"]
        FedEP["HMAC Federation -fed-listen / -fed-peers (internal/federation)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon + WebSocket (锁外Hijack) + MCP (含SSE) + GraphQL + API/Diag + Cloud + Git/S3 + AI + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 23通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / JA4 & WS / friction.go / 联邦8192表 / 256槽环 / CampaignMeter)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、Console UI v4.2、离线取证与离线编译器治理闭环"]
        Console["internal/console (Console UI v4.2 11格态势条 + 10控制面接口 + 53指标族)"]
        Prom["Prometheus + 22条告警规则 (68族/74序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics (10项 ATT&CK + JA4 -> MD/JSON/Sigma/CSV)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-max-bytes / -log-max-backups 0600 轮转, OCSF v4.2.0)"]
        HookSink["Async Signed Webhook v2 -webhook (50ms/150ms 最多2次重试, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v4.2.0 (-nodes 联邦拓扑 + preflight 8项)"]
        Forge["internal/forge + cmd/ouroboros-forge v4.2.0 (5格式含 HAR/AccessLog + diff)"]
        Sim["cmd/ouroboros-sim v4.2.0 (全开13项专项 + -compare CI回归闸门)"]
    end

    W1 --> EdgeProxy
    W2 --> DecoyEP
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP -->|"ConnContext -> JA4FromContext"| SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe"| Engine
    Engine <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FedEP
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    LogSink -->|"原生 JSONL / OCSF 2004 v4.2.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v4.2.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json"| Scene
    Bridge -->|"defense-plan.json + edge_decoy_pool"| EdgeProxy
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Sim -.->|"13项回归 + 基线对比"| DecoyEP
```

---

## 3. Go 包职责与严格 Import DAG（24/24 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **24 个 Go 包（5 `cmd/` + 1 `config` + 18 `internal/`）均具备完整单元测试/集成测试覆盖（24/24）**，并严守三条反循环依赖架构红线：

1. **TLS JA4、联邦与离线取证纯标准库叶包**：**`internal/tlsfp`（v4.2.0 新增）**、`internal/federation` 与 `internal/forensics` 严禁 import 任何 `internal/*`、`os/exec` 或第三方库（`internal/tlsfp` 同时零 `regexp`）；`internal/engine` 严禁 import `internal/tlsfp` / `internal/federation` / `internal/forensics`，仅通过值字段与组合根回调接线。
2. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge`，因此 `internal/bridge` 绝对禁止 import `internal/edge`；由组合根 `cmd/ouroboros-bridge` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`。
3. **协议诱捕器与引擎反循环**：`internal/redisdecoy`、`internal/pgdecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy` 绝对禁止 import `internal/engine` 与 `regexp`、`os/exec`，仅依赖 Go 1.22 标准库与 `internal/scene`；由组合根通过 `VerifyToken` / `MintToken` / `OnProbe` 三回调注入。

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    BRCMD["cmd/ouroboros-bridge"]
    FGCMD["cmd/ouroboros-forge"]
    EDCMD["cmd/ouroboros-edge"]
    SIMCMD["cmd/ouroboros-sim"]
    CFG["config"]
    SJ["internal/safejson"]
    SRV["internal/server"]
    TLS["internal/tlsfp (stdlib 叶包, v4.2.0)"]
    FED["internal/federation (stdlib 叶包)"]
    FOR["internal/forensics (stdlib 叶包)"]
    SCN["internal/scene"]
    ENG["internal/engine"]
    SITE["internal/site"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    DNS["internal/dnsdecoy"]
    SMTP["internal/smtpdecoy"]
    RPL["internal/replay"]
    CON["internal/console"]
    BRG["internal/bridge"]
    FRG["internal/forge"]
    EDG["internal/edge"]

    CMD --> CFG
    CMD --> SRV
    CMD --> TLS
    CMD --> SCN
    CMD --> ENG
    CMD --> SITE
    CMD --> SSH
    CMD --> RDS
    CMD --> PGD
    CMD --> DNS
    CMD --> SMTP
    CMD --> FED
    CMD --> FOR
    CMD --> CON

    BRCMD --> BRG
    BRCMD --> EDG
    BRG --> SCN

    FGCMD --> FRG
    FRG --> SCN

    EDCMD --> SRV
    EDCMD --> TLS
    EDCMD --> EDG
    EDG --> BRG
    EDG --> ENG
    EDG --> SCN

    SIMCMD --> CFG
    SIMCMD --> TLS
    SIMCMD --> SCN
    SIMCMD --> ENG
    SIMCMD --> SITE
    SIMCMD --> RDS
    SIMCMD --> PGD
    SIMCMD --> DNS
    SIMCMD --> SMTP
    SIMCMD --> FED

    SCN --> SJ
    ENG --> SCN
    SITE --> ENG
    SITE --> SCN
    SITE --> TLS
    SSH --> ENG
    RDS --> SCN
    PGD --> SCN
    DNS --> SCN
    SMTP --> SCN
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 **24/24** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **14 个包**另含 `bench_test.go` 共 **46 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`forensics`/`demo`/`version`）、**`-tls-listen`/`-tls-cert`/`-tls-key`**、**`-log-max-bytes`/`-log-max-backups`**、全协议与联邦组合根接线、Console 连接槽 `32` 与优雅退出 | `config`, `internal/{console,dnsdecoy,engine,federation,forensics,pgdecoy,redisdecoy,scene,server,site,smtpdecoy,sshdecoy,tlsfp}` | `main`（`const version = "v4.2.0"`） | 零外部 CLI 框架；非法配对退出码 `2`；绝不回显密钥 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）与治理闭环 CLI（`compile`/`diff`/`preflight`/`feedback`/`version`）；向 `PreflightDir` 注入 `edge.LoadPolicyBytes` | `internal/bridge`, `internal/edge` | `main`（`const version = "v4.2.0"`） | 组合根依赖 `internal/edge` 反循环；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译与语义 Diff CLI（`compile`/`inspect`/`diff`/`version`） | `internal/forge` | `main`（`const version = "v4.2.0"`） | `diff` 退出码 `0`=无差异、`1`=有差异、`2`=错误；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 **`-tls-listen`/`-tls-cert`/`-tls-key`**、`-decoy` 多诱饵池、`-tarpit-*` 与 `SIGHUP` 热重载 | `internal/{edge,server,tlsfp}` | `main`（`const version = "v4.2.0"`） | 复用 `server.{Listen,Local,Run}` + `tlsfp.WrapListener`；`-decoy <= 16`、`-tarpit-* <= 5s` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发基准与 **CI/CD 回归闸门**仿真器（全开 **13 项专项**含 `-tls`/`-ws` 及 `-baseline-out`/`-compare`/`-max-regression-pct`） | `config`, `internal/{dnsdecoy,engine,federation,pgdecoy,redisdecoy,scene,site,smtpdecoy,tlsfp}` | `SimConfig`, `SimReport`, `ComparisonSummary`, `main`（`const version = "v4.2.0"`） | 进程内模式拉起本地回环 Redis/PG/UDP DNS/SMTP/TLS JA4/WS 与双节点联邦 Hub；`-baseline-out` 原子 `0644` 拒符号链接 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP/TLS 多监听网络边界、连接槽限流（`limited` + `*conn.Unwrap()`）、`Endpoint.{WrapListener,ConnContext}`、`Host` 校验（`Wrap`）、超时与优雅停机 | 无 | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环；先 `limited` 再 `WrapListener` 防握手洪泛 |
| **`internal/tlsfp`** ★ *(v4.2.0)* | 纯 Go 1.22 标准库 TLS ClientHello 36B JA4 指纹、非阻塞 `*tls.Conn` `WrapListener` + `prefixConn` + `ConnContext`、ECDSA 临时证书与 `0600`/TOCTOU PEM 加载、`FuzzTLSClientHelloJA4` 与 2 项基准 | **无（纯 Go stdlib 叶包）** | `Info`, `ParseClientHello`, `ValidJA4`, `WrapListener`, `ConnInfo`, `ConnContext`, `FromContext`, `JA4FromContext`, `GenerateEphemeralCert`, `LoadCertFiles` | 严禁导入 `internal/*`/`regexp`/`os/exec`；`Accept()` 零 I/O 返回真实 `*tls.Conn`；`MaxClientHelloBytes=16 KiB`、`5s` peek 超时；Org `"Internal Services"` 零 OpSec 泄露 |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 威胁裁决联邦 Hub（`ouroboros-fed-v1`、`±5m` + 4096 Nonce Ring、8192/10m 零分配合并表、`FuzzFederationEnvelope` 与 2 项基准） | **无（纯 Go stdlib 叶包）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `NewHub`, `Hub`, `PeerVerdict`, `Envelope` | 严禁导入 `internal/*` 与 `os/exec`；`LoadKeyFile` 强检 `0600`；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证与 10 项 MITRE ATT&CK 映射引擎（含 **JA4 聚合与 WebSocket 识别**、`FuzzForensicsIngest` 与 `BenchmarkForensicsAnalyze`） | **无（纯 Go stdlib 叶包）** | `Analyze`, `AnalyzeFile`, `RenderMarkdown`, `RenderJSON`, `RenderSigmaYAML`, `RenderIOCsCSV` | 严禁导入 `internal/*`、`os/exec` 与 `time.Now()`；`Lstat`+`SameFile` 禁符号链接 |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**23 通道** 4 形态 HoneyToken（新增 **`ChannelWebSocket=23`**）、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelWebSocket`, `EpochWindow`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、JA4/WS 记账（`MaxJA4sPerCampaign=8`）、`sinks.go`（**24/7 日志轮转 + Webhook 重试**）、`friction.go`、联邦合并表、`datadecoy`/`dns`/`smtp`/`soc_export`/`stix`（`x_ouroboros_ja4`, `"websocket-decoy"`）/`ocsf`（**`v4.2.0`** + `unmapped["ja4"]`）/`metrics.go` 与 4 项基准 | `internal/scene` | `Store`, `Options.{LogMaxBytes,LogMaxBackups}`, `Tx.{JA4,MarkWebSocketSession}`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`logSink.rotate()` 仅单后台协程无嵌套锁；`IngestFederatedVerdict` 绝不触发 `OnLocalVerdict` |
| `internal/site` ★ | 对外 HTTP/WebSocket/MCP SSE/云原生/迷宫与合成 AI 网关/RAG 诱捕面（`WithJA4Extractor`、`ws.go` RFC 6455 锁外 `Hijack`、`mcp.go` 有界 3 帧 SSE、**4 个 Fuzz 含 `FuzzWSFrameParser`** 与 **6 项基准含 `BenchmarkSiteWSParseFrame`**） | `internal/{engine,scene,tlsfp}` | `New`, `(*Site).WithJA4Extractor`, `ParseWSFrame`, `WSFrame` | HTTP `<= 32 KiB`；WS `<= 8 KiB`/`16` 帧/`10s`/`30s` 锁外 `Hijack`；GraphQL `<= 8 KiB`/零 `regexp`；零输入反射 |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令矩阵、循环 `SCAN`、`ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、纯词法 SQL 路由、8 张敏感表（`ChannelPostgres=17`）、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀、反放大防环解析、原大小写提取、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| `internal/smtpdecoy` ★ | 纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕、`VRFY`/`EXPN` 签发 `ChannelSMTP=22`、32 KiB 零外发黑洞、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ReadLine`, `ParseCommand`, `DecodeAuthPlain`, `New`, `Serve` | `MaxConns=64`、`MaxCommands=64`、`MaxLineBytes=2048`、`MaxDataBytes=32 KiB` 永不外发/落盘 |
| `internal/console` | 回环观测、**Console UI v4.2（11 格态势条含 WS & JA4）**、10 控制面接口与 **原生 OpenMetrics `GET /control/metrics`（53 族 59 序列）** | `internal/engine`, `internal/replay` | `New`, `SetStreamKeepalive`, `Document` | 回环独占；`StrictAuthority`；常时间 Bearer + Same-Origin + 严格 CSP |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物发射（`-nodes` `federation-mesh.json`）、治理 Auto-Retire、8 项 `preflight`、`feedback`、`FuzzBridgeCompileBundle` 与 5 项基准 | `internal/scene`（**零依赖 `internal/edge`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `BuildFederationMesh`, `ValidateFederationMeshBytes`, `PreflightDir` | `16 MiB` 上限；`Lstat` 拒符号链接；`federation-mesh.json` 零真实密钥、`<= 16` 节点无自环 |
| `internal/forge` ★ | 5 格式只读摄入（OpenAPI / Swagger / HAR 1.2 / Access Log / Routes）、OpSec 编译、`diff.go` 语义对比、2 个 Fuzz 与 4 项基准 | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarioFiles`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离；`diff` `Lstat` + 双边 `scene.Compile()` |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v4.2.0"`）、多诱饵一致性哈希池（`1..16`）、L3/L4 自适应分流 Tarpit（`<= 5s`）、原子热重载、300s 零分配熔断器、**15 族 `/edge/metrics`**、`FuzzEdgePolicyLoad` 与 7 项基准 | `internal/{bridge,engine,scene}` | `Version`, `ParseDecoyURLs`, `SelectDecoyIndex`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `ReloadPolicy`, `RenderMetrics`, `NewAdminHandler` | `8 MiB` 策略上限；Tarpit 绝不作用于 Allowlist/Virtual-Patch/正常回源；全死才 Fail-Open；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、可选原生 TLS 诱捕面（独立 `128`，先限流再经 `tlsfp.WrapListener` 包装为 `*tls.Conn`）、Console 回环台（`32`）与可选联邦入站面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器（`sshdecoy`/`redisdecoy`/`pgdecoy`/`smtpdecoy`）通过 `MaxConns`（`64`, `1..512`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与 4096 桶 LRU 限速。捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空全部监听面，最后由 `defer store.Close()` 刷盘日志并经 `stopCtx` 及时收敛排空 Webhook（`<= 2s`）。
- **三级锁序与锁外长耗时操作**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`），绝不跨层嵌套；WebSocket 的 Tarpit、`Hijack()` 与有界帧循环严格在 `Store.Execute` 返回并释放全部引擎锁后执行；`logSink.rotate()` 严格运行在单后台 `logSink.run()` 协程中绝不碰 `Store.mu`；`Store.MetricsSnapshot()` 实测仅 **`885.6 ns/op, 2 allocs/op`**。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先清理过期，仍满则 LRU 淘汰 `pinned == 0` 战役 |
| 单战役 Worker / VHost / JA4 / 令牌 / 变更环 | `64` / `16` / `8` / `256` / `256` | `MaxJA4sPerCampaign = 8` 等固定常量 | 覆盖最旧条目或有界去重，平滑回退确定性基线，**永不返回 `429`** |
| 原生 TLS JA4 监听（`-tls-listen`, v4.2.0） | `128` 连接 / `16 KiB` Hello / `5s` peek | `MaxClientHelloBytes=16 KiB`、`MaxCertFileBytes=256 KiB` | `Accept()` 零阻塞；peek 完释放 `buf=nil` 直通；非 TLS 立即回放 |
| RFC 6455 WebSocket（v4.2.0） | `8 KiB` 帧 / `16` 帧 / `10s` 空闲 / `30s` 寿命 | `MaxWSFrameBytes=8 KiB`、`MaxWSFrames=16` | 分配前校验超限回 `1009`；非法/未掩码回 `1002`；非 Hijacker 返 `426` |
| 24/7 日志轮转与 Webhook 重试（v4.2.0） | 日志队列 `1024` / 备份 `3`（`0..16`）；Webhook 队列 `256` | `DefaultLogMaxBackups=3`、`MaxLogMaxBackups=16`、`webhookDrainMax=2s` | 日志轮转 `0600` 原子换盘；Webhook 仅对网络错/`5xx` 重试 `50ms`/`150ms`，停机秒级取消 |
| 多节点 HMAC 联邦表与重放环 | `8192` 条 / `10m` / `4096` 槽 | `PeerTableCap = MaxFederatedVerdicts = 8192`、`NonceRingCap = 4096` | 表满先扫过期再 O(1) 头驱逐；出站队列满非阻塞丢弃记 `Dropped++` |
| 离线取证流式解析 | `256 KiB/行` / `256 MiB` / `4096` 战役 | `MaxIOCs = 8192`、`MaxTimelinePerCampaign = 256` | 超长/坏行跳过记 `ParseErrors`；超总上限返 `ErrInputTooLarge` |
| 合成 AI 网关 / RAG | 请求体 `32 KiB` | `maxBodyParseBytes = 32 KiB` | 超限精确返 `413`；零推理零反射 |
| `OrgMesh` / `EpochWindow` / OpenMetrics | `16` 主机 / `6` 宽限槽 / 固定序列 | Core **`59`** + Edge **`15`** = **`74`** 条固定序列 | 零高基数标签（禁 JA4/SNI）杜绝 TSDB 膨胀 |
| ESMTP/SMTP / Edge 多诱饵池 / UDP DNS / GraphQL / SSH / Redis / PG | SMTP `2 KiB` 行 / `32 KiB` DATA；Edge `1..16` 节点 / `5s` Tarpit；DNS `512B`+4096 桶；GraphQL `8 KiB` 深度 `6`；TCP 各 `64` 连接 | 分配前全边界校验、零 `regexp` | DNS 非标/超频静默丢弃、PG 写返 `42501`、SMTP 零外发黑洞 |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Event` 与 `CampaignSummary`**：v4.2.0 新增 `Event.JA4`（`json:"ja4,omitempty"`）与 `CampaignSummary.JA4s`（`json:"ja4s,omitempty"`，上限 `8` 项）；WebSocket 会话记 `route_kind: "ws_decoy"`（`status: 101`）或 `"ws_upgrade_required"`（`status: 426`），`GET /mcp` SSE 记 `route_kind: "mcp_sse_stream"`（`status: 200`）。
- **7 类主动防御信号与 23 通道 HoneyToken**：覆盖 `1..23`（新增 `ChannelWebSocket = 23` / `"websocket"`，unknown = `24`），全局 `Counters` 新增 `tls_fingerprints`、`websocket_sessions`、`log_rotations`（均 `omitempty`）直供 **Console UI v4.2** 11 格态势条与 Sink 面板。
- **回环控制面（10 接口）与 Edge 管理面（3 接口）**：
  - `/control/metrics` 输出 **53 指标族 / 59 条固定序列**（新增 `#51 ouroboros_tls_fingerprints_total`、`#52 ouroboros_websocket_sessions_total`、`#53 ouroboros_sink_log_rotations_total`）；
  - `/edge/metrics` 输出 **15 指标族 / 15 条固定序列**，合计 **68 族 / 74 序列**；
  - `/control/export/stix21` 附加 `x_ouroboros_ja4` 与 `"websocket-decoy"` 标签；`/control/export/sigma` Rule 3 纳入 `ws_decoy` 与 `selection_tls_ja4`（`tls.ja4`）；`/control/export/iocs.{json,csv}` 新增 `type="ja4"` 与 `"websocket"` 协议；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v4.2.0"`** 并在 `unmapped["ja4"]` 透传 TLS JA4，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- 纯 Go TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- Redis RESP、PostgreSQL Wire 与 RFC 5321/4954 ESMTP/SMTP 诱捕详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 10 项 MITRE ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 原生 TLS 终结、多诱饵高可用池、L3/L4 自适应 Tarpit 与 15 族 Edge 指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑、8 项 `preflight` 与 `ouroboros-sim v4.2.0` 详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **53 + 15 = 68 指标族（74 序列）**、Console UI v4.2、**22 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **14 包 46 项微基准**与 `ouroboros-sim v4.2.0` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- **23 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v4.2.0` 全开 13 项与全仓 **20 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
