# Ouroboros v4.0.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v4.0.0** 的系统拓扑、**22/22 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含 `internal/federation` 与 `internal/forensics` 纯 Go 1.22 标准库无环叶包，以及 `internal/redisdecoy`/`internal/pgdecoy`/`internal/dnsdecoy` 严禁依赖 `internal/engine` / `regexp` 的反循环依赖边界）、三级锁序与双重防广播风暴模型、有界内存常数上界，以及遥测事件、认知摩擦自适应与 `CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v4.0.0"`**）、Signed Webhook v2、STIX 2.1（含 `"ai-gateway-decoy"` 标签）、Sigma v2 YAML & IOC JSON/CSV 导出、SSE `GET /control/verdicts/stream`、**Console UI v4.0**、`ouroboros-edge` 原子热重载与 **原生 OpenMetrics `GET /control/metrics`（49 指标族 55 序列）/ `GET /edge/metrics`（13 指标族 13 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐、多节点 HMAC 威胁裁决联邦网、认知摩擦与合成内部 AI 网关/RAG 诱捕面、离线 ATT&CK 取证引擎、数据面与外带 DNS 协议诱捕、深度 Git/S3 循环迷宫、离线 API 场景编译器、零停机原子热重载 Fail-Open 边缘代理、预渗透动态防御平台与原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v4.0.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec` 或访问宿主机云元数据/K8s 服务账号或真实 LLM 模型。
2. **多端口物理与信任域隔离**：对外 HTTP/AI 网关/迷宫诱捕面（`-listen`）、可选 SSH HASSH（`-ssh-listen`）、可选 Redis RESP2/RESP3（`-redis-listen`）、可选 PostgreSQL v3.0（`-pg-listen`）、可选 RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）、可选 **多节点 HMAC 联邦入站面（`-fed-listen`，连接槽 `32`）**、对内回环观测/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI v4.0**）以及 `ouroboros-edge` 数据面/回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **10 个**敏感接口执行常时间 SHA-256 Bearer 鉴权。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP 诱捕面（含 AI 网关/RAG 与 S3 循环迷宫）关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加 `friction.go` 四级认知摩擦、AI 网关/RAG、云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零品牌泄露。
4. **严格三级锁序、无锁原子指针、双重防广播风暴与严格无环 Import DAG**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**严禁跨层反向或嵌套加锁**；`tx.Friction()` 仅读取 `Campaign.serial` 保护字段，绝不无锁读 `c.summary`；热路径使用无锁 `atomic.Pointer[EpochWindow]`（Core）与 `atomic.Pointer[Policy]`（Edge）；代码层严守无环 DAG：**`internal/federation` 与 `internal/forensics` 为纯 Go 标准库叶包**，**`internal/engine` 仅依赖 `internal/scene`**，**`internal/bridge` 禁 import `internal/edge`**，**`internal/redisdecoy`/`pgdecoy`/`dnsdecoy` 禁 import `internal/engine`/`regexp`**。
5. **非阻塞异步标准遥测、62 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 严格锁死 `49` 族 `55` 序列（Core）+ `13` 族 `13` 序列（Edge）= **`62` 族 / `68` 序列**低基数输出；全仓 **22/22 Go 包**受 `go test -race`、**16 个原生 Go `func Fuzz*`（跨 12 包）**与 **12 包 39 项微基准**持续守卫。

---

## 2. 系统拓扑

下图展示流量经支持零停机热重载的 `ouroboros-edge v4.0.0`、HTTP/AI 网关/迷宫诱捕面与 SSH/Redis/PostgreSQL/UDP DNS 协议诱捕面进入，经确定性世界合成、无锁 `EpochWindow`、认知摩擦引擎、256 槽变更环与 `verdictHub` 关联，并经多节点 HMAC 联邦网跨集群联防、离线全链路 ATT&CK 取证、Console UI v4.0、OpenMetrics（`/control/metrics` 49 族 & `/edge/metrics` 13 族）、SSE、STIX 2.1、Sigma v2 YAML、IOC JSON/CSV、OCSF `2004`（`v4.0.0`）、Webhook v2 及离线编译器治理闭环的完整架构：

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (REST / Cloud IMDS & K8s / Git & S3 / AI Gateway & RAG)"]
        W2["Worker-B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker-C (SSH / Redis / PG / UDP DNS OOB)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v4.0.0"]
        EdgeProxy["ouroboros-edge (4阶段 + atomic.Pointer 零停机热重载)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 13族, POST /edge/reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / 50ms & 300s 0分配 Breaker Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、协议诱捕与多节点联邦层"]
        DecoyEP["HTTP Decoy -listen (StrictAuthority: false, 32KiB Body)"]
        ProtoEP["SSH -ssh | Redis -redis | PG -pg | UDP DNS -dns-listen"]
        FedEP["HMAC Federation -fed-listen / -fed-peers (internal/federation)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon + MCP + GraphQL + API/Diag + Cloud + Git/S3 + C4 AI Gateway/RAG + CustomLures + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 21通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / friction.go / 联邦合并表 8192 / 256槽环 / CampaignMeter / MetricsSnapshot)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、Console UI v4.0、离线取证与离线编译器治理闭环"]
        Console["internal/console (Console UI v4.0 8格态势条 + 10控制面接口 + 49指标族)"]
        Prom["Prometheus + 18条告警规则 (62族/68序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics (9项 ATT&CK -> MD/JSON/Sigma/CSV)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-format jsonl|ocsf v4.0.0, 1024缓冲)"]
        HookSink["Async Signed Webhook v2 -webhook (-webhook-secret, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v4.0.0 (Auto-Retire + preflight)"]
        Forge["internal/forge + cmd/ouroboros-forge v4.0.0 (OpenAPI/Swagger/Routes)"]
        Sim["cmd/ouroboros-sim v4.0.0 (全开10项专项 + ADCR)"]
    end

    W1 --> EdgeProxy
    W2 --> EdgeProxy
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子分流 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP --> SiteHandler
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
    LogSink -->|"原生 JSONL / OCSF 2004 v4.0.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v4.0.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json (preflight 闸门)"| Scene
    Bridge -->|"defense-plan.json (SIGHUP / POST /edge/reload)"| EdgeProxy
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Sim -.->|"回归校验"| SiteHandler
```

---

## 3. Go 包职责与严格 Import DAG（22/22 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **22 个 Go 包均具备完整单元测试/集成测试覆盖（22/22）**，并严守三条反循环依赖架构红线：

1. **联邦与离线取证纯标准库叶包**：**`internal/federation` 与 `internal/forensics`（v4.0.0 新增）严禁 import 任何 `internal/*` 或 `os/exec`**；`internal/engine` 严禁 import `internal/federation` / `internal/forensics`，仅由组合根 `cmd/ouroboros`（及 `cmd/ouroboros-sim`）经纯 DTO 与回调接线。
2. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge`，因此 **`internal/bridge` 绝对禁止 import `internal/edge`**；由组合根 `cmd/ouroboros-bridge` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`。
3. **协议诱捕器与引擎反循环**：**`internal/redisdecoy`、`internal/pgdecoy` 与 `internal/dnsdecoy` 绝对禁止 import `internal/engine` 与 `regexp`**，仅依赖 Go 1.22 标准库与 `internal/scene`；由组合根通过 `VerifyToken` / `MintToken` / `OnProbe` 三回调注入。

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
    FED["internal/federation (stdlib 叶包)"]
    FOR["internal/forensics (stdlib 叶包)"]
    SCN["internal/scene"]
    ENG["internal/engine"]
    SITE["internal/site"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    DNS["internal/dnsdecoy"]
    RPL["internal/replay"]
    CON["internal/console"]
    BRG["internal/bridge"]
    FRG["internal/forge"]
    EDG["internal/edge"]

    CMD --> CFG
    CMD --> SRV
    CMD --> SCN
    CMD --> ENG
    CMD --> SITE
    CMD --> SSH
    CMD --> RDS
    CMD --> PGD
    CMD --> DNS
    CMD --> FED
    CMD --> FOR
    CMD --> CON

    BRCMD --> BRG
    BRCMD --> EDG
    BRG --> SCN

    FGCMD --> FRG
    FRG --> SCN

    EDCMD --> SRV
    EDCMD --> EDG
    EDG --> BRG
    EDG --> ENG
    EDG --> SCN

    SIMCMD --> CFG
    SIMCMD --> SCN
    SIMCMD --> ENG
    SIMCMD --> SITE
    SIMCMD --> RDS
    SIMCMD --> PGD
    SIMCMD --> DNS
    SIMCMD --> FED

    SCN --> SJ
    ENG --> SCN
    SITE --> ENG
    SITE --> SCN
    SSH --> ENG
    RDS --> SCN
    PGD --> SCN
    DNS --> SCN
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 **22/22** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **12 个包**另含 `bench_test.go` 共 **39 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`forensics`/`demo`/`version`）、全协议与联邦组合根接线、`atomic.Pointer[engine.Store]` 零竞态联邦回调、Console 连接槽 `32`、`runCtx` 并发优雅退出与 `store.Close()` | `config`, `internal/{console,dnsdecoy,engine,federation,forensics,pgdecoy,redisdecoy,scene,server,site,sshdecoy}` | `main`（`const version = "v4.0.0"`） | 零外部 CLI 框架；`forensics` 精确退出码 `0`/`1`/`2`；绝不回显 `-webhook-secret` 或 `-fed-key-file` 内容 |
| `cmd/ouroboros-bridge` | 预渗透编译与治理闭环 CLI（`compile`/`diff`/`preflight`/`feedback`/`version`）；向 `PreflightDir` 注入 `edge.LoadPolicyBytes` | `internal/bridge`, `internal/edge` | `main`（`const version = "v4.0.0"`） | 组合根依赖 `internal/edge` 反循环；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 OpenAPI / Swagger / 路由清单场景编译器 CLI（`compile`/`inspect`/`version`） | `internal/forge` | `main`（`const version = "v4.0.0"`） | 退出码 `0`/`1`/`2`；文件输出采用原子 `O_WRONLY\|O_CREATE\|O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open L1–L4 影子分流反向代理 CLI（`serve`/`check`/`version`），`-plan` 非空时启动独立 `SIGHUP` 热重载协程 | `internal/{edge,server}` | `main`（`const version = "v4.0.0"`） | 复用 `server.{Listen,Local,Run}`；`SIGHUP` 退出时 `signal.Stop` 零泄漏；`-console` 强检 `0600` `-key-file` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（全开 **10 项专项**含 `-ai-gateway` 与 `-federation`） | `config`, `internal/{dnsdecoy,engine,federation,pgdecoy,redisdecoy,scene,site}` | `SimConfig`, `SimReport`, `main`（`const version = "v4.0.0"`） | 进程内模式拉起本地回环 Redis/PG/UDP DNS 与双节点 HMAC 联邦 Hub 验证全栈闭环 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（测试 `package config_test` 无环测 4 套预设） | `var Default []byte`（`//go:embed default.json`） | 所有 JSON 键名 `[a-z_]`、零 `null`、OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP 多监听网络边界、连接槽限流（`limited`）、`Host` 校验包装（`Wrap`）、超时管理、1 秒定时 `Sweep` 与优雅停机 | 无 | `Local(addr)`, `Listen(addr)`, `Wrap(authority, next)`, `Endpoint`, `Run(...)` | `Local` 严格限制数字回环地址；诱捕端口自动设 `WriteTimeout = delayMax + 8s` |
| **`internal/federation`** ★ *(v4.0.0)* | 纯 Go 1.22 标准库多节点 HMAC 威胁裁决联邦 Hub（`ouroboros-fed-v1`、`±5m` + 4096 Nonce Ring、8192/10m 侵入式双向链表合并表、`StartPusher`、`FuzzFederationEnvelope` 与 2 项微基准） | **无（纯 Go stdlib 叶包）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `NewHub`, `Hub`, `Config`, `PeerVerdict`, `Envelope`, `Stats` | 严禁导入 `internal/*` 与 `os/exec`；`LoadKeyFile` 强检 `0600` 普通文件防 TOCTOU；释放 `Hub.mu` 后回调 `OnPeerVerdict`；`Enqueue` 拒远端来源防风暴 |
| **`internal/forensics`** ★ *(v4.0.0)* | 纯 Go 1.22 标准库离线全链路取证与 9 项 MITRE ATT&CK 映射引擎（native JSONL + OCSF `2004` 流式解析、4 种确定性渲染器、`FuzzForensicsIngest` 与 `BenchmarkForensicsAnalyze`） | **无（纯 Go stdlib 叶包）** | `Analyze`, `AnalyzeFile`, `RenderMarkdown`, `RenderJSON`, `RenderSigmaYAML`, `RenderIOCsCSV`, `Report`, `ErrInputTooLarge`, `ErrInvalidFile` | 严禁导入 `internal/*` 与 `os/exec`；零 `time.Now()` 保证 100% 字节确定性；`Lstat`+`SameFile` 禁符号链接；`256 KiB/行`、`256 MiB` 上限、`4096` 战役 |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**21 通道** 4 形态 HoneyToken（新增 **`ChannelAIGateway=21`**）、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelAIGateway`, `EpochWindow`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、**`friction.go`（L0–L3 认知摩擦）**、**联邦合并表（`MaxFederatedVerdicts=8192`, `IngestFederatedVerdict`, `Options.OnLocalVerdict`）**、`datadecoy.go`/`dns.go`/`soc_export.go`/256 槽 `mutationLRU`/7 类信号/`CampaignMeter`/`verdict_stream.go`/`metrics.go`/`stix.go`（`"ai-gateway-decoy"`）/`ocsf.go`（**`v4.0.0`**）与 4 项基准 | `internal/scene`（**零依赖 `federation`/`forensics`**） | `Store`, `ComputeFriction`, `FrictionProfile`, `FederatedVerdict`, `IngestFederatedVerdict`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`c.serial` 保护字段防竞态；`IngestFederatedVerdict` 绝不触发 `OnLocalVerdict` 防风暴 |
| `internal/site` ★ | 对外 HTTP 多协议、云原生、迷宫与 **C4 合成内部 AI 网关 / RAG（`ai_gateway.go` 5 路由 + `FuzzAIGatewayRequest` + `BenchmarkSiteAIGateway`）** 诱捕面（3 个 Fuzz 与 **5 项基准**） | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | HTTP `<= 32 KiB`（AI 网关超限 `413`）；GraphQL `<= 8 KiB`/零 `regexp`；S3 防 `..` 穿越零反射；AI 网关零推理零反射 |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`（`1..512`）、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令诱捕矩阵、循环 `SCAN`、敏感键签发 `ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxArgs=64`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、SSL 降级 `'N'`、纯词法零正则 SQL 路由、8 张敏感表签发 `ChannelPostgres=17`、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxStartupBytes=8 KiB`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀诱捕器、反放大防环解析、原大小写 Base64url 提取、全记录合成、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图 + `MaxCompressionJumps=16`、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速、`OnProbe` 先于 `WriteTo` |
| `internal/console` | 回环观测、**Console UI v4.0（8 格态势条 + 认知摩擦 + 联邦徽标 + 一键导出 Sigma/IOC/STIX + SSE + OpenMetrics 抽屉）**、10 个控制面接口与 **原生 OpenMetrics `GET /control/metrics`（49 指标族 55 序列）** | `internal/engine`, `internal/replay` | `New(store, target, key, build)`, `SetStreamKeepalive`, `Document` | 回环独占；`StrictAuthority`；常时间 Bearer + Same-Origin + 严格 CSP |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)` 处理器，零套接字，固定时钟与固定签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、6 规则 `TruthGate`、Edmonds-Karp 最小割、4 目标发射、治理 Auto-Retire、`diff -retire-out`、7 项 `preflight`、`feedback`、`FuzzBridgeCompileBundle` 与 5 项基准 | `internal/scene`（**零依赖 `internal/edge`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `ApplyGovernance`, `PreflightDir`, `DefensePlan` | `16 MiB` 上限；`Lstat`+`SameFile` 拒符号链接；`scenario.json` 进程内经 `scene.Compile` 强检 |
| `internal/forge` ★ | OpenAPI 3.x / Swagger 2.0 / 路由清单只读摄入、OpSec 场景编译、`FuzzForgeParseAuto` 与 3 项基准 | `internal/scene` | `MaxInputBytes`, `MaxEndpoints`, `MaxLuresCap`, `ParseAuto`, `Compile` | `4 MiB` 输入上限；17 精确 + 4 前缀保留路径保护；`<= 32 KiB` `scene.Compile()` 强检 |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v4.0.0"`）、`atomic.Pointer[Policy]` 零停机热重载（`reloadMu` + `POST /edge/reload`）、300s 零分配熔断器、Console RPC + SSE、`/edge/stats` + `GET /edge/metrics`（**13 族 13 序列**）、`FuzzEdgePolicyLoad` 与 **6 项基准** | `internal/{bridge,engine,scene}` | `Version`, `ErrNoPolicyPath`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `ReloadPolicy`, `ReloadPolicyFile`, `RenderMetrics`, `NewAdminHandler` | `8 MiB` 策略上限（拒符号链接，RE2 `<= 512 B`）；热路径零锁；坏策略旧规则保活；`50ms` Fail-Open；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构与有界内存模型

### 4.1 监听隔离与连接槽控制（`internal/server` + 协议诱捕器 + 联邦监听）

`server.Run` 为每个 `Endpoint` 独立实例化连接限流器与 `http.Server`：

```go
type Endpoint struct {
    Listener        net.Listener
    Handler         http.Handler
    Connections     int           // 1..512，缓冲 channel 限制同时活跃 TCP 连接数
    StrictAuthority bool          // console 为 true（经 Wrap 校验 Host）；decoy / fed 为 false
    WriteTimeout    time.Duration // 默认 15s；启用 Tarpit 时自动提升至 delayMax + 8s
}
```

- **连接槽与协程背压**：HTTP 诱捕面（`128`）、Console 回环台（`32`）与可选联邦入站面（`-fed-listen`，`32`）均经 `limited` 通道槽控流；TCP 诱捕器（`sshdecoy`/`redisdecoy`/`pgdecoy`）通过 `MaxConns`（`64`, `1..512`）信号量排空；UDP 诱捕器（`dnsdecoy`）通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与 4096 桶 LRU 令牌桶控流。
- **HTTP 超时护栏与优雅停机**：`ReadHeaderTimeout: 5s`、`ReadTimeout: 10s`、`IdleTimeout: 30s`、`MaxHeaderBytes: 16 KiB`、`ErrorLog: io.Discard`。捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空 HTTP、Console、`-fed-listen`、`fedHub.StartPusher`、`-ssh-listen`、`-redis-listen`、`-pg-listen` 与 `-dns-listen`，随后由 `defer store.Close()` 刷盘日志并排空 Webhook。

### 4.2 三级锁序、认知摩擦防竞态与无锁原子指针（`internal/engine`）

`engine.Store` 与 `federation.Hub` 严格执行三级锁序（**L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁，严禁跨层反向或嵌套加锁**）：

1. **无锁纪元指针 `Store.epochWin atomic.Pointer[scene.EpochWindow]`**：热路径零锁供给 HTTP、AI 网关、Redis、PostgreSQL 与 UDP DNS 的 `VerifyToken` 回调；`Store.MintDataDecoyToken` 使用独立原子序列 `10000 + s.dataTokenSeq.Add(1)`。
2. **L1 · 单战役串行锁 `Campaign.serial`（业务临界区）**：
   - 保护单战役的 `depth`、`cycles`、`correlations`、`probes`、`tokensRedeemed`、`workers`、`vhosts`（`<= 16`）、`issuedTokens`、`mutations` 256 槽变更环、固定 `[24]uint32` 复合令牌环与信号去重表；
   - **`tx.Friction()` 零竞态铁律**：由于 `c.summary` 归 L2 `Store.mu` 保护，v4.0.0 在 `campaign` 增设归 `c.serial` 保护的 `correlations`、`probes`、`tokensRedeemed` 计数器供 `tx.Friction()` 直接读取，**严禁在 `c.serial` 内无 `Store.mu` 读取 `c.summary`**。
3. **L2 · 全局注册表锁 `Store.mu`（短临界区）**：
   - 保护 `live`、`recent`、`events`、`signals`、`fedVerdicts`/`fedOrder`/`fedSeq`（联邦有界合并表 8192 条 / 10m TTL）、`total` 以及观测计数（含 `totalAIGatewayProbes`、`totalFrictionTokensInflated`、`totalFedVerdictsIngested`）。
   - `Store.RecordStall` 与 `Store.MetricsSnapshot()` 均仅获取短 `Store.mu`（v4.0.0 实测 `MetricsSnapshot()` 仅 `882.9 ns/op, 2 allocs/op`）。
4. **L3 · 锁外独立锁与异步扇出（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**：
   - 全部回调（`fanOutSinks`、`publishVerdicts`、`notifyLocalVerdicts`）严格在释放 L1/L2 后执行；`federation.Hub` 亦严格在释放 `Hub.mu` 后调用 `OnPeerVerdict`；
   - **双重防广播风暴**：`notifyLocalVerdicts` 仅外发本地 `Federated == false && tierRank >= 2` 裁决，`IngestFederatedVerdict` 仅调用 `publishVerdicts` 绝不调用 `OnLocalVerdict`；`Hub.Enqueue` 独立拒绝非本节点 `OriginNodeID`。
5. **`pinned` 防回收保护**：`Sweep()` 与 LRU 淘汰均跳过 `pinned > 0` 的活跃战役。

### 4.3 两阶段锁外 Tarpit 抖动、上下文取消与 `RecordStall`

无锁 **`(s *Store) TarpitDelayForDepth(depth int) time.Duration`** 在释放 `Campaign.serial` 与 `Store.mu` 后执行：浅层（`depth < 2`）约束在 `[lo, lo + span/4]`，深层（`depth >= 2`）采用对数正态重尾分布并钳制于 `[DelayMin, DelayMax]`。休眠结束或客户端取消后回调 `s.store.RecordStall(outcome.CampaignID, stallMS, aborted)` 统一记入 `CampaignMeter`。

### 4.4 有界内存与抗 DoS 上界总表

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先触发过期清理，仍满则 LRU 淘汰最久未活跃且 `pinned == 0` 的战役 |
| 单战役追踪 Worker / VHost 数 | `64` / `16` | `MaxWorkersPerCampaign` / `MaxVHostsPerCampaign = 16` | 达到上限后保持有界集合，避免随机 UA/Host 膨胀 |
| 单战役签发令牌元数据 / 变更环 | `256` / `256` | 固定常量（含 Secret/Deployment/`job:<id>`） | 覆盖最旧条目，被淘汰资源平滑回退确定性基线，**永不返回 `429`** |
| 多节点 HMAC 联邦表与重放环（v4.0.0） | `8192` 条 / `10m` / `4096` 槽 | `PeerTableCap = MaxFederatedVerdicts = 8192`、`NonceRingCap = 4096`、`DefaultOutboxCap = 1024`、`MaxPeers = 32` | 表满先扫过期再 O(1) 头驱逐；出站队列满非阻塞丢弃记 `Dropped++` |
| 离线取证流式解析（v4.0.0） | `256 KiB/行` / `256 MiB` / `4096` 战役 | `MaxIOCs = 8192`、`MaxTimelinePerCampaign = 256` | 超长/坏行跳过记 `ParseErrors`；超总上限返 `ErrInputTooLarge`；溢出记 `Dropped` |
| 合成 AI 网关 / RAG（v4.0.0） | 请求体 `32 KiB` | `maxBodyParseBytes = maxAIGatewayBodyBytes = 32 KiB` | 超限精确返 `413`；零真实推理、零输入反射 |
| `OrgMesh` 与 `EpochWindow` | `16` 主机 / `6` 宽限槽 | `MaxMeshHosts = 16`, `MaxEpochGrace = 6` | 编译期不可变切片 + 栈分配 `[16]uint8`；固定 `[6]EpochSlot` 无锁指针 |
| `CampaignMeter` 与 OpenMetrics 序列 | 零额外堆分配 / 固定序列 | 纯值嵌入 + `[24]uint32` 环；Core **`55`** + Edge **`13`** = **`68`** 序列 | 固定槽覆盖滑动估算；严禁任何高基数标签杜绝 TSDB 膨胀 |
| 深度 Git & 循环 S3 XML 迷宫 | 游标 `128 B` / `100 万`页 | `maxS3KeyBytes = 256`, `maxS3KeySegments = 8`, 仅 `GET`/`HEAD` | 非法路径/游标返零反射 `400` XML；翻页跨 `max_depth` 循环永不 `429` |
| UDP DNS 诱捕器（`-dns-listen`） | `64` 并发 / `512 B` 报文 | `MaxConcurrent` `1..512`, `MaxResponseBytes=512`, 栈 `[8]uint64` 位图, `4096` 桶 LRU 限速 (`30/s`, burst `60`) | 超限/非标/超频静默丢弃；畸形仅回 12B `FORMERR`；`ANY` 返 `NOTIMP` |
| GraphQL / SSH / Redis / PostgreSQL | GraphQL `8 KiB` 深度 `6`；TCP 各 `64` 连接 | `MaxConns` `1..512`；Redis `32 KiB` / `128` 命令；PG `32 KiB` / `64` 查询 | 分配前先验长，零 `regexp`，PG 写操作恒返 `42501` |
| 全局事件环 / 信号环 / 异步队列 | `2048` / `512` / `1024` / `256` | `-events` `64..16384`；`SignalLimit = 512`；Webhook 超时 `3s` | 满载循环覆盖或非阻塞丢弃并记入独立丢弃指标 |

---

## 5. 核心数据结构与遥测契约

### 5.1 单次交互遥测事件（`engine.Event`）

每次访问 HTTP 诱捕面（含合成 AI 网关/RAG 与深度 Git/S3 迷宫）或 SSH / Redis / PostgreSQL / UDP DNS 协议诱捕面均生成结构化 `engine.Event`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `seq` / `at` | `uint64` / `time.Time` | 进程内单调递增序号与 RFC 3339 UTC 时间戳 |
| `campaign_id` / `worker_id` | `string` | 12 位小写十六进制战役 ID 与 8 位 Worker 指纹 `SHA-256(ip + "\|" + normalizedUA)[:8]` |
| `ip` / `vhost` | `string` | 客户端 IP；`vhost`（`omitempty`）为规范化目标虚拟主机（≤96 B） |
| `user_agent` / `method` | `string` | 净化后 `User-Agent`（SSH Banner；Redis `redis-client[/<name>]`；PG `pg-client[/<app>]`；DNS `dns-client[/<exfilLabel>]`）与方法（HTTP 或 `"SSH"`/`"REDIS"`/`"POSTGRES"`/`"DNS"`） |
| `path` / `query` / `payload_sample` | `string` | 截断净化后的路径、查询串与摘要采样（≤512 B） |
| `honeytoken_id` / `token_action` | `string` | HoneyToken ID（`ht-<campaign8>-<seq4>`）与动作（`issued` / `redeemed` / `invalid`） |
| `route_kind` / `resource_id` | `string` | 归一化路由类别（含 `ai_gateway_models`、`ai_gateway_chat`、`ai_gateway_files`、`ai_gateway_rag_collections`、`ai_gateway_rag_search`、`labyrinth_*`、`ssh_decoy`、`redis_decoy`、`pg_decoy`、`dns_decoy`）与关联实体 ID |
| `depth` / `epoch_lag` | `int` | 战役当前因果深度；`epoch_lag`（`omitempty`）标记跨纪元宽限重放 |
| `status` / `latency_ms` / `bytes` | `int` / `int64` / `int` | 响应状态码、完整耗时与响应字节数 |
| `signals` | `[]string` | 本次事件触发的主动防御信号规则名列表 |

### 5.2 主动防御信号（`engine.Signal`）、`Verdict` 与 `CampaignMeter` 契约

**Ouroboros v4.0.0 全部 7 类主动防御信号与置信分层（`RuleConfidenceTier`）矩阵：**

| 规则名 (`rule`) | 严重级别 | 置信分层 | 触发条件 | 每战役去重键 |
|---|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 公开侦察诱饵、`custom_lures[]`、**合成 AI 网关/RAG 5 路由**、深度 Git 6 路由、循环 S3 迷宫、云 IMDS/K8s、MCP 或 GraphQL 内省 | `(campaign, path)` |
| `honeytoken_issued` | `low` | `L1` | 引擎签发新 HoneyToken（全量 **21 通道** `1..21`，任意 4 形态，新增 **`21=ai_gateway`**） | `(token_id)` |
| `exploit_probe_captured` | `medium` | `L2` | Catch-All、编码异常、异常 GraphQL/MCP、Git/S3 畸形/非法方法探测、IMDS/K8s 非法方法、SSH/Redis/PG/DNS 或伪造令牌 | `(campaign, worker_id, probe_category, path, detail)`（上限 `64`） |
| `honeytoken_redeemed` | `medium` | `L3` | 携带经 `VerifyAnyTokenWindow` 验签通过的合法 HoneyToken（覆盖全部 HTTP/AI 网关/迷宫/Redis/PG/UDP DNS） | `(token_id, worker_id)` |
| `stateful_chain_pivot` | `high` | `L3` | 推进因果深度（`auth/exchange`、`secrets/rotate`、`deployments/verify`、`nodes/diag`、S3 循环翻页 `s3_list_page` 或 MCP/GraphQL 变更） | `(campaign, depth)` |
| `multi_worker_correlation` | `critical` | `L4` | 合法 HoneyToken 被不同 `worker_id` 兑现（含跨 HTTP/AI 网关 ↔ Redis/PG/UDP DNS），或新 Worker 借合法令牌接入已有战役 | `(campaign, origin_worker, redeemer_worker)` |
| `deep_loop_engaged` | `critical` | `L4` | 战役达到 `depth == deep_loop_depth`（默认 `4`）及每次跨越完整 `max_depth` 循环滚动 | `(campaign, milestone_depth)` |

**v4.0.0 结构扩展（100% `omitempty` 向后兼容）**：
- `CampaignMeter` 追加 `friction_level`（`0..3`）与 `friction_inflated_tokens`；
- `Verdict` 追加 `federated`（`bool`）与 `origin_node_id`（`string`）；
- 全局 `Counters` 追加 `ai_gateway_probes`、`friction_tokens_inflated`、`fed_verdicts_ingested`、`fed_verdicts_active`，直供 **Console UI v4.0** 8 格态势条。

### 5.3 回环观测台（Console UI v4.0）、SOC 导出、SSE、OpenMetrics 与 Edge 管理面契约

回环控制面（`internal/console`，`Connections = 32`）统一执行 `server.Local`、`StrictAuthority: true`、`Origin`/`Sec-Fetch-Site` 与常时间 SHA-256 `Authorization: Bearer <key>` 鉴权，对外暴露 **10 个**结构化端点；同时 `ouroboros-edge` 回环管理面暴露 **3 个**运维端点：

1. **`GET /control/snapshot` -> `engine.Snapshot`**（零 query，弱 `ETag: W/"snap-v2-..."`，纳入 `fedSeq`）；
2. **`GET /control/signals?after=<uint64>` -> `engine.SignalFeed`**（弱 `ETag: W/"signals-v2-..."`）；
3. **`GET /control/verdict?ip=<ip>` -> `engine.Verdict`**（单合法 IP 参数，自动合并本地与活跃联邦裁决并返回 `federated`/`origin_node_id`）；
4. **`POST /control/verify-token` -> `engine.TokenVerification`**（`POST`、零 query、`<= 4096 B` JSON，全 **21 通道** + 宽限纪元）；
5. **`GET /control/export/stix21` -> `engine.STIXBundle`**（零 query、`application/stix+json;version=2.1`、弱 `ETag: W/"stix-..."`，自动附加 `"ssh-decoy"`/`"redis-decoy"`/`"pg-decoy"`/`"dns-decoy"`/**`"ai-gateway-decoy"`** 标签）；
6. **`GET /control/export/sigma`**：零 query、`application/yaml; charset=utf-8`、`filename="ouroboros-sigma-rules.yml"`、弱 `ETag`，导出确定性 UUIDv5 纯 Go Sigma v2 YAML（Rule 2 纳入 `ai_gateway*` 路径）；
7. **`GET /control/export/iocs.json`**：零 query、`application/json; charset=utf-8`、`filename="ouroboros-iocs.json"`、弱 `ETag`；
8. **`GET /control/export/iocs.csv`**：零 query、`text/csv; charset=utf-8`、`filename="ouroboros-iocs.csv"`、弱 `ETag`，内置 OWASP 公式注入防护；
9. **`GET /control/verdicts/stream` -> 实时 SSE 裁决推送流**：零 query、`MaxVerdictSubscribers = 16` × `64` 缓冲槽（满载 `503`），实时向 `ouroboros-edge` 与 **Console UI v4.0** 推送本地与提级后的联邦裁决；
10. **`GET /control/metrics` -> 原生 OpenMetrics**：零 query/body、无 `ETag`/304，按冻结顺序输出 **49 指标族 / 55 条固定低基数序列**（含 `#46..#49`）；
11. **`ouroboros-edge` 回环管理面（`GET /edge/stats`, `GET /edge/metrics`, `POST /edge/reload`）**：`server.Local` + `StrictAuthority: true`，`/edge/metrics` 输出 **13 指标族 / 13 序列**（与 Core 合计 **62 族 / 68 序列**），`POST /edge/reload` 严守 `200`/`400`/`405`/`409`/`421` 全状态码契约。

### 5.4 OCSF `2004`（`v4.0.0`）日志与 Signed Webhook v2 异步输出契约

| 下沉渠道 | 配置参数 | 队列容量 | 载荷格式 / HTTP 契约 | 故障与退出语义 |
|---|---|---|---|---|
| **原生 JSONL 日志** | `-log <path>`（`-log-format jsonl`，默认） | `1024` | `0600` 权限追加写入；每行一条 JSON：`{"record_type":"event","event":{...}}` 或 `{"record_type":"signal","signal":{...}}` | 队列满时非阻塞丢弃并计入 `total.log_dropped`；`Store.Close()` 全量刷盘；`ouroboros forensics` 原生直读 |
| **OCSF `2004` 日志**（`ocsf.go`） | `-log <path> -log-format ocsf` | `1024` | 每行一条 **`OCSFFinding`**（**`OCSFProductVersion = "v4.0.0"`**、`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id: 1..5`） | 与原生 JSONL 共享非阻塞队列与优雅刷盘；`ouroboros forensics` 与 `ouroboros-bridge feedback` 原生直读 |
| **Signed Webhook v2**（`sinks.go`） | `-webhook <url>` + 可选 `-webhook-secret <secret>` | `256` | `POST` **`WebhookPayload`** JSON（`schema_version: "ouroboros.webhook.v2"`、`delivery_id`、`confidence_tier`、`worker_count`、`correlated_ips`）；超时 `3s`；可选 **`X-Ouroboros-Signature-256: sha256=<hex>`** | 队列满丢弃并计入 `total.webhook_dropped`；失败计入 `total.webhook_errors`；`Store.Close()` 最多等待 `2s` 排空 |

---

## 6. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦引擎、合成 AI 网关/RAG 与离线 ATT&CK 取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- OpenMetrics **49 + 13 = 62 指标族（68 序列）**、Console UI v4.0、**18 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 预渗透策略编译器 `ouroboros-bridge` 与 `ouroboros-sim` 详见 [Bridge 与 Sim 指南](bridge.md)。
- **21 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v4.0.0` 全开 10 项与全仓 **16 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵与全景调研详见 [核心技术创新总纲](innovations/README.md) 与 [全景技术调研百科](landscape/README.md)。
