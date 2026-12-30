# Ouroboros v4.1.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v4.1.0** 的系统拓扑、**23/23 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含纯 Go 1.22 标准库无环叶包 `internal/federation` 与 `internal/forensics`，以及 `internal/redisdecoy`/`internal/pgdecoy`/`internal/dnsdecoy`/`internal/smtpdecoy` 严禁依赖 `internal/engine`/`regexp`/`os/exec` 的反循环依赖边界）、三级锁序与双重防广播风暴模型、有界内存常数上界，以及遥测事件、认知摩擦自适应与 `CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v4.1.0"`**）、Signed Webhook v2、STIX 2.1（含 `"smtp-decoy"` 与 `"ai-gateway-decoy"` 标签）、Sigma v2 YAML & IOC JSON/CSV 导出、SSE `GET /control/verdicts/stream`、**Console UI v4.1（9 格态势条）**、`ouroboros-edge` 多诱饵一致性哈希池与 L3/L4 自适应 Tarpit、**原生 OpenMetrics `GET /control/metrics`（50 指标族 56 序列）/ `GET /edge/metrics`（15 指标族 15 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐、多节点 HMAC 威胁裁决联邦网、认知摩擦与合成内部 AI 网关/RAG 诱捕面、离线 10 项 ATT&CK 取证引擎、数据面/邮件凭据与外带 DNS 协议诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器、多诱饵高可用零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编排平台及原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v4.1.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`、严禁外发邮件（SMTP 黑洞）或访问宿主机云元数据/K8s 服务账号或真实 LLM 模型。
2. **多端口物理与信任域隔离**：对外 HTTP/AI 网关/迷宫诱捕面（`-listen`）、可选 SSH HASSH（`-ssh-listen`）、可选 Redis RESP2/RESP3（`-redis-listen`）、可选 PostgreSQL v3.0（`-pg-listen`）、**可选 RFC 5321/4954 ESMTP/SMTP（`-smtp-listen`）**、可选 RFC 1035 UDP DNS（`-dns-listen`）、可选多节点 HMAC 联邦入站面（`-fed-listen`，连接槽 `32`）、对内回环观测/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI v4.1**）以及 `ouroboros-edge` 数据面/回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **10 个**敏感接口执行常时间 SHA-256 Bearer 鉴权。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加 `friction.go` 四级认知摩擦、AI 网关/RAG、云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/SMTP/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零品牌泄露。
4. **严格三级锁序、无锁原子指针、双重防广播风暴与严格无环 Import DAG**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**严禁跨层反向或嵌套加锁**；`tx.Friction()` 仅读取 `Campaign.serial` 保护字段；热路径使用无锁 `atomic.Pointer[EpochWindow]`（Core）与 `atomic.Pointer[Policy]`（Edge）及无锁 0-alloc Jump Consistent Hash `SelectDecoyIndex`；代码层严守无环 DAG：**`internal/federation` 与 `internal/forensics` 为纯 Go 标准库叶包**，**`internal/engine` 仅依赖 `internal/scene`**，**`internal/bridge` 禁 import `internal/edge`**，**`internal/redisdecoy`/`pgdecoy`/`dnsdecoy`/`smtpdecoy` 禁 import `internal/engine`/`regexp`/`os/exec`**。
5. **非阻塞异步标准遥测、65 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 严格锁死 `50` 族 `56` 序列（Core）+ `15` 族 `15` 序列（Edge）= **`65` 族 / `71` 序列**低基数输出，配 **20 条 Prometheus 告警**；全仓 **23/23 Go 包**受 `go test -race`、**18 个原生 Go `func Fuzz*`（跨 13 包）**与 **13 包 43 项微基准**持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (REST / Cloud IMDS & K8s / Git & S3 / AI Gateway & RAG)"]
        W2["Worker-B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker-C (SSH / Redis / PG / SMTP / UDP DNS OOB)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v4.1.0"]
        EdgeProxy["ouroboros-edge (16节点一致性哈希池 + L3/L4 Tarpit + atomic.Pointer 热重载)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 15族, POST /edge/reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / 全池不可用 Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、协议诱捕与多节点联邦层"]
        DecoyEP["HTTP Decoy -listen (StrictAuthority: false, 32KiB Body)"]
        ProtoEP["SSH -ssh | Redis -redis | PG -pg | SMTP -smtp | UDP DNS -dns-listen"]
        FedEP["HMAC Federation -fed-listen / -fed-peers (internal/federation)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon + MCP + GraphQL + API/Diag + Cloud + Git/S3 + C4 AI Gateway/RAG + CustomLures + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 22通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / friction.go / 联邦合并表 8192 / 256槽环 / CampaignMeter / MetricsSnapshot)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、Console UI v4.1、离线取证与离线编译器治理闭环"]
        Console["internal/console (Console UI v4.1 9格态势条 + 10控制面接口 + 50指标族)"]
        Prom["Prometheus + 20条告警规则 (65族/71序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics (10项 ATT&CK -> MD/JSON/Sigma/CSV)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-format jsonl|ocsf v4.1.0, 1024缓冲)"]
        HookSink["Async Signed Webhook v2 -webhook (-webhook-secret, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v4.1.0 (-nodes 联邦拓扑 + preflight 8项)"]
        Forge["internal/forge + cmd/ouroboros-forge v4.1.0 (5格式含 HAR/AccessLog + diff)"]
        Sim["cmd/ouroboros-sim v4.1.0 (全开11项专项 + ADCR)"]
    end

    W1 --> EdgeProxy
    W2 --> EdgeProxy
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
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
    LogSink -->|"原生 JSONL / OCSF 2004 v4.1.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v4.1.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json"| Scene
    Bridge -->|"defense-plan.json + edge_decoy_pool"| EdgeProxy
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Sim -.->|"回归校验"| SiteHandler
```

---

## 3. Go 包职责与严格 Import DAG（23/23 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **23 个 Go 包均具备完整单元测试/集成测试覆盖（23/23）**，并严守三条反循环依赖架构红线：

1. **联邦与离线取证纯标准库叶包**：`internal/federation` 与 `internal/forensics` 严禁 import 任何 `internal/*` 或 `os/exec`；`internal/engine` 严禁 import `internal/federation` / `internal/forensics`，仅由组合根经纯 DTO 与回调接线。
2. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge`，因此 `internal/bridge` 绝对禁止 import `internal/edge`；由组合根 `cmd/ouroboros-bridge` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`。
3. **协议诱捕器与引擎反循环**：**`internal/redisdecoy`、`internal/pgdecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy`（v4.1.0 新增）** 绝对禁止 import `internal/engine` 与 `regexp`、`os/exec`，仅依赖 Go 1.22 标准库与 `internal/scene`；由组合根通过 `VerifyToken` / `MintToken` / `OnProbe` 三回调注入。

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
    SMTP["internal/smtpdecoy (v4.1.0)"]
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
    SIMCMD --> SMTP
    SIMCMD --> FED

    SCN --> SJ
    ENG --> SCN
    SITE --> ENG
    SITE --> SCN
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

各包边界与核心工程约束如下表所示（全部 **23/23** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **13 个包**另含 `bench_test.go` 共 **43 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`forensics`/`demo`/`version`）、全协议（含 `-smtp-listen`）与联邦组合根接线、Console 连接槽 `32` 与优雅退出 | `config`, `internal/{console,dnsdecoy,engine,federation,forensics,pgdecoy,redisdecoy,scene,server,site,smtpdecoy,sshdecoy}` | `main`（`const version = "v4.1.0"`） | 零外部 CLI 框架；`forensics` 精确退出码 `0`/`1`/`2`；绝不回显密钥 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）与治理闭环 CLI（`compile`/`diff`/`preflight`/`feedback`/`version`）；向 `PreflightDir` 注入 `edge.LoadPolicyBytes` | `internal/bridge`, `internal/edge` | `main`（`const version = "v4.1.0"`） | 组合根依赖 `internal/edge` 反循环；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译与语义 Diff CLI（`compile`/`inspect`/`diff`/`version`） | `internal/forge` | `main`（`const version = "v4.1.0"`） | `diff` 退出码 `0`=无差异、`1`=有差异、`2`=错误；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 `-decoy` 多诱饵池、`-tarpit-min`/`-tarpit-max` 与 `SIGHUP` 热重载 | `internal/{edge,server}` | `main`（`const version = "v4.1.0"`） | 复用 `server.{Listen,Local,Run}`；`-decoy <= 16`、`-tarpit-* <= 5s` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（全开 **11 项专项**含 `-smtp=true`） | `config`, `internal/{dnsdecoy,engine,federation,pgdecoy,redisdecoy,scene,site,smtpdecoy}` | `SimConfig`, `SimReport`, `main`（`const version = "v4.1.0"`） | 进程内模式拉起本地回环 Redis/PG/UDP DNS/SMTP 与双节点 HMAC 联邦 Hub 验证全栈闭环 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP 多监听网络边界、连接槽限流（`limited`）、`Host` 校验（`Wrap`）、超时与优雅停机 | 无 | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环地址；诱捕端口自动设 `WriteTimeout = delayMax + 8s` |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 威胁裁决联邦 Hub（`ouroboros-fed-v1`、`±5m` + 4096 Nonce Ring、8192/10m 零分配合并表、`FuzzFederationEnvelope` 与 2 项基准） | **无（纯 Go stdlib 叶包）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `NewHub`, `Hub`, `PeerVerdict`, `Envelope` | 严禁导入 `internal/*` 与 `os/exec`；`LoadKeyFile` 强检 `0600`；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证与 **10 项 MITRE ATT&CK（含 `T1071.003`）** 映射引擎（`FuzzForensicsIngest` 与 `BenchmarkForensicsAnalyze`） | **无（纯 Go stdlib 叶包）** | `Analyze`, `AnalyzeFile`, `RenderMarkdown`, `RenderJSON`, `RenderSigmaYAML`, `RenderIOCsCSV` | 严禁导入 `internal/*`、`os/exec` 与 `time.Now()`；`Lstat`+`SameFile` 禁符号链接 |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**22 通道** 4 形态 HoneyToken（新增 **`ChannelSMTP=22`**）、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelSMTP`, `EpochWindow`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、`friction.go`、联邦合并表、`datadecoy.go`/`dns.go`/`smtp.go`（`RecordSMTPProbe`）/`soc_export.go`/256 槽环/7 类信号/`CampaignMeter`/`verdict_stream.go`/`metrics.go`/`stix.go`（`"smtp-decoy"`）/`ocsf.go`（**`v4.1.0`**）与 4 项基准 | `internal/scene` | `Store`, `SMTPProbe`, `RecordSMTPProbe`, `ComputeFriction`, `FederatedVerdict`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`c.serial` 保护字段防竞态；`IngestFederatedVerdict` 绝不触发 `OnLocalVerdict` |
| `internal/site` ★ | 对外 HTTP 多协议、云原生（含 `SMTP_URL`/`smtp_url`）、迷宫与 C4 合成 AI 网关/RAG 诱捕面（3 个 Fuzz 与 5 项基准） | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | HTTP `<= 32 KiB`；GraphQL `<= 8 KiB`/零 `regexp`；S3 防 `..` 穿越；AI 网关零推理零反射 |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令矩阵、循环 `SCAN`、`ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、纯词法 SQL 路由、8 张敏感表（`ChannelPostgres=17`）、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀、反放大防环解析、原大小写提取、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| **`internal/smtpdecoy`** ★ *(v4.1.0)* | 纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕、`VRFY`/`EXPN` 签发 `ChannelSMTP=22`、32 KiB 零外发黑洞、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ReadLine`, `ParseCommand`, `DecodeAuthPlain`, `New`, `Serve` | `MaxConns=64`、`MaxCommands=64`、`MaxLineBytes=2048`（防 Smuggling）、`MaxDataBytes=32 KiB` 永不外发/落盘、`defer conn.Close()` 先于 `OnProbe` |
| `internal/console` | 回环观测、**Console UI v4.1（9 格态势条含 SMTP）**、10 控制面接口与 **原生 OpenMetrics `GET /control/metrics`（50 族 56 序列）** | `internal/engine`, `internal/replay` | `New`, `SetStreamKeepalive`, `Document` | 回环独占；`StrictAuthority`；常时间 Bearer + Same-Origin + 严格 CSP |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物发射（**`-nodes` `federation-mesh.json`**）、治理 Auto-Retire、**8 项 `preflight`**、`feedback`、`FuzzBridgeCompileBundle` 与 5 项基准 | `internal/scene`（**零依赖 `internal/edge`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `BuildFederationMesh`, `ValidateFederationMeshBytes`, `PreflightDir` | `16 MiB` 上限；`Lstat` 拒符号链接；`federation-mesh.json` 零真实密钥、`<= 16` 节点无自环 |
| `internal/forge` ★ | **5 格式**只读摄入（OpenAPI / Swagger / **HAR 1.2** / **Access Log** / Routes）、OpSec 编译、**`diff.go` 语义对比**、2 个 Fuzz（含 `FuzzForgeParseHARAndAccessLog`）与 **4 项基准**（含 `BenchmarkForgeCompileHAR`） | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarioFiles`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离；`diff` `Lstat` + 双边 `scene.Compile()` |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v4.1.0"`）、**多诱饵一致性哈希池（`1..16`, `SelectDecoyIndex` 0-alloc + 5s 冷却故障转移）**、**L3/L4 自适应分流 Tarpit（`<= 5s`）**、原子热重载、300s 零分配熔断器、**15 族 `/edge/metrics`**、`FuzzEdgePolicyLoad` 与 **7 项基准** | `internal/{bridge,engine,scene}` | `Version`, `ParseDecoyURLs`, `SelectDecoyIndex`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `ReloadPolicy`, `RenderMetrics`, `NewAdminHandler` | `8 MiB` 策略上限；Tarpit 绝不作用于 Allowlist/Virtual-Patch/正常回源；全死才 Fail-Open；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、Console 回环台（`32`）与可选联邦入站面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器（`sshdecoy`/`redisdecoy`/`pgdecoy`/`smtpdecoy`）通过 `MaxConns`（`64`, `1..512`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与 4096 桶 LRU 限速。捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空全部监听面，最后由 `defer store.Close()` 刷盘日志并排空 Webhook。
- **三级锁序**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`），绝不跨层嵌套；`Store.MetricsSnapshot()` 实测仅 `880.9 ns/op, 2 allocs/op`；双重防广播风暴阻止联邦回环；`pinned > 0` 防活跃战役被淘汰。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先清理过期，仍满则 LRU 淘汰 `pinned == 0` 战役 |
| 单战役 Worker / VHost / 令牌 / 变更环 | `64` / `16` / `256` / `256` | 固定常量 | 覆盖最旧条目，平滑回退确定性基线，**永不返回 `429`** |
| 多节点 HMAC 联邦表与重放环 | `8192` 条 / `10m` / `4096` 槽 | `PeerTableCap = MaxFederatedVerdicts = 8192`、`NonceRingCap = 4096` | 表满先扫过期再 O(1) 头驱逐；出站队列满非阻塞丢弃记 `Dropped++` |
| 离线取证流式解析 | `256 KiB/行` / `256 MiB` / `4096` 战役 | `MaxIOCs = 8192`、`MaxTimelinePerCampaign = 256` | 超长/坏行跳过记 `ParseErrors`；超总上限返 `ErrInputTooLarge` |
| 合成 AI 网关 / RAG | 请求体 `32 KiB` | `maxBodyParseBytes = 32 KiB` | 超限精确返 `413`；零推理零反射 |
| `OrgMesh` / `EpochWindow` / OpenMetrics | `16` 主机 / `6` 宽限槽 / 固定序列 | Core **`56`** + Edge **`15`** = **`71`** 条固定序列 | 零高基数标签杜绝 TSDB 膨胀 |
| ESMTP/SMTP 诱捕器（`-smtp-listen`, v4.1.0） | `64` 连接 / `64` 命令 / `2 KiB` 行 / `32 KiB` DATA | `MaxConns` `1..512`、`MaxLineBytes=2048`、`MaxDataBytes=32 KiB` | 超限 `500`/`552` 断连；零存储黑洞永不外发/落盘 |
| Edge 多诱饵池与 Tarpit（v4.1.0） | `1..16` 诱饵节点 / Tarpit `0..5s` | `MaxDecoyPoolSize=16`、`MaxTarpitDuration=5s`、5s 冷却 | 单节点故障环序重放（`<=64 KiB`）；全池不可用才 Fail-Open 回源 |
| UDP DNS / GraphQL / SSH / Redis / PG | DNS `512B`+4096 桶；GraphQL `8 KiB` 深度 `6`；TCP 各 `64` 连接 | 分配前全边界校验、零 `regexp` | DNS 非标/超频静默丢弃、PG 写返 `42501` |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Event`**：新增 SMTP 形态 `method: "SMTP"`、`user_agent: "smtp-client[/<heloHost>]"`、`route_kind: "smtp_decoy"`、`path: "/smtp|/smtp/auth|/smtp/vrfy|/smtp/data"`。
- **7 类主动防御信号与 22 通道 HoneyToken**：覆盖 `1..22`（新增 `ChannelSMTP = 22` / `"smtp"`），全局 `Counters` 新增 `smtp_probes`（`omitempty`）直供 **Console UI v4.1** 9 格态势条。
- **回环控制面（10 接口）与 Edge 管理面（3 接口）**：
  - `/control/metrics` 输出 **50 指标族 / 56 条固定序列**（新增 `#50 ouroboros_smtp_probes_total`）；
  - `/edge/metrics` 输出 **15 指标族 / 15 条固定序列**（新增 `#14 decoy_failovers`, `#15 tarpit_ms`），合计 **65 族 / 71 序列**；
  - `/control/export/stix21` 附加 `"smtp-decoy"` 标签；`/control/export/sigma` Rule 3 纳入 `smtp_decoy` 与 `attack.t1071.003`；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v4.1.0"`**，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- Redis RESP、PostgreSQL Wire 与 **RFC 5321/4954 ESMTP/SMTP 诱捕**详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **10 项 MITRE ATT&CK 离线取证**详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 多诱饵高可用池、L3/L4 自适应 Tarpit 与 **15 族 Edge 指标**详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑、**8 项 `preflight`** 与 `ouroboros-sim v4.1.0` 详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **50 + 15 = 65 指标族（71 序列）**、Console UI v4.1、**20 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **13 包 43 项微基准**与 `ouroboros-sim v4.1.0` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- **22 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v4.1.0` 全开 11 项与全仓 **18 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
