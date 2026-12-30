# Ouroboros v3.3.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v3.3.0** 的系统拓扑、**20/20 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含 `internal/redisdecoy`、`internal/pgdecoy` 与 **`internal/dnsdecoy`** 严禁依赖 `internal/engine` / `regexp` 的反循环依赖边界）、三级锁序与有界内存模型，以及遥测事件、`CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v3.3.0"`**）、Signed Webhook v2、STIX 2.1（含 `"redis-decoy"`/`"pg-decoy"`/`"dns-decoy"` 标签）、**Sigma v2 YAML & IOC JSON/CSV 导出**、SSE `GET /control/verdicts/stream`、**Console UI v3.3**、**`ouroboros-edge` 原子热重载**与 **原生 OpenMetrics `GET /control/metrics`（45 指标族 51 序列）/ `GET /edge/metrics`（13 指标族 13 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐、数据面与外带 DNS 协议诱捕、深度 Git/S3 循环迷宫、离线 API 场景编译器、零停机原子热重载 Fail-Open 边缘代理、预渗透动态防御平台与原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v3.3.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec` 或访问宿主机云元数据/K8s 服务账号。
2. **多端口物理与信任域隔离**：对外 HTTP 诱捕面（`-listen`，含深度 Git/S3 循环迷宫）、可选 SSH HASSH（`-ssh-listen`）、可选 Redis RESP2/RESP3（`-redis-listen`）、可选 PostgreSQL v3.0（`-pg-listen`）、可选 **RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）**、对内回环观测/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 Console UI v3.3）以及 `ouroboros-edge` 数据面/回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **10 个**敏感接口执行常时间 SHA-256 Bearer 鉴权。
3. **高仿真多协议反指纹、MTD 轮转与 OpSec 净化**：HTTP 诱捕面与 S3 循环迷宫关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零品牌泄露。
4. **严格三级锁序、无锁原子指针与严格反循环 Import DAG**：`Store.mu` 全局注册表锁、单战役 `Campaign.serial` 与 `verdictHub.mu` **严禁嵌套**；热路径使用无锁 `atomic.Pointer[EpochWindow]`（Core）与 `atomic.Pointer[Policy]`（Edge）；`Store.MintDataDecoyToken` 在 `campaignID != ""` 时完全无锁；`Store.MetricsSnapshot()` 锁外读取无锁指针与原子计数，再单次 `Store.mu` 聚合且绝不获取 `Campaign.serial`；代码层保持严格无环 DAG：**`internal/bridge` 绝对禁止 import `internal/edge`**，且 **`internal/redisdecoy`、`internal/pgdecoy` 与 `internal/dnsdecoy` 绝对禁止 import `internal/engine` / `regexp`**。
5. **非阻塞异步标准遥测、低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 严格锁死 `45` 族 `51` 序列（Core）与 `13` 族 `13` 序列（Edge）低基数输出；全仓 **20/20 Go 包**受 `go test -race`、**13 个原生 Go `func Fuzz*`**（12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 跨 10 包）与 **10 包 35 项微基准**持续守卫。

---

## 2. 系统拓扑

下图展示流量经支持零停机热重载的 `ouroboros-edge v3.3.0`、HTTP/迷宫诱捕面与 SSH/Redis/PostgreSQL/UDP DNS 协议诱捕面进入，经确定性世界合成、无锁 `EpochWindow`、256 槽变更环与 `verdictHub` 关联，最终扇出至 Console UI v3.3、OpenMetrics（`/control/metrics` & `/edge/metrics`）、SSE `/control/verdicts/stream`、STIX 2.1、Sigma v2 YAML、IOC JSON/CSV、OCSF `2004`（`v3.3.0`）、Webhook v2 及离线编译器治理闭环的完整架构：

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (REST / Cloud IMDS / K8s / Git & S3 迷宫)"]
        W2["Worker-B (GraphQL / DiagWorkflow / MCP)"]
        W3["Worker-C (SSH / Redis / PG / UDP DNS OOB)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v3.3.0"]
        EdgeProxy["ouroboros-edge (4阶段 + atomic.Pointer 零停机热重载)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 13族, POST /edge/reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / 50ms & 300s 0分配 Breaker Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界与协议诱捕层: server + ssh/redis/pg/dnsdecoy"]
        DecoyEP["HTTP Decoy -listen (StrictAuthority: false, limited 连接槽)"]
        ProtoEP["SSH -ssh | Redis -redis | PG -pg | UDP DNS -dns-listen (MaxConcurrent=64)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon (/.env 含 OOB_TELEMETRY_HOST) + MCP + GraphQL + Diag + cloud.go + labyrinth.go (Git/S3) + CustomLures + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson (<= 32KiB)"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 20通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / atomic EpochWin / datadecoy & dns.go / soc_export.go / 256槽环 / CampaignMeter / verdictHub / MetricsSnapshot)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、Console UI v3.3 与离线编译器治理闭环"]
        Console["internal/console (Console UI v3.3 6格协议条 + 10控制面接口 + 45指标族)"]
        Prom["Prometheus + 16条告警规则 (共享回环 Scrape)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-format jsonl|ocsf v3.3.0, 1024缓冲)"]
        HookSink["Async Signed Webhook v2 -webhook (-webhook-secret, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v3.3.0 (Auto-Retire + diff -retire-out + preflight)"]
        Forge["internal/forge + cmd/ouroboros-forge v3.3.0 (OpenAPI/Swagger/Routes)"]
        Sim["cmd/ouroboros-sim v3.3.0 (RAW + Cloud + Redis/PG + DNS + Labyrinth + ADCR)"]
    end

    W1 --> EdgeProxy
    W2 --> EdgeProxy
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子分流 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP --> SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe"| Engine
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    Bridge -->|"scenario.json + defense-plan.json (preflight 闸门)"| Scene
    Bridge -->|"defense-plan.json (SIGHUP / POST /edge/reload)"| EdgeProxy
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    LogSink -->|"原生 JSONL / OCSF 2004 v3.3.0"| Bridge
    Sim -.->|"回归校验"| SiteHandler
```

---

## 3. Go 包职责与严格 Import DAG（20/20 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **20 个 Go 包均具备完整单元测试/集成测试覆盖（20/20）**，并严守两条反循环依赖架构红线：

1. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge`，因此 **`internal/bridge` 绝对禁止 import `internal/edge`**；由组合根 `cmd/ouroboros-bridge` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`。
2. **协议诱捕器与引擎反循环**：**`internal/redisdecoy`、`internal/pgdecoy` 与 `internal/dnsdecoy`（v3.3.0）绝对禁止 import `internal/engine` 与 `regexp`**，仅依赖 Go 1.22 标准库与 `internal/scene`；由组合根 `cmd/ouroboros` 与 `cmd/ouroboros-sim` 通过 `Config.VerifyToken`、`Config.MintToken` 与 `Config.OnProbe` 三回调注入 `EpochWindow` 与 `engine.Store`。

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

各包边界与核心工程约束如下表所示（全部 **20/20** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **10 个包**另含 `bench_test.go` 共 **35 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`demo`/`version`）、`-redis-listen`/`-pg-listen`/`-dns-listen` 组合根三回调接线、Console 连接槽 `32`、`runCtx` 并发优雅退出与 `store.Close()` | `config`, `internal/{console,dnsdecoy,engine,pgdecoy,redisdecoy,scene,server,site,sshdecoy}` | `main`（`const version = "v3.3.0"`） | 零外部 CLI 框架；`listenUDP` 强检数值 `IP:port`/`:port`；绝不回显 `-webhook-secret` |
| `cmd/ouroboros-bridge` | 预渗透编译与治理闭环 CLI（`compile`/`diff`/`preflight`/`feedback`/`version`）；向 `PreflightDir` 注入 `edge.LoadPolicyBytes` | `internal/bridge`, `internal/edge` | `main`（`const version = "v3.3.0"`） | 组合根依赖 `internal/edge` 反循环；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 OpenAPI / Swagger / 路由清单场景编译器 CLI（`compile`/`inspect`/`version`） | `internal/forge` | `main`（`const version = "v3.3.0"`） | 退出码 `0`/`1`/`2`；文件输出采用原子 `O_WRONLY\|O_CREATE\|O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open L1–L4 影子分流反向代理 CLI（`serve`/`check`/`version`），`-plan` 非空时启动独立 `SIGHUP` 热重载协程 | `internal/{edge,server}` | `main`（`const version = "v3.3.0"`） | 复用 `server.{Listen,Local,Run}`；`SIGHUP` 退出时 `signal.Stop` 零泄漏；`-console` 强检 `0600` `-key-file` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发基准与 CI 回归仿真器（6 项 RAW + `-cloud` + `-redis` + `-pg` + **`-dns` + `-labyrinth`**） | `config`, `internal/{dnsdecoy,engine,pgdecoy,redisdecoy,scene,site}` | `SimConfig`, `SimReport`, `main`（`const version = "v3.3.0"`） | 默认拉起本地 `127.0.0.1:0` Redis/PG/UDP DNS 诱捕器验证全协议双向归因与 Git/S3 跨 `max_depth` 滚动 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（测试 `package config_test` 无环测 4 套预设） | `var Default []byte`（`//go:embed default.json`） | 所有 JSON 键名 `[a-z_]`、零 `null`、OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP 双监听网络边界、连接槽限流（`limited`）、`Host` 校验包装（`Wrap`）、超时管理、1 秒定时 `Sweep` 与优雅停机 | 无 | `Local(addr)`, `Listen(addr)`, `Wrap(authority, next)`, `Endpoint`, `Run(...)` | `Local` 严格限制数字回环地址；诱捕端口自动设 `WriteTimeout = delayMax + 8s` |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**20 通道** 4 形态 HoneyToken（保留 `ChannelGit=2`，含 `18=dns`, `19=object_store`, `20=git_commit`）、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelDNS`, `ChannelObjectStore`, `ChannelGitCommit`, `EpochWindow`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、`datadecoy.go` + **`dns.go`**（`RecordDNSProbe`）、**`soc_export.go`**（Sigma v2 YAML & IOC JSON/CSV 含 OWASP CSV 防注入）、256 槽 `mutationLRU`、7 类信号、`EpochWindow`、`DiagWorkflow`、`CampaignMeter`、`verdict_stream.go`、`metrics.go`、`stix.go`（`"dns-decoy"`）、`ocsf.go`（`v3.3.0`）、`sinks.go`、`verdict.go` 与 4 项基准 | `internal/scene` | `Store`, `DNSProbe`, `RecordDNSProbe`, `ExportSigmaYAML`, `IOCBundle`, `ExportIOCsJSON`, `ExportIOCsCSV`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序（`Store.mu`、`Campaign.serial`、`verdictHub.mu` 严禁嵌套）；`MintDataDecoyToken` 独立序号 `10000+dataTokenSeq` |
| `internal/site` ★ | 对外 HTTP 多协议、云原生与循环迷宫诱捕面：Recon（`/.env` 增 `OOB_TELEMETRY_HOST`）、MCP、有界 GraphQL（`FuzzGraphQLParser`）、4 态 `DiagWorkflow`/SSE、API/Epoch、云 IMDS/K8s、**C3 `labyrinth.go`（深度 Git 6 路由 + 循环 S3 XML 迷宫 + `FuzzS3ContinuationCursor`）**、`CustomLures`、Catch-All 与 4 项基准 | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | HTTP `<= 16 KiB`；GraphQL `<= 8 KiB`/零 `regexp`；S3 防 `..` 穿越零反射、游标 `<= 128 B` |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`（`1..512`）、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令诱捕矩阵、循环 `SCAN`、敏感键签发 `ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxArgs=64`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、SSL 降级 `'N'`、纯词法零正则 SQL 路由、8 张敏感表签发 `ChannelPostgres=17`、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxStartupBytes=8 KiB`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| **`internal/dnsdecoy`** ★ *(v3.3.0)* | 纯 Go RFC 1035 UDP DNS 外带金丝雀诱捕器、反放大防环解析、原大小写 Base64url 提取、全记录合成（`A`/`AAAA`/`TXT`/`SRV`/`CNAME`/`MX`/`NS`）、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `BuildQueryPacket`, `ParseResponse`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图 + `MaxCompressionJumps=16`、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速、`OnProbe` 先于 `WriteTo` |
| `internal/console` | 回环观测、**Console UI v3.3（6 格协议与 ADCR 条 + 一键导出 Sigma/IOC/STIX + SSE + OpenMetrics 抽屉）**、10 个控制面接口与 **原生 OpenMetrics `GET /control/metrics`（45 指标族 51 序列）** | `internal/engine`, `internal/replay` | `New(store, target, key, build)`, `SetStreamKeepalive`, `Document` | 回环独占；`StrictAuthority`；常时间 Bearer + Same-Origin + 严格 CSP；3 个新 SOC 导出端点支持弱 `ETag`/304 |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)` 处理器，零套接字，固定时钟与固定签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、6 规则 `TruthGate`、Edmonds-Karp 最小割、4 目标发射、治理 Auto-Retire、`diff -retire-out`、7 项 `preflight`、`feedback`、`FuzzBridgeCompileBundle` 与 5 项基准 | `internal/scene`（**零依赖 `internal/edge`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `ApplyGovernance`, `PreflightDir`, `DefensePlan` | `16 MiB` 上限；`Lstat`+`SameFile` 拒符号链接；`scenario.json` 进程内经 `scene.Compile` 强检 |
| `internal/forge` ★ | OpenAPI 3.x / Swagger 2.0 / 路由清单只读摄入、OpSec 场景编译、`FuzzForgeParseAuto` 与 3 项基准 | `internal/scene` | `MaxInputBytes`, `MaxEndpoints`, `MaxLuresCap`, `ParseAuto`, `Compile` | `4 MiB` 输入上限；17 精确 + 4 前缀保留路径保护；`<= 32 KiB` `scene.Compile()` 强检 |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v3.3.0"`）、**`atomic.Pointer[Policy]` 零停机热重载（`reloadMu` + `POST /edge/reload`）**、300s 零分配熔断器、Console RPC + SSE、`/edge/stats` + `GET /edge/metrics`（**13 族 13 序列**）、`FuzzEdgePolicyLoad` 与 **6 项基准** | `internal/{bridge,engine,scene}` | `Version`, `ErrNoPolicyPath`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `ReloadPolicy`, `ReloadPolicyFile`, `ReloadResponse`, `RenderMetrics`, `NewAdminHandler` | `8 MiB` 策略上限（拒符号链接，RE2 `<= 512 B`）；热路径零锁；坏策略旧规则保活；`50ms` Fail-Open；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构与有界内存模型

### 4.1 监听隔离与连接槽控制（`internal/server` + 协议诱捕器）

`server.Run` 为每个 `Endpoint` 独立实例化连接限流器与 `http.Server`：

```go
type Endpoint struct {
    Listener        net.Listener
    Handler         http.Handler
    Connections     int           // 1..512，缓冲 channel 限制同时活跃 TCP 连接数
    StrictAuthority bool          // console 为 true（经 Wrap 校验 Host）；decoy 为 false
    WriteTimeout    time.Duration // 默认 15s；启用 Tarpit 时自动提升至 delayMax + 8s
}
```

- **连接槽与协程背压**：HTTP 监听器通过 `limited` 通道槽控流；TCP 诱捕器（`sshdecoy`/`redisdecoy`/`pgdecoy`）通过 `MaxConns`（`64`, `1..512`）信号量与 `context.AfterFunc` 撤除 deadline 排空；UDP 诱捕器（`dnsdecoy`）通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与有界 4096 桶 LRU 每 IP 令牌桶控流并经 `wg.Wait()` 排空。
- **HTTP 超时护栏**：`ReadHeaderTimeout: 5s`、`ReadTimeout: 10s`、`IdleTimeout: 30s`、`MaxHeaderBytes: 16 KiB`、`ErrorLog: io.Discard`。诱捕端口在配置 `-delay-max` 时自动将 `WriteTimeout` 调整为 `delayMax + 8s`。
- **后台清理与优雅停机**：`Run` 内置 1 秒周期 `time.Ticker` 调用 `store.Sweep()`；捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空 HTTP、Console、`-ssh-listen`、`-redis-listen`、`-pg-listen` 与 `-dns-listen`，随后由 `defer store.Close()` 刷盘 JSONL/OCSF 日志并等待最多 `2s` 排空 Webhook 告警。

### 4.2 三级锁序、无锁原子指针与 `pinned` 引用计数（`internal/engine`）

`engine.Store` 严格执行三级锁分离协议（`Store.mu`、`Campaign.serial` 与 `verdictHub.mu` **严禁任意形式嵌套**）：

1. **无锁纪元指针 `Store.epochWin atomic.Pointer[scene.EpochWindow]`**
   - `Store.EpochWindow()` 在热路径中零锁供给 HTTP、`redisdecoy`、`pgdecoy` 与 `dnsdecoy` 的 `VerifyToken` 回调。
   - `Store.MintDataDecoyToken` 使用独立原子序列 `10000 + s.dataTokenSeq.Add(1)`，当 `campaignID != ""` 时全程无锁；`campaignID == ""` 时仅短暂获取 `Store.mu` 查找同 IP 活跃战役，绝不获取 `Campaign.serial` 或 `verdictHub.mu`。
2. **第一级：全局注册表锁 `Store.mu`（短临界区）**
   - 保护 `live`、`recent`、`events`、`signals`、`total` 以及观测计数（`totalEstClientTokens`、`totalSSHProbes`、`totalRedisProbes`、`totalPGProbes`、`totalDNSProbes`、`signalsByRule`）。
   - 请求进入时查找/创建 `*Campaign`、递增 `campaign.pinned++` 后**立即释放 `Store.mu`**。
   - `Store.RecordStall` 与 `Store.MetricsSnapshot()` 均仅获取短 `Store.mu`（v3.3.0 实测 `MetricsSnapshot()` 仅 `854.4 ns/op, 2 allocs/op`）。
   - `RecordSSHProbe`、`RecordRedisProbe`、`RecordPGProbe` 与 `RecordDNSProbe` 均在释放全部锁后再异步扇出至 JSONL/OCSF、Signed Webhook v2 与 SSE 裁决流。
3. **第二级：单战役串行锁 `Campaign.serial`（业务临界区）**
   - 保护单战役的 `depth`、`cycles`、`workers`、`vhosts`（`<= 16`）、`issuedTokens`、`mutations` 256 槽变更环、固定 `[24]uint32` 复合令牌环与信号去重表。
4. **第三级：SSE 订阅注册表锁 `verdictHub.mu`（独立锁外扇出）**
   - 仅保护 SSE 订阅者通道集合（上限 `MaxVerdictSubscribers = 16` × `64` 缓冲槽），满缓冲非阻塞丢弃并递增 `verdictDropped`。
5. **`pinned` 防回收保护**：`Sweep()` 与 LRU 淘汰均跳过 `pinned > 0` 的活跃战役。

### 4.3 两阶段锁外 Tarpit 抖动、上下文取消与 `RecordStall`

无锁 **`(s *Store) TarpitDelayForDepth(depth int) time.Duration`** 在释放 `Campaign.serial` 与 `Store.mu` 后执行：浅层（`depth < 2`）约束在 `[lo, lo + span/4]`，深层（`depth >= 2`）采用对数正态重尾分布并钳制于 `[DelayMin, DelayMax]`。休眠结束或客户端取消后回调 `s.store.RecordStall(outcome.CampaignID, stallMS, aborted)` 统一记入 `CampaignMeter`。

### 4.4 有界内存与抗 DoS 上界总表

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先触发过期清理，仍满则 LRU 淘汰最久未活跃且 `pinned == 0` 的战役 |
| 单战役追踪 Worker / VHost 数 | `64` / `16` | `MaxWorkersPerCampaign` / `MaxVHostsPerCampaign = 16` | 达到上限后保持有界集合，避免随机 UA/Host 膨胀 |
| 单战役签发令牌元数据 / 变更环 | `256` / `256` | 固定常量（含 Secret/Deployment/`job:<id>`） | 覆盖最旧条目，被淘汰资源平滑回退确定性基线，**永不返回 `429`** |
| 单战役探测信号去重槽 | `64` | 固定常量 | 限制随机模糊探测、GraphQL/SSH/Redis/PG/DNS/迷宫探测风暴 |
| `OrgMesh` 与 `EpochWindow` | `16` 主机 / `6` 宽限槽 | `MaxMeshHosts = 16`, `MaxEpochGrace = 6` | 编译期不可变切片 + 栈分配 `[16]uint8`；固定 `[6]EpochSlot` 无锁指针 |
| `CampaignMeter` 与 OpenMetrics 序列 | 零额外堆分配 / 固定序列 | 纯值嵌入 + `[24]uint32` 环；Core **`51`** + Edge **`13`** 序列 | 固定槽覆盖滑动估算；严禁任何高基数标签杜绝 TSDB 膨胀 |
| 深度 Git & 循环 S3 XML 迷宫（v3.3.0） | 游标 `128 B` / `100 万`页 | `maxS3KeyBytes = 256`, `maxS3KeySegments = 8`, 仅 `GET`/`HEAD` | 非法路径/游标返零反射 `400` XML；翻页跨 `max_depth` 循环永不 `429` |
| UDP DNS 诱捕器（`-dns-listen`, v3.3.0） | `64` 并发 / `512 B` 报文 | `MaxConcurrent` `1..512`, `MaxResponseBytes=512`, 栈 `[8]uint64` 位图, `4096` 桶 LRU 限速 (`30/s`, burst `60`) | 超限/非标/超频静默丢弃；畸形仅回 12B `FORMERR`；`ANY` 返 `NOTIMP` |
| GraphQL / SSH / Redis / PostgreSQL | GraphQL `8 KiB` 深度 `6`；TCP 各 `64` 连接 | `MaxConns` `1..512`；Redis `32 KiB` / `128` 命令；PG `32 KiB` / `64` 查询 | 分配前先验长，零 `regexp`，PG 写操作恒返 `42501` |
| 全局事件环 / 信号环 / 异步队列 | `2048` / `512` / `1024` / `256` | `-events` `64..16384`；`SignalLimit = 512`；Webhook 超时 `3s` | 满载循环覆盖或非阻塞丢弃并记入独立丢弃指标 |

---

## 5. 核心数据结构与遥测契约

### 5.1 单次交互遥测事件（`engine.Event`）

每次访问 HTTP 诱捕面（含深度 Git/S3 迷宫）或 SSH / Redis / PostgreSQL / UDP DNS 协议诱捕面均生成结构化 `engine.Event`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `seq` / `at` | `uint64` / `time.Time` | 进程内单调递增序号与 RFC 3339 UTC 时间戳 |
| `campaign_id` / `worker_id` | `string` | 12 位小写十六进制战役 ID 与 8 位 Worker 指纹 `SHA-256(ip + "\|" + normalizedUA)[:8]` |
| `ip` / `vhost` | `string` | 客户端 IP；`vhost`（`omitempty`）为规范化目标虚拟主机（≤96 B） |
| `user_agent` / `method` | `string` | 净化后 `User-Agent`（SSH 为 Banner；Redis `redis-client[/<name>]`；PG `pg-client[/<app>]`；**DNS `dns-client[/<exfilLabel>]`**）与方法（HTTP 或 `"SSH"`/`"REDIS"`/`"POSTGRES"`/`"DNS"`） |
| `path` / `query` / `payload_sample` | `string` | 截断净化后的路径（DNS 为 `"/dns/canary"` 或 `"/dns/query"`）、查询串与摘要采样（≤512 B） |
| `honeytoken_id` / `token_action` | `string` | HoneyToken ID（`ht-<campaign8>-<seq4>`）与动作（`issued` / `redeemed` / `invalid`） |
| `route_kind` / `resource_id` | `string` | 归一化路由类别（含 `labyrinth_git`、`labyrinth_s3_list`、`labyrinth_s3_object`、`ssh_decoy`、`redis_decoy`、`pg_decoy`、`dns_decoy`）与关联实体 ID |
| `depth` / `epoch_lag` | `int` | 战役当前因果深度；`epoch_lag`（`omitempty`）标记跨纪元宽限重放 |
| `status` / `latency_ms` / `bytes` | `int` / `int64` / `int` | 响应状态码（SSH/Redis/PG/DNS 固定 `200`）、完整耗时与响应字节数 |
| `signals` | `[]string` | 本次事件触发的主动防御信号规则名列表 |

### 5.2 主动防御信号（`engine.Signal`）与 `CampaignMeter` 契约

**Ouroboros v3.3.0 全部 7 类主动防御信号与置信分层（`RuleConfidenceTier`）矩阵：**

| 规则名 (`rule`) | 严重级别 | 置信分层 | 触发条件 | 每战役去重键 |
|---|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 公开侦察诱饵、`custom_lures[]`、深度 Git 6 路由、循环 S3 迷宫、云 IMDS/K8s、MCP 或 GraphQL 内省 | `(campaign, path)` |
| `honeytoken_issued` | `low` | `L1` | 引擎签发新 HoneyToken（全量 **20 通道** `1..20`，任意 4 形态） | `(token_id)` |
| `exploit_probe_captured` | `medium` | `L2` | Catch-All、编码异常、异常 GraphQL/MCP、Git/S3 畸形/非法方法探测、IMDS/K8s 非法方法、SSH/Redis/PG/**DNS（`dns_probe`）** 或伪造令牌 | `(campaign, worker_id, probe_category, path, detail)`（上限 `64`） |
| `honeytoken_redeemed` | `medium` | `L3` | 携带经 `VerifyAnyTokenWindow` 验签通过的合法 HoneyToken（覆盖全部 HTTP/迷宫/Redis/PG/UDP DNS） | `(token_id, worker_id)` |
| `stateful_chain_pivot` | `high` | `L3` | 推进因果深度（`auth/exchange`、`secrets/rotate`、`deployments/verify`、`nodes/diag`、**S3 循环翻页 `s3_list_page`** 或 MCP/GraphQL 变更） | `(campaign, depth)` |
| `multi_worker_correlation` | `critical` | `L4` | 合法 HoneyToken 被不同 `worker_id` 兑现（含跨 HTTP ↔ Redis/PG/UDP DNS），或新 Worker 借合法令牌接入已有战役 | `(campaign, origin_worker, redeemer_worker)` |
| `deep_loop_engaged` | `critical` | `L4` | 战役达到 `depth == deep_loop_depth`（默认 `4`）及每次跨越完整 `max_depth` 循环滚动 | `(campaign, milestone_depth)` |

**`CampaignSummary` 与全局 `Counters` 扩展**：全局 `Counters` 含 `defender_exec_us`、`stall_ms`、`client_aborts` 及 `omitempty` 字段 `ssh_probes`、`redis_probes`、`pg_probes` 与 **`dns_probes`（v3.3.0）**，直供 Console UI v3.3 6 格协议与 ADCR 态势条。

### 5.3 回环观测台（Console UI v3.3）、SOC 导出、SSE、OpenMetrics 与 Edge 管理面契约

回环控制面（`internal/console`，`Connections = 32`）统一执行 `server.Local`、`StrictAuthority: true`、`Origin`/`Sec-Fetch-Site` 与常时间 SHA-256 `Authorization: Bearer <key>` 鉴权，对外暴露 **10 个**结构化端点；同时 `ouroboros-edge` 回环管理面暴露 **3 个**运维端点：

1. **`GET /control/snapshot` -> `engine.Snapshot`**（零 query，弱 `ETag: W/"snap-v2-..."`）；
2. **`GET /control/signals?after=<uint64>` -> `engine.SignalFeed`**（弱 `ETag: W/"signals-v2-..."`）；
3. **`GET /control/verdict?ip=<ip>` -> `engine.Verdict`**（单合法 IP 参数）；
4. **`POST /control/verify-token` -> `engine.TokenVerification`**（`POST`、零 query、`<= 4096 B` JSON，全 20 通道 + 宽限纪元）；
5. **`GET /control/export/stix21` -> `engine.STIXBundle`**（零 query、`application/stix+json;version=2.1`、弱 `ETag: W/"stix-..."`，自动附加 `"ssh-decoy"`/`"redis-decoy"`/`"pg-decoy"`/**`"dns-decoy"`** 标签）；
6. **`GET /control/export/sigma`（v3.3.0 新增）**：零 query、`application/yaml; charset=utf-8`、`Content-Disposition: attachment; filename="ouroboros-sigma-rules.yml"`、弱 `ETag: W/"sigma-..."`，导出确定性 UUIDv5 纯 Go Sigma v2 YAML 检测规则包；
7. **`GET /control/export/iocs.json`（v3.3.0 新增）**：零 query、`application/json; charset=utf-8`、`filename="ouroboros-iocs.json"`、弱 `ETag: W/"iocs-json-..."`，导出 `ouroboros-ioc-v1` 确定性排序 JSON；
8. **`GET /control/export/iocs.csv`（v3.3.0 新增）**：零 query、`text/csv; charset=utf-8`、`filename="ouroboros-iocs.csv"`、弱 `ETag: W/"iocs-csv-..."`，导出 RFC 4180 CSV（内置 **OWASP 公式注入防护**）；
9. **`GET /control/verdicts/stream` -> 实时 SSE 裁决推送流**：零 query、`MaxVerdictSubscribers = 16` × `64` 缓冲槽（满载 `503`），供 `ouroboros-edge` 与 Console UI v3.3 消费；
10. **`GET /control/metrics` -> 原生 OpenMetrics**：零 query/body、无 `ETag`/304，按冻结顺序输出 **45 指标族 / 51 条固定低基数序列**（含 `#45 ouroboros_dns_probes_total`）；
11. **`ouroboros-edge` 回环管理面（`GET /edge/stats`, `GET /edge/metrics`, `POST /edge/reload`）**：`server.Local` + `StrictAuthority: true`，`/edge/metrics` 输出 **13 指标族 / 13 序列**（含 `#12`/`#13` 重载计数），`POST /edge/reload` 严守 `200`/`400`/`405`/`409`/`421` 全状态码契约。

### 5.4 OCSF `2004`（`v3.3.0`）日志与 Signed Webhook v2 异步输出契约

| 下沉渠道 | 配置参数 | 队列容量 | 载荷格式 / HTTP 契约 | 故障与退出语义 |
|---|---|---|---|---|
| **原生 JSONL 日志** | `-log <path>`（`-log-format jsonl`，默认） | `1024` | `0600` 权限追加写入；每行一条 JSON：`{"record_type":"event","event":{...}}` 或 `{"record_type":"signal","signal":{...}}` | 队列满时非阻塞丢弃并计入 `total.log_dropped`；`Store.Close()` 全量刷盘 |
| **OCSF `2004` 日志**（`ocsf.go`） | `-log <path> -log-format ocsf` | `1024` | 每行一条 **`OCSFFinding`**（**`OCSFProductVersion = "v3.3.0"`**、`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id: 1..5`） | 与原生 JSONL 共享非阻塞队列与优雅刷盘；`ouroboros-bridge feedback` 原生直读 |
| **Signed Webhook v2**（`sinks.go`） | `-webhook <url>` + 可选 `-webhook-secret <secret>` | `256` | `POST` **`WebhookPayload`** JSON（`schema_version: "ouroboros.webhook.v2"`、`delivery_id`、`confidence_tier`、`worker_count`、`correlated_ips`）；超时 `3s`；可选 **`X-Ouroboros-Signature-256: sha256=<hex>`** | 队列满丢弃并计入 `total.webhook_dropped`；失败计入 `total.webhook_errors`；`Store.Close()` 最多等待 `2s` 排空 |

---

## 6. 相关文档

- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- OpenMetrics 45 + 13 指标全量清单、Console UI v3.3、16 条 Prometheus 告警与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 10 包 35 项微基准与 `ouroboros-sim v3.3.0` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 预渗透策略编译器 `ouroboros-bridge` 与 `ouroboros-sim` 详见 [Bridge 与 Sim 指南](bridge.md)。
- 20 通道 HoneyToken 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim -dns=true -labyrinth=true` 与全仓 13 个原生 Go `func Fuzz*` 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵与全景调研详见 [核心技术创新总纲](innovations/README.md) 与 [全景技术调研百科](landscape/README.md)。
