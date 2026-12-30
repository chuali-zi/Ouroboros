# Ouroboros v3.1.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v3.1.0** 的系统拓扑、**17/17 有测试覆盖 Go 包**的职责与严格无环 Import DAG、三级锁序与有界内存模型，以及遥测事件、`CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v3.1.0"`**）、Signed Webhook v2、STIX 2.1、SSE `GET /control/verdicts/stream` 实时判别总线与 **原生 OpenMetrics `GET /control/metrics` / `GET /edge/metrics`** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐、离线 API 场景编译器、Fail-Open 影子分流边缘代理、预渗透动态防御平台与原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v3.1.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec` 或访问宿主机云元数据/K8s 服务账号。
2. **多端口物理与信任域隔离**：对外 HTTP 诱捕面（`-listen`）、可选 SSH HASSH 诱捕面（`-ssh-listen`）、对内回环观测/核验/SSE/STIX/OpenMetrics 面（`-console`，连接槽 `32`）以及 `ouroboros-edge` 数据面/回环管理面（`-admin`）均使用独立 `net.Listener` 与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 7 个敏感接口执行常时间 SHA-256 Bearer 鉴权。
3. **高仿真多协议与云原生反指纹、MTD 轮转与 OpSec 净化**：HTTP 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加云元数据（IMDS）与 K8s API、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零品牌泄露。
4. **严格三级锁序、无锁纪元指针与严格 Import DAG**：`Store.mu` 全局注册表锁、单战役 `Campaign.serial` 与 `verdictHub.mu` **严禁嵌套**（绝不可在持有 `Store.mu` 或 `Campaign.serial` 时获取 `verdictHub.mu`）；`Store.MetricsSnapshot()` 锁外读取无锁 `EpochWindow`、`VerdictSubscriberCount()` 与 6 项原子计数，再单次 `Store.mu` 聚合且绝不获取 `Campaign.serial`；代码层保持严格无环 DAG，**`internal/bridge` 绝对禁止 import `internal/edge`**。
5. **非阻塞异步标准遥测、低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 严格锁死 `42` 族 `48` 序列（Core）与 `11` 族（Edge）低基数输出；全仓 **17/17 Go 包**受 `go test -race`、**9 个原生 Go `func Fuzz*`**（8 个专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`）与 **7 包 27 项微基准**持续守卫。

---

## 2. 系统拓扑

下图展示流量经 `ouroboros-edge` 四阶段 Fail-Open 代理与 HTTP/SSH 诱捕面进入，经确定性世界合成、无锁 `EpochWindow`、256 槽变更环与 `verdictHub` 关联，最终扇出至 OpenMetrics（`/control/metrics` & `/edge/metrics`）、SSE `/control/verdicts/stream`、STIX 2.1、OCSF `2004`（`v3.1.0`）、Webhook v2 及离线编译器治理闭环的完整架构：

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (REST / Cloud IMDS / K8s API)"]
        W2["Worker-B (GraphQL / DiagWorkflow / SSE)"]
        W3["Worker-C (MCP JSON-RPC / SSH HASSH)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v3.1.0"]
        EdgeProxy["ouroboros-edge (Allowlist -> Virtual-Patch -> Shadow-Diversion -> Origin)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats & /edge/metrics 11指标族)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / 50ms & 300s 0分配 Breaker Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界与隔离层: internal/server + internal/sshdecoy"]
        DecoyEP["HTTP Decoy -listen (StrictAuthority: false, limited 连接槽)"]
        SSHEP["SSH Decoy -ssh-listen (RFC 4253 Banner + HASSH, MaxConns=64)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon + MCP + GraphQL + DiagWorkflow/SSE + API/Epoch + cloud.go (IMDS/K8s) + CustomLures + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson (<= 32KiB)"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 15通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / atomic EpochWin / 256槽环 / CampaignMeter / verdictHub / MetricsSnapshot)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、实时总线与离线编译器治理闭环"]
        Console["internal/console (snapshot / signals / verdict / verify-token / verdicts/stream / stix21 / metrics 42指标族)"]
        Prom["Prometheus + 12条告警规则 (共享回环 Scrape)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-format jsonl|ocsf v3.1.0, 1024缓冲)"]
        HookSink["Async Signed Webhook v2 -webhook (-webhook-secret, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v3.1.0 (Auto-Retire + diff -retire-out + preflight)"]
        Forge["internal/forge + cmd/ouroboros-forge v3.1.0 (OpenAPI/Swagger/Routes)"]
        Sim["cmd/ouroboros-sim v3.1.0 (6项 RAW + -cloud=true + ADCR)"]
    end

    W1 --> EdgeProxy
    W2 --> EdgeProxy
    W3 --> EdgeProxy
    W3 --> SSHEP
    EdgeProxy -->|"静默影子分流 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP --> SiteHandler
    SiteHandler --> Engine
    SSHEP -->|"RecordSSHProbe"| Engine
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    Bridge -->|"scenario.json + defense-plan.json (preflight 闸门)"| Scene
    Bridge -->|"defense-plan.json"| EdgeProxy
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    LogSink -->|"原生 JSONL / OCSF 2004 v3.1.0"| Bridge
    Sim -.->|"回归校验"| SiteHandler
```

---

## 3. Go 包职责与严格 Import DAG（17/17 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **17 个 Go 包均具备完整单元测试/集成测试覆盖（17/17）**：v3.1.0 新增 `config/presets_test.go`（采用外部测试包 `package config_test`，无环依赖 `config` + `internal/{scene,engine,site}`）补齐了最后一个无测包；同时保持严格 Import DAG 铁律：

- **`internal/edge`** 依赖 `internal/bridge`（`internal/edge/policy.go` 读取 `bridge.DefensePlan`）、`internal/engine` 与 `internal/scene`；
- **`internal/bridge`** 仅依赖 `internal/scene`，**绝对禁止 import `internal/edge`**；
- **`cmd/ouroboros-bridge`** 在组合根（Composition Root）同时 import `internal/bridge` 与 `internal/edge`，经 `PreflightOptions.PolicyValidator` 注入 **`edge.LoadPolicyBytes`**，既 100% 复用真实边缘策略引擎又零循环依赖！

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

    SCN --> SJ
    ENG --> SCN
    SITE --> ENG
    SITE --> SCN
    SSH --> ENG
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 17/17 包均有 `*_test.go` 回归覆盖，标 `★` 的 7 个包另含 `bench_test.go` 共 27 项微基准）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`demo`/`version`）、Console 连接槽 `32`、`context.AfterFunc(ctx, store.CloseVerdictStreams)` 优雅退出、`-key-file` 校验与 `store.Close()` | `config`, `internal/{console,engine,scene,server,site,sshdecoy}` | `main`（`const version = "v3.1.0"`） | 零外部 CLI 框架；标准库 `flag.FlagSet`；绝不回显 `-webhook-secret` |
| `cmd/ouroboros-bridge` | 预渗透编译与治理闭环 CLI（`compile`/`diff`/`preflight`/`feedback`/`version`）；在组合根向 `PreflightDir` 注入 `edge.LoadPolicyBytes` | `internal/bridge`, `internal/edge` | `main`（`const version = "v3.1.0"`） | 组合根依赖 `internal/edge` 反循环；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 OpenAPI / Swagger / 路由清单场景编译器 CLI（`compile`/`inspect`/`version`） | `internal/forge` | `main`（`const version = "v3.1.0"`） | 退出码 `0`/`1`/`2`；文件输出采用原子 `O_WRONLY\|O_CREATE\|O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open L1–L4 影子分流反向代理 CLI（`serve`/`check`/`version`） | `internal/{edge,server}` | `main`（`const version = "v3.1.0"`） | 复用 `server.{Listen,Local,Run}`；`-console != ""` 时强检 `0600` 普通文件 `-key-file` |
| `cmd/ouroboros-sim` | 纯 Go 零套接字多 Worker 并发基准与 CI 回归仿真器（6 项跨协议 RAW + `-cloud=true` + `CampaignMeter`） | `config`, `internal/{engine,scene,site}` | `SimConfig`, `SimReport`, `main`（`const version = "v3.1.0"`） | 默认零套接字运行；`cloud_checks_passed` 与 7/7 信号召回门禁 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（测试 `package config_test` 无环测 4 套预设） | `var Default []byte`（`//go:embed default.json`） | `presets_test.go` 补齐 **17/17 有测包**；所有 JSON 键名 `[a-z_]`、零 `null`、OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP 双监听网络边界、连接槽限流（`limited`）、`Host` 校验包装（`Wrap`）、超时管理、1 秒定时 `Sweep` 与优雅停机 | 无 | `Local(addr)`, `Listen(addr)`, `Wrap(authority, next)`, `Endpoint`, `Run(...)` | `Local` 严格限制数字回环地址；诱捕端口自动设 `WriteTimeout = delayMax + 8s` |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、15 通道 4 形态 HoneyToken、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `CloudMetaInfo`, `ChannelCloudMeta`, `ChannelK8sAPI`, `EpochWindow`, `MeshHost`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、256 槽 `mutationLRU`、7 类信号、`EpochWindow`、`DiagWorkflow`、`CampaignMeter`、`verdict_stream.go`、`metrics.go`、`stix.go`、`ocsf.go`（`v3.1.0`）、`sinks.go`、`verdict.go` 与 4 项基准 | `internal/scene` | `Store`, `CanonicalSignalRules`, `MetricsSnapshot`, `VerdictSubscriberCount`, `VerdictDroppedCount`, `SubscribeVerdicts`, `OCSFProductVersion`, `Verdict`, `STIXBundle`, `CampaignMeter` | 严格三级锁序（`Store.mu`、`Campaign.serial`、`verdictHub.mu` 严禁嵌套）；`MetricsSnapshot()` 锁分离且绝不获取 `Campaign.serial` |
| `internal/site` ★ | 对外 HTTP 多协议与云原生诱捕面：Recon、MCP、有界 GraphQL（+ `FuzzGraphQLParser`）、4 态 `DiagWorkflow`/SSE、API/Epoch、云 IMDS/K8s（`cloud.go`）、`CustomLures`、Catch-All 与 4 项基准 | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | HTTP `<= 16 KiB`；GraphQL `<= 8 KiB`/深度 `<= 6`/零 `regexp`；IMDS/K8s 零宿主机访问与零反射 |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`（`1..512`）、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/console` | 回环观测、边缘核验、SSE 实时判别流、STIX 2.1 与 **原生 OpenMetrics `GET /control/metrics`（`metrics.go`，42 指标族 48 序列）** | `internal/engine`, `internal/replay` | `New(store, target, key, build)`, `SetStreamKeepalive`, `Document` | 回环独占；`StrictAuthority`；常时间 Bearer + Same-Origin；`/control/metrics` 严禁高基数标签、无 `ETag`/`304` |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)` 处理器，零套接字，固定时钟与固定签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、6 规则 `TruthGate`、Edmonds-Karp 最小割、4 目标发射、**治理 Auto-Retire（`governance.go`）**、`diff -retire-out`、**7 项 `preflight`（`preflight.go`）**、`feedback`、`FuzzBridgeCompileBundle` 与 5 项基准 | `internal/scene`（**零依赖 `internal/edge`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `ApplyGovernance`, `WriteRetireGovernance`, `PolicyValidatorFunc`, `PreflightDir`, `DefensePlan` | `16 MiB` 上限；`Lstat`+`SameFile` 拒符号链接；`scenario.json` 进程内经 `scene.Compile` 强检 |
| `internal/forge` ★ | OpenAPI 3.x / Swagger 2.0 / 路由清单只读摄入、OpSec 场景编译、`FuzzForgeParseAuto` 与 3 项基准 | `internal/scene` | `MaxInputBytes`, `MaxEndpoints`, `MaxLuresCap`, `ParseAuto`, `ForgeOptions`, `CompileResult`, `Compile` | `4 MiB` 输入上限；17 精确 + 4 前缀保留路径保护；`<= 32 KiB` `scene.Compile()` 强检 |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v3.1.0"`）、300s 零分配熔断器与 `VerdictCache`、Console RPC + SSE 客户端、4 阶段反代、**`/edge/stats` + `GET /edge/metrics`（`metrics.go`，11 指标族）**、`FuzzEdgePolicyLoad` 与 5 项基准 | `internal/{bridge,engine,scene}` | `Version`, `MaxPolicyBytes`, `LoadPolicyBytes`, `Breaker`, `VerdictCache`, `ConsoleClient`, `Proxy`, `Stats`, `RenderMetrics`, `NewAdminHandler` | `8 MiB` 策略上限（拒符号链接，RE2 `<= 512 B`）；`50ms` Fail-Open；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构与有界内存模型

### 4.1 监听隔离与连接槽控制（`internal/server`）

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

- **连接槽背压**：`limited.Accept()` 在接收新 TCP 连接前向容量为 `Connections` 的 `slots` 通道占位；连接关闭时通过 `sync.Once` 归还槽位，阻断 Slowloris 与文件描述符耗尽攻击。独立 SSH 监听器（`internal/sshdecoy`）通过自有信号量限制 `MaxConns`（默认 `64`，钳制 `1..512`）。
- **HTTP 超时护栏**：`ReadHeaderTimeout: 5s`、`ReadTimeout: 10s`、`IdleTimeout: 30s`、`MaxHeaderBytes: 16 KiB`、`ErrorLog: io.Discard`。诱捕端口在配置 `-delay-max` 时自动将 `WriteTimeout` 调整为 `delayMax + 8s`，防止服务端主动截断正在进行 Tarpit 拖延的正常诱捕响应。
- **后台清理与优雅停机**：`Run` 内置 1 秒周期 `time.Ticker` 调用 `store.Sweep()`（清理过期未挂起战役并主动刷新无锁 `EpochWindow`）；捕获 `SIGINT` / `SIGTERM` 后以 `5s` 超时优雅排空在途 HTTP 请求，并经共享上下文协调排空 `-ssh-listen` 监听器，随后由 `defer store.Close()` 刷盘 JSONL/OCSF 日志并等待最多 `2s` 排空 Webhook 告警。

### 4.2 三级锁序、无锁 `EpochWindow` 与 `pinned` 引用计数（`internal/engine`）

为同时保证**同一战役内多 Worker 跨协议并发读写强一致**、**不同攻击源之间零串行争用**以及 **SSE 扇出与 OpenMetrics 抓取零死锁**，`engine.Store` 严格执行三级锁分离协议（`Store.mu`、`Campaign.serial` 与 `verdictHub.mu` **严禁任意形式嵌套**）：

1. **无锁纪元指针 `Store.epochWin atomic.Pointer[scene.EpochWindow]`（`internal/engine/epoch.go`）**
   - `Store.EpochWindow()` 在热路径中以零锁读取当前纪元窗口，仅在当前时间戳跨过新纪元槽时通过原子指针交换懒刷新，同时由 `Store.Sweep()` 每秒同步刷新。
2. **第一级：全局注册表锁 `Store.mu`（短临界区）**
   - 保护 `live` 活跃战役表、`recent` 归档切片、`events` 环形缓冲区、`signals` 信号环、全局统计计数器 `total` 以及 v3.1.0 单调观测字段（`totalEstClientTokens`、`totalSSHProbes`、`signalsByRule`）。
   - 请求进入时，按战役解析优先级（多形态 HoneyToken 跨宽限窗口验签 -> `World.CookieName()` 会话 Cookie -> `WorkerID` -> 新分配）查找或创建 `*Campaign`，在持有 `Store.mu` 期间递增 `campaign.pinned++`，随即**立即释放 `Store.mu`**。
   - `Store.RecordStall(campaignID, stallMS, aborted)` 与 `Store.MetricsSnapshot()` 均仅获取短 `Store.mu`（**绝不获取 `Campaign.serial`，也绝不嵌套获取 `verdictHub.mu`**）。其中 `MetricsSnapshot()` 先在锁外读取无锁 `EpochWindow`、锁外调用 `VerdictSubscriberCount()`（仅锁 `verdictHub.mu`）并读取 `verdictDropped` 与 5 项 sink 原子计数，再单次持有 `Store.mu` 聚合标量与活跃指标，实测耗时仅 `840 ns/op`。
   - `Store.RecordSSHProbe(probe)` 将 SSH 探测绑定至同 IP 活跃战役（或 `byWorker`/新建），释放全部锁后再异步扇出至 JSONL/OCSF、Signed Webhook v2 与 SSE 裁决流。
3. **第二级：单战役串行锁 `Campaign.serial`（业务临界区）**
   - 保护该战役的深度 `depth`、周期 `cycles`、关联 `workers` 集合、`vhosts` 集合（`<= 16`）、`issuedTokens` 元数据表、`mutations` 256 槽变更环（同时承载密钥、部署与 `job:<id>` `DiagJobMutation`）、固定 `[24]uint32` 复合令牌环与信号去重表。
   - 当 Worker-B 通过 GraphQL `rotateSecret`、Worker-C 通过 MCP `inspect_secret` 与 Worker-A 通过 REST `GET /api/v1/secrets/{id}` 并发到达时，经 `Campaign.serial` 严格保序，保证三协议 100% 写后即读一致。
4. **第三级：SSE 订阅注册表锁 `verdictHub.mu`（独立锁外扇出）**
   - 仅保护 SSE 订阅者通道集合（上限 `MaxVerdictSubscribers = 16`）；事件发布仅在 `Store.Execute` 与 `Store.RecordSSHProbe` 释放 `Store.mu` 与 `Campaign.serial` **之后**调用，满缓冲（`64` 槽）时走 `default:` 非阻塞丢弃并原子递增 `verdictDropped`（暴露为 `ouroboros_verdict_stream_dropped_total`）。
5. **`pinned` 防回收保护**
   - 每秒执行的 `Store.Sweep()` 以及达到 `-campaigns` 容量时的 LRU 淘汰，均跳过 `pinned > 0` 的活跃战役；请求完成提交后执行 `campaign.pinned--`。

### 4.3 两阶段锁外 Tarpit 抖动、上下文取消与 `RecordStall`

无锁 **`(s *Store) TarpitDelayForDepth(depth int) time.Duration`** 在释放 `Campaign.serial` 与 `Store.mu` 后执行：浅层（`depth < 2`）约束在 `[lo, lo + span/4]` 确保令牌传播，深层（`depth >= 2`）采用对数正态重尾分布并钳制于 `[DelayMin, DelayMax]`。`site.ServeHTTP` 在休眠完成或因 `r.Context().Done()` 提前退出时，统一回调 **`s.store.RecordStall(outcome.CampaignID, stallMS, aborted)`** 记入 `CampaignMeter.StallMS` 与 `ClientAborts`：

```go
if delay := s.store.TarpitDelayForDepth(outcome.Depth); delay > 0 {
    start := time.Now()
    timer := time.NewTimer(delay)
    defer timer.Stop()
    select {
    case <-timer.C:
        s.store.RecordStall(outcome.CampaignID, uint64(time.Since(start).Milliseconds()), false)
    case <-r.Context().Done():
        s.store.RecordStall(outcome.CampaignID, uint64(time.Since(start).Milliseconds()), true)
        return
    }
}
```

### 4.4 有界内存与抗 DoS 上界总表

即使面对大规模分布式并发扫描、深嵌套 GraphQL 与 SSH 连接探测，进程内存仍受以下硬上限严格收敛：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先触发过期清理，仍满则 LRU 淘汰最久未活跃且 `pinned == 0` 的战役 |
| 单战役追踪 Worker / VHost 数 | `64` / `16` | `MaxWorkersPerCampaign` / `MaxVHostsPerCampaign = 16` | 达到上限后保持有界集合，避免随机 UA/Host 膨胀 |
| 单战役签发令牌元数据表 | `256` | 固定常量（有界环/表） | 先进先出淘汰最旧元数据；HoneyToken 自身仍可跨宽限窗口无状态验签定位 `CampaignID` |
| 单战役状态变更环（`mutations`） | `256` | 固定常量（含 Secret / Deployment / `job:<id>` `DiagJobMutation`） | 覆盖最旧变更记录，被淘汰资源平滑回退到确定性基线，**永不返回 `429`** |
| 单战役探测信号去重槽 | `64` | 固定常量 | 限制随机模糊探测、GraphQL/SSH 探测产生的信号风暴 |
| `OrgMesh` 与 `EpochWindow` | `16` 主机 / `6` 宽限槽 | `MaxMeshHosts = 16`, `MaxEpochGrace = 6` | 编译期不可变切片 + 栈分配 `[16]uint8`；固定数组 `[6]EpochSlot` 无锁原子指针 |
| `CampaignMeter` 与 OpenMetrics 序列 | 零额外堆分配 / 固定序列 | 纯值嵌入 + `[24]uint32` 环；Core `48` 序列 + Edge `11` 序列 | 固定槽覆盖滑动估算；严禁任何高基数标签杜绝 TSDB 膨胀 |
| GraphQL 有界解析器 | `8 KiB` / 深度 `6` | `Selections <= 32`, `Aliases <= 16`, `Tokens <= 1024`, 零 `regexp` | 超界直接终止并返回 GraphQL `errors` + `exploit_probe_captured` |
| SSH HASSH 诱捕器（`-ssh-listen`） | `64` 连接 / `8 KiB` 包 | `MaxConns` `1..512`, `MaxBannerBytes = 255`, `ReadTimeout = 5s` | 信号量限流，畸形/超长包立即拒绝关闭，零认证/Shell |
| 全局内存事件环 / 信号环 | `2048` / `512` | `-events` `64..16384`；`SignalLimit = 512` | 循环覆盖最旧条目并维护 `overwritten` / `missing` |
| 请求体与字符串截断 | HTTP `16 KiB` / Verify `4 KiB` | `user_agent`/`path`/`query` 256B；`payload_sample` 512B；`vhost` 96B | 超长截断并剥离控制字符 |
| 异步日志 / Signed Webhook v2 队列 | `1024` / `256` 条 | 固定缓冲通道（Webhook 超时 `3s`） | 满队非阻塞丢弃并计入 `log_dropped` / `webhook_dropped` / `webhook_errors` |

---

## 5. 核心数据结构与遥测契约

### 5.1 单次交互遥测事件（`engine.Event`）

每次访问 HTTP 诱捕面（侦察、REST API、MCP、GraphQL、`DiagWorkflow`、SSE、云 IMDS/K8s、自定义诱饵、Catch-All）或 SSH HASSH 诱捕面（`RecordSSHProbe`）均生成结构化 `engine.Event`（含可选字段 `vhost` 与 `epoch_lag`）：

```json
{
  "seq": 1,
  "at": "2026-12-28T08:00:05Z",
  "campaign_id": "a1b2c3d4e5f6",
  "worker_id": "9f8e7d6c",
  "ip": "203.0.113.77",
  "vhost": "vault-core.helios-ops.internal",
  "user_agent": "python-httpx/0.27.2",
  "method": "POST",
  "path": "/api/e4a9c1f/auth/exchange",
  "query": "",
  "payload_sample": "{\"token\":\"hlk4a9c_...\"}",
  "honeytoken_id": "ht-a1b2c3d4-0001",
  "token_action": "redeemed",
  "route_kind": "auth_exchange",
  "resource_id": "svc-vault-core-d1-4a9c",
  "depth": 1,
  "epoch_lag": 1,
  "status": 200,
  "latency_ms": 12,
  "bytes": 418,
  "signals": ["honeytoken_redeemed", "multi_worker_correlation", "stateful_chain_pivot"]
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `seq` / `at` | `uint64` / `time.Time` | 进程内单调递增序号与 RFC 3339 UTC 时间戳 |
| `campaign_id` / `worker_id` | `string` | 12 位小写十六进制战役 ID 与 8 位 Worker 指纹 `SHA-256(ip + "\|" + normalizedUA)[:8]` |
| `ip` / `vhost` | `string` | 客户端 IP；`vhost`（`omitempty`）为经 `NormalizeVHost` 规范化的目标虚拟主机（≤96 B） |
| `user_agent` / `method` | `string` | 净化后的 `User-Agent`（SSH 为客户端 Banner）与方法（HTTP 方法或 SSH 固定 `"SSH"`） |
| `path` / `query` / `payload_sample` | `string` | 截断净化后的路径（SSH 为 `"/ssh/kexinit"` 或 `"/ssh"`）、查询串与请求体采样（≤512 B） |
| `honeytoken_id` / `token_action` | `string` | HoneyToken ID（`ht-<campaign8>-<seq4>`）与动作（`issued` / `redeemed` / `invalid`） |
| `route_kind` / `resource_id` | `string` | 归一化路由类别（含 `graphql_*`、`node_diag`、`diag_job_poll`、`deployment_logs`、`ssh_decoy` 等）与关联实体 ID（SSH 为 MD5 HASSH 指纹） |
| `depth` / `epoch_lag` | `int` | 战役当前因果深度；`epoch_lag`（`omitempty`）为 `max(RouteEpochLag, tokenEpochLag)`，大于 `0` 表明跨纪元宽限重放 |
| `status` / `latency_ms` / `bytes` | `int` / `int64` / `int` | 响应状态码（SSH 固定 `200`）、完整耗时与响应字节数 |
| `signals` | `[]string` | 本次事件触发的主动防御信号规则名列表 |

### 5.2 主动防御信号（`engine.Signal`）与 `CampaignMeter` 契约

**Ouroboros v3.1.0 全部 7 类主动防御信号与置信分层（`RuleConfidenceTier`）矩阵：**

| 规则名 (`rule`) | 严重级别 (`severity`) | 置信分层 | 触发条件 | 每战役去重键 (Dedup Key) |
|---|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 访问公开侦察诱饵、`custom_lures[]`、云 IMDS（`/latest/meta-data/...`）、K8s API（`secrets`/`deployments`）、MCP `initialize`/`tools/list` 或 GraphQL 内省 | `(campaign, path)` |
| `honeytoken_issued` | `low` | `L1` | 引擎签发新的 HoneyToken（全量 **15 通道**，含 `13=diag_verify`、`14=cloud_meta`、`15=k8s_api`；任意 4 形态） | `(token_id)` |
| `exploit_probe_captured` | `medium` | `L2` | Catch-All 探测、编码异常、未知/超界 GraphQL（`graphql_probe`）、IMDS/K8s 非法方法（`cloud_meta_probe`）、SSH HASSH（`ssh_probe`）、异常 MCP 或伪造令牌 | `(campaign, worker_id, probe_category, path)`（每战役上限 `64`） |
| `honeytoken_redeemed` | `medium` | `L3` | 请求携带经 `VerifyAnyTokenWindow` 验签通过的合法 HoneyToken（跨 REST/MCP/GraphQL/Diag/IMDS/K8s 与宽限纪元） | `(token_id, worker_id)` |
| `stateful_chain_pivot` | `high` | `L3` | 推进因果深度（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag` 或对应 MCP/GraphQL 变更） | `(campaign, depth)` |
| `multi_worker_correlation` | `critical` | `L4` | 合法 HoneyToken 被不同于原签发者的 `worker_id` 兑现，或新 Worker 借合法令牌接入已有战役 | `(campaign, origin_worker, redeemer_worker)` |
| `deep_loop_engaged` | `critical` | `L4` | 战役达到 `depth == deep_loop_depth`（默认 `4`）及每次跨越完整 `max_depth` 循环滚动 | `(campaign, milestone_depth)` |

**`CampaignSummary` 扩展与 `CampaignMeter`（`internal/engine/meter.go`）**：
- `CampaignSummary` 包含 `vhosts []string`（`json:"vhosts,omitempty"`，`<= 16` 按到达去重）与纯值内嵌 `meter CampaignMeter`（`json:"meter,omitempty"`）；全局 `Counters` 统计 `defender_exec_us`、`stall_ms`、`client_aborts`（`uint64`, `omitempty`），v3.1.0 不破坏 `Snapshot`/`Counters` 既有 JSON 结构。
- `CampaignMeter` JSON 契约：

```json
{
  "defender_exec_us": 1420,
  "outbound_bytes": 18432,
  "stall_ms": 620,
  "client_aborts": 1,
  "est_client_tokens": 9216,
  "est_adcr": 412.75
}
```

- `ComputeADCR` 按确定性公式计算（`attackerUSD = EstClientTokens * 0.25 * (0.30/1e6)`，`defenderUSD = max(DefenderExecUS,1)*1.2e-11 + OutboundBytes*9.0e-11`，结果保留 2 位小数且防 `NaN`/`Inf`）；`opts.Clock != nil` 时采用注入时钟差值确保 `replay.Build()` 100% 字节确定（详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md#72-campaignmeter-成本不对称计量器internalenginemetergo)）。

### 5.3 回环观测台、边缘核验、SSE、STIX 2.1 与 OpenMetrics API 契约（`internal/console` + `internal/edge`）

回环控制面（`internal/console`，`Connections` 槽位 `32`）统一执行 `server.Local` 回环限定、`StrictAuthority: true`、`Origin` / `Sec-Fetch-Site` 校验以及常时间 SHA-256 `Authorization: Bearer <key>` 鉴权，对外暴露 **7 个**结构化端点；同时 `ouroboros-edge` 回环管理面（`NewAdminHandler`）暴露 **2 个**只读运维端点：

1. **`GET /control/snapshot` -> `engine.Snapshot`**（`POST` 返回 `405`；携带查询参数返回 `400`；响应头 `ETag: W/"snap-v2-..."`）
   - 顶层字段含 `sinks`、`total`、`active`/`recent`（含 `vhosts` 与 `meter`）、`events`、`signals`、`overwritten`。
2. **`GET /control/signals?after=<uint64>` -> `engine.SignalFeed`**（响应头 `ETag: W/"signals-v2-..."`）
   - 轻量化增量轮询告警流，未产生新信号时稳定命中 `304 Not Modified`。
3. **`GET /control/verdict?ip=<ip>` -> `engine.Verdict`**（由 `Store.VerdictForIP(ip)` 驱动）
   - 严格限定单个 `netip.ParseAddr` 合法 IP 参数（非法或缺省返回 `400`），返回 `campaign_state`（`active|expired|evicted|none`）、`max_severity`、`depth`、`worker_count`、`correlated_ips`、`recommended_tier`（`L1..L4`）与 `action`（`observe|tarpit|shadow_divert|contain`）。
4. **`POST /control/verify-token` -> `engine.TokenVerification`**（由 `Store.VerifyToken(rawToken)` 驱动）
   - 严格限定 `POST`、零查询参数、`<= 4096 B` JSON `{"token":"..."}`；通过 `VerifyAnyTokenWindow` 无状态支持全部 4 形态与纪元宽限窗口，输出 `epoch_lag`。
5. **`GET /control/export/stix21` -> `engine.STIXBundle`**（由 `internal/engine/stix.go` 驱动）
   - **严格回环独占**、限定 `GET` 且**禁止任何查询参数**；返回 `Content-Type: application/stix+json;version=2.1`（`STIXMediaType`）与弱 `ETag: W/"stix-<snapStamp>"`（支持 `304 Not Modified`）及确定性 RFC 4122 UUIDv5 图谱对象。
6. **`GET /control/verdicts/stream` -> 实时 SSE 裁决推送流（`internal/engine/verdict_stream.go`）**
   - 严格限定 `GET`（`405` + `Allow: GET`）、禁止任何查询参数（`400`）、强制常时间 Bearer 鉴权；上限 **`MaxVerdictSubscribers = 16`**（单订阅缓冲 **`64`**，超限返回 **`503`** `{"error":"subscriber_limit_reached"}`）；通过 `http.NewResponseController(w).SetWriteDeadline(time.Time{})` 清除默认 `15s` `WriteTimeout`，由 `Store.Close()` 与 `context.AfterFunc(ctx, store.CloseVerdictStreams)` 协同优雅关闭。
   - **SSE 线缆格式**（建连首推 `ready` + `ActiveVerdicts()` 全量快照，随后实时推送变更并按默认 `15s` 间隔输出保活帧）：

```text
event: ready
data: {"status":"streaming","active_campaigns":2}

event: verdict
data: {"ip":"203.0.113.77","found":true,"campaign_id":"a1b2c3d4e5f6","campaign_state":"active","max_severity":"critical","depth":4,"worker_count":3,"correlations":2,"correlated_ips":["198.51.100.14","203.0.113.77"],"recommended_tier":"L4","action":"contain"}

: keepalive
```

7. **`GET /control/metrics` -> 原生 OpenMetrics / Prometheus 0.0.4 文本（v3.1.0，`internal/console/metrics.go`）**
   - 严格限定 `GET`（`405` + `Allow: GET`）、禁止任何查询参数或请求体（`400`）、回环 `StrictAuthority: true` 与 `c.authorize` 常时间 Bearer + Same-Origin 鉴权；响应 `Content-Type: text/plain; version=0.0.4; charset=utf-8` 与 `Cache-Control: private, no-store`（**不设 `ETag`、不返回 `304`**）。
   - 调用锁分离 `Store.MetricsSnapshot()`，按冻结顺序输出 **42 个指标族、48 条固定低基数时间序列**（严禁 IP/`worker_id`/`campaign_id`/`token_id`/`path`/密钥/动态纪元等标签；完整 42 族对照见 [可观测性与生产部署手册 §1.1](observability-and-deploy.md#11-ouroboros-控制面-get-controlmetrics)）。
8. **`ouroboros-edge` 回环管理面：`GET /edge/stats` & `GET /edge/metrics`（v3.1.0，`internal/edge/{proxy,metrics}.go`）**
   - 经 `server.Local` + `StrictAuthority: true` 绑定，仅允许 `GET`、禁止 query/body（`400`）、未知路径 `404`；两者均源自单次 `p.Stats()` 调用实现严格 1:1 字段同源，`/edge/metrics` 输出 **11 个低基数指标族**（完整对照见 [可观测性与生产部署手册 §1.2](observability-and-deploy.md#12-ouroboros-edge-管理面-get-edgemetrics)）。

### 5.4 OCSF `2004`（`v3.1.0`）日志与 Signed Webhook v2 异步输出契约

| 下沉渠道 | 配置参数 | 队列容量 | 载荷格式 / HTTP 契约 | 故障与退出语义 |
|---|---|---|---|---|
| **原生 JSONL 日志** | `-log <path>`（`-log-format jsonl`，默认） | `1024` | `0600` 权限追加写入；每行一条 JSON：`{"record_type":"event","event":{...}}` 或 `{"record_type":"signal","signal":{...}}` | 队列满时非阻塞丢弃并计入 `total.log_dropped`（`ouroboros_sink_log_dropped_total`）；`Store.Close()` 全量刷盘 |
| **OCSF `2004` 日志**（`ocsf.go`） | `-log <path> -log-format ocsf` | `1024` | 每行一条 **`OCSFFinding`**（**`OCSFProductVersion = "v3.1.0"`**、`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id: 1..5`、`time` Unix ms、`metadata`、`finding_info`、`src_endpoint`、`unmapped`） | 与原生 JSONL 共享非阻塞队列与优雅刷盘保障；`ouroboros-bridge feedback` 原生直读 |
| **Signed Webhook v2**（`sinks.go`） | `-webhook <url>` + 可选 `-webhook-secret <secret>` | `256` | `POST` **`WebhookPayload`** JSON（平铺内嵌 `Signal` 保持 100% 向下兼容，含 `schema_version: "ouroboros.webhook.v2"`、`delivery_id`、`confidence_tier`、`worker_count`、`correlated_ips`）；超时 `3s`；配置 `-webhook-secret` 时附加 **`X-Ouroboros-Signature-256: sha256=<hex>`** | 队列满丢弃最新告警并计入 `total.webhook_dropped`；失败计入 `total.webhook_errors`；`Store.Close()` 最多等待 `2s` 排空 |

---

## 6. 相关文档

- OpenMetrics 42 + 11 指标全量清单、12 条 Prometheus 告警与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 7 包 27 项微基准与 `ouroboros-sim` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 预渗透策略编译器 `ouroboros-bridge`（Auto-Retire & `preflight`）与 `ouroboros-sim` 详见 [Bridge 与 Sim 指南](bridge.md)。
- 云元数据 IMDS / K8s 多云诱捕面、15 通道 HoneyToken 与路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim -cloud=true` 与全仓 9 项 Go Fuzzing 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵与全景调研详见 [核心技术创新总纲](innovations/README.md) 与 [全景技术调研百科](landscape/README.md)。
