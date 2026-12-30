# Ouroboros v2.5.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v2.5.0（"Polyglot MTD, GraphQL/DiagWorkflow, SSH HASSH Decoy, STIX 2.1 & CampaignMeter"）** 的系统拓扑、13 个 Go 包（含 `internal/sshdecoy`）的职责与依赖边界、并发与有界内存模型，以及完整的遥测事件、`CampaignMeter`、OCSF `2004`、Signed Webhook v2、STIX 2.1 导出与回环边缘核验 API 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐与预渗透动态防御平台。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套三枚二进制（`ouroboros` `v2.5.0`、`ouroboros-sim` `v2.5.0`、兼容的 `ouroboros-bridge` `v2.0.0`）均在纯内存中确定性运行，HTTP/MCP/GraphQL/`DiagWorkflow`/SSH 诱捕面与策略编译器绝不调用 `os/exec` 或暴露宿主机文件。
2. **多端口物理与信任域隔离**：对外 HTTP 诱捕端口（`-listen`）、可选 SSH HASSH 诱捕端口（`-ssh-listen`）与对内回环观测/核验/STIX 导出台（`-console`）使用独立的 `net.Listener` 与处理管线，绝不共享连接池。观测台强制仅绑定回环地址（loopback-only）并叠加 `StrictAuthority`、常量时间 SHA-256 Bearer 鉴权、Same-Origin 与严格 CSP。
3. **高仿真多协议反指纹、MTD 轮转与 OpSec 净化**：HTTP 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；通过 `OrgMesh`（`enable_org_mesh` + Fisher-Yates 排列 + 反重复步进）与 `EpochWindow`（`-epoch-interval` / `-epoch-grace` 轮转前缀与 `/api/e<6hex>/...` 路由）破坏静态指纹与单主机熔断；所有 API / MCP / GraphQL / `DiagWorkflow` 响应均内嵌 `ProgressiveMeta` 并全路由清零默认品牌泄露。
4. **两级细粒度锁、无锁纪元指针与锁外延迟**：通过 `Store.mu` 全局注册表锁与单战役 `Campaign.serial` 互斥锁分离跨战役竞争，`pinned` 引用计数保护在途战役；`EpochWindow` 经 `atomic.Pointer[scene.EpochWindow]` 无锁读取；两阶段对数正态 HTTP Tarpit 与 SSH 握手延迟均在释放全部锁后执行并响应上下文取消。
5. **非阻塞异步标准遥测与有界内存**：全部内存数据结构设置确定性硬上限；原生 JSONL / OCSF `2004` 日志、Signed Webhook v2、只读 STIX 2.1 Bundle 导出与纯值内嵌 `CampaignMeter` 永不阻塞诱捕主链路。

---

## 2. 系统拓扑

下图展示多协议攻击流量从 HTTP/SSH 双诱捕面进入，经确定性世界合成、无锁 `EpochWindow` 与共享 256 槽变更环关联，最终扇出至回环观测/STIX 导出、标准遥测与 `ouroboros-bridge` / `ouroboros-sim` 闭环的完整数据流：

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (HTTP REST / OrgMesh 侦察)"]
        W2["Worker-B (GraphQL / DiagWorkflow / SSE)"]
        W3["Worker-C (MCP JSON-RPC / SSH HASSH)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph NetLayer["网络边界与隔离层: internal/server + internal/sshdecoy"]
        DecoyEP["HTTP Decoy -listen (StrictAuthority: false, limited 连接槽)"]
        SSHEP["SSH Decoy -ssh-listen (RFC 4253 Banner + HASSH, MaxConns=64)"]
        ConsoleEP["Console -console (Loopback-Only, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["5级多形态Token提取 / Recon + MCP + GraphQL + DiagWorkflow/SSE + API/Epoch + CustomLures + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config + internal/safejson (封闭Schema <= 32KiB)"]
        Scene["internal/scene (OrgMesh / EpochWindow / ProgressiveMeta / 4形态 HoneyToken)"]
        Engine["internal/engine (两级锁 / atomic EpochWin / 256槽环含job:id / CampaignMeter / RecordSSHProbe / STIX)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["观测核验、威胁情报导出与 Bridge/Sim 闭环"]
        Console["internal/console (snapshot / signals / verdict / verify-token / export/stix21)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-format jsonl|ocsf, 1024缓冲)"]
        HookSink["Async Signed Webhook v2 -webhook (-webhook-secret, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge (v2.0.0 兼容)"]
        Sim["cmd/ouroboros-sim v2.5.0 (6项 RAW + CampaignMeter 基准)"]
    end

    W1 --> DecoyEP
    W2 --> DecoyEP
    W3 --> DecoyEP
    W3 --> SSHEP
    DecoyEP --> SiteHandler
    SiteHandler --> Engine
    SSHEP -->|"RecordSSHProbe"| Engine
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    Bridge -->|"scenario.json (scene.Compile强检)"| Scene
    LogSink -->|"原生 JSONL / OCSF 2004"| Bridge
    Sim -.->|"回归校验"| SiteHandler
```

---

## 3. Go 包职责与依赖契约

整个代码库严格保持无环分层依赖，共 **13 个 Go 包**（含 v2.5.0 新增的 `internal/sshdecoy`，其中 12 个包包含单元测试套件受 `go test -race ./...` 门禁保护）：

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    BRCMD["cmd/ouroboros-bridge"]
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

    CMD --> CFG
    CMD --> SRV
    CMD --> SCN
    CMD --> ENG
    CMD --> SITE
    CMD --> SSH
    CMD --> CON

    BRCMD --> BRG
    BRG --> SCN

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

各包边界与核心工程约束如下表所示：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`demo`/`version`）、`-epoch-interval`/`-epoch-grace`/`-ssh-listen`/`-log-format`/`-webhook-secret` 校验、SSH 与 HTTP 协调优雅退出、`-key-file` 校验与 `store.Close()` | `config`, `internal/{console,engine,scene,server,site,sshdecoy}` | `main`（`const version = "v2.5.0"`） | 零外部 CLI 框架；使用标准库 `flag.FlagSet`；绝不回显 `-webhook-secret` |
| `cmd/ouroboros-bridge` | 预渗透到动态防御策略编译器 CLI（`compile`/`diff`/`feedback`/`version`） | `internal/bridge` | `main`（`const version = "v2.0.0"`，100% 兼容） | 纯标准库，零外部依赖与零 `os/exec` |
| `cmd/ouroboros-sim` | 纯 Go 零套接字多 Worker 并发基准与 CI 回归仿真器（新增 `-graphql`、`-diag` 与 `CampaignMeter` 校验） | `config`, `internal/{engine,scene,site}` | `SimConfig`, `SimReport`, `main`（`const version = "v2.5.0"`） | 默认经 `httptest.NewRecorder()` 零套接字运行；每战役执行 6 项跨协议 RAW 校验 |
| `config` | 嵌入默认欺骗场景配置 `default.json` | 无 | `var Default []byte`（`//go:embed default.json`） | 所有 JSON 键名严格遵循 `[a-z_]`，100% 兼容 `safejson.Decode` |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器 | 无 | `Decode(b []byte, dst any) error` | 仅用于场景配置加载，绝不用于解析外部攻击者请求体；键名 `[a-z_]`、零 `null`、深度 ≤ 12 |
| `internal/server` | HTTP 双监听网络边界、连接槽限流（`limited`）、`Host` 校验包装（`Wrap`）、超时管理、1 秒定时 `Sweep` 调度与优雅停机 | 无 | `Local(addr)`, `Listen(addr)`, `Wrap(authority, next)`, `Endpoint`, `Run(...)` | `Local` 严格限制数字回环地址；诱捕端口自动设 `WriteTimeout = delayMax + 8s` |
| `internal/scene` | 企业世界编译（含 `mesh.go` **`OrgMesh`**、`epoch.go` **`EpochWindow`**、`cookie_name`/`hosts`/`custom_lures` OpSec 净化）、O(1) 实体派生、`ProgressiveMeta` 与 4 形态 HoneyToken 窗口验签 | `internal/safejson` | `Compile`, `World`, `MaxMeshHosts`, `OrgMeshEnabled`, `MeshHosts`, `MeshOrder`, `MeshHost`, `NormalizeVHost`, `EpochSlot`, `EpochWindow`, `NewStaticEpochWindow`, `DeriveEpochWindow`, `MatchAPIRoute`, `ExtractRawTokenWindow`, `VerifyAnyTokenWindow`, `ProgressiveMeta`, `FormatToken`, `VerifyAnyToken` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB`；栈分配 Fisher-Yates |
| `internal/engine` | 战役生命周期与两级锁（`Store`）、256 槽 `mutationLRU`、7 类信号、两阶段锁外抖动、**`epoch.go`**（无锁 `atomic.Pointer`）、**`diag.go`**（4 态 `DiagWorkflow`）、**`meter.go`**（`CampaignMeter` & `ComputeADCR`）、**`ssh.go`**（`RecordSSHProbe`）、**`stix.go`**（STIX 2.1 Bundle）、`ocsf.go`（`v2.5.0`）、`sinks.go`、`verdict.go` | `internal/scene` | `Store`, `Limits`, `Event`, `Signal`, `DiagJobMutation`, `StartDiagJob`, `GetDiagJob`, `PollDiagJob`, `CampaignMeter`, `ComputeADCR`, `RecordStall`, `SSHProbe`, `RecordSSHProbe`, `STIXMediaType`, `STIXBundle`, `STIXObject`, `STIXID`, `ExportSTIX21FromSnapshot`, `ExportSTIX21`, `OCSFFinding`, `WebhookPayload`, `Verdict`, `TokenVerification` | 两级锁 + `pinned` 引用计数；无锁 `EpochWindow`；值内嵌 `CampaignMeter` 零额外堆分配；零 `os/exec` |
| `internal/site` | 对外 HTTP 多协议诱捕面：Recon Lures、MCP JSON-RPC 2.0（`mcp.go`）、**有界 GraphQL（`graphql.go`）**、**4 态 `DiagWorkflow` + SSE（`diag.go`）**、Auth & Pivot API（兼容 `/api/v1/` 与 `/api/e<6hex>/`）、`CustomLures`、Catch-All、5 级提取链与 `RecordStall` | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | HTTP 请求体 `<= 16 KiB`；GraphQL `<= 8 KiB` / 深度 `<= 6` / 零 `regexp`；零 `os/exec` |
| `internal/sshdecoy` | 纯 Go RFC 4253 SSH Banner 交换、`SSH_MSG_KEXINIT` 二进制包解析（`hassh.go`）与 MD5 HASSH 指纹 Tarpit 服务（`sshdecoy.go`） | `internal/engine` | `DefaultBanner`, `DefaultMaxConns`, `DefaultReadTimeout`, `MaxBannerBytes`, `MaxPacketBytes`, `Config`, `DefaultConfig`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | 信号量上限 `MaxConns`（默认 `64`、钳制 `1..512`）、`MaxPacketBytes = 8 KiB`、锁外可取消延迟、**零真实认证/Shell/os/exec** |
| `internal/console` | 回环观测、边缘核验与 STIX 2.1 导出服务（`/` SPA、`GET /control/snapshot`、`GET /control/signals`、`GET /control/verdict`、`POST /control/verify-token`、**`GET /control/export/stix21`**）与离线演示构建 | `internal/engine`, `internal/replay` | `New(store, target, key, build)`, `Document(target, build)` | 回环独占；常时间 SHA-256 Bearer 鉴权；Same-Origin 与严格 CSP；STIX 2.1 `ETag: W/"stix-..."` |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本（注入确定性时钟确保字节确定） | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)` 处理器，零网络套接字，固定时钟与固定签名密钥 |
| `internal/bridge` | 预渗透报告摄入、`UAFG v1.0` IR、6 规则 `TruthGate`、Edmonds-Karp 最小割、4 目标产物发射、语义 `diff` 与遥测 `feedback` 治理闭环 | `internal/scene` | `LoadSources`, `RunTruthGate`, `BuildAttackGraph`, `SolveMinCut`, `Compile`, `WriteArtifacts`, `DiffPlans`, `ProcessFeedback`, `WriteFeedback` | 16 MiB 单文件摄入上限；`scenario.json` 发射前进程内经 `scene.Compile` 强检 |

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

### 4.2 两级锁、无锁 `EpochWindow` 与 `pinned` 引用计数（`internal/engine`）

为同时保证**同一战役内多 Worker 跨协议并发读写强一致**与**不同攻击源之间零串行争用**，`engine.Store` 严格遵循以下锁序与无锁热路径协议：

1. **无锁纪元指针 `Store.epochWin atomic.Pointer[scene.EpochWindow]`（`internal/engine/epoch.go`）**
   - `Store.EpochWindow()` 在热路径中以零锁读取当前纪元窗口，仅在当前时间戳跨过新纪元槽时通过原子指针交换懒刷新，同时由 `Store.Sweep()` 每秒同步刷新。
2. **第一级：全局注册表锁 `Store.mu`（短临界区）**
   - 保护 `live` 活跃战役表、`recent` 归档切片、`events` 环形缓冲区、`signals` 信号环以及全局统计计数器 `total`（含 `defender_exec_us`、`stall_ms`、`client_aborts`）。
   - 请求进入时，按战役解析优先级（多形态 HoneyToken 跨宽限窗口验签 -> `World.CookieName()` 会话 Cookie -> `WorkerID` -> 新分配）查找或创建 `*Campaign`，在持有 `Store.mu` 期间递增 `campaign.pinned++`，随即**立即释放 `Store.mu`**。
   - `Store.RecordStall(campaignID, stallMS, aborted)` 仅获取短 `Store.mu`（**绝不获取 `Campaign.serial`**），在锁外 Tarpit 休眠结束或取消后无阻塞更新 `CampaignMeter` 与全局计数器。
   - `Store.RecordSSHProbe(probe)` 将 SSH 探测绑定至同 IP 活跃战役（或 `byWorker`/新建），释放全部锁后再异步扇出至 JSONL/OCSF 与 Signed Webhook v2。
   - 任何时候都禁止在持有 `Store.mu` 时去获取 `campaign.serial`，从结构上杜绝死锁。
3. **第二级：单战役串行锁 `Campaign.serial`（业务临界区）**
   - 保护该战役的深度 `depth`、周期 `cycles`、关联 `workers` 集合、`vhosts` 集合（`<= 16`）、`issuedTokens` 元数据表、`mutations` 256 槽变更环（同时承载密钥、部署与 `job:<id>` `DiagJobMutation`）、固定 `[24]uint32` 复合令牌环与信号去重表。
   - 当 Worker-B 通过 GraphQL `rotateSecret`、Worker-C 通过 MCP `inspect_secret` 与 Worker-A 通过 REST `GET /api/v1/secrets/{id}` 并发到达时，经 `Campaign.serial` 严格保序，保证三协议 100% 写后即读一致。
4. **`pinned` 防回收保护**
   - 每秒执行的 `Store.Sweep()` 以及达到 `-campaigns` 容量时的 LRU 淘汰，均跳过 `pinned > 0` 的活跃战役；请求完成提交后执行 `campaign.pinned--`。

### 4.3 两阶段锁外 Tarpit 抖动、上下文取消与 `RecordStall`

v2.0.0 引入的无锁 **`(s *Store) TarpitDelayForDepth(depth int) time.Duration`** 在释放 `Campaign.serial` 与 `Store.mu` 后执行：浅层（`depth < 2`）约束在 `[lo, lo + span/4]` 确保令牌传播，深层（`depth >= 2`）采用对数正态重尾分布并钳制于 `[DelayMin, DelayMax]`。v2.5.0 在 `site.ServeHTTP` 休眠完成或因 `r.Context().Done()` 提前退出时，统一回调 **`s.store.RecordStall(outcome.CampaignID, stallMS, aborted)`** 记入 `CampaignMeter.StallMS` 与 `ClientAborts`：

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
| `CampaignMeter` 计量状态 | 零额外堆分配 | 纯值嵌入 `CampaignSummary.Meter` + 固定 `[24]uint32` 环 | 固定槽覆盖滑动估算，零 GC 指针扫描 |
| GraphQL 有界解析器 | `8 KiB` / 深度 `6` | `Selections <= 32`, `Aliases <= 16`, `Tokens <= 1024`, 零 `regexp` | 超界直接终止并返回 GraphQL `errors` + `exploit_probe_captured` |
| SSH HASSH 诱捕器（`-ssh-listen`） | `64` 连接 / `8 KiB` 包 | `MaxConns` `1..512`, `MaxBannerBytes = 255`, `ReadTimeout = 5s` | 信号量限流，畸形/超长包立即拒绝关闭，零认证/Shell |
| 全局内存事件环 / 信号环 | `2048` / `512` | `-events` `64..16384`；`SignalLimit = 512` | 循环覆盖最旧条目并维护 `overwritten` / `missing` |
| 请求体与字符串截断 | HTTP `16 KiB` / Verify `4 KiB` | `user_agent`/`path`/`query` 256B；`payload_sample` 512B；`vhost` 96B | 超长截断并剥离控制字符 |
| 异步日志 / Signed Webhook v2 队列 | `1024` / `256` 条 | 固定缓冲通道（Webhook 超时 `3s`） | 满队非阻塞丢弃并计入 `log_dropped` / `webhook_dropped` / `webhook_errors` |

---

## 5. 核心数据结构与遥测契约

### 5.1 单次交互遥测事件（`engine.Event`）

每次访问 HTTP 诱捕面（侦察、REST API、MCP、GraphQL、`DiagWorkflow`、SSE、自定义诱饵、Catch-All）或 SSH HASSH 诱捕面（`RecordSSHProbe`）均生成结构化 `engine.Event`（v2.5.0 新增可选字段 `vhost` 与 `epoch_lag`）：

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

**Ouroboros v2.5.0 全部 7 类主动防御信号与置信分层（`RuleConfidenceTier`）矩阵：**

| 规则名 (`rule`) | 严重级别 (`severity`) | 置信分层 | 触发条件 | 每战役去重键 (Dedup Key) |
|---|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 访问公开侦察诱饵、`custom_lures[]`、MCP `initialize`/`tools/list` 或 GraphQL 内省（`/graphql:introspection`） | `(campaign, path)` |
| `honeytoken_issued` | `low` | `L1` | 引擎签发新的 HoneyToken（通道 `1..13`，含 `13=diag_verify`；任意 4 形态） | `(token_id)` |
| `exploit_probe_captured` | `medium` | `L2` | Catch-All 探测、编码异常、未知/超界 GraphQL（`graphql_probe`）、SSH HASSH 探测（`ssh_probe`）、异常 MCP 或伪造令牌 | `(campaign, worker_id, probe_category, path)`（每战役上限 `64`） |
| `honeytoken_redeemed` | `medium` | `L3` | 请求携带经 `VerifyAnyTokenWindow` 验签通过的合法 HoneyToken（跨 REST/MCP/GraphQL/Diag 与宽限纪元） | `(token_id, worker_id)` |
| `stateful_chain_pivot` | `high` | `L3` | 推进因果深度（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag` 或对应 MCP/GraphQL 变更） | `(campaign, depth)` |
| `multi_worker_correlation` | `critical` | `L4` | 合法 HoneyToken 被不同于原签发者的 `worker_id` 兑现，或新 Worker 借合法令牌接入已有战役 | `(campaign, origin_worker, redeemer_worker)` |
| `deep_loop_engaged` | `critical` | `L4` | 战役达到 `depth == deep_loop_depth`（默认 `4`）及每次跨越完整 `max_depth` 循环滚动 | `(campaign, milestone_depth)` |

**`CampaignSummary` 扩展与 `CampaignMeter`（`internal/engine/meter.go`）**：
- `CampaignSummary` 新增 `vhosts []string`（`json:"vhosts,omitempty"`，`<= 16` 按到达去重）与纯值内嵌 `meter CampaignMeter`（`json:"meter,omitempty"`）；全局 `Counters` 新增 `defender_exec_us`、`stall_ms`、`client_aborts`（`uint64`, `omitempty`）。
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

### 5.3 回环观测台、边缘核验与 STIX 2.1 API 契约（`internal/console` + `internal/engine/{verdict,stix}.go`）

回环控制面（`internal/console`）统一执行 `server.Local` 回环限定、`StrictAuthority`、`Origin` 与 `Sec-Fetch-Site` 校验以及常量时间 SHA-256 `Authorization: Bearer <key>` 鉴权，对外暴露 **5 个**结构化端点：

1. **`GET /control/snapshot` -> `engine.Snapshot`**（`POST` 返回 `405`；携带查询参数返回 `400`；响应头 `ETag: W/"snap-v2-..."`）
   - 顶层字段含 `sinks`、`total`（新增 `defender_exec_us`/`stall_ms`/`client_aborts`）、`active`/`recent`（含 `vhosts` 与 `meter`）、`events`、`signals`、`overwritten`。
2. **`GET /control/signals?after=<uint64>` -> `engine.SignalFeed`**（响应头 `ETag: W/"signals-v2-..."`）
   - 轻量化增量轮询告警流，未产生新信号时稳定命中 `304 Not Modified`。
3. **`GET /control/verdict?ip=<ip>` -> `engine.Verdict`**（由 `Store.VerdictForIP(ip)` 驱动）
   - 严格限定单个 `netip.ParseAddr` 合法 IP 参数（非法或缺省返回 `400`），返回 `campaign_state`（`active|expired|evicted|none`）、`max_severity`、`depth`、`worker_count`、`correlated_ips`、`recommended_tier`（`L1..L4`）与 `action`（`observe|tarpit|shadow_divert|contain`）。
4. **`POST /control/verify-token` -> `engine.TokenVerification`**（由 `Store.VerifyToken(rawToken)` 驱动）
   - 严格限定 `POST`、零查询参数、`<= 4096 B` JSON `{"token":"..."}`；通过 `VerifyAnyTokenWindow` 无状态支持全部 4 形态与纪元宽限窗口，新增可选输出字段 **`epoch_lag`**（`json:"epoch_lag,omitempty"`）。
5. **`GET /control/export/stix21` -> `engine.STIXBundle`**（由 `internal/engine/stix.go` `Store.ExportSTIX21()` / `ExportSTIX21FromSnapshot(snap)` 驱动）
   - **严格回环独占**、限定 `GET` 且**禁止任何查询参数**、强制 `c.authorize` Bearer 鉴权；
   - 响应头 `Content-Type: application/stix+json;version=2.1`（`STIXMediaType`）与弱 **`ETag: W/"stix-<snapStamp>"`**，命中 `If-None-Match` 直接返回 **`304 Not Modified`**；
   - 基于 OASIS STIX 命名空间 `00abedf4-9b69-4c74-a520-7b1005936e1c` 与 `crypto/sha1` 计算确定性 RFC 4122 UUIDv5（`STIXID(objType, seed)`），输出 1 `identity`（`"system"`）、1 `infrastructure`（`["deception-decoy"]`）、去重 `ipv4-addr`/`ipv6-addr` SCO、每战役 `indicator`（`pattern_type: "stix"`）+ `observed-data` 以及 `based-on` / `indicates` `relationship`，Bundle ID 由 `snap.Profile|snap.Domain|<sorted object IDs>` 确定性派生。

### 5.4 OCSF `2004` 日志与 Signed Webhook v2 异步输出契约

| 下沉渠道 | 配置参数 | 队列容量 | 载荷格式 / HTTP 契约 | 故障与退出语义 |
|---|---|---|---|---|
| **原生 JSONL 日志** | `-log <path>`（`-log-format jsonl`，默认） | `1024` | `0600` 权限追加写入；每行一条 JSON：`{"record_type":"event","event":{...}}` 或 `{"record_type":"signal","signal":{...}}` | 队列满时非阻塞丢弃并计入 `total.log_dropped`；`Store.Close()` 全量刷盘 |
| **OCSF `2004` 日志**（`ocsf.go`） | `-log <path> -log-format ocsf` | `1024` | 每行一条 **`OCSFFinding`**（`OCSFProduct.Version = "v2.5.0"`、`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id: 1..5`、`time` Unix ms、`metadata`、`finding_info`、`src_endpoint`、`unmapped`） | 与原生 JSONL 共享非阻塞队列与优雅刷盘保障；`ouroboros-bridge feedback` 原生直读 |
| **Signed Webhook v2**（`sinks.go`） | `-webhook <url>` + 可选 `-webhook-secret <secret>` | `256` | `POST` **`WebhookPayload`** JSON（平铺内嵌 `Signal` 保持 100% 向下兼容，含 `schema_version: "ouroboros.webhook.v2"`、`delivery_id`、`confidence_tier`、`worker_count`、`correlated_ips`）；超时 `3s`；配置 `-webhook-secret` 时附加 **`X-Ouroboros-Signature-256: sha256=<hex>`** | 队列满丢弃最新告警并计入 `total.webhook_dropped`；失败计入 `total.webhook_errors`；`Store.Close()` 最多等待 `2s` 排空 |

---

## 6. 相关文档

- v2.5.0 五大新能力算法、接口与实测示例详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 预渗透策略编译器 `ouroboros-bridge` 与并发基准仿真器 `ouroboros-sim` 详见 [Bridge 与 Sim 指南](bridge.md)。
- OpSec 净化、`OrgMesh`、`EpochWindow`、REST/MCP/GraphQL/`DiagWorkflow`/SSH 路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 构建方式、CLI 参数范围、边缘核验 API 与 MISP/OpenCTI STIX 2.1 集成详见 [构建与生产部署指南](deployment.md)。
- 主动防御量化指标、`CampaignMeter` 与 `ouroboros-sim` 6 项 RAW 验证详见 [主动防御评估体系](evaluation.md)。
- 14 项核心创新落地矩阵与全景调研详见 [核心技术创新总纲](innovations/README.md) 与 [全景技术调研百科](landscape/README.md)。
