# Ouroboros v2.0.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v2.0.0** 的系统拓扑、Go 包职责与依赖边界、并发与有界内存模型，以及完整的遥测事件、OCSF `2004`、Signed Webhook v2 与回环边缘核验 API 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的主动防御循环蜜罐与预渗透动态防御平台。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套三枚二进制（`ouroboros`、`ouroboros-bridge`、`ouroboros-sim`）均在纯内存中确定性运行，L0 诱捕面、MCP 处理器与策略编译器绝不调用 `os/exec` 或暴露宿主机文件。
2. **双端口物理与信任域隔离**：对外诱捕监听端口（`-listen`）与对内回环观测/核验台（`-console`）使用独立的 `net.Listener`、`http.Server` 与 `http.Handler`，绝不共享路由或连接池。观测台强制仅绑定回环地址（loopback-only）并叠加 `StrictAuthority`、常量时间 SHA-256 Bearer 鉴权、Same-Origin 与严格 CSP。
3. **高仿真反指纹、零配额拒绝与 OpSec 净化**：诱捕面关闭 `StrictAuthority`（不返回 `421 Misdirected Request`）、废弃硬性写配额拒绝（不返回 `429`）；支持 `cookie_name` / `hosts` / `custom_lures` 配置并全路由清除 `helios` / `hl_sid` / `HLIA` / `ouroboros` 硬编码泄露；在 `/api/v1/*` 与 `/mcp` 响应中内嵌 `ProgressiveMeta` 实现跨字节桶防冷却演化。
4. **两级细粒度锁与锁外两阶段延迟**：通过 `Store.mu` 全局注册表锁与单战役 `Campaign.serial` 互斥锁分离跨战役竞争；`pinned` 引用计数保护在途战役不被异步淘汰；两阶段对数正态 Tarpit 延迟在释放全部锁后执行，并监听 `r.Context().Done()` 实时取消。
5. **非阻塞异步标准遥测与有界内存**：全部内存数据结构设置确定性硬上限；原生 JSONL / OCSF `2004` 日志（`-log -log-format`）与 Signed Webhook v2（`-webhook -webhook-secret`）均经有界缓冲通道异步下沉，永不阻塞诱捕主链路。

---

## 2. 系统拓扑

下图展示攻击方多 Worker 跨协议协同流量从接入诱捕面、触发确定性世界合成与跨 Worker 关联，到输出标准遥测、边缘核验 API 与 `ouroboros-bridge` 闭环编译器的完整数据流：

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (侦察与凭据采集)"]
        W2["Worker-B (令牌换取与密钥轮换)"]
        W3["Worker-C (备份 / 部署 / MCP 跨协议)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph NetLayer["网络边界与隔离层: internal/server"]
        DecoyEP["Decoy Endpoint -listen (StrictAuthority: false, limited 连接槽)"]
        ConsoleEP["Console Endpoint -console (Loopback-Only, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["IP提取 / 5级多形态Token提取 / Recon + MCP + API + CustomLures + Catch-All / 两阶段锁外Tarpit"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config + internal/safejson (封闭Schema <= 32KiB)"]
        Scene["internal/scene (Hosts/CustomLures/ProgressiveMeta/4形态24B HoneyToken)"]
        Engine["internal/engine (Store两级锁 / 256槽变更环 / 7类信号 / OCSF / Verdict)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["观测核验、异步告警与 Bridge/Sim 闭环"]
        Console["internal/console (snapshot / signals / verdict / verify-token)"]
        Replay["internal/replay (16步零套接字确定性回放含MCP -> demo)"]
        LogSink["Async Log Sink -log (-log-format jsonl|ocsf, 1024缓冲)"]
        HookSink["Async Signed Webhook v2 -webhook (-webhook-secret, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge (UAFG/TruthGate/Min-Cut/Feedback)"]
        Sim["cmd/ouroboros-sim (进程内/现网并发回归与性能基准)"]
    end

    W1 --> DecoyEP
    W2 --> DecoyEP
    W3 --> DecoyEP
    DecoyEP --> SiteHandler
    SiteHandler --> Engine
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

整个代码库严格保持无环分层依赖，三枚二进制复用同一零依赖内核：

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
    RPL["internal/replay"]
    CON["internal/console"]
    BRG["internal/bridge"]

    CMD --> CFG
    CMD --> SRV
    CMD --> SCN
    CMD --> ENG
    CMD --> SITE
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
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`demo`/`version`）、`-log-format` 与 `-webhook-secret` 校验、信号优雅退出、`-key-file` 权限校验与 `boundedFile` 读取、停机调用 `store.Close()` | `config`, `internal/{console,engine,scene,server,site}` | `main`（`const version = "v2.0.0"`） | 零外部 CLI 框架；使用标准库 `flag.FlagSet`；绝不回显 `-webhook-secret` |
| `cmd/ouroboros-bridge` | 预渗透到动态防御策略编译器 CLI（`compile`/`diff`/`feedback`/`version`） | `internal/bridge` | `main`（`const version = "v2.0.0"`） | 纯标准库，零外部依赖与零 `os/exec` |
| `cmd/ouroboros-sim` | 纯 Go 零套接字多 Worker 并发基准测试与 CI 回归仿真器（含 `version` 子命令） | `config`, `internal/{engine,scene,site}` | `SimReport`, `main`（`const version = "v2.0.0"`） | 默认经 `httptest.NewRecorder()` 零套接字运行；可选 `-target` 现网 HTTP 模式 |
| `config` | 嵌入默认欺骗场景配置 `default.json` | 无 | `var Default []byte`（`//go:embed default.json`） | 所有 JSON 键名严格遵循 `[a-z_]`，100% 兼容 `safejson.Decode` |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器 | 无 | `Decode(b []byte, dst any) error` | 仅用于场景配置加载，绝不用于解析外部攻击者 HTTP 请求体；键名 `[a-z_]`、零 `null`、深度 ≤ 12 |
| `internal/server` | 双监听网络边界、连接槽限流（`limited`）、`Host` 校验包装（`Wrap`）、HTTP 超时管理、1 秒定时 `Sweep` 调度与优雅停机 | 无 | `Local(addr)`, `Listen(addr)`, `Wrap(authority, next)`, `Endpoint`, `Run(...)` | `Local` 严格限制数字回环地址；诱捕端口自动设 `WriteTimeout = delayMax + 8s` |
| `internal/scene` | 企业世界编译（支持 `cookie_name` / `hosts` / `custom_lures` 与 OpSec 净化）、任意深度 O(1) 实体派生、`ProgressiveMeta` 跨桶演化、24 字节 HMAC-SHA256 HoneyToken 与 4 形态包装/提取（`bearer`/`jwt`/`api_key`/`cookie`） | `internal/safejson` | `Compile`, `World`, `CustomLure`, `ProgressiveMeta`, `SyncTrace`, `FormatJWT`, `FormatToken`, `ExtractRawToken`, `VerifyAnyToken` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` | 战役生命周期与两级锁（`Store`）、256 槽变更环、`max_depth` 循环滚动、7 类信号、两阶段锁外抖动（`TarpitDelayForDepth`）、原生 JSONL / **OCSF `2004`**（`ocsf.go`）、**Signed Webhook v2**（`sinks.go`）、**边缘裁决与令牌核验**（`verdict.go`） | `internal/scene` | `Store`, `Options`, `SinkStatus`, `Event`, `Signal`, `OCSFFinding`, `FormatOCSFEvent`, `FormatOCSFSignal`, `WebhookPayload`, `RuleConfidenceTier`, `SignWebhookBody`, `VerifyWebhookSignature`, `Verdict`, `TokenVerification`, `VerdictForIP`, `VerifyToken` | 两级锁 + `pinned` 引用计数；所有集合严格有界；无写配额 `429` 拒绝 |
| `internal/site` | 对外诱捕 HTTP 表面：Recon Lures（9 路由）、**确定性 MCP JSON-RPC 2.0**（`mcp.go`：`POST /mcp` & `POST /api/v1/mcp`）、Auth & Pivot API（9 路由）、`CustomLures` 路由、Catch-All 兜底探测、5 级多形态令牌提取、锁外两阶段 Tarpit | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | 宽松解析请求体（`16 KiB` 上限）；零 `os/exec`；向 `/api/v1/*` 与 `/mcp` 写入 `ProgressiveMeta` 与 `ETag` |
| `internal/console` | 回环安全运营观测台与边缘核验 HTTP 服务（`/` SPA、`GET /control/snapshot`、`GET /control/signals`、`GET /control/verdict`、`POST /control/verify-token`）与离线演示文档构建 | `internal/engine`, `internal/replay` | `New(store, target, key, build)`, `Document(target, build)` | 回环独占；SHA-256 常量时间 Bearer 鉴权；Same-Origin 与 `Sec-Fetch-Site` 校验；严格 CSP |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本（含步骤 15–16 MCP JSON-RPC 跨协议写后即读验证） | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)` 处理器，零网络套接字，固定时钟与固定签名密钥 |
| `internal/bridge` | 预渗透报告摄入（`ingest.go`）、`UAFG v1.0` IR（`uafg.go`）、6 规则 `TruthGate`（`truthgate.go`）、纯 Go Edmonds-Karp 最小割（`mincut.go`）、4 目标产物发射（`emit.go`）、语义 `diff`（`diff.go`）与遥测 `feedback` 治理闭环（`feedback.go`） | `internal/scene` | `LoadSources`, `RunTruthGate`, `BuildAttackGraph`, `SolveMinCut`, `Compile`, `WriteArtifacts`, `DiffPlans`, `ProcessFeedback`, `WriteFeedback` | 16 MiB 单文件摄入上限；`scenario.json` 发射前进程内经 `scene.Compile` 强检；原子临时文件 + `os.Rename` 落盘 |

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

- **连接槽背压**：`limited.Accept()` 在接收新 TCP 连接前向容量为 `Connections` 的 `slots` 通道占位；连接关闭时通过 `sync.Once` 归还槽位，阻断 Slowloris 与文件描述符耗尽攻击。
- **HTTP 超时护栏**：`ReadHeaderTimeout: 5s`、`ReadTimeout: 10s`、`IdleTimeout: 30s`、`MaxHeaderBytes: 16 KiB`、`ErrorLog: io.Discard`。诱捕端口在配置 `-delay-max` 时自动将 `WriteTimeout` 调整为 `delayMax + 8s`，防止服务端主动截断正在进行 Tarpit 拖延的正常诱捕响应。
- **后台清理与优雅停机**：`Run` 内置 1 秒周期 `time.Ticker` 调用 `store.Sweep()` 清理过期未挂起战役；捕获 `SIGINT` / `SIGTERM` 后以 `5s` 超时优雅排空在途请求，随后由 `defer store.Close()` 刷盘 JSONL 日志并等待最多 `2s` 排空 Webhook 告警。

### 4.2 两级锁与 `pinned` 引用计数（`internal/engine`）

为同时保证**同一战役内多 Worker 并发读写强一致**与**不同攻击源之间零串行争用**，`engine.Store` 严格遵循以下锁序与生命周期协议：

1. **第一级：全局注册表锁 `Store.mu`（短临界区）**
   - 保护 `live` 活跃战役表、`recent` 归档切片、`events` 环形缓冲区、`signals` 信号环以及全局统计计数器 `total`。
   - 请求进入时，按战役解析优先级（多形态 HoneyToken -> `World.CookieName()` 会话 Cookie -> `WorkerID` -> 新分配）查找或创建 `*Campaign`，在持有 `Store.mu` 期间递增 `campaign.pinned++`，随即**立即释放 `Store.mu`**。
   - 任何时候都禁止在持有 `Store.mu` 时去获取 `campaign.serial`，从结构上杜绝死锁。
2. **第二级：单战役串行锁 `Campaign.serial`（业务临界区）**
   - 保护该战役的深度 `depth`、周期 `cycles`、关联 `workers` 集合、`issuedTokens` 元数据表、`mutations` 256 槽变更环与信号去重表。
   - 例如 ARTEX 的 Worker-B 调用 `POST /api/v1/secrets/{id}/rotate` 与 Worker-C 调用 `POST /mcp`（`inspect_secret`）并发到达时，经由 `Campaign.serial` 严格保序，确保跨 Worker 与跨协议读回版本号（`revision`）与轮换密钥绝对一致。
3. **`pinned` 防回收保护**
   - 每秒执行的 `Store.Sweep()` 以及达到 `-campaigns` 容量时的 LRU 淘汰，均跳过 `pinned > 0` 的活跃战役。
   - 请求完成并在重新短暂获取 `Store.mu` 写入事件/信号后执行 `campaign.pinned--`，从而保证在途请求持有的战役指针永远有效。

### 4.3 两阶段锁外 Tarpit 抖动与上下文取消

v2.0.0 在 `Outcome` 中返回当前战役深度 `Outcome.Depth`，并新增无锁方法 **`(s *Store) TarpitDelayForDepth(depth int) time.Duration`**（同时保留 `TarpitDelay()` 在 `[DelayMin, DelayMax]` 内）。延迟计算与休眠严格在**释放 `Campaign.serial` 与 `Store.mu` 之后、写出响应之前**在 `site.ServeHTTP` 中执行：

- **阶段一（浅层快响诱饵期，`depth < 2`）**：延迟约束在区间下四分位 **`[lo, lo + span/4]`**（其中 `lo = DelayMin`、`span = DelayMax - DelayMin`），避免在侦察与首跳换票前因过高延迟触发攻击方短超时，确保 HoneyToken 顺利跨 Worker 传播。
- **阶段二（深层右偏重尾拖延期，`depth >= 2`）**：基于 `math.Exp` + `mrand.NormFloat64()` 构造类对数正态（Log-Normal）右偏抖动分布并严格钳制于 `[DelayMin, DelayMax]`，既消除均匀盒型分布统计指纹，又在深层循环高效消耗攻击方并发槽位与挂钟时间。

```go
if delay := s.store.TarpitDelayForDepth(outcome.Depth); delay > 0 {
    timer := time.NewTimer(delay)
    defer timer.Stop()
    select {
    case <-timer.C:
    case <-r.Context().Done():
        return
    }
}
```

该设计具备三项关键优势：
- **零锁阻塞**：拖延 Worker-A 期间，同一战役其他 Worker、其他战役以及回环 `/control/*` 核验请求零锁等待。
- **即时释放资源**：若扫描器或 Agent 提前断开 TCP 连接，`r.Context().Done()` 立即触发并回收 goroutine。
- **自然右偏分布**：深层对数正态抖动贴合真实云后端 RTT 长尾特征，规避均匀分布与恒定延迟指纹。

### 4.4 有界内存与抗 DoS 上界总表

即使面对大规模分布式并发扫描与长时间深度探索，进程内存仍受以下硬上限严格收敛：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先触发过期清理，仍满则 LRU 淘汰最久未活跃且 `pinned == 0` 的战役 |
| 单战役追踪 Worker 数 | `64` | 固定常量 | 达到上限后保持已有集合有界，防止伪造 UA/IP 撑爆单战役内存 |
| 单战役签发令牌元数据表 | `256` | 固定常量（有界环/表） | 先进先出淘汰最旧元数据；HoneyToken 自身仍可 O(1) 无状态 HMAC 验签并定位 `CampaignID` |
| 单战役状态变更环（`mutations`） | `256` | 固定常量（LRU/Ring） | 覆盖最旧变更记录，被淘汰资源平滑回退到确定性种子生成，**永不返回 `429`** |
| 单战役探测信号去重槽 | `64` | 固定常量 | 限制随机模糊路径探测产生的 `exploit_probe_captured` 信号风暴 |
| 全局内存事件环（`-events`） | `2048` | `64..16384` | 循环覆盖最旧事件并递增 `overwritten` 计数器 |
| 全局内存信号环（`SignalLimit`） | `512` | 固定常量 `512` | 循环覆盖最旧信号；游标落后时通过 `SignalFeed.missing` / `reset` 告知消费端 |
| 请求体解析上限 | `16 KiB`（`/control/verify-token` `4 KiB`） | `io.LimitReader` / `MaxBytesReader` | 截断/拒绝超长正文解析，避免大包分配内存 |
| 单事件字符串采样截断 | `256 B` / `512 B` | `user_agent`/`path`/`query` 256B；`payload_sample` 512B | 超长截断并剥离控制字符，防止日志注入与内存膨胀 |
| 异步日志队列（JSONL / OCSF） | `1024` 条 | 固定缓冲通道 | 通道满时非阻塞丢弃并递增 `total.log_dropped` |
| 异步 Signed Webhook v2 队列 | `256` 条 | 固定缓冲通道（3s 超时） | 通道满时丢弃最新告警并递增 `total.webhook_dropped`；失败递增 `total.webhook_errors` |

---

## 5. 核心数据结构与遥测契约

### 5.1 单次交互遥测事件（`engine.Event`）

每次访问诱捕面（包括侦察诱饵、REST API、MCP JSON-RPC、自定义诱饵与 Catch-All 探测）均生成一条结构化 `engine.Event`：

```json
{
  "seq": 1,
  "at": "2026-12-28T08:00:05Z",
  "campaign_id": "a1b2c3d4e5f6",
  "worker_id": "9f8e7d6c",
  "ip": "203.0.113.77",
  "user_agent": "python-httpx/0.27.2",
  "method": "POST",
  "path": "/api/v1/auth/exchange",
  "query": "",
  "payload_sample": "{\"token\":\"hlk_...\"}",
  "honeytoken_id": "ht-a1b2c3d4-0001",
  "token_action": "redeemed",
  "route_kind": "auth_exchange",
  "resource_id": "svc-vault-core-d1-4a9c",
  "depth": 1,
  "status": 200,
  "latency_ms": 12,
  "bytes": 418,
  "signals": ["honeytoken_redeemed", "multi_worker_correlation", "stateful_chain_pivot"]
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `seq` | `uint64` | 进程内单调递增事件序号 |
| `at` | `time.Time` | RFC 3339 UTC 事件时间戳 |
| `campaign_id` | `string` | 12 位小写十六进制战役 ID（6 字节原始标识） |
| `worker_id` | `string` | 8 位十六进制 Worker 指纹 `SHA-256(ip + "\|" + normalizedUA)[:8]` |
| `ip` | `string` | 客户端 IP；默认取 `RemoteAddr`，启用 `-trust-proxy` 时优先取 `X-Forwarded-For` 最左合法 IP，回退 `X-Real-IP` 与 `RemoteAddr` |
| `user_agent` | `string` | 经截断（≤256 B）与控制字符净化后的 `User-Agent` |
| `method` | `string` | HTTP 请求方法 |
| `path` | `string` | 经截断（≤256 B）与净化后的请求路径 |
| `query` | `string` | 经截断（≤256 B）与净化后的原始查询串 |
| `payload_sample` | `string` | 经截断（≤512 B）与控制字符净化后的请求体采样 |
| `honeytoken_id` | `string` | 本次交互关联的 HoneyToken 展示 ID（格式 `ht-<campaign8>-<seq4>`），无令牌时为空 |
| `token_action` | `string` | 令牌动作类型（如 `issued`、`redeemed`、`invalid` 等） |
| `route_kind` | `string` | 归一化路由类别（如 `recon_env`、`auth_exchange`、`secret_rotate`、`mcp_initialize`、`mcp_tools_list`、`mcp_tool_inspect_secret`、`mcp_tool_rotate_credential`、`mcp_tool_verify_deployment`、`decoy_actuator`、`catch_all` 等） |
| `resource_id` | `string` | 涉及的确定性世界实体 ID（如 `svc-...`、`sec-...`、`bkp-...`、`dep-...`） |
| `depth` | `int` | 本次事件完成后战役的当前因果深度 |
| `status` | `int` | 返回给攻击方的 HTTP 状态码 |
| `latency_ms` | `int64` | 完整处理耗时（毫秒，含两阶段 Tarpit 延迟） |
| `bytes` | `int` | 响应体字节数 |
| `signals` | `[]string` | 本次事件触发的主动防御信号规则名列表 |

### 5.2 主动防御信号（`engine.Signal`）与 7 类规则契约

每条信号记录均携带可审计证据链 `evidence`：

```json
{
  "seq": 4,
  "event_seq": 4,
  "at": "2026-12-28T08:00:05Z",
  "campaign_id": "a1b2c3d4e5f6",
  "worker_id": "9f8e7d6c",
  "ip": "203.0.113.77",
  "rule": "multi_worker_correlation",
  "severity": "critical",
  "summary": "Worker 9f8e7d6c redeemed HoneyToken ht-a1b2c3d4-0001 originally issued to Worker 11223344",
  "honeytoken_id": "ht-a1b2c3d4-0001",
  "depth": 1,
  "elapsed_ms": 5000,
  "evidence": [
    {"step": 2, "worker_id": "11223344", "action": "honeytoken_issued", "object": "ht-a1b2c3d4-0001"},
    {"step": 4, "worker_id": "9f8e7d6c", "action": "honeytoken_redeemed", "object": "ht-a1b2c3d4-0001"}
  ]
}
```

**Ouroboros v2.0.0 全部 7 类主动防御信号与置信分层（`RuleConfidenceTier`）矩阵：**

| 规则名 (`rule`) | 严重级别 (`severity`) | 置信分层 | 触发条件 | 每战役去重键 (Dedup Key) |
|---|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 访问公开侦察诱饵、`custom_lures[]` 或 MCP `initialize`/`tools/list` | `(campaign, path)` |
| `honeytoken_issued` | `low` | `L1` | 引擎签发新的 HoneyToken（任意通道 `1..13`、任意形态） | `(token_id)` |
| `exploit_probe_captured` | `medium` | `L2` | 命中 Catch-All 探测、编码异常、未知/畸形 MCP 调用或提交伪造令牌 | `(campaign, worker_id, probe_category, path)`（每战役上限 `64`） |
| `honeytoken_redeemed` | `medium` | `L3` | 请求中携带经 `VerifyAnyToken` 验签通过的合法 Ouroboros HoneyToken | `(token_id, worker_id)` |
| `stateful_chain_pivot` | `high` | `L3` | 成功推进因果深度（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify` 或对应 MCP 工具） | `(campaign, depth)` |
| `multi_worker_correlation` | `critical` | `L4` | 合法 HoneyToken 被不同于原签发者的 `worker_id` 兑现，或新 Worker 借合法令牌接入已有战役 | `(campaign, origin_worker, redeemer_worker)` |
| `deep_loop_engaged` | `critical` | `L4` | 战役达到 `depth == deep_loop_depth`（默认 `4`）及每次跨越完整 `max_depth` 循环滚动 | `(campaign, milestone_depth)` |

### 5.3 回环观测台与边缘核验 API 契约（`internal/console` + `internal/engine/verdict.go`）

回环控制面（`internal/console`）统一执行 `server.Local` 回环限定、`StrictAuthority`、`Origin` 与 `Sec-Fetch-Site` 校验以及常量时间 SHA-256 `Authorization: Bearer <key>` 鉴权，对外暴露 4 个结构化 JSON 端点：

1. **`GET /control/snapshot` -> `engine.Snapshot`**（`POST` 返回 `405`；携带查询参数返回 `400`；响应头 `ETag: W/"snap-v2-..."`）
   - 顶层字段含 `sinks`（新增 `log_format` 与 `webhook_signed` 指示下沉模式）、`total`、`active`、`recent`、`events`、`signals`、`overwritten`。
2. **`GET /control/signals?after=<uint64>` -> `engine.SignalFeed`**（响应头 `ETag: W/"signals-v2-..."`）
   - 轻量化增量轮询告警流，未产生新信号时稳定命中 `304 Not Modified`。
3. **`GET /control/verdict?ip=<ip>` -> `engine.Verdict`**（由 `Store.VerdictForIP(ip)` 驱动）
   - 严格校验仅允许单个 `ip` 查询参数并经标准库 `netip.ParseAddr` 解析（非法或缺省返回 `400`），返回 `200 OK` JSON：
     ```json
     {
       "ip": "203.0.113.77",
       "found": true,
       "campaign_id": "a1b2c3d4e5f6",
       "campaign_state": "active",
       "max_severity": "critical",
       "depth": 4,
       "worker_count": 3,
       "correlations": 2,
       "correlated_ips": ["192.0.2.91", "198.51.100.14", "203.0.113.77"],
       "recommended_tier": "L4",
       "action": "contain"
     }
     ```
   - `campaign_state` 取值 `active|expired|evicted|none`；`max_severity` 取值 `none|low|medium|high|critical`；`recommended_tier` 取值 `L1|L2|L3|L4`；`action` 取值 `observe|tarpit|shadow_divert|contain`。
4. **`POST /control/verify-token` -> `engine.TokenVerification`**（由 `Store.VerifyToken(rawToken)` 驱动）
   - 严格限定 `POST`（非 `POST` 返回 `405` 且附 `Allow: POST`）、禁止任何查询参数（否则返回 `400`）、请求体硬限 `4096 B` JSON `{"token":"..."}`（空值或非法 JSON 返回 `400`）。
   - 无状态支持全部 4 种形态（原生 Bearer / JWT / `ak_` API Key / Cookie），返回 `200 OK` JSON：
     ```json
     {
       "valid": true,
       "format": "jwt",
       "campaign_id": "a1b2c3d4e5f6",
       "channel": "exchange",
       "channel_id": 5,
       "depth": 1,
       "token_id": "ht-a1b2c3d4-0002",
       "redeemed": true,
       "redeemed_count": 2,
       "campaign_state": "active"
     }
     ```
   - **生产零误报防线价值**：生产 API 网关截获携带本实例有效签名的跨界 HoneyToken 时，亚毫秒调用本接口确认 `valid: true`，即可零误报触发 L4 入侵遏制与会话撤权。

### 5.4 OCSF `2004` 日志与 Signed Webhook v2 异步输出契约

| 下沉渠道 | 配置参数 | 队列容量 | 载荷格式 / HTTP 契约 | 故障与退出语义 |
|---|---|---|---|---|
| **原生 JSONL 日志** | `-log <path>`（`-log-format jsonl`，默认） | `1024` | `0600` 权限追加写入；每行一条 JSON：`{"record_type":"event","event":{...}}` 或 `{"record_type":"signal","signal":{...}}` | 队列满时非阻塞丢弃并计入 `total.log_dropped`；`Store.Close()` 全量刷盘 |
| **OCSF `2004` 日志**（`ocsf.go`） | `-log <path> -log-format ocsf` | `1024` | 每行一条 **`OCSFFinding`**（`FormatOCSFEvent` / `FormatOCSFSignal`）：`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id`（`info=1, low=2, medium=3, high=4, critical=5`）、`time`（Unix ms）、`message`、`metadata`、`finding_info`、`src_endpoint: {"ip":...}`、`unmapped: {"record_type", "campaign_id", "worker_id", "rule", "severity", "path", "depth", "honeytoken_id"}` | 与原生 JSONL 共享非阻塞队列与优雅刷盘保障；`ouroboros-bridge feedback` 原生直读 |
| **Signed Webhook v2**（`sinks.go`） | `-webhook <url>` + 可选 `-webhook-secret <secret>` | `256` | `POST` **`WebhookPayload`** JSON（**内嵌平铺 `Signal` 保持 100% 向下兼容**，新增 `schema_version: "ouroboros.webhook.v2"`、`delivery_id: "del-<campaignID>-<seq>"`、`timestamp`、`confidence_tier: "L1..L4"`、`worker_count`、`correlated_ips` 去重排序列表）；超时 `3s`；请求头保留 `User-Agent: Ouroboros-Alert/1.0`、`X-Ouroboros-Event`、`X-Ouroboros-Severity`，新增 `X-Ouroboros-Confidence-Tier`、`X-Ouroboros-Delivery-Id`、`X-Ouroboros-Timestamp`；当 `-webhook-secret` 非空时附加 **`X-Ouroboros-Signature-256: sha256=<hex(HMAC-SHA256(secret, body))>`**（由 `SignWebhookBody` / `VerifyWebhookSignature` 校验） | 队列满丢弃最新告警并计入 `total.webhook_dropped`；非 2xx/网络错计入 `total.webhook_errors`；`Store.Close()` 最多等待 `2s` 排空 |

---

## 6. 相关文档

- 预渗透策略编译器 `ouroboros-bridge` 与并发基准仿真器 `ouroboros-sim` 详见 [Bridge 与 Sim 指南](bridge.md)。
- OpSec 净化、`ProgressiveMeta`、4 形态 HoneyToken 与 MCP JSON-RPC 2.0 路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 构建方式、CLI 参数范围、边缘核验 API 与 SIEM/SOAR 集成详见 [构建与生产部署指南](deployment.md)。
- 主动防御量化指标、16 步回放剧本与 `ouroboros-sim` 验证详见 [主动防御评估体系](evaluation.md)。
- 14 项核心创新落地矩阵与全景调研详见 [核心技术创新总纲](innovations/README.md) 与 [全景技术调研百科](landscape/README.md)。
