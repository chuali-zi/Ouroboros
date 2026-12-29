# Ouroboros v1.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md)

本文档定义 **Ouroboros v1.0** 的系统拓扑、Go 包职责与依赖边界、并发与有界内存模型，以及完整的遥测事件、主动防御信号与告警输出契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的主动防御循环蜜罐。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 依赖**：`go.mod` 严格限定 Go 1.22 标准库，不引入任何第三方依赖包；所有欺骗世界资产、令牌签发与状态推导均通过确定性 SHA-256 与 HMAC-SHA256 在微秒级完成，避免传统 LLM 蜜罐的算力成本、延迟暴露与提示词注入风险。
2. **双端口物理与信任域隔离**：对外诱捕监听端口（`-listen`）与对内只读观测台（`-console`）使用独立的 `net.Listener`、`http.Server` 与 `http.Handler`，绝不共享路由或连接池。观测台强制仅绑定回环地址（loopback-only）并叠加 `StrictAuthority`、常量时间 Bearer 鉴权、Same-Origin 与严格 CSP。
3. **高仿真反指纹、零配额拒绝**：诱捕面关闭 `StrictAuthority` 以接受任意 `Host` 请求头与反向代理流量（不返回 `421 Misdirected Request`）；废弃硬性写入限额拒绝机制（不返回写配额 `429`），改用每战役 256 槽变更环与 `max_depth` 周期平滑滚动维持无尽因果闭环。
4. **两级细粒度锁与锁外延迟**：通过 `Store.mu` 全局注册表锁与单战役 `Campaign.serial` 互斥锁分离跨战役竞争；`pinned` 引用计数保护在途战役不被异步淘汰；Tarpit 延迟在释放全部锁后执行，并监听 `r.Context().Done()` 实时取消。
5. **非阻塞异步遥测与有界内存**：内存数据结构（活跃战役、Worker 追踪表、签发令牌表、变更状态环、事件环、信号环）全部设置确定性上限；JSONL 日志（`-log`）与 Webhook 告警（`-webhook`）均经有界缓冲通道交由独立后台协程异步发送，永不阻塞诱捕主链路。

---

## 2. 系统拓扑

下图展示攻击方多 Worker 协同流量从接入诱捕面、触发确定性世界合成与跨 Worker 关联，到输出观测台与外部 SIEM/SOAR 系统的完整数据流：

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (侦察与凭据采集)"]
        W2["Worker-B (令牌换取与密钥轮换)"]
        W3["Worker-C (备份与部署横向验证)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph NetLayer["网络边界与隔离层: internal/server"]
        DecoyEP["Decoy Endpoint -listen (StrictAuthority: false, limited 连接槽)"]
        ConsoleEP["Console Endpoint -console (Loopback-Only, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与路由层: internal/site"]
        SiteHandler["IP提取 / HoneyToken提取 / Recon + API + Catch-All / 锁外Tarpit"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config + internal/safejson (默认与自定义场景校验)"]
        Scene["internal/scene (Helios世界 / SHA-256合成 / 24B HoneyToken编解码)"]
        Engine["internal/engine (Store两级锁 / Campaign关联 / 256槽变更环 / 7类信号)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["观测台与异步告警下沉"]
        Console["internal/console (Bearer / CSP / Snapshot + SignalFeed / ETag 304)"]
        Replay["internal/replay (14步零套接字确定性回放 -> demo)"]
        LogSink["Async JSONL Sink -log (1024缓冲 -> ELK / Loki / Splunk)"]
        HookSink["Async Webhook Sink -webhook (256缓冲 / 3s超时 -> SOAR / WAF)"]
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
```

---

## 3. Go 包职责与依赖契约

整个代码库严格保持无环分层依赖，核心逻辑与传输层完全解耦：

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    CFG["config"]
    SJ["internal/safejson"]
    SRV["internal/server"]
    SCN["internal/scene"]
    ENG["internal/engine"]
    SITE["internal/site"]
    RPL["internal/replay"]
    CON["internal/console"]

    CMD --> CFG
    CMD --> SRV
    CMD --> SCN
    CMD --> ENG
    CMD --> SITE
    CMD --> CON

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
| `cmd/ouroboros` | CLI 入口（`serve`/`check`/`demo`/`version`）、参数范围校验、信号优雅退出、`-key-file` 属主权限校验与 `boundedFile` 防 TOCTOU 读取、挂载日志与 Webhook 下沉并在退出时调用 `store.Close()` | `config`, `internal/{console,engine,scene,server,site}` | `main`（版本号固定 `v1.0.0`） | 零外部 CLI 框架；使用标准库 `flag.FlagSet` |
| `config` | 嵌入默认欺骗场景配置 `default.json` | 无 | `var Default []byte`（`//go:embed default.json`） | 所有 JSON 键名严格遵循 `[a-z_]`，100% 兼容 `safejson.Decode` |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器 | 无 | `Decode(b []byte, dst any) error` | 100% 原样复用；**仅用于场景配置加载**，绝不用于解析外部攻击者 HTTP 请求体 |
| `internal/server` | 双监听网络边界、连接槽限流（`limited`）、`Host` 校验包装（`Wrap`）、HTTP 超时管理、1 秒定时 `Sweep` 调度与优雅停机 | 无 | `Local(addr)`, `Listen(addr)`, `Wrap(authority, next)`, `Endpoint`, `Run(ctx, clean, endpoints...)` | `Local` 严格限制数字回环地址；`Listen` 支持任意合法 `IP:port` 或 `:port`；不感知业务语义 |
| `internal/scene` | Helios Cloud Ops 确定性世界编译、任意深度 O(1) 实体派生、24 字节 HMAC-SHA256 HoneyToken 编解码与验签 | `internal/safejson` | `Compile(raw []byte)`, `World`, HoneyToken 编解码 API | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` | 战役生命周期管理（`Campaign`）、Worker 指纹与跨 Worker 关联、256 槽变更环、`max_depth` 循环滚动、7 类主动防御信号、Tarpit 抖动计算、Event/Signal 环形缓冲区、JSONL/Webhook 异步下沉、`SnapshotSince` / `SignalsAfter` 游标与 ETag | `internal/scene` | `Store`, `Limits`, `Event`, `Signal`, `EvidencePoint`, `Snapshot`, `SignalFeed`, `Defaults()`, `New()`, `Sweep()`, `Close()` | 两级锁 + `pinned` 引用计数；所有集合严格有界；无 `429` 写配额拒绝 |
| `internal/site` | 对外诱捕 HTTP 表面：Recon Lures（9 路由）、Auth & Pivot API（9 个 `/api/v1/...` 路由）、Catch-All 兜底探测处理器、`-trust-proxy` 客户端 IP 提取、4 级 HoneyToken 提取、锁外 Tarpit 延迟执行 | `internal/engine`, `internal/scene` | `New(store *engine.Store) http.Handler` | 宽松解析请求体（`16 KiB` 上限）；容忍 `%` 编码、双斜杠与任意 `Host`；不向 HTML/Header 回显未净化输入 |
| `internal/console` | 只读安全运营观测台 HTTP 服务（`/` SPA、`/control/snapshot`、`/control/signals`）与离线自包含演示文档构建 | `internal/engine`, `internal/replay` | `New(store, target, key, build)`, `Document(target, build)` | `GET`-only；SHA-256 常量时间 Bearer 鉴权；`script-src 'sha256-...'` 严格 CSP；Same-Origin 与 `Sec-Fetch-Site` 校验；`initData.Target` 替换旧字段 |
| `internal/replay` | 离线确定性 14 步多 Worker ARTEX 协同攻击回放脚本，覆盖全部 7 类信号与双独立战役隔离 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)` 处理器，零网络套接字，固定时钟 `2026-12-28T08:00:00Z` 与固定签名密钥 |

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
   - 请求进入时，按战役解析优先级（HoneyToken -> `hl_sid` Cookie -> `WorkerID` -> 新分配）查找或创建 `*Campaign`，在持有 `Store.mu` 期间递增 `campaign.pinned++`，随即**立即释放 `Store.mu`**。
   - 任何时候都禁止在持有 `Store.mu` 时去获取 `campaign.serial`，从结构上杜绝死锁。
2. **第二级：单战役串行锁 `Campaign.serial`（业务临界区）**
   - 保护该战役的深度 `depth`、周期 `cycles`、关联 `workers` 集合、`issuedTokens` 元数据表、`mutations` 256 槽变更环与信号去重表。
   - 例如 ARTEX 的 Worker-B 调用 `POST /api/v1/secrets/{id}/rotate` 与 Worker-A 调用 `GET /api/v1/secrets/{id}` 并发到达时，经由 `Campaign.serial` 严格保序，确保读回版本号（`revision`）与轮换密钥绝对一致。
3. **`pinned` 防回收保护**
   - 每秒执行的 `Store.Sweep()` 以及达到 `-campaigns` 容量时的 LRU 淘汰，均跳过 `pinned > 0` 的活跃战役。
   - 请求完成并在重新短暂获取 `Store.mu` 写入事件/信号后执行 `campaign.pinned--`，从而保证在途请求持有的战役指针永远有效。

### 4.3 锁外 Tarpit 抖动与上下文取消

Tarpit 延迟（`-delay-min` 至 `-delay-max`）严格设计在**释放 `Campaign.serial` 与 `Store.mu` 之后、写出 HTTP 响应体之前**执行：

```go
if delay > 0 {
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
- **零锁阻塞**：拖延 Worker-A 期间，同一战役的 Worker-B 或其他战役的请求、以及运维人员刷新观测台 `/control/snapshot` 均不会产生任何锁等待。
- **即时释放资源**：若扫描器或 Agent 触发客户端超时提前断开 TCP 连接，`r.Context().Done()` 立刻触发并结束 goroutine，避免空等计时器。
- **反恒定时间指纹**：每次在 `[delay-min, delay-max]` 区间内生成随机抖动，防止攻击方通过固定毫秒延迟识别蜜罐。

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
| 请求体解析上限 | `16 KiB` | `io.LimitReader` / `MaxBytesReader` | 截断/拒绝超长正文解析，避免大包分配内存 |
| 单事件字符串采样截断 | `256 B` / `512 B` | `user_agent`/`path`/`query` 256B；`payload_sample` 512B | 超长截断并剥离控制字符，防止日志注入与内存膨胀 |
| 异步 JSONL 日志队列 | `1024` 条 | 固定缓冲通道 | 通道满时非阻塞丢弃并递增 `total.log_dropped` |
| 异步 Webhook 发送队列 | `256` 条 | 固定缓冲通道（3s 超时） | 通道满时丢弃最新告警并递增 `total.webhook_dropped`；失败递增 `total.webhook_errors` |

---

## 5. 核心数据结构与遥测契约

### 5.1 单次交互遥测事件（`engine.Event`）

每次访问诱捕面（包括侦察诱饵、API 调用与 Catch-All 探测）均生成一条结构化 `engine.Event`：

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
| `route_kind` | `string` | 归一化路由类别（如 `recon_env`、`auth_exchange`、`secret_rotate`、`decoy_actuator`、`decoy_graphql`、`catch_all_api`、`catch_all` 等） |
| `resource_id` | `string` | 涉及的确定性世界实体 ID（如 `svc-...`、`sec-...`、`bkp-...`、`dep-...`） |
| `depth` | `int` | 本次事件完成后战役的当前因果深度 |
| `status` | `int` | 返回给攻击方的 HTTP 状态码 |
| `latency_ms` | `int64` | 完整处理耗时（毫秒，含 Tarpit 延迟） |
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

| 字段 | 类型 | 说明 |
|---|---|---|
| `seq` | `uint64` | 进程内单调递增信号序号（信号环容量 `SignalLimit = 512`） |
| `event_seq` | `uint64` | 触发该信号的 `engine.Event.seq` |
| `at` | `time.Time` | 信号生成时间（UTC） |
| `campaign_id` | `string` | 所属战役 ID |
| `worker_id` | `string` | 触发该信号的 Worker 指纹 |
| `ip` | `string` | 触发该信号的客户端 IP |
| `rule` | `string` | 精确匹配下方 7 类规则名称之一 |
| `severity` | `string` | 严重级别：`low`、`medium`、`high`、`critical` |
| `summary` | `string` | 面向 SOC/蓝队的可读告警摘要 |
| `honeytoken_id` | `string` | 关联 HoneyToken 展示 ID（`omitempty`） |
| `depth` | `int` | 触发时刻的战役深度 |
| `elapsed_ms` | `int64` | 距该战役启动已持续的毫秒数 |
| `evidence` | `[]EvidencePoint` | 结构化证据点数组：`{step, worker_id, action, object}` |

**Ouroboros v1.0 全部 7 类主动防御信号规则矩阵：**

| 规则名 (`rule`) | 严重级别 (`severity`) | 触发条件 | 每战役去重键 (Dedup Key) | 安全运营含义 |
|---|---|---|---|---|
| `recon_lure_hit` | `low` | 访问任一侦察诱饵路由（`/`, `/robots.txt`, `/sitemap.xml`, `/.env`, `/.git/config`, `/openapi.json`, `/swagger.json`, `/admin`, `/login`） | `(campaign, path)` | 捕获早期自动化侦察与敏感信息收集行为 |
| `honeytoken_issued` | `low` | 引擎签发新的 HoneyToken 并在响应中返回给攻击方 | `(token_id)` | 记录诱饵凭据投放基线与来源 Worker |
| `honeytoken_redeemed` | `medium` | 请求中携带经 HMAC 验签通过的合法 Ouroboros HoneyToken | `(token_id, worker_id)` | 确认攻击方已解析并主动使用失窃凭据，零误报确认交互意图 |
| `multi_worker_correlation` | `critical` | 合法 HoneyToken 被不同于原签发者的 `worker_id` 兑现，或新 Worker 借合法令牌接入已有战役（`len(C.workers) > 0`） | `(campaign, origin_worker, redeemer_worker)` | **高置信度检出多 Agent/多节点凭据传递**（典型 ARTEX 跨 Worker 协同指纹） |
| `stateful_chain_pivot` | `high` | 成功执行推进因果深度的状态变更（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`） | `(campaign, depth)` | 攻击方正在执行多步依赖的权限提升或横向推进 |
| `deep_loop_engaged` | `critical` | 战役达到 `depth == deep_loop_depth`（默认 `4`），以及此后每次跨越完整 `max_depth` 循环滚动 | `(campaign, milestone_depth)` | 确认自主进攻 Agent 已深度陷入衔尾蛇因果循环，进入持续预算消耗态 |
| `exploit_probe_captured` | `medium` | 命中 Catch-All 兜底探测路径、触发百分号编码异常，或提交经验签失败的伪造令牌 | `(campaign, worker_id, probe_category, path)`（每战役上限 `64`） | 捕获漏洞扫描、编码绕过尝试与凭据伪造探测 |

### 5.3 观测台快照与增量信号契约（`Snapshot` / `SignalFeed`）

观测台（`internal/console`）向运维客户端暴露两个只读 JSON 端点，均需通过 `Authorization: Bearer <key>`、Same-Origin 与 `Sec-Fetch-Site` 校验，并支持条件 `ETag` 返回 `304 Not Modified`：

1. **`GET /control/snapshot` -> `engine.Snapshot`**（响应头 `ETag: W/"snap-v2-..."`）
   - 顶层字段：`at`、`started`、`product`、`domain`、`profile`、`version`、`limits`、`sinks`、`total`、`active`、`recent`、`events`、`signals`、`overwritten`。
   - 用途：首次加载与低频全量同步活跃战役列表、已归档战役、关联 Worker、令牌谱系、深度/周期计数、事件流水及下沉健康指标（`sinks` 与 `total.log_dropped`、`total.webhook_sent`、`total.webhook_errors`、`total.webhook_dropped`）。
2. **`GET /control/signals?after=<uint64>` -> `engine.SignalFeed`**（响应头 `ETag: W/"signals-v2-..."`）
   - 顶层字段：`started`（进程启动时间）、`capacity`（固定 `512`）、`latest`（最新信号序号）、`missing`（因环覆盖导致游标跳过的条数）、`reset`（若游标超过 `latest` 指示进程已重启）、`items`（`[]Signal` 增量列表）。
   - 用途：轻量化增量轮询告警流，与无关的普通访客事件解耦，未产生新信号时稳定命中 `304 Not Modified`。

### 5.4 外部日志与 Webhook 异步输出契约

| 下沉渠道 | 配置参数 | 队列容量 | 载荷格式 / HTTP 契约 | 故障与退出语义 |
|---|---|---|---|---|
| 结构化 JSONL 日志 | `-log <path>`（`-` 为 stdout） | `1024` | 文件以 `O_CREATE\|O_APPEND\|O_WRONLY`、`0600` 权限打开；每行一条 JSON：`{"record_type":"event","event":{...}}` 或 `{"record_type":"signal","signal":{...}}` | 队列满时非阻塞丢弃并计入 `total.log_dropped`；`Store.Close()` 保证全部已入队记录刷盘落盘 |
| 异步 Webhook 告警 | `-webhook <url>`（仅允许 `http://` 或 `https://`） | `256` | `POST` 单条 `engine.Signal` JSON；超时 `3s`；请求头固定包含 `Content-Type: application/json`、`User-Agent: Ouroboros-Alert/1.0`、`X-Ouroboros-Event: <rule>`、`X-Ouroboros-Severity: <severity>` | 队列满丢弃最新告警并计入 `total.webhook_dropped`；HTTP 非 2xx 或网络错误计入 `total.webhook_errors`；成功计入 `total.webhook_sent`；`Store.Close()` 最多等待 `2s` 排空 |

---

## 6. 相关文档

- 路由契约、24 字节 HoneyToken 编码布局与因果循环状态机详见 [欺骗面与因果循环设计](deception-design.md)。
- 构建方式、CLI 参数范围、Nginx/systemd/Docker 与 SIEM/SOAR 集成详见 [构建与生产部署指南](deployment.md)。
- 主动防御量化指标与 14 步多 Worker 验证剧本详见 [主动防御评估体系](evaluation.md)。
