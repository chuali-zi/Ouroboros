# Ouroboros v4.1.0 Fail-Open 影子分流边缘代理指南（`ouroboros-edge`）

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档为 **Ouroboros v4.1.0** 纯 Go **Fail-Open L1–L4 影子分流反向代理** **`ouroboros-edge`**（`internal/edge` + `cmd/ouroboros-edge`，`edge.Version = "v4.1.0"`）提供完整的架构规范、四阶段请求管线、**v4.1.0 多诱饵一致性哈希高可用池（`-decoy` 最多 16 节点 + 5s 冷却健康故障转移 + 全死才 Fail-Open）**、**L3/L4 自适应分流 Tarpit（`-tarpit-min`/`-tarpit-max` 上限 `5s` + 客户端断连即刻取消）**、`atomic.Pointer[Policy]` 零停机原子策略热重载（`SIGHUP` + 回环 `POST /edge/reload`）、零分配熔断与 SSE 实时缓存预热机制（联动本地 HTTP/AI 网关/Redis/PostgreSQL/UDP DNS/SMTP 与多节点 HMAC 联邦同步 `L2`–`L4` 裁决）、回环运维统计与 **原生 OpenMetrics `GET /edge/metrics`（15 指标族 15 序列）** 以及集群联防编排实战。

---

## 1. 架构定位与 Fail-Open L1–L4 影子分流拓扑

传统 WAF 面对自主进攻型 AI Agent 框架时往往陷入两难：直接返回 `403` 会立刻惊动对手触发策略切换或绕过，而依赖外部同步风控网关或单点蜜罐一旦故障又会引发生产业务中断或诱捕断流。**`ouroboros-edge`（`v4.1.0`）** 基于 **Go 1.22 纯标准库**（`net/http/httputil.ReverseProxy`，零第三方依赖、零 CGO、零 `os/exec`）构建生产 `origin` + **多诱饵高可用池 `decoy[0..N-1]`（`1..16` 节点）** 边缘决策代理，核心工程承诺如下：

- **四阶段确定性决策**：白名单直通 → 虚拟补丁拦截（`enforce` / `alert-only`）→ 高置信静默影子分流（本地或联邦同步 L3/L4 实时判别 / HoneyToken 跨界核验 / `defense-plan.json` 规则 → 熔断检查 → 可选 L3/L4 自适应 Tarpit → 多诱饵一致性哈希池与故障转移）→ 透明回源 `origin`。
- **多诱饵一致性哈希池与健康故障转移（v4.1.0 新增，100% 兼容单 `-decoy`）**：`-decoy` 支持逗号分隔 **`1..16`** 个诱饵节点（可直接消费 `ouroboros-bridge compile -nodes` 生成的 `federation-mesh.json` `edge_decoy_pool`）。基于**无锁 0-alloc FNV-1a 64-bit + Jump Consistent Hash**（`SelectDecoyIndex`，实测 **`18.03 ns/op, 0 B/op, 0 allocs/op`**）保证同一来源 IP 粘性落到同一诱饵节点；单节点故障时进入 5s 无锁冷却并在环序上自动故障转移重放（`<= 64 KiB` body），**仅当池内全部诱饵节点均不可用时才 Fail-Open 回源 `origin`**。
- **L3/L4 自适应分流 Tarpit（v4.1.0 新增，默认 `0` 零开销）**：通过 `-tarpit-min` / `-tarpit-max`（上限 `5s`）仅对 Stage 3 通过熔断进入影子分流的恶意流量施加确定性 0-alloc 抖动拖延（`L4` 取上半区间、其余 `L3`/Token/静态规则取下半区间），**绝不作用于 Stage 1 白名单、Stage 2 虚拟补丁、Stage 4 正常回源、`alert-only` 模式或熔断降级流量**，且客户端断连时通过 `select <-r.Context().Done()` 即刻取消释放协程。
- **零停机原子策略热重载**：`Proxy.policy` 使用 `atomic.Pointer[Policy]`，与静态 `baseAllowlist` / `overrideTokenPrefix` 解耦；`ServeHTTP` 入口单次 `Load()` 全 4 阶段无锁复用（并发重载实测 `22.58 µs/op`）；支持独立 `SIGHUP` 与回环 `POST /edge/reload` 双通道触发，`reloadMu` 防 ABA，坏策略报错时旧策略继续在线生效，不断裂 `VerdictCache`、`Breaker` 与 SSE 连接。
- **静默反指纹分流与原生 15 族 OpenMetrics**：切换至 `decoy` 时完整保留原始 `r.Host`、覆写干净的 `X-Forwarded-For` 与 `X-Real-IP`，**严禁注入任何 `X-Ouroboros-*` 响应或转发头**；回环 `-admin` 同步暴露 JSON `GET /edge/stats`、Prometheus 文本 **`GET /edge/metrics`**（**15 个指标族 15 序列**，1:1 同源、`1 alloc/op`）与热重载接口 **`POST /edge/reload`**。

```mermaid
flowchart LR
    subgraph Inbound["入站流量与运维信号"]
        USR["业务用户 / 自主进攻 Agent"]
        OPS["运维重载 (SIGHUP / POST /edge/reload)"]
    end

    subgraph Edge["ouroboros-edge v4.1.0 四阶段 Fail-Open 管线 (internal/edge)"]
        POL["atomic.Pointer Policy (热路径无锁单次 Load, reloadMu 防ABA)"]
        S1["Stage 1: Allowlist CIDR/IP 白名单检查"]
        S2["Stage 2: Virtual-Patch 规则匹配 (enforce: 403/400 | alert-only: 放行)"]
        S3["Stage 3: Shadow-Diversion (本地与联邦 L3/L4 Verdict | HoneyToken | Policy 规则)"]
        BRK["300s 滑动窗口熔断器 Breaker (max-divert-ips 50, 0 allocs/op)"]
        TP["可选 L3/L4 自适应 Tarpit (-tarpit-min/max <=5s, 断连即取消)"]
        HASH["Jump Consistent Hash 选路 (SelectDecoyIndex 18ns 0 allocs, 5s 冷却环序故障转移)"]
        S4["Stage 4: 默认透明回源转发"]
        CACHE["VerdictCache (60s / 4096) + 50ms ConsoleClient + SSE 预热"]
        ADM["Loopback Admin: /edge/stats, /edge/metrics (15族), POST /edge/reload"]
        POL -.-> S1
        POL -.-> S2
        POL -.-> S3
        S1 -->|"未命中白名单"| S2
        S2 -->|"未命中虚拟补丁"| S3
        S3 -->|"命中分流条件"| BRK
        S3 -->|"未命中或 Fail-Open"| S4
        BRK -->|"熔断开启 Fail-Open"| S4
        BRK -->|"放行分流"| TP
        TP -->|"计入 tarpit_ms"| HASH
        CACHE -.->|"热路径查询与预热"| S3
        ADM -->|"ReloadPolicyFile"| POL
    end

    subgraph Upstreams["多诱饵高可用池、真实源站与控制面"]
        ORG["真实业务源站 (-origin)"]
        DEC["Ouroboros 多诱饵池 (-decoy 1..16 节点)"]
        CON["Ouroboros 回环控制面 (-console: /verdict /verify-token /verdicts/stream)"]
    end

    USR --> S1
    OPS --> ADM
    OPS -.->|"SIGHUP 信号"| POL
    S1 -->|"白名单直通 (绝不 Tarpit)"| ORG
    HASH -->|"静默转发 (<= 64 KiB Body 重放)"| DEC
    DEC -.->|"全部诱饵节点不可用时 Fail-Open 降级"| ORG
    S4 --> ORG
    CON -->|"SSE event: verdict 实时预热 (含本地多协议与跨节点 HMAC 联邦裁决)"| CACHE
    CACHE -->|"50ms 超时 RPC"| CON
```

---

## 2. 四阶段请求处理流水线（`internal/edge/proxy.go`）

`Proxy` 实现标准 `http.Handler`，持有 `originProxy` 与多诱饵池 `decoys []*decoyNode`（每节点独立 `httputil.ReverseProxy` 与无锁冷却时间戳 `unhealthyUntil atomic.Int64`）、原子不可变策略指针 `policy atomic.Pointer[Policy]` 及原子统计计数器 `Stats`。每条入站 HTTP 请求在 `ServeHTTP` 入口**单次无锁加载** `pol := p.policy.Load()` 后，严格依次通过以下四个阶段：

### Stage 1：正向白名单直通（Allowlist Bypass）

- 按 `-trust-proxy` 开关提取可信 `clientIP`（关闭时严格取 TCP `RemoteAddr`；开启时解析转发头）。
- 同时检查启动期固定白名单 `p.baseAllowlist`（CLI `-allowlist`）与当前原子策略快照 `pol.IsAllowlisted(clientIP)`（`defense-plan.json` 可选 `allowlist` 字段，经 `ParseAllowlist` 将裸 IP 规范化为 `/32` 或 `/128` 并自动解包 IPv4-in-IPv6），确保热重载不会丢失 CLI 静态白名单。
- **命中动作**：递增 `allowlist_bypassed` 与 `origin_forwarded`，跳过全部虚拟补丁、Tarpit 与影子分流检查，直接透传至真实 `origin`。

### Stage 2：高置信虚拟补丁（Virtual-Patch）

- 遍历 `pol.VirtualPatches`（已自动剔除 `DispositionQuarantined` 隔离规则），依次匹配 `Host`、HTTP `Method`、精确/目录段前缀 `Path`，以及经 RE2 编译的 `ExploitRegex`（作用于指定 `Param` 或完整 `RequestURI`）。
- **命中动作**：递增 `virtual_patched`（绝不施加 Tarpit）：
  - **`enforce` 模式**：立即返回由 `-vp-status` 指定的 HTTP 状态码（默认 `403`，可选 `400`）及 OpSec 洁净响应体 **`{"error":"request_blocked","status":403}\n`**（绝不泄露任何 Ouroboros 品牌或规则 ID）。
  - **`alert-only` 模式**：仅记录审计计数，继续放行流转至 `origin`。

### Stage 3：静默影子分流、自适应 Tarpit 与多诱饵高可用池（Shadow-Diversion，仅 `enforce` 模式生效）

在 `alert-only` 模式下直接跳过本阶段；在 `enforce` 模式下，满足以下 **三条触发条件之一** 即判定需要影子分流：

1. **条件 (a) · 实时风险裁决（本地 + 联邦 L3 / L4）**：调用 `Console.QueryVerdict(ctx, clientIP)`（先查本地 `VerdictCache`，未命中再发起 `<= 50ms` 的 `GET /control/verdict?ip=...` RPC，自动合并本地与跨节点联邦裁决）。若返回 `Found == true` 且 `RecommendedTier` 为 **`"L3"`** 或 **`"L4"`**，则选中分流（`L4` 置位 `isL4 = true` 供 Tarpit 提档）。若 RPC 发生超时、连接失败或非 `200` 状态码，递增 `fail_open_fallbacks` 并按 Fail-Open 语义继续评估后续条件/回源。
2. **条件 (b) · 跨界 HoneyToken 零误报核验**：扫描请求 `Authorization`、`X-API-Key`、`X-Auth-Token`、`Cookie` 与 URL 查询参数，依据 `p.effectiveTokenPrefix(pol)`（CLI `-token-prefix` 优先，回退至当前策略 `pol.TokenPrefix`）调用 `scene.ExtractRawToken`（若均未配置，自动回退匹配 `[a-z0-9]{2,8}_[A-Za-z0-9_-]{32}` 形态或解包 JWT `jti`）提取候选令牌，并通过 `Console.VerifyToken(ctx, rawToken)`（`POST /control/verify-token`，`<= 50ms` 超时 Fail-Open）校验（全面覆盖含 `ChannelRedis=16`、`ChannelPostgres=17`、`ChannelDNS=18`、`ChannelObjectStore=19`、`ChannelGitCommit=20`、`ChannelAIGateway=21` 与 **`ChannelSMTP=22`** 在内的全部 **22 通道**令牌）。一旦返回 **`Valid == true`**，立即选中分流。
3. **条件 (c) · 编译期策略规则匹配（`pol.ShadowDiverts`）**：命中 `defense-plan.json` 导出的精确蜜罐路径（`ExactHoneypot`）或漏洞探测正则（`ExploitRegex`），选中分流。

**熔断门禁 → L3/L4 自适应 Tarpit → 多诱饵一致性哈希池与健康故障转移：**
- **熔断检查**：选中分流后，调用 **`breaker.AllowDivert(clientIP)`** 检查 300 秒滑动窗口熔断器：若熔断器已触发（`OPEN`），递增 `fail_open_fallbacks` 并立刻 Fail-Open 放行至 `origin`（绝不 Tarpit）。
- **自适应 L3/L4 Tarpit（见 §3.4）**：熔断放行后递增 `shadow_diverted`，若配置了 `-tarpit-min`/`-tarpit-max` 则执行上下文可取消延迟；若等待期间客户端断连（`r.Context().Done()`），立即退出不再转发上游。
- **多诱饵池选路与环序故障转移（见 §3.3）**：
  - 对小体积请求体（**`<= 64 KiB`**）进行内存缓冲（`fb.replayable = true`），确保在节点故障转移或最终 Fail-Open 回退时完整重放请求体；
  - 通过 `SelectDecoyIndex(clientIP)` 定位主诱饵节点（自动跳过处于 5s 冷却期的不健康节点；若全部节点均在冷却期仍从 `primaryIdx` 探测恢复）；
  - 保留原始 `r.Host`，将 `X-Forwarded-For` 与 `X-Real-IP` 覆写为可信 `clientIP`（配合 Ouroboros 侧 `-trust-proxy` 精准还原攻击源 IP），**严禁附加任何 `X-Ouroboros-*` 请求头**；
  - 若目标诱饵返回传输错误，将其置入 5s 无锁冷却并递增 `decoy_errors`；只要 `fb.replayable` 且池内尚有未尝试节点，按环序故障转移至下一节点（递增 **`decoy_failovers`** 并重放请求体）；**仅当池内全部诱饵节点均不可用（或大请求体不可重放）时，才触发 Fail-Open 回源 `origin`**（递增 `fail_open_fallbacks` 与 `origin_forwarded`）。单节点池 `decoy_failovers` 恒为 `0`，与 `v4.0.0` 行为 100% 等价。

### Stage 4：默认透明回源（Default Origin Pass-Through）

未命中拦截或分流的全部正常业务请求，递增 `origin_forwarded` 并通过 `originProxy` 透明转发至真实业务源站 `origin`（零 Tarpit 延迟）。

---

## 3. 策略加载、原子热重载、多诱饵池、自适应 Tarpit、熔断与 SSE 预热

### 3.1 策略加载与安全校验（`internal/edge/policy.go`）

- **容量与模式常量**：`Version = "v4.1.0"`、`MaxPolicyBytes = 8 << 20`（`8 MiB`）、`MaxExploitPatternBytes = 512`、**`MaxDecoyPoolSize = 16`**、**`MaxTarpitDuration = 5 * time.Second`**、`ModeEnforce = "enforce"`、`ModeAlertOnly = "alert-only"`。
- **策略信封与强校验**：`LoadPolicyBytes` 强制检查字节数 `<= 8 MiB`、有效 UTF-8、非空 `schema_version`、剔除 `DispositionQuarantined` 规则并预编译线性时间 RE2 `ExploitRegex`；`LoadPolicyFile` 同时接受文件或 `ouroboros-bridge compile -out` 目录并通过 `Lstat` + `SameFile` **严格拒绝符号链接**，若未显式声明 `token_prefix` 则自动从同目录 `scenario.json`（`<= 32 KiB`）提取。

### 3.2 零停机原子策略热重载（`internal/edge/proxy.go` & `cmd/ouroboros-edge/main.go`）

- **导出 API**：`ProxyConfig.PolicyPath`、`ErrNoPolicyPath`、`(*Proxy).Policy() *Policy`（无锁 `Load()`）、`(*Proxy).PolicyPath() string`、`(*Proxy).ReloadPolicy(pol *Policy)` 与 `(*Proxy).ReloadPolicyFile(path string) error`。
- **并发安全与坏策略保活**：`ReloadPolicyFile` 经 `reloadMu sync.Mutex` 串行化磁盘读取与校验杜绝 ABA；坏策略报错时递增 `policy_reload_errors` 且**原策略指针保持在线零中断**；校验通过则原子 `p.policy.Store(pol)`，递增 `policy_reloads` 并刷新 `last_reload_unix`，**不重置 `VerdictCache`、`Breaker` 窗口、多诱饵池健康状态及 SSE 连接**。
- **双通道触发**：独立 `SIGHUP`（`deploy/systemd/ouroboros-edge.service` 配 `ExecReload=/bin/kill -HUP $MAINPID`）与回环 `POST /edge/reload`（详见 §4.2）。

### 3.3 多诱饵一致性哈希池与健康故障转移（v4.1.0 新增）

- **URL 解析与上限约束（`ParseDecoyURLs(raw string) ([]*url.URL, error)`）**：按逗号拆分 `-decoy`、裁剪空白、校验 `http`/`https` 协议及非空主机/端口、按规范 URL 去重保序、上限严格限定 **`1..16`（`MaxDecoyPoolSize`）**；`ProxyConfig.DecoyURLs` 非空时优先校验使用，为空时自动解析 `ProxyConfig.DecoyURL`（100% 兼容单 URL 配置）。
- **无锁零分配一致性哈希（`(*Proxy).SelectDecoyIndex(clientIP string) int`）**：采用内联 FNV-1a 64-bit 哈希 + Jump Consistent Hash 将来源 IP 确定性映射到 `[0, poolSize-1]`，保证同一攻击战役持续路由至同一主诱饵节点维持状态连续性，实测 **`18.03 ns/op`、`0 B/op`、`0 allocs/op`**。
- **无锁 5s 冷却与探测恢复**：每个 `decoyNode` 维护独立 `unhealthyUntil atomic.Int64`：
  - 连接/传输错误触发 `markUnhealthy(nowNano, 5s)`；
  - 任意正常响应在 `ModifyResponse` 中调用 `markHealthy()` 即刻清零冷却；
  - `selectInitialDecoy` 优先从 `primaryIdx` 按环序挑选健康节点，若全部节点处于冷却期则从 `primaryIdx` 主动探测恢复；
  - 故障转移期间在 `decoyFallback.triedMask`（位图）标记已尝试节点，环序尝试所有剩余节点并递增 `decoy_failovers`，**仅当全部诱饵节点耗尽时才 Fail-Open 回源 `origin`**。

### 3.4 L3/L4 自适应分流 Tarpit（v4.1.0 新增）

- **配置与归一化**：`ProxyConfig.{TarpitMin, TarpitMax}` 与 CLI `-tarpit-min` / `-tarpit-max` 默认为 `0`（完全零开销）；强校验 `0 <= TarpitMin <= TarpitMax <= 5s`（`MaxTarpitDuration`）；仅设置 `-tarpit-min > 0` 而未设置 `-tarpit-max` 时自动归一化为 `TarpitMax = TarpitMin`。
- **绝对安全红线**：`applyTarpit` 仅在 Stage 3 通过 `p.breaker.AllowDivert(clientIP)` 之后执行，**绝不作用于**：
  1. Stage 1 Allowlist 白名单流量；
  2. Stage 2 Virtual-Patch 拦截或观测流量；
  3. Stage 4 正常业务回源流量；
  4. `-mode alert-only` 灰度模式全量流量；
  5. Breaker 开启时的 Fail-Open 回源降级流量。
- **按置信分层确定性抖动（`computeTarpitDelay`）**：记 `span = TarpitMax - TarpitMin`、`half = span / 2`，使用无锁 0-alloc `fnv1a64Pair(clientIP, reqPath)` 计算确定性延迟：
  - **Console `L4` 高危裁决（`isL4 == true`）**：落于上半区间 `[TarpitMin + half, TarpitMax]`，最大化拖延高置信攻击者；
  - **其余 `L3` / 验签 HoneyToken / 静态 `ShadowDiverts` 规则**：落于下半区间 `[TarpitMin, TarpitMin + half]`，施加轻度拖延。
- **客户端断连即刻取消与指标记账**：使用 `time.NewTimer(delay)` + `select { case <-timer.C: ... case <-ctx.Done(): ... }`；客户端提前断连立即停止计时器释放 goroutine 且**不再向诱饵转发请求**；正常结束或中止均累加实际经过毫秒至 `tarpitTotalMS`（正常完成且 `delay > 0`、耗时 `< 1ms` 时记 `1`）。

### 3.5 300 秒滑动窗口熔断器（`internal/edge/breaker.go`）与 SSE 实时预热（`internal/edge/client.go`）

- **零分配熔断器（`Breaker`）**：窗口 `300s`、默认最大唯一分流 IP 数 `-max-divert-ips 50`（实测 **`447.7 ns/op, 0 B/op, 0 allocs/op`**）；触发熔断后全量降级 Fail-Open 直通 `origin`。
- **`VerdictCache` + `50ms` Fail-Open + SSE 实时预热**：默认 `60s` TTL / `4096` 槽；`-console` 非空时后台订阅 Ouroboros 回环控制面 `GET /control/verdicts/stream`（携带 `0600` `-key-file` Bearer 头），毫秒级同步本地多协议与跨节点 HMAC 联邦裁决；任何 RPC 超时或异常立即返回 `ok = false` 走 Fail-Open。

---

## 4. 回环运维面：`GET /edge/stats`、`GET /edge/metrics`（15 族）与 `POST /edge/reload`

当启动 `ouroboros-edge serve` 并配置 `-admin <loopback-addr>`（如 `-admin 127.0.0.1:8001`）时，`NewAdminHandler(p *Proxy)` 经 `internal/server.Local` 强制仅绑定本机回环地址并开启 `StrictAuthority: true`（`Host` 不匹配返回 `421`），暴露 3 个严格边界的回环管理端点：

- **统一 HTTP 安全边界**：`/edge/stats` 与 `/edge/metrics` 仅允许 `GET`（否则 `405` + `Allow: GET`）；`/edge/reload` 仅允许 `POST`（否则 `405` + `Allow: POST`）；三个端点均严禁任何查询参数、`RawPath`、绝对 URI 或请求体/`Transfer-Encoding`（返回 `400 Bad Request`），未知路径返回 `404`；响应头固定附加 `Cache-Control: private, no-store`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。
- **单次快照 1:1 字段同源**：`/edge/stats` 与 `/edge/metrics` 均基于同一次 `st := p.Stats()` 原子快照渲染，零第三方指标库依赖。`/edge/metrics` 返回 `Content-Type: text/plain; version=0.0.4; charset=utf-8`，按冻结顺序输出全部 **15 个低基数指标族 / 15 条固定时间序列**（预分配 `3584 B`，`RenderMetrics` 实测 `2.14 µs/op, 4,096 B/op, 1 alloc/op`；仅 `ouroboros_edge_info` 携带 `version="v4.1.0"` 与 `mode` 标签）。

### 4.1 `GET /edge/stats` 响应示例与 `/edge/metrics` 15 族 1:1 指标对照

```json
{
  "mode": "enforce",
  "total_requests": 14820,
  "origin_forwarded": 14612,
  "shadow_diverted": 184,
  "virtual_patched": 24,
  "allowlist_bypassed": 310,
  "fail_open_fallbacks": 0,
  "decoy_errors": 2,
  "breaker_open": false,
  "diverted_unique_ips": 7,
  "sse_connected": true,
  "policy_reloads": 3,
  "policy_reload_errors": 0,
  "last_reload_unix": 1767090000,
  "decoy_pool_size": 3,
  "decoy_failovers": 2,
  "tarpit_total_ms": 48200
}
```

| `/edge/stats` JSON 字段 | `/edge/metrics` 指标名（15 族冻结顺序） | 类型 | 运维监控含义 |
| :--- | :--- | :---: | :--- |
| `mode` (+ `edge.Version`) | `#1 ouroboros_edge_info{version="v4.1.0",mode="..."}` | `gauge` | 边缘代理版本与当前模式（`"enforce"` \| `"alert-only"`，恒为 `1`） |
| `total_requests` | `#2 ouroboros_edge_requests_total` | `counter` | 代理累计处理的入站 HTTP 请求总数 |
| `origin_forwarded` | `#3 ouroboros_edge_origin_forwarded_total` | `counter` | 转发至真实业务源站 `origin` 的总请求数（含白名单、默认放行与 Fail-Open 降级） |
| `shadow_diverted` | `#4 ouroboros_edge_shadow_diverted_total` | `counter` | 成功进入诱捕面静默影子分流的请求数 |
| `virtual_patched` | `#5 ouroboros_edge_virtual_patched_total` | `counter` | 命中虚拟补丁规则的请求数（`enforce` 下已拦截，`alert-only` 下仅审计放行） |
| `allowlist_bypassed` | `#6 ouroboros_edge_allowlist_bypassed_total` | `counter` | 命中 Stage 1 正向白名单直接透传的请求数 |
| `fail_open_fallbacks` | `#7 ouroboros_edge_fail_open_fallbacks_total` | `counter` | 触发 Fail-Open 降级回源的总次数（Console 超时、熔断开启或全池诱饵不可用） |
| `decoy_errors` | `#8 ouroboros_edge_decoy_errors_total` | `counter` | 转发至诱饵节点时触发 `ErrorHandler` 传输错误的次数 |
| `breaker_open` | `#9 ouroboros_edge_breaker_open` | `gauge` | 300 秒滑动窗口熔断器当前是否处于打开降级状态（`1`=开启，`0`=关闭） |
| `diverted_unique_ips` | `#10 ouroboros_edge_diverted_unique_ips` | `gauge` | 当前 300 秒窗口内已被影子分流的唯一来源 IP 数 |
| `sse_connected` | `#11 ouroboros_edge_sse_connected` | `gauge` | 与 Ouroboros 控制面 `GET /control/verdicts/stream` 的 SSE 实时预热连接是否在线（`1`/`0`） |
| `policy_reloads` | `#12 ouroboros_edge_policy_reloads_total` | `counter` | 成功执行的零停机原子策略热重载总次数 |
| `policy_reload_errors` | `#13 ouroboros_edge_policy_reload_errors_total` | `counter` | 失败的策略热重载尝试总次数（旧策略仍在线，联动 `OuroborosEdgePolicyReloadFailed` 告警） |
| **`decoy_failovers`** *(v4.1.0)* | **`#14 ouroboros_edge_decoy_failovers_total`** | `counter` | 多诱饵池主节点出错后向次级诱饵节点故障转移重试的总次数（联动 `OuroborosEdgeDecoyFailoverSpike` 告警） |
| **`tarpit_total_ms`** *(v4.1.0)* | **`#15 ouroboros_edge_tarpit_ms_total`** | `counter` | 施加在影子分流恶意流量上的 L3/L4 自适应 Tarpit 累计延迟毫秒数 |

*(注：`last_reload_unix` 与 `decoy_pool_size` 仅在 JSON `/edge/stats` 中输出，不作为额外 Prometheus 指标暴露。)*

### 4.2 `POST /edge/reload` 零停机热重载契约

- **`200 OK`**：返回 `ReloadResponse` JSON（`{"reloaded":true,"policy_reloads":N,"virtual_patches":V,"shadow_diverts":S,"token_prefix":"...","last_reload_unix":T}`）；
- **`400 Bad Request`**：携带 query/body/`RawPath`/`IsAbs`，或新策略文件校验失败（旧策略继续在线，递增 `policy_reload_errors`）；
- **`405 Method Not Allowed`**：非 `POST` 请求（响应头 `Allow: POST`）；
- **`409 Conflict`**：启动时未指定 `-plan`（`ErrNoPolicyPath`）；
- **`421 Misdirected Request`**：`StrictAuthority: true` 拦截错误 `Host` 头。

### 4.3 Prometheus 回环抓取配置（兼容 `StrictAuthority`）

由于 `-admin 127.0.0.1:8001` 强制 `StrictAuthority: true`，Prometheus 必须与 `ouroboros-edge` 处于同一回环网络命名空间并使用 `127.0.0.1:8001` 作为抓取目标（完整配置与 **20 条**告警规则详见 `deploy/prometheus/{prometheus,alerts}.yml` 与 [可观测性与生产部署手册](observability-and-deploy.md)）：

```yaml
scrape_configs:
  - job_name: ouroboros_edge
    metrics_path: /edge/metrics
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:8001"]
```

---

## 5. `ouroboros-edge` 完整 CLI 参考与退出码契约

`cmd/ouroboros-edge`（`v4.1.0`）复用了 `internal/server.{Listen,Local,Run}` 网络边界与优雅停机框架，提供 3 个标准库子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v4.1.0`）、Go 版本与目标平台 | `ouroboros-edge version` |
| `check` | 静态校验 `defense-plan.json`（含 RE2 正则预编译）与白名单 CIDR 合法性 | `ouroboros-edge check -plan <defense-plan.json\|dir> [-allowlist <cidrs>]` |
| `serve` | 启动 Fail-Open 边缘代理（支持多诱饵高可用池、L3/L4 自适应 Tarpit、`SIGHUP` 热重载、回环 `-admin` 15 族指标与 SSE 预热） | `ouroboros-edge serve -origin <url> -decoy <url[,url...]> [options]` |

### 5.1 `serve` 全量参数表

| 参数 | 类型 | 默认值 | 有效范围 / 安全约束 | 说明 |
| :--- | :--- | :---: | :--- | :--- |
| `-listen` | `string` | `"127.0.0.1:8000"` | 合法数字 `IP:port` 或 `:port` | 边缘代理对外监听地址（经 `server.Listen` 绑定） |
| `-origin` | `string` | **必填** | 合法 `http://` 或 `https://` URL | 真实业务源站上游地址 |
| `-decoy` | `string` | **必填** | 逗号分隔 **`1..16`** 个合法 `http://` 或 `https://` URL | Ouroboros 诱饵池地址列表（单 URL 完全兼容 v4.0；多 URL 启用无锁 Jump Consistent Hash 与 5s 冷却环序故障转移） |
| `-plan` | `string` | `""` | 普通文件或目录（`<= 8 MiB`，拒绝符号链接） | `defense-plan.json` 路径或 `ouroboros-bridge compile -out` 目录；非空时自动启用 `SIGHUP` 与 `POST /edge/reload` 零停机热重载 |
| `-console` | `string` | `""` | 空串或回环 `http://127.0.0.1:<port>` | Ouroboros 回环控制面地址；非空时启用 `/control/verdict`、`/control/verify-token` 与 SSE `/control/verdicts/stream` 实时预热 |
| `-key-file` | `string` | `""` | `0600` 属主独占普通文件（拒绝符号链接） | 与 Ouroboros 共用的 Bearer 密钥文件；**当 `-console != ""` 时必填，且不可在未配置 `-console` 时单独指定** |
| `-token-prefix` | `string` | `""` | 可选（`2..8` 位小写字母或数字），或自动从策略读取 | 显式覆盖用于提取候选 HoneyToken 的基准前缀（热重载期间优先保留） |
| `-allowlist` | `string` | `"127.0.0.1/32"` | 逗号分隔的 IP 或 CIDR 列表（留空则关闭白名单） | 启动期静态正向白名单（热重载期间与策略白名单取并集） |
| `-mode` | `string` | `"enforce"` | `"enforce"` \| `"alert-only"` | `enforce` 执行虚拟补丁拦截与影子分流；`alert-only` 灰度观测全量透传 `origin` |
| `-vp-status` | `int` | `403` | `403` \| `400` | `enforce` 模式下虚拟补丁拦截返回的 HTTP 状态码 |
| `-max-divert-ips` | `int` | `50` | `1..10000` | 300 秒滑动窗口内允许静默分流的最大唯一 IP 数，超限自动熔断 Fail-Open |
| `-verdict-timeout` | `time.Duration` | `50ms` | `1ms..5s` | 单次调用 Console `/control/verdict` 与 `/control/verify-token` 的 Fail-Open 硬超时 |
| **`-tarpit-min`** *(v4.1.0)* | `time.Duration` | `0`（关闭） | `0..5s`（`<= -tarpit-max`） | 仅作用于 Stage 3 影子分流流量的自适应 Tarpit 最小延迟（为 `0` 时关闭） |
| **`-tarpit-max`** *(v4.1.0)* | `time.Duration` | `0`（关闭） | `0..5s`（`>= -tarpit-min`） | 仅作用于 Stage 3 影子分流流量的自适应 Tarpit 最大延迟（`L4` 落上半区间，其余落下半区间，断连即刻取消） |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任前置 LB/CDN 注入的 `X-Forwarded-For` / `X-Real-IP` |
| `-admin` | `string` | `"off"` | `"off"` 或数字回环地址（经 `server.Local` + `StrictAuthority` 强制校验） | 是否开启本机回环运维面 `GET /edge/stats`、`GET /edge/metrics`（15 族）与 `POST /edge/reload`（如 `127.0.0.1:8001`） |

### 5.2 退出码契约

| 退出码 | 含义 |
| :---: | :--- |
| **`0`** | 校验通过或收到 `SIGINT` / `SIGTERM` 完成优雅退出 |
| **`1`** | 运行期启动失败、`-plan` / `-key-file` 校验失败或监听器异常 |
| **`2`** | CLI 用法错误（未知子命令、缺失必填参数、`-decoy` 超 16 节点或 `-tarpit-min`/`-tarpit-max` 越界） |

---

## 6. 多诱饵高可用池、Tarpit 与零停机热重载实战（`bridge -nodes` → `ouroboros` → `ouroboros-edge`）

以下演练如何联合 `ouroboros-bridge compile -nodes` 生成的多节点联邦拓扑 `federation-mesh.json`，在 DMZ 集群中启动多诱饵高可用池 + L3/L4 自适应 Tarpit 与零停机热重载闭环：

### 步骤 1：编译防线策略与多节点联邦拓扑并执行 8 项 `preflight`

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-edge   ./cmd/ouroboros-edge

umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > ./console.key && chmod 0600 ./console.key
umask 077 && openssl rand -hex 32 > ./fed.key && chmod 0600 ./fed.key

./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/defense

# 执行全部 8 项离线 Preflight 联检（含第 8 项 federation_mesh_optional）
./ouroboros-bridge preflight -dir ./out/defense -governance ./assessments/team-run-1.governance.json
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32,10.0.0.0/8"
```

### 步骤 2：启动多诱饵高可用池与 L3/L4 自适应 Tarpit

```bash
# 直接提取 federation-mesh.json 中的 edge_decoy_pool（如 http://127.0.0.1:8080,http://127.0.0.1:8081,http://127.0.0.1:8082）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)

./ouroboros-edge serve \
  -listen 0.0.0.0:8000 \
  -origin http://127.0.0.1:9000 \
  -decoy "${DECOY_POOL}" \
  -plan ./out/defense \
  -console http://127.0.0.1:8081 \
  -key-file ./console.key \
  -allowlist "127.0.0.1/32,10.0.0.0/8" \
  -mode enforce \
  -vp-status 403 \
  -max-divert-ips 50 \
  -verdict-timeout 50ms \
  -tarpit-min 200ms \
  -tarpit-max 1200ms \
  -admin 127.0.0.1:8001

# 当 ./out/defense/defense-plan.json 更新后，零停机原子重载（二选一）：
curl -sS -X POST http://127.0.0.1:8001/edge/reload | jq .
kill -HUP "$(pgrep -f 'ouroboros-edge serve')"
```

### 步骤 3：巡检 15 族指标、7 项微基准与模糊测试回归

```bash
# 巡检边缘代理 JSON 状态（含 decoy_pool_size / decoy_failovers / tarpit_total_ms）与 15 族 Prometheus 指标
curl -sS http://127.0.0.1:8001/edge/stats | jq .
curl -sS http://127.0.0.1:8001/edge/metrics

# 独立验证竞态测试、7 项微基准（含 BenchmarkEdgeSelectDecoy 18.03 ns/op 0 allocs）与策略加载模糊测试
go test -race -count=1 ./internal/edge/... ./cmd/ouroboros-edge/...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/edge
go test -fuzz=FuzzEdgePolicyLoad -fuzztime=5s ./internal/edge
```

---

## 7. 相关文档

- 多节点 HMAC 联邦裁决网（跨节点 SSE 联动）、认知摩擦与 **10 项 ATT&CK 离线取证**详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 零停机原子策略热重载深潜、UDP DNS 外带金丝雀与 Git/S3 循环迷宫详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3、PostgreSQL v3.0 与 **RFC 5321/4954 ESMTP/SMTP 诱捕**详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- Prometheus 采集配置、**20 条内置告警规则**（含 `OuroborosEdgeDecoyFailoverSpike`）、Console UI v4.1 与 `deploy/` 编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部 **7 项 Edge 微基准**（含 `BenchmarkEdgeSelectDecoy` `18.03 ns/op, 0 allocs` 与零分配熔断器实测）与 Fail-Open `<50ms` 延迟预算对照详见 [量化性能基准报告](benchmarks.md)。
- 5 格式离线场景编译器与 `diff` 子命令详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 预渗透策略编译器、`-nodes` 联邦拓扑与 **8 项 `preflight` 闸门**详见 [Bridge 与 Sim 指南](bridge.md)。
- 回环控制面与 **23/23 有测 Go 包**边界详见 [系统架构与包契约](architecture.md)。
- Fail-Open 安全不变量、`-key-file` `0600` 强检与 `8 MiB` 策略上限详见 [安全边界与合规](../SECURITY.md)。
- 生产全栈部署与 `systemd`（含 `ExecReload`）配置详见 [构建与生产部署指南](deployment.md)。
