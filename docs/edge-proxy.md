# Ouroboros v3.2.0 Fail-Open 影子分流边缘代理指南（`ouroboros-edge`）

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档为 **Ouroboros v3.2.0** 纯 Go **Fail-Open L1–L4 影子分流反向代理** **`ouroboros-edge`**（`internal/edge` + `cmd/ouroboros-edge`，`edge.Version = "v3.2.0"`）提供完整的架构规范、四阶段请求管线、零分配熔断与 SSE 实时缓存预热机制（联动 HTTP 与 Redis/PostgreSQL 跨协议 `L4` 裁决）、回环运维统计与 **原生 OpenMetrics `GET /edge/metrics`（11 指标族）** 以及三二进制联防编排实战。

---

## 1. 架构定位与 Fail-Open L1–L4 影子分流拓扑

传统 WAF 面对自主进攻型 AI Agent 框架时往往陷入两难：直接返回 `403` 会立刻惊动对手触发策略切换或绕过，而依赖外部同步风控网关一旦故障又会引发生产业务中断。**`ouroboros-edge`（`v3.2.0`）** 基于 **Go 1.22 纯标准库**（`net/http/httputil.ReverseProxy`，零第三方依赖、零 CGO、零 `os/exec`）构建双上游（真实业务 `origin` + 诱捕面 `decoy`）边缘决策代理，核心工程承诺如下：

- **四阶段确定性决策**：白名单直通 → 虚拟补丁拦截（`enforce` / `alert-only`）→ 高置信静默影子分流（L3/L4 实时判别 / HoneyToken 跨界核验 / `defense-plan.json` 规则）→ 透明回源 `origin`。
- **静默反指纹分流**：切换至 `decoy` 时完整保留原始 `r.Host`、写入干净的 `X-Forwarded-For` 与 `X-Real-IP`，**严禁注入任何 `X-Ouroboros-*` 响应或转发头**。
- **多层 Fail-Open 业务韧性**：Console 核验超时（默认 `50ms`）、Console 离线、300 秒滑动窗口零分配熔断器触发（默认 `50` 唯一 IP，实测 `508.4 ns/op, 0 B/op, 0 allocs/op`）或 Decoy 上游宕机时，**100% 自动无损降级回源至真实 `origin`**，绝不阻断正常生产流量。
- **亚毫秒热路径 + SSE 实时预热 + 原生 OpenMetrics**：内置 `VerdictCache`（默认 `60s` / `4096` 槽）并后台常驻订阅 Ouroboros 回环控制面 **`GET /control/verdicts/stream`**（当攻击方在 Redis/PostgreSQL 数据面触发跨协议 `multi_worker_correlation` 晋升 `L4` 时，边缘缓存毫秒级同步生效）；回环 `-admin` 同步暴露 JSON `GET /edge/stats` 与 Prometheus 文本 **`GET /edge/metrics`**（11 个指标族，与 `/edge/stats` 1:1 字段同源）。

```mermaid
flowchart LR
    subgraph Inbound["入站流量"]
        USR["业务用户 / 自主进攻 Agent"]
    end

    subgraph Edge["ouroboros-edge v3.2.0 四阶段 Fail-Open 管线 (internal/edge)"]
        S1["Stage 1: Allowlist CIDR/IP 白名单检查"]
        S2["Stage 2: Virtual-Patch 规则匹配 (enforce: 403/400 | alert-only: 放行)"]
        S3["Stage 3: Shadow-Diversion (L3/L4 Verdict | HoneyToken | Policy 规则)"]
        BRK["300s 滑动窗口熔断器 Breaker (max-divert-ips 50, 0 allocs/op)"]
        S4["Stage 4: 默认透明回源转发"]
        CACHE["VerdictCache (60s / 4096) + 50ms ConsoleClient + SSE 预热"]
        ADM["Loopback Admin: GET /edge/stats & GET /edge/metrics (11指标族)"]
        S1 -->|"未命中白名单"| S2
        S2 -->|"未命中虚拟补丁"| S3
        S3 -->|"命中分流条件"| BRK
        S3 -->|"未命中或 Fail-Open"| S4
        BRK -->|"熔断开启 Fail-Open"| S4
        CACHE -.->|"热路径查询与预热"| S3
    end

    subgraph Upstreams["双上游与控制面"]
        ORG["真实业务源站 (-origin)"]
        DEC["Ouroboros 诱捕面 (-decoy)"]
        CON["Ouroboros 回环控制面 (-console: /verdict /verify-token /verdicts/stream)"]
    end

    USR --> S1
    S1 -->|"白名单直通"| ORG
    BRK -->|"静默转发 (<= 64 KiB Body 缓冲)"| DEC
    DEC -.->|"ErrorHandler Fail-Open 降级"| ORG
    S4 --> ORG
    CON -->|"SSE event: verdict 实时预热 (含 Redis/PG 跨协议 L4)"| CACHE
    CACHE -->|"50ms 超时 RPC"| CON
```

---

## 2. 四阶段请求处理流水线（`internal/edge/proxy.go`）

`Proxy` 实现标准 `http.Handler`，持有 `origin` 与 `decoy` 两个 `httputil.ReverseProxy` 实例及原子统计计数器 `Stats`。每条入站 HTTP 请求严格依次通过以下四个阶段：

### Stage 1：正向白名单直通（Allowlist Bypass）

- 按 `-trust-proxy` 开关提取可信 `clientIP`（关闭时严格取 TCP `RemoteAddr`；开启时解析转发头）。
- 调用 `Policy.IsAllowlisted(clientIP)` 检查合并后的静态白名单（`-allowlist` CLI 参数与 `defense-plan.json` 可选 `allowlist` 字段，内部通过 `ParseAllowlist` 将裸 IP 规范化为 `/32` 或 `/128`，并自动解包 IPv4-in-IPv6 地址）。
- **命中动作**：递增 `allowlist_bypassed` 与 `origin_forwarded`，跳过全部虚拟补丁与影子分流检查，直接透传至真实 `origin`。

### Stage 2：高置信虚拟补丁（Virtual-Patch）

- 遍历 `Policy.VirtualPatches`（已自动剔除 `DispositionQuarantined` 隔离规则），依次匹配 `Host`、HTTP `Method`、精确/目录段前缀 `Path`，以及经 RE2 编译的 `ExploitRegex`（作用于指定 `Param` 或完整 `RequestURI`）。
- **命中动作**：递增 `virtual_patched`：
  - **`enforce` 模式**：立即返回由 `-vp-status` 指定的 HTTP 状态码（默认 `403`，可选 `400`）及 OpSec 洁净响应体 **`{"error":"request_blocked","status":403}\n`**（绝不泄露任何 Ouroboros 品牌或规则 ID）。
  - **`alert-only` 模式**：仅记录审计计数，继续放行流转至 `origin`。

### Stage 3：静默影子分流（Shadow-Diversion，仅 `enforce` 模式生效）

在 `alert-only` 模式下直接跳过本阶段；在 `enforce` 模式下，满足以下 **三条触发条件之一** 即判定需要影子分流：

1. **条件 (a) · 实时风险裁决（L3 / L4）**：调用 `Console.QueryVerdict(ctx, clientIP)`（先查本地 `VerdictCache`，未命中再发起 `<= 50ms` 的 `GET /control/verdict?ip=...` RPC）。若返回 `Found == true` 且 `RecommendedTier` 为 **`"L3"`** 或 **`"L4"`**，则选中分流。若 RPC 发生超时、连接失败或非 `200` 状态码，递增 `fail_open_fallbacks` 并按 Fail-Open 语义继续评估后续条件/回源。
2. **条件 (b) · 跨界 HoneyToken 零误报核验**：扫描请求 `Authorization`、`X-API-Key`、`X-Auth-Token`、`Cookie` 与 URL 查询参数，依据配置的 `TokenPrefix` 调用 `scene.ExtractRawToken`（若未配置前缀，自动回退匹配 `[a-z0-9]{2,8}_[A-Za-z0-9_-]{32}` 形态或解包 JWT `jti`）提取候选令牌，并通过 `Console.VerifyToken(ctx, rawToken)`（`POST /control/verify-token`，`<= 50ms` 超时 Fail-Open）校验（全面覆盖含 `ChannelRedis=16`、`ChannelPostgres=17` 在内的 17 通道令牌）。一旦返回 **`Valid == true`**，立即选中分流。
3. **条件 (c) · 编译期策略规则匹配（`Policy.ShadowDiverts`）**：命中 `defense-plan.json` 导出的精确蜜罐路径（`ExactHoneypot`）或漏洞探测正则（`ExploitRegex`），选中分流。

**熔断门禁与零指纹转发执行：**
- 选中分流后，调用 **`breaker.AllowDivert(clientIP)`** 检查 300 秒滑动窗口熔断器：若熔断器已触发（`OPEN`），递增 `fail_open_fallbacks` 并立刻 Fail-Open 放行至 `origin`。
- 熔断器放行后，递增 `shadow_diverted`：
  - 对小体积请求体（**`<= 64 KiB`**）进行内存缓冲，确保一旦 `decoy` 连接失败可在 Fail-Open 回退时完整重放请求体至 `origin`；
  - 保留原始 `r.Host`，将 `X-Forwarded-For` 与 `X-Real-IP` 覆写为可信 `clientIP`（配合 Ouroboros 侧 `-trust-proxy` 精准还原攻击源 IP），**严禁附加任何 `X-Ouroboros-*` 请求头**；
  - 转发至 `decoyProxy`；若 `decoy` 不可达或发生传输错误，`decoyProxy.ErrorHandler` 自动递增 `decoy_errors`、`fail_open_fallbacks`、`origin_forwarded` 并透明降级重放至 `originProxy`。

### Stage 4：默认透明回源（Default Origin Pass-Through）

未命中拦截或分流的全部正常业务请求，递增 `origin_forwarded` 并通过 `originProxy` 透明转发至真实业务源站 `origin`。

---

## 3. 策略加载、熔断保护与实时 SSE 缓存预热

### 3.1 策略加载与安全校验（`internal/edge/policy.go`）

- **容量与模式常量**：`MaxPolicyBytes = 8 << 20`（`8 MiB`）、`ModeEnforce = "enforce"`、`ModeAlertOnly = "alert-only"`。
- **策略信封格式**：通过 `planEnvelope` 直接兼容 `ouroboros-bridge compile` 输出的 `bridge.DefensePlan`（`defense-plan.json`），并支持可选扩展顶层字段 `token_prefix` 与 `allowlist`。
- **强安全校验**：
  - `LoadPolicyBytes` 强制检查字节数 `<= 8 MiB`、有效 UTF-8 与非空 `schema_version`；自动忽略 `Disposition == bridge.DispositionQuarantined` 的隔离规则；使用 Go 标准库线性时间 **RE2** `regexp.Compile` 编译所有 `ExploitPattern`（单条上限 `512` 字节，正则语法非法时启动即 Fail-Fast，彻底免疫 ReDoS）。
  - `LoadPolicyFile` 同时接受单个 JSON 文件路径或 `ouroboros-bridge compile -out` 目录路径（自动解析目录下的 `defense-plan.json`），并通过 `Lstat` + `SameFile` **严格拒绝符号链接**；若策略未显式声明 `token_prefix` 且同目录存在 `scenario.json`（`<= 32 KiB`），自动提取其中的 `token_prefix`。

### 3.2 300 秒滑动窗口熔断器（`internal/edge/breaker.go` · `Breaker`）

为防止规则误配或大规模 NAT 出口波动导致大面积正常用户被错误分流，网关内置进程内滑动窗口熔断器：

- **默认参数**：窗口时长 `300s`、最大唯一分流 IP 数 `-max-divert-ips 50`（支持注入时钟便于确定性单测）。
- **状态机行为（`AllowDivert(ip)`）**：
  1. 清理窗口中早于 `now - window` 的过期 IP 记录；
  2. 若当前处于熔断开启期（`now.Before(openUntil)`），直接返回 `false`（全量降级 Fail-Open 直通 `origin`）；
  3. 若 `ip` 已在活跃集合中，刷新其时间戳并返回 `true`（不重复计入配额）；
  4. 若新增 `ip` 将导致 `len(active) >= maxDivertIPs`，立即触发熔断（`openUntil = now.Add(window)`）并返回 `false`；否则登记 `ip` 并返回 `true`。
- 暴露 `IsOpen() bool` 与 `UniqueCount() int`，实时反映于 `/edge/stats`。

### 3.3 `VerdictCache`、`50ms` Fail-Open 与 SSE `/control/verdicts/stream` 实时预热（`internal/edge/client.go`）

- **`VerdictCache`**：默认 TTL `DefaultVerdictCacheTTL = 60s`、容量上限 `MaxVerdictCacheEntries = 4096`；写入满载时先清理过期条目再按最旧记录淘汰，保证常数内存。
- **`ConsoleClient` 与 `50ms` Fail-Open 保障**：
  - 持有 Ouroboros 回环控制面地址 `baseURL`、自 `0600` `-key-file` 读取的 `bearerKey`（全程绝不输出至日志或错误回显）以及单次请求硬超时 `timeout`（默认 **`50ms`**）。
  - `QueryVerdict` 与 `VerifyToken` 任何超时、连接拒绝、EOF 或非 `200` 响应均返回 `ok = false`，立即触发 Fail-Open 放行。
- **后台 SSE 实时预热（`StartSSE(ctx)`）**：
  - 仅在配置了 `-console` 时自动拉起后台 goroutine，携带 `Authorization: Bearer <key>` 与 `Accept: text/event-stream` 订阅 Ouroboros 控制面 **`GET /control/verdicts/stream`**。
  - 严格消费以下 SSE 线缆事件：
    - `event: ready` → 置位 `SSEConnected() == true`；
    - `event: verdict` → 解析 `engine.Verdict` JSON 并按 `v.IP` 立即写入 `VerdictCache`（含首次建连时下发的全量活跃裁决与后续实时变更）；
    - `: keepalive` → 静默忽略保活注释帧。
  - 断连时采用可取消退避重连（`100ms..2s`）；退出时调用 `stop()` 取消子上下文并 `wg.Wait()`，确保 `-race` 下零 goroutine 泄漏。

---

## 4. 回环运维统计与原生 OpenMetrics 端点（`GET /edge/stats` & `GET /edge/metrics`）

当启动 `ouroboros-edge serve` 并配置 `-admin <loopback-addr>`（如 `-admin 127.0.0.1:8001`）时，`NewAdminHandler(p *Proxy)` 经 `internal/server.Local` 强制仅绑定本机回环地址并开启 `StrictAuthority: true`（`Host` 与监听地址不匹配返回 `421`），同时暴露只读 JSON 端点 **`GET /edge/stats`** 与原生 Prometheus / OpenMetrics 文本端点 **`GET /edge/metrics`**：

- **统一 HTTP 安全边界**：仅允许 `GET`（其他方法返回 `405 Method Not Allowed` + `Allow: GET`）、严禁任何查询参数或请求体（返回 `400 Bad Request`）、未知路径返回 `404`；响应头固定附加 `Cache-Control: private, no-store`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。
- **单次快照 1:1 字段同源**：`/edge/stats` 与 `/edge/metrics` 均基于同一次 `st := p.Stats()` 原子快照渲染，零第三方指标库依赖。`/edge/metrics` 返回 `Content-Type: text/plain; version=0.0.4; charset=utf-8`，按冻结顺序输出全部 **11 个低基数指标族**（仅 `ouroboros_edge_info` 携带 `version="v3.2.0"` 与 `mode` 标签，严禁 IP/路径等高基数标签）。

### 4.1 `GET /edge/stats` 响应示例与 `/edge/metrics` 1:1 指标对照

```json
{
  "mode": "enforce",
  "total_requests": 14820,
  "origin_forwarded": 14612,
  "shadow_diverted": 184,
  "virtual_patched": 24,
  "allowlist_bypassed": 310,
  "fail_open_fallbacks": 2,
  "decoy_errors": 0,
  "breaker_open": false,
  "diverted_unique_ips": 7,
  "sse_connected": true
}
```

| `/edge/stats` JSON 字段 | `/edge/metrics` 指标名（11 族冻结顺序） | 类型 | 运维监控含义 |
| :--- | :--- | :---: | :--- |
| `mode` (+ `edge.Version`) | `ouroboros_edge_info{version="v3.2.0",mode="..."}` | `gauge` | 边缘代理版本与当前模式（`"enforce"` \| `"alert-only"`，恒为 `1`） |
| `total_requests` | `ouroboros_edge_requests_total` | `counter` | 代理累计处理的入站 HTTP 请求总数 |
| `origin_forwarded` | `ouroboros_edge_origin_forwarded_total` | `counter` | 转发至真实业务源站 `origin` 的总请求数（含白名单、默认放行与 Fail-Open 降级） |
| `shadow_diverted` | `ouroboros_edge_shadow_diverted_total` | `counter` | 成功路由至诱捕面 `decoy` 的静默影子分流请求数 |
| `virtual_patched` | `ouroboros_edge_virtual_patched_total` | `counter` | 命中虚拟补丁规则的请求数（`enforce` 下已拦截，`alert-only` 下仅审计放行） |
| `allowlist_bypassed` | `ouroboros_edge_allowlist_bypassed_total` | `counter` | 命中 Stage 1 正向白名单直接透传的请求数 |
| `fail_open_fallbacks` | `ouroboros_edge_fail_open_fallbacks_total` | `counter` | 触发 Fail-Open 降级回源的总次数（涵盖 Console 超时/故障、熔断开启与 Decoy 故障） |
| `decoy_errors` | `ouroboros_edge_decoy_errors_total` | `counter` | 转发至 `decoy` 时触发 `ErrorHandler` 传输错误的次数 |
| `breaker_open` | `ouroboros_edge_breaker_open` | `gauge` | 300 秒滑动窗口熔断器当前是否处于打开降级状态（`1`=开启，`0`=关闭） |
| `diverted_unique_ips` | `ouroboros_edge_diverted_unique_ips` | `gauge` | 当前 300 秒窗口内已被影子分流的唯一来源 IP 数 |
| `sse_connected` | `ouroboros_edge_sse_connected` | `gauge` | 与 Ouroboros 控制面 `GET /control/verdicts/stream` 的 SSE 实时预热连接是否在线（`1`/`0`） |

### 4.2 Prometheus 回环抓取配置（兼容 `StrictAuthority`）

由于 `-admin 127.0.0.1:8001` 强制 `StrictAuthority: true`，Prometheus 必须与 `ouroboros-edge` 处于同一回环网络命名空间（例如本机部署、Docker Compose `network_mode: "service:ouroboros"` 或 Kubernetes Pod Sidecar）并使用 `127.0.0.1:8001` 作为抓取目标（完整配置与 14 条告警规则详见 `deploy/prometheus/{prometheus,alerts}.yml` 与 [可观测性与生产部署手册](observability-and-deploy.md)）：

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

`cmd/ouroboros-edge`（`v3.2.0`）复用了 `internal/server.{Listen,Local,Run}` 网络边界与优雅停机框架，提供 3 个标准库子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v3.2.0`）、Go 版本与目标平台 | `ouroboros-edge version` |
| `check` | 静态校验 `defense-plan.json`（含 RE2 正则预编译）与白名单 CIDR 合法性 | `ouroboros-edge check -plan <defense-plan.json\|dir> [-allowlist <cidrs>]` |
| `serve` | 启动 Fail-Open 边缘代理（及可选回环 `-admin` 统计/OpenMetrics 面与后台 SSE 预热） | `ouroboros-edge serve -listen ... -origin ... -decoy ... [options]` |

### 5.1 `serve` 全量参数表

| 参数 | 类型 | 默认值 | 有效范围 / 安全约束 | 说明 |
| :--- | :--- | :---: | :--- | :--- |
| `-listen` | `string` | `"127.0.0.1:8000"` | 合法数字 `IP:port` 或 `:port` | 边缘代理对外监听地址（经 `server.Listen` 绑定） |
| `-origin` | `string` | **必填** | 合法 `http://` 或 `https://` URL | 真实业务源站上游地址 |
| `-decoy` | `string` | **必填** | 合法 `http://` 或 `https://` URL | Ouroboros 诱捕面上游地址（对应 `ouroboros serve -listen`） |
| `-plan` | `string` | `""` | 普通文件或目录（`<= 8 MiB`，拒绝符号链接） | `defense-plan.json` 路径或 `ouroboros-bridge compile -out` 目录；可留空仅依靠 Console 实时裁决与令牌分流 |
| `-console` | `string` | `""` | 空串或回环 `http://127.0.0.1:<port>` | Ouroboros 回环控制面地址；非空时启用 `/control/verdict`、`/control/verify-token` 与 SSE `/control/verdicts/stream` 实时预热 |
| `-key-file` | `string` | `""` | `0600` 属主独占普通文件（拒绝符号链接） | 与 Ouroboros 共用的 Bearer 密钥文件；**当 `-console != ""` 时必填，且不可在未配置 `-console` 时单独指定** |
| `-token-prefix` | `string` | `""` | 可选（`2..8` 位小写字母或数字），或自动从 `defense-plan.json` / 同目录 `scenario.json` 读取 | 显式指定用于提取候选 HoneyToken 的基准前缀 |
| `-allowlist` | `string` | `"127.0.0.1/32"` | 逗号分隔的 IP 或 CIDR 列表（留空则关闭白名单） | 正向白名单，命中后直接透传至 `origin` |
| `-mode` | `string` | `"enforce"` | `"enforce"` \| `"alert-only"` | `enforce` 执行虚拟补丁拦截与影子分流；`alert-only` 灰度观测全量透传 `origin` |
| `-vp-status` | `int` | `403` | `403` \| `400` | `enforce` 模式下虚拟补丁拦截返回的 HTTP 状态码 |
| `-max-divert-ips` | `int` | `50` | `1..10000` | 300 秒滑动窗口内允许静默分流的最大唯一 IP 数，超限自动熔断 Fail-Open |
| `-verdict-timeout` | `time.Duration` | `50ms` | `1ms..5s` | 单次调用 Console `/control/verdict` 与 `/control/verify-token` 的 Fail-Open 硬超时 |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任前置 LB/CDN 注入的 `X-Forwarded-For` / `X-Real-IP` |
| `-admin` | `string` | `"off"` | `"off"` 或数字回环地址（经 `server.Local` + `StrictAuthority` 强制校验） | 是否开启本机回环运维面 `GET /edge/stats` 与 `GET /edge/metrics`（如 `127.0.0.1:8001`） |

### 5.2 退出码契约

| 退出码 | 含义 |
| :---: | :--- |
| **`0`** | 校验通过或收到 `SIGINT` / `SIGTERM` 完成优雅退出 |
| **`1`** | 运行期启动失败、`-plan` / `-key-file` 校验失败或监听器异常 |
| **`2`** | CLI 用法错误（未知子命令、缺失必填参数或非法标志值） |

---

## 6. 三二进制实时联防编排实战（`ouroboros-bridge` → `ouroboros` → `ouroboros-edge`）

以下完整演练如何在单机或隔离 DMZ 节点上协同编排三枚纯 Go 零依赖二进制，完成从预渗透编译与 7 项离线 `preflight` 闸门到实时 SSE 驱动的 L1–L4 Fail-Open 影子分流闭环（容器化一键编排详见 `deploy/docker-compose.yml`）：

### 步骤 1：构建二进制并生成 `0600` 共享控制面密钥

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-edge   ./cmd/ouroboros-edge

umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > ./console.key
chmod 0600 ./console.key
```

### 步骤 2：编译防线策略并执行 `preflight` 与静态预检

```bash
# 1) 由 ouroboros-bridge 从预渗透报告（可选结合 -governance 自动退场）编译 4 类产物
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -out ./out/defense

# 2) 执行 7 项离线 preflight 联检（复用 edge.LoadPolicyBytes）与双重静态预检
./ouroboros-bridge preflight -dir ./out/defense -governance ./assessments/team-run-1.governance.json
./ouroboros check -scenario ./out/defense/scenario.json -log-format ocsf
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32,10.0.0.0/8"
```

### 步骤 3：启动 Ouroboros 诱捕引擎（开启 `-trust-proxy` 与回环 SSE/OpenMetrics 控制面）

```bash
./ouroboros serve \
  -scenario ./out/defense/scenario.json \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -trust-proxy \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf
```

> 提示：由于 `ouroboros-edge` 会在转发至 `decoy` 时覆写干净的 `X-Forwarded-For` / `X-Real-IP` 为可信客户端 IP，建议仅在 `127.0.0.1:8080` 监听诱捕面并启用 `-trust-proxy`，使 Ouroboros 精确还原真实来源 IP 并经 SSE 回推裁决。

### 步骤 4：启动 `ouroboros-edge`（先 `alert-only` 灰度，确认无误后切 `enforce`）

```bash
# 假设真实业务服务监听于 http://127.0.0.1:9000
./ouroboros-edge serve \
  -listen 0.0.0.0:8000 \
  -origin http://127.0.0.1:9000 \
  -decoy http://127.0.0.1:8080 \
  -plan ./out/defense \
  -console http://127.0.0.1:8081 \
  -key-file ./console.key \
  -allowlist "127.0.0.1/32,10.0.0.0/8" \
  -mode enforce \
  -vp-status 403 \
  -max-divert-ips 50 \
  -verdict-timeout 50ms \
  -admin 127.0.0.1:8001
```

### 步骤 5：巡检实时指标、微基准与模糊测试回归

```bash
# 巡检边缘代理 JSON 状态与 Prometheus 0.0.4 文本指标（11 指标族）
curl -sS http://127.0.0.1:8001/edge/stats | jq .
curl -sS http://127.0.0.1:8001/edge/metrics

# 独立验证竞态测试、5 项微基准与策略加载模糊测试
go test -race -count=1 ./internal/edge/... ./cmd/ouroboros-edge/...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/edge
go test -fuzz=FuzzEdgePolicyLoad -fuzztime=5s ./internal/edge
```

---

## 7. 相关文档

- Redis RESP2/RESP3 与 PostgreSQL v3.0 跨协议数据面诱捕（触发 `L4` 实时推送至 Edge SSE 缓存）详见 [数据面协议诱捕手册](data-decoys.md)。
- Prometheus 采集配置、14 条内置告警规则、Console UI v3.2 与 `deploy/` 编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部 5 项 Edge 微基准（含零分配熔断器实测）与 Fail-Open `<50ms` 延迟预算对照详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 预渗透策略编译器、治理退场与 `preflight` 闸门详见 [Bridge 与 Sim 指南](bridge.md)。
- 回环控制面 `GET /control/verdicts/stream`、`GET /control/metrics`（44 指标族）与 19/19 有测 Go 包边界详见 [系统架构与包契约](architecture.md)。
- Fail-Open 安全不变量、`-key-file` `0600` 强检与 `8 MiB` 策略上限详见 [安全边界与合规](../SECURITY.md)。
- 生产全栈部署与 `systemd` 配置详见 [构建与生产部署指南](deployment.md)。
