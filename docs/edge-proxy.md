# Ouroboros v8.1.0 Fail-Open 影子分流边缘代理指南（`ouroboros-edge`）

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档为 **Ouroboros v8.1.0** 纯 Go **Fail-Open L1–L4 影子分流反向代理** **`ouroboros-edge`**（`internal/edge` + `cmd/ouroboros-edge`，`edge.Version = "v8.1.0"`）提供完整的架构规范、四阶段请求管线、大小写不敏感 `Authorization: ApiKey`（直传 / `ak_` / Elasticsearch `Base64(id:api_key)` 四编码）旁路令牌提取（全面覆盖含离线金丝雀 Channel 33、gRPC Channel 34、MQTT Channel 35、AI Agent Trap Channel 36、SOCKS5 横向代理 Channel 37、MongoDB Wire 文档库 Channel 38、Apache Kafka Broker Channel 39、NATS / JetStream Channel 40、C9 OCI Container Registry v2 Channel 41 以及 **v8.1.0 新增 Modbus-TCP ICS/OT Channel 42** 在内的 **42 通道**，其中 `X-Agent-Token` / `X-A2A-Token` 经 SSE 预热 Stage 3(a) 实时裁决路由至 Site 解析）、远程签名策略包拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新（`internal/edge/puller.go` + `Proxy.ApplyBundleBytes`）、Per-IP 自适应侦察突发自动分流（`internal/edge/burst.go`，4096 侵入式 O(1) LRU + 128 位 `bits.Mul64` 精确滑窗，0 堆分配）与 `X-Vault-Token` / `X-Consul-Token` 旁路令牌提取、原生 HTTPS 终结（`-tls-listen`/`-tls-cert`/`-tls-key`）、多诱饵一致性哈希高可用池（`-decoy` 最多 16 节点 + 5s 冷却健康故障转移 + 全死才 Fail-Open）、L3/L4 自适应分流 Tarpit（`-tarpit-min`/`-tarpit-max` 上限 `5s` + 客户端断连即刻取消）、`atomic.Pointer[Policy]` 零停机原子策略热重载（`SIGHUP` + 回环 `POST /edge/reload`）、零分配熔断与 SSE 实时缓存预热机制、回环运维统计与 **原生 OpenMetrics `GET /edge/metrics`（20 指标族 20 序列）** 以及集群联防编排实战。

---

## 1. 架构定位与 Fail-Open L1–L4 影子分流拓扑

传统 WAF 面对自主进攻型 AI Agent 框架时往往陷入两难：直接返回 `403` 会立刻惊动对手触发策略切换或绕过，而依赖外部同步风控网关或单点蜜罐一旦故障又会引发生产业务中断或诱捕断流。**`ouroboros-edge`（`v8.1.0`）** 基于 **Go 1.22 纯标准库**（`net/http/httputil.ReverseProxy`，零第三方依赖、零 CGO、零 `os/exec`）构建生产 `origin` + **多诱饵高可用池 `decoy[0..N-1]`（`1..16` 节点）** 边缘决策代理，核心工程承诺如下：

- **全形态令牌提取含 `Authorization: ApiKey` 与全 42 通道（含 Channel 33..42）**：Stage 3(b) 的 `extractTokenCandidate` 保持严格最小解析面，支持 `Authorization: Bearer`、`Authorization: ApiKey`（大小写不敏感，兼容直传 `<prefix>_...`、`ak_<prefix>_...` 及 Elasticsearch 标准 `Base64(id:api_key)` 四种 Base64 编码，且当 `tokenPrefix == "ak"` 时不过度截断）、`Authorization: Basic`、`X-API-Key`、`X-Auth-Token`、`X-Vault-Token`、`X-Consul-Token`、Cookie 与 Query，实现全 **42 通道**（含 `ChannelAMQP = 31`、`ChannelSearch = 32`、离线金丝雀 `ChannelCanary = 33`、gRPC `ChannelGRPC = 34`、MQTT `ChannelMQTT = 35`、AI Agent Trap `ChannelAgentTrap = 36`、SOCKS5 `ChannelSOCKS = 37`、MongoDB Wire `ChannelMongo = 38`、Apache Kafka Broker `ChannelKafka = 39`、NATS / JetStream `ChannelNATS = 40`、OCI Registry v2 `ChannelRegistry = 41` 与 **Modbus-TCP ICS/OT `ChannelModbus = 42`**）经标准载体携带时的首次请求即刻验签分流；针对 C8 AI Agent 专属头 `X-Agent-Token` / `X-A2A-Token`，Edge 侧不直接解析，而是经 SSE 预热 Stage 3(a) 实时 L3/L4 裁决（或策略分流规则）无缝路由至诱捕面 `Site`，由 `internal/site` `extractToken` 完成跨 Worker 核验归因。
- **远程签名策略拉取与防回滚原子热更新（`internal/edge/puller.go`）**：100% 兼容本地 `-plan`，支持 `-policy-url` / `-policy-key-file`（互为必选配对，`0600` 强检）/ `-policy-poll`（默认 `30s`, `1s..24h`）；支持**纯 `-plan` / 纯 `-policy-url`（Fail-Open 起步不阻断启动）/ `-plan` + `-policy-url`（本地兜底+远程覆盖）**三种模式；以 6 行纯 stdlib HMAC-SHA256 零依赖 `internal/federation` 对接 `ouroboros` `GET /federation/bundle` 且透明兼容静态 HTTP 源；支持 `If-None-Match` `304` 与无 ETag 静态源 SHA-256 静默去重；`Proxy.ApplyBundleBytes` 仅在 `reloadMu` 内执行 7 步验签（`StrictGreater: true`）与原子替换，所有网络拉取在锁外完成，篡改/过期/回滚严格 Fail-Safe 保留旧策略（详见 [签名策略分发与集群指挥面手册 §4](signed-bundles-and-cluster-plane.md#4-支柱三ouroboros-edge-v600-远程签名策略拉取与防回滚原子热更新)）。
- **原生 HTTPS 终结**：通过可选 `-tls-listen`（配可选成对 `-tls-cert`/`-tls-key`，未传时自动签发 `tlsfp.GenerateEphemeralCert("localhost", nil)` 24h ECDSA P-256 临时证书；传入时经 `tlsfp.LoadCertFiles` 强检 `Lstat`、`SameFile` 与私钥 `0600`）经 `server.Endpoint.{WrapListener,ConnContext}` + `tlsfp.WrapListener` 提供原生 TLS 1.2+ / `h2` / `http/1.1` 边缘入口（连接槽 `256` 独立于明文 `-listen`）。
- **四阶段确定性决策（含零配置 Per-IP 突发自动分流）**：白名单直通（永不入突发桶）→ 虚拟补丁拦截（`enforce` / `alert-only`）→ 高置信静默影子分流（`(a)` 本地或联邦同步 L3/L4 实时判别（同步承接 C8 `X-Agent-Token`/`X-A2A-Token` 路由至 Site） / `(b)` 全 **42 通道** HoneyToken 跨界核验（含 Modbus-TCP Channel 42、OCI Registry v2 Channel 41、NATS Channel 40、Kafka Channel 39、MongoDB Channel 38、SOCKS5 Channel 37、MQTT Channel 35、Agent Trap Channel 36、gRPC Channel 34、离线金丝雀 Channel 33，载体为 `Authorization: Bearer/ApiKey/Basic`、`X-API-Key`/`X-Auth-Token`/`X-Vault-Token`/`X-Consul-Token`、Cookie 与 Query） / `(c)` `defense-plan.json` 规则 / `(d)` Per-IP 自适应侦察突发自动分流 `BurstTracker` → 熔断检查 → 可选 L3/L4 自适应 Tarpit → 多诱饵一致性哈希池与故障转移）→ 透明回源 `origin`。
- **Per-IP 侦察突发自动分流（`internal/edge/burst.go`）**：采用单扁平 `sync.Mutex` 侵入式双向链表 O(1) LRU（上限 `MaxBurstTrackedIPs = 4096`，淘汰原地复用节点）+ **`math/bits.Mul64` 128 位精确双窗线性衰减算法**（零浮点误差、零溢出、v8.1.0 实测 **`33.47 ns/op, 0 B/op, 0 allocs/op`**）；Allowlist CIDR/IP 绝对免疫、`-mode alert-only` 免疫，触发后仍强制经过 `Breaker.AllowDivert` 熔断闸门。
- **多诱饵一致性哈希池与健康故障转移**：`-decoy` 支持逗号分隔 **`1..16`** 个诱饵节点。基于**无锁 0-alloc FNV-1a 64-bit + Jump Consistent Hash**（`SelectDecoyIndex`，v8.1.0 实测 **`17.51 ns/op, 0 B/op, 0 allocs/op`**）保证同一来源 IP 粘性落到同一诱饵节点；单节点故障时进入 5s 无锁冷却并在环序上自动故障转移重放（`<= 64 KiB` body），**仅当池内全部诱饵节点均不可用时才 Fail-Open 回源 `origin`**。
- **L3/L4 自适应分流 Tarpit（默认 `0` 零开销）**：通过 `-tarpit-min` / `-tarpit-max`（上限 `5s`）仅对 Stage 3 通过熔断进入影子分流的恶意流量施加确定性 0-alloc 抖动拖延，**绝不作用于 Stage 1 白名单、Stage 2 虚拟补丁、Stage 4 正常回源、`alert-only` 模式或熔断降级流量**，且客户端断连即刻取消。
- **零停机原子策略热重载与原生 20 族 OpenMetrics**：`Proxy.policy` 使用 `atomic.Pointer[Policy]`，数据面 `ServeHTTP` 单次无锁 `Load()`；切换至 `decoy` 严禁注入任何 `X-Ouroboros-*` 头；回环 `-admin` 暴露 JSON `GET /edge/stats`、Prometheus 文本 **`GET /edge/metrics`**（**20 个指标族 20 序列**，1:1 同源、v8.1.0 实测 **`2.26 µs/op`**）与热重载接口 **`POST /edge/reload`**。

```mermaid
flowchart LR
    subgraph Inbound["入站流量、远程签名包与运维信号"]
        USR["业务用户 / 自主进攻 Agent (HTTP :8000 / 原生 HTTPS -tls-listen :8443)"]
        BEND["远程签名包发布源 (federation GET /federation/bundle 或静态 HTTP)"]
        OPS["本地运维重载 (SIGHUP / POST /edge/reload)"]
    end

    subgraph Edge["ouroboros-edge v8.1.0 四阶段 Fail-Open 管线 (internal/edge + bundle + tlsfp)"]
        PULL["BundlePuller (锁外拉取 + 6行stdlib HMAC + 304/SHA-256去重 -> ApplyBundleBytes)"]
        POL["atomic.Pointer Policy (热路径无锁单次 Load, reloadMu 内 StrictGreater 防回滚)"]
        S1["Stage 1: Allowlist CIDR/IP 白名单检查 (永不入 BurstTracker)"]
        S2["Stage 2: Virtual-Patch 规则匹配 (enforce: 403/400 | alert-only: 放行)"]
        S3["Stage 3(a-c): 实时 L3/L4 Verdict | 42通道 HoneyToken(含 Modbus/NATS/Registry/Kafka/MongoDB/SOCKS5/MQTT/AgentTrap/gRPC/Canary) | Policy 规则"]
        BURST["Stage 3(d): BurstTracker (4096 LRU + 128位 bits.Mul64 滑窗, 33.47ns 0 allocs)"]
        BRK["300s 滑动窗口熔断器 Breaker (max-divert-ips 50, 442.9ns 0 allocs/op)"]
        TP["可选 L3/L4 自适应 Tarpit (-tarpit-min/max <= 5s, 断连即取消)"]
        HASH["Jump Consistent Hash 选路 (SelectDecoyIndex 17.51ns 0 allocs, 5s 冷却故障转移)"]
        S4["Stage 4: 默认透明回源转发"]
        CACHE["VerdictCache (60s / 4096) + 50ms ConsoleClient + SSE 预热"]
        ADM["Loopback Admin: /edge/stats, /edge/metrics (20族), POST /edge/reload"]
        PULL -->|"Fail-Safe 验签并原子切换"| POL
        POL -.-> S1
        POL -.-> S2
        POL -.-> S3
        S1 -->|"未命中白名单"| S2
        S2 -->|"未命中虚拟补丁"| S3
        S3 -->|"命中分流条件"| BRK
        S3 -->|"未命中且开启突发分流"| BURST
        BURST -->|"触发突发或锁存 TTL"| BRK
        BURST -->|"未达阈值"| S4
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
    BEND -->|"GET + HMAC + If-None-Match"| PULL
    OPS --> ADM
    OPS -.->|"SIGHUP 信号"| POL
    S1 -->|"白名单直通 (绝不 Tarpit/突发)"| ORG
    HASH -->|"静默转发 (<= 64 KiB Body 重放)"| DEC
    DEC -.->|"全部诱饵节点不可用时 Fail-Open 降级"| ORG
    S4 --> ORG
    CON -->|"SSE event: verdict 实时预热 (含本地多协议与跨节点 HMAC 联邦裁决)"| CACHE
    CACHE -->|"50ms 超时 RPC"| CON
```

---

## 2. 四阶段请求处理流水线（`internal/edge/proxy.go`）

`Proxy` 实现标准 `http.Handler`，持有 `originProxy` 与多诱饵池 `decoys []*decoyNode`（每节点独立 `httputil.ReverseProxy` 与无锁冷却时间戳 `unhealthyUntil atomic.Int64`）、原子不可变策略指针 `policy atomic.Pointer[Policy]`、可选 `burst *BurstTracker` 及原子统计计数器 `Stats`（含 `bundleRevision`/`bundlePulls`/`bundleRejections`）。每条入站 HTTP/HTTPS 请求在 `ServeHTTP` 入口**单次无锁加载** `pol := p.policy.Load()` 后，严格依次通过以下四个阶段：

### Stage 1：正向白名单直通（Allowlist Bypass）

- 按 `-trust-proxy` 开关提取可信 `clientIP`（关闭时严格取 TCP `RemoteAddr`；开启时解析转发头）。
- 同时检查启动期固定白名单 `p.baseAllowlist`（CLI `-allowlist`）与当前原子策略快照 `pol.IsAllowlisted(clientIP)`（`defense-plan.json` 可选 `allowlist` 字段，经 `ParseAllowlist` 将裸 IP 规范化为 `/32` 或 `/128` 并自动解包 IPv4-in-IPv6），确保热重载与远程签名包覆盖不会丢失 CLI 静态白名单。
- **命中动作**：递增 `allowlist_bypassed` 与 `origin_forwarded`，跳过全部虚拟补丁、`BurstTracker`、Tarpit 与影子分流检查，直接透传至真实 `origin`（**Allowlist IP 永不进入 `BurstTracker`**）。

### Stage 2：高置信虚拟补丁（Virtual-Patch）

- 遍历 `pol.VirtualPatches`（已自动剔除 `DispositionQuarantined` 隔离规则），依次匹配 `Host`、HTTP `Method`、精确/目录段前缀 `Path`，以及经 RE2 编译的 `ExploitRegex`（作用于指定 `Param` 或完整 `RequestURI`）。
- **命中动作**：递增 `virtual_patched`（绝不施加 Tarpit）：
  - **`enforce` 模式**：立即返回由 `-vp-status` 指定的 HTTP 状态码（默认 `403`，可选 `400`）及 OpSec 洁净响应体 **`{"error":"request_blocked","status":403}\n`**（绝不泄露任何 Ouroboros 品牌或规则 ID）。
  - **`alert-only` 模式**：仅记录审计计数，继续放行流转至 `origin`。

### Stage 3：静默影子分流、自适应 Tarpit 与多诱饵高可用池（Shadow-Diversion，仅 `enforce` 模式生效）

在 `alert-only` 模式下直接跳过本阶段；在 `enforce` 模式下，按严格顺序满足以下 **四条触发条件之一** 即判定需要影子分流：

1. **条件 (a) · 实时风险裁决（本地 + 联邦 L3 / L4）**：调用 `Console.QueryVerdict(ctx, clientIP)`（先查本地 `VerdictCache`，未命中再发起 `<= 50ms` 的 `GET /control/verdict?ip=...` RPC，自动合并本地与跨节点联邦裁决）。若返回 `Found == true` 且 `RecommendedTier` 为 **`"L3"`** 或 **`"L4"`**，则选中分流（`L4` 置位 `isL4 = true` 供 Tarpit 提档；同源攻击者随后携带 `X-Agent-Token` / `X-A2A-Token` 发起的请求亦经此 SSE 预热裁决无缝路由至 Site）。若 RPC 发生超时、连接失败或非 `200` 状态码，递增 `fail_open_fallbacks` 并按 Fail-Open 语义继续评估后续条件/回源。
2. **条件 (b) · 跨界 HoneyToken 零误报核验**：`extractTokenCandidate` 扫描请求 `Authorization`（支持 `Bearer`、`ApiKey`（直传 / `ak_` / `Base64(id:api_key)` 四编码，兼容 `ak` 前缀）与 `Basic`）、`X-API-Key`、`X-Auth-Token`、`X-Vault-Token`、`X-Consul-Token`、`Cookie` 与 URL 查询参数，依据 `p.effectiveTokenPrefix(pol)` 提取候选令牌，并通过 `Console.VerifyToken(ctx, rawToken)`（`POST /control/verify-token`，`<= 50ms` 超时 Fail-Open）校验全部 **42 通道**令牌（含离线金丝雀 `ChannelCanary = 33`、gRPC `ChannelGRPC = 34`、MQTT `ChannelMQTT = 35`、AI Agent Trap `ChannelAgentTrap = 36`、SOCKS5 `ChannelSOCKS = 37`、MongoDB `ChannelMongo = 38`、Apache Kafka `ChannelKafka = 39`、NATS `ChannelNATS = 40`、OCI Registry v2 `ChannelRegistry = 41` 与 **Modbus-TCP ICS/OT `ChannelModbus = 42`**；注：C8 专属头 `X-Agent-Token` / `X-A2A-Token` 仅由 Site 侧 `extractToken` 直接解析，在 Edge 侧经条件 (a) SSE 预热裁决路由至 Site）。一旦返回 **`Valid == true`**，立即选中分流。
3. **条件 (c) · 编译期策略规则匹配（`pol.ShadowDiverts`）**：命中 `defense-plan.json` 导出的精确蜜罐路径（`ExactHoneypot`）或漏洞探测正则（`ExploitRegex`），选中分流。
4. **条件 (d) · Per-IP 自适应侦察突发自动分流（`p.burst.Observe(clientIP)`）**：仅当 `(a)`/`(b)`/`(c)` 均未命中且 `p.burst != nil` 时调用 `p.burst.Observe(clientIP)`；当单 IP 在滑动窗口内线性加权请求数达到阈值（或仍处于 `ttl` 锁存期）时选中分流并标记 `autoDiverted = true`。

**熔断门禁 → L3/L4 自适应 Tarpit → 多诱饵一致性哈希池与健康故障转移：**
- **熔断检查**：选中分流后，调用 **`breaker.AllowDivert(clientIP)`** 检查 300 秒滑动窗口熔断器：若熔断器已触发（`OPEN`），递增 `fail_open_fallbacks` 并立刻 Fail-Open 放行至 `origin`（绝不 Tarpit，且不递增 `auto_diverts` 或 `shadow_diverted`）。
- **自适应 L3/L4 Tarpit（见 §3.5）**：熔断放行后递增 `shadow_diverted`（若由条件 (d) 触发则同时递增 `auto_diverts`），若配置了 `-tarpit-min`/`-tarpit-max` 则执行上下文可取消延迟；若等待期间客户端断连（`r.Context().Done()`），立即退出不再转发上游。
- **多诱饵池选路与环序故障转移（见 §3.4）**：对 `<= 64 KiB` 请求体缓冲支持故障转移与 Fail-Open 重放；通过 `SelectDecoyIndex(clientIP)` 定位主诱饵节点（自动跳过 5s 冷却节点）；保留原始 `r.Host`、覆写 `X-Forwarded-For`/`X-Real-IP` 且**严禁附加任何 `X-Ouroboros-*` 头**；节点错误时置入 5s 冷却并递增 `decoy_errors`/`decoy_failovers` 环序故障转移；**仅当全部诱饵节点不可用时才 Fail-Open 回源 `origin`**。

### Stage 4：默认透明回源（Default Origin Pass-Through）

未命中拦截或分流的全部正常业务请求，递增 `origin_forwarded` 并通过 `originProxy` 透明转发至真实业务源站 `origin`（零 Tarpit 延迟）。

---

## 3. 策略加载、远程签名包拉取、原子热重载、多诱饵池、Tarpit、突发分流与熔断预热

### 3.1 策略加载与安全校验（`internal/edge/policy.go`）

- **容量与模式常量**：`Version = "v8.1.0"`、`MaxPolicyBytes = 8 << 20`（`8 MiB`）、`MaxExploitPatternBytes = 512`、`MaxDecoyPoolSize = 16`、`MaxTarpitDuration = 5 * time.Second`、`ModeEnforce = "enforce"`、`ModeAlertOnly = "alert-only"`。
- **策略信封与强校验**：`LoadPolicyBytes` 强制检查字节数 `<= 8 MiB`、有效 UTF-8、非空 `schema_version`、剔除 `DispositionQuarantined` 规则并预编译线性时间 RE2 `ExploitRegex`；`LoadPolicyFile` 同时接受文件或 `ouroboros-bridge compile -out` 目录并通过 `Lstat` + `SameFile` **严格拒绝符号链接**，若未显式声明 `token_prefix` 则自动从同目录 `scenario.json`（`<= 32 KiB`）提取（`ouroboros doctor -plan` 直接复用此校验）。

### 3.2 零停机原子策略热重载（`internal/edge/proxy.go`）

- **导出 API**：`ProxyConfig.PolicyPath`、`ErrNoPolicyPath`、`(*Proxy).Policy() *Policy`（无锁 `Load()`）、`(*Proxy).PolicyPath() string`、`(*Proxy).ReloadPolicy(pol *Policy)`、`(*Proxy).ReloadPolicyFile(path string) error`、`(*Proxy).BundleRevision() uint64` 与 **`(*Proxy).ApplyBundleBytes(raw, key []byte, now time.Time) (BundleApplyResult, error)`**。
- **并发安全与坏策略保活**：`ReloadPolicyFile` 与 `ApplyBundleBytes` 共用 `reloadMu sync.Mutex` 串行化更新杜绝 ABA；坏策略/坏签名包报错时**原策略指针与 `bundleRevision` 保持在线零中断**；校验通过则原子 `p.policy.Store(pol)`，递增 `policy_reloads` 并刷新 `last_reload_unix`，**不重置 `VerdictCache`、`Breaker` 窗口、`BurstTracker`、多诱饵池健康状态及 SSE 连接**。
- **双本地触发通道**：独立 `SIGHUP`（`deploy/systemd/ouroboros-edge.service` 配 `ExecReload=/bin/kill -HUP $MAINPID`）与回环 `POST /edge/reload`（详见 §4.2）。

### 3.3 远程签名策略包拉取与防回滚热更新（`internal/edge/puller.go`）

- **零 `federation` 耦合与三种启动组合**：`BundlePuller` 使用 6 行 stdlib `HMAC-SHA256` 计算 `X-Ouroboros-Fed-Timestamp` 与 `X-Ouroboros-Fed-Sig`（`sha256=<hex>`），同时兼容 `ouroboros` `GET /federation/bundle` 与静态 HTTP 托管源；CLI 支持纯 `-plan`、纯 `-policy-url`（以内置 Fail-Open `nil` 策略立即起步不阻断启动，后台首拉覆盖）与 `-plan` + `-policy-url`（本地兜底+远程热覆盖）三种组合。
- **条件请求、无 ETag 去重与 `StrictGreater` 抗回滚**：
  - `If-None-Match` 命中 `304 Not Modified` 静默返回；非 `200`/网络故障仅递增 `policy_reload_errors`（不递增 `bundle_rejections`）；
  - `200 OK` 有界读取 `<= 8 MiB`（超限记 `bundle_rejections++` + `policy_reload_errors++`），先比对 `lastAppliedSHA256`，完全同字节静默跳过（防无 ETag 静态源触发回滚误报）；
  - 字节变化则调用 `Proxy.ApplyBundleBytes` 在 `reloadMu` 内执行 7 步验签（`StrictGreater: true, MinRevision: curRev`）+ `LoadPolicyBytes`（若策略无 `token_prefix` 且包内含 `ScenarioBytes` 自动补齐）+ 原子切换；任何失败递增 `bundle_rejections` 与 `policy_reload_errors` 且绝不修改旧策略；
  - `Start(ctx)` 返回幂等 `stop()`（`sync.Once` 顺序执行 `cancel()` → `wg.Wait()` → `CloseIdleConnections()`，`-race` 零泄漏）。完整细节见 [签名策略分发与集群指挥面手册 §4](signed-bundles-and-cluster-plane.md#4-支柱三ouroboros-edge-v600-远程签名策略拉取与防回滚原子热更新)。

### 3.4 多诱饵一致性哈希池与健康故障转移

- **URL 解析与上限约束（`ParseDecoyURLs(raw string) ([]*url.URL, error)`）**：按逗号拆分 `-decoy`、裁剪空白、校验 `http`/`https` 协议及非空主机/端口、按规范 URL 去重保序、上限严格限定 **`1..16`（`MaxDecoyPoolSize`）**；`ProxyConfig.DecoyURLs` 非空时优先校验使用，为空时自动解析 `ProxyConfig.DecoyURL`（100% 兼容单 URL 配置）。
- **无锁零分配一致性哈希（`(*Proxy).SelectDecoyIndex(clientIP string) int`）**：采用内联 FNV-1a 64-bit 哈希 + Jump Consistent Hash 将来源 IP 确定性映射到 `[0, poolSize-1]`，v8.1.0 实测 **`17.51 ns/op`、`0 B/op`、`0 allocs/op`**。
- **无锁 5s 冷却与探测恢复**：单节点传输错误触发 5s 无锁冷却，任意正常响应即刻清除冷却；故障转移经位图 `triedMask` 环序尝试剩余节点并递增 `decoy_failovers`，全池耗尽才 Fail-Open 回源 `origin`。

### 3.5 L3/L4 自适应分流 Tarpit 与 Per-IP 突发自动分流（`internal/edge/burst.go`）

- **L3/L4 自适应 Tarpit**：`-tarpit-min` / `-tarpit-max` 默认为 `0`（完全零开销）；强校验 `0 <= TarpitMin <= TarpitMax <= 5s`（`MaxTarpitDuration`）；仅在 Stage 3 通过 `p.breaker.AllowDivert(clientIP)` 之后执行；客户端断连即刻取消计时器释放协程并累加 `tarpitTotalMS`。
- **Per-IP 侦察突发自动分流（`BurstTracker`）**：冻结上限 `MaxBurstTrackedIPs = 4096`，侵入式双向链表 O(1) LRU + `math/bits.Mul64` 128 位精确双窗线性衰减（v8.1.0 稳态 **`33.47 ns/op, 0 B/op, 0 allocs/op`**），单扁平 `BurstTracker.mu` 永不嵌套。

### 3.6 300 秒滑动窗口熔断器（`internal/edge/breaker.go`）与 SSE 实时预热（`internal/edge/client.go`）

- **零分配熔断器（`Breaker`）**：窗口 `300s`、默认最大唯一分流 IP 数 `-max-divert-ips 50`（v8.1.0 实测 **`442.9 ns/op, 0 B/op, 0 allocs/op`**）；触发熔断后全量降级 Fail-Open 直通 `origin`。
- **`VerdictCache` + `50ms` Fail-Open + SSE 实时预热**：默认 `60s` TTL / `4096` 槽；`-console` 非空时后台订阅 Ouroboros 回环控制面 `GET /control/verdicts/stream`（携带 `0600` `-key-file` Bearer 头），毫秒级同步本地多协议与跨节点 HMAC 联邦裁决；任何 RPC 超时或异常立即返回 `ok = false` 走 Fail-Open。

---

## 4. 回环运维面：`GET /edge/stats`、`GET /edge/metrics`（20 族）与 `POST /edge/reload`

当启动 `ouroboros-edge serve` 并配置 `-admin <loopback-addr>`（如 `-admin 127.0.0.1:8001`）时，`NewAdminHandler(p *Proxy)` 经 `internal/server.Local` 强制仅绑定本机回环地址并开启 `StrictAuthority: true`（`Host` 不匹配返回 `421`），暴露 3 个严格边界的回环管理端点：

- **统一 HTTP 安全边界**：`/edge/stats` 与 `/edge/metrics` 仅允许 `GET`（否则 `405` + `Allow: GET`）；`/edge/reload` 仅允许 `POST`（否则 `405` + `Allow: POST`）；三个端点均严禁任何查询参数、`RawPath`、绝对 URI 或请求体/`Transfer-Encoding`（返回 `400 Bad Request`），未知路径返回 `404`；响应头固定附加 `Cache-Control: private, no-store`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY` 与 `Referrer-Policy: no-referrer`。
- **单次快照 1:1 字段同源**：`/edge/stats` 与 `/edge/metrics` 均基于同一次 `st := p.Stats()` 原子快照渲染，零第三方指标库依赖。`/edge/metrics` 返回 `Content-Type: text/plain; version=0.0.4; charset=utf-8`，按冻结顺序输出全部 **20 个低基数指标族 / 20 条固定时间序列**（预分配 `5120 B`，`RenderMetrics` v8.1.0 实测 **`2.26 µs/op`**；仅 `ouroboros_edge_info` 携带 `version="v8.1.0"` 与 `mode` 标签）。

### 4.1 `GET /edge/stats` 响应示例与 `/edge/metrics` 20 族 1:1 指标对照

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
  "policy_reloads": 4,
  "policy_reload_errors": 0,
  "last_reload_unix": 1767090000,
  "decoy_pool_size": 3,
  "decoy_failovers": 2,
  "tarpit_total_ms": 48200,
  "auto_diverts": 42,
  "burst_tracked_ips": 19,
  "bundle_revision": 2,
  "bundle_pulls": 120,
  "bundle_rejections": 0
}
```

| `/edge/stats` JSON 字段 | `/edge/metrics` 指标名（20 族冻结顺序） | 类型 | 运维监控含义 |
| :--- | :--- | :---: | :--- |
| `mode` (+ `edge.Version`) | `#1 ouroboros_edge_info{version="v8.1.0",mode="..."}` | `gauge` | 边缘代理版本与当前模式（`"enforce"` \| `"alert-only"`，恒为 `1`） |
| `total_requests` | `#2 ouroboros_edge_requests_total` | `counter` | 代理累计处理的入站 HTTP/HTTPS 请求总数 |
| `origin_forwarded` | `#3 ouroboros_edge_origin_forwarded_total` | `counter` | 转发至真实业务源站 `origin` 的总请求数（含白名单、默认放行与 Fail-Open 降级） |
| `shadow_diverted` | `#4 ouroboros_edge_shadow_diverted_total` | `counter` | 成功进入诱捕面静默影子分流的请求数 |
| `virtual_patched` | `#5 ouroboros_edge_virtual_patched_total` | `counter` | 命中虚拟补丁规则的请求数（`enforce` 下已拦截，`alert-only` 下仅审计放行） |
| `allowlist_bypassed` | `#6 ouroboros_edge_allowlist_bypassed_total` | `counter` | 命中 Stage 1 正向白名单直接透传的请求数 |
| `fail_open_fallbacks` | `#7 ouroboros_edge_fail_open_fallbacks_total` | `counter` | 触发 Fail-Open 降级回源的总次数（Console 超时、熔断开启或全池诱饵不可用） |
| `decoy_errors` | `#8 ouroboros_edge_decoy_errors_total` | `counter` | 转发至诱饵节点时触发 `ErrorHandler` 传输错误的次数 |
| `breaker_open` | `#9 ouroboros_edge_breaker_open` | `gauge` | 300 秒滑动窗口熔断器当前是否处于打开降级状态（`1`=开启，`0`=关闭） |
| `diverted_unique_ips` | `#10 ouroboros_edge_diverted_unique_ips` | `gauge` | 当前 300 秒窗口内已被影子分流的唯一来源 IP 数 |
| `sse_connected` | `#11 ouroboros_edge_sse_connected` | `gauge` | 与 Ouroboros 控制面 `GET /control/verdicts/stream` 的 SSE 实时预热连接是否在线（`1`/`0`） |
| `policy_reloads` | `#12 ouroboros_edge_policy_reloads_total` | `counter` | 成功执行的零停机原子策略热重载总次数（本地与远程签名包合计） |
| `policy_reload_errors` | `#13 ouroboros_edge_policy_reload_errors_total` | `counter` | 失败的策略热重载/远程拉取尝试总次数（旧策略仍在线，联动 `OuroborosEdgePolicyReloadFailed`） |
| `decoy_failovers` | `#14 ouroboros_edge_decoy_failovers_total` | `counter` | 多诱饵池主节点出错后向次级诱饵节点故障转移重试的总次数（联动 `OuroborosEdgeDecoyFailoverSpike`） |
| `tarpit_total_ms` | `#15 ouroboros_edge_tarpit_ms_total` | `counter` | 施加在影子分流恶意流量上的 L3/L4 自适应 Tarpit 累计延迟毫秒数 |
| `auto_diverts` | `#16 ouroboros_edge_auto_diverts_total` | `counter` | 经 Per-IP 侦察突发检测自动分流至诱饵池的累计请求数（联动 `OuroborosEdgeAutoDivertBurst`） |
| `burst_tracked_ips` | `#17 ouroboros_edge_burst_tracked_ips` | `gauge` | 当前 `BurstTracker` 惰性清理后的活跃跟踪来源 IP 数（硬上限 `4096`） |
| `bundle_revision` | `#18 ouroboros_edge_bundle_revision` | `gauge` | 当前激活的远程签名策略包单调修订号（`0` 表示尚未应用任何签名包） |
| `bundle_pulls` | `#19 ouroboros_edge_bundle_pulls_total` | `counter` | `BundlePuller` 累计执行的远程签名策略包拉取次数（联动 `OuroborosEdgeBundleSyncError`） |
| `bundle_rejections` | `#20 ouroboros_edge_bundle_rejections_total` | `counter` | 签名策略包因验签、摘要、过期、回滚、超限或载荷非法被拒收次数（联动 `OuroborosEdgeBundleRejected`） |

*(注：`last_reload_unix` 与 `decoy_pool_size` 仅在 JSON `/edge/stats` 中输出，不作为额外 Prometheus 指标暴露。)*

### 4.2 `POST /edge/reload` 零停机热重载契约

- **`200 OK`**：返回 `ReloadResponse` JSON（`{"reloaded":true,"policy_reloads":N,"virtual_patches":V,"shadow_diverts":S,"token_prefix":"...","last_reload_unix":T}`）；
- **`400 Bad Request`**：携带 query/body/`RawPath`/`IsAbs`，或新策略文件校验失败（旧策略继续在线，递增 `policy_reload_errors`）；
- **`405 Method Not Allowed`**：非 `POST` 请求（响应头 `Allow: POST`）；
- **`409 Conflict`**：启动时未指定 `-plan`（`ErrNoPolicyPath`）；
- **`421 Misdirected Request`**：`StrictAuthority: true` 拦截错误 `Host` 头。

### 4.3 Prometheus 回环抓取配置（兼容 `StrictAuthority`）

由于 `-admin 127.0.0.1:8001` 强制 `StrictAuthority: true`，Prometheus 必须与 `ouroboros-edge` 处于同一回环网络命名空间并使用 `127.0.0.1:8001` 作为抓取目标（完整配置与 **49 条**告警规则详见 `deploy/prometheus/{prometheus,alerts}.yml` 与 [可观测性与生产部署手册](observability-and-deploy.md)）：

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

`cmd/ouroboros-edge`（`v8.1.0`）复用了 `internal/server.{Listen,Local,Run}`、`internal/bundle` 与 `internal/tlsfp` 网络边界与优雅停机框架，提供 3 个标准库子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v8.1.0`）、Go 版本与目标平台 | `ouroboros-edge version` |
| `check` | 静态校验 `defense-plan.json`（含 RE2 正则预编译）与白名单 CIDR 合法性 | `ouroboros-edge check -plan <defense-plan.json\|dir> [-allowlist <cidrs>]` |
| `serve` | 启动 Fail-Open 边缘代理（支持 `Authorization: ApiKey` 提取、远程签名策略拉取与防回滚热更新、Per-IP 突发自动分流、原生 `-tls-listen` HTTPS、多诱饵高可用池、L3/L4 自适应 Tarpit、`SIGHUP` 热重载、回环 `-admin` 20 族指标与 SSE 预热） | `ouroboros-edge serve -origin <url> -decoy <url[,url...]> [options]` |

### 5.1 `serve` 全量参数表

| 参数 | 类型 | 默认值 | 有效范围 / 安全约束 | 说明 |
| :--- | :--- | :---: | :--- | :--- |
| `-listen` | `string` | `"127.0.0.1:8000"` | 合法数字 `IP:port` 或 `:port` | 边缘代理对外 HTTP 监听地址（经 `server.Listen` 绑定） |
| `-tls-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` 或 `:port` | 可选原生 HTTPS 监听地址（如 `0.0.0.0:8443`）；启动打印 `TLS Listen: https://<addr>/ (<mode>)` |
| `-tls-cert` / `-tls-key` | `string` | `""`（临时证书） | 必须成对且依赖 `-tls-listen`（否则退出码 `2`）；均拒符号链接且 `<= 256 KiB`；私钥严格 `0600` | 可选 PEM 证书与私钥；缺省自动调用 `tlsfp.GenerateEphemeralCert("localhost", nil)` 生成 24h ECDSA P-256 临时证书 |
| `-origin` | `string` | **必填** | 合法 `http://` 或 `https://` URL | 真实业务源站上游地址 |
| `-decoy` | `string` | **必填** | 逗号分隔 **`1..16`** 个合法 `http://` 或 `https://` URL | Ouroboros 诱饵池地址列表（单 URL 完全兼容；多 URL 启用无锁 Jump Consistent Hash 与 5s 冷却环序故障转移） |
| `-plan` | `string` | `""` | 普通文件或目录（`<= 8 MiB`，拒绝符号链接） | 本地 `defense-plan.json` 路径或 `ouroboros-bridge compile -out` 目录；可独立使用，亦可与 `-policy-url` 联用作为本地初始兜底策略 |
| `-policy-url` | `string` | `""`（关闭） | 合法 `http://` 或 `https://` URL（禁 userinfo/opaque/fragment/控制字符）；**与 `-policy-key-file` 严格互为必选配对（缺一退 `2`）** | 远程签名策略包分发 URL（支持 `ouroboros` `GET /federation/bundle` 或静态 HTTP 源） |
| `-policy-key-file` | `string` | `""`（关闭） | `0600` 非符号链接 HMAC 密钥文件（`32..128 B`，经 `bundle.LoadKeyFile` 校验） | 远程签名策略包验签与联邦 GET 鉴权共享密钥文件 |
| `-policy-poll` | `time.Duration` | `30s` | `1s..24h`（越界退 `2`） | 远程签名策略包后台轮询周期（启动后立即首拉一次，随后按周期轮询） |
| `-console` | `string` | `""` | 空串或回环 `http://127.0.0.1:<port>` | Ouroboros 回环控制面地址；非空时启用 `/control/verdict`、`/control/verify-token` 与 SSE `/control/verdicts/stream` 实时预热 |
| `-key-file` | `string` | `""` | `0600` 属主独占普通文件（拒绝符号链接） | 与 Ouroboros 共用的 Bearer 密钥文件；**当 `-console != ""` 时必填，且不可在未配置 `-console` 时单独指定** |
| `-token-prefix` | `string` | `""` | 可选（`2..8` 位小写字母或数字），或自动从策略读取 | 显式覆盖用于提取候选 HoneyToken 的基准前缀（热重载期间优先保留） |
| `-allowlist` | `string` | `"127.0.0.1/32"` | 逗号分隔的 IP 或 CIDR 列表（留空则关闭白名单） | 启动期静态正向白名单（热重载期间与策略白名单取并集；绝对免疫突发跟踪与 Tarpit） |
| `-mode` | `string` | `"enforce"` | `"enforce"` \| `"alert-only"` | `enforce` 执行虚拟补丁拦截与影子分流；`alert-only` 灰度观测全量透传 `origin` |
| `-vp-status` | `int` | `403` | `403` \| `400` | `enforce` 模式下虚拟补丁拦截返回的 HTTP 状态码 |
| `-max-divert-ips` | `int` | `50` | `1..10000` | 300 秒滑动窗口内允许静默分流的最大唯一 IP 数，超限自动熔断 Fail-Open |
| `-verdict-timeout` | `time.Duration` | `50ms` | `1ms..5s` | 单次调用 Console `/control/verdict` 与 `/control/verify-token` 的 Fail-Open 硬超时 |
| `-tarpit-min` / `-tarpit-max` | `time.Duration` | `0`（关闭） | `0..5s`（`-tarpit-min <= -tarpit-max`） | 仅作用于 Stage 3 影子分流流量的自适应 Tarpit 延迟区间（`L4` 落上半区间，其余落下半区间，断连即刻取消） |
| `-auto-divert-burst` | `int` | `0`（关闭） | `0..10000` | Per-IP 滑动窗口突发请求自动分流阈值（`0` 保持零开销关闭） |
| `-auto-divert-window` | `time.Duration` | `10s` | `1s..5m` | 双窗线性衰减滑动窗口时长 |
| `-auto-divert-ttl` | `time.Duration` | `60s` | `1s..1h` | 触发突发自动分流后的 IP 锁存持续时长（到期清零恢复） |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任前置 LB/CDN 注入的 `X-Forwarded-For` / `X-Real-IP` |
| `-admin` | `string` | `"off"` | `"off"` 或数字回环地址（经 `server.Local` + `StrictAuthority` 强制校验） | 是否开启本机回环运维面 `GET /edge/stats`、`GET /edge/metrics`（**20 族**）与 `POST /edge/reload`（如 `127.0.0.1:8001`） |

### 5.2 退出码契约

| 退出码 | 含义 |
| :---: | :--- |
| **`0`** | 校验通过或收到 `SIGINT` / `SIGTERM` 完成优雅退出 |
| **`1`** | 运行期启动失败、`-tls-cert`/`-tls-key` 加载或权限校验失败、`-plan`/`-key-file`/`-policy-key-file` 校验失败或监听器异常 |
| **`2`** | CLI 用法错误（未知子命令、缺失必填参数、`-policy-url` 与 `-policy-key-file` 未成对、`-policy-poll` 越界、`-tls-cert`/`-tls-key` 未成对或缺少 `-tls-listen`、`-decoy` 超 16 节点、`-tarpit-*` 或 `-auto-divert-*` 越界） |

---

## 6. 远程签名拉取、原生 HTTPS、突发自动分流、多诱饵高可用池与热重载实战

### 步骤 1：编译防线策略、签发 HMAC-SHA256 签名策略包并执行 `preflight` + `drift` + `verify-bundle`

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-edge   ./cmd/ouroboros-edge

umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > ./console.key && chmod 0600 ./console.key
umask 077 && openssl rand -hex 32 > ./bundle.key && chmod 0600 ./bundle.key

./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/defense

./ouroboros-bridge preflight -dir ./out/defense -governance ./assessments/team-run-1.governance.json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -governance ./assessments/team-run-1.governance.json
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32,10.0.0.0/8"
```

### 步骤 2：启动原生 HTTPS、远程签名策略拉取、Per-IP 突发自动分流、多诱饵池与 Tarpit

```bash
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)

./ouroboros-edge serve \
  -listen 0.0.0.0:8000 \
  -tls-listen 0.0.0.0:8443 \
  -origin http://127.0.0.1:9000 \
  -decoy "${DECOY_POOL}" \
  -plan ./out/defense \
  -policy-url http://127.0.0.1:8444/federation/bundle \
  -policy-key-file ./bundle.key \
  -policy-poll 15s \
  -console http://127.0.0.1:8081 \
  -key-file ./console.key \
  -allowlist "127.0.0.1/32,10.0.0.0/8" \
  -mode enforce \
  -vp-status 403 \
  -max-divert-ips 50 \
  -verdict-timeout 50ms \
  -tarpit-min 200ms \
  -tarpit-max 1200ms \
  -auto-divert-burst 60 \
  -auto-divert-window 10s \
  -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 当本地 ./out/defense/defense-plan.json 更新后，亦可零停机原子重载：
curl -sS -X POST http://127.0.0.1:8001/edge/reload | jq .
kill -HUP "$(pgrep -f 'ouroboros-edge serve')"
```

### 步骤 3：巡检 20 族指标、9 项微基准、3 个模糊测试与 `-gauntlet` Fail-Open 验证

```bash
curl -sS http://127.0.0.1:8001/edge/stats | jq .
curl -sS http://127.0.0.1:8001/edge/metrics

# 独立验证竞态测试、9 项微基准（含 BenchmarkEdgeSelectDecoy 17.51 ns/op、BenchmarkEdgeBurstObserve 33.47 ns/op 与 BenchmarkEdgeBreakerAllowDivert 442.9 ns/op 均 0 allocs，及 BenchmarkEdgeRenderMetrics 2.26 µs/op）与 3 项模糊测试
go test -race -count=1 ./internal/edge/... ./cmd/ouroboros-edge/...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/edge
go test -fuzz=FuzzEdgePolicyLoad   -fuzztime=5s ./internal/edge
go test -fuzz=FuzzEdgeBurstTracker -fuzztime=5s ./internal/edge
go test -fuzz=FuzzEdgeBundleApply  -fuzztime=5s ./internal/edge
```

---

## 7. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy` + Channel 42）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy` + Channel 40）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 纯 Docker Engine 5 路由收窄 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy` + Channel 39）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵（`internal/mongodecoy` + Channel 38）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy` + Channel 37）与零重构虚拟补丁及主动遏制规则编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` 输出 `nginx`/`envoy`/`k8s-netpol`/`modsec` 规则，与 `ouroboros-edge` 互补联防）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与双端 `Authorization: ApiKey` 提取**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面与边缘远程防回滚热更新全规范**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场（含 3 类 Edge Fail-Open 故障注入）与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Per-IP 突发自动分流算法深潜、Vault/Consul/etcd 云密钥面与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor`（含 `-plan` 与可选 `-bundle-file` 审计，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 线缆指纹、`tlsfp.WrapListener`、`LoadCertFiles` `0600`/TOCTOU 校验与 WebSocket 诱捕详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网（含 `GET /federation/bundle`）、认知摩擦与 **14 项冻结 MITRE ATT&CK v15.1 / 31 规范协议 / 13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 零停机原子策略热重载深潜、UDP DNS 外带金丝雀与 Git/S3 循环迷宫详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Prometheus 采集配置、**49 条内置告警规则（29+10+10）**、Console UI `OUROBOROS v8.1` 与 `deploy/` 编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部 **9 项** Edge 微基准（含 `BenchmarkEdgeBundleVerifyAndApply-4` `41.26 µs/op`、`BenchmarkEdgeSelectDecoy-4` `17.51 ns/op, 0 allocs`、`BenchmarkEdgeBurstObserve-4` `33.47 ns/op, 0 allocs`、`BenchmarkEdgeBreakerAllowDivert-4` `442.9 ns/op, 0 allocs` 与 `BenchmarkEdgeRenderMetrics-4` `2.26 µs/op`）与 Fail-Open `<50ms` 延迟预算对照详见 [量化性能基准报告](benchmarks.md)。
- 5 格式离线场景编译器、`diff` 与 `canary` 金丝雀生成器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 预渗透策略编译器、`mitigate` 零重构虚拟补丁、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `-gauntlet` 详见 [Bridge 与 Sim 指南](bridge.md)。
- 回环控制面与 **40/40 有测 Go 包**边界详见 [系统架构与包契约](architecture.md)。
- Fail-Open 安全不变量、`-key-file`/`-policy-key-file`/`-tls-key` `0600` 强检与 `8 MiB` 策略上限详见 [安全边界与合规](../SECURITY.md)。
- 生产全栈部署与 `systemd`（含 `ExecReload`）配置详见 [构建与生产部署指南](deployment.md)。
