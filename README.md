# Ouroboros（衔尾蛇）v6.0.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐：纯 Go 零依赖 HMAC-SHA256 签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `ouroboros-bridge sign-bundle`/`verify-bundle`，先认证再解码 7 步防篡改防回滚验签与 `0600`/TOCTOU 硬化）、联邦签名包强制前置鉴权托管与集群指挥面（`GET /federation/bundle` 无锁 `atomic.Pointer` + `SIGHUP` 防回滚热重载、无锁 per-peer 健康追踪、`GET /control/cluster` `ouroboros-cluster-v1`、Console UI v6.0 纯 DOM 安全集群策略面板与 `ouroboros doctor` 可选第 8 项 `signed_bundle_audit`）、`ouroboros-edge v6.0.0` 远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新（`-policy-url`/`-policy-key-file`/`-policy-poll` 三种启动组合、304 与无 ETag 静态源 SHA-256 去重、Edge 20 族 / 全栈 80 族 OpenMetrics 与 32 条 Prometheus 告警）、自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）、Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph`）、云密钥与控制面合成诱饵套件（Vault / Consul / etcd v3，30 通道与 MITRE `T1555.006`）、`ouroboros-edge` Per-IP 自适应侦察突发自动分流、`ouroboros-bridge drift` 策略漂移 CI 审计、RFC 4511 LDAPv3 / Memcached / MySQL v10 / Docker & OCI 容器逃逸 / TLS JA4 / WebSocket / `GET /mcp` SSE / 24/7 日志轮转与 Webhook 重试 / 多节点 HMAC 联邦 / 认知摩擦 AI 网关 / 13 项 ATT&CK 离线取证 / Redis・PG・SMTP・UDP DNS・Git/S3 迷宫、离线五格式场景编译器及 CI/CD 基线回归闸门。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v6.0.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2 / v5.0 / v5.1 / v5.2 / v5.3` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v6.0.0`**，**30/30 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v6.0.0` | 核心主动防御循环蜜罐、联邦签名包发布节点、集群指挥面、部署安全自检（`ouroboros doctor`）与离线取证 CLI：**v6.0.0 新增 `-bundle-file`/`-bundle-key-file` 签名策略包校验托管、强制前置 HMAC 鉴权的 `GET /federation/bundle`（无锁 `atomic.Pointer` + `SIGHUP` 防回滚幂等热重载）、无锁 per-peer 健康追踪、`GET /control/cluster`（`ouroboros-cluster-v1`，先 `authorize` 再算弱 ETag `304`）、Console UI v6.0 纯 DOM 安全「联邦集群与策略面」面板（`BEGIN/END CLUSTER PLANE MODULE` 零 `innerHTML`/零 `.style.`）及 `ouroboros doctor` 可选第 8 项 `signed_bundle_audit`（`<24h` 轮换预警，默认 7 项 100% 兼容）**；覆盖 `GET /control/attack-graph` 纯 SVG 5 层攻击拓扑、云密钥与控制面合成诱饵（`C6`: Vault / Consul / etcd v3，`ChannelVault=28`/`ChannelConsul=29`/`ChannelEtcd=30`，`T1555.006`）、RFC 4511 LDAPv3（`-ldap-listen`）、Memcached（`-memcached-listen`）、MySQL v10（`-mysql-listen`）、Docker/OCI 容器 API（C5）、原生 HTTPS/WSS 与被动 TLS JA4（`-tls-listen`）、WebSocket（`ChannelWebSocket=23`）、HTTP REST + MCP SSE + GraphQL + `DiagWorkflow` + 云 IMDS/K8s + 深度 Git/S3 + 合成 AI 网关/RAG + SSH HASSH + Redis/PG/SMTP/UDP DNS、多节点 HMAC 联邦网（`-fed-*`）、离线全链路取证（**13 项 MITRE ATT&CK** + JA4）、24/7 自动轮转日志与 Webhook 重试、**30 通道** HoneyToken、`CampaignMeter`、OCSF `2004` (`v6.0.0`) / STIX 2.1 / Sigma v2 & IOC 导出 / SSE `/control/verdicts/stream` 与 **原生 OpenMetrics `GET /control/metrics`（60 指标族、66 条低基数时间序列）** |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v6.0.0` | 预渗透到动态防御策略、联邦集群拓扑编译、策略漂移 CI 审计与 **v6.0.0 签名分发包签发/验签器**：**v6.0.0 新增 `sign-bundle`（签名前强检 `edge.LoadPolicyBytes` 与可选 `scene.Compile`，支持 `-plan`/`-scenario`/`-key-file`/`-out`/`-revision`/`-issuer`/`-ttl`，原子 `0644` 落盘或 `-` stdout）与 `verify-bundle`（`-in`/`-key-file`/`-min-revision`/`-json`，严格退出码 `0`=合法 / `1`=篡改过期回滚载荷非法 / `2`=参数或密钥权限错误）**；保留 `compile`（6 规则 `TruthGate` + `UAFG v1.0` + Edmonds-Karp 最小割 + 4+1 产物含 `-nodes` `federation-mesh.json`）、`drift` 漂移审计、`diff -retire-out`、`preflight` 8 项闸门与 `feedback` 闭环 |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v6.0.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**：**v6.0.0 新增远程签名策略拉取与防回滚原子热更新（`-policy-url` / `-policy-key-file` / `-policy-poll`；支持纯 `-plan` / 纯 `-policy-url` Fail-Open 起步 / 混合兜底热覆盖；6 行纯 stdlib HMAC 零依赖 `internal/federation` 对接联邦端点或静态源；`If-None-Match` `304` 与无 ETag SHA-256 静默去重；`StrictGreater` 防回滚与篡改拒收 Fail-Safe 保旧策略；Edge OpenMetrics 扩展至 20 指标族 / 20 序列 1:1 同源）**；保留 Per-IP 自适应侦察突发自动分流（`BurstTracker`, `36.25 ns/op, 0 allocs`）、`X-Vault-Token`/`X-Consul-Token` 提取、原生 HTTPS 终结 `-tls-listen`、16 节点 0-alloc 一致性哈希诱饵池（`19.15 ns/op`）、L3/L4 自适应 Tarpit（`<= 5s`）、`atomic.Pointer[Policy]` 零停机热重载、`300s` 零分配熔断器、`VerdictCache` + SSE 与回环 `/edge/{stats,metrics,reload}` |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v6.0.0` | 离线 **五格式**场景编译器与语义 Diff 工具（`ParseAuto` `4 MiB` 上界支持 OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法零正则 HTTP Access Log / 纯文本路由清单，保留路径防冲突、纯词法 `{id}` 归一化、`scene.Compile()` `<= 32 KiB` 强检与 `ouroboros-forge diff` 语义差异对比退出码 `0`/`1`/`2`） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v6.0.0` | 纯 Go 多 Worker 并发基准、**CI/CD 回归闸门**与 **5 原型自主攻击演练场**仿真器：支持 **`-gauntlet`**（`internal/adversary` 本地全真回环 5 原型 + 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze` 输出 `ouroboros-gauntlet-v1` Text/JSON/Markdown 计分卡）以及默认全开 **18 项专项**并发快测与 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 回归闸门 |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐（含纯 Go 签名策略/场景分发包与集群指挥面、Console UI v6.0 集群策略面板与纯 SVG 5 层攻击拓扑图谱、自主攻击智能体 5 原型对抗演练场、云密钥控制面 Vault/Consul/etcd v3 合成诱饵套件、RFC 4511 LDAPv3 / Memcached / MySQL v10 / Docker & OCI 容器逃逸诱捕面、`ouroboros doctor` 7+1 项部署安全与 OpSec 自检、原生 TLS JA4、RFC 6455 WebSocket 与 `GET /mcp` SSE、24/7 日志自动轮转与 Webhook 重试、多节点 HMAC 联邦网、认知摩擦与合成 AI 网关/RAG、离线 13 项 ATT&CK 取证引擎、Redis/PostgreSQL/ESMTP SMTP/UDP DNS 与深度 Git/S3 循环迷宫）、离线五格式场景编译器、支持远程签名策略防回滚热更新/突发自动分流/原生 TLS/多诱饵池的 Fail-Open 边缘代理、预渗透动态防御与策略签名/漂移编译器、原生 **80 族 OpenMetrics** 总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实云密钥库/控制面、真实企业目录/缓存、真实容器引擎、真实邮件中继、真实推理模型或反击武器** | 纯内存确定性合成状态，零真实 Vault/Consul/etcd 密钥或集群回连、零真实目录/AD 域控、零共享缓存状态污染（Memcached 写操作严格 `16 KiB` 内存黑洞吸收）、零真实容器/Docker Socket、零真实 LLM 推理、零外发邮件（SMTP `DATA` 严格 `32 KiB` 内存黑洞接收，永不外发/落盘）、无真实 MySQL/PostgreSQL/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、演练场 100% 限于本地回环 `127.0.0.1:0`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v6.0.0）

### 1. v6.0.0 核心跃迁：签名策略分发闭环、集群指挥面与边缘防回滚热更新
详见权威手册 **[签名策略分发与集群指挥面手册](docs/signed-bundles-and-cluster-plane.md)**：
- **纯 Go 零依赖签名策略/场景分发包（`internal/bundle`, 包 #30 + `ouroboros-bridge sign-bundle` / `verify-bundle`）**：Layer-0 纯 Go 1.22 stdlib 叶包（零 `internal/*`、零 `regexp`、零 `os/exec`），定义严格 13 字段 `ouroboros-bundle-v1` 信封、内容寻址 `bundle_id`（`bndl-...`）与非敏感 `key_id`（`kid-...`）、域分离规范化 HMAC-SHA256 签名串、先认证再解码 7 步 Fail-Closed 验签顺序、6 个哨兵错误及 `0600`/`os.Lstat`/`os.SameFile` 防 TOCTOU 原子读写；`ouroboros-bridge` 新增 `sign-bundle` 与 `verify-bundle`（严格退出码 `0`/`1`/`2`）；实测 Bench #60 `BenchmarkBundleSignVerify` **`31.96 µs/op`**、Fuzz #29 `FuzzBundleVerify`。
- **联邦签名包托管、集群指挥面与 Doctor 第 8 项审计（`internal/federation` + `internal/console` + `cmd/ouroboros` + `internal/doctor`）**：`*federation.Hub` 新增**强制前置 HMAC 鉴权**的 `GET /federation/bundle`（`X-Ouroboros-Fed-Timestamp` + `X-Ouroboros-Fed-Sig`，未授权 401 零 ETag 泄露）、无锁 `atomic.Pointer` 托管与 `SIGHUP` 防回滚幂等热重载、无锁 per-peer 健康追踪与 `ClusterSummary()`；`internal/console` 零耦合新增 `GET /control/cluster`（`ouroboros-cluster-v1`，先 `authorize` 再取状态与弱 ETag `304`）与 **Console UI `OUROBOROS v6.0`** 纯 DOM 安全「联邦集群与策略面」标签页（`BEGIN/END CLUSTER PLANE MODULE`，静态审计零 `innerHTML`/零 `.style.`/零内联事件）；`ouroboros doctor` 新增可选第 8 项 `signed_bundle_audit`（`<24h` 轮换预警，默认未指定时严格保持原 7 项 100% 兼容）。
- **`ouroboros-edge v6.0.0` 远程签名策略拉取与防回滚原子热更新（`internal/edge/puller.go` + `proxy.go`）**：100% 兼容 `-plan`，新增 `-policy-url` / `-policy-key-file` / `-policy-poll` 三种启动组合（纯 `-plan` / 纯 `-policy-url` Fail-Open 起步 / 本地兜底+远程热覆盖）；以 6 行纯 stdlib HMAC 对接联邦端点并透明兼容静态 HTTP 源，支持 `If-None-Match` `304` 与无 ETag SHA-256 静默去重；`Proxy.ApplyBundleBytes` 在 `reloadMu` 内执行 `StrictGreater` 防回滚与篡改拒收保旧策略不变量（数据面 `ServeHTTP` 完全无锁、网络 I/O 全在锁外）；Edge OpenMetrics 新增 `#18..#20` 至 **20 族 / 20 序列**（全栈 **80 族 / 86 序列**，仍维持 `1 alloc/op`），`deploy/prometheus/alerts.yml` 新增 `OuroborosEdgeBundleRejected` 与 `OuroborosEdgeBundleSyncError` 至 **32 条告警**；实测 Bench #61 `BenchmarkEdgeBundleVerifyAndApply` **`40.95 µs/op`**、Fuzz #30 `FuzzEdgeBundleApply`。

### 2. 自主攻击智能体 5 原型对抗演练场与纯 SVG 交互式 5 层攻击拓扑图谱
详见权威手册 **[自主攻击演练场与攻击拓扑图谱手册](docs/adversarial-gauntlet-and-graph.md)**：
- **自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：100% 本地回环（`127.0.0.1:0`）拉起真实 `site.New` + `console.New` + `edge.NewProxy` + 全部 7 个有线协议诱饵 + Mock Prod Origin，顺序跑通 `artex_swarm`、`cloud_pivot`、`data_exfil`、`stealth_ai_agent` 与 `benign_prod`（含 3 类独立 Fail-Open 故障注入），经 `store.Close()` 排空日志后由 `forensics.Analyze` 离线核验产出 `ouroboros-gauntlet-v1` 三格式计分卡。v6.0.0 真机实测：**`80.31 ms`**、**`Grade = A+`**、`AttackRecall = 1.0000`、`BenignFPR = 0.0000`、`FailOpenRecoveryRate = 1.0000`、`CrossProtocolAttributionRate = 1.0000`、`MTTD = 1.06 ms`、`MTTC = 5.71 ms`、覆及 **12 项 ATT&CK** 与 **22 通道**、`BenchmarkAdversaryScorecardRender` **`74.61 µs/op`**。
- **Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph` + `internal/console/`）**：基于单次 `Store.SnapshotSince` 确定性投影 **5 层泳道（`Campaign → Worker → Protocol (19 类) → HoneyToken Channel → MITRE (13 项) / Verdict (L1..L4)`）**，鉴权前置 + 零 goroutine `120 req/10s` 限流 + 查询域弱 ETag `304` + 猩红虚线跨 Worker 回兑高亮 + 离线 ARTEX 16 步回放实时投影，零 `http://`/零内联 `style`/零 `innerHTML`/零 `<foreignObject>`；实测 `BenchmarkConsoleAttackGraph` **`313.45 µs/op`**。

### 3. 云密钥控制面合成诱饵、Edge Per-IP 突发自动分流与 Bridge 策略漂移 CI 审计
详见权威手册 **[云密钥控制面、Edge 突发分流与 Bridge 漂移手册](docs/secrets-plane-and-drift.md)**：
- **云密钥与控制面合成诱饵套件（`C6`: Vault / Consul / etcd v3，`internal/site/secrets_plane.go`）**：12 条纯内存世界品牌化端点，包含 `ChannelVault = 28`、`ChannelConsul = 29`、`ChannelEtcd = 30`（全仓 **30 通道**）；`Site` 与 `Edge` 双端支持 `X-Vault-Token` / `X-Consul-Token` 跨面回兑；离线取证覆盖 MITRE ATT&CK 第 13 项 **`T1555.006`**；实测 `BenchmarkSiteSecretsPlane` **`30.12 µs/op`**。
- **`ouroboros-edge` Per-IP 自适应侦察突发自动分流（`internal/edge/burst.go`）**：4096 上限侵入式 O(1) LRU + `math/bits.Mul64` 128 位双窗滑窗（实测 **`36.25 ns/op, 0 allocs`**），Allowlist 与 `alert-only` 免疫 + `Breaker` 熔断闸门。
- **`ouroboros-bridge drift` 策略漂移与覆盖率 CI 审计（`internal/bridge/drift.go`）**：零 `internal/edge` 导入，`Lstat` + `SameFile` 防符号链接，输出 `ouroboros-drift-v1`（退出码 `0`/`1`/`2`），实测 `BenchmarkBridgeDrift` **`375.00 µs/op`**。

### 4. RFC 4511 LDAPv3、Memcached、MySQL v10、Docker/OCI 容器逃逸、TLS JA4、WebSocket、联邦与 13 项 ATT&CK 取证
详见权威手册 **[数据面、目录/缓存与邮件凭据诱捕手册](docs/data-decoys.md)**、**[MySQL、容器 API 与 Doctor 自检手册](docs/mysql-container-and-doctor.md)**、**[TLS JA4、WebSocket 与 24/7 韧性手册](docs/tls-ja4-and-websocket.md)** 与 **[联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)**：
- **全协议有线与云原生诱捕面**：LDAPv3（`-ldap-listen`, `1.69 µs/op`, `T1087.002`）、Memcached（`-memcached-listen`, `335.1 ns/op, 3 allocs`）、MySQL v10（`-mysql-listen`, `109.3 ns/op, 2 allocs`）、Docker/OCI 容器 API（C5 8 端点、`T1610`）、原生 TLS JA4（`716.3 ns/op, 4 allocs`）、RFC 6455 WebSocket（`108.4 ns/op, 1 alloc`）、`GET /mcp` 3 帧 SSE、ESMTP/SMTP、Redis RESP2/RESP3、PostgreSQL v3.0、UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、合成 AI 网关/RAG 与 SSH HASSH。
- **24/7 韧性与离线取证**：`0600` 原子日志自动轮转 + Webhook 退避重试；8192/10m 零分配联邦合并表（`48.80 ns/op, 0 allocs`）；`ouroboros forensics` 流式解析 native JSONL 与 OCSF v1.1.0 `2004`（`v6.0.0`，实测 **`33.45 MB/s`**），覆盖全部 **13 项 MITRE ATT&CK** 与 4 种输出格式。

### 5. 全栈 30 通道矩阵、Console UI v6.0、80 族 OpenMetrics（86 序列）、32 条告警与 21 包 61 项实测基准
- **Console UI v6.0 实时态势、攻击拓扑与集群指挥台**：严格 SHA-256 CSP、零外链零内联；顶部主导航涵盖 6 大视图——「战役态势 / 攻击拓扑图谱 / 主动防御信号 / 遥测事件流 / **联邦集群与策略面（`/control/cluster`）** / 边界与 Sink」；16 格 4×4 协议态势条、实时 SSE 裁决流、一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV 与 OpenMetrics 预览抽屉（**60 族 / 66 序列**）。
- **零依赖原生 OpenMetrics（80 族 / 86 序列）与 32 条 Prometheus 告警**：`GET /control/metrics` 冻结 **60 指标族 / 66 序列**（`887.3 ns/op, 2 allocs/op`），`GET /edge/metrics` 扩展至 **20 指标族 / 20 序列**（`2.42 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **32 条告警规则（17+5+10）**。
- **30/30 有测 Go 包、全仓 30 个原生 Go `func Fuzz*`（跨 20 包）与 21 包 61 项微基准**：`ouroboros-sim v6.0.0` 全开 **18 项专项** 100% 通过（`ops_per_sec = 5,353.30 req/s`、`avg_est_adcr = 4,392.48×`），`-gauntlet` 5 原型对抗演练场实测 **`80.31 ms` / `Grade = A+`**（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 5 原型演练智能体)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (Vault/Consul/etcd / Docker & OCI / Cloud IMDS & K8s / Git & S3 / AI Gateway)"]
        W2["Worker B (WebSocket / MCP SSE / GraphQL / DiagWorkflow)"]
        W3["Worker C (SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略编译、签名分发、漂移审计与 Doctor 自检层 (v6.0.0)"]
        BR["ouroboros-bridge v6.0.0 (compile -nodes / preflight / drift / sign-bundle / verify-bundle)"]
        FG["ouroboros-forge v6.0.0 (5格式含 HAR/AccessLog + diff 退出码 0/1/2)"]
        DOC["ouroboros doctor (默认7项 + 可选第8项 signed_bundle_audit, 60族 + 防SSRF)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v6.0.0"]
        EP["4阶段管线 + BundlePuller远程防回滚热更新 + BurstTracker + 16节点池 + Tarpit"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 20族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Breaker 熔断 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v6.0.0 核心引擎 (Go 1.22 纯标准库 · 30/30 有测包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / C6 云密钥面(Vault/Consul/etcd) / C5 容器 API / WebSocket / MCP SSE"]
        D["协议诱捕面 (-ssh/-redis/-pg/-mysql/-ldap/-memcached/-smtp/-dns-listen)"]
        FED["联邦网与签名包发布 Hub (-fed-listen / -bundle-file + SIGHUP 热重载 + Peer 健康追踪)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 30通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 认知摩擦 L0-L3 / 30通道全协议归因 / 256槽环)"]
        C["回环控制与 Console UI v6.0 :8081 (/control/cluster + 纯SVG 5层图谱 + SSE + metrics 60族)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        FED -->|"ClusterSummary + Bundle 元数据"| C
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / 离线取证 / 24/7 Sink 与对抗演练 CI"]
        PROM["Prometheus + 32条告警规则 (80族/86序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (-log-max-bytes / -log-max-backups 0600, JSONL|OCSF v6.0.0)"]
        FOR["ouroboros forensics (13项 MITRE ATT&CK + JA4 -> MD/JSON/Sigma/CSV)"]
        WH["Signed Webhook v2 (-webhook, 50ms/150ms 最多2次重试)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 + Sigma v2 + IOC JSON/CSV)"]
        SIM["ouroboros-sim v6.0.0 (18项快测 + -gauntlet 5原型演练场 + 30 Fuzz + 61 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"signed-bundle.json (ouroboros-bundle-v1)"| FED
    FED -->|"GET /federation/bundle (前置HMAC鉴权 + ETag 304)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略/签名包 + 实时60族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"TCP SSH/Redis/PG/MySQL/LDAP/Memcached/SMTP + UDP DNS"| D
    EP -->|"L3/L4 与突发静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列 + 0600 原子轮转"| J
    J -->|"离线流式取证"| FOR
    E -->|"256 异步队列 + 退避重试"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"18项快测 + 5原型回环对抗 + 离线取证计分卡"| EP
```

---

## 5 分钟快速上手

### 1. 构建全部 5 枚零依赖二进制（要求 Go 1.22+）

```bash
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v6.0.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v6.0.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告（含纯 SVG 攻击拓扑与集群视图）

```bash
./ouroboros demo -out observation.html
```

### 3. 签发签名策略包、执行 Doctor 8 项审计并启动核心与联邦分发节点

```bash
umask 077 && openssl rand -hex 32 > ./console.key && openssl rand -hex 32 > ./fed.key && openssl rand -hex 32 > ./bundle.key
chmod 0600 ./console.key ./fed.key ./bundle.key

# 编译预渗透产物、签发 HMAC-SHA256 策略包并离线强验签（退出码 0/1/2）
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json -nodes dmz-node-a,dmz-node-b -out ./out/defense
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json

# 上线前执行全套 8 项安全与 OpSec 自检（默认 7 项 + 可选第 8 项 signed_bundle_audit）
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file ./console.key -fed-key-file ./fed.key \
  -bundle-file ./out/signed-bundle.json -bundle-key-file ./bundle.key

./ouroboros check -scenario config/presets/k8s-platform-ops.json -epoch-interval 1h -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5

./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 \
  -memcached-listen 127.0.0.1:11211 \
  -dns-listen 127.0.0.1:5353 \
  -smtp-listen 127.0.0.1:2525 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -log-max-bytes 52428800 \
  -log-max-backups 5 \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后可立即执行实时回环探测验证 **60 族** OpenMetrics 与 **`421 StrictAuthority`**，并通过 `/control/cluster` 观测集群与签名包状态：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json

curl -sS -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/cluster | jq .
```

终端同时打印仅限本机访问的 **Console UI v6.0** 链接（含「**联邦集群与策略面**」面板、「纯 SVG 交互式 5 层攻击拓扑图谱」、16 格 4×4 协议态势条、联邦来源徽标、STIX/Sigma/IOC 一键导出与 **60 族 / 66 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 五格式 Forge、Bridge 漂移审计、远程签名拉取 Edge、5 原型对抗演练场、30 Fuzz 与 61 基准

```bash
# 1) 从 HAR 1.2（零密钥剥离）或 Access Log 离线编译场景并语义对比（退出码 0/1/2）
./ouroboros-forge compile -input internal/forge/testdata/sample.har -domain corp-api.internal -enable-org-mesh -out ./har-scene.json
./ouroboros-forge compile -input internal/forge/testdata/sample-access.log -domain corp-api.internal -enable-org-mesh -out ./log-scene.json
./ouroboros-forge diff -old ./har-scene.json -new ./log-scene.json -json

# 2) 执行 8 项 Preflight 与 Drift 漂移审计
./ouroboros-bridge preflight -dir ./out/defense -json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -json

# 3) 启动支持远程签名策略防回滚热更新、Per-IP 突发自动分流与多诱饵池的边缘代理（20 族 OpenMetrics）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -tls-listen 127.0.0.1:8445 \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense \
  -policy-url http://127.0.0.1:8444/federation/bundle \
  -policy-key-file ./bundle.key -policy-poll 15s \
  -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 4) 离线全链路取证与 13 项 MITRE ATT&CK 映射
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md

# 5) 自主攻击智能体 5 原型对抗演练场（Text / JSON / Markdown 计分卡）
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 6) v6.0.0 全栈 18 项专项快测并发回归与 CI/CD 基线闸门（-baseline-out / -compare）
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 7) 30/30 包竞态回归、21 包 61 项微基准与全仓 30 个原生 Go func Fuzz*（跨 20 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...
go test -fuzz=FuzzBundleVerify                   -fuzztime=5s ./internal/bundle
go test -fuzz=FuzzEdgeBundleApply                -fuzztime=5s ./internal/edge
go test -fuzz=FuzzAdversaryOptionsAndScorecard   -fuzztime=5s ./internal/adversary
go test -fuzz=FuzzConsoleAttackGraphQuery        -fuzztime=5s ./internal/console
go test -fuzz=FuzzEdgeBurstTracker               -fuzztime=5s ./internal/edge
go test -fuzz=FuzzSecretsPlaneRequest            -fuzztime=5s ./internal/site
go test -fuzz=FuzzLDAPBERParser                  -fuzztime=5s ./internal/ldapdecoy
go test -fuzz=FuzzMemcachedParser                -fuzztime=5s ./internal/memcacheddecoy
go test -fuzz=FuzzMySQLWireProtocol              -fuzztime=5s ./internal/mysqldecoy
go test -fuzz=FuzzContainerAPIRequest            -fuzztime=5s ./internal/site
go test -fuzz=FuzzTLSClientHelloJA4              -fuzztime=5s ./internal/tlsfp
go test -fuzz=FuzzWSFrameParser                  -fuzztime=5s ./internal/site
go test -fuzz=FuzzExtractRawToken                -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken                 -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario                -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser                  -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor           -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest               -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope             -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest                -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket                  -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH          -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser                -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol                 -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzSMTPWireParser                 -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzForgeParseAuto                 -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog      -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad                 -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle            -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview                   -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、Docker/OCI C5、Vault/Consul/etcd v3 云密钥控制面 C6 12 端点、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/{models,chat/completions,files}` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **30 通道** `1..30`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、`container_escape_attempt`（`POST /containers/create`）、Vault/Consul 路径穿越或畸形 etcd 载荷（`vault_path_probe`/`consul_kv_probe`/`etcd_probe`）、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、MySQL v10、LDAPv3、Memcached、ESMTP/SMTP、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / Vault (`X-Vault-Token`) / Consul (`X-Consul-Token`) / etcd / WebSocket / Container API / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / ESMTP/SMTP / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、`container_escape_attempt`（`POST /containers/create`）、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/Vault/Consul/etcd/WebSocket/Container API/AI 网关 ↔ Redis/PostgreSQL/MySQL/LDAPv3/Memcached/SMTP/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain`、在 Console UI v6.0 攻击拓扑图谱中以猩红虚线高亮并经 HMAC 联邦同步至全集群。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含容器逃逸深度推进与 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap` 并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v6.0.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker 演练 HTML（含 Console UI v6.0 离线纯 SVG 攻击拓扑与集群视图） | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| `ouroboros doctor` | 执行默认 7 项 + 可选第 8 项 `signed_bundle_audit` 部署安全、OpSec、密钥、TLS、策略、签名包与回环 Console（**60 族**）审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、**`-bundle-file`**、**`-bundle-key-file`**、`-live-console`、`-json` |
| `ouroboros serve` | 启动全协议 HTTP/TLS JA4/有线诱捕面、多节点 HMAC 联邦与签名包托管（`GET /federation/bundle` + `SIGHUP` 热重载）、**Console UI v6.0 回环台（`/control/cluster` 集群指挥面 + `/control/attack-graph` 5 层拓扑 + 60 族 `/control/metrics` 及 Sigma/IOC 导出）**与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-tls-listen`、`-tls-cert`、`-tls-key`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-mysql-listen`、`-ldap-listen`、`-memcached-listen`、`-smtp-listen`、`-dns-listen`、`-fed-listen`、`-fed-peers`、`-fed-key-file`、`-node-id`、**`-bundle-file`**、**`-bundle-key-file`**、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v6.0.0`）日志、执行 **13 项 MITRE ATT&CK**映射 + 全协议/JA4 识别并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）与语义 `diff`（`v6.0.0`） | `compile -input [-format auto\|openapi\|swagger\|har\|accesslog\|routes] ...`；`inspect -input [-format] [-json]`；`diff -old -new [-json]`；`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v6.0.0`：**远程签名策略拉取与 `StrictGreater` 防回滚热更新**、Per-IP 突发自动分流、原生 `-tls-listen` HTTPS 终结、多诱饵池 `1..16`、L3/L4 自适应 Tarpit、零停机热重载与 **20 族** `/edge/metrics`） | `-listen`、`-tls-listen`、`-tls-cert`、`-tls-key`、`-origin`、`-decoy <url[,url...]>`、`-plan`、**`-policy-url`**、**`-policy-key-file`**、**`-policy-poll`**、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-tarpit-min`、`-tarpit-max`、`-auto-divert-burst`、`-auto-divert-window`、`-auto-divert-ttl`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场与 `-nodes` 联邦拓扑）、差异合并退场、8 项 `preflight`、`drift` 漂移 CI 审计、**`sign-bundle`/`verify-bundle` 签名策略包工作流（`0`/`1`/`2`）**与遥测 `feedback`（`v6.0.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-nodes] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`drift -plan -scenario [-governance] [-json]`；**`sign-bundle -plan -key-file -out -revision [-scenario] [-issuer] [-ttl]`**；**`verify-bundle -in -key-file [-min-revision] [-json]`**；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行 5 原型自主攻击演练场（`-gauntlet`），或默认进程内/现网 HTTP **18 项专项**并发回归与 CI/CD 基线回归闸门（`v6.0.0`） | `-gauntlet`、`-gauntlet-format text\|json\|markdown`、`-gauntlet-out`、`-gauntlet-seed`；默认快测参数 `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`..`-secrets-plane`、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v6.0.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、签名策略包先认证后解码与防回滚不变量、`/federation/bundle` 与 `/control/cluster` 鉴权前置红线、Console UI v6.0 CSP 审计、OpenMetrics **80 族**低基数红线与全仓 **30 个原生 Go `func Fuzz*`** 验证。 |
| [docs/signed-bundles-and-cluster-plane.md](docs/signed-bundles-and-cluster-plane.md) | **v6.0.0 权威技术手册**：纯 Go 零依赖签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `ouroboros-bridge sign-bundle`/`verify-bundle`）、联邦签名包托管与集群指挥面（`GET /federation/bundle`、`GET /control/cluster`、Console UI v6.0、`ouroboros doctor` 可选第 8 项 `signed_bundle_audit`）与 `ouroboros-edge v6.0.0` 远程拉取及防回滚原子热更新（20 Edge 指标 / 32 条告警）。 |
| [docs/adversarial-gauntlet-and-graph.md](docs/adversarial-gauntlet-and-graph.md) | v5.3.0 权威技术手册：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`、`ouroboros-gauntlet-v1` 计分卡与 3 类 Fail-Open 故障注入）与 Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph`、`ouroboros-graph-v1`、猩红虚线跨 Worker 高亮、7 大 CSP 红线与离线 ARTEX 16 步回放投影）。 |
| [docs/secrets-plane-and-drift.md](docs/secrets-plane-and-drift.md) | v5.2.0 权威技术手册：Vault/Consul/etcd v3 云密钥控制面合成诱饵（12 端点、通道 `28..30`、`X-Vault-Token`/`X-Consul-Token`、路由隔离证明、`T1555.006` 防误归类）、`ouroboros-edge` Per-IP 突发自动分流（4096 O(1) LRU + 128 位 `bits.Mul64`）与 `ouroboros-bridge drift` 策略漂移 CI 审计（`ouroboros-drift-v1`）。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面、目录/缓存与邮件凭据诱捕手册：Redis RESP2/RESP3（`internal/redisdecoy`）、PostgreSQL v3.0（`internal/pgdecoy`）、RFC 5321/4954 ESMTP/SMTP（`internal/smtpdecoy`, `ChannelSMTP=22`）、RFC 4511 LDAPv3 ASN.1 BER 目录诱饵（`internal/ldapdecoy`, `ChannelLDAP=26`）与 Memcached ASCII 缓存诱饵（`internal/memcacheddecoy`, `ChannelMemcached=27`）。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | MySQL、容器 API 与 Doctor 自检权威手册：纯 Go MySQL Protocol v10 诱饵（`internal/mysqldecoy`, `ChannelMySQL=24`）、Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 8 端点、`ChannelContainerAPI=25`、MITRE `T1610`）与 `ouroboros doctor` 部署安全与 OpSec 自检审计引擎（默认 7 项 + v6.0.0 可选第 8 项 `signed_bundle_audit`）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、`WrapListener`/`prefixConn`/`ConnContext`、RFC 6455 WebSocket（`ChannelWebSocket=23`）、`GET /mcp` 有界 3 帧 SSE、24/7 日志自动轮转、Webhook 退避重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v6.0.0` 权威指南：远程签名策略拉取与 `StrictGreater` 防回滚热更新（`BundlePuller`）、Per-IP 突发自动分流（`BurstTracker`）与 `X-Vault-Token`/`X-Consul-Token` 验签、原生 `-tls-listen` HTTPS 终结、多诱饵一致性哈希高可用池（`1..16` 节点 + 5s 冷却故障转移）、L3/L4 自适应分流 Tarpit（`<= 5s`）、零停机原子策略热重载与 **20 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v6.0.0` 权威指南：5 格式离线摄入（OpenAPI / Swagger / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`ouroboros-forge diff` 语义对比（`0`/`1`/`2`）与 `FuzzForgeParseHARAndAccessLog`。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v6.0.0` 权威指南：`sign-bundle`/`verify-bundle` 签名策略包工作流、`compile -nodes` 零密钥联邦拓扑 `federation-mesh.json`、8 项 `preflight`、`drift` 策略漂移与覆盖率 CI 审计（`0`/`1`/`2`）与 `ouroboros-sim` 全开 **18 项专项快测 + `-gauntlet` 5 原型对抗演练场及 `-baseline-out`/`-compare` 回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、`GET /federation/bundle` 签名包托管与无锁 Peer 健康追踪、认知摩擦自适应、合成 AI 网关/RAG 与 **13 项 MITRE ATT&CK**离线取证。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2 / IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v6.0.0 可观测性与编排手册**：`/control/metrics`（**60 族 66 序列**）、`/edge/metrics`（**20 族 20 序列**）、**Console UI v6.0（6 大视图含 `/control/cluster` 集群面板与纯 SVG 5 层攻击拓扑图谱）**、`deploy/` 生产编排（**32 条 Prometheus 告警**）、`ouroboros doctor` 发布前自检与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v6.0.0 量化基准报告**：实测硬件元数据、可复现命令、**21 包 61 项微基准**、`ouroboros-sim v6.0.0` 全开 **18 项快测**实测（`5,353.30 req/s`、`ADCR = 4,392.48×`）与 **`-gauntlet` 5 原型对抗计分卡真机实测（`80.31 ms`、`Grade = A+`）**。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**30/30 有测 Go 包**与严格无环 Import DAG、三级锁序、Console UI v6.0、**80 族 OpenMetrics** 与 OCSF `2004` (`v6.0.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**30 通道** 4 形态 HoneyToken、认知摩擦自适应、全协议诱捕路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-bundle-file`/`-bundle-key-file`、Edge `-policy-url`/`-policy-key-file`/`-policy-poll`、Bridge `sign-bundle`/`verify-bundle`、`-gauntlet`、`ouroboros doctor`）、4 套预设、`deploy/` 编排与 `v1.0..v5.3 -> v6.0.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v6.0.0` **18 项快测 + 5 原型 `-gauntlet` 演练场**、**21 包 61 项微基准**与全仓 **30 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v6.0.0 全量落地矩阵**（含纯 Go 签名策略分发包、联邦集群指挥面与边缘远程防回滚热更新已交付于 v6.0.0 状态标定）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
