# Ouroboros v6.1.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v6.1.0** 的系统拓扑、**31/31 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含 v6.1.0 新增第 31 包纯 Go AMQP 0-9-1 二进制协议诱饵 `internal/amqpdecoy`、新增 C7 合成 Elasticsearch/OpenSearch 搜索集群诱饵与 `Authorization: ApiKey` 提取的 `internal/site`、双端支持 `Authorization: ApiKey` 提取的 `internal/edge`、扩至 14 项 ATT&CK 新增 `T1530` 的 `internal/forensics`、扩至 62 族指标与 21 协议/14 ATT&CK 图谱及 18 协议卡 Console UI `OUROBOROS v6.1` 的 `internal/console`、期望 62 族的 `internal/doctor`、8 路有线诱饵演练包 `internal/adversary` 以及 Layer-0 纯 stdlib 叶包 `internal/bundle`/`internal/tlsfp`/`internal/federation`/`internal/forensics`）、三级锁序与独立扁平锁、锁外 WebSocket `Hijack()` / 24/7 后台日志轮转模型、有界内存常数上界，以及遥测事件、认知摩擦自适应与 `CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v6.1.0"`**）、Signed Webhook v2、STIX 2.1、Sigma v2 YAML & IOC JSON/CSV 导出、SSE `GET /control/verdicts/stream`、`GET /control/attack-graph`（`ouroboros-graph-v1`）、`GET /control/cluster`（`ouroboros-cluster-v1`）与 Console UI `OUROBOROS v6.1`、`ouroboros-edge` 远程签名策略防回滚热更新与突发自动分流、**原生 OpenMetrics `GET /control/metrics`（62 指标族 68 序列）/ `GET /edge/metrics`（20 指标族 20 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐：集成纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 包 #31 + `-amqp-listen`，`ChannelAMQP = 31`）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`internal/site/search_decoy.go`, `C7` 5 类端点、`ChannelSearch = 32`、双端 `Authorization: ApiKey` 提取与 MITRE `#14 T1530`）、纯 Go 零依赖 HMAC-SHA256 签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `ouroboros-bridge sign-bundle`/`verify-bundle`）、联邦签名包强制前置鉴权托管与集群指挥面（`GET /federation/bundle` + `GET /control/cluster` + Console UI `OUROBOROS v6.1` + `ouroboros doctor` 7+1 项自检默认期望 62 族）、`ouroboros-edge v6.1.0` 远程签名策略拉取与防回滚原子热更新、自主攻击智能体 5 原型 **8 有线诱饵**对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）、Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（21 协议 / 14 ATT&CK）、云密钥与控制面合成诱饵套件（Vault / Consul / etcd v3，C6 12 端点、`ChannelVault=28`/`ChannelConsul=29`/`ChannelEtcd=30`）、`ouroboros-edge` Per-IP 自适应侦察突发自动分流（4096 O(1) LRU + 128 位 `bits.Mul64` 精确滑窗，0 堆分配）、`ouroboros-bridge drift` 策略漂移与覆盖率 CI 审计、纯 Go RFC 4511 LDAPv3 / Memcached / MySQL v10 / Docker & OCI 容器逃逸 / 原生 TLS JA4 / RFC 6455 WebSocket / `GET /mcp` SSE / 24/7 日志轮转与 Webhook 重试 / 多节点 HMAC 联邦网 / 认知摩擦 AI 网关 / 离线 **14 项** ATT&CK 取证 / Redis・PG・SMTP・UDP DNS・Git/S3 迷宫、离线五格式场景编译器及原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v6.1.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`、严禁连接真实 RabbitMQ/AMQP 或 Elasticsearch/OpenSearch、严禁连接真实 Vault/Consul/etcd、严禁创建真实容器、严禁污染共享缓存状态、严禁外发邮件或访问宿主机云元数据/K8s 服务账号或真实 LLM 模型，演练场 100% 限于本地回环 `127.0.0.1:0`。
2. **多端口物理与信任域隔离**：对外 HTTP/Search C7/云密钥面 C6/Docker OCI C5/WebSocket/AI 网关/迷宫诱捕面（`-listen`）、可选原生 HTTPS/WSS + TLS JA4 诱捕面（`-tls-listen`，经 `server.limited` → `tlsfp.WrapListener` 返回真实 `*tls.Conn`）、可选 **9 路协议诱捕面**（`-amqp`/`-ssh`/`-redis`/`-pg`/`-mysql`/`-ldap`/`-memcached`/`-smtp`/`-dns-listen`）、可选多节点 HMAC 联邦入站与签名包分发面（`-fed-listen`，连接槽 `32`，`POST /federation/ingest` + 强制前置 HMAC 鉴权的 `GET /federation/bundle`）、对内回环观测/集群指挥面/攻击图谱/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI `OUROBOROS v6.1`**）以及 `ouroboros-edge` HTTP/TLS 数据面与回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **12 个**敏感接口执行常时间 SHA-256 Bearer 鉴权，并可由 `ouroboros doctor -live-console` 自动化实网核验 **62 族**指标与 `421`。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP/TLS 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加 C7 Search 集群诱饵（12 保留顶级段隔离零冲突）、C6 云密钥面、AMQP 0-9-1（零队列驻留零反射）、`tlsfp.GenerateEphemeralCert`（Org `"Internal Services"`）、LDAPv3/Memcached/MySQL v10/Docker OCI C5/WebSocket/`GET /mcp` SSE、`friction.go` 四级认知摩擦、AI 网关/RAG、云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/SMTP/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零 5 词品牌泄露。
4. **严格三级锁序、独立扁平锁、锁外 I/O、无锁原子指针与严格无环 Import DAG**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**严禁跨层反向或嵌套加锁**；`federation.Hub` 签名包托管与 per-peer 健康追踪完全基于无锁 `atomic.Pointer[publishedBundle]` 与预分配原子切片 `peerStates`；Edge 侧 `BundlePuller` 所有网络 I/O 均在 `Proxy.reloadMu` 锁外完成，`reloadMu` 内绝不触碰 `breaker`/`burst`/`cache` 锁，数据面 `ServeHTTP` 完全无锁读 `p.policy.Load()`；`BurstTracker.mu` 与 `fixedWindowLimiter.mu` 均为严格独立扁平锁；代码层严守无环 DAG：**`internal/bundle` / `internal/tlsfp` / `internal/federation` / `internal/forensics` 均为 Layer-0 纯 Go 标准库叶包**，**`internal/console` 严守零 `federation`/`bundle` 依赖（经 `SetClusterProvider` 回调与值 DTO 解耦）**，**`internal/edge` 严守零 `federation` 依赖**，**`internal/engine` 仅依赖 `internal/scene`**，**`internal/bridge` 禁 import `internal/edge`/`bundle`/`federation`**，**8 个独立协议诱捕包（含 `internal/amqpdecoy`）禁 import `internal/engine`/`regexp`/`os/exec`**，**`internal/adversary` 仅由顶层 `cmd/ouroboros-sim` 导入**。
5. **非阻塞 24/7 韧性遥测、82 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 保持冻结 `62` 族 `68` 序列（Core）+ `20` 族 `20` 序列（Edge）= **`82` 族 / `88` 序列**低基数输出，配 **34 条 Prometheus 告警**；全仓 **31/31 Go 包**受 `go test -race`、**32 个原生 Go `func Fuzz*`（跨 21 包）**、**22 包 63 项微基准**与 `ouroboros-sim -gauntlet` 5 原型 8 有线端到端演练场持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架、扫描器与 5 原型 8 有线演练智能体"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (Search ES/OS C7 / Vault/Consul/etcd C6 / Docker OCI C5 / Cloud IMDS & K8s / Git & S3 / AI)"]
        W2["Worker-B (WebSocket / MCP SSE / GraphQL / DiagWorkflow / ApiKey 回兑)"]
        W3["Worker-C (AMQP 0-9-1 / SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v6.1.0"]
        EdgeProxy["ouroboros-edge (ApiKey提取 + BundlePuller防回滚热更新 + BurstTracker + -tls-listen + 16节点池 + Tarpit)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 20族, POST /reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / Breaker 熔断 / 全池不可用 Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、TLS JA4、9路协议诱捕与多节点联邦层"]
        DecoyEP["HTTP -listen & 原生 TLS -tls-listen (server.limited -> tlsfp.WrapListener *tls.Conn)"]
        ProtoEP["AMQP | SSH | Redis | PG | MySQL | LDAPv3 | Memcached | SMTP | UDP DNS"]
        FedEP["HMAC Federation Hub -fed-listen / -bundle-file (/ingest + 前置鉴权 /bundle + Peer健康)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon + WebSocket (锁外Hijack) + MCP (SSE) + GraphQL + API/Diag + Cloud + Git/S3 + AI C4 + OCI C5 + SecretsPlane C6 + Search C7"]
    end

    subgraph Core["核心确定性引擎、签名包与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Bundle["internal/bundle (Layer-0 stdlib, ouroboros-bundle-v1 7步先认证后解码)"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 32通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / 32通道全协议归因 / friction.go / 联邦8192表)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、Console UI v6.1、Doctor 自检、离线取证、演练场与离线编译器"]
        Console["internal/console (Console UI v6.1 18协议卡 + 集群面 + 21协议/14 ATT&CK 纯SVG拓扑 + 62指标族)"]
        Doctor["internal/doctor + ouroboros doctor v6.1.0 (默认7项 + 可选第8项 signed_bundle_audit, 期望62族)"]
        Prom["Prometheus + 34条告警规则 (82族/88序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics (14项 ATT&CK 含 T1530 -> MD/JSON/Sigma/CSV)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo & 离线拓扑投影)"]
        LogSink["Async Log Sink -log (-log-max-bytes / -log-max-backups 0600 轮转, OCSF v6.1.0)"]
        HookSink["Async Signed Webhook v2 -webhook (50ms/150ms 最多2次重试, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v6.1.0 (compile/preflight/drift/sign-bundle/verify-bundle)"]
        Forge["internal/forge + cmd/ouroboros-forge v6.1.0 (5格式含 HAR/AccessLog + diff)"]
        Sim["internal/adversary + cmd/ouroboros-sim v6.1.0 (20项快测 + -gauntlet 5原型8有线演练场)"]
    end

    W1 --> EdgeProxy
    W2 --> DecoyEP
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子/突发分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP -->|"ConnContext -> JA4FromContext"| SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe"| Engine
    Engine <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FedEP
    FedEP -->|"GET /federation/bundle (前置HMAC + ETag 304)"| EdgeProxy
    FedEP -->|"ClusterSummary + Bundle 元数据 (SetClusterProvider)"| Console
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    Doctor -.->|"回环62族指标 + 421 + 可选签名包审计"| ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    LogSink -->|"原生 JSONL / OCSF 2004 v6.1.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v6.1.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json"| Scene
    Bridge -->|"signed-bundle.json (ouroboros-bundle-v1)"| Bundle
    Bundle --> FedEP
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Sim -.->|"20项快测 + 5原型8有线全真回环演练"| EdgeProxy
```

---

## 3. Go 包职责与严格 Import DAG（31/31 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **31 个 Go 包（5 `cmd/` + 1 `config` + 25 `internal/`）均具备完整单元测试/集成测试覆盖（31/31）**，并严守六条反循环依赖架构红线：

1. **Layer-0 纯标准库叶包（零 `internal/*`）**：`config`、`internal/bundle`、`internal/tlsfp`、`internal/federation`、`internal/forensics`、`internal/safejson` 与 `internal/server` 严禁 import 任何 `internal/*`、`os/exec` 或第三方库；`internal/engine` 严禁 import `internal/{bundle,tlsfp,federation,forensics,doctor}`，仅依赖 `internal/scene`。
2. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge` 与 `internal/bundle`（**严格零 `internal/federation` 导入**），因此 `internal/bridge`（含 `drift.go`）绝对禁止 import `internal/{edge,bundle,federation}`；由组合根 `cmd/ouroboros-bridge` 组合 `bridge`、`bundle`、`edge` 与 `scene`。
3. **Console 指挥面零耦合边界**：`internal/console` 严守仅导入 `internal/engine` 与 `internal/replay`（**绝对禁止导入 `internal/federation` 与 `internal/bundle`**），通过 `SetClusterProvider(ClusterProvider)` 回调与值 DTO 解耦。
4. **协议诱捕器与引擎反循环**：**`internal/amqpdecoy`（v6.1.0 新增第 31 包）**、`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、`internal/ldapdecoy`、`internal/memcacheddecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy` 共 8 个协议诱捕包绝对禁止 import `internal/engine`、`regexp` 与 `os/exec`，仅依赖 Go 1.22 标准库与 `internal/scene`。
5. **Doctor 审计引擎单向无环汇聚**：`internal/doctor` 仅单向导入 `internal/{bridge,bundle,edge,federation,scene,tlsfp}`（均不反向依赖 `doctor`），严禁 import `cmd/`、`internal/engine`、`internal/console` 或 `os/exec`。
6. **自主攻击演练场顶层汇聚**：`internal/adversary` 仅由顶层 `cmd/ouroboros-sim` 导入（所有 `internal/*` 包对其入度为 `0`）。

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    BRCMD["cmd/ouroboros-bridge"]
    FGCMD["cmd/ouroboros-forge"]
    EDCMD["cmd/ouroboros-edge"]
    SIMCMD["cmd/ouroboros-sim"]
    ADV["internal/adversary (顶层演练包, 8路有线)"]
    CFG["config"]
    SJ["internal/safejson"]
    SRV["internal/server"]
    BND["internal/bundle (stdlib 叶包)"]
    TLS["internal/tlsfp (stdlib 叶包)"]
    FED["internal/federation (stdlib 叶包, 含 /bundle)"]
    FOR["internal/forensics (stdlib 叶包, 14 ATT&CK)"]
    SCN["internal/scene (32通道)"]
    ENG["internal/engine"]
    SITE["internal/site (含 C7 Search)"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    MYS["internal/mysqldecoy"]
    LDP["internal/ldapdecoy"]
    MCD["internal/memcacheddecoy"]
    AMQP["internal/amqpdecoy (v6.1.0 第31包)"]
    DNS["internal/dnsdecoy"]
    SMTP["internal/smtpdecoy"]
    DOC["internal/doctor (期望62族)"]
    RPL["internal/replay"]
    CON["internal/console (62族 + 21协议/14 ATT&CK + 零 fed/bundle)"]
    BRG["internal/bridge (零 edge/bundle 导入)"]
    FRG["internal/forge"]
    EDG["internal/edge (含 ApiKey + burst + puller, 零 fed 导入)"]

    CMD --> CFG
    CMD --> SRV
    CMD --> BND
    CMD --> TLS
    CMD --> SCN
    CMD --> ENG
    CMD --> SITE
    CMD --> SSH
    CMD --> RDS
    CMD --> PGD
    CMD --> MYS
    CMD --> LDP
    CMD --> MCD
    CMD --> AMQP
    CMD --> DNS
    CMD --> SMTP
    CMD --> FED
    CMD --> FOR
    CMD --> DOC
    CMD --> CON

    BRCMD --> BRG
    BRCMD --> BND
    BRCMD --> EDG
    BRCMD --> SCN
    BRG --> SCN

    FGCMD --> FRG
    FRG --> SCN

    EDCMD --> SRV
    EDCMD --> BND
    EDCMD --> TLS
    EDCMD --> EDG
    EDG --> BRG
    EDG --> BND
    EDG --> ENG
    EDG --> SCN

    DOC --> BRG
    DOC --> BND
    DOC --> EDG
    DOC --> FED
    DOC --> SCN
    DOC --> TLS

    SIMCMD --> ADV
    SIMCMD --> CFG
    SIMCMD --> TLS
    SIMCMD --> SCN
    SIMCMD --> ENG
    SIMCMD --> SITE
    SIMCMD --> RDS
    SIMCMD --> PGD
    SIMCMD --> MYS
    SIMCMD --> LDP
    SIMCMD --> MCD
    SIMCMD --> AMQP
    SIMCMD --> DNS
    SIMCMD --> SMTP
    SIMCMD --> FED

    ADV --> CFG
    ADV --> SCN
    ADV --> ENG
    ADV --> SITE
    ADV --> CON
    ADV --> EDG
    ADV --> FOR
    ADV --> RDS
    ADV --> PGD
    ADV --> MYS
    ADV --> LDP
    ADV --> MCD
    ADV --> AMQP
    ADV --> SMTP
    ADV --> DNS

    SCN --> SJ
    ENG --> SCN
    SITE --> ENG
    SITE --> SCN
    SITE --> TLS
    SSH --> ENG
    RDS --> SCN
    PGD --> SCN
    MYS --> SCN
    LDP --> SCN
    MCD --> SCN
    AMQP --> SCN
    DNS --> SCN
    SMTP --> SCN
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 **31/31** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **22 个包**另含 `bench_test.go` 共 **63 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`doctor`/`forensics`/`demo`/`version`）、**`-amqp-listen` 接线**、`-bundle-file`/`-bundle-key-file` 托管与 `SIGHUP` 热重载、`SetClusterProvider` 注入、全协议与联邦组合根接线 | `config`, `internal/{amqpdecoy,bundle,console,dnsdecoy,doctor,engine,federation,forensics,ldapdecoy,memcacheddecoy,mysqldecoy,pgdecoy,redisdecoy,scene,server,site,smtpdecoy,sshdecoy,tlsfp}` | `main`（`const version = "v6.1.0"`） | 零外部 CLI 框架；`doctor` 退出码 `0`/`1`/`2`；`SIGHUP` Fail-Safe 保旧包且绝不回显密钥 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 签名策略包工作流（`0`/`1`/`2`）与治理闭环 CLI | `internal/{bridge,bundle,edge,scene}` | `main`（`const version = "v6.1.0"`） | 组合根依赖 `bundle`/`edge`/`scene` 反循环；`defer clear(key)`；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译与语义 Diff CLI（`compile`/`inspect`/`diff`/`version`） | `internal/forge` | `main`（`const version = "v6.1.0"`） | `diff` 退出码 `0`=无差异、`1`=有差异、`2`=错误；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 `-policy-url`/`-policy-key-file`/`-policy-poll` 远程签名策略拉取、`-auto-divert-*`、`-tls-*`、`-decoy` 多诱饵池、`-tarpit-*` 与 `SIGHUP` 热重载 | `internal/{bundle,edge,server,tlsfp}` | `main`（`const version = "v6.1.0"`） | `-policy-url` 与 `-policy-key-file` 互为必选配对；纯 `-policy-url` Fail-Open 起步不阻断启动；优雅停机调用 `stopPuller()` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发快测（**20 项专项含 `-amqp`/`-search-decoy`**）、CI/CD 回归闸门与 `-gauntlet` 5 原型 **8 有线诱饵**自主攻击演练场 CLI | `config`, `internal/{adversary,amqpdecoy,dnsdecoy,engine,federation,ldapdecoy,memcacheddecoy,mysqldecoy,pgdecoy,redisdecoy,scene,site,smtpdecoy,tlsfp}` | `SimConfig`, `SimReport`, `ComparisonSummary`, `main`（`const version = "v6.1.0"`） | `-gauntlet` 与 `-target` 互斥退 `1`；`-baseline-out`/`-gauntlet-out` 原子 `0644` 拒符号链接 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、与 C5/C6/C7 零冲突且 OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP/TLS 多监听网络边界、连接槽限流（`limited` + `*conn.Unwrap()`）、`Endpoint.{WrapListener,ConnContext}`、`Host` 校验（`Wrap`）、超时与优雅停机 | 无 | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环；先 `limited` 再 `WrapListener` 防握手洪泛 |
| `internal/bundle` ★ | 纯 Go 1.22 标准库签名策略/场景分发包（`ouroboros-bundle-v1` 13 字段、先认证再解码 7 步验签、6 哨兵错误、`0600`/TOCTOU 原子 I/O）、`FuzzBundleVerify` 与 `BenchmarkBundleSignVerify` | **无（Layer-0 纯 Go stdlib 叶包）** | `SchemaVersion`, `SignatureAlg`, `Bundle`, `Sign`, `Verify`, `LoadKeyFile`, `ReadFile`, `WriteFileAtomic` | 严禁导入 `internal/*`/`regexp`/`os/exec`；`MaxBundleBytes=8 MiB`；密钥 `32..128 B` |
| `internal/tlsfp` ★ | 纯 Go 1.22 标准库 TLS ClientHello 36B JA4 指纹、非阻塞 `*tls.Conn` `WrapListener` + `prefixConn` + `ConnContext`、ECDSA 临时证书与 `0600`/TOCTOU PEM 加载、`FuzzTLSClientHelloJA4` 与 2 项基准 | **无（纯 Go stdlib 叶包）** | `Info`, `ParseClientHello`, `ValidJA4`, `WrapListener`, `ConnInfo`, `ConnContext`, `JA4FromContext` | 严禁导入 `internal/*`/`regexp`/`os/exec`；`Accept()` 零 I/O 返回真实 `*tls.Conn`；`MaxClientHelloBytes=16 KiB`、`5s` peek 超时 |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 联邦 Hub（`POST /federation/ingest` + 强制前置鉴权 `GET /federation/bundle`、无锁 `atomic.Pointer` 防回滚托管、无锁 per-peer 健康追踪与 `ClusterSummary()`、`FuzzFederationEnvelope` 与 2 项基准） | **无（纯 Go stdlib 叶包）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `SignBundleRequest`, `NewHub`, `Hub`, `SetBundleBytes`, `ClusterSummary` | 严禁导入 `internal/*` 与 `os/exec`；`GET /federation/bundle` 先 HMAC 再查存在性与 ETag；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证与 **14 项 MITRE ATT&CK（新增 `#14 T1530` + AMQP `T1213`）** 映射引擎（`FuzzForensicsIngest` 与 `BenchmarkForensicsAnalyze`） | **无（纯 Go stdlib 叶包）** | `Analyze`, `AnalyzeFile`, `RenderMarkdown`, `RenderJSON`, `RenderSigmaYAML`, `RenderIOCsCSV` | 严禁导入 `internal/*`、`os/exec` 与 `time.Now()`；`T1530` 严限 `search_*`/`isSearchPath` 排除 12 保留段零破坏 S3 |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**32 通道** 4 形态 HoneyToken（`1..32`，新增 `ChannelAMQP=31`/`ChannelSearch=32`，unknown=`33`）、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelAMQP`, `ChannelSearch`, `ChannelVault`, `ChannelConsul`, `ChannelEtcd`, `EpochWindow`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、全协议记账（含 `RecordAMQPProbe`, `MarkAMQPProbe`, `MarkSearchProbe`）、`sinks.go`、`friction.go`、联邦合并表、`soc_export`/`stix`/`ocsf`（**`v6.1.0`**）/`metrics.go`（**62 族**）与 4 项基准 | `internal/scene` | `Store`, `AMQPProbe`, `RecordAMQPProbe`, `Tx.MarkAMQPProbe`, `Tx.MarkSearchProbe`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`IngestFederatedVerdict` 绝不触发 `OnLocalVerdict`；零新增锁 |
| `internal/site` ★ | 对外 HTTP/**Search 集群诱饵 C7（5 类端点 + 12 保留段隔离）**/云密钥面 C6/WebSocket/Docker & OCI C5/MCP SSE/云原生/迷宫与合成 AI 网关/RAG 诱捕面（`extractToken` 支持 **`Authorization: ApiKey`**/`X-Vault-Token`/`X-Consul-Token`、**7 个 Fuzz 含 `FuzzSearchDecoyRequest` #32** 与 **9 项基准含 `BenchmarkSiteSearchDecoy` #63**） | `internal/{engine,scene,tlsfp}` | `New`, `(*Site).WithJA4Extractor`, `ParseWSFrame`, `WSFrame` | C7/C6 零真实后端/零 `os/exec`/零反射；`validSearchIndex` 排除 12 保留顶级段防 `/s3/_search` 误判；与 C4/C5/C6/4 预设零路由冲突 |
| **`internal/amqpdecoy`** ★ *(v6.1.0 新增第 31 包)* | 纯 Go AMQP 0-9-1 / RabbitMQ 二进制协议诱饵、8B 协议头与完整状态机、SASL `PLAIN`/`AMQPLAIN` 双端验签、签发 `ChannelAMQP=31`、零队列驻留跨帧扫描、**`FuzzAMQPReadFrame`（Fuzz #31）** 与 **`BenchmarkAMQPHandshakeAndGet`（Bench #62）** | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `AuthInfo`, `MintRequest`, `Frame`, `ReadFrame`, `EncodeFrame`, `ParseFieldTable`, `EncodeFieldTable`, `New`, `Serve`, `CanonicalQueues` | `MaxFramePayloadBytes=64 KiB`、`0xCE` 帧尾、`MaxFieldTableDepth=4`、`MaxFieldTableEntries=64`、`DefaultTokenChannel=31`、LIFO defer 先 `Close` 后 `OnProbe`、零输入反射 |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令矩阵、循环 `SCAN`、`ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、纯词法 SQL 路由、8 张敏感表（`ChannelPostgres=17`）、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/mysqldecoy` ★ | 纯 Go MySQL Protocol v10 线缆诱饵、11 写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`、8 张敏感表签发 `ChannelMySQL=24`、`FuzzMySQLWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `HandshakeResponse41`, `ReadPacket`, `New`, `Serve` | `MaxPacketBytes=32 KiB`（拒 `0xFFFFFF`）、`MaxConns=64`、`MaxQueries=64`、零反射、defer 先 `Close` 后 `OnProbe` |
| `internal/ldapdecoy` ★ | 纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵、签发 `ChannelLDAP=26`、写拒 `50`、StartTLS 返 `52`、`FuzzLDAPBERParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `LDAPMessage`, `ReadMessage`, `DecodeBER`, `New`, `Serve` | `MaxPacketBytes=32 KiB`、`MaxBERDepth=8`、`MaxBERElements=256`、`DefaultTokenChannel=26`、零反射 |
| `internal/memcacheddecoy` ★ | 纯 Go Memcached ASCII 文本协议缓存诱饵、8 品牌键签发 `ChannelMemcached=27`、`16 KiB` 纯内存黑洞与 `ClientTag` 隔离、`FuzzMemcachedParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `Command`, `ReadCommand`, `New`, `Serve` | `MaxValueBytes=16 KiB`、`MaxKeysPerGet=32`、`MaxKeyBytes=250`、`DefaultTokenChannel=27`、零共享污染 |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀、反放大防环解析、原大小写提取、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| `internal/smtpdecoy` ★ | 纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕、`VRFY`/`EXPN` 签发 `ChannelSMTP=22`、32 KiB 零外发黑洞、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ReadLine`, `ParseCommand`, `DecodeAuthPlain`, `New`, `Serve` | `MaxConns=64`、`MaxCommands=64`、`MaxLineBytes=2048`、`MaxDataBytes=32 KiB` 永不外发/落盘 |
| `internal/doctor` ★ | 部署安全与 OpSec 自检审计引擎（默认 7 项 + 可选第 8 项 `signed_bundle_audit`、`<24h` 轮换预警、**62 族**回环指标与 `421` 探测）与 `BenchmarkDoctorRun` | `internal/{bridge,bundle,edge,federation,scene,tlsfp}`（**零 `cmd/`/`engine`/`console`/`os/exec`**） | `SchemaVersion`, `Version` (`"v6.1.0"`), `DefaultExpectedMetricFamilies` (`62`), `DefaultBundleWarnWindow` (`24h`), `Options`, `Check`, `Report`, `Run` | `Lstat`+`SameFile` 拒符号链接；`clear` 擦除密钥零回显；纯数字回环防 SSRF；默认 7 项 100% 兼容 |
| `internal/console` ★ | 回环观测、**Console UI `OUROBOROS v6.1`（18 协议卡 + 纯 DOM 集群面 + 21 协议/14 ATT&CK 纯 SVG 5 层攻击拓扑图谱）**、12 控制面接口、原生 OpenMetrics `GET /control/metrics`（**62 族 68 序列**）、`FuzzConsoleAttackGraphQuery` 与 `BenchmarkConsoleAttackGraph` | `internal/engine`, `internal/replay`（**零 `federation`/`bundle` 依赖**） | `New`, `SetClusterProvider`, `ClusterSchemaVersion`, `ClusterState`, `SetStreamKeepalive`, `SetAttackGraphRateLimit`, `AttackGraphSchemaVersion`, `BuildAttackGraphFromSnapshot` | 回环独占；`StrictAuthority`；`/control/cluster` 与 `/control/attack-graph` 鉴权绝对前置；纯 DOM/SVG 零 `innerHTML`/零 `.style.` 静态审计 |
| `internal/adversary` ★ | 自主攻击智能体 5 原型 **8 有线诱饵**对抗演练场（`artex_swarm`, `cloud_pivot` 含 Search/`T1530`, `data_exfil` 含 AMQP 8/8 归因, `stealth_ai_agent`, `benign_prod` 含 3 类 Fail-Open 故障注入）、离线 `forensics.Analyze` 真值核验、`ouroboros-gauntlet-v1` 三格式计分卡、`FuzzAdversaryOptionsAndScorecard` 与 `BenchmarkAdversaryScorecardRender` | `config`, `internal/{scene,engine,site,console,edge,forensics,amqpdecoy,redisdecoy,pgdecoy,mysqldecoy,ldapdecoy,memcacheddecoy,smtpdecoy,dnsdecoy}`（**所有 `internal/*` 入度=0**） | `SchemaVersion`, `Version` (`"v6.1.0"`), `Options`, `GauntletScorecard`, `ArchetypeResult`, `Run` | 100% 本地回环 `127.0.0.1:0` 零外联；先停网络与 8 路诱饵再 `store.Close()` 排空日志（零竞态）；NaN/Inf 钳位与 Markdown 单元格转义 |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物发射（`-nodes` `federation-mesh.json`）、治理 Auto-Retire、8 项 `preflight`、`drift` 策略漂移审计（`ouroboros-drift-v1`）、`feedback`、`FuzzBridgeCompileBundle` 与 6 项基准 | `internal/scene`（**零依赖 `internal/{edge,bundle,federation}`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `BuildFederationMesh`, `PreflightDir`, `AnalyzeDrift`, `AnalyzeDriftBytes`, `DriftReport` | `16 MiB` / `8 MiB` 上限；`Lstat`+`SameFile` 拒符号链接；非根 `/` 覆盖、VP+SD 重叠与治理滞留检测 |
| `internal/forge` ★ | 5 格式只读摄入（OpenAPI / Swagger / HAR 1.2 / Access Log / Routes）、OpSec 编译、`diff.go` 语义对比、2 个 Fuzz 与 4 项基准 | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarioFiles`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离；`diff` `Lstat` + 双边 `scene.Compile()` |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v6.1.0"`）、**v6.1.0 `Authorization: ApiKey` 提取**、远程签名策略拉取与防回滚热更新（`puller.go` + `ApplyBundleBytes`）、Per-IP 突发自动分流（`burst.go`）、`X-Vault-Token`/`X-Consul-Token` 验签、多诱饵池（`1..16`）、L3/L4 Tarpit、300s 熔断器、**20 族 `/edge/metrics`**、3 个 Fuzz 与 9 项基准 | `internal/{bridge,bundle,engine,scene}`（**零 `internal/federation` 导入**） | `Version`, `BundlePuller`, `ValidateBundleURL`, `NewBundlePuller`, `Proxy.ApplyBundleBytes`, `BurstTracker`, `SelectDecoyIndex`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `RenderMetrics` | `8 MiB` 策略上限；网络 I/O 锁外执行；`reloadMu` 不触碰 `breaker`/`burst`/`cache`；`StrictGreater` 拒收保旧策略；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、可选原生 TLS 诱捕面（独立 `128`，先限流再经 `tlsfp.WrapListener` 包装为 `*tls.Conn`）、Console 回环台（`32`）与可选联邦入站/分发面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器（含 AMQP 0-9-1）通过 `MaxConns`（`64`, `1..512`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与 4096 桶 LRU 限速。捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空全部监听面与 `SIGHUP`/`BundlePuller` 协程，最后由 `defer store.Close()` 刷盘日志并经 `stopCtx` 及时收敛排空 Webhook（`<= 2s`）。
- **三级锁序、扁平锁与锁外长耗时操作**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`），绝不跨层嵌套；`federation.Hub` 的 `bundle` 与 `peerStates` 全程无锁原子读/CAS；Edge `BundlePuller` 全部 HTTP 拉取在 `Proxy.reloadMu` 外完成，`reloadMu` 内仅做纯 CPU 验签/编译与原子替换（实测 `42.85 µs/op`），数据面 `ServeHTTP` 零锁读 `p.policy.Load()`；`BurstTracker.mu` 与 `fixedWindowLimiter.mu` 均为单扁平锁；`/control/attack-graph` 在锁外纯函数投影（实测 `322.04 µs/op`）；`Store.MetricsSnapshot()` 实测仅 **`910.1 ns/op, 256 B/op, 2 allocs/op`**。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| **AMQP 0-9-1 消息队列诱饵（`internal/amqpdecoy`, v6.1.0）** | `64` 连接 / `128` 帧 / `16` 通道 / `64 KiB` 帧 / 深度 `<=4` / `64` 项 | `MaxFramePayloadBytes=64 KiB`、`MaxFieldTableDepth=4`、`maxPublishBodyBytes=1 MiB` | 分配前验长 + `0xCE` 强检；发布载荷仅 256B 重叠扫描零队列驻留；LIFO defer 防竞态 |
| **Search 集群诱饵 C7（`internal/site`, v6.1.0）** | 请求体 `32 KiB` / 索引名 `1..64 B` / `ApiKey` 候选 `4096 B` | `maxSearchIndexBytes=64`、12 保留顶级段排除 | 非法路径/遍历 `400`、非法方法 `405`、超体 `413`、非 JSON 对象 `400`；零反射零后端 |
| **签名策略分发包与边缘拉取器** | `8 MiB` 包 / `32..128 B` 密钥 / 轮询 `30s` / 拉取超时 `10s` | `bundle.MaxBundleBytes=8 MiB`、`DefaultClockSkew=30s..5m`、`-policy-poll 1s..24h` | 超限/篡改/过期/回滚拒收并 Fail-Safe 保留旧策略；拉取网络错仅记 `policy_reload_errors` |
| **联邦签名包托管与集群指挥面** | `8 MiB` 托管包 / `32` Peers / 无锁原子状态 | `federation.MaxBundleBytes=8 MiB`、`MaxPeers=32` | 未鉴权前置 `401` 零泄露；SIGHUP 坏包/回滚 Fail-Safe 保留旧包；弱 ETag `304` 零开销复用 |
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先清理过期，仍满则 LRU 淘汰 `pinned == 0` 战役 |
| 单战役 Worker / VHost / JA4 / 令牌 / 变更环 | `64` / `16` / `8` / `256` / `256` | `MaxJA4sPerCampaign = 8` 等固定常量 | 覆盖最旧条目或有界去重，平滑回退确定性基线，**永不返回 `429`** |
| Console 攻击拓扑图谱 | `128` 节点 / `1024` 边 / `120 req/10s` | `max_nodes` `8..512`、`MaxAttackGraphEdges=1024`、查询 `<= 512 B` | 双阶段保高层截断 + 过滤全部悬空边；超限 `429` + `Retry-After: 1` |
| 自主攻击演练场（`internal/adversary`） | 种子 `530` / 超时 `30s` / 场景 `32 KiB` | `Timeout` 钳位 `1s..120s`、`maxHTTPBodyBytes=1 MiB` | 100% 本地回环；先停网络与 8 路诱饵再 `store.Close()` 排空日志后取证 |
| 云密钥与控制面诱饵（C6） | 请求体 `32 KiB` / 子路径 `128 B` `6` 段 / etcd Base64 `256 B` | `maxSecretsSubpathBytes=128`、`maxEtcdKeyFieldBytes=256` | 穿越/畸形返 `400`、超体返 `413`、非法方法返 `405`；零真实后端零反射 |
| Edge Per-IP 突发自动分流 | `4096` 跟踪 IP / 默认阈值 `0`（关闭） | `MaxBurstTrackedIPs=4096`、`MaxAutoDivertBurst=10000` | O(1) LRU 淘汰 `tail` 原地复用节点（`0 alloc`）；`Breaker` 熔断 Fail-Open 回源 |
| Bridge Drift 审计 | plan `8 MiB` / scenario `32 KiB` | `maxDriftPlanBytes=8 MiB`、`scene.MaxConfigBytes=32 KiB` | `Lstat`+`SameFile` 拒符号链接与越界文件，退出码 `2` |
| 其他有线协议诱饵（LDAPv3/Memcached/MySQL/PG/Redis/SMTP/SSH/DNS） | TCP 各 `64` 连接 / `8..32 KiB` 帧；DNS `512B`+4096 桶 | LDAP `MaxBERDepth=8`；Memcached `16 KiB`；SMTP `32 KiB` DATA | 分配前全边界校验、写拒或黑洞吸收、零 `regexp` |
| Docker Engine / OCI C5 | 请求体 `32 KiB` / 仓库名 `128 B` `4` 段 | `maxBodyParseBytes=32 KiB`、`maxOCIRepoNameBytes=128` | 超限 `413` / 畸形 `400` / 非法仓库 `400 NAME_INVALID`；零真实容器零反射 |
| Doctor 自检（`ouroboros doctor`） | 密钥 `132 B`（bundle `144 B`）/ 响应 `512 KiB` / 超时 `5s` | `DefaultExpectedMetricFamilies=62`、`DefaultCertWarnWindow=72h`、`DefaultBundleWarnWindow=24h` | 拒符号链接与非纯数字回环 URL，禁重定向与代理 |
| 原生 TLS JA4 / WebSocket / 24/7 日志轮转与 Webhook | TLS `16 KiB` Hello；WS `8 KiB`/`16` 帧/`30s`；日志 `1024` 槽 + `0..16` 备份；Webhook `256` 槽 | `DefaultLogMaxBackups=3`、`webhookDrainMax=2s` | `Accept()` 零阻塞；WS 超限 `1009`；日志 `0600` 原子换盘；Webhook 最多 2 次重试 |
| 多节点 HMAC 联邦表、离线取证与 AI 网关 | 联邦 `8192` 条 / `10m` / `4096` 槽；取证 `256 KiB/行` / `256 MiB`；AI 网关 `32 KiB` | `PeerTableCap=8192`、`MaxIOCs=8192` | 表满先扫过期再 O(1) 头驱逐；取证坏行跳过记 `ParseErrors` |
| `OrgMesh` / `EpochWindow` / OpenMetrics | `16` 主机 / `6` 宽限槽 / 固定序列 | Core **`68`** + Edge **`20`** = **`88`** 条固定序列 | 零高基数标签杜绝 TSDB 膨胀 |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Event`、`CampaignSummary` 与 `Counters`**：包含全协议计数（含 v6.1.0 新增 `amqp_probes`、`search_probes` 及既有 `vault_probes`、`consul_probes`、`etcd_probes`）直供 **Console UI `OUROBOROS v6.1`** **18 张协议态势卡**与 5 层攻击拓扑投影。
- **7 类主动防御信号与 32 通道 HoneyToken**：覆盖 `1..32`（含 `ChannelAMQP=31` 与 `ChannelSearch=32`，unknown = `33`）。
- **回环控制面（12 接口）与 Edge 管理面（3 接口）**：
  - `GET /control/cluster`：返回 `ouroboros-cluster-v1` 集群联邦、per-peer 健康与托管签名策略包非敏感元数据（`405`/`400` → 鉴权前置 `401`/`403` → 弱 ETag `W/"cluster-v1-<16hex>"` `304`）；
  - `GET /control/attack-graph`：返回 `ouroboros-graph-v1` 确定性 5 层攻击拓扑 JSON（21 协议 / 14 ATT&CK，含 `T1530` 与 12 保留段隔离），鉴权前置 + `120 req/10s` 限流 + 查询域弱 ETag `304`；
  - `/control/metrics` 冻结 **62 指标族 / 68 条固定序列**（`#61 ouroboros_amqp_probes_total`, `#62 ouroboros_search_probes_total`）；`/edge/metrics` 保持 **20 指标族 / 20 条固定序列**，合计 **82 族 / 88 序列**；
  - `/control/export/stix21`、`/control/export/sigma`、`/control/export/iocs.{json,csv}` 覆盖全栈协议（含 `amqp-decoy`/`search-decoy`）与 **14 项 ATT&CK（含 `T1530`）**；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v6.1.0"`**，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- **v6.1.0 AMQP 0-9-1 二进制协议诱饵（`internal/amqpdecoy`）、C7 合成搜索集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 8 有线演练场与纯 SVG 交互式攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 协议诱饵、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 62 族）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、`GET /federation/bundle`、认知摩擦、合成 AI 网关/RAG 与 **14 项** MITRE ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 远程签名策略拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS 终结、多诱饵高可用池、L3/L4 自适应 Tarpit 与 **20 族** Edge 指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 漂移审计与 `ouroboros-sim v6.1.0`（20 项快测 + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **62 + 20 = 82 指标族（88 序列）**、**Console UI v6.1**、**34 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **22 包 63 项微基准**、`ouroboros-sim v6.1.0` 20 项快测与 `-gauntlet` 5 原型 8 有线实测基线详见 [量化性能基准报告](benchmarks.md)。
- **32 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v6.1.0` **20 项快测 + `-gauntlet` 5 原型 8 有线演练场**与全仓 **32 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
