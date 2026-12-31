# Ouroboros v6.4.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v6.4.0** 的系统拓扑、**34/34 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含 **v6.4.0 新增第 34 包纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵 `internal/mqttdecoy`**、**新增 C8 AI 智能体认知陷阱 `internal/site/agent_trap.go`（7 条规范发现路由 + `X-Agent-Token`/`X-A2A-Token` 跨 Worker 提取）**、升级至 **36 通道**（`ChannelMQTT=35` / `ChannelAgentTrap=36`）的 `internal/scene`、新增 `RecordMQTTProbe`/`MarkAgentTrapProbe` 与 `OCSFProductVersion = "v6.4.0"` 的 `internal/engine`、扩充至 **25 规范协议**的 `internal/forensics` 与 `internal/console`、**Console UI `OUROBOROS v6.4`（7 主导航 + 21 协议卡 + 25 协议/36 通道/14 ATT&CK 图谱 + 18 控制面端点 + 65 族指标）**、纯 Go gRPC/h2c 诱饵 `internal/grpcdecoy`、7 格式离线金丝雀包 `internal/canary`、AMQP 0-9-1 诱饵 `internal/amqpdecoy`、期望 **65 族**的 `internal/doctor`、**10 路解耦有线诱饵 + C8** 演练包 `internal/adversary` 以及 Layer-0 纯 stdlib 叶包 `internal/bundle`/`internal/tlsfp`/`internal/federation`/`internal/forensics`）、三级锁序与独立扁平锁、锁外 WebSocket `Hijack()` / 24/7 后台日志轮转模型、有界内存常数上界，以及遥测事件、认知摩擦自适应与 `CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v6.4.0"`**）、Signed Webhook v2、OASIS TAXII 2.1 / STIX 2.1、Sigma v2 YAML & IOC JSON/CSV 导出、SSE `GET /control/verdicts/stream`、`GET /control/timeline`（`ouroboros-timeline-v1`）、`GET /control/attack-graph`（`ouroboros-graph-v1`）、`GET /control/cluster`（`ouroboros-cluster-v1`）与 Console UI `OUROBOROS v6.4`、`ouroboros-edge` 远程签名策略防回滚热更新与突发自动分流、**原生 OpenMetrics `GET /control/metrics`（65 指标族 71 序列）/ `GET /edge/metrics`（20 指标族 20 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐：集成 **v6.4.0 纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 包 #34 + `-mqtt-listen` + Channel 35 `ChannelMQTT`）与纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`, 7 条规范发现路由 + 自适应膨胀 `/llms-full.txt` + `X-Agent-Token`/`X-A2A-Token` 关联）**、纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆级诱饵（`internal/grpcdecoy`, 包 #33 + `-grpc-listen` + Channel 34 `ChannelGRPC`）、离线/在线同构攻击杀伤链及 HoneyToken 血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline` + Console UI `OUROBOROS v6.4`）、纯 Go 7 格式离线金丝雀诱饵资产生成器（`internal/canary`, 包 #32 + `ouroboros-forge canary` + Channel 33 `ChannelCanary`）、纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`internal/console/taxii.go`, `GET /control/taxii2/*` 5 端点）、AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 包 #31 + `-amqp-listen`）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` 5 类端点、双端 `Authorization: ApiKey` 提取与 MITRE `#14 T1530`）、纯 Go 零依赖 HMAC-SHA256 签名策略/场景分发包（`internal/bundle`）、联邦签名包强制前置鉴权托管与集群指挥面（`GET /federation/bundle` + `GET /control/cluster` + `ouroboros doctor` 7+1 项自检默认期望 **65 族**）、`ouroboros-edge v6.4.0` 远程签名策略拉取与防回滚原子热更新、自主攻击智能体 5 原型 **10 路解耦有线诱饵 + C8** 对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）、Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（25 协议 / 36 通道 / 14 ATT&CK）、云密钥控制面（Vault / Consul / etcd v3）、Per-IP 自适应侦察突发自动分流、`ouroboros-bridge drift` 策略漂移 CI 审计、LDAPv3 / Memcached / MySQL v10 / Docker & OCI / TLS JA4 / WebSocket / `GET /mcp` SSE / 24/7 日志轮转与 Webhook 重试 / 多节点 HMAC 联邦网 / 认知摩擦 AI 网关 / 离线 **14 项** ATT&CK 取证 / Redis・PG・SMTP・UDP DNS・Git/S3 迷宫、离线五格式场景编译器及原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v6.4.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`、严禁引入第三方 MQTT/`x/net/http2`/`grpc`/`protobuf` 或连接真实 MQTT Broker/gRPC 微服务/RabbitMQ/Elasticsearch/Vault/Consul/etcd/容器/LLM/外发邮件/宿主机云元数据，演练场 100% 限于本地回环 `127.0.0.1:0`。
2. **多端口物理与信任域隔离**：对外 HTTP/C8 AI 认知陷阱/Search C7/云密钥面 C6/Docker OCI C5/WebSocket/AI 网关/迷宫诱捕面（`-listen`）、可选原生 HTTPS/WSS + TLS JA4 诱捕面（`-tls-listen`，经 `server.limited` → `tlsfp.WrapListener` 返回真实 `*tls.Conn`）、可选 **11 路非 HTTP 有线协议诱捕面**（`-mqtt`/`-grpc`/`-amqp`/`-ssh`/`-redis`/`-pg`/`-mysql`/`-ldap`/`-memcached`/`-smtp`/`-dns-listen`，其中 **10 路**为解耦有线诱饵）、可选多节点 HMAC 联邦入站与签名包分发面（`-fed-listen`，连接槽 `32`，`POST /federation/ingest` + 强制前置 HMAC 鉴权的 `GET /federation/bundle`）、对内回环观测/Timeline/TAXII 2.1/集群指挥面/攻击图谱/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI `OUROBOROS v6.4`**）以及 `ouroboros-edge` HTTP/TLS 数据面与回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **18 个**敏感接口（13 核心端点含 `/control/timeline` + 5 个 TAXII 2.1 只读端点）执行常时间 SHA-256 Bearer 鉴权，并可由 `ouroboros doctor -live-console` 自动化实网核验 **65 族**指标与 `421`。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP/TLS 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加 MQTT 3.1.1 五条世界品牌 Retained 主题（零明文密码存储 + §4.7.2 隔离 + 零 C2 中继）、C8 认知陷阱 7 条发现路由（零输入反射 + 零低级提示词注入破绽 + `/llms-full.txt` 自适应摩擦膨胀）、gRPC/h2c 4 世界品牌服务与零反射 `grpc-status: 12`、离线 7 格式金丝雀、C7 Search 集群诱饵、C6 云密钥面、AMQP 0-9-1、`tlsfp.GenerateEphemeralCert`（Org `"Internal Services"`）、LDAPv3/Memcached/MySQL v10/Docker OCI C5/WebSocket/`GET /mcp` SSE、`friction.go` 四级认知摩擦、AI 网关/RAG、云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/SMTP/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由与全离线金丝雀资产清零 5 词品牌泄露。
4. **严格三级锁序、独立扁平锁、锁外 I/O、无锁原子指针与严格无环 Import DAG**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**严禁跨层反向或嵌套加锁**；`federation.Hub` 签名包托管与 per-peer 健康追踪完全基于无锁 `atomic.Pointer[publishedBundle]` 与预分配原子切片 `peerStates`；Edge 侧 `BundlePuller` 所有网络 I/O 均在 `Proxy.reloadMu` 锁外完成，`reloadMu` 内绝不触碰 `breaker`/`burst`/`cache` 锁，数据面 `ServeHTTP` 完全无锁读 `p.policy.Load()`；`BurstTracker.mu` 与 `fixedWindowLimiter.mu`（`graphLimiter`、`taxiiLimiter` 与 `timelineLimiter`）均为严格独立扁平锁；代码层严守无环 DAG：**`internal/bundle` / `internal/tlsfp` / `internal/federation` / `internal/forensics` 均为 Layer-0 纯 Go 标准库叶包**，**`internal/canary`（包 #32）、`internal/grpcdecoy`（包 #33）与 `internal/mqttdecoy`（v6.4.0 新增第 34 包）仅依赖 Go 1.22 stdlib 与 `internal/scene`（零 `engine`/`regexp`/`os/exec`）**，**`internal/console` 严守零 `federation`/`bundle`/`canary`/`forensics`/`grpcdecoy`/`mqttdecoy` 依赖**，**`internal/edge` 严守零 `federation` 依赖**，**`internal/engine` 仅依赖 `internal/scene`**，**`internal/bridge` 禁 import `internal/edge`/`bundle`/`federation`**，**10 个解耦协议诱捕包禁 import `internal/engine`/`regexp`/`os/exec`**，**`internal/adversary` 仅由顶层 `cmd/ouroboros-sim` 导入**。
5. **非阻塞 24/7 韧性遥测、85 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 保持冻结 `65` 族 `71` 序列（Core）+ `20` 族 `20` 序列（Edge）= **`85` 族 / `91` 序列**低基数输出，配 **37 条 Prometheus 告警**；全仓 **34/34 Go 包**受 `go test -race`、**38 个原生 Go `func Fuzz*`（跨 24 包）**、**25 包 69 项微基准**与 `ouroboros-sim -gauntlet` 5 原型 **10 路解耦有线 + C8** 端到端演练场持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架、离线金丝雀窃取与 5 原型 10 路有线 & C8 演练智能体"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (C8 A2A/llms/OpenAPI / Search C7 / Vault/Consul/etcd C6 / Docker OCI C5 / Cloud IMDS & K8s / AI)"]
        W2["Worker-B (离线 7 格式金丝雀回兑 / X-Agent-Token & X-A2A-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker-C (MQTT 3.1.1 / gRPC h2c / AMQP 0-9-1 / SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v6.4.0"]
        EdgeProxy["ouroboros-edge (ApiKey提取 + BundlePuller防回滚热更新 + BurstTracker + -tls-listen + 16节点池 + Tarpit)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 20族, POST /reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / Breaker 熔断 / 全池不可用 Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、TLS JA4、11路非HTTP有线诱捕与多节点联邦层"]
        DecoyEP["HTTP -listen & 原生 TLS -tls-listen (server.limited → tlsfp.WrapListener *tls.Conn)"]
        ProtoEP["MQTT 3.1.1 | gRPC h2c | AMQP | SSH | Redis | PG | MySQL | LDAPv3 | Memcached | SMTP | UDP DNS"]
        FedEP["HMAC Federation Hub -fed-listen / -bundle-file (/ingest + 前置鉴权 /bundle + Peer健康)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon (含 MQTT_URL/GRPC_ENDPOINT) + WebSocket + MCP (SSE) + GraphQL + API/Diag + Cloud (含 mqtt_url) + Git/S3 + AI C4 + OCI C5 + Secrets C6 + Search C7 + AgentTrap C8 (7路由)"]
    end

    subgraph Core["核心确定性引擎、签名包、离线金丝雀与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Bundle["internal/bundle (Layer-0 stdlib, ouroboros-bundle-v1 7步先认证后解码)"]
        Canary["internal/canary (包 #32, 7格式离线金丝雀 + manifest, 仅依赖 scene)"]
        Scene["internal/scene (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 36通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / RecordMQTTProbe / MarkAgentTrapProbe / 36通道归因 / friction.go / 联邦8192表)"]
        Config --> Scene
        Scene --> Engine
        Scene --> Canary
    end

    subgraph Sinks["可观测、Timeline、TAXII 2.1、Console UI v6.4、Doctor、取证、演练场与离线编译器"]
        Console["internal/console (Console UI v6.4 18端点含 /timeline & TAXII 2.1 + 21卡 + 25协议图谱 + 65族)"]
        Doctor["internal/doctor + ouroboros doctor v6.4.0 (默认7项 + 可选第8项 signed_bundle_audit, 期望65族)"]
        Prom["Prometheus + 37条告警规则 (85族/91序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics (14项 ATT&CK + 25协议 + timeline/timeline-json → 6格式)"]
        Replay["internal/replay (16步零套接字确定性回放 → demo & 离线拓扑/时间线投影)"]
        LogSink["Async Log Sink -log (-log-max-bytes / -log-max-backups 0600 轮转, OCSF v6.4.0)"]
        HookSink["Async Signed Webhook v2 -webhook (50ms/150ms 最多2次重试, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v6.4.0 (compile/preflight/drift/sign-bundle/verify-bundle)"]
        Forge["internal/forge + cmd/ouroboros-forge v6.4.0 (5格式编译 + diff + canary 离线金丝雀)"]
        Sim["internal/adversary + cmd/ouroboros-sim v6.4.0 (23项快测含 -mqtt/-agent-trap + -gauntlet 10路有线 & C8 演练场)"]
    end

    W1 --> EdgeProxy
    W2 --> DecoyEP
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子/突发分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP -->|"ConnContext → JA4FromContext"| SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe"| Engine
    Engine <-->|"OnLocalVerdict(≥L2) / IngestFederatedVerdict"| FedEP
    FedEP -->|"GET /federation/bundle (前置HMAC + ETag 304)"| EdgeProxy
    FedEP -->|"ClusterSummary + Bundle 元数据 (SetClusterProvider)"| Console
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    Doctor -.->|"回环65族指标 + 421 + 可选签名包审计"| ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    LogSink -->|"原生 JSONL / OCSF 2004 v6.4.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v6.4.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json"| Scene
    Bridge -->|"signed-bundle.json (ouroboros-bundle-v1)"| Bundle
    Bundle --> FedEP
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Forge -->|"canary 子命令 (7格式离线资产)"| Canary
    Sim -.->|"23项快测 + 5原型10路有线 & C8 全真回环演练"| EdgeProxy
```

---

## 3. Go 包职责与严格 Import DAG（34/34 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **34 个 Go 包（5 `cmd/` + 1 `config` + 28 `internal/`）均具备完整单元测试/集成测试覆盖（34/34）**，并严守七条反循环依赖架构红线：

1. **Layer-0 纯标准库叶包（零 `internal/*`）**：`config`、`internal/bundle`、`internal/tlsfp`、`internal/federation`、`internal/forensics`（含 `timeline.go`）、`internal/safejson` 与 `internal/server` 严禁 import 任何 `internal/*`、`os/exec` 或第三方库；`internal/engine` 严禁 import `internal/{bundle,canary,grpcdecoy,mqttdecoy,tlsfp,federation,forensics,doctor}`，仅依赖 `internal/scene`。
2. **离线金丝雀包隔离边界**：`internal/canary`（包 #32）仅依赖 Go 1.22 标准库与 `internal/scene`（严禁 import `internal/engine`、`regexp` 或 `os/exec`）；仅由组合根 `cmd/ouroboros-forge` 与 `cmd/ouroboros` 引用。
3. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge` 与 `internal/bundle`（**严格零 `internal/federation` 导入**），因此 `internal/bridge`（含 `drift.go`）绝对禁止 import `internal/{edge,bundle,federation}`；由组合根 `cmd/ouroboros-bridge` 组合 `bridge`、`bundle`、`edge` 与 `scene`。
4. **Console 指挥面、Timeline 与 TAXII 2.1 零耦合边界**：`internal/console` 严守仅导入 `internal/engine` 与 `internal/replay`（**绝对禁止导入 `internal/federation`、`internal/bundle`、`internal/canary`、`internal/forensics`、`internal/grpcdecoy` 或 `internal/mqttdecoy`**），集群面通过 `SetClusterProvider` 回调解耦，在线时间线 `timeline.go` 与离线 `forensics/timeline.go` 独立实现 100% 同构 `ouroboros-timeline-v1` Schema。
5. **10 路解耦协议诱捕器与引擎反循环（v6.4.0 扩至 10 包）**：**`internal/mqttdecoy`（v6.4.0 新增第 34 包）**、`internal/grpcdecoy`、`internal/amqpdecoy`、`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、`internal/ldapdecoy`、`internal/memcacheddecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy` 共 **10 个**解耦有线诱捕包绝对禁止 import `internal/engine`、`regexp`、`os/exec` 或任何第三方协议栈，仅依赖 Go 1.22 标准库与 `internal/scene`。
6. **Doctor 审计引擎单向无环汇聚**：`internal/doctor` 仅单向导入 `internal/{bridge,bundle,edge,federation,scene,tlsfp}`（均不反向依赖 `doctor`），严禁 import `cmd/`、`internal/engine`、`internal/console` 或 `os/exec`。
7. **自主攻击演练场顶层汇聚**：`internal/adversary` 仅由顶层 `cmd/ouroboros-sim` 导入（所有 `internal/*` 包对其入度为 `0`）。

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    BRCMD["cmd/ouroboros-bridge"]
    FGCMD["cmd/ouroboros-forge"]
    EDCMD["cmd/ouroboros-edge"]
    SIMCMD["cmd/ouroboros-sim"]
    ADV["internal/adversary (顶层演练包, 10路解耦有线 + C8)"]
    CFG["config"]
    SJ["internal/safejson"]
    SRV["internal/server"]
    BND["internal/bundle (stdlib 叶包)"]
    TLS["internal/tlsfp (stdlib 叶包)"]
    FED["internal/federation (stdlib 叶包, 含 /bundle)"]
    FOR["internal/forensics (stdlib 叶包, 14 ATT&CK + 25协议 + timeline.go)"]
    SCN["internal/scene (36通道 + DeriveCanarySigningKey)"]
    CAN["internal/canary (包 #32, 零 engine/regexp)"]
    GRPC["internal/grpcdecoy (包 #33, 纯Go h2c/HPACK/Proto)"]
    MQTT["internal/mqttdecoy (v6.4.0 第34包, 纯Go MQTT 3.1.1 IoT/OT)"]
    ENG["internal/engine"]
    SITE["internal/site (含 C8 AgentTrap + C7 Search + MQTT/gRPC lures)"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    MYS["internal/mysqldecoy"]
    LDP["internal/ldapdecoy"]
    MCD["internal/memcacheddecoy"]
    AMQP["internal/amqpdecoy"]
    DNS["internal/dnsdecoy"]
    SMTP["internal/smtpdecoy"]
    DOC["internal/doctor (期望65族)"]
    RPL["internal/replay"]
    CON["internal/console (65族 + /timeline + TAXII 2.1 + 21卡 + 25协议图谱)"]
    BRG["internal/bridge (零 edge/bundle 导入)"]
    FRG["internal/forge"]
    EDG["internal/edge (含 ApiKey + burst + puller, 零 fed 导入)"]

    CMD --> CFG
    CMD --> SRV
    CMD --> BND
    CMD --> CAN
    CMD --> GRPC
    CMD --> MQTT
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

    FGCMD --> CFG
    FGCMD --> CAN
    FGCMD --> FRG
    FGCMD --> SCN
    FRG --> SCN
    CAN --> SCN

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
    SIMCMD --> GRPC
    SIMCMD --> MQTT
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
    ADV --> GRPC
    ADV --> MQTT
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
    GRPC --> SCN
    MQTT --> SCN
    DNS --> SCN
    SMTP --> SCN
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 **34/34** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **25 个包**另含 `bench_test.go` 共 **69 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`doctor`/`forensics`/`demo`/`version`）、**v6.4.0 `-mqtt-listen`**、`-grpc-listen`、`forensics -format timeline\|timeline-json`、`-canary-key-file`、`-amqp-listen`、`-bundle-file`/`-bundle-key-file` 托管与 `SIGHUP` 热重载、`SetClusterProvider` 注入与全协议组合根接线 | `config`, `internal/{amqpdecoy,bundle,canary,console,dnsdecoy,doctor,engine,federation,forensics,grpcdecoy,ldapdecoy,memcacheddecoy,mqttdecoy,mysqldecoy,pgdecoy,redisdecoy,scene,server,site,smtpdecoy,sshdecoy,tlsfp}` | `main`（`const version = "v6.4.0"`） | 零外部 CLI 框架；`forensics` 支持 6 格式 + 原子 `0644` 落盘；非法 `-canary-key-file` 返退出码 `2`；`SIGHUP` Fail-Safe 保旧包 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 签名策略包工作流（`0`/`1`/`2`）与治理闭环 CLI | `internal/{bridge,bundle,edge,scene}` | `main`（`const version = "v6.4.0"`） | 组合根依赖 `bundle`/`edge`/`scene` 反循环；`defer clear(key)`；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译、语义 Diff 与 `canary` 7 格式离线金丝雀生成 CLI（`compile`/`inspect`/`diff`/`canary`/`version`） | `config`, `internal/{canary,forge,scene}` | `main`（`const version = "v6.4.0"`） | `diff` 退出码 `0`/`1`/`2`；`canary` 退出码 `0`/`1`/`2`（`defer clear` 擦除密钥）；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 `-policy-url`/`-policy-key-file`/`-policy-poll` 远程签名策略拉取、`-auto-divert-*`、`-tls-*`、`-decoy` 多诱饵池、`-tarpit-*` 与 `SIGHUP` 热重载 | `internal/{bundle,edge,server,tlsfp}` | `main`（`const version = "v6.4.0"`） | `-policy-url` 与 `-policy-key-file` 互为必选配对；纯 `-policy-url` Fail-Open 起步不阻断启动；优雅停机调用 `stopPuller()` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发快测（**23 项专项含 `-mqtt=true` / `-agent-trap=true`**）、CI/CD 回归闸门与 `-gauntlet` 5 原型 **10 路解耦有线诱饵 + C8** 自主攻击演练场 CLI | `config`, `internal/{adversary,amqpdecoy,dnsdecoy,engine,federation,grpcdecoy,ldapdecoy,memcacheddecoy,mqttdecoy,mysqldecoy,pgdecoy,redisdecoy,scene,site,smtpdecoy,tlsfp}` | `SimConfig`, `SimReport`, `ComparisonSummary`, `main`（`const version = "v6.4.0"`） | `-gauntlet` 与 `-target` 互斥退 `1`；`-baseline-out`/`-gauntlet-out` 原子 `0644` 拒符号链接 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、与 C5/C6/C7/C8 零冲突且 OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP/TLS 多监听网络边界、连接槽限流（`limited` + `*conn.Unwrap()`）、`Endpoint.{WrapListener,ConnContext}`、`Host` 校验（`Wrap`）、超时与优雅停机 | 无 | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环；先 `limited` 再 `WrapListener` 防握手洪泛 |
| `internal/bundle` ★ | 纯 Go 1.22 标准库签名策略/场景分发包（`ouroboros-bundle-v1` 13 字段、先认证再解码 7 步验签、6 哨兵错误、`0600`/TOCTOU 原子 I/O）、`FuzzBundleVerify` 与 `BenchmarkBundleSignVerify` | **无（Layer-0 纯 Go stdlib 叶包）** | `SchemaVersion`, `SignatureAlg`, `Bundle`, `Sign`, `Verify`, `LoadKeyFile`, `ReadFile`, `WriteFileAtomic` | 严禁导入 `internal/*`/`regexp`/`os/exec`；`MaxBundleBytes=8 MiB`；密钥 `32..128 B` |
| `internal/tlsfp` ★ | 纯 Go 1.22 标准库 TLS ClientHello 36B JA4 指纹、非阻塞 `*tls.Conn` `WrapListener` + `prefixConn` + `ConnContext`、ECDSA 临时证书与 `0600`/TOCTOU PEM 加载、`FuzzTLSClientHelloJA4` 与 2 项基准 | **无（纯 Go stdlib 叶包）** | `Info`, `ParseClientHello`, `ValidJA4`, `WrapListener`, `ConnInfo`, `ConnContext`, `JA4FromContext` | 严禁导入 `internal/*`/`regexp`/`os/exec`；`Accept()` 零 I/O 返回真实 `*tls.Conn`；`MaxClientHelloBytes=16 KiB`、`5s` peek 超时 |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 联邦 Hub（`POST /federation/ingest` + 强制前置鉴权 `GET /federation/bundle`、无锁 `atomic.Pointer` 防回滚托管、无锁 per-peer 健康追踪与 `ClusterSummary()`、`FuzzFederationEnvelope` 与 2 项基准） | **无（纯 Go stdlib 叶包）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `SignBundleRequest`, `NewHub`, `Hub`, `SetBundleBytes`, `ClusterSummary` | 严禁导入 `internal/*` 与 `os/exec`；`GET /federation/bundle` 先 HMAC 再查存在性与 ETag；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证、**14 项 MITRE ATT&CK**、**25 规范协议（含 `mqtt`/`agent_trap`/`grpc`）**与离线杀伤链血缘时间线（`timeline.go`, `ouroboros-timeline-v1`）、`FuzzForensicsIngest` 与 `BenchmarkForensicsAnalyze` | **无（纯 Go stdlib 叶包）** | `Analyze`, `AnalyzeFile`, `RenderMarkdown`, `RenderJSON`, `RenderSigmaYAML`, `RenderIOCsCSV`, `TimelineSchemaVersion`, `BuildTimeline`, `RenderTimelineJSON`, `RenderTimelineMarkdown` | 严禁导入 `internal/*`、`os/exec` 与 `time.Now()`；9 阶段固定序（`mqtt` → `collection`、`agent_trap` → `reconnaissance`）；`mqtt-client/`/`grpc-client/` UA 防劫持守卫 |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow` + `WithCanaryKey`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**36 通道** 4 形态 HoneyToken（`1..36`，**v6.4.0 新增 `ChannelMQTT=35` / `"mqtt"`、`ChannelAgentTrap=36` / `"agent_trap"`**）与 `DeriveCanarySigningKey`、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelCanary`, `ChannelGRPC`, **`ChannelMQTT`**, **`ChannelAgentTrap`**, `DeriveCanarySigningKey`, `EpochWindow`, `WithCanaryKey`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB`；Canary 槽严限 `cl.Channel == ChannelCanary` |
| `internal/canary` ★ | 纯 Go 7 格式离线金丝雀诱饵资产生成器与 `canary-manifest.json`（`ouroboros-canary-manifest-v1`）、`FuzzCanaryGenerate` 与 `BenchmarkCanaryGenerateAll` | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Version` (`"v6.4.0"`), `SchemaVersion`, `Options`, `Manifest`, `Artifact`, `Pack`, `SupportedFormats`, `ParseFormats`, `Generate`, `LoadCanaryKeyFile`, `WritePack` | 零密钥落盘；YAML/INI/JSON/HCL/SSH/XML-SVG 严格防注入与 `xml.NewDecoder` 自检；自定义 Profile 零 OpSec 5 禁词泄露 |
| `internal/grpcdecoy` ★ | 纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆级诱饵（Channel 34）、`FuzzGRPCH2FrameAndHPACK` 与 `BenchmarkGRPCWireRPC` | `internal/scene`（**零依赖 `x/net/http2`/`grpc`/`protobuf`/`engine`/`regexp`/`os/exec`**） | `DefaultTokenChannel` (`34`), `ClientPreface`, `Config`, `Server`, `Probe`, `DefaultConfig`, `New`, `CanonicalServices`, `Serve`, `ReadFrame`, `EncodeHuffman`, `DecodeHuffman`, `ExtractProtoStrings` | `MaxFramePayloadBytes=64 KiB`、512 节点静态 Huffman 拒 EOS、动态表 `<=4096 B`/`<=64` 条、`compressed!=0` 绝不解压、LIFO `defer`、零反射 |
| **`internal/mqttdecoy`** ★ *(v6.4.0 新增第 34 包)* | 纯 Go MQTT 3.1.1 / 3.1 IoT/OT Broker 线缆级诱饵：1..4B 变长 Remaining Length `64 KiB` 先检后分配防 OOM、`CONNECT 3.1.1/3.1` 零明文密码存储、`SUBSCRIBE` 严格遵守 §4.7.2 `$SYS` 隔离、5 条世界品牌合成 Retained 主题签发 **Channel 35 (`mqtt`)** + JWT、`PUBLISH QoS 0/1/2` + `PUBREL`/`PUBCOMP` 严格零跨连接 C2 中继、LIFO `defer` 防竞态、**`FuzzMQTTPacketDecode`（Fuzz #37）**与 **`BenchmarkMQTTWireSession`（Bench #68）** | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec` 与第三方 MQTT 库**） | `DefaultListenPort` (`1883`), `DefaultTokenChannel` (`35`), `MaxPacketBytes` (`64 KiB`), `Config`, `Server`, `Probe`, `MintRequest`, `IssuedToken`, `DefaultConfig`, `New`, `CanonicalTopics`, `Serve`, `DecodePacket`, `EncodeConnect`, `EncodeSubscribe`, `EncodePublish`, `MatchTopicFilter` | `MaxConns=64`、`MaxSubscriptions=32`、`MaxPackets=128..512`、分配前验长、绝不落盘原始密码、严禁跨连接/同连接转发消息、零反射 |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、**v6.4.0 `MQTTProbe`/`RecordMQTTProbe`/`Tx.MarkMQTTProbe`/`Tx.MarkAgentTrapProbe`/`Counters.{MQTTProbes,AgentTrapProbes}`/`MetricsSnapshot.{TotalMQTTProbes,TotalAgentTrapProbes}`**、离线金丝雀首兑自动入账、全协议记账、`sinks.go`、`friction.go`、联邦合并表、`soc_export`/`stix`（含 `"mqtt-decoy"`/`"agent-trap-decoy"`）/`ocsf`（**`v6.4.0`**）/`metrics.go`（**65 族**）与 4 项基准 | `internal/scene` | `Store`, **`MQTTProbe`**, **`RecordMQTTProbe`**, `GRPCProbe`, `RecordGRPCProbe`, `Options.CanarySecret`, `RecordAMQPProbe`, `Tx.MarkAgentTrapProbe`, `VerifyToken`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`IngestFederatedVerdict` 绝不触发 `OnLocalVerdict`；零新增锁 |
| `internal/site` ★ | 对外 HTTP/**v6.4.0 C8 AI Agent 认知陷阱（`agent_trap.go`, 7 规范路由, Channel 36, `X-Agent-Token`/`X-A2A-Token` 提取）**/Search C7/云密钥面 C6/WebSocket/Docker & OCI C5/MCP SSE/云原生/迷宫与合成 AI 网关/RAG 诱捕面（**v6.4.0 `/.env` 追加 `MQTT_URL`/`MQTT_CLIENT_ID`，K8s Secret 追加 `mqtt_url`/`mqtt_client_id`**；**8 个 Fuzz 含 `FuzzAgentTrapRoutes` #38** 与 **10 项基准含 `BenchmarkAgentTrapRender` #69**） | `internal/{engine,scene,tlsfp}` | `New`, `(*Site).WithJA4Extractor`, `ParseWSFrame`, `WSFrame` | C8/C7/C6 零真实后端/零 `os/exec`/零反射/零低级提示词注入破绽；精确路由互斥与 4 预设零冲突 |
| `internal/amqpdecoy` ★ | 纯 Go AMQP 0-9-1 / RabbitMQ 二进制协议诱饵、8B 协议头与完整状态机、SASL `PLAIN`/`AMQPLAIN` 双端验签、签发 `ChannelAMQP=31`、零队列驻留跨帧扫描、`FuzzAMQPReadFrame` 与 `BenchmarkAMQPHandshakeAndGet` | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `AuthInfo`, `MintRequest`, `Frame`, `ReadFrame`, `EncodeFrame`, `ParseFieldTable`, `New`, `Serve` | `MaxFramePayloadBytes=64 KiB`、`0xCE` 帧尾、`MaxFieldTableDepth=4`、`MaxFieldTableEntries=64`、LIFO defer、零输入反射 |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令矩阵、循环 `SCAN`、`ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、纯词法 SQL 路由、8 张敏感表（`ChannelPostgres=17`）、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/mysqldecoy` ★ | 纯 Go MySQL Protocol v10 线缆诱饵、11 写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`、8 张敏感表签发 `ChannelMySQL=24`、`FuzzMySQLWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `HandshakeResponse41`, `ReadPacket`, `New`, `Serve` | `MaxPacketBytes=32 KiB`（拒 `0xFFFFFF`）、`MaxConns=64`、`MaxQueries=64`、零反射、defer 先 `Close` 后 `OnProbe` |
| `internal/ldapdecoy` ★ | 纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵、签发 `ChannelLDAP=26`、写拒 `50`、StartTLS 返 `52`、`FuzzLDAPBERParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `LDAPMessage`, `ReadMessage`, `DecodeBER`, `New`, `Serve` | `MaxPacketBytes=32 KiB`、`MaxBERDepth=8`、`MaxBERElements=256`、`DefaultTokenChannel=26`、零反射 |
| `internal/memcacheddecoy` ★ | 纯 Go Memcached ASCII 文本协议缓存诱饵、8 品牌键签发 `ChannelMemcached=27`、`16 KiB` 纯内存黑洞与 `ClientTag` 隔离、`FuzzMemcachedParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `Command`, `ReadCommand`, `New`, `Serve` | `MaxValueBytes=16 KiB`、`MaxKeysPerGet=32`、`MaxKeyBytes=250`、`DefaultTokenChannel=27`、零共享污染 |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀、反放大防环解析、原大小写提取、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| `internal/smtpdecoy` ★ | 纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕、`VRFY`/`EXPN` 签发 `ChannelSMTP=22`、32 KiB 零外发黑洞、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ReadLine`, `ParseCommand`, `DecodeAuthPlain`, `New`, `Serve` | `MaxConns=64`、`MaxCommands=64`、`MaxLineBytes=2048`、`MaxDataBytes=32 KiB` 永不外发/落盘 |
| `internal/doctor` ★ | 部署安全与 OpSec 自检审计引擎（默认 7 项 + 可选第 8 项 `signed_bundle_audit`、`<24h` 轮换预警、**65 族**回环指标与 `421` 探测）与 `BenchmarkDoctorRun` | `internal/{bridge,bundle,edge,federation,scene,tlsfp}`（**零 `cmd/`/`engine`/`console`/`os/exec`**） | `SchemaVersion`, `Version` (`"v6.4.0"`), **`DefaultExpectedMetricFamilies` (`65`)**, `DefaultBundleWarnWindow` (`24h`), `Options`, `Check`, `Report`, `Run` | `Lstat`+`SameFile` 拒符号链接；`clear` 擦除密钥零回显；纯数字回环防 SSRF；默认 7 项 100% 兼容 |
| `internal/console` ★ | 回环观测、在线杀伤链血缘时间线（`timeline.go`, `GET /control/timeline`）、OASIS TAXII 2.1 只读服务端（`taxii.go`, 5 端点）、**Console UI `OUROBOROS v6.4`（7 导航 + 21 协议卡 + `#openTaxii` + 纯 DOM 集群面 + 25 规范协议/36 通道/14 ATT&CK 纯 SVG 图谱）**、**18 控制面接口**、原生 OpenMetrics（**65 族 71 序列**）、3 个 Fuzz 与 3 项基准 | `internal/engine`, `internal/replay`（**零 `federation`/`bundle`/`canary`/`forensics`/`grpcdecoy`/`mqttdecoy` 依赖**） | `New`, `SetClusterProvider`, `SetStreamKeepalive`, `SetAttackGraphRateLimit`, `SetTAXII2RateLimit`, `SetTimelineRateLimit`, `TimelineSchemaVersion`, `BuildTimelineFromSnapshot`, `BuildTAXII2ObjectsFromSnapshot`, `BuildAttackGraphFromSnapshot` | 回环独占；`StrictAuthority`；`/control/timeline`、`/control/taxii2/*`、`/control/cluster`、`/control/attack-graph` 鉴权绝对前置；4 大前端模块零 `innerHTML`/零 `.style.` 静态审计 |
| `internal/adversary` ★ | 自主攻击智能体 5 原型 **10 路解耦有线诱饵 + C8 认知陷阱**对抗演练场（`artex_swarm`, `cloud_pivot`, `data_exfil` 含 MQTT/gRPC/AMQP **10/10** 归因, `stealth_ai_agent` 含 C8 Agent Trap + `X-Agent-Token`/`X-A2A-Token`, `benign_prod` 含 3 类 Fail-Open 故障注入）、离线 `forensics.Analyze` 真值核验、`ouroboros-gauntlet-v1` 三格式计分卡、`FuzzAdversaryOptionsAndScorecard` 与 `BenchmarkAdversaryScorecardRender` | `config`, `internal/{scene,engine,site,console,edge,forensics,amqpdecoy,grpcdecoy,mqttdecoy,redisdecoy,pgdecoy,mysqldecoy,ldapdecoy,memcacheddecoy,smtpdecoy,dnsdecoy}`（**所有 `internal/*` 入度=0**） | `SchemaVersion`, `Version` (`"v6.4.0"`), `Options`, `GauntletScorecard`, `ArchetypeResult`, `Run` | 100% 本地回环 `127.0.0.1:0` 零外联；先停网络与 10 路解耦诱饵再 `store.Close()` 排空日志（零竞态）；NaN/Inf 钳位与 Markdown 单元格转义 |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物发射（`-nodes` `federation-mesh.json`）、治理 Auto-Retire、8 项 `preflight`、`drift` 策略漂移审计（`ouroboros-drift-v1`）、`feedback`、`FuzzBridgeCompileBundle` 与 6 项基准 | `internal/scene`（**零依赖 `internal/{edge,bundle,federation}`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `BuildFederationMesh`, `PreflightDir`, `AnalyzeDrift`, `AnalyzeDriftBytes`, `DriftReport` | `16 MiB` / `8 MiB` 上限；`Lstat`+`SameFile` 拒符号链接；非根 `/` 覆盖、VP+SD 重叠与治理滞留检测 |
| `internal/forge` ★ | 5 格式只读摄入（OpenAPI / Swagger / HAR 1.2 / Access Log / Routes）、OpSec 编译、`diff.go` 语义对比、2 个 Fuzz 与 4 项基准 | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarioFiles`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离；`diff` `Lstat` + 双边 `scene.Compile()` |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v6.4.0"`）、`Authorization: ApiKey` 提取、远程签名策略拉取与防回滚热更新（`puller.go` + `ApplyBundleBytes`）、Per-IP 突发自动分流（`burst.go`）、`X-Vault-Token`/`X-Consul-Token` 验签、多诱饵池（`1..16`）、L3/L4 Tarpit、300s 熔断器、**20 族 `/edge/metrics`**、3 个 Fuzz 与 9 项基准 | `internal/{bridge,bundle,engine,scene}`（**零 `internal/federation` 导入**） | `Version`, `BundlePuller`, `ValidateBundleURL`, `NewBundlePuller`, `Proxy.ApplyBundleBytes`, `BurstTracker`, `SelectDecoyIndex`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `RenderMetrics` | `8 MiB` 策略上限；网络 I/O 锁外执行；`reloadMu` 不触碰 `breaker`/`burst`/`cache`；`StrictGreater` 拒收保旧策略；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、可选原生 TLS 诱捕面（独立 `128`，先限流再经 `tlsfp.WrapListener` 包装为 `*tls.Conn`）、Console 回环台（`32`）与可选联邦入站/分发面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器（含 MQTT 3.1.1、gRPC/h2c 与 AMQP 0-9-1）通过 `MaxConns`（`64`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与 4096 桶 LRU 限速。捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空全部监听面与 `SIGHUP`/`BundlePuller` 协程，最后由 `defer store.Close()` 刷盘日志并经 `stopCtx` 及时收敛排空 Webhook（`<= 2s`）。
- **三级锁序、扁平锁与锁外长耗时操作**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`），绝不跨层嵌套；`federation.Hub` 的 `bundle` 与 `peerStates` 全程无锁原子读/CAS；Edge `BundlePuller` 全部 HTTP 拉取在 `Proxy.reloadMu` 外完成，`reloadMu` 内仅做纯 CPU 验签/编译与原子替换（实测 `41.93 µs/op`），数据面 `ServeHTTP` 零锁读 `p.policy.Load()`；`BurstTracker.mu` 与 `fixedWindowLimiter.mu`（`graphLimiter`/`taxiiLimiter`/`timelineLimiter`）均为单扁平锁；`/control/timeline`（**`219.53 µs/op`**）、`/control/taxii2/.../objects/`（`254.95 µs/op`）与 `/control/attack-graph`（`375.10 µs/op`）均在锁外纯函数投影；`Store.MetricsSnapshot()` 实测仅 **`856.7 ns/op, 256 B/op, 2 allocs/op`**。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| **MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, v6.4.0）** | `64` 连接 / `32` 订阅 / `128` 包 / `64 KiB` 载荷 / `32` QoS2 | `MaxConnsUpperBound=64`、`MaxSubscriptionsUpperBound=32`、`MaxPacketBytes=64 KiB`、`MaxPacketsUpperBound=512` | 变长 1..4B 先检后分配防 OOM；超订阅 `SUBACK 0x80`；零明文密码存储；严禁跨连接 C2 中继；LIFO `defer` 同步落盘 |
| **C8 AI Agent 认知陷阱（`internal/site/agent_trap.go`, v6.4.0）** | 7 规范路由 / `32 KiB` 体 / `4096 B` 令牌 | 精确 `switch normPath`、摩擦档位 `L0..L3` 有界膨胀 | 编码异常 `400`、非法方法 `405` + `Allow: GET, HEAD`；零反射零低级提示词注入破绽 |
| **gRPC / h2c 线缆诱饵（`internal/grpcdecoy`）** | `64` 连接 / `128` 帧 / `32` 流 / `64 KiB` 帧 / `16 KiB` 头块 / 动态表 `4096 B` & `64` 条 | `MaxFramePayloadBytes=64 KiB`、`MaxHeaderBlockBytes=16 KiB`、`MaxHeaderStringBytes=4 KiB`、`MaxGRPCMessageBytes=64 KiB`、`MaxProtoDepth=4`/`64` 串 | 分配前验长；超流 `RST_STREAM(REFUSED_STREAM)`；512 节点静态 Huffman 拒 EOS；`compressed!=0` 绝不解压；LIFO `defer` 防竞态 |
| **杀伤链血缘时间线（`forensics` & `console/timeline.go`）** | 在线 `120 req/10s` / `limit=200` (`1..500`) / 离线 `4096` 事件 | `MaxOfflineTimelineEvents=4096`、`maxTimelineSourceRecords=8192`、`maxTimelineQueryBytes=512` | 在线鉴权前置 `401`/`403`、超限 `429`、弱 ETag `304`、融合 `CampaignSummary.Tokens` 抗环形覆盖；离线标注 `truncated=true` |
| **离线金丝雀生成器（`internal/canary`）** | `7` 格式 / `CampaignLabel <= 128 B` / `BaseURL <= 256 B` / `DNSZone <= 96 B` | `MinKeyBytes=32`, `MaxKeyBytes=128`, `maxKeyFileBytes=144` | 拒符号链接/越界输入/不合规权限；零密钥落盘；SVG `xml.NewDecoder` 强检 |
| **OASIS TAXII 2.1 只读服务端（`internal/console/taxii.go`）** | `120 req/10s` / `limit=100` (`1..500`) / `next=0..100000` / `type <= 8` | `maxTAXII2QueryBytes=512`, `maxTAXII2AcceptHeaderBytes=2048`, `TAXIIMaxContentLength=10 MiB` | 鉴权绝对前置 `401`/`403`；超限 `429` + `Retry-After: 1`；弱 ETag `304` 零开销复用 |
| **AMQP 0-9-1 消息队列诱饵（`internal/amqpdecoy`）** | `64` 连接 / `128` 帧 / `16` 通道 / `64 KiB` 帧 / 深度 `<=4` / `64` 项 | `MaxFramePayloadBytes=64 KiB`、`MaxFieldTableDepth=4`、`maxPublishBodyBytes=1 MiB` | 分配前验长 + `0xCE` 强检；发布载荷仅 256B 重叠扫描零队列驻留；LIFO defer 防竞态 |
| **Search 集群诱饵 C7（`internal/site`）** | 请求体 `32 KiB` / 索引名 `1..64 B` / `ApiKey` 候选 `4096 B` | `maxSearchIndexBytes=64`、12 保留顶级段排除 | 非法路径/遍历 `400`、非法方法 `405`、超体 `413`、非 JSON 对象 `400`；零反射零后端 |
| **签名策略分发包、联邦托管与边缘拉取器** | `8 MiB` 包 / `32..128 B` 密钥 / `32` Peers / 轮询 `30s` / 拉取超时 `10s` | `bundle.MaxBundleBytes=8 MiB`、`MaxPeers=32`、`-policy-poll 1s..24h` | 超限/篡改/过期/回滚拒收并 Fail-Safe 保留旧策略；`/federation/bundle` 前置 `401` 零泄露 |
| 活跃战役数（`-campaigns`）与单战役集合 | `256` 战役 / `64` Worker / `16` VHost / `8` JA4 / `256` 令牌 / `256` 变更环 | `1..4096`、`MaxJA4sPerCampaign=8` | 清理过期 + LRU 淘汰 / 覆盖最旧条目，**永不返回 `429`** |
| Console 攻击拓扑图谱与自主攻击演练场 | `128` 节点 / `1024` 边 / `120 req/10s`；演练种子 `530` / 超时 `30s` | `max_nodes` `8..512`、`Timeout 1s..120s` | 双阶段截断 + 过滤悬空边；演练场 100% 本地回环、先停网络与 10 路诱饵再 `store.Close()` |
| 云密钥面（C6）、Docker/OCI（C5）、Edge 突发分流与 Bridge Drift | 体 `32 KiB`；Edge `4096` LRU (`0 alloc`)；Drift `8 MiB`/`32 KiB` | `MaxBurstTrackedIPs=4096`、`maxSecretsSubpathBytes=128` | 穿越/畸形 `400`、超体 `413`；Allowlist 免疫；`Lstat` 拒符号链接 |
| 其他有线协议诱饵（LDAPv3/Memcached/MySQL/PG/Redis/SMTP/SSH/DNS） | TCP 各 `64` 连接 / `8..32 KiB` 帧；DNS `512B`+4096 桶 | LDAP `MaxBERDepth=8`；Memcached `16 KiB`；SMTP `32 KiB` DATA | 分配前全边界校验、写拒或黑洞吸收、零 `regexp` |
| Doctor 自检（`ouroboros doctor`） | 密钥 `132 B`（bundle `144 B`）/ 响应 `512 KiB` / 超时 `5s` | **`DefaultExpectedMetricFamilies=65`**、`DefaultCertWarnWindow=72h`、`DefaultBundleWarnWindow=24h` | 拒符号链接与非纯数字回环 URL，禁重定向与代理 |
| 原生 TLS JA4 / WebSocket / 24/7 日志轮转、联邦、取证与 OpenMetrics | TLS `16 KiB`；WS `8 KiB`/`16` 帧/`30s`；日志 `1024` 槽 + `0..16` 备份；联邦 `8192` 条；取证 `256 MiB` | Core **`71`** + Edge **`20`** = **`91`** 条固定序列 | `Accept()` 零阻塞；日志 `0600` 原子换盘；零高基数标签杜绝 TSDB 膨胀 |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Event`、`CampaignSummary` 与 `Counters`**：包含全协议计数（v6.4.0 新增 `Counters.MQTTProbes` / `Counters.AgentTrapProbes` 与 `MetricsSnapshot.TotalMQTTProbes` / `MetricsSnapshot.TotalAgentTrapProbes`）及离线金丝雀首兑自动入账的 `CampaignSummary.Tokens`，直供 **Console UI `OUROBOROS v6.4`** **21 张协议态势卡**、5 层攻击拓扑与杀伤链血缘时间线投影。
- **7 类主动防御信号与 36 通道 HoneyToken**：覆盖 `1..36`（含离线金丝雀 `ChannelCanary=33` / `"canary"`、gRPC `ChannelGRPC=34` / `"grpc"`，以及 v6.4.0 新增 MQTT `ChannelMQTT=35` / `"mqtt"` 与 AI Agent Trap `ChannelAgentTrap=36` / `"agent_trap"`）。
- **回环控制面（18 接口）与 Edge 管理面（3 接口）**：
  - 在线杀伤链血缘时间线端点 `GET /control/timeline`（可选 `?campaign={id}&limit=1..500`，默认 `200`），返回与离线 `ouroboros forensics -format timeline-json` 100% 同构的 `ouroboros-timeline-v1`（`mqtt` → `collection`、`agent_trap` → `reconnaissance`），前置 `authorize` + `120 req/10s` 限流 + 零正则强校验 + 查询域弱 ETag `304`；
  - OASIS TAXII 2.1 只读服务端（5 端点）：`GET /control/taxii2/`、`/control/taxii2/api/`、`/control/taxii2/api/collections/`、`/control/taxii2/api/collections/{id}/`、`/control/taxii2/api/collections/{id}/objects/`；
  - `GET /control/cluster`：返回 `ouroboros-cluster-v1` 集群联邦、per-peer 健康与托管签名策略包非敏感元数据（鉴权前置 + 弱 ETag `304`）；
  - `GET /control/attack-graph`：返回 `ouroboros-graph-v1` 确定性 5 层攻击拓扑 JSON（**25 规范协议含 `mqtt`/`agent_trap`/`grpc`/`canary` / 36 通道 / 14 ATT&CK**），鉴权前置 + `120 req/10s` 限流 + 查询域弱 ETag `304`；
  - `/control/metrics` 冻结 **65 指标族 / 71 条固定序列**（新增 `#64 ouroboros_mqtt_probes_total` 与 `#65 ouroboros_agent_trap_probes_total`）；`/edge/metrics` 保持 **20 指标族 / 20 条固定序列**，合计 **85 族 / 91 序列**；
  - `/control/export/stix21`、`/control/export/sigma`、`/control/export/iocs.{json,csv}` 覆盖全栈协议（含 `"mqtt-decoy"` / `"agent-trap-decoy"` / `"grpc-decoy"` / `"canary-decoy"`）与 **14 项 ATT&CK**；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v6.4.0"`**，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, 第 34 包 + Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go`, Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, 第 33 包 + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary`, 第 32 包 + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 二进制协议诱饵（`internal/amqpdecoy`）、C7 合成搜索集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 10 路解耦有线演练场与纯 SVG 交互式攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 协议诱饵、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **65 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、`GET /federation/bundle`、认知摩擦、合成 AI 网关/RAG 与 **14 项** MITRE ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 远程签名策略拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS 终结、多诱饵高可用池、L3/L4 自适应 Tarpit 与 **20 族** Edge 指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译、`ouroboros-forge diff` 与 `ouroboros-forge canary` 详见 [离线场景编译器指南](forge.md)。
- `sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 漂移审计与 `ouroboros-sim v6.4.0`（23 项快测 + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **65 + 20 = 85 指标族（91 序列）**、**Console UI v6.4**、**37 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **25 包 69 项微基准**、`ouroboros-sim v6.4.0` 23 项快测与 `-gauntlet` 5 原型 10 路解耦有线 + C8 实测基线详见 [量化性能基准报告](benchmarks.md)。
- **36 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v6.4.0` **23 项快测 + `-gauntlet` 5 原型 10 路有线 & C8 演练场**与全仓 **38 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
