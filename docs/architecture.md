# Ouroboros v7.3.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v7.3.0** 的系统拓扑、**38/38 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含 **v7.3.0 新增第 38 包 `internal/kafkadecoy`**——纯 Go Apache Kafka 二进制线缆协议诱饵，仅依赖 stdlib + `internal/scene`，经 `go/ast` 静态证明绝对零出站连接；扩展 `internal/engine/kafka.go` Channel 39 `ChannelKafka` 归因、`RecordKafkaProbe` 5 级路径与 `OCSFProductVersion = "v7.3.0"`；扩展 Layer-0 `internal/forensics/sarif.go` 第 12 种离线取证格式 OASIS SARIF 2.1.0 + `ValidateSARIF` 与零耦合在线 `internal/console/sarif.go` 第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级安全流水线 + **Console UI `OUROBOROS v7.3`（22 控制面端点 + 7 处严格 CSP 审计模块含第 5 处 `#exportSARIF` + 24 协议卡 + 28 规范协议 + 74 族指标）**；期望 **74 族**的 `internal/doctor`；**31 项专项快测**与 **13 路解耦有线 `-gauntlet`** 的 `cmd/ouroboros-sim` 以及全仓 **7 个 Layer-0 纯 stdlib 叶包** `bundle`/`federation`/`forensics`/`safejson`/`server`/`siem`/`tlsfp`）、三级锁序与 LIFO `defer` 停机顺序、独立扁平锁、有界内存常数上界，以及全栈控制面与 **原生 OpenMetrics `GET /control/metrics`（74 指标族 80 序列）/ `GET /edge/metrics`（20 指标族 20 序列）= 94 族 / 100 序列** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的企业级多协议动态目标主动防御循环蜜罐、内网横向诱捕、零重构虚拟补丁、自主 AI 行为画像与标准安全发现互操作闭环平台。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM、零真实命令执行与绝对零出站连接**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v7.3.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`；`internal/kafkadecoy`、`internal/mongodecoy` 与 `internal/socksdecoy` 均经 `go/ast` 静态封杀一切 `net.Dial*` / `http.Client`，演练场 100% 限于本地回环 `127.0.0.1:0`。
2. **多端口物理与信任域隔离**：对外 HTTP/C8/C7/C6/C5/WebSocket/AI 网关/迷宫诱捕面（`-listen`）、可选原生 HTTPS/WSS + TLS JA4 诱捕面（`-tls-listen`，经 `server.limited` → `tlsfp.WrapListener` 返回真实 `*tls.Conn`）、可选 **14 路非 HTTP 有线协议诱捕面**（其中 **13 路**为解耦有线诱饵，含 `-kafka-listen`、`-mongo-listen` 与 `-socks-listen`）、单向出站异步 SIEM 通道（无入站端口）、可选多节点 HMAC 联邦入站与签名包分发面（`-fed-listen`，连接槽 `32`）、对内回环观测/SARIF 2.1.0 导出/自主 AI 画像/虚拟补丁导出/事件取证包/Timeline/TAXII 2.1/集群指挥面/攻击图谱/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI `OUROBOROS v7.3`**）以及 `ouroboros-edge` 数据面与回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面全部 **22 个**敏感接口（17 核心端点含 `GET|HEAD /control/export/sarif.json`、`GET|HEAD /control/agent-profiles`、`GET|HEAD /control/mitigations` 与 `GET|HEAD /control/incident-bundle.tar.gz` + 5 个 TAXII 2.1 只读端点）执行常时间 SHA-256 Bearer 鉴权，并可由 `ouroboros doctor -live-console` 自动化核验 **74 族**指标与 `421`。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP/TLS 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；4 套开箱行业预设与全部 14 路非 HTTP 诱饵、C8 认知陷阱、7 格式离线金丝雀、临时 TLS 证书及 39 通道 HoneyToken 全线清零 5 词品牌泄露；Kafka/MongoDB SASL 与 SOCKS5 RFC 1929 凭据载荷均 `defer clear()` 即时清零，SARIF 与 SIEM 导出前均执行无正则凭据脱敏。
4. **严格三级锁序、LIFO 停机顺序、扁平锁、无锁原子指针与严格无环 Import DAG**：
   - L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`, `Options.OnEvent`）**严禁跨层反向或嵌套加锁**；`Store.countActiveAutonomousLocked()` 严格在持有 `s.mu` 内只读扫描 `s.live`/`s.events`/`s.marks`，绝不反向获取 `Campaign.serial` 或 `verdictHub.mu`；
   - `Store.fanOutSinks` 在释放全部锁后深拷贝切片并经 `invokeEventHook`（带 `recover()`）调用 `Options.OnEvent`，由 `siem.Dispatcher.Enqueue` 非阻塞投递，绝不阻塞数据面；
   - `cmd/ouroboros/main.go` 强制**先注册 `defer siemDisp.Close(flushCtx)`、后注册 `defer store.Close()`**，利用 Go LIFO 机制在优雅停机时先终止引擎新事件流入再有界排空（`<= 2s`）并擦除 SIEM Token 内存；Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP 等解耦诱饵的 `handleConn` 均先注册 `defer conn.Close()` 后注册 `defer OnProbe(probe)`，保证遥测先于 TCP EOF 落盘；
   - `Console.ServeHTTP` 将 `GET|HEAD /control/incident-bundle.tar.gz`、`GET|HEAD /control/mitigations`、`GET|HEAD /control/agent-profiles` 与 **`GET|HEAD /control/export/sarif.json`** 均置于全局 `r.Method != GET` 门禁**之前**独立分派，既支持 `HEAD` 预检又严格保护 `HEAD /control/cluster` 等既有端点继续返回 `405`；
   - `BurstTracker.mu` 与 `fixedWindowLimiter.mu`（`graphLimiter`、`taxiiLimiter`、`timelineLimiter`、`evidenceLimiter`、`mitigationLimiter`、`profilesLimiter`、**`sarifLimiter`**）均为严格独立扁平锁；
   - **7 个 Layer-0 纯 Go 标准库叶包**（`bundle`, `federation`, `forensics`, `safejson`, `server`, `siem`, `tlsfp`）零 `internal/*` 导入；`internal/console` 严守仅依赖 `internal/engine` 与 `internal/replay`（零 `bridge`/`siem`/`forensics`/`federation`/`bundle`/`canary`/`kafkadecoy`/`mongodecoy`/`socksdecoy`/`grpcdecoy`/`mqttdecoy` 耦合，通过独立同构实现保证 OASIS SARIF 2.1.0、虚拟补丁、`ouroboros-evidence-v1` 与 `ouroboros-timeline-v1` 在线/离线 100% 契约一致）。
5. **非阻塞 24/7 韧性遥测、94 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：OpenMetrics 冻结 `74` 族 `80` 序列（Core）+ `20` 族 `20` 序列（Edge）= **`94` 族 / `100` 序列**，配 **45 条 Prometheus 告警（26+9+10）**；全仓 **38/38 Go 包**受 `go test -race`、**46 个原生 Go `func Fuzz*`（跨 29 包）**、**29 包 77 项微基准**、`ouroboros-sim` **31 项快测**与 `-gauntlet` 5 原型 **13 路解耦有线 + C8** 演练场持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架、离线金丝雀窃取与 5 原型 13 路有线 & C8 演练智能体"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (C8 Agent Trap / Search C7 / Vault/Consul/etcd C6 / Docker OCI C5 / Cloud IMDS & K8s / AI)"]
        W2["Worker-B (离线 7 格式金丝雀回兑 / X-Agent-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker-C (Kafka / MongoDB / SOCKS5 / MQTT / gRPC / AMQP / SSH / Redis / PG / MySQL / LDAP / Memcached / SMTP / DNS)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理与零重构虚拟补丁层: internal/edge + cmd/ouroboros-edge v7.3.0"]
        EdgeProxy["ouroboros-edge (ApiKey提取 + BundlePuller防回滚热更新 + BurstTracker + -tls-listen + 16节点池 + Tarpit)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 20族, POST /reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / Breaker 熔断 / 全池不可用 Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、TLS JA4、14路非HTTP有线诱捕与多节点联邦层"]
        DecoyEP["HTTP -listen & 原生 TLS -tls-listen (server.limited → tlsfp.WrapListener *tls.Conn)"]
        ProtoEP["Kafka (零出站) | MongoDB (零出站) | SOCKS5 (零出站) | MQTT | gRPC | AMQP | SSH | Redis | PG | MySQL | LDAP | Memcached | SMTP | DNS"]
        FedEP["HMAC Federation Hub -fed-listen / -bundle-file (/ingest + 前置鉴权 /bundle + Peer健康)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon (/.env 第15枚 KAFKA_SASL_PASSWORD) + WebSocket + MCP + GraphQL + API/Diag + Cloud (kafka_sasl_password) + Git/S3 + AI C4 + OCI C5 + Secrets C6 + Search C7 + AgentTrap C8"]
    end

    subgraph Core["核心确定性引擎、自主 AI 画像、签名包、离线金丝雀、SIEM 与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Bundle["internal/bundle (Layer-0 stdlib, ouroboros-bundle-v1 7步先认证后解码)"]
        SIEM["internal/siem (Layer-0 stdlib, 包 #35, CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0, 6协议)"]
        Canary["internal/canary (包 #32, 7格式离线金丝雀 + manifest, 仅依赖 scene)"]
        Scene["internal/scene (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 39通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / RecordKafkaProbe + profile.go 5原型自主度引擎 / 39通道 / 锁外 OnEvent / 联邦8192表)"]
        Config --> Scene
        Scene --> Engine
        Scene --> Canary
    end

    subgraph Sinks["可观测、SARIF 2.1.0、自主 AI 画像、虚拟补丁、取证包、Console UI v7.3、Doctor、演练场与离线编译器"]
        Console["internal/console (Console UI v7.3 22端点含 /control/export/sarif.json + 74族 + 7 CSP模块)"]
        Doctor["internal/doctor + ouroboros doctor v7.3.0 (默认7项 + 可选第8项 signed_bundle_audit, 期望74族)"]
        Prom["Prometheus + 45条告警规则 (94族/100序列 共享回环 Scrape, 含 #44/#45)"]
        Forensics["internal/forensics + ouroboros forensics/verify-evidence (28协议/12格式含 sarif + ValidateSARIF)"]
        Replay["internal/replay (16步零套接字确定性回放 → demo & 离线画像/拓扑/时间线投影)"]
        LogSink["Async Log Sink -log (0600 轮转, OCSF v7.3.0) & Signed Webhook v2"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v7.3.0 (compile / mitigate 4格式 / preflight / drift / sign-bundle / verify-bundle)"]
        Forge["internal/forge + cmd/ouroboros-forge v7.3.0 (5格式编译 + diff + canary 离线金丝雀)"]
        Sim["internal/adversary + cmd/ouroboros-sim v7.3.0 (31项快测含 -kafka/-sarif + -gauntlet 13路演练场)"]
    end

    W1 --> EdgeProxy
    W2 --> DecoyEP
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子/突发分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP -->|"ConnContext → JA4FromContext"| SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe (LIFO defer)"| Engine
    Engine <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FedEP
    Engine -->|"锁外 Options.OnEvent → Fail-Open 1024队列"| SIEM
    SIEM -.->|"SetSIEMStatsProvider (零 siem 导入)"| Console
    FedEP -->|"GET /federation/bundle (前置HMAC + ETag 304)"| EdgeProxy
    FedEP -->|"ClusterSummary + Bundle 元数据 (SetClusterProvider)"| Console
    Engine --> Console
    Engine --> LogSink
    Replay --> Console
    Console --> ConsoleEP
    Doctor -.->|"回环74族指标 + 421 + 可选签名包审计"| ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    ConsoleEP -->|"GET|HEAD /control/export/sarif.json & /incident-bundle.tar.gz"| Forensics
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    LogSink -->|"原生 JSONL / OCSF 2004 v7.3.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v7.3.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json + 4格式虚拟补丁"| Scene
    Bridge -->|"signed-bundle.json (ouroboros-bundle-v1)"| Bundle
    Bundle --> FedEP
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Forge -->|"canary 子命令 (7格式离线资产)"| Canary
    Sim -.->|"31项快测 + 5原型13路有线 & C8 全真回环演练"| EdgeProxy
```

---

## 3. Go 包职责与严格 Import DAG（38/38 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **38 个 Go 包（5 `cmd/` + 1 `config` + 32 `internal/`）均具备完整单元测试/集成测试覆盖（38/38）**，并严守七条反循环依赖架构红线：

1. **Layer-0 纯标准库叶包（共 7 个，零 `internal/*` 导入）**：`internal/bundle`、`internal/federation`、`internal/forensics`（含 `timeline.go`/`records.go`/`evidence.go`/`sarif.go`）、`internal/safejson`、`internal/server`、`internal/siem` 与 `internal/tlsfp`（另含 `config` 仅依赖 `embed`）严禁 import 任何 `internal/*`、`os/exec` 或第三方库；`internal/engine` 严禁 import `internal/{kafkadecoy,mongodecoy,socksdecoy,siem,bundle,canary,grpcdecoy,mqttdecoy,tlsfp,federation,forensics,doctor}`，仅依赖 `internal/scene`。
2. **离线金丝雀包隔离边界**：`internal/canary`（包 #32）仅依赖 Go 1.22 标准库与 `internal/scene`（严禁 import `internal/engine`、`regexp` 或 `os/exec`）。
3. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge` 与 `internal/bundle`（零 `internal/federation` 导入），因此 `internal/bridge`（含 `mitigate.go`）绝对禁止 import `internal/{edge,bundle,federation}`。
4. **Console 指挥面、SARIF 2.1.0 导出、自主 AI 画像、虚拟补丁导出、事件取证包、SIEM 状态、Timeline 与 TAXII 2.1 零耦合边界**：`internal/console` 严守仅导入 `internal/engine` 与 `internal/replay`（**绝对禁止导入 `internal/bridge`、`internal/siem`、`internal/forensics`、`internal/federation`、`internal/bundle`、`internal/canary`、`internal/kafkadecoy`、`internal/mongodecoy`、`internal/socksdecoy`、`internal/grpcdecoy` 或 `internal/mqttdecoy`**），通过 `SetSIEMStatsProvider` 与 `SetClusterProvider` 解耦集群与 SIEM 状态，并通过独立同构实现保证 OASIS SARIF 2.1.0、虚拟补丁、`ouroboros-evidence-v1` 与 `ouroboros-timeline-v1` 在线/离线 100% 契约同构。
5. **13 路解耦协议诱捕器与引擎反循环**：**`internal/kafkadecoy`（v7.3.0 新增包 #38，受 `go/ast` 零出站连接静态审核）**、`internal/mongodecoy`（包 #37，受 `go/ast` 零出站连接静态审核）、`internal/socksdecoy`（包 #36，受 `go/ast` 零出站拨号静态审核）、`internal/mqttdecoy`、`internal/grpcdecoy`、`internal/amqpdecoy`、`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、`internal/ldapdecoy`、`internal/memcacheddecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy` 共 **13 个**解耦有线诱捕包绝对禁止 import `internal/engine`、`regexp`、`os/exec` 或任何第三方协议栈，仅依赖 Go 1.22 标准库与 `internal/scene`。
6. **Doctor 审计引擎单向无环汇聚**：`internal/doctor` 仅单向导入 `internal/{bridge,bundle,edge,federation,scene,tlsfp}`，严禁 import `cmd/`、`internal/engine`、`internal/console` 或 `os/exec`。
7. **自主攻击演练场顶层汇聚**：`internal/adversary` 仅由顶层 `cmd/ouroboros-sim` 导入（所有 `internal/*` 包对其入度为 `0`）。

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    BRCMD["cmd/ouroboros-bridge"]
    FGCMD["cmd/ouroboros-forge"]
    EDCMD["cmd/ouroboros-edge"]
    SIMCMD["cmd/ouroboros-sim"]
    ADV["internal/adversary (顶层演练包, 13路解耦有线 + C8)"]
    CFG["config"]
    SJ["internal/safejson (Layer-0 stdlib)"]
    SRV["internal/server (Layer-0 stdlib)"]
    BND["internal/bundle (Layer-0 stdlib)"]
    TLS["internal/tlsfp (Layer-0 stdlib)"]
    FED["internal/federation (Layer-0 stdlib)"]
    FOR["internal/forensics (Layer-0 stdlib, 28协议/12格式含 sarif.go/evidence.go)"]
    SIEM["internal/siem (包 #35, Layer-0 stdlib)"]
    SCN["internal/scene (39通道 + DeriveCanarySigningKey)"]
    CAN["internal/canary (包 #32, 零 engine/regexp)"]
    GRPC["internal/grpcdecoy (包 #33, 纯Go h2c/HPACK/Proto)"]
    MQTT["internal/mqttdecoy (包 #34, 纯Go MQTT 3.1.1 IoT/OT)"]
    SOCKS["internal/socksdecoy (包 #36, 零出站拨号 AST 证明)"]
    MONGO["internal/mongodecoy (包 #37, BSON/OP_MSG + 零出站 AST 证明)"]
    KAFKA["internal/kafkadecoy (v7.3.0 包 #38, 9 API + RecordBatch v2 + 零出站 AST 证明)"]
    ENG["internal/engine (含 RecordKafkaProbe + RecordMongoProbe + profile.go)"]
    SITE["internal/site (含 C8 AgentTrap + C7 Search + KAFKA_SASL_PASSWORD)"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    MYS["internal/mysqldecoy"]
    LDP["internal/ldapdecoy"]
    MCD["internal/memcacheddecoy"]
    AMQP["internal/amqpdecoy"]
    DNS["internal/dnsdecoy"]
    SMTP["internal/smtpdecoy"]
    DOC["internal/doctor (期望74族)"]
    RPL["internal/replay"]
    CON["internal/console (74族 + 22端点含 /export/sarif.json + 7 CSP模块)"]
    BRG["internal/bridge (含 mitigate.go 4格式编译器, 零 edge/bundle 导入)"]
    FRG["internal/forge"]
    EDG["internal/edge (含 ApiKey + burst + puller, 零 fed 导入)"]

    CMD --> CFG
    CMD --> SRV
    CMD --> BND
    CMD --> CAN
    CMD --> GRPC
    CMD --> MQTT
    CMD --> SOCKS
    CMD --> MONGO
    CMD --> KAFKA
    CMD --> TLS
    CMD --> SIEM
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
    SIMCMD --> SIEM
    SIMCMD --> CON
    SIMCMD --> FOR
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
    SIMCMD --> SOCKS
    SIMCMD --> MONGO
    SIMCMD --> KAFKA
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
    ADV --> SOCKS
    ADV --> MONGO
    ADV --> KAFKA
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
    SOCKS --> SCN
    MONGO --> SCN
    KAFKA --> SCN
    DNS --> SCN
    SMTP --> SCN
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 **38/38** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **29 个包**另含 `bench_test.go` 共 **77 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`doctor`/`forensics`/`verify-evidence`/`demo`/`version`）、**v7.3.0 `-kafka-listen` 接线与 `forensics -format sarif`（第 12 格式）**、`-mongo-listen`、`-socks-listen`、`-siem-*` 与 `-evidence-key-file` 接线、LIFO `defer` 停机顺序 | `config`, `internal/{amqpdecoy,bundle,canary,console,dnsdecoy,doctor,engine,federation,forensics,grpcdecoy,kafkadecoy,ldapdecoy,memcacheddecoy,mongodecoy,mqttdecoy,mysqldecoy,pgdecoy,redisdecoy,scene,server,siem,site,smtpdecoy,socksdecoy,sshdecoy,tlsfp}` | `main`（`const version = "v7.3.0"`） | 零外部 CLI 框架；先 `defer siemDisp.Close` 后 `defer store.Close`；`verify-evidence` 退出码 `0`/`1`/`2`；`defer clear` 擦除所有密钥 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）、`mitigate` 零重构虚拟补丁编译（`nginx`/`envoy`/`k8s-netpol`/`modsec`，退出码 `0`/`1`/`2`）、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 签名策略包工作流与治理闭环 CLI | `internal/{bridge,bundle,edge,scene}` | `main`（`const version = "v7.3.0"`） | 组合根依赖 `bundle`/`edge`/`scene` 反循环；`defer clear(key)`；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译、语义 Diff 与 `canary` 7 格式离线金丝雀生成 CLI（`compile`/`inspect`/`diff`/`canary`/`version`） | `config`, `internal/{canary,forge,scene}` | `main`（`const version = "v7.3.0"`） | `diff` / `canary` 退出码 `0`/`1`/`2`；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 `-policy-url`/`-policy-key-file`/`-policy-poll` 远程签名策略拉取、`-auto-divert-*`、`-tls-*`、`-decoy` 多诱饵池与 `SIGHUP` 热重载 | `internal/{bundle,edge,server,tlsfp}` | `main`（`const version = "v7.3.0"`） | `-policy-url` 与 `-policy-key-file` 互为必选配对；纯 `-policy-url` Fail-Open 起步；优雅停机调用 `stopPuller()` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发快测（**31 项专项含 `-kafka=true` / `-sarif=true`**）、CI/CD 回归闸门与 `-gauntlet` 5 原型 **13 路解耦有线诱饵 + C8** 自主攻击演练场 CLI | `config`, `internal/{adversary,amqpdecoy,console,dnsdecoy,engine,federation,forensics,grpcdecoy,kafkadecoy,ldapdecoy,memcacheddecoy,mongodecoy,mqttdecoy,mysqldecoy,pgdecoy,redisdecoy,scene,siem,site,smtpdecoy,socksdecoy,tlsfp}` | `SimConfig`, `SimReport`, `ComparisonSummary`, `main`（`const version = "v7.3.0"`） | `-gauntlet` 与 `-target` 互斥退 `1`；原子 `0644` 拒符号链接；端到端核验 Kafka Wire 跨协议回兑、在线 SARIF 2.1.0 + `forensics.ValidateSARIF` 与 `#73`/`#74` |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、与 C5/C6/C7/C8 零冲突且 OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | **无（Layer-0 纯 Go stdlib 叶包 #1）** | `Decode(b []byte, dst any) error` | 键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP/TLS 多监听网络边界、连接槽限流（`limited`）、`Endpoint.{WrapListener,ConnContext}`、`Host` 校验（`Wrap`）、超时与优雅停机 | **无（Layer-0 纯 Go stdlib 叶包 #2）** | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环；先 `limited` 再 `WrapListener` 防握手洪泛 |
| `internal/bundle` ★ | 纯 Go 1.22 标准库签名策略/场景分发包（`ouroboros-bundle-v1` 13 字段、先认证再解码 7 步验签）、`FuzzBundleVerify` 与 `BenchmarkBundleSignVerify` | **无（Layer-0 纯 Go stdlib 叶包 #3）** | `SchemaVersion`, `Bundle`, `Sign`, `Verify`, `LoadKeyFile`, `ReadFile`, `WriteFileAtomic` | `MaxBundleBytes=8 MiB`；密钥 `32..128 B`；零 `internal/*`/`regexp`/`os/exec` |
| `internal/tlsfp` ★ | 纯 Go 1.22 标准库 TLS ClientHello 36B JA4 指纹、`WrapListener` + `prefixConn` + `ConnContext`、ECDSA 临时证书与 `0600`/TOCTOU PEM 加载、`FuzzTLSClientHelloJA4` 与 2 项基准 | **无（Layer-0 纯 Go stdlib 叶包 #4）** | `Info`, `ParseClientHello`, `ValidJA4`, `WrapListener`, `ConnInfo`, `ConnContext`, `JA4FromContext` | `Accept()` 零 I/O 返回真实 `*tls.Conn`；`MaxClientHelloBytes=16 KiB`、`5s` peek 超时 |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 联邦 Hub（`POST /federation/ingest` + 强制前置鉴权 `GET /federation/bundle`、无锁 `atomic.Pointer` 防回滚托管、`ClusterSummary()`）、`FuzzFederationEnvelope` 与 2 项基准 | **无（Layer-0 纯 Go stdlib 叶包 #5）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `SignBundleRequest`, `NewHub`, `Hub`, `SetBundleBytes`, `ClusterSummary` | `GET /federation/bundle` 先 HMAC 再查存在性与 ETag；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证（**14 项冻结 ATT&CK / 28 规范协议含 `kafka`**）、**v7.3.0 `sarif.go`（OASIS SARIF 2.1.0 `BuildSARIF` / `RenderSARIF` / `ValidateSARIF`、8 规则 `OURO-001`..`OURO-008`、14 ATT&CK、第 12 种离线格式）**、时间线、统一脱敏记录流与签名事件取证包（`evidence.go` 6/7 冻结载荷、`EvidenceVersion = "v7.3.0"`）、**3 个 Fuzz（新增 #46）**与 **3 项基准（新增 #77）** | **无（Layer-0 纯 Go stdlib 叶包 #6）** | `Analyze`, `BuildTimeline`, **`BuildSARIF`**, **`RenderSARIF`**, **`ValidateSARIF`**, **`ErrSARIFInvalid`**, `ParseRecords`, `BuildOfflineEvidenceBundle`, `VerifyEvidenceBundle`, `LoadEvidenceKeyFile` | SARIF 32 MiB/非 `null` 数组/相对 URI 净化；取证包 4 维反炸弹；防 `kafka-client/`/`mongo-client/` UA 伪造；零 `internal/*`/`regexp`/`os/exec` |
| `internal/siem` ★ | 纯 Go 1.22 标准库多格式实时 SIEM/SOAR 导出器（ArcSight CEF:0 / RFC 5424+6587 Syslog / Splunk HEC / Elastic ECS 8.11.0）、Fail-Open 非阻塞有界 `Dispatcher`、6 协议传输、`FuzzSIEMFormatAndEscape` 与 `BenchmarkSIEMFormatAll4` | **无（Layer-0 纯 Go stdlib 叶包 #7）** | `Version` (`"v7.3.0"`), `ECSVersion` (`"8.11.0"`), `Event`, `Dispatcher`, `NewDispatcher`, `EncodeCEF`, `EncodeSyslog5424`, `EncodeSplunkHEC`, `EncodeElasticECS`, `LoadTokenFile`, `RedactTargetURL` | 零 `internal/*`/`regexp`/`os/exec`；队列默认 `1024 [16..16384]` 非阻塞；HTTP 禁重定向 `3s` 超时；`file://` `0600`+TOCTOU；`Close` 排空 `<= 2s` + `clear(token)` |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow` + `WithCanaryKey`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**39 通道** 4 形态 HoneyToken（`1..39`，新增 `ChannelKafka = 39` `"kafka"`）与 `DeriveCanarySigningKey`、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelCanary`, `ChannelGRPC`, `ChannelMQTT`, `ChannelAgentTrap`, `ChannelSOCKS`, `ChannelMongo`, **`ChannelKafka`**, `EpochWindow`, `WithCanaryKey`, `VerifyAnyTokenWindow` | 纯计算、无状态、零网络与磁盘 I/O；配置上限 `32 KiB`；Canary 槽严限 `cl.Channel == 33` |
| `internal/canary` ★ | 纯 Go 7 格式离线金丝雀诱饵资产生成器与 `canary-manifest.json`（`Version = "v7.3.0"`）、`FuzzCanaryGenerate` 与 `BenchmarkCanaryGenerateAll` | `internal/scene`（零 `engine`/`regexp`/`os/exec`） | `Version`, `SchemaVersion`, `Options`, `Manifest`, `Pack`, `Generate`, `LoadCanaryKeyFile`, `WritePack` | 零密钥落盘；7 格式防注入与 SVG `xml.NewDecoder` 自检；零 OpSec 5 禁词泄露 |
| `internal/grpcdecoy` ★ | 纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆诱饵（Channel 34）、`FuzzGRPCH2FrameAndHPACK` 与 `BenchmarkGRPCWireRPC` | `internal/scene` | `DefaultTokenChannel` (`34`), `Config`, `Server`, `Probe`, `ReadFrame`, `EncodeHuffman`, `DecodeHuffman`, `ExtractProtoStrings` | `64 KiB` 帧、512 节点静态 Huffman、动态表 `<= 4096 B`/`64` 条、`compressed!=0` 绝不解压、LIFO `defer` |
| `internal/mqttdecoy` ★ | 纯 Go MQTT 3.1.1 / 3.1 IoT/OT Broker 线缆诱饵（Channel 35）、`FuzzMQTTPacketDecode` 与 `BenchmarkMQTTWireSession` | `internal/scene` | `DefaultTokenChannel` (`35`), `MaxPacketBytes` (`64 KiB`), `Config`, `Server`, `Probe`, `DecodePacket`, `MatchTopicFilter` | `MaxConns=64`、`MaxSubscriptions=32`、分配前验长、零明文密码存储、§4.7.2 `$SYS` 隔离、零跨连接 C2 中继 |
| `internal/socksdecoy` ★ | 纯 Go SOCKS5 (RFC 1928 / RFC 1929) 内网横向代理线缆诱饵（Channel 37 `"socks5"`）、5 类 `TargetClass`、进程内 IMDS/内网 JSON/Raw 合成应答、`FuzzSOCKS5WireAndTunnel` 与 `BenchmarkSOCKS5PivotSession` | `internal/scene`（零 `engine`/`net/http`/`regexp`/`os/exec`） | `DefaultTokenChannel` (`37`), `Config`, `Server`, `Probe`, `ParseGreeting`, `ParseUserPassAuth`, `ParseRequest`, `ClassifyTarget`, `BuildReply`, `BuildTunnelResponse` | `go/ast` 静态证明绝对零出站拨号；`defer clear(auth.Password)` 零明文存储；`BIND`/`UDP` `REP=0x07`；`MaxTunnelReadBytes=8 KiB`；LIFO `defer` |
| `internal/mongodecoy` ★ | 纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY` -> `OP_REPLY`) + BSON 1.1 文档库线缆诱饵（Channel 38 `"mongodb"`）、10+2 类型编解码、命令状态机与 SASL 内存清零、`FuzzMongoWireAndBSON` 与 `BenchmarkMongoWireSession` | `internal/scene`（零 `engine`/`net/http`/`regexp`/`os/exec`） | `DefaultTokenChannel` (`38`), `BSONDoc`, `DecodeBSON`, `EncodeBSON`, `WireMessage`, `ReadMessage`, `EncodeOpMsg`, `EncodeOpReply`, `Config`, `Server`, `Probe`（26 字段） | `go/ast` 静态证明绝对零出站连接；16B Header 先检 `16..64 KiB` 再分配 + `defer clear(payload)`；BSON 深度 `<= 8`；8 类写零持久化；LIFO `defer` |
| **`internal/kafkadecoy`** ★ *(v7.3.0 新增第 38 包)* | 纯 Go Apache Kafka 二进制线缆协议诱饵（Channel 39 `"kafka"`）、9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C `RecordBatch v2` + SASL PLAIN/SCRAM 内存清零、**`FuzzKafkaWireFrameAndRecordBatch`（Fuzz #45）**与 **`BenchmarkKafkaWireSession`（Bench #76）** | `internal/scene`（零 `engine`/`net/http`/`regexp`/`os/exec`） | `DefaultTokenChannel` (`39`), `MinFrameLen` (`8`), `MaxFrameLen` (`64 KiB`), `RequestHeader`, `Frame`, `ReadFrame`, `EncodeFrame`, `EncodeRequest`, `RecordBatchV2`, `EncodeRecordBatchV2`, `DecodeRecordBatchV2`, `Config`, `DefaultConfig`, `Server`, `New`, `Probe`（24 字段） | `go/ast` 静态证明绝对零出站连接；4B 大端先检 `8..64 KiB` 再分配 + `clear()`；拒压缩批次；`Produce` 零持久化零扇出；4 主题/2 消费组零反射；LIFO `defer` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、**v7.3.0 `kafka.go`（`RecordKafkaProbe` 5 级路径 + `TotalKafkaProbes`）+ `OCSFProductVersion = "v7.3.0"`**、`mongo.go`、`profile.go`（`ClassifyAgentProfiles` + 单一事实来源 `countActiveAutonomousLocked`）、锁外 `Options.OnEvent` 钩子、全协议记账、`sinks.go`、`friction.go`、联邦合并表、`FuzzEngineAgentProfileClassifier` 与 5 项基准 | `internal/scene` | `Store`, **`RecordKafkaProbe`**, **`KafkaProbe`**, `RecordMongoProbe`, `ClassifyAgentProfiles`, `AgentProfileReport`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`TestKafkaProbeNoPlaintextPasswordField` 反射审计；零 `kafkadecoy`/`mongodecoy`/`socksdecoy`/`siem` 依赖 |
| `internal/site` ★ | 对外 HTTP（含 `/.env` 第 15 枚 `KAFKA_SASL_PASSWORD`/`KAFKA_BROKERS` 与 K8s Secret `kafka_brokers`/`kafka_sasl_password` 诱饵）/ C8 AI Agent Trap (7 路由, Channel 36) / Search C7 / 云密钥面 C6 / WebSocket / Docker & OCI C5 / MCP SSE / 云原生 / 迷宫 / AI 网关诱捕面、8 个 Fuzz 与 10 项基准 | `internal/{engine,scene,tlsfp}` | `New`, `(*Site).WithJA4Extractor`, `ParseWSFrame`, `WSFrame` | 零真实后端 / 零 `os/exec` / 零反射 / 零低级提示词注入破绽；精确路由互斥 |
| `internal/amqpdecoy` ★ | 纯 Go AMQP 0-9-1 / RabbitMQ 线缆诱饵（Channel 31）、`FuzzAMQPReadFrame` 与 `BenchmarkAMQPHandshakeAndGet` | `internal/scene` | `Config`, `Server`, `Probe`, `Frame`, `ReadFrame`, `ParseFieldTable` | `64 KiB` + `0xCE`、`MaxFieldTableDepth=4`、零队列驻留、LIFO `defer` |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `ReadPacket`, `ComputeHASSH` | `MaxConns=64`、`MaxPacketBytes=8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 诱饵（Channel 16）、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadCommand` | `MaxConns=64`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 诱饵（Channel 17）、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadStartupPacket` | `MaxConns=64`、`MaxMessageBytes=32 KiB`、写拒 `42501` |
| `internal/mysqldecoy` ★ | 纯 Go MySQL Protocol v10 诱饵（Channel 24）、`FuzzMySQLWireProtocol` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadPacket` | `MaxPacketBytes=32 KiB`（拒 `0xFFFFFF`）、写拒 `1142 42000` |
| `internal/ldapdecoy` ★ | 纯 Go RFC 4511 LDAPv3 ASN.1 BER 目录诱饵（Channel 26）、`FuzzLDAPBERParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadMessage`, `DecodeBER` | `MaxBERDepth=8`、`MaxBERElements=256`、拒 `0x80` 不定长 |
| `internal/memcacheddecoy` ★ | 纯 Go Memcached ASCII 缓存诱饵（Channel 27）、`FuzzMemcachedParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadCommand` | `MaxValueBytes=16 KiB`、`MaxKeysPerGet=32`、零共享污染 |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀（Channel 18）、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ParseQuery`, `HandlePacket` | `512 B` 反放大、栈位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| `internal/smtpdecoy` ★ | 纯 Go RFC 5321/4954 ESMTP/SMTP 诱饵（Channel 22）、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadLine`, `ParseCommand` | `MaxDataBytes=32 KiB` 零外发黑洞 |
| `internal/doctor` ★ | 部署安全与 OpSec 自检审计引擎（默认 7 项 + 可选第 8 项 `signed_bundle_audit`、**74 族**回环指标与 `421` 探测）与 `BenchmarkDoctorRun` | `internal/{bridge,bundle,edge,federation,scene,tlsfp}` | `SchemaVersion`, `Version` (`"v7.3.0"`), **`DefaultExpectedMetricFamilies` (`74`)**, `Run` | `Lstat`+`SameFile` 拒符号链接；`clear` 擦除密钥；纯数字回环防 SSRF |
| `internal/console` ★ | 回环观测、**v7.3.0 `sarif.go`（第 22 端点 `GET\|HEAD /control/export/sarif.json` 6 级流水线 + `SetSARIFRateLimit` + `BuildSARIFFromSnapshot`/`RenderSARIFFromSnapshot`）+ Console UI `OUROBOROS v7.3`（第 5 处 CSP 审计模块内置 `#exportSARIF` + 24 协议卡 + 28 协议图谱 + Kafka Timeline `collection`）**、`profiles.go`、虚拟补丁导出、事件取证包、`SetSIEMStatsProvider`、OASIS TAXII 2.1（5 端点）、**22 控制面接口**、原生 OpenMetrics（**74 族 80 序列**）、3 个 Fuzz 与 3 项基准 | `internal/engine`, `internal/replay`（**零 `bridge`/`siem`/`forensics`/`federation`/`bundle`/`canary`/`kafkadecoy`/`mongodecoy`/`socksdecoy`/`grpcdecoy`/`mqttdecoy` 依赖**） | `New`, **`SetSARIFRateLimit`**, **`BuildSARIFFromSnapshot`**, **`RenderSARIFFromSnapshot`**, `SetAgentProfilesRateLimit`, `BuildLiveMitigation`, `SetSIEMStatsProvider`, `SetEvidenceSigningKey`, `SetClusterProvider`, `BuildTimelineFromSnapshot`, `BuildTAXII2ObjectsFromSnapshot`, `BuildAttackGraphFromSnapshot` | 回环独占；`StrictAuthority`；`/control/export/sarif.json` 等 4 端点置于全局 GET 门禁前；**7 大**高敏感前端模块零 `innerHTML`/零 `.style.`/`page.html` 零外链静态审计 |
| `internal/adversary` ★ | 自主攻击智能体 5 原型 **13 路解耦有线诱饵（含 Apache Kafka）+ C8** 对抗演练场（`Version = "v7.3.0"`）、离线 `forensics.Analyze` 真值核验、三格式计分卡、`FuzzAdversaryOptionsAndScorecard` 与 `BenchmarkAdversaryScorecardRender` | `config`, `internal/{scene,engine,site,console,edge,forensics,amqpdecoy,grpcdecoy,kafkadecoy,mongodecoy,mqttdecoy,socksdecoy,redisdecoy,pgdecoy,mysqldecoy,ldapdecoy,memcacheddecoy,smtpdecoy,dnsdecoy}` | `SchemaVersion`, `Version` (`"v7.3.0"`), `GauntletScorecard`, `Run` | 100% 本地回环 `127.0.0.1:0` 零外联；先停网络与 13 路解耦诱饵再 `store.Close()` |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物、`mitigate.go`（零重构 4 格式虚拟补丁编译器）、8 项 `preflight`、`drift` 漂移审计、`feedback`、2 个 Fuzz 与 7 项基准 | `internal/scene` | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `BuildMitigationInputFromBytes`, `LoadMitigationInputFiles`, `CompileMitigation`, `WriteMitigationFile`, `PreflightDir`, `AnalyzeDrift` | `16 MiB` / `8 MiB` 上限；`Lstat`+`SameFile` 拒符号链接；虚拟补丁全链路零正则白名单防注入 |
| `internal/forge` ★ | 5 格式只读摄入、OpSec 编译、`diff.go` 语义对比、2 个 Fuzz 与 4 项基准 | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离 |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v7.3.0"`）、`Authorization: ApiKey` 提取、远程签名策略拉取与防回滚热更新、Per-IP 突发自动分流、多诱饵池、L3/L4 Tarpit、300s 熔断器、**20 族 `/edge/metrics`**、3 个 Fuzz 与 9 项基准 | `internal/{bridge,bundle,engine,scene}` | `Version`, `BundlePuller`, `Proxy.ApplyBundleBytes`, `BurstTracker`, `SelectDecoyIndex`, `Breaker`, `Proxy`, `RenderMetrics` | `8 MiB` 策略上限；网络 I/O 锁外执行；`StrictGreater` 拒收保旧策略；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序、LIFO 停机与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、可选原生 TLS 诱捕面（独立 `128`）、Console 回环台（`32`）与可选联邦入站/分发面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器（含 Apache Kafka、MongoDB Wire 与 SOCKS5）通过 `MaxConns`（`64`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量与 4096 桶 LRU 限速。
- **LIFO 停机与三级锁序**：捕获 `SIGINT`/`SIGTERM` 后经共享 `runCtx` 协调排空全部监听面，按 LIFO `defer` 顺序**先执行 `store.Close()`** 刷盘日志、排空 Webhook 并结束 `Options.OnEvent` 流入，**再执行 `siemDisp.Close(flushCtx)`**（`DefaultFlushTimeout = 2s`）有界排空剩余 SIEM 队列、关闭传输并 `clear(token)` 擦除密钥，同时 `defer front.ClearEvidenceSigningKey()` 擦除在线取证签名密钥。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| **Apache Kafka 二进制线缆诱饵（`internal/kafkadecoy`, v7.3.0）** | `64` 连接 / `128` 请求 / 帧 `8..64 KiB` / 批 `61..64 KiB` / `64` 记录 / `32` 头 / SASL 与 Produce 扫描 `4096 B` | `MaxConnsUpperBound=64`、`MaxRequestsUpperBound=128`、`MinFrameLen=8`、`MaxFrameLen=64 KiB`、`DefaultTokenChannel=39` | `go/ast` 静态封杀出站连接；先检 4B 大端帧长再分配防 OOM；拒压缩位；SASL `clear()` 零明文；Produce 零持久化零扇出；LIFO `defer` 同步落盘 |
| **OASIS SARIF 2.1.0 离线/在线导出（`forensics/sarif.go` & `console/sarif.go`, v7.3.0）** | `MaxSARIFResults=1024` / 校验 `<= 32 MiB` / 消息 `<= 512 B` / URI `<= 8` 段 (`<= 256 B`) / 在线 `60 req/10s` / 查询 `<= 160 B` | `MaxSARIFResults=1024`、`defaultSARIFRateLimit=60`、`maxSARIFQueryBytes=160` | 确定性四键排序截断并置位 `truncated=true`；在线超频 `429` + `Retry-After: 1`；弱 `ETag 304` 零重复渲染；仅 `GET 200` 递增 `#74` |
| **MongoDB Wire 文档库诱饵（`internal/mongodecoy`）** | `64` 连接 / `128` 消息 / 帧与 BSON `64 KiB` / 嵌套深度 `8` / 字段 `128` / 总元素 `512` / 键 `128 B` / 串与二进制 `16 KiB` / SASL 扫描 `4096 B` | `MaxConnsUpperBound=64`、`MaxMessagesUpperBound=128`、`MaxMessageBytes=64 KiB`、`MaxBSONNestingDepth=8`、`DefaultTokenChannel=38` | `go/ast` 静态封杀出站连接；先检 16B Header 再分配防 OOM；SASL `clear()` 零明文；8 类写命令零持久化；LIFO `defer` 同步落盘 |
| **自主 AI 行为画像与 `/control/agent-profiles`（`engine/profile.go` & `console/profiles.go`）** | 节律样本 `2048` / 单间隔 `86,400,000 ms` / 在线 `60 req/10s` / 查询 `<= 160 B` / 前端最多渲染前 `8` 张高分卡 | `AutonomousAgentThreshold=60`、`maxProfileCadenceSamples=2048`、`defaultAgentProfilesRateLimit=60`、`maxAgentProfilesQueryBytes=160` | 纯函数零锁；无符号秒差防 `int64` 溢出；在线超频 `429` + `Retry-After: 1`；弱 `ETag 304` 零重复分类；空载实时 gauge `O(1)` 归零 |
| **SOCKS5 内网横向代理诱饵（`internal/socksdecoy`）** | `64` 连接 / 首包隧道 `8 KiB` / Idle `15s` / 硬寿命 `60s` / Greeting `257 B` / Auth `513 B` / Req `262 B` | `MaxConnsUpperBound=64`、`DefaultMaxTunnelReadBytes=8 KiB`、`DefaultTokenChannel=37` | `go/ast` 静态封杀出站拨号；`BIND`/`UDP` 返 `REP=0x07`；密码 `defer clear` 零明文；LIFO `defer` 同步落盘 |
| **零重构虚拟补丁编译器（`bridge/mitigate.go` & `console/mitigations.go`）** | 单输入 `16 MiB` / `256` IP / `128` 路径 / `64` 令牌 / 在线 `60 req/10s` / 查询 `<= 128 B` | `MaxMitigateInputBytes=16 MiB`、`MaxMitigationIPs=256`、`MaxMitigationPaths=128`、`MaxMitigationTokens=64`、`ModSecRuleIDBase=9900001` | 确定性排序截断防规则爆炸；在线超频 `429` + `Retry-After: 1`；弱 `ETag 304` 零重复生成 |
| **实时 SIEM/SOAR 导出器（`internal/siem`）** | 队列 `1024` / Syslog `8192 B` / SD `220 B` (`3800 B` 总) / Token 文件 `528 B` | `QueueSize [16..16384]`、`DefaultHTTPTimeout=3s`、`DefaultFlushTimeout=2s`、`maxHTTPResponseDrain=4096` | 非阻塞 `select` 满队仅 `Dropped++`（Fail-Open 零阻塞数据面）；HTTP 禁重定向；停机超时取消在途 I/O |
| **事件取证归档包（`ouroboros-evidence-v1`）** | 压缩 `32 MiB` / `64` 文件 / 单文件 `16 MiB` / 总解压 `64 MiB` / 在线 `30 req/10s`（6/7 冻结载荷不变） | `MaxEvidenceCompressedBytes=32 MiB`、`MaxEvidenceFiles=64`、`MaxEvidenceSingleFileBytes=16 MiB`、`MaxEvidenceTotalBytes=64 MiB` | 超限立即终止解压并返 `ErrEvidenceInvalid`（防 10 GiB 全零 gzip 炸弹）；在线超频 `429` + `Retry-After: 1` |
| **MQTT 3.1.1 / gRPC h2c / AMQP 0-9-1 线缆诱饵** | 各 `64` 连接 / `64 KiB` 帧或载荷 / 订阅 `32` / 流 `32` / 通道 `16` | `MaxPacketBytes=64 KiB`、`MaxFramePayloadBytes=64 KiB`、`MaxHeaderBlockBytes=16 KiB`、`MaxFieldTableDepth=4` | 分配前验长防 OOM；MQTT 零明文密码与零 C2 中继；gRPC 禁压炸弹；AMQP 零队列驻留 |
| **C8 AI Agent Trap / Search C7 / 云密钥面 C6 / Docker C5** | 请求体 `32 KiB` / 令牌 `4096 B` / 索引 `1..64 B`（排除 12 保留段） | 精确路由互斥、`maxSearchIndexBytes=64`、`maxSecretsSubpathBytes=128` | 非法方法 `405`、编码/路径异常 `400`、超体 `413`；零反射零低级提示词注入破绽 |
| **杀伤链时间线、TAXII 2.1 与 5 层攻击拓扑图谱** | 各 `120 req/10s` / `limit 1..500` / `max_nodes 8..512` / 硬边 `1024` | `MaxOfflineTimelineEvents=4096`、`TAXIIMaxContentLength=10 MiB` | 鉴权绝对前置 `401`/`403`；超限 `429`；弱 ETag `304` 零开销复用 |
| **签名策略分发包、联邦托管与边缘拉取器** | `8 MiB` 包 / `32..128 B` 密钥 / `32` Peers / 轮询 `30s` | `bundle.MaxBundleBytes=8 MiB`、`MaxPeers=32`、`-policy-poll 1s..24h` | 超限/篡改/过期/回滚 Fail-Safe 保旧策略；`/federation/bundle` 前置 `401` 零泄露 |
| **活跃战役数与边缘突发/熔断** | `256` 战役 / `64` Worker / `256` 变更环 / Edge `4096` LRU (`0 alloc`) | `-campaigns 1..4096`、`MaxBurstTrackedIPs=4096` | 过期清理 + LRU 淘汰，**永不返回 `429`**；Allowlist 免疫 |
| **Doctor 自检与 OpenMetrics 低基数序列** | 密钥 `132 B` / 响应 `512 KiB` / 超时 `5s` / Core `80` + Edge `20` = `100` 序列 | **`DefaultExpectedMetricFamilies=74`**、`DefaultCertWarnWindow=72h`、`DefaultBundleWarnWindow=24h` | 拒符号链接与非纯数字回环防 SSRF；零高基数标签杜绝 TSDB 膨胀 |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Store.RecordKafkaProbe`、`engine.Store.RecordMongoProbe`、`engine.ClassifyAgentProfiles`、`Options.OnEvent` 与 `console.SetSIEMStatsProvider`**：`engine.Store` 维持零 `kafkadecoy`/`mongodecoy`/`socksdecoy`/`siem` 依赖，通过 `RecordKafkaProbe`（5 级路径 `/kafka/produce` > `/kafka/fetch` > `/kafka/auth` > `/kafka/metadata` > `/kafka`）归因 Channel 39 令牌与递增 `#73`，通过单一事实来源 `classifyCampaignProfile` 同源驱动 `ClassifyAgentProfiles` 与 `MetricsSnapshot().AutonomousAgentsDetected`（`#72`），并通过锁外 `OnEvent(ev Event, signals []Signal)` 向顶层组合根传递深拷贝事件；`console.Console` 维持零 `forensics`/`bridge`/`siem`/`kafkadecoy`/`mongodecoy` 依赖，实现独立同构 `RenderSARIFFromSnapshot` 并通过 `SetSIEMStatsProvider` 聚合非敏感 `SIEMStats`。
- **回环控制面（22 接口 = 17 核心 + 5 TAXII 2.1）与 Edge 管理面（3 接口）**：
  - **`GET|HEAD /control/export/sarif.json`**（v7.3.0 新增第 22 端点）：可选单参数 `?campaign={id}`（`<= 160 B`），6 级安全流水线（Method `405` → 卫生 `400` → Pre-Auth `401`/`403` → `60 req/10s` `429` → 零正则查询校验 `400` → 查询域弱 `ETag 304` + `X-Ouroboros-SARIF-Results` + 严格仅 `GET 200` 写 SARIF JSON 并递增 `#74`）；
  - `GET|HEAD /control/agent-profiles`：可选单参数 `?campaign={id}`（`<= 160 B`），6 级安全流水线（`60 req/10s` + 弱 `ETag 304` + `X-Ouroboros-Autonomous-Agents`）；
  - `GET|HEAD /control/mitigations`：必填单参数 `?format=nginx|envoy|k8s-netpol|modsec`，6 级安全流水线（`60 req/10s`，仅 `GET 200` 递增 `#70`）；
  - `GET|HEAD /control/incident-bundle.tar.gz`：可选 `?campaign={id}`，6 级安全流水线（`30 req/10s`，仅 `GET` 递增 `#68`，6/7 冻结载荷不变）；
  - `GET /control/cluster`、`GET /control/timeline`（含 Kafka/MongoDB `collection` 与 SOCKS5 `lateral_movement` idx 5 地板）、`GET /control/attack-graph`（**28 规范协议**）、`GET /control/taxii2/*`（5 端点）、`GET /control/snapshot`、`GET /control/signals`、`GET /control/verdict`、`POST /control/verify-token`（全 **39 通道**）、`GET /control/export/{stix21,sigma,iocs.json,iocs.csv}`、`GET /control/verdicts/stream`；
  - `/control/metrics` 冻结 **74 指标族 / 80 条固定序列**（新增 `#73 ouroboros_kafka_probes_total` counter、`#74 ouroboros_sarif_exports_total` counter）；`/edge/metrics` 保持 **20 指标族 / 20 条固定序列**，合计 **94 族 / 100 序列**；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v7.3.0"`**，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38, Channel 39）与纯 Go OASIS SARIF 2.1.0 离线/在线同构主动防御导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI `OUROBOROS v7.3`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy`, 包 #37, Channel 38）与纯 Go 自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go`, Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 二进制协议诱饵与 C7 合成搜索集群诱饵**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包、联邦集群指挥面与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 13 路解耦有线演练场与纯 SVG 交互式攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Apache Kafka、MongoDB Wire、Redis RESP、PostgreSQL Wire、SMTP、LDAPv3 与 Memcached 诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认期望 **74 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、AI 网关/RAG 与 **14 项冻结 ATT&CK / 28 协议 / 12 格式（含 `sarif`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- Fail-Open 边缘代理与 **20 族** Edge 指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译、`diff` 与 `canary` 详见 [离线场景编译器指南](forge.md)。
- `mitigate` 零重构虚拟补丁编译、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 与 `ouroboros-sim v7.3.0`（31 项快测 + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **74 + 20 = 94 指标族（100 序列）**、**Console UI v7.3**、**45 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **29 包 77 项微基准**、`ouroboros-sim v7.3.0` 31 项快测与 `-gauntlet` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- **39 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v7.3.0` **31 项快测 + `-gauntlet` 13 路演练场**与全仓 **46 个原生 Go `func Fuzz*`（跨 29 包）** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
