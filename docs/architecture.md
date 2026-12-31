# Ouroboros v7.0.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v7.0.0** 的系统拓扑、**35/35 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含 **v7.0.0 新增第 35 包、第 7 个 Layer-0 纯 Go 1.22 标准库叶包 `internal/siem`**、扩展 `internal/forensics` 离线事件取证包打包与 4 维反炸弹验证器 `evidence.go` + 统一流式记录转换 `records.go`、扩展 `internal/engine` 锁外 `Options.OnEvent` 回调与 `OCSFProductVersion = "v7.0.0"`、扩展 `internal/console` 零 DAG 耦合 `SetSIEMStatsProvider` + `GET|HEAD /control/incident-bundle.tar.gz` 6 级安全流水线 + **Console UI `OUROBOROS v7.0`（19 控制面端点 + 第 5 处 CSP 审计模块 + 68 族指标）**、期望 **68 族**的 `internal/doctor`、**25 项专项快测** `cmd/ouroboros-sim` 以及全仓 **7 个 Layer-0 纯 stdlib 叶包** `bundle`/`federation`/`forensics`/`safejson`/`server`/`siem`/`tlsfp`）、三级锁序与 LIFO `defer` 停机顺序、独立扁平锁、有界内存常数上界，以及全栈控制面与 **原生 OpenMetrics `GET /control/metrics`（68 指标族 74 序列）/ `GET /edge/metrics`（20 指标族 20 序列）= 88 族 / 94 序列** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的企业级多协议动态目标主动防御循环蜜罐与 SOC/IR 取证闭环平台。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v7.0.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`、严禁引入第三方 SIEM/tar/gzip/MQTT/`x/net/http2`/`grpc`/`protobuf` 依赖或连接真实生产后端，演练场 100% 限于本地回环 `127.0.0.1:0`。
2. **多端口物理与信任域隔离**：对外 HTTP/C8/C7/C6/C5/WebSocket/AI 网关/迷宫诱捕面（`-listen`）、可选原生 HTTPS/WSS + TLS JA4 诱捕面（`-tls-listen`，经 `server.limited` → `tlsfp.WrapListener` 返回真实 `*tls.Conn`）、可选 **11 路非 HTTP 有线协议诱捕面**（其中 **10 路**为解耦有线诱饵）、单向出站异步 SIEM 通道（无入站端口）、可选多节点 HMAC 联邦入站与签名包分发面（`-fed-listen`，连接槽 `32`）、对内回环观测/事件取证包/Timeline/TAXII 2.1/集群指挥面/攻击图谱/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI `OUROBOROS v7.0`**）以及 `ouroboros-edge` 数据面与回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面全部 **19 个**敏感接口（14 核心端点含 `GET|HEAD /control/incident-bundle.tar.gz` + 5 个 TAXII 2.1 只读端点）执行常时间 SHA-256 Bearer 鉴权，并可由 `ouroboros doctor -live-console` 自动化核验 **68 族**指标与 `421`。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP/TLS 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；4 套开箱行业预设与全部 11 路非 HTTP 诱饵、C8 认知陷阱、7 格式离线金丝雀、临时 TLS 证书及 36 通道 HoneyToken 全线清零 5 词品牌泄露；SIEM 实时推送前自动对 `Query`/`Summary` 执行无正则凭据脱敏并由 `RedactTargetURL` 清洗目标地址。
4. **严格三级锁序、LIFO 停机顺序、扁平锁、无锁原子指针与严格无环 Import DAG**：
   - L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`, `Options.OnEvent`）**严禁跨层反向或嵌套加锁**；
   - `Store.fanOutSinks` 在释放全部锁后深拷贝切片并经 `invokeEventHook`（带 `recover()`）调用 `Options.OnEvent`，由 `siem.Dispatcher.Enqueue` 非阻塞投递，绝不阻塞数据面；
   - `cmd/ouroboros/main.go` 强制**先注册 `defer siemDisp.Close(flushCtx)`、后注册 `defer store.Close()`**，利用 Go LIFO 机制在优雅停机时先终止引擎新事件流入再有界排空（`<= 2s`）并擦除 SIEM Token 内存；
   - `Console.ServeHTTP` 将 `GET|HEAD /control/incident-bundle.tar.gz` 置于全局 `r.Method != GET` 门禁**之前**独立分派，既支持 `HEAD` 预检又严格保护 `HEAD /control/cluster` 等既有端点继续返回 `405`；
   - `BurstTracker.mu` 与 `fixedWindowLimiter.mu`（`graphLimiter`、`taxiiLimiter`、`timelineLimiter`、`evidenceLimiter`）均为严格独立扁平锁；
   - **7 个 Layer-0 纯 Go 标准库叶包**（`bundle`, `federation`, `forensics`, `safejson`, `server`, `siem`, `tlsfp`）零 `internal/*` 导入；`internal/console` 严守仅依赖 `internal/engine` 与 `internal/replay`（零 `siem`/`forensics`/`federation`/`bundle`/`canary`/`grpcdecoy`/`mqttdecoy` 耦合，通过 `SetSIEMStatsProvider` 与 `SetClusterProvider` 解耦）。
5. **非阻塞 24/7 韧性遥测、88 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：OpenMetrics 冻结 `68` 族 `74` 序列（Core）+ `20` 族 `20` 序列（Edge）= **`88` 族 / `94` 序列**，配 **39 条 Prometheus 告警（22+7+10）**；全仓 **35/35 Go 包**受 `go test -race`、**40 个原生 Go `func Fuzz*`（跨 25 包）**、**26 包 71 项微基准**、`ouroboros-sim` **25 项快测**与 `-gauntlet` 5 原型 **10 路解耦有线 + C8** 演练场持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架、离线金丝雀窃取与 5 原型 10 路有线 & C8 演练智能体"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (C8 Agent Trap / Search C7 / Vault/Consul/etcd C6 / Docker OCI C5 / Cloud IMDS & K8s / AI)"]
        W2["Worker-B (离线 7 格式金丝雀回兑 / X-Agent-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker-C (MQTT 3.1.1 / gRPC h2c / AMQP 0-9-1 / SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v7.0.0"]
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
        SiteHandler["Recon + WebSocket + MCP (SSE) + GraphQL + API/Diag + Cloud + Git/S3 + AI C4 + OCI C5 + Secrets C6 + Search C7 + AgentTrap C8 (7路由)"]
    end

    subgraph Core["核心确定性引擎、签名包、离线金丝雀、SIEM 与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Bundle["internal/bundle (Layer-0 stdlib, ouroboros-bundle-v1 7步先认证后解码)"]
        SIEM["internal/siem (Layer-0 stdlib, 包 #35, CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0, 6协议)"]
        Canary["internal/canary (包 #32, 7格式离线金丝雀 + manifest, 仅依赖 scene)"]
        Scene["internal/scene (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 36通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / 锁外 Options.OnEvent / 36通道归因 / friction.go / 联邦8192表)"]
        Config --> Scene
        Scene --> Engine
        Scene --> Canary
    end

    subgraph Sinks["可观测、事件取证包、Console UI v7.0、Doctor、取证、演练场与离线编译器"]
        Console["internal/console (Console UI v7.0 19端点含 /incident-bundle.tar.gz + 68族 + SIEM状态面板)"]
        Doctor["internal/doctor + ouroboros doctor v7.0.0 (默认7项 + 可选第8项 signed_bundle_audit, 期望68族)"]
        Prom["Prometheus + 39条告警规则 (88族/94序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics/verify-evidence (11格式含 SIEM/bundle + 反炸弹验签)"]
        Replay["internal/replay (16步零套接字确定性回放 → demo & 离线拓扑/时间线投影)"]
        LogSink["Async Log Sink -log (0600 轮转, OCSF v7.0.0) & Signed Webhook v2"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v7.0.0 (compile/preflight/drift/sign-bundle/verify-bundle)"]
        Forge["internal/forge + cmd/ouroboros-forge v7.0.0 (5格式编译 + diff + canary 离线金丝雀)"]
        Sim["internal/adversary + cmd/ouroboros-sim v7.0.0 (25项快测含 -siem/-evidence + -gauntlet 演练场)"]
    end

    W1 --> EdgeProxy
    W2 --> DecoyEP
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子/突发分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP -->|"ConnContext → JA4FromContext"| SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe"| Engine
    Engine <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FedEP
    Engine -->|"锁外 Options.OnEvent → Fail-Open 1024队列"| SIEM
    SIEM -.->|"SetSIEMStatsProvider (零 siem 导入)"| Console
    FedEP -->|"GET /federation/bundle (前置HMAC + ETag 304)"| EdgeProxy
    FedEP -->|"ClusterSummary + Bundle 元数据 (SetClusterProvider)"| Console
    Engine --> Console
    Engine --> LogSink
    Replay --> Console
    Console --> ConsoleEP
    Doctor -.->|"回环68族指标 + 421 + 可选签名包审计"| ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    ConsoleEP -->|"GET|HEAD /control/incident-bundle.tar.gz"| Forensics
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    LogSink -->|"原生 JSONL / OCSF 2004 v7.0.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v7.0.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json"| Scene
    Bridge -->|"signed-bundle.json (ouroboros-bundle-v1)"| Bundle
    Bundle --> FedEP
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Forge -->|"canary 子命令 (7格式离线资产)"| Canary
    Sim -.->|"25项快测 + 5原型10路有线 & C8 全真回环演练"| EdgeProxy
```

---

## 3. Go 包职责与严格 Import DAG（35/35 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **35 个 Go 包（5 `cmd/` + 1 `config` + 29 `internal/`）均具备完整单元测试/集成测试覆盖（35/35）**，并严守七条反循环依赖架构红线：

1. **Layer-0 纯标准库叶包（共 7 个，零 `internal/*` 导入，v7.0.0 新增 `internal/siem`）**：`internal/bundle`、`internal/federation`、`internal/forensics`（含 `timeline.go`/`records.go`/`evidence.go`）、`internal/safejson`、`internal/server`、**`internal/siem`（包 #35）** 与 `internal/tlsfp`（另含 `config` 仅依赖 `embed`）严禁 import 任何 `internal/*`、`os/exec` 或第三方库；`internal/engine` 严禁 import `internal/{siem,bundle,canary,grpcdecoy,mqttdecoy,tlsfp,federation,forensics,doctor}`，仅依赖 `internal/scene`。
2. **离线金丝雀包隔离边界**：`internal/canary`（包 #32）仅依赖 Go 1.22 标准库与 `internal/scene`（严禁 import `internal/engine`、`regexp` 或 `os/exec`）。
3. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge` 与 `internal/bundle`（零 `internal/federation` 导入），因此 `internal/bridge` 绝对禁止 import `internal/{edge,bundle,federation}`。
4. **Console 指挥面、事件取证包、SIEM 状态、Timeline 与 TAXII 2.1 零耦合边界**：`internal/console` 严守仅导入 `internal/engine` 与 `internal/replay`（**绝对禁止导入 `internal/siem`、`internal/forensics`、`internal/federation`、`internal/bundle`、`internal/canary`、`internal/grpcdecoy` 或 `internal/mqttdecoy`**），通过 `SetSIEMStatsProvider` 与 `SetClusterProvider` 解耦集群与 SIEM 状态，并通过独立同构实现保证 `ouroboros-evidence-v1` 与 `ouroboros-timeline-v1` 在线/离线 100% 字节与 Schema 同构。
5. **10 路解耦协议诱捕器与引擎反循环**：`internal/mqttdecoy`、`internal/grpcdecoy`、`internal/amqpdecoy`、`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、`internal/ldapdecoy`、`internal/memcacheddecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy` 共 **10 个**解耦有线诱捕包绝对禁止 import `internal/engine`、`regexp`、`os/exec` 或任何第三方协议栈，仅依赖 Go 1.22 标准库与 `internal/scene`。
6. **Doctor 审计引擎单向无环汇聚**：`internal/doctor` 仅单向导入 `internal/{bridge,bundle,edge,federation,scene,tlsfp}`，严禁 import `cmd/`、`internal/engine`、`internal/console` 或 `os/exec`。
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
    SJ["internal/safejson (Layer-0 stdlib)"]
    SRV["internal/server (Layer-0 stdlib)"]
    BND["internal/bundle (Layer-0 stdlib)"]
    TLS["internal/tlsfp (Layer-0 stdlib)"]
    FED["internal/federation (Layer-0 stdlib)"]
    FOR["internal/forensics (Layer-0 stdlib, 取证/时间线/records/evidence)"]
    SIEM["internal/siem (v7.0.0 包 #35, Layer-0 stdlib)"]
    SCN["internal/scene (36通道 + DeriveCanarySigningKey)"]
    CAN["internal/canary (包 #32, 零 engine/regexp)"]
    GRPC["internal/grpcdecoy (包 #33, 纯Go h2c/HPACK/Proto)"]
    MQTT["internal/mqttdecoy (包 #34, 纯Go MQTT 3.1.1 IoT/OT)"]
    ENG["internal/engine (含锁外 Options.OnEvent)"]
    SITE["internal/site (含 C8 AgentTrap + C7 Search)"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    MYS["internal/mysqldecoy"]
    LDP["internal/ldapdecoy"]
    MCD["internal/memcacheddecoy"]
    AMQP["internal/amqpdecoy"]
    DNS["internal/dnsdecoy"]
    SMTP["internal/smtpdecoy"]
    DOC["internal/doctor (期望68族)"]
    RPL["internal/replay"]
    CON["internal/console (68族 + 19端点 + /incident-bundle.tar.gz + SetSIEMStatsProvider)"]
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

各包边界与核心工程约束如下表所示（全部 **35/35** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **26 个包**另含 `bench_test.go` 共 **71 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`doctor`/`forensics`/`verify-evidence`/`demo`/`version`）、**v7.0.0 `-siem-*` 与 `-evidence-key-file` 接线、`forensics` 11 格式与 `verify-evidence` 子命令**、LIFO `defer` 停机顺序、`SetSIEMStatsProvider` 与 `SetClusterProvider` 注入 | `config`, `internal/{amqpdecoy,bundle,canary,console,dnsdecoy,doctor,engine,federation,forensics,grpcdecoy,ldapdecoy,memcacheddecoy,mqttdecoy,mysqldecoy,pgdecoy,redisdecoy,scene,server,siem,site,smtpdecoy,sshdecoy,tlsfp}` | `main`（`const version = "v7.0.0"`） | 零外部 CLI 框架；先 `defer siemDisp.Close` 后 `defer store.Close`；`verify-evidence` 退出码 `0`/`1`/`2`；`defer clear` 擦除所有密钥 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 签名策略包工作流（`0`/`1`/`2`）与治理闭环 CLI | `internal/{bridge,bundle,edge,scene}` | `main`（`const version = "v7.0.0"`） | 组合根依赖 `bundle`/`edge`/`scene` 反循环；`defer clear(key)`；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译、语义 Diff 与 `canary` 7 格式离线金丝雀生成 CLI（`compile`/`inspect`/`diff`/`canary`/`version`） | `config`, `internal/{canary,forge,scene}` | `main`（`const version = "v7.0.0"`） | `diff` / `canary` 退出码 `0`/`1`/`2`；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 `-policy-url`/`-policy-key-file`/`-policy-poll` 远程签名策略拉取、`-auto-divert-*`、`-tls-*`、`-decoy` 多诱饵池与 `SIGHUP` 热重载 | `internal/{bundle,edge,server,tlsfp}` | `main`（`const version = "v7.0.0"`） | `-policy-url` 与 `-policy-key-file` 互为必选配对；纯 `-policy-url` Fail-Open 起步；优雅停机调用 `stopPuller()` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发快测（**25 项专项含 `-siem=true` / `-evidence=true`**）、CI/CD 回归闸门与 `-gauntlet` 5 原型 **10 路解耦有线诱饵 + C8** 自主攻击演练场 CLI | `config`, `internal/{adversary,amqpdecoy,console,dnsdecoy,engine,federation,forensics,grpcdecoy,ldapdecoy,memcacheddecoy,mqttdecoy,mysqldecoy,pgdecoy,redisdecoy,scene,siem,site,smtpdecoy,tlsfp}` | `SimConfig`, `SimReport`, `ComparisonSummary`, `main`（`const version = "v7.0.0"`） | `-gauntlet` 与 `-target` 互斥退 `1`；原子 `0644` 拒符号链接；端到端核验 SIEM 4 格式与签名取证包篡改/错密钥拒收 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、与 C5/C6/C7/C8 零冲突且 OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | **无（Layer-0 纯 Go stdlib 叶包 #1）** | `Decode(b []byte, dst any) error` | 键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP/TLS 多监听网络边界、连接槽限流（`limited`）、`Endpoint.{WrapListener,ConnContext}`、`Host` 校验（`Wrap`）、超时与优雅停机 | **无（Layer-0 纯 Go stdlib 叶包 #2）** | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环；先 `limited` 再 `WrapListener` 防握手洪泛 |
| `internal/bundle` ★ | 纯 Go 1.22 标准库签名策略/场景分发包（`ouroboros-bundle-v1` 13 字段、先认证再解码 7 步验签）、`FuzzBundleVerify` 与 `BenchmarkBundleSignVerify` | **无（Layer-0 纯 Go stdlib 叶包 #3）** | `SchemaVersion`, `Bundle`, `Sign`, `Verify`, `LoadKeyFile`, `ReadFile`, `WriteFileAtomic` | `MaxBundleBytes=8 MiB`；密钥 `32..128 B`；零 `internal/*`/`regexp`/`os/exec` |
| `internal/tlsfp` ★ | 纯 Go 1.22 标准库 TLS ClientHello 36B JA4 指纹、`WrapListener` + `prefixConn` + `ConnContext`、ECDSA 临时证书与 `0600`/TOCTOU PEM 加载、`FuzzTLSClientHelloJA4` 与 2 项基准 | **无（Layer-0 纯 Go stdlib 叶包 #4）** | `Info`, `ParseClientHello`, `ValidJA4`, `WrapListener`, `ConnInfo`, `ConnContext`, `JA4FromContext` | `Accept()` 零 I/O 返回真实 `*tls.Conn`；`MaxClientHelloBytes=16 KiB`、`5s` peek 超时 |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 联邦 Hub（`POST /federation/ingest` + 强制前置鉴权 `GET /federation/bundle`、无锁 `atomic.Pointer` 防回滚托管、`ClusterSummary()`）、`FuzzFederationEnvelope` 与 2 项基准 | **无（Layer-0 纯 Go stdlib 叶包 #5）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `SignBundleRequest`, `NewHub`, `Hub`, `SetBundleBytes`, `ClusterSummary` | `GET /federation/bundle` 先 HMAC 再查存在性与 ETag；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证（**14 项 ATT&CK / 25 规范协议**）、时间线（`timeline.go`）、**v7.0.0 统一脱敏记录流（`records.go`: `ParseRecords`/`ParseRecordsFile`）与密码学签名事件取证包打包/反炸弹验证器（`evidence.go`: `BuildOfflineEvidenceBundle`/`BuildEvidenceArchive`/`VerifyEvidenceBundle`/`VerifyEvidenceBundleFile`/`LoadEvidenceKeyFile`）**、**2 个 Fuzz（含 #40 `FuzzEvidenceBundleVerify`）**与 **2 项基准（含 #71 `BenchmarkEvidenceBundleExportAndVerify`）** | **无（Layer-0 纯 Go stdlib 叶包 #6）** | `Analyze`, `BuildTimeline`, **`ParseRecords`**, **`BuildOfflineEvidenceBundle`**, **`VerifyEvidenceBundle`**, **`VerifyEvidenceBundleFile`**, **`LoadEvidenceKeyFile`**, **`EvidenceKeyID`** | 4 维反炸弹（32M/64f/16M/64M）、仅 `TypeReg`、逐 Token 严格 JSON、恒定时间 HMAC 与 SHA-256；零 `internal/*`/`regexp`/`os/exec` |
| **`internal/siem`** ★ *(v7.0.0 新增第 35 包)* | 纯 Go 1.22 标准库多格式实时 SIEM/SOAR 导出器（ArcSight CEF:0 / RFC 5424 Syslog + RFC 6587 / Splunk HEC JSON / Elastic ECS 8.11.0 NDJSON）、Fail-Open 非阻塞有界 `Dispatcher`、6 协议传输（`udp`/`tcp`/`tls`/`http`/`https`/`file`）、`0600`+TOCTOU 令牌加载、`RedactTargetURL` 脱敏、**`FuzzSIEMFormatAndEscape`（Fuzz #39）**与 **`BenchmarkSIEMFormatAll4`（Bench #70）** | **无（Layer-0 纯 Go stdlib 叶包 #7）** | `Version` (`"v7.0.0"`), `ECSVersion` (`"8.11.0"`), `Event`, `FormatOptions`, `Config`, `Stats`, `Dispatcher`, `NewDispatcher`, `FormatEvent`, `FormatBatch`, `EncodeCEF`, `EncodeSyslog5424`, `FrameSyslogOctetCount`, `EncodeSplunkHEC`, `EncodeElasticECS`, `LoadTokenFile`, `RedactTargetURL` | 零 `internal/*`/`regexp`/`os/exec`；队列默认 `1024 [16..16384]` 非阻塞；Syslog `<= 8192 B`；HTTP 禁重定向 `3s` 超时；`file://` `0600`+TOCTOU；`Close` 排空 `<= 2s` + `clear(token)` |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow` + `WithCanaryKey`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**36 通道** 4 形态 HoneyToken（`1..36`）与 `DeriveCanarySigningKey`、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelCanary`, `ChannelGRPC`, `ChannelMQTT`, `ChannelAgentTrap`, `EpochWindow`, `WithCanaryKey`, `VerifyAnyTokenWindow` | 纯计算、无状态、零网络与磁盘 I/O；配置上限 `32 KiB`；Canary 槽严限 `cl.Channel == 33` |
| `internal/canary` ★ | 纯 Go 7 格式离线金丝雀诱饵资产生成器与 `canary-manifest.json`（`Version = "v7.0.0"`）、`FuzzCanaryGenerate` 与 `BenchmarkCanaryGenerateAll` | `internal/scene`（零 `engine`/`regexp`/`os/exec`） | `Version`, `SchemaVersion`, `Options`, `Manifest`, `Pack`, `Generate`, `LoadCanaryKeyFile`, `WritePack` | 零密钥落盘；7 格式防注入与 SVG `xml.NewDecoder` 自检；零 OpSec 5 禁词泄露 |
| `internal/grpcdecoy` ★ | 纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆诱饵（Channel 34）、`FuzzGRPCH2FrameAndHPACK` 与 `BenchmarkGRPCWireRPC` | `internal/scene` | `DefaultTokenChannel` (`34`), `Config`, `Server`, `Probe`, `ReadFrame`, `EncodeHuffman`, `DecodeHuffman`, `ExtractProtoStrings` | `64 KiB` 帧、512 节点静态 Huffman、动态表 `<= 4096 B`/`64` 条、`compressed!=0` 绝不解压、LIFO `defer` |
| `internal/mqttdecoy` ★ | 纯 Go MQTT 3.1.1 / 3.1 IoT/OT Broker 线缆诱饵（Channel 35）、`FuzzMQTTPacketDecode` 与 `BenchmarkMQTTWireSession` | `internal/scene` | `DefaultTokenChannel` (`35`), `MaxPacketBytes` (`64 KiB`), `Config`, `Server`, `Probe`, `DecodePacket`, `MatchTopicFilter` | `MaxConns=64`、`MaxSubscriptions=32`、分配前验长、零明文密码存储、§4.7.2 `$SYS` 隔离、零跨连接 C2 中继 |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、**v7.0.0 锁外 `Options.OnEvent` 钩子与 `OCSFProductVersion = "v7.0.0"`**、离线金丝雀首兑入账、全协议记账、`sinks.go`、`friction.go`、联邦合并表、`soc_export`/`stix`/`ocsf`/`metrics.go` 与 4 项基准 | `internal/scene` | `Store`, **`Options.OnEvent`**, `RecordMQTTProbe`, `RecordGRPCProbe`, `RecordAMQPProbe`, `VerifyToken`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`fanOutSinks` 锁外深拷贝 + `recover()` 回调 `OnEvent`；零 `siem` 依赖 |
| `internal/site` ★ | 对外 HTTP / C8 AI Agent Trap (7 路由, Channel 36) / Search C7 / 云密钥面 C6 / WebSocket / Docker & OCI C5 / MCP SSE / 云原生 / 迷宫 / AI 网关诱捕面、8 个 Fuzz 与 10 项基准 | `internal/{engine,scene,tlsfp}` | `New`, `(*Site).WithJA4Extractor`, `ParseWSFrame`, `WSFrame` | 零真实后端 / 零 `os/exec` / 零反射 / 零低级提示词注入破绽；精确路由互斥 |
| `internal/amqpdecoy` ★ | 纯 Go AMQP 0-9-1 / RabbitMQ 线缆诱饵（Channel 31）、`FuzzAMQPReadFrame` 与 `BenchmarkAMQPHandshakeAndGet` | `internal/scene` | `Config`, `Server`, `Probe`, `Frame`, `ReadFrame`, `ParseFieldTable` | `64 KiB` + `0xCE`、`MaxFieldTableDepth=4`、零队列驻留、LIFO `defer` |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `ReadPacket`, `ComputeHASSH` | `MaxConns=64`、`MaxPacketBytes=8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 诱饵（Channel 16）、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadCommand` | `MaxConns=64`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 诱饵（Channel 17）、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadStartupPacket` | `MaxConns=64`、`MaxMessageBytes=32 KiB`、写拒 `42501` |
| `internal/mysqldecoy` ★ | 纯 Go MySQL Protocol v10 诱饵（Channel 24）、`FuzzMySQLWireProtocol` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadPacket` | `MaxPacketBytes=32 KiB`（拒 `0xFFFFFF`）、写拒 `1142 42000` |
| `internal/ldapdecoy` ★ | 纯 Go RFC 4511 LDAPv3 ASN.1 BER 目录诱饵（Channel 26）、`FuzzLDAPBERParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadMessage`, `DecodeBER` | `MaxBERDepth=8`、`MaxBERElements=256`、拒 `0x80` 不定长 |
| `internal/memcacheddecoy` ★ | 纯 Go Memcached ASCII 缓存诱饵（Channel 27）、`FuzzMemcachedParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadCommand` | `MaxValueBytes=16 KiB`、`MaxKeysPerGet=32`、零共享污染 |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀（Channel 18）、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ParseQuery`, `HandlePacket` | `512 B` 反放大、栈位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| `internal/smtpdecoy` ★ | 纯 Go RFC 5321/4954 ESMTP/SMTP 诱饵（Channel 22）、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene` | `Config`, `Server`, `Probe`, `ReadLine`, `ParseCommand` | `MaxDataBytes=32 KiB` 零外发黑洞 |
| `internal/doctor` ★ | 部署安全与 OpSec 自检审计引擎（默认 7 项 + 可选第 8 项 `signed_bundle_audit`、**68 族**回环指标与 `421` 探测）与 `BenchmarkDoctorRun` | `internal/{bridge,bundle,edge,federation,scene,tlsfp}` | `SchemaVersion`, `Version` (`"v7.0.0"`), **`DefaultExpectedMetricFamilies` (`68`)**, `Run` | `Lstat`+`SameFile` 拒符号链接；`clear` 擦除密钥；纯数字回环防 SSRF |
| `internal/console` ★ | 回环观测、**v7.0.0 `evidence.go`（`GET\|HEAD /control/incident-bundle.tar.gz` 6 级流水线 + `SetEvidenceSigningKey`/`SetEvidenceRateLimit`/`BuildEvidenceBundleFromSnapshot`）+ `SetSIEMStatsProvider` + `/control/cluster` `siem` 对象 + Console UI `OUROBOROS v7.0`（第 5 处 CSP 审计模块）**、在线杀伤链时间线、OASIS TAXII 2.1（5 端点）、**19 控制面接口**、原生 OpenMetrics（**68 族 74 序列**）、3 个 Fuzz 与 3 项基准 | `internal/engine`, `internal/replay`（**零 `siem`/`forensics`/`federation`/`bundle`/`canary`/`grpcdecoy`/`mqttdecoy` 依赖**） | `New`, **`SetSIEMStatsProvider`**, **`SetEvidenceSigningKey`**, **`ClearEvidenceSigningKey`**, **`SetEvidenceRateLimit`**, **`BuildEvidenceBundleFromSnapshot`**, `SetClusterProvider`, `BuildTimelineFromSnapshot`, `BuildTAXII2ObjectsFromSnapshot`, `BuildAttackGraphFromSnapshot` | 回环独占；`StrictAuthority`；`/control/incident-bundle.tar.gz` 独立置于全局 GET 门禁前；5 大高敏感前端模块零 `innerHTML`/零 `.style.` 静态审计 |
| `internal/adversary` ★ | 自主攻击智能体 5 原型 **10 路解耦有线诱饵 + C8** 对抗演练场（`Version = "v7.0.0"`）、离线 `forensics.Analyze` 真值核验、三格式计分卡、`FuzzAdversaryOptionsAndScorecard` 与 `BenchmarkAdversaryScorecardRender` | `config`, `internal/{scene,engine,site,console,edge,forensics,amqpdecoy,grpcdecoy,mqttdecoy,redisdecoy,pgdecoy,mysqldecoy,ldapdecoy,memcacheddecoy,smtpdecoy,dnsdecoy}` | `SchemaVersion`, `Version` (`"v7.0.0"`), `GauntletScorecard`, `Run` | 100% 本地回环 `127.0.0.1:0` 零外联；先停网络与 10 路解耦诱饵再 `store.Close()` |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物、8 项 `preflight`、`drift` 漂移审计、`feedback`、`FuzzBridgeCompileBundle` 与 6 项基准 | `internal/scene` | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `PreflightDir`, `AnalyzeDrift` | `16 MiB` / `8 MiB` 上限；`Lstat`+`SameFile` 拒符号链接 |
| `internal/forge` ★ | 5 格式只读摄入、OpSec 编译、`diff.go` 语义对比、2 个 Fuzz 与 4 项基准 | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离 |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v7.0.0"`）、`Authorization: ApiKey` 提取、远程签名策略拉取与防回滚热更新、Per-IP 突发自动分流、多诱饵池、L3/L4 Tarpit、300s 熔断器、**20 族 `/edge/metrics`**、3 个 Fuzz 与 9 项基准 | `internal/{bridge,bundle,engine,scene}` | `Version`, `BundlePuller`, `Proxy.ApplyBundleBytes`, `BurstTracker`, `SelectDecoyIndex`, `Breaker`, `Proxy`, `RenderMetrics` | `8 MiB` 策略上限；网络 I/O 锁外执行；`StrictGreater` 拒收保旧策略；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序、LIFO 停机与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、可选原生 TLS 诱捕面（独立 `128`）、Console 回环台（`32`）与可选联邦入站/分发面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器通过 `MaxConns`（`64`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量与 4096 桶 LRU 限速。
- **LIFO 停机与三级锁序**：捕获 `SIGINT`/`SIGTERM` 后经共享 `runCtx` 协调排空全部监听面，按 LIFO `defer` 顺序**先执行 `store.Close()`** 刷盘日志、排空 Webhook 并结束 `Options.OnEvent` 流入，**再执行 `siemDisp.Close(flushCtx)`**（`DefaultFlushTimeout = 2s`）有界排空剩余 SIEM 队列、关闭传输并 `clear(token)` 擦除密钥，同时 `defer front.ClearEvidenceSigningKey()` 擦除在线取证签名密钥。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| **实时 SIEM/SOAR 导出器（`internal/siem`, v7.0.0）** | 队列 `1024` / Syslog `8192 B` / SD `220 B` (`3800 B` 总) / Token 文件 `528 B` | `QueueSize [16..16384]`、`DefaultHTTPTimeout=3s`、`DefaultFlushTimeout=2s`、`maxHTTPResponseDrain=4096` | 非阻塞 `select` 满队仅 `Dropped++`（Fail-Open 零阻塞数据面）；超长 Syslog UTF-8 rune 截断；HTTP 禁重定向；停机超时取消在途 I/O |
| **事件取证归档包（`ouroboros-evidence-v1`, v7.0.0）** | 压缩 `32 MiB` / `64` 文件 / 单文件 `16 MiB` / 总解压 `64 MiB` / 在线 `30 req/10s` | `MaxEvidenceCompressedBytes=32 MiB`、`MaxEvidenceFiles=64`、`MaxEvidenceSingleFileBytes=16 MiB`、`MaxEvidenceTotalBytes=64 MiB`、`maxEvidenceQueryBytes=256`、`maxEvidenceSignatureBytes=512` | 超限立即终止解压并返 `ErrEvidenceInvalid`（防 10 GiB 全零 gzip 炸弹）；在线超频 `429` + `Retry-After: 1`；密钥 `32..128 B` 拷贝并 `clear()` |
| **MQTT 3.1.1 / gRPC h2c / AMQP 0-9-1 线缆诱饵** | 各 `64` 连接 / `64 KiB` 帧或载荷 / 订阅 `32` / 流 `32` / 通道 `16` | `MaxPacketBytes=64 KiB`、`MaxFramePayloadBytes=64 KiB`、`MaxHeaderBlockBytes=16 KiB`、`MaxFieldTableDepth=4` | 分配前验长防 OOM；MQTT 零明文密码与零 C2 中继；gRPC 禁压炸弹；AMQP 零队列驻留 |
| **C8 AI Agent Trap / Search C7 / 云密钥面 C6 / Docker C5** | 请求体 `32 KiB` / 令牌 `4096 B` / 索引 `1..64 B`（排除 12 保留段） | 精确路由互斥、`maxSearchIndexBytes=64`、`maxSecretsSubpathBytes=128` | 非法方法 `405`、编码/路径异常 `400`、超体 `413`；零反射零低级提示词注入破绽 |
| **杀伤链时间线、TAXII 2.1 与 5 层攻击拓扑图谱** | 各 `120 req/10s` / `limit 1..500` / `max_nodes 8..512` / 硬边 `1024` | `MaxOfflineTimelineEvents=4096`、`TAXIIMaxContentLength=10 MiB` | 鉴权绝对前置 `401`/`403`；超限 `429`；弱 ETag `304` 零开销复用 |
| **签名策略分发包、联邦托管与边缘拉取器** | `8 MiB` 包 / `32..128 B` 密钥 / `32` Peers / 轮询 `30s` | `bundle.MaxBundleBytes=8 MiB`、`MaxPeers=32`、`-policy-poll 1s..24h` | 超限/篡改/过期/回滚 Fail-Safe 保旧策略；`/federation/bundle` 前置 `401` 零泄露 |
| **活跃战役数与边缘突发/熔断** | `256` 战役 / `64` Worker / `256` 变更环 / Edge `4096` LRU (`0 alloc`) | `-campaigns 1..4096`、`MaxBurstTrackedIPs=4096` | 过期清理 + LRU 淘汰，**永不返回 `429`**；Allowlist 免疫 |
| **Doctor 自检与 OpenMetrics 低基数序列** | 密钥 `132 B` / 响应 `512 KiB` / 超时 `5s` / Core `74` + Edge `20` = `94` 序列 | **`DefaultExpectedMetricFamilies=68`**、`DefaultCertWarnWindow=72h`、`DefaultBundleWarnWindow=24h` | 拒符号链接与非纯数字回环防 SSRF；零高基数标签杜绝 TSDB 膨胀 |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Options.OnEvent` 与 `console.SetSIEMStatsProvider`**：`engine.Store` 维持零 `siem` 依赖，通过锁外 `OnEvent(ev Event, signals []Signal)` 向顶层组合根传递深拷贝事件与信号；`console.Console` 维持零 `siem` 依赖，通过 `SetSIEMStatsProvider` 聚合非敏感 `SIEMStats` 至 `/control/cluster`（新增 `siem` 字段）与 `/control/metrics`（`#66`/`#67`）。
- **回环控制面（19 接口 = 14 核心 + 5 TAXII 2.1）与 Edge 管理面（3 接口）**：
  - **`GET|HEAD /control/incident-bundle.tar.gz`**（v7.0.0 新增）：可选 `?campaign={id}`，6 级安全流水线（Method `405` → 卫生 `400` → Pre-Auth `401`/`403` → `30 req/10s` `429` → 零正则校验 `400` → 确定性 7 载荷 `.tar.gz` + 全量证据头，仅 `GET` 递增 `#68`）；
  - `GET /control/cluster`：返回 `ouroboros-cluster-v1`，新增 `siem` 实时健康对象（参与弱 ETag 摘要计算）；
  - `GET /control/timeline`、`GET /control/attack-graph`、`GET /control/taxii2/*`（5 端点）、`GET /control/snapshot`、`GET /control/signals`、`GET /control/verdict`、`POST /control/verify-token`（全 36 通道）、`GET /control/export/{stix21,sigma,iocs.json,iocs.csv}`、`GET /control/verdicts/stream`；
  - `/control/metrics` 冻结 **68 指标族 / 74 条固定序列**（新增 `#66 ouroboros_siem_events_delivered_total`、`#67 ouroboros_siem_events_dropped_total`、`#68 ouroboros_evidence_bundles_exported_total`）；`/edge/metrics` 保持 **20 指标族 / 20 条固定序列**，合计 **88 族 / 94 序列**；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v7.0.0"`**，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go`, Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 二进制协议诱饵与 C7 合成搜索集群诱饵**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包、联邦集群指挥面与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 10 路解耦有线演练场与纯 SVG 交互式攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、SMTP、LDAPv3 与 Memcached 诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认期望 **68 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、AI 网关/RAG 与 **14 项 ATT&CK / 11 格式**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- Fail-Open 边缘代理与 **20 族** Edge 指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译、`diff` 与 `canary` 详见 [离线场景编译器指南](forge.md)。
- `sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 与 `ouroboros-sim v7.0.0`（25 项快测 + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **68 + 20 = 88 指标族（94 序列）**、**Console UI v7.0**、**39 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **26 包 71 项微基准**、`ouroboros-sim v7.0.0` 25 项快测与 `-gauntlet` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- **36 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v7.0.0` **25 项快测 + `-gauntlet` 演练场**与全仓 **40 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
