# Ouroboros v5.1.0 系统架构与包契约

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义 **Ouroboros v5.1.0** 的系统拓扑、**28/28 有测试覆盖 Go 包**的职责与严格无环 Import DAG（含纯 Go 1.22 标准库无环叶包 `internal/tlsfp`、`internal/federation` 与 `internal/forensics`，**v5.1.0 新增 `internal/ldapdecoy` 与 `internal/memcacheddecoy`（均仅依赖 `internal/scene`，零 `engine`/`regexp`/`os/exec`）**，以及 `internal/mysqldecoy`/`internal/redisdecoy`/`internal/pgdecoy`/`internal/dnsdecoy`/`internal/smtpdecoy` 反循环依赖边界与单向汇聚包 `internal/doctor`）、三级锁序与锁外 WebSocket `Hijack()` / 24/7 后台日志轮转模型、有界内存常数上界，以及遥测事件、认知摩擦自适应与 `CampaignMeter`、OCSF `2004`（**`OCSFProductVersion = "v5.1.0"`**）、Signed Webhook v2、STIX 2.1（`"ldap-decoy"` + `"memcached-decoy"` + `"mysql-decoy"` + `"container-api-decoy"` + `x_ouroboros_ja4` + `"websocket-decoy"`）、Sigma v2 YAML（`attack.t1087.002` + `ldap_decoy` + `memcached_decoy` + `attack.t1610` + `mysql_decoy` + `container_api_*` + `ws_decoy` + `tls.ja4`）& IOC JSON/CSV 导出、SSE `GET /control/verdicts/stream`、**Console UI v5.1（15 格态势条）**、`ouroboros-edge` 原生 TLS 终结与多诱饵池、**原生 OpenMetrics `GET /control/metrics`（57 指标族 63 序列）/ `GET /edge/metrics`（15 指标族 15 序列）** 契约。

---

## 1. 架构设计原则

Ouroboros 是面向 ARTEX 类自主进攻型 AI Agent 框架（Planner + 并行 Workers + 共享 Findings Graph）的多协议动态目标主动防御循环蜜罐：集成纯 Go RFC 4511 LDAPv3 企业目录诱饵、Memcached ASCII 缓存诱饵、MySQL v10 协议诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、`ouroboros doctor` 7 项部署安全与 OpSec 自检、原生 TLS JA4 指纹与 RFC 6455 WebSocket 双向诱捕、`GET /mcp` SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦与合成内部 AI 网关/RAG 诱捕面、离线 12 项 ATT&CK（含 `T1087.002` 与 `T1610`）取证引擎、数据面/目录/缓存/邮件凭据与外带 DNS 协议诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器、原生 TLS 与多诱饵高可用零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编排平台及原生可观测基础设施。工程实现坚持以下五项架构不变量：

1. **零外部依赖、零运行时 LLM 与零真实命令执行**：`go.mod` 严格限定 Go 1.22 标准库（无第三方 `require`、无 CGO）；全套 **5 枚二进制**统一升级至 **`v5.1.0`**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`），均在纯内存中确定性运行，全程严禁调用 `os/exec`、严禁创建真实容器、严禁污染共享缓存状态、严禁外发邮件（SMTP 黑洞）或访问宿主机云元数据/K8s 服务账号或真实 LLM 模型。
2. **多端口物理与信任域隔离**：对外 HTTP/Docker OCI C5/WebSocket/AI 网关/迷宫诱捕面（`-listen`）、可选原生 HTTPS/WSS + TLS JA4 诱捕面（`-tls-listen`，经 `server.limited` → `tlsfp.WrapListener` 返回真实 `*tls.Conn`）、可选 SSH HASSH（`-ssh-listen`）、可选 Redis RESP2/RESP3（`-redis-listen`）、可选 PostgreSQL v3.0（`-pg-listen`）、可选 MySQL v10（`-mysql-listen`）、**可选 RFC 4511 LDAPv3（`-ldap-listen`）**、**可选 Memcached ASCII（`-memcached-listen`）**、可选 RFC 5321/4954 ESMTP/SMTP（`-smtp-listen`）、可选 RFC 1035 UDP DNS（`-dns-listen`）、可选多节点 HMAC 联邦入站面（`-fed-listen`，连接槽 `32`）、对内回环观测/核验/SSE/SOC 导出/OpenMetrics 面（`-console`，连接槽 `32`，内置 **Console UI v5.1**）以及 `ouroboros-edge` HTTP/TLS 数据面与回环管理面（`-admin`）均使用独立监听器与处理管线。回环控制面与边缘管理面均强制 `server.Local` + `StrictAuthority: true`；控制面全部 **10 个**敏感接口执行常时间 SHA-256 Bearer 鉴权，并可由 `ouroboros doctor -live-console` 自动化实网核验 **57 族**指标与 `421`。
3. **高仿真多协议反指纹、认知摩擦自适应、MTD 轮转与 OpSec 净化**：HTTP/TLS 诱捕面关闭 `StrictAuthority`（零 `421`）并废弃写配额拒绝（零 `429`）；内置 4 套开箱行业预设（`config/presets/`），叠加 `tlsfp.GenerateEphemeralCert`（Org `"Internal Services"`）、LDAPv3 目录、Memcached 8 品牌键、Docker/OCI C5、MySQL v10、WebSocket & `GET /mcp` SSE、`friction.go` 四级认知摩擦、AI 网关/RAG、云 IMDS/K8s、深度 Git/S3、Redis/PostgreSQL/SMTP/UDP DNS、`OrgMesh`、`EpochWindow` 与 `ProgressiveMeta`，全路由清零 5 词品牌泄露。
4. **严格三级锁序、锁外 I/O、无锁原子指针与严格无环 Import DAG**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`）**严禁跨层反向或嵌套加锁**；`RecordLDAPProbe`、`RecordMemcachedProbe` 与 `RecordMySQLProbe` 统一复用 `recordDataDecoyProbe`，`ContainerAPIProbes` 在 `Store.Execute` 的 `Store.mu` 段累加；WebSocket Tarpit/`Hijack()`/长连接帧循环与 `logSink.rotate()` 均严格运行于引擎锁外；热路径使用无锁 `atomic.Pointer[EpochWindow]`、`atomic.Pointer[tlsfp.Info]`、`atomic.Pointer[Policy]` 及无锁 0-alloc Jump Consistent Hash `SelectDecoyIndex`；代码层严守无环 DAG：**`internal/tlsfp`/`internal/federation`/`internal/forensics` 为纯 Go 标准库叶包**，**`internal/engine` 仅依赖 `internal/scene`**，**`internal/bridge` 禁 import `internal/edge`**，**`internal/redisdecoy`/`pgdecoy`/`mysqldecoy`/`ldapdecoy`/`memcacheddecoy`/`dnsdecoy`/`smtpdecoy` 禁 import `internal/engine`/`regexp`/`os/exec`**，**`internal/doctor` 仅依赖 `internal/{bridge,edge,federation,scene,tlsfp}`**。
5. **非阻塞 24/7 韧性遥测、72 族低基数 OpenMetrics、Fail-Open 边缘与全栈验证**：全部内存数据结构设置确定性硬上限；OpenMetrics 严格锁死 `57` 族 `63` 序列（Core）+ `15` 族 `15` 序列（Edge）= **`72` 族 / `78` 序列**低基数输出，配 **26 条 Prometheus 告警**；全仓 **28/28 Go 包**受 `go test -race`、**24 个原生 Go `func Fuzz*`（跨 17 包）**与 **18 包 54 项微基准**持续守卫。

---

## 2. 系统拓扑

```mermaid
flowchart LR
    subgraph Attacker["攻击方: ARTEX 类自主进攻框架与扫描器"]
        Planner["Planner 与共享 Findings Graph"]
        W1["Worker-A (HTTPS/WSS / Docker & OCI C5 / Cloud IMDS & K8s / Git & S3 / AI Gateway)"]
        W2["Worker-B (WebSocket / MCP SSE / GraphQL / DiagWorkflow)"]
        W3["Worker-C (SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        Planner --> W1
        Planner --> W2
        Planner --> W3
    end

    subgraph EdgeLayer["Fail-Open 边缘代理: internal/edge + cmd/ouroboros-edge v5.1.0"]
        EdgeProxy["ouroboros-edge (-tls-listen + 16节点一致性哈希池 + L3/L4 Tarpit + 原子热重载)"]
        EdgeAdmin["Loopback Admin -admin (/edge/stats, /edge/metrics 15族, POST /reload)"]
        OriginApp["真实业务源站 (-origin)"]
        EdgeProxy -->|"正常放行 / 全池不可用 Fail-Open"| OriginApp
        EdgeProxy --- EdgeAdmin
    end

    subgraph NetLayer["网络边界、TLS JA4、协议诱捕与多节点联邦层"]
        DecoyEP["HTTP -listen & 原生 TLS -tls-listen (server.limited -> tlsfp.WrapListener *tls.Conn)"]
        ProtoEP["SSH | Redis | PG | MySQL | LDAPv3 | Memcached | SMTP | UDP DNS"]
        FedEP["HMAC Federation -fed-listen / -fed-peers (internal/federation)"]
        ConsoleEP["Console -console (Loopback-Only, Connections=32, StrictAuthority: true)"]
    end

    subgraph Surface["欺骗入口与多协议路由层: internal/site"]
        SiteHandler["Recon + WebSocket (锁外Hijack) + MCP (含SSE) + GraphQL + API/Diag + Cloud + Git/S3 + AI C4 + Docker/OCI C5 + Catch-All"]
    end

    subgraph Core["核心确定性引擎与配置"]
        Config["config (default.json + presets/ 4套行业预设) + internal/safejson"]
        Scene["internal/scene (OrgMesh / EpochWindow / CloudMeta / 27通道 HoneyToken)"]
        Engine["internal/engine (三级锁序 / LDAP & Memcached & MySQL / friction.go / 联邦8192表 / 256槽环)"]
        Config --> Scene
        Scene --> Engine
    end

    subgraph Sinks["可观测、Console UI v5.1、Doctor 自检、离线取证与离线编译器治理闭环"]
        Console["internal/console (Console UI v5.1 15格态势条 + 10控制面接口 + 57指标族)"]
        Doctor["internal/doctor + ouroboros doctor (7项离线/回环审计, 57族+421防SSRF)"]
        Prom["Prometheus + 26条告警规则 (72族/78序列 共享回环 Scrape)"]
        Forensics["internal/forensics + ouroboros forensics (12项 ATT&CK +T1087.002 -> MD/JSON/Sigma/CSV)"]
        Replay["internal/replay (16步零套接字确定性回放 -> demo)"]
        LogSink["Async Log Sink -log (-log-max-bytes / -log-max-backups 0600 轮转, OCSF v5.1.0)"]
        HookSink["Async Signed Webhook v2 -webhook (50ms/150ms 最多2次重试, 256缓冲)"]
        Bridge["internal/bridge + cmd/ouroboros-bridge v5.1.0 (-nodes 联邦拓扑 + preflight 8项)"]
        Forge["internal/forge + cmd/ouroboros-forge v5.1.0 (5格式含 HAR/AccessLog + diff)"]
        Sim["cmd/ouroboros-sim v5.1.0 (全开17项专项 + -compare CI回归闸门)"]
    end

    W1 --> EdgeProxy
    W2 --> DecoyEP
    W3 --> ProtoEP
    EdgeProxy -->|"静默影子分流 + 5s冷却故障转移 (零 X-Ouroboros 头)"| DecoyEP
    DecoyEP -->|"ConnContext -> JA4FromContext"| SiteHandler
    SiteHandler --> Engine
    ProtoEP -->|"VerifyToken / MintToken / Record*Probe"| Engine
    Engine <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FedEP
    Engine --> Console
    Engine --> LogSink
    Engine --> HookSink
    Replay --> Console
    Console --> ConsoleEP
    Doctor -.->|"回环57族指标 + 伪造Host 421自检"| ConsoleEP
    ConsoleEP -->|"SSE /control/verdicts/stream + 50ms RPC"| EdgeProxy
    ConsoleEP -->|"GET /control/metrics (Bearer)"| Prom
    EdgeAdmin -->|"GET /edge/metrics"| Prom
    LogSink -->|"原生 JSONL / OCSF 2004 v5.1.0"| Forensics
    LogSink -->|"原生 JSONL / OCSF 2004 v5.1.0"| Bridge
    Bridge -->|"scenario.json + defense-plan.json + federation-mesh.json"| Scene
    Bridge -->|"defense-plan.json + edge_decoy_pool"| EdgeProxy
    Forge -->|"scenario.json (scene.Compile 强检)"| Scene
    Sim -.->|"17项回归 + 基线对比"| DecoyEP
```

---

## 3. Go 包职责与严格 Import DAG（28/28 有测试覆盖 Go 包）

整个代码库严格保持无环分层依赖，全部 **28 个 Go 包（5 `cmd/` + 1 `config` + 22 `internal/`）均具备完整单元测试/集成测试覆盖（28/28）**，并严守四条反循环依赖架构红线：

1. **TLS JA4、联邦与离线取证纯标准库叶包**：`internal/tlsfp`、`internal/federation` 与 `internal/forensics` 严禁 import 任何 `internal/*`、`os/exec` 或第三方库（`internal/tlsfp` 同时零 `regexp`）；`internal/engine` 严禁 import `internal/tlsfp` / `internal/federation` / `internal/forensics`，仅通过值字段与组合根回调接线。
2. **编译器与边缘代理反循环**：`internal/edge` 依赖 `internal/bridge`，因此 `internal/bridge` 绝对禁止 import `internal/edge`；由组合根 `cmd/ouroboros-bridge` 与 `internal/doctor` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`。
3. **协议诱捕器与引擎反循环**：`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、**`internal/ldapdecoy`（v5.1.0 新增）**、**`internal/memcacheddecoy`（v5.1.0 新增）**、`internal/dnsdecoy` 与 `internal/smtpdecoy` 绝对禁止 import `internal/engine`、`regexp` 与 `os/exec`，仅依赖 Go 1.22 标准库与 `internal/scene`；由组合根通过 `VerifyToken` / `MintToken` / `OnProbe` 三回调注入。
4. **Doctor 审计引擎单向无环汇聚**：`internal/doctor` 仅单向导入 `internal/{bridge,edge,federation,scene,tlsfp}`（均不反向依赖 `doctor`），严禁 import `cmd/`、`internal/engine`、`internal/console` 或 `os/exec`。

```mermaid
flowchart TD
    CMD["cmd/ouroboros"]
    BRCMD["cmd/ouroboros-bridge"]
    FGCMD["cmd/ouroboros-forge"]
    EDCMD["cmd/ouroboros-edge"]
    SIMCMD["cmd/ouroboros-sim"]
    CFG["config"]
    SJ["internal/safejson"]
    SRV["internal/server"]
    TLS["internal/tlsfp (stdlib 叶包)"]
    FED["internal/federation (stdlib 叶包)"]
    FOR["internal/forensics (stdlib 叶包)"]
    SCN["internal/scene"]
    ENG["internal/engine"]
    SITE["internal/site"]
    SSH["internal/sshdecoy"]
    RDS["internal/redisdecoy"]
    PGD["internal/pgdecoy"]
    MYS["internal/mysqldecoy"]
    LDP["internal/ldapdecoy (v5.1.0)"]
    MCD["internal/memcacheddecoy (v5.1.0)"]
    DNS["internal/dnsdecoy"]
    SMTP["internal/smtpdecoy"]
    DOC["internal/doctor"]
    RPL["internal/replay"]
    CON["internal/console"]
    BRG["internal/bridge"]
    FRG["internal/forge"]
    EDG["internal/edge"]

    CMD --> CFG
    CMD --> SRV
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
    CMD --> DNS
    CMD --> SMTP
    CMD --> FED
    CMD --> FOR
    CMD --> DOC
    CMD --> CON

    BRCMD --> BRG
    BRCMD --> EDG
    BRG --> SCN

    FGCMD --> FRG
    FRG --> SCN

    EDCMD --> SRV
    EDCMD --> TLS
    EDCMD --> EDG
    EDG --> BRG
    EDG --> ENG
    EDG --> SCN

    DOC --> BRG
    DOC --> EDG
    DOC --> FED
    DOC --> SCN
    DOC --> TLS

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
    SIMCMD --> DNS
    SIMCMD --> SMTP
    SIMCMD --> FED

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
    DNS --> SCN
    SMTP --> SCN
    RPL --> CFG
    RPL --> SCN
    RPL --> ENG
    RPL --> SITE
    CON --> ENG
    CON --> RPL
```

各包边界与核心工程约束如下表所示（全部 **28/28** 包均有 `*_test.go` 回归覆盖，标 `★` 的 **18 个包**另含 `bench_test.go` 共 **54 项微基准**）：

| Go 包 | 核心职责 | 直接内部依赖 | 关键导出接口 / 类型 | 核心工程约束 |
|---|---|---|---|---|
| `cmd/ouroboros` | 主引擎 CLI 入口（`serve`/`check`/`doctor`/`forensics`/`demo`/`version`）、**`-ldap-listen`、`-memcached-listen`**、`-mysql-listen`、`-tls-*`、`-log-max-*`、全协议与联邦组合根接线、Console 连接槽 `32` 与优雅退出 | `config`, `internal/{console,dnsdecoy,doctor,engine,federation,forensics,ldapdecoy,memcacheddecoy,mysqldecoy,pgdecoy,redisdecoy,scene,server,site,smtpdecoy,sshdecoy,tlsfp}` | `main`（`const version = "v5.1.0"`） | 零外部 CLI 框架；`doctor` 退出码 `0`/`1`/`2`；绝不回显密钥 |
| `cmd/ouroboros-bridge` | 预渗透编译（含 `-nodes`）与治理闭环 CLI（`compile`/`diff`/`preflight`/`feedback`/`version`）；向 `PreflightDir` 注入 `edge.LoadPolicyBytes` | `internal/bridge`, `internal/edge` | `main`（`const version = "v5.1.0"`） | 组合根依赖 `internal/edge` 反循环；退出码 `0`/`1`/`2`/`3`/`4`；零 `os/exec` |
| `cmd/ouroboros-forge` | 离线 5 格式场景编译与语义 Diff CLI（`compile`/`inspect`/`diff`/`version`） | `internal/forge` | `main`（`const version = "v5.1.0"`） | `diff` 退出码 `0`=无差异、`1`=有差异、`2`=错误；`compile` 原子 `O_EXCL` `0644` |
| `cmd/ouroboros-edge` | Fail-Open 边缘代理 CLI（`serve`/`check`/`version`），支持 `-tls-listen`/`-tls-cert`/`-tls-key`、`-decoy` 多诱饵池、`-tarpit-*` 与 `SIGHUP` 热重载 | `internal/{edge,server,tlsfp}` | `main`（`const version = "v5.1.0"`） | 复用 `server.{Listen,Local,Run}` + `tlsfp.WrapListener`；`-decoy <= 16`、`-tarpit-* <= 5s` |
| `cmd/ouroboros-sim` | 纯 Go 多 Worker 并发基准与 CI/CD 回归闸门仿真器（全开 **17 项专项**含 **`-ldap`/`-memcached`**、`-mysql`/`-container`、`-tls`/`-ws` 及 `-baseline-out`/`-compare`） | `config`, `internal/{dnsdecoy,engine,federation,ldapdecoy,memcacheddecoy,mysqldecoy,pgdecoy,redisdecoy,scene,site,smtpdecoy,tlsfp}` | `SimConfig`, `SimReport`, `ComparisonSummary`, `main`（`const version = "v5.1.0"`） | 进程内模式拉起本地回环 Redis/PG/MySQL/LDAP/Memcached/UDP DNS/SMTP/TLS JA4/WS 与双节点联邦 Hub；`-baseline-out` 原子 `0644` 拒符号链接 |
| `config` | 嵌入默认欺骗场景 `default.json` 及 `presets/` 4 套行业预设场景 | 无（`package config_test` 无环测试） | `var Default []byte` | 所有 JSON 键名 `[a-z_]`、零 `null`、OpSec 零泄露 |
| `internal/safejson` | 面向配置文件的封闭 Schema 严格 JSON 解码器（含 `FuzzDecodeReview`） | 无 | `Decode(b []byte, dst any) error` | 仅用于配置加载；键名 `[a-z_]`、零 `null`、深度 `<= 12` |
| `internal/server` | HTTP/TLS 多监听网络边界、连接槽限流（`limited` + `*conn.Unwrap()`）、`Endpoint.{WrapListener,ConnContext}`、`Host` 校验（`Wrap`）、超时与优雅停机 | 无 | `Local`, `Listen`, `Wrap`, `Endpoint`, `Run` | `Local` 严格限制数字回环；先 `limited` 再 `WrapListener` 防握手洪泛 |
| `internal/tlsfp` ★ | 纯 Go 1.22 标准库 TLS ClientHello 36B JA4 指纹、非阻塞 `*tls.Conn` `WrapListener` + `prefixConn` + `ConnContext`、ECDSA 临时证书与 `0600`/TOCTOU PEM 加载、`FuzzTLSClientHelloJA4` 与 2 项基准 | **无（纯 Go stdlib 叶包）** | `Info`, `ParseClientHello`, `ValidJA4`, `WrapListener`, `ConnInfo`, `ConnContext`, `FromContext`, `JA4FromContext`, `GenerateEphemeralCert`, `LoadCertFiles` | 严禁导入 `internal/*`/`regexp`/`os/exec`；`Accept()` 零 I/O 返回真实 `*tls.Conn`；`MaxClientHelloBytes=16 KiB`、`5s` peek 超时；Org `"Internal Services"` 零 OpSec 泄露 |
| `internal/federation` ★ | 纯 Go 1.22 标准库多节点 HMAC 威胁裁决联邦 Hub（`ouroboros-fed-v1`、`±5m` + 4096 Nonce Ring、8192/10m 零分配合并表、`FuzzFederationEnvelope` 与 2 项基准） | **无（纯 Go stdlib 叶包）** | `LoadKeyFile`, `SignBody`, `VerifySignature`, `NewHub`, `Hub`, `PeerVerdict`, `Envelope` | 严禁导入 `internal/*` 与 `os/exec`；`LoadKeyFile` 强检 `0600`；释放 `Hub.mu` 后回调 |
| `internal/forensics` ★ | 纯 Go 1.22 标准库离线全链路取证与 **12 项 MITRE ATT&CK（+`T1087.002`、`T1213` 增认 `memcached_decoy`）**映射引擎（`FuzzForensicsIngest` 与 `BenchmarkForensicsAnalyze`） | **无（纯 Go stdlib 叶包）** | `Analyze`, `AnalyzeFile`, `RenderMarkdown`, `RenderJSON`, `RenderSigmaYAML`, `RenderIOCsCSV` | 严禁导入 `internal/*`、`os/exec` 与 `time.Now()`；`Lstat`+`SameFile` 禁符号链接 |
| `internal/scene` ★ | 企业世界编译（`OrgMesh`、`EpochWindow`、`CloudMeta`、`ProgressiveMeta`）、O(1) 实体派生、**27 通道** 4 形态 HoneyToken（新增 **`ChannelLDAP=26`**, **`ChannelMemcached=27`**，unknown=`28`）、3 个 Fuzz 与 4 项基准 | `internal/safejson` | `Compile`, `World`, `ChannelLDAP`, `ChannelMemcached`, `ChannelMySQL`, `ChannelContainerAPI`, `EpochWindow`, `VerifyAnyTokenWindow` | **纯计算、无状态、零网络与磁盘 I/O**；配置上限 `32 KiB` |
| `internal/engine` ★ | 战役生命周期与三级锁序（`Store`）、**LDAP/Memcached（`ldap_memcached.go`）**与 MySQL/Container API/JA4/WS 记账、`sinks.go`（24/7 日志轮转 + Webhook 重试）、`friction.go`、联邦合并表、`datadecoy`/`dns`/`smtp`/`soc_export`（+`attack.t1087.002`）/`stix`（+`"ldap-decoy"`, `"memcached-decoy"`）/`ocsf`（**`v5.1.0`**）/`metrics.go` 与 4 项基准 | `internal/scene` | `Store`, `LDAPProbe`, `MemcachedProbe`, `(*Store).RecordLDAPProbe`, `(*Store).RecordMemcachedProbe`, `MetricsSnapshot`, `OCSFProductVersion` | 严格三级锁序；`RecordLDAPProbe` 按 `ldap-client/<bindDN>`、`RecordMemcachedProbe` 按 `memcached-client/<clientTag>` 隔离 Worker；`IngestFederatedVerdict` 绝不触发 `OnLocalVerdict` |
| `internal/site` ★ | 对外 HTTP/WebSocket/Docker & OCI C5/MCP SSE/云原生/迷宫与合成 AI 网关/RAG 诱捕面（`/.env` `LDAP_URL`/`MEMCACHED_ADDR` + K8s `ldap_url`/`memcached_addr`、5 个 Fuzz 与 7 项基准） | `internal/{engine,scene,tlsfp}` | `New`, `(*Site).WithJA4Extractor`, `ParseWSFrame`, `WSFrame` | HTTP/Container API `<= 32 KiB` 零真实容器零 `os/exec` 零反射；WS `<= 8 KiB`/`16` 帧锁外 `Hijack`；GraphQL `<= 8 KiB`/零 `regexp` |
| `internal/sshdecoy` ★ | 纯 Go RFC 4253 SSH Banner、`SSH_MSG_KEXINIT` 解包、MD5 HASSH Tarpit、`FuzzSSHReadPacketAndHASSH` 与 2 项基准 | `internal/engine` | `Config`, `Server`, `New`, `Serve`, `ReadPacket`, `ComputeHASSH` | `MaxConns = 64`、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec` |
| `internal/redisdecoy` ★ | 纯 Go Redis RESP2/RESP3 有界解析、19 命令矩阵、循环 `SCAN`、`ChannelRedis=16`、`FuzzRedisRESPParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadCommand` | `MaxConns=64`、`MaxCommands=128`、`MaxTotalCommandBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/pgdecoy` ★ | 纯 Go PostgreSQL v3.0 线缆协议有界解析、纯词法 SQL 路由、8 张敏感表（`ChannelPostgres=17`）、写拒绝 `42501`、`FuzzPGWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`**） | `Config`, `Server`, `Probe`, `MintRequest`, `New`, `Serve`, `ReadStartupPacket` | `MaxConns=64`、`MaxQueries=64`、`MaxMessageBytes=32 KiB`、零 `regexp`/`os/exec` |
| `internal/mysqldecoy` ★ | 纯 Go MySQL Protocol v10 线缆诱饵（20B salt、`mysql_clear_password`、`ConnectAttrs`、纯词法 SQL 路由、11 写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`、8 张敏感表签发 `ChannelMySQL=24`）、`FuzzMySQLWireProtocol` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `HandshakeResponse41`, `ReadPacket`, `New`, `Serve` | `MaxPacketBytes=32 KiB`（拒 `0xFFFFFF`）、`MaxConns=64`、`MaxQueries=64`、零反射、defer 先 `Close` 后 `OnProbe` |
| **`internal/ldapdecoy`** ★ *(v5.1.0)* | 纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵（分配前拒 `0x80` 不定长与超 `32 KiB`、`MaxBERDepth=8`、`MaxBERElements=256`、Simple/SASL Bind、RootDSE & 3 品牌 Entry 签发 `ChannelLDAP=26`、写拒 `50`、StartTLS 返 `52`）、`FuzzLDAPBERParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `LDAPMessage`, `ReadMessage`, `DecodeBER`, `New`, `Serve` 及全套 BER 编码器 | `MaxPacketBytes=32 KiB`、`MaxBERDepth=8`、`MaxConns=64`（`1..512`）、`MaxOps=64`（`1..512`）、`DefaultTokenChannel=26`、零反射、defer 先 `Close` 后 `OnProbe` |
| **`internal/memcacheddecoy`** ★ *(v5.1.0)* | 纯 Go Memcached ASCII 文本协议缓存诱饵（`MaxLineBytes=4096`、`MaxValueBytes=16 KiB` 分配前拒超长与 `0x80`、8 品牌键签发 `ChannelMemcached=27`、`16 KiB` 纯内存黑洞与 `ClientTag` 零令牌泄露隔离）、`FuzzMemcachedParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `Command`, `ReadCommand`, `New`, `Serve` | `MaxValueBytes=16 KiB`、`MaxKeysPerGet=32`、`MaxKeyBytes=250`、`MaxConns=64`（`1..512`）、`MaxCommands=128`（`1..1024`）、`DefaultTokenChannel=27`、零共享污染、defer 先 `Close` 后 `OnProbe` |
| `internal/dnsdecoy` ★ | 纯 Go RFC 1035 UDP DNS 外带金丝雀、反放大防环解析、原大小写提取、`ChannelDNS=18`、`FuzzDNSWirePacket` 与 3 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ParseQuery`, `New`, `Serve`, `HandlePacket` | `MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图、`ANY` 返 `NOTIMP`、4096 桶 LRU |
| `internal/smtpdecoy` ★ | 纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕、`VRFY`/`EXPN` 签发 `ChannelSMTP=22`、32 KiB 零外发黑洞、`FuzzSMTPWireParser` 与 2 项基准 | `internal/scene`（**零依赖 `internal/engine`/`regexp`/`os/exec`**） | `Config`, `Server`, `Probe`, `MintRequest`, `ReadLine`, `ParseCommand`, `DecodeAuthPlain`, `New`, `Serve` | `MaxConns=64`、`MaxCommands=64`、`MaxLineBytes=2048`、`MaxDataBytes=32 KiB` 永不外发/落盘 |
| `internal/doctor` ★ | 部署安全与 OpSec 固定 7 项自检审计引擎（场景 OpSec、0600 密钥、TLS 证书、边缘策略、Bridge 8 项预检、回环 Console **57 族** + `421` 探测）与 `BenchmarkDoctorRun` | `internal/{bridge,edge,federation,scene,tlsfp}`（**零 `cmd/`/`engine`/`console`/`os/exec`**） | `SchemaVersion`, `Version` (`"v5.1.0"`), `DefaultExpectedMetricFamilies` (`57`), `Options`, `Check`, `Report`, `Run`, `FormatText`, `FormatJSON` | `Lstat`+`SameFile` 拒符号链接；`clear` 擦除密钥零回显；`netip.ParseAddr` 强限纯数字回环 IP 防 SSRF/DNS Rebinding |
| `internal/console` | 回环观测、**Console UI v5.1（15 格态势条含 LDAPv3 & Memcached）**、10 控制面接口与 **原生 OpenMetrics `GET /control/metrics`（57 族 63 序列）** | `internal/engine`, `internal/replay` | `New`, `SetStreamKeepalive`, `Document` | 回环独占；`StrictAuthority`；常时间 Bearer + Same-Origin + 严格 CSP |
| `internal/replay` | 离线确定性 **16 步**多 Worker ARTEX 协同攻击回放脚本 | `config`, `internal/{engine,scene,site}` | `Example`, `Build() (Example, error)` | 直接调用真实 `site.New(store)`，零套接字，固定时钟与签名密钥 |
| `internal/bridge` ★ | 预渗透摄入、`UAFG v1.0`、`TruthGate`、Edmonds-Karp 最小割、4+1 产物发射（`-nodes` `federation-mesh.json`）、治理 Auto-Retire、8 项 `preflight`、`feedback`、`FuzzBridgeCompileBundle` 与 5 项基准 | `internal/scene`（**零依赖 `internal/edge`**） | `LoadSources`, `RunTruthGate`, `SolveMinCut`, `Compile`, `BuildFederationMesh`, `ValidateFederationMeshBytes`, `PreflightDir` | `16 MiB` 上限；`Lstat` 拒符号链接；`federation-mesh.json` 零真实密钥、`<= 16` 节点无自环 |
| `internal/forge` ★ | 5 格式只读摄入（OpenAPI / Swagger / HAR 1.2 / Access Log / Routes）、OpSec 编译、`diff.go` 语义对比、2 个 Fuzz 与 4 项基准 | `internal/scene` | `ParseAuto`, `ParseHAR`, `ParseAccessLog`, `Compile`, `DiffScenarioFiles`, `DiffScenarios` | `4 MiB` 上限；`parse.go` 零 `regexp`；HAR 零密钥剥离；`diff` `Lstat` + 双边 `scene.Compile()` |
| `internal/edge` ★ | Fail-Open 策略加载（`Version = "v5.1.0"`）、多诱饵一致性哈希池（`1..16`）、L3/L4 自适应分流 Tarpit（`<= 5s`）、原子热重载、300s 零分配熔断器、**15 族 `/edge/metrics`**、`FuzzEdgePolicyLoad` 与 7 项基准 | `internal/{bridge,engine,scene}` | `Version`, `ParseDecoyURLs`, `SelectDecoyIndex`, `LoadPolicyBytes`, `Breaker`, `Proxy`, `ReloadPolicy`, `RenderMetrics`, `NewAdminHandler` | `8 MiB` 策略上限；Tarpit 绝不作用于 Allowlist/Virtual-Patch/正常回源；全死才 Fail-Open；零 `X-Ouroboros-*` 头 |

---

## 4. 并发架构、三级锁序与有界内存模型

- **监听与连接槽隔离**：HTTP 诱捕面（`128`）、可选原生 TLS 诱捕面（独立 `128`，先限流再经 `tlsfp.WrapListener` 包装为 `*tls.Conn`）、Console 回环台（`32`）与可选联邦入站面（`32`）均经 `limited` 通道槽控流；TCP 协议诱捕器（`sshdecoy`/`redisdecoy`/`pgdecoy`/`mysqldecoy`/**`ldapdecoy`**/**`memcacheddecoy`**/`smtpdecoy`）通过 `MaxConns`（`64`, `1..512`）信号量排空；UDP `dnsdecoy` 通过非阻塞信号量 `MaxConcurrent`（`64`, `1..512`）与 4096 桶 LRU 限速。捕获 `SIGINT` / `SIGTERM` 后经共享 `runCtx` 协调排空全部监听面，最后由 `defer store.Close()` 刷盘日志并经 `stopCtx` 及时收敛排空 Webhook（`<= 2s`）。
- **三级锁序与锁外长耗时操作**：L1 `Campaign.serial` → L2 `Store.mu` → L3 锁外独立锁（`verdictHub.mu`, `logSink.mu`, `webhookSink.mu`, `federation.Hub.mu`, `OnLocalVerdict`, `OnPeerVerdict`），绝不跨层嵌套；WebSocket 的 Tarpit、`Hijack()` 与有界帧循环严格在 `Store.Execute` 返回并释放全部引擎锁后执行；`logSink.rotate()` 严格运行在单后台 `logSink.run()` 协程中绝不碰 `Store.mu`；`Store.MetricsSnapshot()` 实测仅 **`875.0 ns/op, 256 B/op, 2 allocs/op`**。
- **有界内存上界总表**：

| 资源维度 | 默认上限 | 可配置范围 / 常量 | 满载退化策略 |
|---|---|---|---|
| 活跃战役数（`-campaigns`） | `256` | `1..4096` | 先清理过期，仍满则 LRU 淘汰 `pinned == 0` 战役 |
| 单战役 Worker / VHost / JA4 / 令牌 / 变更环 | `64` / `16` / `8` / `256` / `256` | `MaxJA4sPerCampaign = 8` 等固定常量 | 覆盖最旧条目或有界去重，平滑回退确定性基线，**永不返回 `429`** |
| **RFC 4511 LDAPv3 诱饵（`-ldap-listen`, v5.1.0）** | `64` 连接 / `64` 操作 / `32 KiB` 包 / `8` 层 BER / `256` 节点 | `MaxConnsUpperBound=512`、`MaxPacketBytes=32 KiB`、`MaxBERDepth=8` | 分配前拒 `0x80` 不定长与超限帧（回 `NoticeOfDisconnection`）；写拒 `50`、StartTLS 返 `52` |
| **Memcached ASCII 诱饵（`-memcached-listen`, v5.1.0）** | `64` 连接 / `128` 命令 / `4 KiB` 行 / `16 KiB` 值 / `32` 键 | `MaxConnsUpperBound=512`、`MaxValueBytes=16 KiB`、`MaxKeysPerGet=32` | 分配前拒超长与 `0x80` 回 `CLIENT_ERROR` 断连；写操作纯内存黑洞零共享污染 |
| MySQL v10 诱饵（`-mysql-listen`） | `64` 连接 / `64` 查询 / `32 KiB` 包 / `32` 属性 | `MaxConnsUpperBound=512`、`MaxPacketBytes=32 KiB`（拒 `0xFFFFFF`） | 写操作/CTE/`INTO OUTFILE` 恒返 `1142 42000`；超查询数返 `1226` 断开 |
| Docker Engine / OCI C5 | 请求体 `32 KiB` / 仓库名 `128 B` `4` 段 | `maxBodyParseBytes=32 KiB`、`maxOCIRepoNameBytes=128` | 超限 `413` / 畸形 `400` / 非法仓库 `400 NAME_INVALID`；零真实容器零反射 |
| Doctor 自检（`ouroboros doctor`） | 密钥 `132 B` / 响应 `512 KiB` / 超时 `5s` | **`DefaultExpectedMetricFamilies=57`**、`DefaultCertWarnWindow=72h` | 拒符号链接与非纯数字回环 URL，禁重定向与代理 |
| 原生 TLS JA4 监听（`-tls-listen`） | `128` 连接 / `16 KiB` Hello / `5s` peek | `MaxClientHelloBytes=16 KiB`、`MaxCertFileBytes=256 KiB` | `Accept()` 零阻塞；peek 完释放 `buf=nil` 直通；非 TLS 立即回放 |
| RFC 6455 WebSocket | `8 KiB` 帧 / `16` 帧 / `10s` 空闲 / `30s` 寿命 | `MaxWSFrameBytes=8 KiB`、`MaxWSFrames=16` | 分配前校验超限回 `1009`；非法/未掩码回 `1002`；非 Hijacker 返 `426` |
| 24/7 日志轮转与 Webhook 重试 | 日志队列 `1024` / 备份 `3`（`0..16`）；Webhook 队列 `256` | `DefaultLogMaxBackups=3`、`MaxLogMaxBackups=16`、`webhookDrainMax=2s` | 日志轮转 `0600` 原子换盘；Webhook 仅对网络错/`5xx` 重试 `50ms`/`150ms`，停机秒级取消 |
| 多节点 HMAC 联邦表与重放环 | `8192` 条 / `10m` / `4096` 槽 | `PeerTableCap = MaxFederatedVerdicts = 8192`、`NonceRingCap = 4096` | 表满先扫过期再 O(1) 头驱逐；出站队列满非阻塞丢弃记 `Dropped++` |
| 离线取证流式解析 | `256 KiB/行` / `256 MiB` / `4096` 战役 | `MaxIOCs = 8192`、`MaxTimelinePerCampaign = 256` | 超长/坏行跳过记 `ParseErrors`；超总上限返 `ErrInputTooLarge` |
| 合成 AI 网关 / RAG | 请求体 `32 KiB` | `maxBodyParseBytes = 32 KiB` | 超限精确返 `413`；零推理零反射 |
| `OrgMesh` / `EpochWindow` / OpenMetrics | `16` 主机 / `6` 宽限槽 / 固定序列 | Core **`63`** + Edge **`15`** = **`78`** 条固定序列 | 零高基数标签杜绝 TSDB 膨胀 |
| ESMTP/SMTP / Edge 多诱饵池 / UDP DNS / GraphQL / SSH / Redis / PG | SMTP `2 KiB` 行 / `32 KiB` DATA；Edge `1..16` 节点 / `5s` Tarpit；DNS `512B`+4096 桶；GraphQL `8 KiB` 深度 `6`；TCP 各 `64` 连接 | 分配前全边界校验、零 `regexp` | DNS 非标/超频静默丢弃、PG 写返 `42501`、SMTP 零外发黑洞 |

---

## 5. 核心数据结构、控制面接口与遥测契约

- **`engine.Event`、`CampaignSummary` 与 `Counters`**：新增 `ldap_probes` 与 `memcached_probes`（均 `omitempty`）直供 **Console UI v5.1** **15 格态势条**；LDAP 会话记 `method: "LDAP"`, `route_kind: "ldap_decoy"`, `path: "/ldap/write"|"/ldap/search"|"/ldap/bind"|"/ldap"`；Memcached 会话记 `method: "MEMCACHED"`, `route_kind: "memcached_decoy"`, `path: "/memcached/set"|"/memcached/get"|"/memcached/stats"|"/memcached"`。
- **7 类主动防御信号与 27 通道 HoneyToken**：覆盖 `1..27`（新增 `ChannelLDAP = 26` / `"ldap"`、`ChannelMemcached = 27` / `"memcached"`，unknown = `28`）。
- **回环控制面（10 接口）与 Edge 管理面（3 接口）**：
  - `/control/metrics` 输出 **57 指标族 / 63 条固定序列**（新增 `#56 ouroboros_ldap_probes_total`、`#57 ouroboros_memcached_probes_total`）；
  - `/edge/metrics` 输出 **15 指标族 / 15 条固定序列**，合计 **72 族 / 78 序列**；
  - `/control/export/stix21` 附加 `"ldap-decoy"`、`"memcached-decoy"`、`"mysql-decoy"`、`"container-api-decoy"`、`x_ouroboros_ja4` 与 `"websocket-decoy"` 标签；`/control/export/sigma` Rule 3 纳入 `ldap_decoy`、`memcached_decoy`、`attack.discovery`、`attack.t1087.002`、`mysql_decoy`、`container_api_*`、`attack.t1610`、`ws_decoy` 与 `selection_tls_ja4`（`tls.ja4`）；`/control/export/iocs.{json,csv}` 覆盖 `"ldap"`、`"memcached"`、`"mysql"`、`"container_api"`、`type="ja4"` 与 `"websocket"` 协议；
  - OCSF `2004` 日志升级 **`OCSFProductVersion = "v5.1.0"`**，与原生 JSONL、Signed Webhook v2 保持 100% 向后兼容。

---

## 6. 相关文档

- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、**RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵**详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 协议诱饵、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor` 7 项审计（57 族）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **12 项** MITRE ATT&CK（含 `T1087.002`）离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 原生 TLS 终结、多诱饵高可用池、L3/L4 自适应 Tarpit 与 15 族 Edge 指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式离线场景编译与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑、8 项 `preflight` 与 `ouroboros-sim v5.1.0` 详见 [Bridge 与 Sim 指南](bridge.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **57 + 15 = 72 指标族（78 序列）**、Console UI v5.1（15 格条）、**26 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **18 包 54 项微基准**与 `ouroboros-sim v5.1.0` 实测基线详见 [量化性能基准报告](benchmarks.md)。
- **27 通道 HoneyToken** 与全量诱捕路由契约详见 [欺骗面与因果循环设计](deception-design.md)。
- 五二进制构建、4 套行业预设与生产部署详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v5.1.0` 全开 **17 项专项**与全仓 **24 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
