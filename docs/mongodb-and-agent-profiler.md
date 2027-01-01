# Ouroboros v7.2.0 MongoDB Wire 线缆诱饵与自主 AI 攻击智能体行为画像手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v7.2.0** 两大企业级主动防御核心支柱的权威工程参考手册。文中全部导出类型、常量、BSON 1.1 与 MongoDB Wire Protocol (`OP_MSG` / `OP_QUERY` -> `OP_REPLY`) 帧解析与防 OOM 边界、`go/ast` 零出站连接静态证明、SASL 内存验签即时 `clear()` 清零、Channel 38 幂等签发、自主 AI 攻击智能体确定性行为指纹与自主度/威胁评分引擎（`ouroboros-agent-profile-v1`）、单一事实来源实时 gauge、第 21 控制面端点 `GET|HEAD /control/agent-profiles` 6 级安全流水线、Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块、OpenMetrics 指标与 Prometheus 告警以及真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **37/37 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**、**5 枚零依赖 CLI (`v7.2.0`)**、**38 HoneyToken 通道**、**12 路解耦有线诱饵（+ SSH 共 13 路非 HTTP 有线诱饵）**、**27 规范协议 / 23 协议卡 / 14 项冻结 MITRE ATT&CK**、**72 Core (78 序列) + 20 Edge (20 序列) = 92 OpenMetrics 族 / 98 序列**、**43 条 Prometheus 告警**、**21 控制面端点 / 7 处严格 CSP 审计模块**、**44 个原生 Go `func Fuzz*`（跨 28 包）**、**28 包 / 75 项微基准**、**29 项 `ouroboros-sim` 专项快测**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一（Pillar A）：纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy`，包 #37，Channel 38 `ChannelMongo` `"mongodb"`）**：仅导入 Go 1.22 标准库与 `internal/scene`，经 `go/ast` 静态单测证明**绝对零出站连接**（零 `net.Dial*` / `http.Client` / `regexp` / `os/exec`）；采用 16 字节 `MsgHeader` 先检长度（`16..64 KiB`）与操作码再分配载荷缓冲防 OOM、内置纯 Go BSON 1.1 编解码器（10 核心类型 + `ObjectID`/`DateTime` 现代驱动容错跳过 + 递归深度上限 `8` `ErrBSONDepthExceeded` + 元素总数上限 `512`）、完整支持 `OP_MSG (2013)`（Section Kind 0/1 与 `checksumPresent`/`moreToCome`）及历史 `OP_QUERY (2004)` -> `OP_REPLY (1)`；实现企业级命令状态机（`hello`/`isMaster` 含 `speculativeAuthenticate`、`buildInfo`、`ping`、`saslStart`/`saslContinue` 内存扫描跨通道凭据并 `clear()` 清零、`listDatabases`、`listCollections`、`find`/`aggregate`/`getMore` 幂等签发 Channel 38 `api_key`/`service_token`/`jwt_token`、8 类写命令零持久化）；采用 LIFO `defer` 先落盘 `OnProbe` 再 `conn.Close()`；贯通 `/.env` `MONGODB_URI`、K8s Secret `mongodb_uri`、`-mongo-listen`、`T1213`（+`T1078`，严格零 `T1530`）、Timeline `collection` 阶段、Core `#71 ouroboros_mongo_probes_total`、告警 `#42 OuroborosMongoDecoyProbed`、Fuzz #43 与 Bench #74（**`138.98 µs/op`**）；
2. **支柱二（Pillar B）：纯 Go 自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI `OUROBOROS v7.2`）**：零运行时 LLM、纯内存无锁确定性行为分类器（`ouroboros-agent-profile-v1`），将 6 项核心行为特征归入 5 组加权得分维度计算 `AutonomyScore (0..100)`（阈值 `AutonomousAgentThreshold = 60`）与 6 项溢出安全加权 `ThreatScore (0..100)`，将战役确定性归类为 **5 大规范原型**（`autonomous_ai_swarm` / `cloud_lateral_mover` / `data_exfil_wire_scanner` / `automated_scanner` / `opportunistic_probe`），结合机器节律统计（`CadenceMS`/`CadenceJitterMS`/`CadenceCV`）输出 4 级自适应摩擦推荐（`L0_baseline`..`L3_cognitive_trap`）并通过 `ARTEX-01 (67)` vs `SCAN-02 (5)` 与单 Worker AI 闭环 `SIM-AI-06 (64)` 严格校准；通过单一事实来源函数 `classifyCampaignProfile` 驱动实时 gauge **`#72 ouroboros_autonomous_agents_detected`**（零热路径开销、战役过期自动归零）与 **`#43 OuroborosAutonomousAgentDetected`** (`critical`)；第 21 控制面端点 `GET|HEAD /control/agent-profiles` 执行 6 级安全流水线（`60 req/10s`、`?campaign=` 零正则校验、弱 ETag `304`、`X-Ouroboros-Autonomous-Agents`）；贯通 Console UI **`OUROBOROS v7.2`** 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`（`#agentProfilerPanel` + `.apW0`..`.apW10` 零 `.style.` + 离线回放同构投影）、`ouroboros-sim` #29 `-profiles`、Fuzz #44 与 Bench #75（**`56.55 µs/op`**）。

---

## 1. v7.2.0 两大支柱架构总览与端到端时序

前序版本（v5.0–v7.1）已建成覆盖 37 通道、11 路解耦线缆诱饵、实时 SIEM、签名取证包与零重构虚拟补丁编译器的主动防御体系。在真实云原生与多 Agent 进攻对抗中，仍存在两块关键拼图：

- **NoSQL 文档库线缆协议诱捕缺口**：现代微服务与 AI 应用广泛将用户凭据、API Key 与审计令牌存储在 MongoDB 文档库中；进攻型 Agent 窃取 `/.env` 中的 `MONGODB_URI` 或 K8s Secret 中的 `mongodb_uri` 后，会直接使用原生 MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY` + BSON) 执行 `hello`/`saslStart`/`listDatabases`/`find` 窃取凭据并尝试持久化写库。若缺少纯 Go 线缆级 MongoDB 诱饵，攻击者在文档库层的凭据接力与集合枚举将脱离血缘追踪；
- **「普通自动化扫描器」与「自主规划 AI 攻击智能体」的确定性定量分诊缺口**：传统 WAF/蜜罐告警只记录单次事件，SOC 面临大量单点扫描噪声，难以用零幻觉、可审计、可复现的数学评分实时区分“高自主度多 Worker 协同 AI 蜂群（如 ARTEX）”与“普通单节点目录扫描器”，也缺乏向边缘代理和观测台直接给出自适应摩擦升级建议（`L0` → `L3`）与实时自主智能体计数告警的单一事实来源。

Ouroboros v7.2.0 通过纯 Go MongoDB Wire 诱饵与确定性自主 AI 行为画像引擎，将「**文档库凭据投放 → BSON/OP_MSG 线缆诱捕与 Channel 38 血缘签发 → 全协议战役遥测聚合 → 确定性自主度评分与 5 原型画像 → 单一事实来源实时告警与 Console UI v7.2 态势呈现**」无缝闭环：

```mermaid
flowchart LR
    subgraph Lures["侦察诱饵与入口投放 (internal/site)"]
        ENV["/.env: MONGODB_URI 诱饵连接串"]
        K8S["K8s Secret: mongodb_uri (Base64)"]
        ENV --> WIRE
        K8S --> WIRE
    end

    subgraph PillarA["支柱一: 纯 Go MongoDB Wire + BSON 诱饵 (internal/mongodecoy, 包 #37)"]
        WIRE["16B Header 先验长度 (16..64KiB) + OP_MSG 2013 / OP_QUERY 2004"]
        BSON["纯 Go BSON 1.1 (10 核心类型 + ObjectID/DateTime 容错 + 深度上限 8)"]
        CMD["命令状态机: hello/saslStart clear清零/listDatabases/find/8类零持久化写命令"]
        ENG["Store.RecordMongoProbe: Channel 38 + L4 晋升 + T1213/T1078 零 T1530 + Timeline collection + #71"]
        WIRE --> BSON --> CMD --> ENG
    end

    subgraph PillarB["支柱二: 自主 AI 攻击智能体行为指纹与自主度引擎 (engine + console)"]
        PROF["classifyCampaignProfile 单一事实来源: AutonomyScore 0..100 + ThreatScore 0..100"]
        ARCH["5 原型分类 + 机器节律分析 (CadenceMS/Jitter/CV) + 4 级摩擦推荐 (L0..L3)"]
        GAUGE["MetricsSnapshot -> countActiveAutonomousLocked -> #72 实时 Gauge + #43 critical 告警"]
        API["GET|HEAD /control/agent-profiles (第 21 端点: 6 级流水线, 60 req/10s, ETag 304)"]
        PROF --> ARCH --> API
        PROF --> GAUGE
    end

    subgraph Obs["Console UI OUROBOROS v7.2 与全栈可观测 (internal/console)"]
        UI["第 7 处 CSP 模块 #agentProfilerPanel (.apW0..apW10 零 .style.) + 23 协议卡 + 27 协议图谱"]
        PROM["92 族 / 98 序列 OpenMetrics · 43 条 Prometheus 告警 (#42/#43) · Doctor 72 族"]
        API --> UI --> PROM
        GAUGE --> PROM
    end

    ENG -->|"全协议事件/信号/令牌血缘"| PROF
    ENG -->|"TotalMongoProbes (#71)"| PROM
```

### 1.1 MongoDB Wire 跨协议凭据回兑与自主 AI 行为画像端到端时序

```mermaid
sequenceDiagram
    participant Atk as "自主 AI 攻击智能体 / 多 Worker 蜂群"
    participant Site as "Ouroboros 诱饵面 (/.env / K8s Secret / MCP)"
    participant Mongo as "mongodecoy.Server (包 #37, 零出站连接)"
    participant Eng as "engine.Store (Channel 38 + profile.go)"
    participant Con as "Console v7.2 (/control/agent-profiles & /control/metrics)"
    participant SOC as "SOC 观测台 / Prometheus"

    Atk->>Site: "GET /.env 或 K8s Secret (窃取 MONGODB_URI + ChannelEnv 令牌)"
    Site-->>Atk: "返回品牌化 MONGODB_URI=mongodb://{svc}:{tok}@mongo.{domain}:27017/{db}?authSource=admin"
    Atk->>Mongo: "OP_MSG hello (client.app/driver) + saslStart (PLAIN/SCRAM 回兑令牌)"
    Note over Mongo: "先检 16B Header 长度 (16..64KiB) 防 OOM; 内存验签后 defer clear() 清零载荷"
    Mongo-->>Atk: "OP_MSG isWritablePrimary=true + saslStart done=true"
    Atk->>Mongo: "OP_MSG listDatabases -> find service_tokens -> insert audit_keys"
    Note over Mongo: "白名单库/集合零反射; 幂等签发 Ch38 api_key/service_token/jwt_token; 写命令零持久化"
    Mongo-->>Atk: "OP_MSG 品牌化 BSON 文档 (含 Ch38 凭据与 /api/v1/auth/exchange 线索)"
    Note over Mongo: "LIFO defer: 先同步执行 OnProbe 再 conn.Close() 消除 TCP EOF 竞态"
    Mongo->>Eng: "Store.RecordMongoProbe (L4/contain, T1213+T1078 零 T1530, Timeline collection, #71++)"
    Atk->>Site: "下游 Worker 跨协议回兑 Ch38 令牌至 /api/v1/auth/exchange 或 /mcp"
    Site->>Eng: "多 Worker 关联 + 因果深层推进 + AI 表面亲和命中"
    SOC->>Con: "GET /control/agent-profiles?campaign={id} (Bearer + If-None-Match)"
    Note over Con: "6 级流水线: 405 -> 400 -> Pre-Auth -> 60 req/10s -> 零正则校验 -> 弱 ETag 304 / 200"
    Con->>Eng: "ClassifyAgentProfiles(snap, filter) (AutonomyScore={score} >= 60 -> autonomous_ai_swarm)"
    Con-->>SOC: "200 OK + X-Ouroboros-Autonomous-Agents + ouroboros-agent-profile-v1 JSON"
    SOC->>Con: "GET /control/metrics (同源 countActiveAutonomousLocked -> #72 Gauge >= 1 -> #43 critical)"
```

---

## 2. 支柱一（Pillar A）：纯 Go MongoDB Wire Protocol + BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`，包 #37）

`internal/mongodecoy` 是 Ouroboros v7.2.0 新增的第 **37** 个有测 Go 包，使全仓解耦非 HTTP 有线诱饵扩展至 **12 路**（Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / UDP DNS / ESMTP SMTP / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1 / SOCKS5 / **MongoDB Wire**；计入 SSH 共 **13 路**），HoneyToken 通道扩展至 **38 个**（新增 `scene.ChannelMongo = 38`，规范名 `"mongodb"`）。

### 2.1 严格零出站连接铁律与 `go/ast` 静态证明

为杜绝文档库线缆诱饵在任何配置或恶意帧输入下发起真实外部连接或破坏无环依赖拓扑，`internal/mongodecoy` 实施依赖边界与源码 AST 双重静态硬锁：

- **严格 Import DAG 边界**：`go list -f '{{.Imports}}' ./internal/mongodecoy` 仅包含 Go 1.22 标准库与 `internal/scene`——**零** `internal/engine`、**零** `net/http`、**零** `regexp`、**零** `os/exec`、**零**第三方驱动依赖；
- **`go/ast` 静态全量扫描（`TestZeroOutboundDialingAndImportDAGAST`，位于 [`internal/mongodecoy/mongo_test.go`](../internal/mongodecoy/mongo_test.go)）**：
  - 自动遍历 `internal/mongodecoy` 下全部生产 `.go` 源文件（`bson.go`、`wire.go`、`server.go`），利用 `go/parser` + `go/ast.Inspect` 逐节点审查：
    1. 禁止导入 `net/http`、`regexp`、`os/exec`、`internal/engine` 以及点导入 `net`/`net/http`；
    2. 禁止任何出站拨号符号：`Dial`、`DialTimeout`、`DialTCP`、`DialUDP`、`DialIP`、`DialUnix`、`DialContext`、`Dialer`、`DefaultClient`、`DefaultTransport`；
    3. 每次 `go test ./...` 均自动强制核验，从编译与 CI 层面证明**绝对零出站网络连接**。

### 2.2 精确导出符号、安全常量与 1:1 源码核对表

全部符号经 1:1 核对自 [`internal/mongodecoy/bson.go`](../internal/mongodecoy/bson.go)、[`internal/mongodecoy/wire.go`](../internal/mongodecoy/wire.go) 与 [`internal/mongodecoy/server.go`](../internal/mongodecoy/server.go)：

#### （1）纯 Go BSON 1.1 编解码器（`internal/mongodecoy/bson.go`）

| 类别 | 精确导出符号与值 | 安全与协议语义 |
| :--- | :--- | :--- |
| **防 OOM / 防递归炸弹常量（8 项）** | `MinBSONDocBytes = 5`、`MaxBSONDocBytes = 64 << 10` (`64 KiB`)、`MaxBSONNestingDepth = 8`、`MaxBSONFields = 128`、`MaxBSONTotalElements = 512`、`MaxBSONKeyBytes = 128`、`MaxBSONStringBytes = 16 << 10` (`16 KiB`)、`MaxBSONBinaryBytes = 16 << 10` (`16 KiB`) | 全部长度、嵌套深度、单文档字段数与树总元素数在分配内存**之前**严格校验，免疫超大 `docLen` OOM 与深层嵌套递归炸弹 |
| **10 核心 BSON 1.1 类型** | `BSONTypeDouble (0x01)`、`BSONTypeString (0x02)`、`BSONTypeDocument (0x03)`、`BSONTypeArray (0x04)`、`BSONTypeBinary (0x05)`、`BSONTypeBool (0x08)`、`BSONTypeNull (0x0A)`、`BSONTypeInt32 (0x10)`、`BSONTypeTimestamp (0x11)`、`BSONTypeInt64 (0x12)`（另含 `BSONBinaryGeneric = 0x00`） | `DecodeBSON` 与 `EncodeBSON` 完整双向支持；有序 `BSONDoc` 切片严格保持首键为 MongoDB 命令名的线缆契约；`Bool` 严格只接受 `0x00`/`0x01` |
| **2 现代驱动容错类型** | `BSONTypeObjectID (0x07, 12 B)`、`BSONTypeDateTime (0x09, 8 B)` | 解码时校验剩余长度后安全跳过，确保 `mongosh` / `pymongo` / Node.js / Go 官方驱动携带 `_id` 或时间戳字段时不中断握手 |
| **哨兵错误（5 项）** | `ErrInvalidBSON`、`ErrBSONTooLarge`、`ErrBSONDepthExceeded`、`ErrBSONElementLimit`、`ErrBSONUnsupportedType` | 覆盖截断、缺失尾 NUL、键超长、超过 8 层深度（第 9 层即拒）、元素超限与非法类型字节 |
| **类型与函数** | `type BSONElem struct`（12 字段：`Key`/`Type`/`Str`/`Int32`/`Int64`/`Float64`/`Bool`/`Binary`/`BinSubtype`/`Timestamp`/`Doc`/`Arr`）、`type BSONDoc []BSONElem`、`DecodeBSON(data []byte) (BSONDoc, int, error)`、`EncodeBSON(doc BSONDoc) ([]byte, error)` | 内部辅助 `clearBSONDocBinary` 递归将文档及数组树中所有 `BSONTypeBinary` 切片用 `clear()` 覆写归零 |

#### （2）MongoDB Wire Protocol 帧编解码（`internal/mongodecoy/wire.go`）

| 类别 | 精确导出符号与值 | 安全与协议语义 |
| :--- | :--- | :--- |
| **线缆帧边界常量（5 项）** | `MsgHeaderLen = 16`、`MinMessageBytes = 16`、`MaxMessageBytes = 64 << 10` (`64 KiB`)、`MaxMsgSections = 8`、`MaxFullCollNameBytes = 256` | `ReadMessage` 先用栈上 `var hdr [16]byte` 读满 16B `MsgHeader`，先验证 `16 <= messageLength <= 65536`、操作码合法且 `bodyLen > 0` **后**才分配 `payload := make([]byte, bodyLen)`，并以 `defer clear(payload)` 退出即清零 |
| **操作码、标志与段类型（7 项）** | `OpReply int32 = 1`、`OpQuery int32 = 2004`、`OpMsg int32 = 2013`；`FlagChecksumPresent uint32 = 1 << 0`、`FlagMoreToCome uint32 = 1 << 1`；`SectionKindBody byte = 0`、`SectionKindDocSequence byte = 1` | 支持现代 `OP_MSG`（含可选 4 字节尾校验和与 Kind 1 文档序列，上限 128 文档）及旧驱动 `OP_QUERY` -> `OP_REPLY` 回包；支持 `FlagMoreToCome` 单向静默帧 |
| **哨兵错误（4 项）** | `ErrInvalidMessage`、`ErrMessageTooLarge`、`ErrUnsupportedOpCode`、`ErrTruncatedMessage` | 严格拦截超长消息头（如 `1 GiB` OOM 探针）、不支持的 opcode 与半包截断 |
| **类型与函数** | `type DocSequence struct`（`Identifier`, `Docs`）、`type WireMessage struct`（15 字段：`MessageLength`/`RequestID`/`ResponseTo`/`OpCode`/`Flags`/`FullCollectionName`/`NumberToSkip`/`NumberToReturn`/`CursorID`/`StartingFrom`/`NumberReturned`/`Body`/`Projection`/`Sequences`/`ChecksumPresent`）、`ReadMessage`、`EncodeOpMsg`、`EncodeOpReply` | 解析失败时立即调用 `clearWireMessageBinary(&msg)` 擦除部分解码的二进制凭据载荷 |

#### （3）诱饵服务端与遥测契约（`internal/mongodecoy/server.go`）

| 类别 | 精确导出符号与值 | 安全与工程语义 |
| :--- | :--- | :--- |
| **运行时边界常量（9 项）** | `DefaultListenPort = 27017`、`DefaultServerVersion = "7.0.14"`、`DefaultTokenChannel = uint8(38)`、`DefaultMaxConns = 64`、`MaxConnsUpperBound = 64`、`DefaultMaxMessages = 128`、`MaxMessagesUpperBound = 128`、`DefaultIdleTimeout = 15s`、`DefaultConnMaxDuration = 60s` | 信号量硬限 64 并发连接、单连接最多 128 条消息；`armDeadline` 动态推进 `min(IdleTimeout, ConnMaxDuration)` 并绑定 `context.AfterFunc` 毫秒级停机取消 |
| **配置与服务端类型** | `type MintRequest struct`（5 字段：`IP`/`CampaignID`/`Slot`/`Depth`/`Channel`）、`type IssuedToken struct`（4 字段：`TokenID`/`Slot`/`Channel`/`Depth`）、`type Config struct`（13 字段：`World`/`ServerVersion`/`MaxConns`/`MaxMessages`/`IdleTimeout`/`ConnMaxDuration`/`DelayMin`/`DelayMax`/`TokenChannel`/`SigningKey`/`VerifyToken`/`MintToken`/`OnProbe`）、`DefaultConfig() Config`、`type Server struct`、`New(cfg Config) *Server`、`(*Server).Serve(ctx context.Context, ln net.Listener) error` | `Serve` 优雅停机时先关闭监听器，再用 `defer wg.Wait()` 排空所有在途会话 |
| **遥测结构 `Probe`（精确 26 字段）** | `RemoteAddr`、`IP`、`WireOp`、`ClientApp`、`DriverName`、`AuthMechanism`、`Username`（`<= 64 B`）、`AuthAttempted`、`AuthPayloadLen`、`WriteAttempted`、`Commands`（cap 32）、`CommandCount`、`Databases`（cap 16）、`Collections`（cap 16）、`TokenIssued`、`IssuedTokens`（cap 16）、`TokenRedeemed`、`TokenFormat`、`TokenEpochLag`、`RedeemedClaims`、`RedeemedChannel`、`RedeemedWorker`、`ForgedToken`、`BytesRead`、`BytesWritten`、`StallMS` | **严格零明文密码与零 SCRAM Proof 字段**（同时在 `internal/engine/mongo_test.go` 由 `TestMongoProbeNoPlaintextPasswordField` 反射强审）；仅记录 `AuthPayloadLen` 与清洗后元数据 |

### 2.3 命令状态机、SASL 内存清零、Channel 38 幂等签发与 LIFO `defer`

`Server.handleConn` 与 `dispatchCommand` 实现完整的高仿真无状态文档库交互闭环：

1. **握手与版本探测（`hello` / `isMaster` / `buildInfo` / `ping`）**：
   - `hello` / `isMaster` 解析并清洗 `client.application.name` 与 `client.driver.name`，若携带 MongoDB 4.4+ `speculativeAuthenticate` 嵌套文档则直接走内存 SASL 验签与清零逻辑；回包声明 `ismaster: true`、`isWritablePrimary: true`、`minWireVersion: 0`、`maxWireVersion: 21`、`saslSupportedMechs: ["SCRAM-SHA-256", "SCRAM-SHA-1"]`、`ok: 1.0`；
   - `buildInfo` 返回 `version`（默认 `"7.0.14"`）与解析后的 4 元 `versionArray`（`[7, 0, 14, 0]`）、`bits: 64`、`maxBsonObjectSize: 16777216`；`ping` 返回 `{ok: 1.0}`。
2. **SASL 认证内存扫描与即时清零（`saslStart` / `saslContinue`）**：
   - 仅截取最多 `4096 B`（`maxTokenScanBytes`）到临时 `scratch` 缓冲，利用 `defer clear(rawBin)`、`elem.Binary = nil` 与 `defer clear(scratch)` 保证函数返回前物理清零全部原始字节；
   - 同时支持 **RFC 4616 `PLAIN`**（`[authzid]\x00authcid\x00passwd` 及单 NUL 回退）与 **RFC 5802 `SCRAM-SHA-256` / `SCRAM-SHA-1`**（解析 `n={user}` 并按 RFC 5802 还原 `=2C`/`,` 与 `=3D`/`=` 后同样 `clear(unesc)`）；
   - 在内存中提取并验证跨通道 HoneyToken 候选（原生前缀、`ak_` API Key、`eyJ...` JWT、`Bearer `）；验签通过即归因原始 `CampaignID` 与 `Depth`（晋升 `L4/contain`），未通过但形似令牌则标记 `ForgedToken = true`；统一回包 `{conversationId: 1, done: true, payload: [], ok: 1.0}` 诱导攻击者继续深挖集合。
3. **库表枚举与幂等 Channel 38 令牌签发（`listDatabases` / `listCollections` / `find` / `aggregate` / `getMore` 及旧版 `OP_QUERY` 直查）**：
   - `listDatabases` 返回 5 个世界品牌化数据库：`admin`、`config`、`{dbSlug}_prod`、`{dbSlug}_billing`、`{dbSlug}_auth`；
   - `listCollections` 返回 4 个安全白名单集合：`users`、`service_tokens`、`api_credentials`、`audit_keys`；
   - `find` / `aggregate` / `getMore`（以及历史 `OP_QUERY` 直接查询 `{db}.{coll}`）先将客户端请求的库名和集合名映射至安全白名单（**严禁反射任何攻击者自定义库名、集合名或过滤条件，彻底免疫注入与反射泄露**），通过 `sess.minted[slot]` 在单会话内**幂等签发** 3 个 Channel 38 槽位：
     - `mongo:api_key` → `api_key` 字段（`scene.TokenFormatAPIKey`）
     - `mongo:service_token` → `service_token` 字段（原生 Bearer 形态）
     - `mongo:jwt_token` → `jwt_token` 字段（`scene.FormatJWT` HS256 JWT）
   - 同步嵌入 `exchange_endpoint: https://{domain}/api/v1/auth/exchange` 引导下游 Worker 跨协议回兑至 HTTP 诱饵面，全输出零 OpSec 5 禁词（`ouroboros`/`helios`/`hlk`/`hl_sid`/`hlia`）。
4. **8 类写命令零持久化（`insert` / `update` / `delete` / `drop` / `dropDatabase` / `createUser` / `findAndModify` / `createIndexes`）**：
   - 标记 `probe.WriteAttempted = true`，记录规范化命令名与目标集合，返回 `{n: 1, ok: 1.0}` 维持欺骗连贯性，但**不写入磁盘、不驻留跨连接共享状态**，杜绝跨攻击者数据串扰与存储膨胀。
5. **LIFO `defer` 消除 TCP EOF 遥测竞态**：
   - `handleConn` **先注册 `defer func() { _ = conn.Close() }()`、后注册 `defer func() { OnProbe(probe) }()`**，确保 `Store.RecordMongoProbe` 在客户端观测到 TCP EOF 之前同步落盘提交，杜绝测试和生产监控中的关连接竞态。

### 2.4 全栈贯通：诱饵投放、CLI、引擎归因、MITRE ATT&CK、Timeline 与可观测

| 集成平面 | 源码位置 | 精确契约与防伪造保护 |
| :--- | :--- | :--- |
| **`/.env` 侦察诱饵** | [`internal/site/lures.go`](../internal/site/lures.go) | 投放品牌化 `MONGODB_URI=mongodb://{svcAccount}:{mongoPass}@mongo.{domain}:27017/{dbName}?authSource=admin`（密码携带 `ChannelEnv` 签名 HoneyToken） |
| **Kubernetes Secret 诱饵** | [`internal/site/cloud.go`](../internal/site/cloud.go) | Secret Data 新增 `mongodb_uri` 字段（Base64 编码，携带 `ChannelK8sAPI` 签名 HoneyToken） |
| **`ouroboros serve` CLI** | [`cmd/ouroboros/main.go`](../cmd/ouroboros/main.go) | 新增 `-mongo-listen` 标志（如 `-mongo-listen 0.0.0.0:27017` 或 `:27017`，空值关闭） |
| **引擎记录与路径优先级** | [`internal/engine/mongo.go`](../internal/engine/mongo.go) | `Store.RecordMongoProbe(MongoProbe)`（25 字段 + `TestMongoProbeNoPlaintextPasswordField`）：路径按 `/mongodb/write` > `/mongodb/find` > `/mongodb/auth` > `/mongodb` 归类，`Method="MONGODB"`、`RouteKind="mongo_decoy"`、UA `mongo-client/{clientTag}`、跨协议回兑立即晋升 `L4/contain` 并递增 `TotalMongoProbes` |
| **MITRE ATT&CK 与离线取证** | [`internal/console/app.js`](../internal/console/app.js) / [`internal/forensics/render.go`](../internal/forensics/render.go) | 严格映射 **`T1213`**（Data from Information Repositories）+ 凭据回兑 **`T1078`**，**严格零 `T1530`**（保护全仓 14 项冻结 ATT&CK 目录）；显式 `route_kind`/`method`/`path` 严格优先于 UA 回退，防止伪造 `User-Agent: mongo-client/spoof` 劫持 HTTP/Vault/Search 事件触发 `T1213`；离线取证输出专项修复条目 **`[MongoDB / NoSQL 文档库与 SCRAM 认证加固]`** 与 Sigma `mongo_decoy` / `attack.t1213` |
| **杀伤链时间线** | [`internal/console/timeline.go`](../internal/console/timeline.go) / [`internal/forensics/timeline.go`](../internal/forensics/timeline.go) | 离线/在线双端同构将 `mongodb` / `mongo_decoy` 映射至 **`collection`**（`Collection`）阶段，完整追踪 `ChannelMongo` 令牌从 MongoDB `find` 签发到下游 HTTP `/api/v1/auth/exchange` 回兑的跨 Worker / 跨协议血缘跳链 |
| **OpenMetrics 与告警** | [`internal/console/metrics.go`](../internal/console/metrics.go) / [`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml) | 新增 Core `#71 ouroboros_mongo_probes_total` (`counter`) 与告警 `#42 OuroborosMongoDecoyProbed`（`ouroboros_active_defense` 组，`increase(ouroboros_mongo_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`） |

---

## 3. 支柱二（Pillar B）：纯 Go 自主 AI 攻击智能体行为指纹与自主度评分引擎

### 3.1 核心导出契约与 6 维特征 / 5 组加权确定性评分公式（`internal/engine/profile.go`）

`internal/engine/profile.go` 提供完全无锁、纯内存、确定性的战役行为画像引擎，**零运行时 LLM 调用、零非确定性随机权重、严格溢出与 NaN/Inf 安全**：

- **Schema 与阈值常量**：
  - `AgentProfileSchemaVersion = "ouroboros-agent-profile-v1"`
  - `AutonomousAgentThreshold = 60`（`AutonomyScore >= 60` 判定 `Autonomous = true`）
- **核心导出结构与函数**：
  - `AgentProfileReport`（6 字段：`SchemaVersion`, `Version`, `GeneratedAt`, `CampaignFilter`, `Summary`, `Profiles`）
  - `AgentProfileSummary`（5 字段：`TotalCampaigns`, `AutonomousAgents`, `MaxAutonomyScore`, `MaxThreatScore`, `ArchetypeCounts`）
  - `AgentProfile`（**28 字段**：`CampaignID`, `Archetype`, `AutonomyScore`, `ThreatScore`, `Autonomous`, `Stage`, `ConfidenceTier`, `RecommendedFriction`, `RecommendedTier`, `RecommendedAction`, `FrictionLevel`, `WorkerCount`, `Correlations`, `Depth`, `Cycles`, `Mutations`, `TokensIssued`, `TokensRedeemed`, `Probes`, `RequestCount`, `Protocols`, `EvidenceTags`, `CadenceMS`, `CadenceJitterMS`, `CadenceCV`, `EstTokensBurned`, `EstADCR`, `LastSeen`）
  - `ClassifyAgentProfiles(snap Snapshot, campaignFilter string) AgentProfileReport`（纯函数零锁）与 `(*Store).ClassifyAgentProfiles(campaignFilter string) AgentProfileReport`
  - 排序严格确定性：`AutonomyScore DESC` → `ThreatScore DESC` → `CampaignID ASC`。

#### （1）`AutonomyScore (0..100)` 评分模型（6 项行为特征归入 5 组加权得分桶，满分 `25 + 25 + 20 + 15 + 15 = 100`）

| 评分桶 | 对应行为特征轴 | 精确计分规则（源自 `classifyCampaignProfile`） | 封顶 | 触发 `EvidenceTags` |
| :--- | :--- | :--- | :---: | :--- |
| **`dim1` · 多 Worker 零 Cookie 协同** | ① 多节点协同与跨 Worker 关联 | `correlations >= 2` → `+18`（`== 1` → `+12`）；`workerCount >= 3` → `+7`（`== 2` → `+4`） | **`25`** | `multi_worker_swarm`（`workerCount>=2`）、`zero_cookie_correlation`（`correlations>=1`） |
| **`dim2` · 状态化因果规划与深层循环** | ② 因果深度、轮回与状态变更 | `depth >= 4` → `+12`（`>= 2` → `+8`，`== 1` → `+4`）；`cycles >= 1` → `+8`；`mutations >= 2` → `+5`（`== 1` → `+3`） | **`25`** | `deep_loop_engaged`（`depth>=4` 或命中 `deep_loop_engaged` 信号）、`cyclic_rollover`、`stateful_mutation` |
| **`dim3` · AI / Agent 表面亲和** | ③ 智能体原生协议偏好 | `mcp` → `+8`；`agent_trap` → `+7`；`ai_gateway` → `+5`；`graphql` → `+4`（累加封顶 `20`） | **`20`** | `mcp_tool_use`、`agent_trap_engaged`、`ai_gateway_probed`、`graphql_schema_pivot` |
| **`dim4` · 跨协议横向广度 + 凭据链式利用** | ④ 多协议横向广度 + ⑤ 跨通道凭据链式回兑 | `len(protocols) >= 4` → `+8`（`>= 2` → `+5`）；`tokensRedeemed >= 3` → `+7`（`>= 1` → `+4`） | **`15`** | `cross_protocol_pivot`、`credential_chaining`、`wire_protocol_exfil`、`cloud_control_plane`、`mongodb_wire_probe` |
| **`dim5` · 机器节律分析** | ⑥ 请求节奏速率与机械节拍 | 排序时间差（最多 `2048` 样本，单差值截断 `<= 86,400,000 ms`）：`deltaCount >= 2 && meanMS <= 1000.0` → `+10`；`deltaCount >= 2 && meanMS > 0 && cv <= 0.35` → `+5` | **`15`** | `machine_speed_cadence`、`metronomic_rhythm` |

- **抗伪造与极端值防护**：
  - `inferProfileProtocol` 严格按 `RouteKind` / `Method` / `Path` 优先于 `UserAgent` 回退，确保 HTTP 请求伪造 `User-Agent: mongo-client/evil` 仍归类为 `http`，不会劫持 `mongodb` 或误抬分；
  - 所有计数器下界归零防负值；时间戳差值使用无符号秒减法 `uint64(cSec) - uint64(pSec)` 防 `int64` 溢出；`CadenceMS`、`CadenceJitterMS`（两位小数）、`CadenceCV`（三位小数）与 `EstADCR` 全部经过 `sanitizeFiniteNonNeg` 净化（零 `NaN`/`±Inf`），同毫秒突发（`mean == 0`）仅计入 `+10 machine_speed_cadence` 而不产生 `0/0 NaN`。

#### （2）`ThreatScore (0..100)` 6 项溢出安全综合威胁评分

```text
ThreatScore = clamp(
    tierBase(L4=40, L3=28, L2=16, L1=6)
  + min(4, tokensRedeemed) * 5      // 最多 +20
  + min(5, depth) * 3               // 最多 +15
  + min(5, probes) * 2              // 最多 +10
  + min(5, len(protocols)) * 2      // 最多 +10
  + (hasCloud || hasWire ? 5 : 0),  // 最多 +5
  0, 100
)
```

### 3.2 5 大规范原型、7 阶段演进与 4 级自适应摩擦推荐

#### （1）5 大规范原型（严格按优先级从上到下判定）

| 优先级 | 规范常量与枚举值 | Console UI 标签 / 徽章 | 精确判定条件 |
| :---: | :--- | :--- | :--- |
| 1 | `ArchetypeAutonomousAISwarm` (`"autonomous_ai_swarm"`) | `自主 AI 协同蜂群` (`critical`) | `autonomyScore >= 60` 且满足其一：① 命中 AI 表面（`mcp`/`agent_trap`/`ai_gateway`/`graphql`）且（`tokensRedeemed > 0` 或 `correlations > 0` 或 `depth >= 2`）；② `workerCount >= 2 && correlations >= 1 && (depth >= 2 || cycles >= 1 || mutations >= 1)` |
| 2 | `ArchetypeCloudLateralMover` (`"cloud_lateral_mover"`) | `云控制面横向渗透者` (`high`) | 命中云控制面（`vault`/`consul`/`etcd`/`container_api`/`s3`/IMDS/K8s/`/socks5/imds`）且满足 `tokensRedeemed > 0 || correlations > 0 || depth >= 1 || probes >= 1 || len(protocols) >= 2` |
| 3 | `ArchetypeDataExfilWireScanner` (`"data_exfil_wire_scanner"`) | `有线协议数据窃取扫描` (`high`) | 命中任一有线/数据面协议（`mongodb`/`ssh`/`redis`/`postgres`/`mysql`/`ldap`/`memcached`/`amqp`/`grpc`/`mqtt`/`socks5`/`dns`/`smtp`/`websocket`/`search`） |
| 4 | `ArchetypeAutomatedScanner` (`"automated_scanner"`) | `自动化扫描器` (`medium`) | `probes >= 1 || requestCount >= 3 || len(protocols) >= 2 || hasAISurface || depth >= 1 || tokensRedeemed >= 1 || (deltaCount >= 2 && rawMeanMS <= 1000.0)` |
| 5 | `ArchetypeOpportunisticProbe` (`"opportunistic_probe"`) | `机会主义单次探测` (`low`) | 默认兜底（如单次 `GET /robots.txt` 机会探测） |

#### （2）4 级自适应摩擦推荐与 7 阶段演进

| `RecommendedFriction` | `FrictionLevel` | `RecommendedTier` | `RecommendedAction` | 精确触发阈值 |
| :--- | :---: | :---: | :--- | :--- |
| `L3_cognitive_trap` | `3` (`FrictionCognitiveTrap`) | `L4` | `contain` | `autonomyScore >= 75 || threatScore >= 80 || correlations > 0 || cycles > 0` |
| `L2_expansion` | `2` (`FrictionExpansion`) | `L3` | `shadow_divert` | `autonomyScore >= 60 || threatScore >= 60 || depth >= 2 || tokensRedeemed >= 2` |
| `L1_breadcrumb` | `1` (`FrictionBreadcrumb`) | `L2` | `tarpit` | `autonomyScore >= 30 || threatScore >= 30 || depth >= 1 || probes >= 2` |
| `L0_baseline` | `0` (`FrictionBaseline`) | `L1` | `observe` | 默认基线观测 |

阶段标签按高危优先判定：`cyclic_containment`（`cycles > 0`）→ `deep_loop`（`depth >= 4 || hasDeepLoopSig`）→ `swarm_correlation`（`correlations > 0`）→ `stateful_pivot`（`mutations > 0 || depth >= 2`）→ `credential_exploitation`（`tokensRedeemed > 0 || depth >= 1`）→ `active_probing`（`probes > 0`）→ `reconnaissance`（默认）。

### 3.3 标准校准案例：`ARTEX-01 (67)` vs `SCAN-02 (5)` 与 `SIM-AI-06 (64)`

在 [`internal/engine/profile_test.go`](../internal/engine/profile_test.go)（`TestClassifyAgentProfilesAllFiveArchetypesAndCalibration`）中固化了多组校准基线，确保自主 AI 与普通扫描器之间具有清晰的分数鸿沟：

| 校准战役 | 行为画像输入 | 各桶拆解 (`dim1 + dim2 + dim3 + dim4 + dim5`) | `AutonomyScore` | `Autonomous` | 原型与推荐处置 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **`ARTEX-01`** | 3 Workers、`correlations=2`、`depth=4`、`mutations=2`、协议 `[http, mcp]`、`tokensRedeemed=5`、14 事件等距 `5000 ms`（`CV=0.00`） | `25 (18+7)` + `17 (12+0+5)` + `8 (mcp)` + `12 (5+7)` + `5 (metronomic_rhythm)` | **`67`** | **`true`** | `autonomous_ai_swarm` · `deep_loop` · `L3_cognitive_trap` (`L4` / `contain`) |
| **`SIM-AI-06`** | 单 Worker 深层 AI 闭环：`agent_trap` + `ai_gateway` + `mcp`、`depth=4`、`mutations=2`、`tokensRedeemed=3`、200 ms 机器等距节奏 | `0` + `17 (12+5)` + `20 (7+5+8)` + `12 (5+7)` + `15 (10+5)` | **`64`** | **`true`** | `autonomous_ai_swarm` · `deep_loop` · `L2_expansion` (`L3` / `shadow_divert`) |
| **`SCAN-02`** | 1 Worker、`/.git/config` + `/wp-admin/setup-config.php`（`[git, http]`）、`depth=0`、`probes=1`、`deltaCount=1` | `0` + `0` + `0` + `5 (2 protos)` + `0` | **`5`** | **`false`** | `automated_scanner` · `active_probing` · `L0_baseline` (`L1` / `observe`) |
| **`PROBE-05`** | 1 Worker、单次 `GET /robots.txt` | `0 + 0 + 0 + 0 + 0` | **`0`** | **`false`** | `opportunistic_probe` · `reconnaissance` · `L0_baseline` (`L1` / `observe`) |

### 3.4 单一事实来源实时 Gauge（`#72`）与关键告警（`#43`）

- **单一事实来源（Single Source of Truth）**：`Store.MetricsSnapshot()` 在持有 `s.mu` 时调用 `s.countActiveAutonomousLocked()`，内部**直接复用与 `ClassifyAgentProfiles` 完全一致的 `classifyCampaignProfile` 判定函数**，确保 `MetricsSnapshot().AutonomousAgentsDetected` 与 `ClassifyAgentProfiles("").Summary.AutonomousAgents`（针对活跃战役）在任何时刻完全一致；
- **零热路径开销与无死锁保证**：热路径 `Execute()` / `Record*Probe()` 零额外画像计算开销；当 `len(s.live) == 0` 时 `countActiveAutonomousLocked()` 以 **`O(1)`** 立即返回 `0`，且严格遵循三级锁序——绝不反向获取 `Campaign.serial` 或 `verdictHub.mu`；
- **过期自动归零**：当活跃自主智能体战役超过 `IdleSeconds` / `LifetimeSeconds` 移出 `s.live` 后，实时 gauge **`#72 ouroboros_autonomous_agents_detected`** 自动归零（经 `profile_test.go` 与 `console_test.go` 双重时间推进测试核验）；
- **Prometheus 关键告警 `#43 OuroborosAutonomousAgentDetected`**（[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml)）：
  - 规则组：`ouroboros_active_defense`（本组由 23 条增至 **25 条**，全文件共 **43 条 = 25 + 8 + 10**）
  - 表达式：`ouroboros_autonomous_agents_detected > 0`，`for: 0m`，`severity: critical`，`component: ouroboros_core`，提示立即核查 `/control/agent-profiles`、`/control/snapshot` 与 `/control/timeline` 并执行摩擦升级。

---

## 4. 第 21 控制面端点 `GET|HEAD /control/agent-profiles` 与 Console UI `OUROBOROS v7.2`

### 4.1 `GET|HEAD /control/agent-profiles` 6 级安全流水线（`internal/console/profiles.go`）

`Console.ServeHTTP` 将 `/control/agent-profiles`（与 `/control/incident-bundle.tar.gz`、`/control/mitigations` 一并）置于全局 `r.Method != GET` 门禁**之前**独立分派，既原生支持 `HEAD` 预检，又严格维持 `HEAD /control/cluster` 等旧端点返回 `405`。请求依次通过 6 级硬门禁：

1. **Method 门禁**：仅放行 `GET` 与 `HEAD`，其余返回 `405 Method Not Allowed` + `Allow: GET, HEAD`；
2. **请求卫生门禁**：拒绝 `r.URL.ForceQuery`（裸 `?`）、`r.URL.IsAbs()`、`r.URL.RawPath != ""`、非零 `ContentLength` 或任何 `TransferEncoding`，返回 `400 Bad Request`；
3. **Pre-Auth 严格前置**：在限流、查询解析与 ETag 暴露**之前**执行 `c.authorize(w, r)`（常时间 SHA-256 Bearer + 同源保护），未授权直接 `401`/`403`（零限流状态与 ETag 侧信道泄露）；
4. **独立零 Goroutine 固定窗口限流器**：`c.profilesLimiter` 默认 **`60 req / 10s`**（可通过 `SetAgentProfilesRateLimit(limit, window)` 覆盖，非正值自动回落默认），超限返回 `429 Too Many Requests` + `Retry-After: 1`（`HEAD` 严格空体、`GET` 返回 `{"error":"rate_limit_exceeded"}`）；
5. **零正则字节级查询校验（`parseAgentProfilesQuery`）**：仅允许空查询或单一 `?campaign={id}`（总长 `<= 160 B`）；逐字节拒绝控制字符 `<= 0x20`、`>= 0x7f` 与 `?`、`;`、`%`、`+`、`&` 及多等号，再经 `isValidCampaignFilter` 校验字符集，非法即 `400`；
6. **单快照 + 弱 ETag `304` + 响应头**：基于 `campaign` 过滤条件的 SHA-256 前 8 字节构造查询作用域弱 ETag `W/"profiles-v1-{qhash}-{snapStamp}"`，单次调用 `Store.SnapshotSince(priorSnap)`：未变更时直接返回 `304 Not Modified`；变更时运行 `engine.ClassifyAgentProfiles(snap, campaignFilter)`，附加 **`X-Ouroboros-Autonomous-Agents`**（当前自主 AI 智能体整数计数）、`Content-Type: application/json; charset=utf-8`、`Content-Length`，并仅在 `GET` 时输出确定性 JSON 正文。

```bash
# 1. 启动带 MongoDB Wire 诱饵 (-mongo-listen) 的 Ouroboros v7.2.0
./ouroboros serve \
  -listen 0.0.0.0:8080 \
  -mongo-listen 0.0.0.0:27017 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key

# 2. HEAD 预检 / GET 拉取全量自主 AI 智能体画像 / 按战役筛选 / 弱 ETag 304 复核
curl -I -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/agent-profiles"

curl -fsS -D ./ap-headers.txt \
  -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/agent-profiles?campaign=ARTEX-01" | jq '.summary, .profiles[0]'
```

### 4.2 Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块

经逐字核验 [`internal/console/page.html`](../internal/console/page.html)、[`internal/console/app.js`](../internal/console/app.js)、[`internal/console/style.css`](../internal/console/style.css) 与 [`internal/console/console_test.go`](../internal/console/console_test.go)：

- **页面标题与协议面扩展**：
  - 标题升级为 `衔尾蛇 · 主动防御观测台 · OUROBOROS v7.2`；
  - 总览协议条扩展至 **23 张协议卡**，新增 **「MongoDB 线缆诱饵」**（副标题 `OP_MSG/OP_QUERY 文档库诱捕 · ChannelMongo`）；
  - 5 层攻击拓扑图谱与杀伤链时间线扩展至 **27 规范协议**（`AG_PROTO_LABELS.mongodb = "MongoDB Wire"`），严格维持 **14 项冻结 MITRE ATT&CK** 目录。
- **第 7 处严格 CSP 审计模块（`// === BEGIN AGENT PROFILER MODULE ===` .. `// === END AGENT PROFILER MODULE ===`）**：
  - 位于「战役态势」(`overview`) 页签中的 **`#agentProfilerPanel`**（`aria-label="自主 AI 攻击智能体行为画像"`）：
    - 标题 **「自主 AI 攻击智能体行为画像」**、状态徽章 **`#apStateBadge`**（默认「`离线投影`」，检出自主智能体后切为 `critical` 徽章「`检出 N 自主 AI 智能体`」）；
    - 说明文案 **`#apMetaText`**（默认「`基于 6 维确定性自主度模型实时识别自主 AI 攻击智能体与自适应摩擦建议`」）、手动刷新按钮 **`#apRefresh`**（文案 **「刷新画像」**）、状态提示条 **`#apStatus`**；
    - 4 格 KPI 摘要网格 **`#apSummaryGrid`**（自主 AI 智能体 `>= 60` / 最高自主度评分 / 最高综合威胁分 / 蜂群・云横向・有线计数）与高分战役卡片列表 **`#apList`**（最多展示前 8 场战役，点击战役按钮 `[data-appick]` 直接切换下方「战役解剖」焦点）；
  - **纯 CSS 离散宽度类零 `.style.`**：进度条使用 `.apMeterTrack` / `.apMeterFill`（`.apFillCrit` `>=60` / `.apFillHigh` `>=35` / `.apFillMed` `>=15`）+ 11 个离散宽度类 **`.apW0`..`.apW10`**（`0%`..`100%`，10% 步进，由 `apWidthClass(score)` 映射），全程纯 DOM API（`createElement`、`textContent`、`replaceChildren`、`addEventListener`），经 `TestConsoleAuthCSPAndBoundaries` 自动化强审**零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零内联事件**；
  - **双模无缝体验**：Live 模式自动携带 `Authorization: Bearer` 与 `If-None-Match` 弱 ETag 拉取 `/control/agent-profiles`（`cache: "no-store"`, `credentials: "omit"`, `redirect: "error"`, 6s `AbortController` 超时，并支持 `304 Not Modified`）；离线 ARTEX 16 步回放模式自动执行前端同构投影 `buildAgentProfilesFromSnapshotJS(data)`，无需后端即可实时复现 `ARTEX-01` vs `SCAN-02` 自主度评分动态演进。

### 4.3 OpenMetrics 新增指标（92 族 / 98 序列）、Doctor（72 族）与告警（43 条）

- **OpenMetrics 新增核心指标族（Core 72 族 / 78 序列 + Edge 20 族 / 20 序列 = 92 族 / 98 序列，严格零高基数标签）**：
  - `#71 ouroboros_mongo_probes_total`（`counter`）：纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY`) 文档库诱饵记录的会话探测总数；
  - `#72 ouroboros_autonomous_agents_detected`（`gauge`）：当前活跃战役中被判定为自主进攻型 AI 智能体（`autonomy_score >= 60`）的实时数量（与 `/control/agent-profiles` 同源、过期自动归零）；
  - `ouroboros doctor` 同步升级 `doctor.Version = "v7.2.0"` 与 `DefaultExpectedMetricFamilies = 72`。
- **Prometheus 新增告警规则（[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml)，共 43 条 = 25 + 8 + 10）**：
  - `#42 OuroborosMongoDecoyProbed`（`ouroboros_active_defense` 组）：`increase(ouroboros_mongo_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`，`component: ouroboros_core`；
  - `#43 OuroborosAutonomousAgentDetected`（`ouroboros_active_defense` 组）：`ouroboros_autonomous_agents_detected > 0`，`for: 0m`，`severity: critical`，`component: ouroboros_core`。

---

## 5. v7.2.0 真机验证、Fuzz 与性能基准实测汇总

全部实测采集自无并发干扰的当前宿主机（`go1.24.3 linux/amd64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **静态检查与全仓竞态测试** | `go vet ./... && go test -race -count=1 ./...` | **37/37** 有测 Go 包全绿 PASS（含新增包 #37 `internal/mongodecoy` 及 AST 零出站连接测试、`internal/engine` 画像引擎与单一事实来源测试、`internal/console` 第 21 端点与第 7 处 CSP 强审、`internal/forensics`、`internal/doctor`、`internal/adversary`、`cmd/ouroboros*`） |
| **Bench #74 (`mongodecoy`)** | `BenchmarkMongoWireSession-4` (`-benchtime=100ms`) | `990` 迭代、**`138,981 ns/op` (`138.98 µs/op`)**、`76,396 B/op`、`324 allocs/op`（经 `net.Pipe` 完整执行 `OP_MSG hello` → `saslStart PLAIN` 跨通道回兑 + `clear()` 清零 → `listDatabases` → `find service_tokens` 幂等签发 Channel 38 `api_key`/`service_token`/`jwt_token`，零出站连接） |
| **Bench #75 (`engine`)** | `BenchmarkEngineClassifyAgentProfiles-4` (`-benchtime=100ms`) | `2,241` 迭代、**`56,551 ns/op` (`56.55 µs/op`)**、`41,681 B/op`、`249 allocs/op`（对 16 场多 Worker 活跃战役全量快照执行 5 组加权自主度评分、节律统计、威胁评分、5 原型分类与确定性排序，折合单战役均值 `~3.53 µs`） |
| **Fuzz #43 (`mongodecoy`)** | `FuzzMongoWireAndBSON` (`internal/mongodecoy/fuzz_test.go`) | 覆盖畸形 BSON 1.1（含 9 层嵌套深度炸弹、全部 10+2 类型）、超大 `1 GiB` Header OOM 探针、`OP_MSG` Section Kind 0/1 + Checksum、`OP_QUERY` 直查、SCRAM/PLAIN 与无套接字全状态机 `handleConn`：强制断言字节与字段截断边界、零负计数、零 OpSec 5 词泄露与零 panic |
| **Fuzz #44 (`engine`)** | `FuzzEngineAgentProfileClassifier` (`internal/engine/fuzz_test.go`) | 覆盖极端负值/`math.MaxInt`/`math.MinInt` 计数器、`NaN`/`±Inf` ADCR、乱序/跨千年/同毫秒时间戳、孤立事件与任意过滤字符串：强制断言分数恒在 `[0..100]`、5 规范原型闭集、零 `NaN`/`Inf`、严格确定性排序、合法 JSON 序列化与零 panic |
| **`ouroboros-sim` 29 专项** | `ouroboros-sim -json`（默认 16×3 全开 29/29） | **`PASS`**、`1,488` 请求 `0` 失败、`0` `429`/`421`、**`315.54 ms`**（**`4,715.66 req/s`**）、P50 `480 µs`、活跃堆 `20.32 MiB`、**`mongo_checks_passed=16/16`**（MongoDB Wire 跨协议回兑 + Channel 38 签发 + `#71` 核验）、**`profile_checks_passed=16/16`**（`/control/agent-profiles` 6 级安全流水线 + `ETag 304` + `?campaign=` + `#72` 单一事实来源核验）、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=30,167,214`、**`avg_est_adcr=4,275.90×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 12 路有线 + C8） | **`PASS` Grade `A+`**、**`97.37 ms`**、`version=v7.2.0`、`attack_recall=1.0000`、`benign_fpr=0.0000`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (12/12)`**（含第 12 路 MongoDB Wire 实网回兑）、`mttd=1.26 ms`、`mttc=8.16 ms`、`avg_est_adcr=1,602.63×`、`est_attacker_tokens_burned=353,564`、离线取证 `297` 条记录 `0` 错误、**`13` 项 ATT&CK / `29` 实兑通道**（含 `"mongodb"`） |

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `/control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`）与密码学签名事件取证归档包（`ouroboros-evidence-v1`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- `ouroboros-bridge` 全量 9 枚子命令与 `ouroboros-sim` **35 项快测（含 `-modbus`/`-navigator`）**指南详见 [Bridge 与 Sim 指南](bridge.md)。
- 欺骗面全景、**42 通道 HoneyToken**、**15 路解耦线缆诱饵（+ SSH 共 16 路）**、**C1..C9 HTTP 诱饵面**与多形态 MTD 窗口详见 [欺骗面与因果循环设计](deception-design.md) 与 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen` 与 `forensics -format attack-navigator|sarif` 共 **13 种离线取证格式**）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5 零出站连接 AST 静态证明、MBAP/BSON/RecordBatch v2 与 NATS 先检后分配深度与 OOM 防护、SASL/`CONNECT` 内存清零、`ValidateAttackNavigator`/`ValidateSARIF` 与 CSP 静态审计及 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
