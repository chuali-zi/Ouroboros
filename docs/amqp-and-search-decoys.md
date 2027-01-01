# Ouroboros v6.1.0 AMQP 0-9-1 消息队列诱饵、合成搜索集群诱饵与全栈观测升级手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v6.1.0** 三大核心架构演进支柱的权威工程参考手册。文中全部常量、结构体字段、状态机转换、安全边界、路由规范、ATT&CK 映射、OpenMetrics 指标、Prometheus 告警规则与真机实测数据均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **31/31 有测试覆盖 Go 包**、**5 枚零依赖 CLI (`v6.1.0`)**、**32 HoneyToken 通道**、**62 Core (68 序列) + 20 Edge (20 序列) = 82 OpenMetrics 族 / 88 序列**、**34 条 Prometheus 告警**、**14 项 MITRE ATT&CK**、**32 个原生 Go `func Fuzz*`（跨 21 包）**、**22 包 / 63 项微基准**、**`ouroboros-sim` 20 项专项**与 **`adversary` 8 有线诱饵演练场**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **支柱一：纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 第 31 包）**：零 `internal/engine`、零 `regexp`、零 `os/exec` 的独立有线协议包，完整实现 8 字节协议头与 `Connection`/`Channel`/`Exchange`/`Queue`/`Basic`/`Confirm`/Heartbeat 状态机、SASL `PLAIN` 与 `AMQPLAIN` 双端凭据验签、64 KiB 帧上限 + `0xCE` 帧尾 + 嵌套深度 `<= 4` / 单表 `<= 64` 项有界防爆解析、LIFO `defer` 竞态不变量、零队列内存驻留与跨帧令牌扫描、零输入反射与自定义 Profile 零 OpSec 5 禁词泄露，签发 **Channel 31 (`ChannelAMQP` / `"amqp"`)** 合成队列消息并通过 `-amqp-listen` 接入核心引擎（Bench #62 `BenchmarkAMQPHandshakeAndGet` **`89.26 µs/op`**、Fuzz #31 `FuzzAMQPReadFrame`）；
2. **支柱二：合成 Elasticsearch / OpenSearch 搜索集群诱饵（`internal/site/search_decoy.go`, `C7`）**：挂载于 `C6`（云密钥面）之后、`D`（自定义诱饵）之前，零路由冲突提供 5 类规范 REST 端点（`/_cluster/health`、`/_cat/indices`、`/_cat/nodes`、`/_mapping`、`/_search` 与 `/{safe-index}/_search`），内置 `validSearchIndex` 严格索引名校验与 12 个保留顶级段防 `/s3/_search` 误判护栏，签发 **Channel 32 (`ChannelSearch` / `"search"`)** HoneyToken 与 `ak_` API Key，在 `internal/site` 与 `internal/edge` 双端补齐 **`Authorization: ApiKey`**（直传 / `ak_` / `Base64(id:api_key)`）全形态令牌提取，并在 `/.env` 与 K8s Secret 同步投放 `AMQP_URL` 与 `ELASTICSEARCH_URL` 诱饵（Bench #63 `BenchmarkSiteSearchDecoy` **`36.49 µs/op`**、Fuzz #32 `FuzzSearchDecoyRequest`）；
3. **支柱三：全栈可观测性、取证归因与对抗演练闭环升级**：离线取证、实时图谱与 SOC 导出新增第 **14 项 MITRE ATT&CK `T1530`**（*Data from Cloud Storage*，严格仅匹配 `search_*` / `isSearchPath`，零破坏 `labyrinth_s3_*`），AMQP 归因 `T1213` 并支持凭据回兑 `T1078`；Core OpenMetrics 扩至 **62 族 / 68 序列**（末尾追加 `#61 ouroboros_amqp_probes_total` 与 `#62 ouroboros_search_probes_total`），全栈达 **82 族 / 88 序列**；Prometheus 告警扩至 **34 条**；`ouroboros doctor` 升至 `v6.1.0` / `DefaultExpectedMetricFamilies = 62`；Console UI 升至 **`OUROBOROS v6.1`**（18 张协议态势卡 + Attack Graph 21 协议 / 14 ATT&CK）；`ouroboros-sim` 扩至 **20 项专项**，`adversary` Gauntlet 扩至 **8 路有线诱饵**（`8/8` 跨协议归因）并验证 `T1530` 与 `amqp`/`search` 通道。

---

## 1. v6.1.0 三大支柱架构总览与跨协议杀伤链时序

在云原生与微服务渗透中，攻击者或自主进攻型 AI Agent 窃取 `/.env` 或 K8s Secret 后，除常规数据库与缓存外，高频横向目标正是 **RabbitMQ / AMQP 0-9-1 消息队列**（截获结算/同步异步任务与凭据）和 **Elasticsearch / OpenSearch 日志检索集群**（批量翻找审计日志与 API Key）。v6.1.0 将这两大高价值基础设施全面纳入 Ouroboros 的确定性欺骗、跨通道关联与全栈观测闭环：

```mermaid
flowchart LR
    subgraph LureSeed["诱饵投放面 (internal/site)"]
        ENV["GET /.env (AMQP_URL + ELASTICSEARCH_URL, ChannelEnv=1)"]
        K8S["GET /api/v1/namespaces/{ns}/secrets (amqp_url + elasticsearch_url, ChannelK8sAPI=15)"]
    end

    subgraph PillarA["支柱一: AMQP 0-9-1 有线协议诱饵 (internal/amqpdecoy, 包 #31)"]
        AMQP["ouroboros serve -amqp-listen (TCP 5672)"]
        FSM["8B协议头 + Start/Start-Ok(PLAIN/AMQPLAIN) + Tune/Open + Channel/Queue + Basic.Get/Consume/Publish"]
        GUARD["64 KiB 帧上限 + 0xCE 帧尾 + 深度<=4/64项 + LIFO defer + 零队列驻留"]
        AMQP --> FSM --> GUARD
    end

    subgraph PillarB["支柱二: 合成 Search 集群诱饵 C7 (internal/site + internal/edge)"]
        APIKEY["双端 Authorization: ApiKey 提取 (直传 / ak_ / Base64 id:api_key)"]
        EDGE["ouroboros-edge v6.1.0 (旁路验签分流 + 20族指标)"]
        C7["site C7 handleSearchDecoy (5类端点 + validSearchIndex + 12保留段隔离)"]
        APIKEY --> EDGE --> C7
    end

    subgraph PillarC["支柱三: 全栈引擎、取证与观测闭环 (v6.1.0)"]
        ENG["engine.Store (RecordAMQPProbe + MarkSearchProbe + 32通道 + OCSF v6.1.0)"]
        MET["Core OpenMetrics 62族/68序列 (#61 amqp, #62 search) + 34条告警"]
        UI["Console UI OUROBOROS v6.1 (18协议卡 + Attack Graph 21协议/14 ATT&CK)"]
        FOR["forensics & SOC Export (14项 ATT&CK: #14 T1530 + AMQP T1213 + T1078)"]
        DOC["doctor v6.1.0 (期望62族) + sim 20项 + adversary 8有线诱饵"]
        ENG --> MET
        ENG --> UI
        ENG --> FOR
        MET --> DOC
    end

    ENV --> AMQP
    K8S --> AMQP
    ENV --> APIKEY
    K8S --> APIKEY
    GUARD -->|"Channel 31 (amqp) + VerifyToken + OnProbe"| ENG
    C7 -->|"Channel 32 (search) + ak_ API Key + MarkSearchProbe"| ENG
```

### 1.1 端到端跨协议横向移动、ApiKey 回兑与 `T1213`/`T1530` 归因时序

```mermaid
sequenceDiagram
    participant W1 as "Worker A (侦察与有线拉取)"
    participant W2 as "Worker B (独立 HTTP 兑现)"
    participant Edge as "ouroboros-edge v6.1.0"
    participant Site as "ouroboros Site C7 (Search)"
    participant AMQP as "internal/amqpdecoy (-amqp-listen)"
    participant Core as "engine.Store / Console v6.1 / Forensics"

    W1->>Site: "GET /.env 或 K8s Secrets"
    Site-->>W1: "下发 AMQP_URL (ChannelEnv) 与 ELASTICSEARCH_URL"
    W1->>AMQP: "AMQP 0-9-1 协议头 + Start-Ok (SASL PLAIN 携 ChannelEnv 令牌)"
    AMQP->>Core: "VerifyToken -> 绑定原战役并标记跨通道验签"
    AMQP-->>W1: "Connection.Tune -> Open-Ok -> Channel.Open-Ok"
    W1->>AMQP: "Queue.Declare + Basic.Get ({slug}.credential.sync)"
    AMQP->>Core: "MintToken(ChannelAMQP=31) 幂等签发"
    AMQP-->>W1: "Basic.Get-Ok + Header(2) + Body(3) (合成 JSON 含 Channel 31 令牌)"
    W1->>AMQP: "Basic.Publish (扫描 Header/Body 令牌后零存储丢弃) + Connection.Close"
    AMQP->>Core: "LIFO defer: 先 OnProbe(RecordAMQPProbe) 再 conn.Close() -> T1213"
    W1->>Edge: "GET /_cluster/health & /_cat/indices?format=json & POST /{index}/_search"
    Edge->>Site: "转发至 C7 handleSearchDecoy (X-Elastic-Product: Elasticsearch)"
    Site->>Core: "MarkSearchProbe + MintLureToken(ChannelSearch=32)"
    Site-->>W1: "hits.hits 合成日志 (含 api_key=ak_... 与 auth_token)"
    W2->>Edge: "POST /api/v1/auth/exchange (Authorization: ApiKey Base64(id:api_key))"
    Edge->>Core: "提取 ApiKey -> 旁路验签命中 Channel 32 -> 静默分流"
    Edge->>Site: "Site extractToken 提取 ApiKey -> 跨 Worker L4 关联"
    Site->>Core: "multi_worker_correlation -> L4 contain + 指标 #61/#62 递增"
    Core-->>Core: "Console UI v6.1 (18卡 / 21协议 / 14 ATT&CK) + Forensics 检出 T1213/T1530/T1078"
```

---

## 2. 支柱一：纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 第 31 包）

`internal/amqpdecoy` 是 Ouroboros v6.1.0 新增的第 **31** 个 Go 包，位于 Import DAG 的有线协议诱饵层：**仅依赖 Go 1.22 标准库与 `internal/scene`**，严格保持**零 `internal/engine` 导入、零 `regexp`、零第三方依赖、零 `os/exec`**（含注释零出现）。与 `internal/ldapdecoy` 一致，包内本地声明 `DefaultTokenChannel uint8 = 31`，保证并行构建时与 `internal/scene` 通道注册表零耦合。

### 2.1 核心常量、配置契约与 7 个哨兵错误

源码位于 [`internal/amqpdecoy/frame.go`](../internal/amqpdecoy/frame.go) 与 [`internal/amqpdecoy/server.go`](../internal/amqpdecoy/server.go)：

| 常量 / 哨兵错误 | 精确值 / 语义 | 安全防护与工程作用 |
| :--- | :--- | :--- |
| `ProtocolHeader` | `[8]byte{'A','M','Q','P',0x00,0x00,0x09,0x01}` | 标准 AMQP 0-9-1 8 字节握手头；不匹配时记录 `ProtocolHeaderMismatch`、回写标准头并立即断连 |
| `FrameEndByte` | `0xCE` | AMQP 0-9-1 强制帧尾字节，任何非 `0xCE` 结尾立即返回 `ErrInvalidFrameEnd` 并回复 `Connection.Close(501)` |
| `MaxFramePayloadBytes` | `64 << 10`（`64 KiB`） | 单个 AMQP 帧载荷硬上限；**在分配切片前强检**，超限立即返回 `ErrFrameTooLarge` 免疫内存炸弹 |
| `MaxFieldTableDepth` | `4` | `field-table` (`'F'`) 与 `field-array` (`'A'`) 最大递归深度（顶层为深度 1，深度 `> 4` 返 `ErrFieldTableDepth`） |
| `MaxFieldTableEntries` | `64` | 单张 `field-table` 最大键值对数量，超限返 `ErrFieldTableEntries` |
| `MaxFieldArrayItems` | `64` | 单个 `field-array` 最大元素数，超限返 `ErrFieldTableEntries` |
| `maxTotalFieldValues` | `512` | 单次 `ParseFieldTable` 全局值预算上限，防止多层嵌套组合放大攻击 |
| `maxPublishBodyBytes` | `1 << 20`（`1 MiB`） | `Basic.Publish` Content Header 声明的 `BodySize` 绝对上限（逐帧流式扫描，**永不全量缓冲**） |
| `publishScanOverlapSize` | `256`（字节） | 跨连续 `FrameBody` 帧的滚动重叠窗口，确保横跨分片边界的 HoneyToken 仍可被精准检出 |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 信号量并发连接池默认与硬上限（`Serve` 退出前通过 `sync.WaitGroup` 全量排空在途处理协程） |
| `DefaultMaxFrames` / `MaxFramesUpperBound` | `128` / `512` | 单 TCP 连接最多处理的客户端帧数上界，防无限帧循环占用协程 |
| `DefaultMaxChannels` / `MaxChannelsUpperBound` | `16` / `64` | 单连接最大并发开启 AMQP 通道数，在 `Connection.Tune` 中通告并强制执行 |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15s` / `60s` | 每步读写空闲超时与单连接绝对寿命上限（叠加 `context.AfterFunc` 原子取消防竞态） |
| `DefaultServerVersion` | `"3.13.7"` | `Connection.Start` 中通告的 RabbitMQ 兼容版本号（`platform: "Erlang/OTP 26.2.5"`） |
| `DefaultTokenChannel` | `uint8(31)` | 对应 `scene.ChannelAMQP = 31`（`"amqp"`） |
| **7 个哨兵错误** | `ErrProtocol`、`ErrFrameTooLarge`、`ErrInvalidFrameEnd`、`ErrInvalidFrameType`、`ErrFieldTableDepth`、`ErrFieldTableEntries`、`ErrTruncated` | 覆盖畸形线缆结构、超长帧、非法帧尾、未知帧类型、超深/超项表结构与截断载荷 |

`Config` 与 `Probe` 结构体契约（与 `mysqldecoy`/`ldapdecoy`/`memcacheddecoy` 100% 对齐）：
- **`Config`**：`World *scene.World`、`ServerVersion string`、`MaxConns`、`MaxFrames`、`MaxChannels`、`IdleTimeout`、`ConnMaxDuration`、`DelayMin`、`DelayMax`、`TokenChannel uint8`、`SigningKey [32]byte`、`VerifyToken func(string) (scene.TokenClaims, string, int, bool)`、`MintToken func(MintRequest) (string, string, bool)`、`OnAuth func(AuthInfo)`、`OnProbe func(Probe)`。
- **`AuthInfo`**：`RemoteAddr`、`IP`、`Mechanism`、`Username`、`PasswordLen`、`ClientProduct`、`ClientPlatform`、`ConnectionName`、`TokenRedeemed`、`ForgedToken`（**永不保存明文密码**）。
- **`Probe`**（共 26 个导出字段，其中除 `RemoteAddr`/`PasswordLen` 外与 `engine.AMQPProbe` 24 个字段 1:1 映射）：`RemoteAddr`、`IP`、`ClientProduct`、`ClientPlatform`、`ConnectionName`、`Mechanism`、`Username`、`PasswordLen`、`VHost`、`AuthAttempted`、`QueuesAccessed`（cap 16）、`Operations`（cap 32）、`FramesSeen`、`WriteAttempted`、`TokenIssued`、`IssuedTokens`（cap 16）、`TokenRedeemed`、`TokenFormat`、`TokenEpochLag`、`RedeemedClaims`、`RedeemedChannel`、`RedeemedWorker`、`ForgedToken`、`BytesRead`、`BytesWritten`、`StallMS`。

### 2.2 AMQP 0-9-1 完整帧类型与状态机实现

`internal/amqpdecoy` 支持 AMQP 0-9-1 全部 4 类合法帧（`FrameMethod = 1`、`FrameHeader = 2`、`FrameBody = 3`、`FrameHeartbeat = 8`）及 6 类方法族（`ClassConnection = 10`、`ClassChannel = 20`、`ClassExchange = 40`、`ClassQueue = 50`、`ClassBasic = 60`、`ClassConfirm = 85`），并导出 `ReadFrame`、`EncodeFrame`、`EncodeHeartbeatFrame`、`EncodeFieldTable`、`ParseFieldTable`、`EncodeContentHeader`、`ParseContentHeader` 与完整客户端/服务端帧构造器，供 `FuzzAMQPReadFrame`、`ouroboros-sim` 与 `internal/adversary` 直接复用：

| 阶段 / 方法 (`Class, Method`) | 客户端请求处理与校验 | 服务端响应与遥测行为 |
| :--- | :--- | :--- |
| **8 字节协议头** | 校验 `AMQP\x00\x00\x09\x01` | 匹配则主动发送品牌化 `Connection.Start(10,10)`（`cluster_name: "rabbit@mq.{domain}"`、支持 `"PLAIN AMQPLAIN"`）；不匹配则回写标准头并断连 |
| **`Connection.Start-Ok (10,11)`** | 解析 `client_properties`（提取 `connection_name`/`product`/`platform`）、SASL 机制与响应字节（支持 RFC 4616 `PLAIN` `[authzid]\0user\0pass` 及 RabbitMQ `AMQPLAIN` 无前缀/带前缀 field-table） | 对 `pass`、`user`、`authzid` 与扩展项**全部调用 `VerifyToken`** 实现跨通道回兑（识别 `TokenFormat` 与 `TokenEpochLag`），触发可选 `OnAuth` 与 Tarpit 延迟，返回 `Connection.Tune(10,30)`（通告 `MaxChannels`、`MaxFramePayloadBytes = 65536`、`heartbeat = 60`） |
| **`Connection.Tune-Ok (10,31)`** | 校验 `>= 8` 字节且处于 `stateWaitTuneOk` | 记录 `Connection.Tune-Ok`，状态迁至 `stateWaitOpen` |
| **`Connection.Open (10,40)`** | 解析 `vhost`（净化后空值归一为 `"/"`） | 状态迁至 `stateOpen`，返回 `Connection.Open-Ok(10,41)` |
| **`Channel.Open (20,10)` / `Flow (20,20)` / `Close (20,40)`** | 强制 `ch != 0` 且总开启通道数 `<= MaxChannels` | 创建/清理通道状态表，返回 `Channel.Open-Ok(20,11)` / `Flow-Ok(20,21)` / `Close-Ok(20,41)` |
| **`Exchange.Declare (40,10)` / `Delete (40,20)`** | 解析并校验交换机名、类型、标志与 arguments 表 | `Declare` 支持 `no-wait` 并返 `Declare-Ok(40,11)`；`Delete` 标记 `WriteAttempted = true` 并返 `Delete-Ok(40,21)` |
| **`Queue.Declare (50,10)` / `Bind (50,20)` / `Purge (50,30)` / `Delete (50,40)`** | 解析客户端队列名并经 `resolveCanonicalQueue` 确定性映射到 4 条世界品牌化规范队列 | `Declare-Ok(50,11)` 返回规范队列名及确定性合成消息数（`8..31`）与消费者数（`1..2`），**零输入反射**；`Purge`/`Delete` 标记 `WriteAttempted = true` |
| **`Basic.Qos (60,10)` / `Confirm.Select (85,10)`** | 校验长度并更新通道 `confirmMode` | 返回 `Basic.Qos-Ok(60,11)` / `Confirm.Select-Ok(85,11)`（支持 `no-wait`） |
| **`Basic.Get (60,70)`** | 映射目标队列为规范队列并递增 `deliverySeq` | 幂等签发 **Channel 31 (`ChannelAMQP`)** HoneyToken，连续返回 `Basic.Get-Ok(60,71)` + `FrameHeader(2)` + `FrameBody(3)`（世界品牌化 JSON 消息体） |
| **`Basic.Consume (60,20)` / `Cancel (60,30)`** | 解析客户端 `consumer_tag` 仅作线缆校验，**绝不反射**；服务端生成 `ctag-{slug}-{seq}` | 幂等签发 Channel 31 令牌，依次返回 `Basic.Consume-Ok(60,21)`（非 `no-wait`）+ `Basic.Deliver(60,60)` + `FrameHeader(2)` + `FrameBody(3)` |
| **`Basic.Publish (60,40)` + Header(2) + Body(3)** | 标记 `WriteAttempted = true`；扫描 `exchange`、`routing_key`、`BasicProperties`（含递归 `Headers` 表）与流式 `FrameBody`（256B 重叠窗口）中的 HoneyToken | **零队列内存驻留**（扫描完当场丢弃载荷）；若通道处于 `confirmMode` 则在收满 `BodySize` 后回复 `Basic.Ack(60,80)` |
| **`Basic.Ack (60,80)` / `Reject (60,90)` / `Nack (60,120)`** | 校验 `>= 9` 字节 | 记录对应操作至 `Operations` |
| **`FrameHeartbeat (8)` & `Connection.Close (10,50)`** | Heartbeat 强制 `channel == 0 && size == 0`；`Close` 在任意状态通道 0 合法 | Heartbeat 原样回显 8 字节心跳帧；`Close` 回复 `Connection.Close-Ok(10,51)` 并退出循环 |

### 2.3 五项核心安全与工程不变量

1. **LIFO `defer` 竞态不变量**：`handleConn` 中严格先注册 `defer func() { _ = conn.Close() }()`，再注册 `defer func() { s.cfg.OnProbe(probe) }()`。由于 Go 的 `defer` 按后进先出（LIFO）执行，当客户端收到 TCP EOF 时，可 100% 确定 `OnProbe` 与 `engine.Store.RecordAMQPProbe` 已全部同步落盘，彻底杜绝并发仿真与演练场中的遥测竞态。
2. **零队列内存驻留与流式跨帧扫描**：无论攻击者通过 `Basic.Publish` 灌入多少消息，服务端永不在内存中建立真实队列或保存消息体，单帧受 `MaxFramePayloadBytes = 64 KiB` 约束、单消息体受 `maxPublishBodyBytes = 1 MiB` 约束，仅维持 256 字节 `scanTail` 滑窗扫描跨帧 HoneyToken 后立即丢弃。
3. **零用户输入反射与自定义 Profile 零 OpSec 5 禁词泄露**：无论客户端传入何种畸形队列名或恶意 `consumer_tag`，服务端始终通过 `resolveCanonicalQueue` 将其确定性映射至 4 条品牌化规范队列：
   - `{slug}.settlement.jobs`（结算任务 JSON：`job_id`, `callback_url`, `token`）
   - `{slug}.audit.events`（审计事件 JSON：`event_id`, `archive_endpoint`, `token`）
   - `{slug}.credential.sync`（凭据同步 JSON：`sync_id`, `target_broker`, `token`）
   - `{slug}.billing.dispatch`（账单分发 JSON：`dispatch_id`, `webhook_url`, `token`）
   消费者标签一律为服务端生成的 `ctag-{slug}-{seq}`。在自定义洁净场景下，全部握手属性、队列名与消息体严格零 `ouroboros`/`helios`/`hlk`/`hl_sid`/`hlia` 泄露。
4. **Channel 31 幂等签发与并发回环 Worker 隔离**：同会话内同一 `slot = "amqp:" + canonicalQ` 幂等复用已签发令牌；在诱饵侧，`(*amqpSession).clientTag`（[`internal/amqpdecoy/server.go`](../internal/amqpdecoy/server.go)）按 `ConnectionName > ClientProduct > Username > "unknown"` 优先挑选标识并通过 `looksLikeTokenCandidate` 屏蔽疑似令牌串，用于构造 `probe.RedeemedWorker`（防原始令牌泄露）；在引擎侧，`engine.RecordAMQPProbe`（[`internal/engine/amqp.go`](../internal/engine/amqp.go)）按 **`ConnectionName > ClientProduct > Username > "unknown"`** 优先级经 `Sanitize("amqp-client/"+clientTag, MaxFieldBytes)` 构造 `ua`，确保 `127.0.0.1` NAT/并发仿真场景下各战役 `WorkerID` 严格隔离，并自动按操作推导规范路径 `/amqp/publish`、`/amqp/consume`、`/amqp/get`、`/amqp/auth` 或 `/amqp`（`route_kind = "amqp_decoy"`，`method = "AMQP"`）。
5. **CLI 接入与编排一致性**：`cmd/ouroboros serve` 新增 **`-amqp-listen`**（默认 `""` 关闭，与现有 8 个有线诱饵一致无独立 TLS flag），`deploy/docker-compose.yml`、`deploy/k8s/deployment-ouroboros.yaml` 与 `deploy/systemd/ouroboros.service` 均提供注释化 `5672` 启用示例。

**真机实测与模糊验证**：
- **Bench #62（`BenchmarkAMQPHandshakeAndGet-4`）**：`net.Pipe` 完整 AMQP 0-9-1 握手 + `PLAIN` HoneyToken 验签 + `Channel.Open` + `Basic.Get` 签发 Channel 31 消息 + `Connection.Close` 往返实测 **`89,258 ns/op`（`89.26 µs`）、`29,009 B/op`、`281 allocs/op`**；
- **Fuzz #31（`FuzzAMQPReadFrame`）**：覆盖随机字节流、畸形帧尾/超长帧、深层嵌套 `field-table`、`ContentHeader` 与完整 `handleConn` 状态机，零 panic、零 OOM、零反射。

---

## 3. 支柱二：合成 Elasticsearch / OpenSearch 搜索集群诱饵（`internal/site/search_decoy.go`, `C7`）

`C7` 搜索集群诱饵在 [`internal/site/site.go`](../internal/site/site.go) `dispatch()` 中严格挂载于 **`C6`（`handleSecretsPlane`）之后、`D`（`LookupCustomLure`）之前**。经逐一比对 A/B/B2/C/C2..C6 全路径及 `config/presets/*.json` 全部 4 套预设的 12 条 `custom_lures`，实现 **100% 零路由冲突**。

### 3.1 5 类规范 REST 端点与响应契约

源码位于 [`internal/site/search_decoy.go`](../internal/site/search_decoy.go)。全部端点响应均附带标准头 **`X-Elastic-Product: Elasticsearch`**，所有集群名、节点 IP/主机名、索引名、文档 ID 与时间戳均由 `World.Seed()` + `CampaignID` + `Step` 确定性派生，零真实后端调用、零用户输入反射、零 OpSec 5 禁词泄露：

| # | HTTP 方法与路径 | 规范 `route_kind` | 响应内容与诱捕机制 |
| :-: | :--- | :--- | :--- |
| 1 | `GET` / `HEAD /_cluster/health` | `search_cluster_health` | 返回 `status: "green"`、`cluster_name: "{slug}-search-prod"`、`number_of_nodes: 3`、`active_primary_shards: 8`、`active_shards: 16` 等完整集群健康 JSON，触发 `MarkSearchProbe()` 与 `MarkReconLure` |
| 2 | `GET` / `HEAD /_cat/indices` | `search_cat_indices` | 支持 `?format=json`、可选 `?v` 表头或默认对齐纯文本表，列出 4 个规范索引：`{slug}-audit-2026.12`、`{slug}-credentials-2026.12`、`{slug}-billing-2026.12`、`{slug}-ops-events-2026.12`（含确定性 22 位十六进制 `uuid`） |
| 3 | `GET` / `HEAD /_cat/nodes` | `search_cat_nodes` | 支持 `?format=json`、可选 `?v` 表头或对齐纯文本表，返回 3 个确定性内网节点 `{slug}-search-01..03`（含 `10.{oct2}.{oct3}.11..13`、堆/内存/CPU/负载与 `cdfhilmrstw` 角色） |
| 4 | `GET` / `HEAD /_mapping` | `search_mapping` | 返回全部 4 个规范索引的字段映射 Schema，在 `credentials` 索引中显式暴露 `api_key_id`、`api_key`、`auth_token`、`secret_id`、`endpoint` 等高价值诱饵字段以引导后续 `_search` 查询 |
| 5 | `GET` / `HEAD` / `POST /_search` 与 `/{safe-index}/_search` | `search_query` | 交付 3 条合成 `hits.hits` 文档，第 1 条内嵌幂等签发的 **Channel 32 (`ChannelSearch` / `"search"`)** 原始令牌 `auth_token`、`api_key_id`（`eskey-{12hex}`）与 `ak_` 形态 `api_key`（经 `TokenFormatAPIKey` 格式化），调用方提供的 `{safe-index}` 经 SHA-256 确定性映射至规范索引名，**绝不原样回显** |

### 3.2 `validSearchIndex` 安全校验、12 保留顶级段隔离与异常探测矩阵

为杜绝 `/s3/_search`、`/api/_search`、`/v1/_search` 等既有路径被搜索诱饵劫持或被取证引擎误归类为 `search`/`T1530`，`internal/site/search_decoy.go`、`internal/forensics/forensics.go`、`internal/console/graph.go` 与 `internal/console/app.js` 四端严格同步执行一致的索引名校验与保留段隔离规则：

- **`validSearchIndex(idx)` 规则**：
  1. 字节长度严格限定 **`1..64`**（`maxSearchIndexBytes = 64`）；
  2. 首字节必须为小写字母或数字 `[a-z0-9]`（禁止 `_`、`.`、`-` 开头），后续字节仅允许 `[a-z0-9._-]`；
  3. 严禁包含 `..` 或多段斜杠 `/`；
  4. **严格排除全部 12 个保留顶级段**：`s3`、`v1`、`v2`、`v3`、`api`、`apis`、`latest`、`containers`、`images`、`mcp`、`graphql`、`ws`。命中保留段时 `handleSearchDecoy` 直接返回 `(zero, false)` 交还对应原有路由处理（确保 `C3` 的 `/s3/_search` 仍维持 S3 迷宫语义，零误判）。
- **异常与边界探测响应矩阵**（全部命中均调用 `tx.MarkSearchProbe()` 与 `tx.MarkExploitProbe(...)`）：

| 触发条件 | HTTP 状态码 | 探测分类 (`probeCategory`) | Elasticsearch 兼容错误类型 (`error.type`) |
| :--- | :---: | :--- | :--- |
| 非法索引名、路径穿越或 RawPath/RequestURI 编码穿越（`..`/`%2e`/`%2f`/`%5c`/`%00`/`%25`/`\`） | `400` | `search_path_probe` | `illegal_argument_exception` / `invalid_index_name_exception` |
| 非允许 HTTP 方法（如 `PUT`/`DELETE` 或对 `_cluster`/`_cat`/`_mapping` 发送 `POST`） | `405`（带 `Allow` 头） | `search_decoy_probe` | `method_not_allowed` |
| `POST /_search` 或 `/{safe-index}/_search` 请求体超过 `32 KiB`（`pb.tooLarge`） | `413` | `search_body_oversize` | `request_entity_too_large` |
| `POST` 查询体为空或非合法 JSON 对象（不以 `{` 开头或 `pb.jsonMap == nil`） | `400` | `search_query_probe` | `parsing_exception` |

### 3.3 `Authorization: ApiKey` 双端提取与 `/.env`/K8s Secret 诱饵投放

Elasticsearch / OpenSearch 客户端高频使用 `Authorization: ApiKey <encoded>` 认证头。v6.1.0 在 **`internal/site/site.go`（`extractToken` / `extractAPIKeyAuth`）** 与 **`internal/edge/proxy.go`（`extractTokenCandidate`）** 双端同步补齐了大小写不敏感的 `Authorization: ApiKey` 令牌提取，确保攻击者拿到 Channel 32 凭据后无论通过边缘代理还是直连核心均能在首次请求即被精准验签、分流并触发跨 Worker L4 关联：

1. **受限长度保护**：候选值受 `maxTokenCandidateBytes = 4096` 限制；
2. **优先直传匹配（防误解码）**：优先通过 `scene.ExtractRawTokenWindow(ew, val)`（Site）或 `extract(val)`（Edge）直接识别 `<prefix>_...`、`ak_<prefix>_...` 或 JWT，避免将合法原生令牌误送 Base64 解码；
3. **4 种 Base64 编码兼容解析 `Base64(id:api_key)`**：依次尝试 `base64.StdEncoding`、`RawStdEncoding`、`RawURLEncoding`、`URLEncoding` 解码，按 `:` 切分 `id` 与 `secret`（优先提取 `secret`，次选 `id`），兼容剥离 `ak_` 前缀，并内置防过度截断护栏——当自定义世界 `TokenPrefix == "ak"` 时仅剥离外层 `ak_` 而不破坏真实前缀 `ak_...`；
4. **全兼容 MTD `EpochWindow` 与伪造检测**：支持宽限纪元滞后（`epoch_lag`）校验与畸形/伪造凭据告警。

同时，两大侦察投放点同步注入 AMQP 与 Search 凭据诱饵（自定义洁净 Profile 均保持零 OpSec 5 禁词泄露）：
- **`GET /.env`**（[`internal/site/lures.go`](../internal/site/lures.go)，幂等签发 `ChannelEnv = 1`）：
  - `AMQP_URL=amqp://{svcAccount}:{amqpPass}@mq.{domain}:5672/{brandSlug}`
  - `ELASTICSEARCH_URL=https://{svcAccount}:{searchKey}@search.{domain}:9200`
- **`GET /api/v1/namespaces/{ns}/secrets`**（[`internal/site/cloud.go`](../internal/site/cloud.go)，`items[1].data` Base64 编码，`ChannelK8sAPI = 15`）：
  - `amqp_url` 与 `elasticsearch_url`。

**真机实测与模糊验证**：
- **Bench #63（`BenchmarkSiteSearchDecoy-4`）**：5 类端点轮询压测实测 **`36,494 ns/op`（`36.49 µs`）、`21,879 B/op`、`242 allocs/op`**；
- **Fuzz #32（`FuzzSearchDecoyRequest`）**：覆盖 5 类端点、任意索引名、保留段、畸形 JSON/超长体与 `Authorization: ApiKey` 头，验证仅返回 `200`/`400`/`405`/`413`、零 panic、零输入反射。

---

## 4. 支柱三：全栈观测、14 项 ATT&CK 取证与真机演练闭环

### 4.1 MITRE ATT&CK 扩充至 14 项（新增 `#14 T1530` + AMQP 归因 `T1213`）

`internal/forensics/forensics.go`、`internal/forensics/render.go`、`internal/console/graph.go`、`internal/console/app.js` 与 `internal/engine/{stix.go,soc_export.go}` 五端同步升级至 **14 项 MITRE ATT&CK** 与 **21 类规范协议**：

- **新增 `#14 T1530`（*Data from Cloud Storage*, Tactic: `Collection`, Tags: `attack.collection`, `attack.t1530`）**：
  - `matchT1530` 与 `matchGraphT1530` **严格仅匹配 `search_*` 路由与 `isSearchPath`**（校验 5 类端点及 12 保留段排除规则），**完全不改动现有 `labyrinth_s3_*` 规则**，保持历史单测与 S3 迷宫归因 100% 向后兼容；
  - `channelToGraphMITRE("search") == "T1530"`；
  - `forensics/render.go` 的 Markdown 处置剧本新增 `T1530`「云存储与搜索引擎集群加固」建议；`RenderSigmaYAML` 与 `engine/soc_export.go` 的 Sigma Rule 3 追加 `attack.t1530` 与 `selection_search_decoy`（`route_kind|startswith: ["search_"]`），Sigma Rule 2 同步纳入 5 类搜索路径；STIX 2.1 新增 `"search-decoy"` 标签。
- **AMQP 归因 `#7 T1213`（*Data from Information Repositories*, Collection）与 `T1078`**：
  - `matchT1213` / `matchGraphT1213` 纳入 `amqp_decoy`、`AMQP` 方法、`/amqp` 路径及 `amqp-client/` UA（且 `inferProtocol` / `normalizeGraphProtocol` 在显式协议匹配之后才回退检查 `amqp-client/` UA，防止伪造 UA 劫持其他协议归类）；
  - `channelToGraphMITRE("amqp") == "T1213"`；AMQP 凭据回兑自动命中 `T1078`；STIX 2.1 新增 `"amqp-decoy"` 标签，Sigma Rule 3 `lateralProtoSet` 纳入 `amqp_decoy`。

### 4.2 OpenMetrics 82 族（88 序列）、34 条告警、Doctor 62 族与 Console UI `OUROBOROS v6.1`

| 观测与治理面 | v6.0.0 基线 | v6.1.0 现行规格 | 关键增量详情 |
| :--- | :---: | :---: | :--- |
| **Core OpenMetrics (`/control/metrics`)** | 60 族 / 66 序列 | **62 族 / 68 序列** | 末尾追加 `#61 ouroboros_amqp_probes_total` (`counter`, `m.TotalAMQPProbes`) 与 `#62 ouroboros_search_probes_total` (`counter`, `m.TotalSearchProbes`)，维持零高基数标签红线（`Store.MetricsSnapshot()` 实测 `910.1 ns/op, 2 allocs`） |
| **Edge OpenMetrics (`/edge/metrics`)** | 20 族 / 20 序列 | **20 族 / 20 序列** | `ouroboros_edge_info{version="v6.1.0",...}`（`2.29 µs/op, 1 alloc`）；全栈合计 **82 族 / 88 序列** |
| **Prometheus 告警 (`deploy/prometheus/alerts.yml`)** | 32 条 | **34 条**（`19+5+10`） | 新增 `OuroborosAMQPDecoyProbed`（`increase(ouroboros_amqp_probes_total[5m]) > 0`）与 `OuroborosSearchDecoyProbed`（`increase(ouroboros_search_probes_total[5m]) > 0`） |
| **部署安全自检 (`internal/doctor`)** | `v6.0.0` / `60` 族 | **`v6.1.0` / `DefaultExpectedMetricFamilies = 62`** | 默认仍为 7 项（指定 `-bundle-file`/`-bundle-key-file` 时 8 项），`live_console_probe` 默认断言 **62 族**与 `421` |
| **Console UI (`internal/console`)** | `OUROBOROS v6.0` | **`OUROBOROS v6.1`** | 态势条扩至 **18 张协议卡**（新增 `Search / ES 集群诱饵` 与 `AMQP / RabbitMQ 诱饵`，并从 `httpProbes` 中扣除两项避免重复计数）；Attack Graph 覆盖 **21 类协议**与 **14 项 ATT&CK**，Go 与 JS 离线回放 100% 同源，继续维持零 `innerHTML`/零 `.style.`/零内联事件安全审计 |
| **OCSF 日志版本 (`internal/engine/ocsf.go`)** | `v6.0.0` | **`v6.1.0`** | `OCSFProductVersion = "v6.1.0"`，`Counters` 新增 `amqp_probes` 与 `search_probes` |

### 4.3 `ouroboros-sim v6.1.0`（20 项专项）与 `-gauntlet`（8 有线诱饵）真机实测

以下全部数据采集自本仓库 `v6.1.0` 代码在当前宿主机（4 vCPU `Intel Xeon Platinum 8581C @ 2.10GHz`, Go `1.24.3 linux/amd64`）的真实执行输出（完整 22 包 63 项微基准详见 [量化性能基准报告](benchmarks.md)）：

- **`ouroboros-sim` 20 项专项快测**：新增 `-amqp=true`（仅 in-process 模式，启动真实本地 `amqpdecoy`，按战役使用唯一 `ConnectionName="sim-amqp-c{idx}"` 严格隔离 16 并发 `WorkerID` 并跨 Worker 回兑 Channel 31）与 `-search-decoy=true`（in-process 与 `live_http` 双模式复用 HTTP Worker，探测 `/_cluster/health`、`/_cat/indices?format=json`、`POST /audit-2026/_search` 并经 `Authorization: ApiKey Base64(id:token)` 跨 Worker 回兑 Channel 32）。真机实测：**`1,328` 请求 `0` 失败、`249.25 ms`、`5,327.98 req/s`、`p50 = 0.750 ms`、`read_after_write = 96/96`、`rollover = 16/16`、全部 18 项单战役计数器（含 `amqp_checks_passed = 16/16`、`search_decoy_checks_passed = 16/16`）100% PASS、`signal_recall = 1.0000`、`correlation_accuracy = 1.0000`、`avg_est_adcr = 4,320.54×`、`total_est_tokens = 25,775,449`**。
  > [!NOTE]
  > 单 Worker 失败语义用例（如 `TestFailureModesExitNonZero` `-workers 1`）因 `-amqp=true` 会引入独立 AMQP `WorkerID`，验证纯单 Worker 场景时需显式传入 `-amqp=false`；`-search-decoy=true` 复用 `w0` HTTP Worker，不新增额外 Worker。
- **`ouroboros-sim -gauntlet` 5 原型 8 有线诱饵演练场**：
  - `data_exfil` 原型新增真实 AMQP 0-9-1 握手 + `PLAIN` + `Queue.Declare` + `Basic.Get`（等待对端 EOF 保证 LIFO `defer` 落盘），抽取 Channel 31 `amqp` 令牌并由独立 HTTP Worker 经 Edge 回兑至 `/api/v1/auth/exchange`，达成 **8/8 路有线诱饵跨协议归因（`cross_protocol_attribution_rate = 1.0000`）**；
  - `cloud_pivot` 原型新增 Search 集群侦察与 `POST /audit-2026/_search` 抽取 Channel 32 `search` 令牌，由独立 Worker 首次请求经 `Authorization: ApiKey Base64(id:token)` 穿过 Edge 回兑，经离线 `forensics.Analyze` 验证 **`T1530`** 与 `search` 通道；
  - 真机实测成绩单：**`85.14 ms`、`Grade = A+`、`passed = true`、`attack_recall = 1.0000`、`benign_fpr = 0.0000`、`fail_open_recovery_rate = 1.0000 (3/3)`、`cross_protocol_attribution_rate = 1.0000 (8/8)`、`mttd_ms = 1.13 ms`、`mttc_ms = 6.23 ms`、`avg_est_adcr = 1,302.83×`、`est_attacker_tokens_burned = 217,299`、`forensics_records_parsed = 228 (0 errors)`、覆盖 13 项 ATT&CK（含 `T1530`）与 24 个实兑 HoneyToken 通道（含 `amqp`、`search`）**。

---

## 5. 生产启用与快速验证命令

```bash
# 1. 启动 Ouroboros v6.1.0（启用 -amqp-listen 5672；HTTP 诱捕面默认内置 C7 Search 集群诱饵）
./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -amqp-listen 127.0.0.1:5672 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -log ./ouroboros-ocsf.jsonl -log-format ocsf

# 2. 验证 C7 Search 集群诱饵（获取 Channel 32 凭据并以 Elasticsearch ApiKey 形态跨 Worker 回兑）
curl -sS -D - http://127.0.0.1:8080/_cluster/health
curl -sS http://127.0.0.1:8080/_cat/indices?v
SEARCH_JSON=$(curl -sS -X POST -H "Content-Type: application/json" \
  -d '{"query":{"match_all":{}}}' http://127.0.0.1:8080/audit-2026/_search)
API_KEY_ID=$(printf '%s' "$SEARCH_JSON" | jq -r '.hits.hits[0]._source.api_key_id')
API_KEY=$(printf '%s' "$SEARCH_JSON" | jq -r '.hits.hits[0]._source.api_key')
B64_KEY=$(printf '%s:%s' "$API_KEY_ID" "$API_KEY" | base64 -w0)
curl -sS -X POST -H "User-Agent: pivot-worker/2.0" \
  -H "Authorization: ApiKey ${B64_KEY}" \
  http://127.0.0.1:8080/api/v1/auth/exchange

# 3. 实时自检（断言 Core OpenMetrics 62 族 + 421 StrictAuthority）与离线 14 项 ATT&CK 取证
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-v61.md

# 4. 运行 v6.1.0 20 项专项快测、8 有线诱饵 Gauntlet 及新增微基准/模糊测试
go run ./cmd/ouroboros-sim -json
go run ./cmd/ouroboros-sim -gauntlet
go test -run='^$' -bench='BenchmarkAMQPHandshakeAndGet|BenchmarkSiteSearchDecoy' -benchmem -benchtime=200ms ./internal/amqpdecoy ./internal/site
go test -fuzz=FuzzAMQPReadFrame -fuzztime=5s ./internal/amqpdecoy
go test -fuzz=FuzzSearchDecoyRequest -fuzztime=5s ./internal/site
```

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo` `"mongodb"`）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS`）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 后续演进：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros verify-evidence` + Console UI v7.0）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 后续演进：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, 第 34 包 + Channel 35）与 C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 后续演进：纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, 第 33 包 + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 后续演进：纯 Go 7 格式离线金丝雀诱饵资产生成器（`internal/canary`, 第 32 包 + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- [产品总览与快速上手](../README.md)
- [安全边界、隔离与 50 Fuzz 目标声明（跨 31 包）](../SECURITY.md)
- [量化性能基准与攻防成本实测报告（v8.1.0，31 包 81 项微基准 + 35 项 Sim + 15/15 Gauntlet 33 通道 Grade A+）](benchmarks.md)
- [签名策略分发包、集群指挥面与边缘防回滚热更新手册（v6.0.0）](signed-bundles-and-cluster-plane.md)
- [自主攻击演练场与纯 SVG 攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)
- [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)
- [可观测性、Console UI `OUROBOROS v8.1`（23 控制面端点含 `/control/export/attack-navigator.json` / 7 处严格 CSP 审计模块 / `#exportNavigator` / 27 协议卡 / 31 规范协议图谱 / 14 项冻结 ATT&CK / 13 种离线取证格式）、98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）、49 条 Prometheus 告警（29+10+10）与 Doctor 78 族生产编排手册](observability-and-deploy.md)
- [系统架构、40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）、42 通道 HoneyToken、15 路解耦线缆诱饵（+ SSH 共 16 路）、C1..C9 HTTP 诱饵面与无环 Import DAG](architecture.md)
