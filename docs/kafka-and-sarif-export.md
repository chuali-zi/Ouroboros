# Ouroboros v7.3.0 Apache Kafka 二进制线缆诱饵与 OASIS SARIF 2.1.0 主动防御导出手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v7.3.0** 两大企业级主动防御核心支柱的权威工程参考手册。文中全部导出类型、常量、Apache Kafka 二进制线缆帧解析与防 OOM 边界、KIP-511 `ApiVersions` 响应头规则、Castagnoli CRC32-C `RecordBatch v2` 编解码与 ZigZag Varint 校验、9 大 API 状态机、`go/ast` 零出站连接静态证明、SASL PLAIN/SCRAM 内存扫描与 `clear(authBytes)` 即时清零、`Produce` 零持久化零扇出、Channel 39 幂等签发、离线与在线双端同构 OASIS SARIF 2.1.0 导出架构（`ouroboros-sarif-v1` / 8 条规范规则 `OURO-001`..`OURO-008` / 14 项冻结 MITRE ATT&CK v15.1 / `ValidateSARIF`）、第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级安全流水线、Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF`、OpenMetrics 指标与 Prometheus 告警以及真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **38/38 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**、**5 枚零依赖 CLI (`v7.3.0`)**、**39 HoneyToken 通道**、**13 路解耦有线诱饵（+ SSH 共 14 路非 HTTP 有线诱饵）**、**28 规范协议 / 24 协议卡 / 14 项冻结 MITRE ATT&CK**、**74 Core (80 序列) + 20 Edge (20 序列) = 94 OpenMetrics 族 / 100 序列**、**45 条 Prometheus 告警（26+9+10）**、**22 控制面端点 / 7 处严格 CSP 审计模块**、**12 种离线取证格式**、**46 个原生 Go `func Fuzz*`（跨 29 包）**、**29 包 / 77 项微基准**、**31 项 `ouroboros-sim` 专项快测**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一（Pillar A）：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`，包 #38，Channel 39 `ChannelKafka` `"kafka"`）**：仅导入 Go 1.22 标准库与 `internal/scene`，经 `go/ast` 静态单测（`TestZeroOutboundDialingAndImportDAGAST`）证明**绝对零出站连接**（零 `net.Dial*` / `http.Client` / `regexp` / `os/exec` / `internal/engine`）；`ReadFrame` 采用 4 字节大端 `int32` 长度前缀先检 `[8..64 KiB]` 再分配载荷缓冲防 OOM；严格遵循 KIP-511 规范实现 `ApiVersions (18)` v0..v3（v3 请求使用 KIP-482 ReqHeader v2、响应**强制使用 RespHeader v0 无 `tag_buffer`** 兼容 `franz-go` / `librdkafka` / `kafka-python` / Java Kafka Client）；完整实现 **9 大核心 API 状态机**（`Produce 0`、`Fetch 1`、`ListOffsets 2`、`Metadata 3`、`FindCoordinator 10`、`ListGroups 16`、`SaslHandshake 17`、`ApiVersions 18`、`SaslAuthenticate 36`）；纯 Go 实现 `RecordBatch v2` 61 字节固定头 + Castagnoli CRC32-C 校验和 + ZigZag Varint 记录编解码；SASL PLAIN / SCRAM-SHA-256 / SCRAM-SHA-512 在有界 `4096 B` 缓冲中扫描跨通道 HoneyToken 后经 `defer clear(authBytes)` 与 `defer clear(scratch)` 物理清零，`Probe`（24 字段）与 `engine.KafkaProbe`（23 字段）严格零明文密码字段；`Produce` 零持久化、零跨连接状态、零消息扇出；提供 4 品牌主题与 2 消费组零反射应答，在 `Fetch` 中幂等签发 Channel 39 `api_key`/`service_token`/`jwt_token`；LIFO `defer` 先落盘 `OnProbe` 再 `conn.Close()` 消除 TCP EOF 竞态；贯通 `/.env` 第 15 枚 `KAFKA_SASL_PASSWORD`/`KAFKA_BROKERS` 与 K8s Secret `kafka_brokers`/`kafka_sasl_password`、`Store.RecordKafkaProbe` 5 级路径优先级、`-kafka-listen`、`T1213`（+`T1078`，严格零 `T1530`）、Timeline `collection` 阶段、Core `#73 ouroboros_kafka_probes_total`、告警 `#44 OuroborosKafkaDecoyProbed`、Fuzz #45 与 Bench #76（**`93.53 µs/op`**）；
2. **支柱二（Pillar B）：纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` + 实时 `GET|HEAD /control/export/sarif.json` + Console UI `OUROBOROS v7.3`）**：采用 Layer-0 离线（零内部导入）与 Console 在线（仅依赖 `internal/engine`，零 `internal/forensics` 耦合）**双重同构架构**，双端统一产出 100% 确定性 OASIS SARIF 2.1.0 文档（`ouroboros-sarif-v1`、`SARIFVersion = "2.1.0"`、`SARIFMediaType = "application/sarif+json; charset=utf-8"`、8 条规范规则 `OURO-001`..`OURO-008`、14 项冻结 MITRE ATT&CK v15.1 taxonomy、`MaxSARIFResults = 1024` 确定性四键排序、离线/在线 `OURO-003` 自主度评分同构判定、双 SHA-256 指纹 `primaryLocationLineHash`/`ouroborosFindingFingerprint/v1`、相对路径净化 `decoy/{proto}/...`、严格非 `null` JSON 数组与独立 `ValidateSARIF` 强审器）；支持第 12 种离线取证格式 `ouroboros forensics -format sarif`（同时保持 `ouroboros-evidence-v1` 6/7 载荷冻结零破坏）；第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 执行 6 级安全流水线（`60 req/10s`、零正则 `?campaign={id}`、查询域弱 `ETag 304`、`X-Ouroboros-SARIF-Results`、严格仅 `GET 200` 递增 `#74 ouroboros_sarif_exports_total`）并触发告警 `#45 OuroborosSARIFExported` (`info`)；Console UI **`OUROBOROS v7.3`** 在第 5 处严格 CSP 审计模块（`EVIDENCE & SIEM MODULE`）内托管 `#exportSARIF` 按钮（「`导出 SARIF 2.1.0`」），保持 **7 处严格 CSP 审计模块**与 `page.html` 零 `http://`/`https://` 红线，并无缝对接 GitHub Code Scanning、DefectDojo 与 GitLab 安全仪表盘；配备 Fuzz #46 与 Bench #77（**`2.62 ms/op` / `87.92 MB/s`**）。

---

## 1. v7.3.0 两大支柱架构总览与端到端时序

前序版本（v5.0–v7.2）已建成覆盖 38 通道、12 路解耦线缆诱饵、自主 AI 智能体行为画像引擎、零重构虚拟补丁、实时 SIEM 与签名事件取证包的主动防御体系。面向云原生事件总线与 DevSecOps 安全工具链闭环，仍存在两块关键缺口：

- **企业级事件流总线（Apache Kafka）线缆协议诱捕缺口**：现代支付清算、认证审计、CDC 用户同步与 AI Prompt 审计管线广泛构建于 Apache Kafka 集群之上；进攻型 AI Agent 从 `/.env` 或 Kubernetes Secret 窃取 `KAFKA_BROKERS` 与 `KAFKA_SASL_PASSWORD` 后，会直接使用原生 Kafka 二进制线缆协议执行 `ApiVersions` → `SaslHandshake`/`SaslAuthenticate` → `Metadata` → `Fetch`/`Produce` 批量窃取高敏事件流或尝试投毒写入。缺乏纯 Go 线缆级 Kafka 诱饵将导致事件流层的凭据接力与主题消费脱离血缘追踪；
- **面向 DevSecOps / AppSec 生态的标准发现互操作缺口**：尽管 Ouroboros 已支持 OCSF `2004`、STIX 2.1、TAXII 2.1、Sigma v2、SIEM 四格式与签名取证包，GitHub Code Scanning（Security Tab）、DefectDojo、Azure DevOps 与 GitLab 安全仪表盘普遍以 **OASIS SARIF 2.1.0** 作为发现摄入的事实标准。引入确定性、零外链、双端同构且自校验的 SARIF 2.1.0 导出能力，可让主动防御蜜罐捕获的自主 AI 蜂群关联、深层迷宫陷入与跨协议凭据回兑发现直接进入企业统一安全告警台与 CI/CD 审计流水线。

Ouroboros v7.3.0 通过纯 Go Apache Kafka 线缆诱饵与双端同构 OASIS SARIF 2.1.0 导出架构，将「**`/.env` & K8s Secret 凭据投放 → Kafka 9 大 API 线缆诱捕与 CRC32-C RecordBatch v2 Channel 39 签发 → 引擎 5 级归因与自主度评分 → 离线/在线双端同构 SARIF 2.1.0 导出 → GitHub Code Scanning / DefectDojo / GitLab & Console UI v7.3 全栈闭环**」贯通为一体：

```mermaid
flowchart LR
    subgraph Lures["侦察诱饵与入口投放 (internal/site)"]
        ENV["/.env 第15枚: KAFKA_BROKERS + KAFKA_SASL_PASSWORD"]
        K8S["K8s Secret: kafka_brokers + kafka_sasl_password (Base64)"]
        ENV --> WIRE
        K8S --> WIRE
    end

    subgraph PillarA["支柱一: 纯 Go Apache Kafka 二进制线缆诱饵 (internal/kafkadecoy, 包 #38)"]
        WIRE["ReadFrame 4B 大端先检 8..64KiB 防 OOM + KIP-511 ApiVersions RespHeader v0"]
        API["9 大 API 状态机: Produce/Fetch/ListOffsets/Metadata/FindCoordinator/ListGroups/Sasl"]
        BATCH["RecordBatch v2 (61B 固定头 + Castagnoli CRC32-C + ZigZag Varint) + clear() 清零"]
        ENG["Store.RecordKafkaProbe: Channel 39 + L4 晋升 + T1213/T1078 零 T1530 + Timeline collection + #73"]
        WIRE --> API --> BATCH --> ENG
    end

    subgraph PillarB["支柱二: 双端同构 OASIS SARIF 2.1.0 导出 (forensics + console)"]
        OFF["离线 Layer-0: internal/forensics/sarif.go (ouroboros forensics -format sarif 第12格式)"]
        LIVE["在线零耦合: internal/console/sarif.go (第22端点 GET|HEAD /control/export/sarif.json)"]
        SPEC["ouroboros-sarif-v1: OURO-001..008 + 14 冻结 ATT&CK + MaxSARIFResults=1024 + ValidateSARIF"]
        OFF --> SPEC
        LIVE --> SPEC
    end

    subgraph Eco["Console UI OUROBOROS v7.3、可观测与 AppSec 互操作"]
        UI["第5处 CSP 模块内置 #exportSARIF (page.html 零 http:// / https://) + 24 协议卡 + 28 规范协议"]
        PROM["94 族 / 100 序列 OpenMetrics (#73/#74) · 45 条告警 (#44/#45) · Doctor 74 族"]
        DEVSEC["GitHub Code Scanning / DefectDojo / GitLab 安全仪表盘"]
        LIVE --> UI --> PROM
        SPEC --> DEVSEC
    end

    ENG -->|"JSONL / OCSF 离线日志流"| OFF
    ENG -->|"Store.SnapshotSince + ClassifyAgentProfiles"| LIVE
    ENG -->|"TotalKafkaProbes (#73)"| PROM
```

### 1.1 Kafka 跨协议凭据回兑与在线/离线 SARIF 2.1.0 导出端到端时序

```mermaid
sequenceDiagram
    participant Atk as "自主 AI 攻击智能体 / 多 Worker 蜂群"
    participant Site as "Ouroboros 诱饵面 (/.env / K8s Secret / HTTP)"
    participant Kafka as "kafkadecoy.Server (包 #38, 零出站连接)"
    participant Eng as "engine.Store (Channel 39 + profile.go)"
    participant Con as "Console v7.3 (/control/export/sarif.json)"
    participant Sec as "SOC / GitHub Code Scanning / DefectDojo"

    Atk->>Site: "GET /.env 或 K8s Secret (窃取 KAFKA_BROKERS + KAFKA_SASL_PASSWORD)"
    Site-->>Atk: "返回 kafka.{domain}:9092 与 ChannelEnv 签名令牌"
    Atk->>Kafka: "ApiVersions v3 (ReqHeader v2) -> SaslHandshake PLAIN -> SaslAuthenticate v2"
    Note over Kafka: "ReadFrame 先检 8..64KiB 防 OOM; ApiVersions 回 RespHeader v0 无 tag_buffer; 扫描后 clear(authBytes)"
    Kafka-->>Atk: "9 API 版本列表 + SASL 认证成功 (error_code=0)"
    Atk->>Kafka: "Metadata v8 -> ListOffsets v5 -> Fetch v11 -> Produce v8"
    Note over Kafka: "4 品牌主题零反射; Fetch 打包 CRC32-C RecordBatch v2 幂等签发 Ch39 令牌; Produce 零持久化零扇出"
    Kafka-->>Atk: "RecordBatch v2 (含 Ch39 api_key/service_token/jwt_token 与 /api/v1/auth/exchange 线索)"
    Note over Kafka: "LIFO defer: 先同步执行 OnProbe 再 conn.Close() 消除 TCP EOF 竞态"
    Kafka->>Eng: "Store.RecordKafkaProbe (5级路径, L4/contain, T1213+T1078 零 T1530, Timeline collection, #73++)"
    Atk->>Site: "下游 Worker 跨协议回兑 Ch39 令牌至 /api/v1/auth/exchange"
    Site->>Eng: "multi_worker_correlation + AutonomyScore 评估"
    Sec->>Con: "GET /control/export/sarif.json?campaign={id} (Bearer + If-None-Match)"
    Note over Con: "6级流水线: 405 -> 400 -> Pre-Auth -> 60 req/10s -> 零正则校验 -> 弱 ETag 304 / 200 (仅 GET 200 #74++)"
    Con->>Eng: "SnapshotSince + ClassifyAgentProfiles (OURO-003) + 8 规则 14 ATT&CK 确定性渲染"
    Con-->>Sec: "200 OK + application/sarif+json + X-Ouroboros-SARIF-Results (通过 forensics.ValidateSARIF)"
```

---

## 2. 支柱一（Pillar A）：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`，包 #38）

`internal/kafkadecoy` 是 Ouroboros v7.3.0 新增的第 **38** 个有测 Go 包，使全仓解耦非 HTTP 有线诱饵扩展至 **13 路**（Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / UDP DNS / ESMTP SMTP / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1 / SOCKS5 / MongoDB Wire / **Apache Kafka Broker**；计入 SSH 共 **14 路**），HoneyToken 通道扩展至 **39 个**（新增 `scene.ChannelKafka = 39`，规范名 `"kafka"`）。

### 2.1 严格零出站连接铁律与 `go/ast` 静态证明

为杜绝消息总线诱饵在任何配置或恶意帧输入下发起真实外部连接或污染包依赖图，`internal/kafkadecoy` 实施 Import DAG 与源码 AST 双重静态硬锁：

- **严格 Import DAG 边界**：`go list -f '{{.Imports}}' ./internal/kafkadecoy` 仅包含 Go 1.22 标准库与 `internal/scene`——**零** `internal/engine`、**零** `net/http`、**零** `regexp`、**零** `os/exec`、**零**第三方 Kafka 客户端/驱动依赖；
- **`go/ast` 静态全量扫描（`TestZeroOutboundDialingAndImportDAGAST`，位于 [`internal/kafkadecoy/kafka_test.go`](../internal/kafkadecoy/kafka_test.go)）**：
  - 自动遍历 `internal/kafkadecoy` 下全部非测试生产 `.go` 源文件（`protocol.go`、`recordbatch.go`、`server.go`），使用 `go/parser` + `go/ast.Inspect` 逐节点审查：
    1. 禁止导入 `net/http`、`regexp`、`os/exec`、`internal/engine` 以及除 `internal/scene` 以外的任何外部域名导入路径（并扫描注释杜绝禁止引用）；
    2. 禁止任何出站拨号与默认 HTTP 客户端符号：`Dial`、`DialTimeout`、`DialTCP`、`DialUDP`、`DialIP`、`DialUnix`、`DialContext`、`Dialer`、`DefaultClient`、`DefaultTransport`；
    3. 每次 `go test ./...` 均自动强制执行，从编译与 CI 层面证明**绝对零出站网络拨号**。

### 2.2 精确导出符号、安全常量与 1:1 源码核对表

全部导出符号、常量与结构字段均经 1:1 核对自 [`internal/kafkadecoy/protocol.go`](../internal/kafkadecoy/protocol.go)、[`internal/kafkadecoy/recordbatch.go`](../internal/kafkadecoy/recordbatch.go) 与 [`internal/kafkadecoy/server.go`](../internal/kafkadecoy/server.go)：

#### （1）Kafka 二进制线缆帧编解码（`internal/kafkadecoy/protocol.go`）

| 类别 | 精确导出符号与值 | 安全与协议语义 |
| :--- | :--- | :--- |
| **防 OOM 帧边界常量（2 项）** | `MinFrameLen = 8`、`MaxFrameLen = 64 << 10` (`65536 B` / `64 KiB`)（内部数组与 tagged field 上限 `maxWireArrayItems = 64`、`maxWireTaggedFields = 64`） | `ReadFrame` 先以栈上 `var lenBuf [4]byte` 读满 4 字节大端 `int32` 长度前缀，先验证 `8 <= frameLen <= 65536` **后**才执行 `make([]byte, int(frameLen))`；任何截断或解析失败均立即 `clear(raw)`，成功返回前 `clear(raw[:pos])`，`processFrame` 通过 `defer clear(payload)` 退出即清零 |
| **9 大受支持 API Key 常量** | `APIKeyProduce (0)`、`APIKeyFetch (1)`、`APIKeyListOffsets (2)`、`APIKeyMetadata (3)`、`APIKeyFindCoordinator (10)`、`APIKeyListGroups (16)`、`APIKeySaslHandshake (17)`、`APIKeyApiVersions (18)`、`APIKeySaslAuthenticate (36)` | 全部声明为 `int16`；按 Kafka 协议规范精确区分经典请求头 v0/v1 与 KIP-482 灵活请求头 v2（`ApiVersions v3`、`SaslAuthenticate v2`、`FindCoordinator v3`、`ListGroups v3`）；`client_id` 始终按经典 `INT16` 可空字符串解析 |
| **线缆错误码常量（3 项）** | `ErrNone int16 = 0`、`ErrUnsupportedSaslMechanism int16 = 33`、`ErrUnsupportedVersion int16 = 35` | 未知 API Key 或越界 `ApiVersions` 版本统一返回 Response Header v0 + `ErrUnsupportedVersion (35)` 且零输入反射；不支持的 SASL 机制返回 `ErrUnsupportedSaslMechanism (33)` |
| **哨兵错误（3 项）** | `ErrInvalidFrame`、`ErrFrameTooLarge`、`ErrTruncatedFrame` | 严格拦截超长帧头（如 `1 GiB` OOM 探针）、不足 8 字节短帧、非法 `client_id`/`tag_buffer` 与半包截断 |
| **类型与函数** | `type RequestHeader struct`（5 字段：`APIKey`/`APIVersion`/`CorrelationID`/`ClientID`/`Flexible`）、`type Frame struct`（2 字段：`Header`/`Body`）、`ReadFrame(r *bufio.Reader) (Frame, int, error)`、`EncodeFrame(payload []byte) []byte`、`EncodeRequest(apiKey, apiVersion int16, corrID int32, clientID string, flexible bool, body []byte) []byte` | 内部 `wireReader` 全方法强制边界检查，其中 `readBytesSlice`/`readNullableBytesSlice`/`readCompactBytesSlice` 返回原缓冲子切片以便调用方原地 `clear()` 清零敏感凭据 |

#### （2）Castagnoli CRC32-C RecordBatch v2 编解码器（`internal/kafkadecoy/recordbatch.go`）

| 类别 | 精确导出符号与值 | 安全与协议语义 |
| :--- | :--- | :--- |
| **结构上限与 CRC 算法** | 61 字节固定头（`recordBatchHeaderLen = 61`）、`magic = 2`（KIP-98 Message Format v2）、`maxRecordBatchRecords = 64`、`maxRecordHeaders = 32`、Castagnoli `crc32.MakeTable(crc32.Castagnoli)` | `EncodeRecordBatchV2` 按 Kafka 精确偏移写入 61B 固定头（`[0:8]` `baseOffset`、`[8:12]` `batchLength = len(batch) - 12`、`[12:16]` `partitionLeaderEpoch = 0`、`[16]` `magic = 2`、`[17:21]` BigEndian CRC32-C 覆盖 `batch[21:]`、`[21:23]` `attributes = 0`、`[23:27]` `lastOffsetDelta`、`[27:35]` `baseTimestamp`、`[35:43]` `maxTimestamp`、`[43:51]` `producerId = -1`、`[51:53]` `producerEpoch = -1`、`[53:57]` `baseSequence = -1`、`[57:61]` `recordsCount`），单批总长严限 `<= MaxFrameLen (64 KiB)` |
| **哨兵错误（2 项）** | `ErrInvalidRecordBatch`、`ErrInvalidRecordBatchCRC` | `DecodeRecordBatchV2` 严格强检 `61 <= len(raw) <= 64 KiB`、`magic == 2`、`batchLength == len(raw) - 12`、Castagnoli CRC32-C 精确匹配、`0 <= recordsCount <= 64`、拒绝压缩位非零（`attributes & 0x07 != 0`，杜绝压缩炸弹）、有界 ZigZag Varint（`binary.Varint`）且无尾随垃圾字节；任一错误即刻 `clearRecords` 擦除部分解码数据 |
| **类型与函数** | `type RecordHeader struct`（2 字段：`Key`/`Value`）、`type Record struct`（5 字段：`TimestampDelta`/`OffsetDelta`/`Key`/`Value`/`Headers`）、`type RecordBatchV2 struct`（12 字段：`BaseOffset`/`PartitionLeaderEpoch`/`Magic`/`CRC`/`Attributes`/`LastOffsetDelta`/`BaseTimestamp`/`MaxTimestamp`/`ProducerID`/`ProducerEpoch`/`BaseSequence`/`Records`）、`EncodeRecordBatchV2`、`DecodeRecordBatchV2` | 完整支持生产端 `Produce` 载荷解码与消费端 `Fetch` 合成批次编码 |

#### （3）诱饵服务端与遥测契约（`internal/kafkadecoy/server.go`）

| 类别 | 精确导出符号与值 | 安全与工程语义 |
| :--- | :--- | :--- |
| **运行时边界常量（8 项）** | `DefaultListenPort = 9092`、`DefaultTokenChannel = uint8(39)`、`DefaultMaxConns = 64`、`MaxConnsUpperBound = 64`、`DefaultMaxRequests = 128`、`MaxRequestsUpperBound = 128`、`DefaultIdleTimeout = 15s`、`DefaultConnMaxDuration = 60s` | 信号量硬限 `64` 并发 TCP 连接、单连接上限 `128` 次请求；`armDeadline` 动态推进 `min(IdleTimeout, ConnMaxDuration)` 并通过 `context.AfterFunc` 实现毫秒级停机中断 |
| **配置与服务端类型** | `type MintRequest struct`（5 字段：`IP`/`CampaignID`/`Slot`/`Depth`/`Channel`）、`type IssuedToken struct`（4 字段：`TokenID`/`Slot`/`Channel`/`Depth`）、`type Config struct`（12 字段：`World`/`MaxConns`/`MaxRequests`/`IdleTimeout`/`ConnMaxDuration`/`DelayMin`/`DelayMax`/`TokenChannel`/`SigningKey`/`VerifyToken`/`MintToken`/`OnProbe`）、`DefaultConfig() Config`、`type Server struct`、`New(cfg Config) *Server`、`(*Server).Serve(ctx context.Context, ln net.Listener) error` | `Serve` 停机时先关闭监听器，再用 `defer wg.Wait()` 排空所有在途会话 |
| **遥测结构 `Probe`（精确 24 字段）** | `RemoteAddr`、`IP`、`ClientID`、`ClientSoftware`、`AuthMechanism`、`Username`（`<= 64 B`）、`AuthAttempted`、`AuthPayloadLen`、`WriteAttempted`、`APIKeys`（cap 32）、`RequestCount`、`Topics`（cap 16，单主题 `<= 128 B`）、`TokenIssued`、`IssuedTokens`（cap 16）、`TokenRedeemed`、`TokenFormat`、`TokenEpochLag`、`RedeemedClaims`、`RedeemedChannel`、`RedeemedWorker`、`ForgedToken`、`BytesRead`、`BytesWritten`、`StallMS` | **严格零明文密码与零 SCRAM Proof 字段**（`engine.KafkaProbe` 精确 23 字段同步由 [`internal/engine/kafka_test.go`](../internal/engine/kafka_test.go) 中 `TestKafkaProbeNoPlaintextPasswordField` 反射强审）；仅记录 `AuthPayloadLen` 与清洗后的协议元数据 |

### 2.3 9 大 API 状态机、KIP-511 细节、SASL 内存清零、零持久化与 LIFO `defer`

`Server.handleConn` 与 `dispatchRequest` 实现了高仿真且严格有界的 Kafka Broker 交互闭环：

| API Key | 名称 | 支持版本 | 请求头 / 响应头版本 | 核心行为与安全不变量 |
| :---: | :--- | :---: | :--- | :--- |
| **`18`** | `ApiVersions` | `v0..v3` | `v0..v2` Classic；`v3` ReqHeader v2 / **KIP-511 RespHeader v0（严格无 `tag_buffer`）** | `v3` 提取并清洗 `client_software_name`/`client_software_version` 记入 `Probe.ClientSoftware`；返回 9 项 `supportedAPIVersions`（`v3` 为紧凑数组 + 元素/尾随 `tag_buffer`）；越界版本按 KIP-511 回 `ErrUnsupportedVersion (35)` |
| **`17`** | `SaslHandshake` | `v0..v1` | Classic v0/v1 / RespHeader v0 | 声明并支持 `PLAIN`、`SCRAM-SHA-256`、`SCRAM-SHA-512` 三种机制，重置 `scramStep = 0`；非法机制返回 `ErrUnsupportedSaslMechanism (33)` |
| **`36`** | `SaslAuthenticate` | `v0..v2` | `v0..v1` Classic；`v2` ReqHeader v2 / RespHeader v1 | `processSaslAuthBytes` 截取 `<= 4096 B`（`maxTokenScanBytes`）至 `scratch` 扫描 RFC 4616 `PLAIN`（`[authzid]\x00authcid\x00passwd` 及单 NUL 回退）与 RFC 5802 `SCRAM`（`n={user}` 还原 `=2C`/`,` 与 `=3D`/`=` 并 `clear(unesc)`），随后立即 `defer clear(authBytes)` 与 `defer clear(scratch)` 物理清零；SCRAM 返回无反射确定性 2 步握手（`r={nonce},s={saltB64},i=4096` → `v={verifyB64}`），`saslSessionLifetimeMS = 3600000` |
| **`3`** | `Metadata` | `v0..v8` | Classic / RespHeader v0 | 返回单节点世界品牌 Broker（`node_id=1`、`kafka.{domain}:9092`、`rack={region}`、`cluster_id={slug}-kafka-prod-01`）与 **4 个规范品牌主题**（`{slug}.payments.ledger`、`{slug}.auth.sessions`、`{slug}.cdc.users`、`{slug}.ai.audit-prompts`）；未知主题名记入 `Probe.Topics` 但绝不反射回线缆 |
| **`2`** | `ListOffsets` | `v0..v5` | Classic / RespHeader v0 | `timestamp == -2`（earliest）返回 `syntheticLogStart = 0`，否则返回 `syntheticHighWatermark = 128`（latest）；主题名映射至规范白名单，零反射 |
| **`1`** | `Fetch` | `v0..v11` | Classic / RespHeader v0 | 通过 `buildSyntheticFetchBatch` 构造 2 条品牌化 JSON 事件并打包为合法 **Castagnoli CRC32-C `RecordBatch v2`**；在单会话内通过 `sess.minted[slot]` **幂等签发 3 个 Channel 39 槽位**（`kafka:api_key` → `api_key`、`kafka:service_token` → `service_token`、`kafka:jwt_token` → `jwt_token` HS256 JWT），并嵌入 `exchange_endpoint: "https://{domain}/api/v1/auth/exchange"` 引导跨协议回兑；全响应严格零 OpSec 5 禁词（`ouroboros`/`helios`/`hlk`/`hl_sid`/`hlia`） |
| **`0`** | `Produce` | `v0..v8` | Classic / RespHeader v0（`acks == 0` 静默无回包） | 标记 `probe.WriteAttempted = true`；在 `4096 B` 总预算内通过 `scanAndClearProducePayload` 优先按 `DecodeRecordBatchV2` 解析 `Key`/`Value`/`Headers` 扫描跨通道凭据（解码后立即 `defer clearRecords`），失败则降级至临时清零 `scratch` 扫描并 `defer clear(raw)`；**绝对零磁盘持久化、零跨连接共享存储、零向其他消费端扇出**；`acks != 0` 回 `ErrNone` + `base_offset = 128`（`v1+` 将 `throttle_time_ms` 置于尾部） |
| **`10`** | `FindCoordinator` | `v0..v3` | `v0..v2` Classic；`v3` ReqHeader v2 / RespHeader v1 | 绝不反射客户端请求的 `key`，固定返回品牌 Broker 坐标（`node_id=1`、`kafka.{domain}:9092`） |
| **`16`** | `ListGroups` | `v0..v3` | `v0..v2` Classic；`v3` ReqHeader v2 / RespHeader v1 | 返回 **2 个世界品牌消费组**（`{slug}-billing-consumer`、`{slug}-fraud-scorer`，`protocol_type = "consumer"`） |

- **LIFO `defer` 消除 TCP EOF 遥测竞态**：`handleConn` **先注册 `defer func() { _ = conn.Close() }()`、后注册 `defer func() { OnProbe(probe) }()`**，保证 `Store.RecordKafkaProbe` 在客户端观测到 TCP EOF 之前同步落盘，彻底消除并发和自动化回归中的关连接竞态。

### 2.4 全栈贯通：诱饵投放、CLI、引擎 5 级路径、MITRE ATT&CK、Timeline 与可观测

| 集成平面 | 源码位置 | 精确契约与防伪造保护 |
| :--- | :--- | :--- |
| **`/.env` 第 15 枚诱饵** | [`internal/site/lures.go`](../internal/site/lures.go) | 在原有 14 枚凭据之后新增第 15 枚 `ChannelEnv` 签发槽位 `kafka-sasl`，输出 `KAFKA_BROKERS=kafka.{domain}:9092` 与 `KAFKA_SASL_PASSWORD={kafkaPass}` |
| **Kubernetes Secret 诱饵** | [`internal/site/cloud.go`](../internal/site/cloud.go) | Secret `data` 新增 `kafka_brokers`（Base64 `kafka.{domain}:9092`）与 `kafka_sasl_password`（Base64 `ChannelK8sAPI` 签名 HoneyToken） |
| **`ouroboros serve` CLI** | [`cmd/ouroboros/main.go`](../cmd/ouroboros/main.go) | 新增 `-kafka-listen` 标志（如 `-kafka-listen 0.0.0.0:9092` 或 `:9092`，空值关闭） |
| **引擎记录与 5 级路径优先级** | [`internal/engine/kafka.go`](../internal/engine/kafka.go) | `Store.RecordKafkaProbe(KafkaProbe)`（23 字段 + `TestKafkaProbeNoPlaintextPasswordField`）：路径按 **`/kafka/produce` > `/kafka/fetch` > `/kafka/auth` > `/kafka/metadata` > `/kafka`** 归类，`Method="KAFKA"`、`RouteKind="kafka_decoy"`、UA `kafka-client/{clientTag}`、Channel 39 `scene.ChannelKafka`、跨协议回兑立即晋升 `L4/contain` 并递增 `TotalKafkaProbes` |
| **MITRE ATT&CK 与离线取证** | [`internal/console/app.js`](../internal/console/app.js) / [`internal/forensics/render.go`](../internal/forensics/render.go) | 严格映射 **`T1213`**（Data from Information Repositories）+ 凭据回兑 **`T1078`**，**严格零 `T1530`**（保护全仓 14 项冻结 ATT&CK 目录）；显式 `route_kind`/`method`/`path` 严格优先于 `kafka-client/` UA 兜底，防止伪造 UA 劫持 HTTP 事件触发 `T1213` 或画像误判；离线取证输出专项修复条目 **`[Kafka Broker 与 SASL/ACL 认证加固]`** 与 Sigma `kafka_decoy` / `attack.t1213` |
| **杀伤链时间线** | [`internal/console/timeline.go`](../internal/console/timeline.go) / [`internal/forensics/timeline.go`](../internal/forensics/timeline.go) | 离线/在线双端同构将 `kafka` / `kafka_decoy` 映射至 **`collection`**（`Collection`）阶段，完整追踪 `ChannelKafka` 令牌从 Kafka `Fetch` 签发到下游 HTTP `/api/v1/auth/exchange` 回兑的跨 Worker / 跨协议血缘跳链 |
| **OpenMetrics 与告警** | [`internal/console/metrics.go`](../internal/console/metrics.go) / [`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml) | 新增 Core `#73 ouroboros_kafka_probes_total` (`counter`) 与告警 `#44 OuroborosKafkaDecoyProbed`（`ouroboros_active_defense` 组，`increase(ouroboros_kafka_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`） |

---

## 3. 支柱二（Pillar B）：纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出

### 3.1 Layer-0 离线与零耦合在线双重同构架构

为严格捍卫全仓无环 Import DAG（保持 `internal/forensics` 为 Layer-0 纯 stdlib 叶包、且 `internal/console` 仅依赖 `internal/engine` 而不耦合离线取证包），Ouroboros v7.3.0 在两个平面以完全一致的数据契约与验证基准实现了双端同构 SARIF 2.1.0 引擎：

| 维度 | 离线引擎（[`internal/forensics/sarif.go`](../internal/forensics/sarif.go)） | 在线引擎（[`internal/console/sarif.go`](../internal/console/sarif.go)） |
| :--- | :--- | :--- |
| **包层级与导入边界** | **Layer-0 纯 stdlib 叶包**（零内部包导入） | **仅依赖 stdlib + `internal/engine`**（零 `internal/forensics` 耦合） |
| **导出常量（7 项一致）** | `SARIFVersion = "2.1.0"`、`SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"`、`SARIFMediaType = "application/sarif+json; charset=utf-8"`、`SARIFProductVersion = "v7.3.0"`、`SARIFSemanticVersion = "7.3.0"`、`SARIFSchemaVersion = "ouroboros-sarif-v1"`、`MaxSARIFResults = 1024` | 完全一致 |
| **导出类型（23 个结构）** | `SARIFLog`、`SARIFRun`、`SARIFTool`、`SARIFToolDriver`、`SARIFRule`、`SARIFReportingConfiguration`、`SARIFRuleProperties`、`SARIFTaxonomy`、`SARIFTaxon`、`SARIFInvocation`、`SARIFInvocationProperties`、`SARIFRunProperties`、`SARIFResult`、`SARIFMessage`、`SARIFMultiformatMessage`、`SARIFLocation`、`SARIFPhysicalLocation`、`SARIFArtifactLocation`、`SARIFRegion`、`SARIFLogicalLocation`、`SARIFReportingDescriptorReference`、`SARIFToolComponentReference`、`SARIFResultProperties` | 完全一致 |
| **核心导出函数 / 错误** | `BuildSARIF(rep Report, tl TimelineReport) SARIFLog`、`RenderSARIF(rep Report, tl TimelineReport) ([]byte, error)`、`ValidateSARIF(raw []byte) error`、`ErrSARIFInvalid` | `BuildSARIFFromSnapshot(snap engine.Snapshot, campaignFilter string) SARIFLog`、`RenderSARIFFromSnapshot(snap engine.Snapshot, campaignFilter string) ([]byte, int, error)`、`(*Console).SetSARIFRateLimit(limit int, window time.Duration)` |
| **`runs[0].properties.source`** | `"forensics_offline"` | `"console_live"` |
| **`OURO-003` 自主度判定** | `assessOfflineAgentProfile` 以与引擎完全相同的 5 组加权得分（`AutonomyScore >= 60`）与 5 原型优先级离线同构判定 | 直接调用 `engine.ClassifyAgentProfiles(snap, filter)` 获取实时画像判定 |
| **跨端强校验保证** | `RenderSARIF` 输出 100% 通过 `forensics.ValidateSARIF` | `RenderSARIFFromSnapshot` 输出同样 100% 通过 `forensics.ValidateSARIF`（经 `sarif_test.go` 与 `ouroboros-sim -sarif` 逐次强制交叉核验） |

### 3.2 8 条规范检测规则（`OURO-001`..`OURO-008`）、14 项冻结 ATT&CK 与确定性契约

#### （1）`runs[0].tool.driver.rules` 固定顺序 8 条规范规则

| `ruleIndex` | `id` | `name` | `level` | `problem.severity` | `security-severity` | `precision` | 触发来源与主动防御含义 |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `0` | **`OURO-001`** | `multi_worker_correlation` | `error` | `error` | **`9.5`** | `very-high` | 跨 Worker 零 Cookie HoneyToken 兑现关联，确认多节点协同蜂群（建议 `L4 contain`） |
| `1` | **`OURO-002`** | `deep_loop_engaged` | `error` | `error` | **`9.0`** | `very-high` | 攻击者进入深度 `>= 4` 的确定性因果迷宫循环 |
| `2` | **`OURO-003`** | `autonomous_ai_agent_detected` | `error` | `error` | **`9.2`** | `high` | 离线/在线同构 5 维自主度评分达到 `>= 60/100`，判定为自主进攻型 AI 智能体 |
| `3` | **`OURO-004`** | `stateful_chain_pivot` | `error` | `error` | **`8.0`** | `very-high` | 跨越状态化因果链或跨协议横向移动（如凭证换权、密钥轮换、横向跳链） |
| `4` | **`OURO-005`** | `honeytoken_redeemed` | `warning` | `warning` | **`7.5`** | `very-high` | HMAC 签名的合成 HoneyToken 在 HTTP、云控面或 14 路非 HTTP 诱饵中被主动回兑 |
| `5` | **`OURO-006`** | `exploit_probe_captured` | `warning` | `warning` | **`6.8`** | `high` | 捕获高交互线缆诱饵探测、控制面探针或伪造凭据提交 |
| `6` | **`OURO-007`** | `honeytoken_issued` | `note` | `recommendation` | **`3.5`** | `high` | 诱饵响应向探测方签发确定性合成 HoneyToken 以追踪后续血缘 |
| `7` | **`OURO-008`** | `recon_lure_hit` | `note` | `recommendation` | **`3.0`** | `medium` | 客户端访问侦察诱饵或 AI 发现陷阱（如 `/.env`、`/.git`、OpenAPI、C8 Agent Trap） |

#### （2）14 项冻结 MITRE ATT&CK v15.1 Taxonomy 与确定性不变量

- **14 项冻结 Taxonomy**：`runs[0].taxonomies[0]` 固定声明 `name = "MITRE ATT&CK"`、`version = "15.1"`、`organization = "MITRE"`，按冻结顺序承载全部 14 项主动防御技术节点（含 `T1213`、`T1078`、`T1090`、`T1530` 等），每条 `result.taxa` 引用均严格校验 `index` 与 `id` 一致及 `toolComponent.index == 0`；
- **确定性去重、排序与截断**：
  - 双指纹：`partialFingerprints["primaryLocationLineHash"]` 与 `partialFingerprints["ouroborosFindingFingerprint/v1"]` 均为 SHA-256 截断 16 字节（32 位小写十六进制），按 `ouroborosFindingFingerprint/v1` 确定性去重；
  - 四键确定性排序：`sarifLevelRank DESC`（`error > warning > note`）→ `properties.campaignId ASC` → `ruleId ASC` → `partialFingerprints["ouroborosFindingFingerprint/v1"] ASC`；
  - 截断保护：超过 `MaxSARIFResults = 1024` 条时确定性截断并置位 `runs[0].properties.truncated = true`；
- **相对路径净化与安全编解码**：
  - `buildSARIFArtifactURI` 将所有诱饵目标归一化为无穿越、无协议头、无控制字符的相对 URI `decoy/{proto}/...`（如 `decoy/kafka/produce`、`decoy/http/.env`），段数上限 `8`、单段上限 `64 B`、总长上限 `256 B`，`region.startLine >= 1`；
  - 逻辑位置固定为 `ouroboros/campaign/{cid}/worker/{wid}`（`kind = "module"`）；
  - 全部 11 类 JSON 数组字段（`runs`、`rules`、`taxonomies`、`taxa`、`invocations`、`results`、`locations`、`logicalLocations`、`protocols`、`mitreTechniques`、`tags`）均初始化为非 `nil` 切片，**严格序列化为 `[]` 而永不为 `null`**；
  - 编码使用 `json.NewEncoder` 2 空格缩进 + `SetEscapeHTML(false)` + 尾随 LF `\n`，保证逐字节确定性；
- **`ValidateSARIF(raw []byte) error` 严格校验**：单文档零尾随垃圾、大小上限 `32 MiB`、深度递归拒绝任何 `null` 数组、强检 `$schema`/`version`、8 条有序规则、14 项有序 MITRE taxa、`executionSuccessful == true`、合法 UTC 时间戳、`source` 仅限 `forensics_offline`/`console_live`、相对 URI 安全字符集、`startLine >= 1`、十六进制指纹、`autonomyScore in [0..100]`、`frictionLevel in [0..3]`、`estAdcr` 非 `NaN`/`Inf` 及 `results <= 1024`。

### 3.3 第 12 种离线取证格式与 `ouroboros-evidence-v1` 6/7 载荷冻结契约

- **`ouroboros forensics -format sarif`（第 12 种离线格式）**：
  - 全量支持 12 种确定性格式：`markdown`、`json`、`sigma`、`iocs-csv`、`timeline`、`timeline-json`、**`sarif`**、`cef`、`syslog`、`splunk-hec`、`ecs`、`bundle`；
  - 支持 `-campaign {id}` 精确按战役过滤，并将过滤条件同步写入 `runs[0].properties.campaignFilter` 与 `invocations[0].properties.campaignFilter`。
- **`ouroboros-evidence-v1` 载荷严格冻结不变**：
  - `ouroboros forensics -format bundle` 与 `GET|HEAD /control/incident-bundle.tar.gz` 严格维持既有 **6/7 载荷文件契约**（`forensics-report.json`、`forensics-report.md`、`iocs.csv`、`sigma-rules.yml`、`timeline.json`、`timeline.md`、`MANIFEST.json` + 可选 `SIGNATURE.hmac`），**100% 保持既有 `ouroboros verify-evidence` 链路与归档哈希契约向后兼容**；SARIF 2.1.0 通过专属离线 `-format sarif` 与专属在线 `/control/export/sarif.json` 独立交付。

---

## 4. 第 22 控制面端点 `GET|HEAD /control/export/sarif.json`、Console UI `OUROBOROS v7.3` 与生态接入

### 4.1 `GET|HEAD /control/export/sarif.json` 6 级安全流水线（`internal/console/sarif.go`）

`Console.ServeHTTP` 将 `/control/export/sarif.json`（与 `/control/agent-profiles`、`/control/mitigations`、`/control/incident-bundle.tar.gz` 一并）置于全局 `r.Method != GET` 门禁**之前**独立分派，既原生支持 `HEAD` 预检，又严格保障 `HEAD /control/cluster` 等旧端点继续返回 `405`：

1. **Method 门禁**：仅放行 `GET` 与 `HEAD`，其余返回 `405 Method Not Allowed` + `Allow: GET, HEAD`（零 SARIF 响应头）；
2. **请求卫生门禁**：拒绝 `r.URL.ForceQuery`（裸 `?`）、`r.URL.IsAbs()`、`r.URL.RawPath != ""`、非零 `ContentLength` 或任何 `TransferEncoding`，返回 `400 Bad Request`；
3. **Pre-Auth 严格前置**：在限流、查询解析与 ETag 暴露**之前**执行 `c.authorize(w, r)`（常时间 SHA-256 Bearer + 同源校验），未授权直接 `401`/`403`（零限流配额与 ETag 侧信道泄露）；
4. **独立零 Goroutine 固定窗口限流器**：`c.sarifLimiter` 默认 **`60 req / 10s`**（可通过 `SetSARIFRateLimit(limit, window)` 覆盖，非正值自动回落默认），超限返回 `429 Too Many Requests` + `Retry-After: 1`（`HEAD` 严格空体、`GET` 返回 `{"error":"rate_limit_exceeded"}`）；
5. **零正则字节级查询校验（`parseSARIFQuery`）**：仅接受空查询或单一 `?campaign={id}`（总长 `<= 160 B`）；逐字节拒绝控制字符 `<= 0x20`、`>= 0x7f` 与 `?`、`;`、`%`、`+`、`&` 及多等号，再经 `isValidCampaignFilter` 校验字符集，非法即 `400`；
6. **单快照 + 查询域弱 ETag `304` + 严格 `GET 200` 计数**：基于 `"campaign=" + filter` 的 SHA-256 前 8 字节构造查询作用域弱 ETag `W/"sarif-v1-{qhash8}-{snapStamp}"`，单次调用 `Store.SnapshotSince(priorSnap)`：未变更即返回 `304 Not Modified`；变更时运行 `RenderSARIFFromSnapshot(snap, campaignFilter)`，写入 `Content-Type: application/sarif+json; charset=utf-8`、`Content-Disposition: attachment; filename="ouroboros-active-defense.sarif.json"`、`Content-Length` 与 **`X-Ouroboros-SARIF-Results`**；**严格仅在 `GET 200` 写出正文后递增 `#74 ouroboros_sarif_exports_total`**（`HEAD`、`304`、`400`/`401`/`403`/`405`/`429` 绝不递增）。

### 4.2 Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块与 `page.html` 零外链红线

经逐字核验 [`internal/console/page.html`](../internal/console/page.html)、[`internal/console/app.js`](../internal/console/app.js) 与 [`internal/console/console_test.go`](../internal/console/console_test.go)：

- **页面标题与协议面扩展**：
  - 标题与页脚统一升级为 `衔尾蛇 · 主动防御观测台 · OUROBOROS v7.3`；
  - 总览协议条扩展至 **24 张协议卡**，新增 **「Kafka Broker 线缆诱饵」**（副标题 `RecordBatch v2 · SASL/Fetch/Produce · ChannelKafka`）；
  - 5 层攻击拓扑图谱与杀伤链时间线扩展至 **28 规范协议**（`AG_PROTO_LABELS.kafka = "Kafka Broker"`），严格维持 **14 项冻结 MITRE ATT&CK** 目录；
  - 「边界与 Sink」规则页新增 `SARIF 2.1.0 安全报告导出` 条目（`GET|HEAD /control/export/sarif.json (OASIS SARIF 2.1.0 · ouroboros-sarif-v1 · ETag 304)`），`OpenMetrics 指标端点` 更新为 `(74 族 / 80 序列)`。
- **第 5 处严格 CSP 审计模块承载 `#exportSARIF`（维持 7 处严格 CSP 审计模块与 `page.html` 零外链红线）**：
  - 顶部操作栏新增按钮 **`#exportSARIF`**（`type="button"`, `class="secondary"`, 默认 `hidden`，文案 **「`导出 SARIF 2.1.0`」**），仅在 Live 鉴权就绪时显示并可点击；
  - 导出逻辑 `exportSARIFReport()` 直接内聚于第 5 处严格 CSP 审计模块（`// === BEGIN EVIDENCE & SIEM MODULE ===` .. `// === END EVIDENCE & SIEM MODULE ===`），通过 `fetch("/control/export/sarif.json", {headers: {Authorization: "Bearer " + key}, cache: "no-store", credentials: "omit", redirect: "error"})` 获取报告、读取 `X-Ouroboros-SARIF-Results` 响应头，并通过 `URL.createObjectURL(blob)` 触发下载 `ouroboros-active-defense.sarif.json`（处理 `401` 重登录与 `429` 限流提示）；
  - `TestConsoleAuthCSPAndBoundaries` 自动化静态强审确认：`page.html` 与第 5 处模块代码**绝对零 `http://`/`https://`（包括绝不在 `app.js` 硬编码外部 SARIF `$schema` URL）、零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零内联事件**。

### 4.3 OpenMetrics 新增指标（94 族 / 100 序列）、Doctor（74 族）与告警（45 条）

- **OpenMetrics 新增核心指标族（Core 74 族 / 80 序列 + Edge 20 族 / 20 序列 = 94 族 / 100 序列，严格零高基数标签）**：
  - `#73 ouroboros_kafka_probes_total`（`counter`）：`Total Apache Kafka binary wire-protocol decoy probes recorded.`
  - `#74 ouroboros_sarif_exports_total`（`counter`）：`Total OASIS SARIF 2.1.0 active-defense security reports exported via the observer console.`（严格仅 `GET 200` 递增）
  - `ouroboros doctor` 同步升级 `doctor.Version = "v7.3.0"` 与 `DefaultExpectedMetricFamilies = 74`。
- **Prometheus 新增告警规则（[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml)，共 45 条 = 26 + 9 + 10）**：
  - `#44 OuroborosKafkaDecoyProbed`（`ouroboros_active_defense` 组，26 条）：`increase(ouroboros_kafka_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`，`component: ouroboros_core`；
  - `#45 OuroborosSARIFExported`（`ouroboros_telemetry_health` 组，9 条）：`increase(ouroboros_sarif_exports_total[5m]) > 0`，`for: 0m`，`severity: info`，`component: ouroboros_core`。

### 4.4 CLI 实战与 GitHub Code Scanning / DefectDojo / GitLab 接入示例

```bash
# 1. 启动带 Apache Kafka 线缆诱饵 (-kafka-listen) 的 Ouroboros v7.3.0
./ouroboros serve \
  -listen 0.0.0.0:8080 \
  -kafka-listen 0.0.0.0:9092 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key

# 2. 离线将 JSONL/OCSF 遥测日志导出为 OASIS SARIF 2.1.0（第 12 种离线格式，支持按战役筛选）
./ouroboros forensics \
  -in ./ouroboros-ocsf.jsonl \
  -format sarif \
  -campaign c-kafka-01 \
  -out ./ouroboros-offline.sarif.json

# 3. 在线 HEAD 预检、GET 导出实时 SARIF 2.1.0 并检查 X-Ouroboros-SARIF-Results 与弱 ETag 304
curl -I -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/sarif.json"

curl -fsS -D ./sarif-headers.txt \
  -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/sarif.json" \
  -o ./ouroboros-live.sarif.json
grep -iE '^(etag|x-ouroboros-sarif-results|content-type):' ./sarif-headers.txt

# 4. 推送至 DefectDojo (SARIF Scan Importer)
curl -fsS -X POST "https://defectdojo.internal/api/v2/import-scan/" \
  -H "Authorization: Token ${DEFECTDOJO_API_TOKEN}" \
  -F "scan_type=SARIF" \
  -F "engagement=${DEFECTDOJO_ENGAGEMENT_ID}" \
  -F "active=true" \
  -F "verified=true" \
  -F "file=@./ouroboros-live.sarif.json"
```

在 **GitHub Actions（GitHub Code Scanning）** 或 **GitLab CI** 定期安全巡检流水线中直接上传：

```yaml
# GitHub Actions: 将 Ouroboros SARIF 2.1.0 发现上传至 GitHub Security / Code Scanning
- name: Upload Ouroboros Active-Defense SARIF 2.1.0
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./ouroboros-live.sarif.json
    category: ouroboros-active-defense
```

```yaml
# GitLab CI: 离线生成并归档 SARIF 2.1.0 制品供安全分析器与 SIEM 消费
ouroboros-sarif-export:
  stage: security
  script:
    - ./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format sarif -out ./ouroboros-active-defense.sarif.json
  artifacts:
    when: always
    paths:
      - ouroboros-active-defense.sarif.json
```

---

## 5. v7.3.0 真机验证、Fuzz 与性能基准实测汇总

全部实测采集自无并发干扰的当前宿主机（`go1.24.3 linux/amd64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **静态检查与全仓竞态测试** | `go vet ./... && go test -race -count=1 ./...` | **38/38** 有测 Go 包全绿 PASS（含新增包 #38 `internal/kafkadecoy` 及 AST 零出站连接测试、`internal/engine` Kafka 遥测与无明文密码反射审计、`internal/forensics` 离线 SARIF 2.1.0 与 `ValidateSARIF`、`internal/console` 第 22 端点与第 5 处 CSP 模块 `#exportSARIF` 强审、`internal/doctor` 74 族、`internal/adversary` 13 路有线、`cmd/ouroboros*`） |
| **Bench #76 (`kafkadecoy`)** | `BenchmarkKafkaWireSession-4` (`-benchtime=100ms`) | `1,074` 迭代、**`93,525 ns/op` (`93.53 µs/op`)**、`31,982 B/op`、`189 allocs/op`（经 `net.Pipe` 完整执行 `ApiVersions v3` → `SaslHandshake PLAIN` → `SaslAuthenticate v2` 跨通道回兑 + `clear()` 清零 → `Metadata v8` → `Fetch v11` 返回 Castagnoli CRC32-C RecordBatch v2 携带 Channel 39 `api_key`/`service_token`/`jwt_token`，零出站连接） |
| **Bench #77 (`forensics`)** | `BenchmarkForensicsRenderSARIF-4` (`-benchtime=100ms`) | `44` 迭代、**`2,623,771 ns/op` (`2.62 ms/op`)**、**`87.92 MB/s`**、`2,114,143 B/op`、`6,128 allocs/op`（对 16 场跨协议战役 `Report` + `TimelineReport` 完整构建、去重排序并确定性编码 OASIS SARIF 2.1.0 文档且全量通过 `ValidateSARIF`） |
| **Fuzz #45 (`kafkadecoy`)** | `FuzzKafkaWireFrameAndRecordBatch` (`internal/kafkadecoy/fuzz_test.go`) | 覆盖全 9 API 线缆会话、SCRAM-SHA-256 两步握手、畸形 `RecordBatch v2`（CRC32-C 校验、压缩位拦截、ZigZag Varint 截断）、超大 `1 GiB` 帧头 OOM 探针、未知 API Key 与无套接字 `handleConn` 状态机：强制断言读长与字段截断边界、零负计数、零 OpSec 5 词泄露与零 panic |
| **Fuzz #46 (`forensics`)** | `FuzzForensicsSARIFRenderAndValidate` (`internal/forensics/fuzz_test.go`) | 覆盖畸形 JSONL/OCSF 混合输入、路径穿越（`../../etc/passwd?password=...`）、控制字符注入与任意随机字节直投 `ValidateSARIF`：强制断言 `RenderSARIF` 逐字节确定性、尾随 LF、零 NUL 字节、100% 通过 `ValidateSARIF` 与零 panic |
| **`ouroboros-sim` 31 专项** | `ouroboros-sim -json`（默认 16×3 全开 31/31） | **`PASS`**、`1,504` 请求 `0` 失败、`0` `429`/`421`、**`311.33 ms`**（**`4,830.94 req/s`**）、P50 `447 µs`、活跃堆 `16.51 MiB`、**`kafka_checks_passed=16/16`**（Kafka Wire 跨协议回兑 + RecordBatch v2 CRC32-C + Channel 39 签发 + `#73` 核验）、**`sarif_checks_passed=16/16`**（`/control/export/sarif.json` 6 级安全流水线 + `forensics.ValidateSARIF` 跨端强审 + `ETag 304` + `?campaign=` + 仅 `GET 200` 递增 `#74` 核验）、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=30,883,368`、**`avg_est_adcr=4,344.13×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 13 路有线 + C8） | **`PASS` Grade `A+`**、**`93.01 ms`**、`version=v7.3.0`、`attack_recall=1.0000`、`benign_fpr=0.0000`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (13/13)`**（含第 13 路 Apache Kafka 实网回兑）、`mttd=1.30 ms`、`mttc=8.12 ms`、`avg_est_adcr=1,651.01×`、`est_attacker_tokens_burned=385,162`、离线取证 `311` 条记录 `0` 错误、**`13` 项 ATT&CK / `30` 实兑通道**（含 `"kafka"`） |

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **v7.2.0 纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy`, Channel 38）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `/control/agent-profiles`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `/control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`）与密码学签名事件取证归档包（`ouroboros-evidence-v1`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- `ouroboros-bridge` 全量 9 枚子命令与 `ouroboros-sim` **35 项快测（含 `-modbus`/`-navigator`）**指南详见 [Bridge 与 Sim 指南](bridge.md)。
- 欺骗面全景、**42 通道 HoneyToken**、**15 路解耦线缆诱饵（+ SSH 共 16 路）**、**C1..C9 HTTP 诱饵面**与多形态 MTD 窗口详见 [欺骗面与因果循环设计](deception-design.md) 与 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen` 与 `forensics -format attack-navigator|sarif` 共 **13 种离线取证格式**）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5 零出站连接 AST 静态证明、MBAP/RecordBatch v2 与 NATS 先检后分配防 OOM/CRC32-C、SASL/`CONNECT` 内存清零、`ValidateAttackNavigator`/`ValidateSARIF` 强审、`page.html` 零外链 CSP 审计与 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
