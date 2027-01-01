# Ouroboros v6.3.0 gRPC / HTTP/2 诱饵与杀伤链时间线手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v6.3.0** 两大核心能力支柱的权威工程参考手册。文中全部导出类型、结构体字段、安全上限常量、RFC 线缆状态机规则、Schema 键名、HTTP 流水线阶段、CLI Flags、Prometheus 指标与告警、Console UI 契约与真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **33/33 有测试覆盖 Go 包**、**5 枚零依赖 CLI (`v6.3.0`)**、**34 HoneyToken 通道**、**9 路解耦有线诱饵（+ SSH 共 10 路非 HTTP 有线诱饵）**、**63 Core (69 序列) + 20 Edge (20 序列) = 83 OpenMetrics 族 / 89 序列**、**35 条 Prometheus 告警**、**14 项 MITRE ATT&CK**、**36 个原生 Go `func Fuzz*`（跨 23 包）**、**24 包 / 67 项微基准**、**21 项 `ouroboros-sim` 专项快测**、**Console UI `OUROBOROS v6.3`（19 协议卡 + 23 协议攻击图谱 + 杀伤链时间线）**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一：纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆级诱饵（`internal/grpcdecoy`, 第 33 包 + Channel 34 `ChannelGRPC`）**：零 `golang.org/x/net/http2`、零 `google.golang.org/grpc`、零 `google.golang.org/protobuf`、零 `internal/engine`、零 `regexp`、零 `os/exec`，从裸 TCP 字节流完整实现 RFC 7540/9113 h2c 帧状态机、RFC 7541 Appendix B 256 符号 512 节点扁平二叉树 Huffman 编解码器、双防炸弹有界动态表、抗压缩炸弹 5 字节 gRPC 长度前缀帧、防死锁 `ServerReflectionInfo` 双向流即时回包、4 个世界品牌化规范服务与未知 RPC `grpc-status: 12` 零反射应答；跨 5 个 HTTP/2 元数据头与 Protobuf 递归 UTF-8 字符串捕获并回兑跨通道 HoneyToken，幂等签发 **Channel 34 (`grpc`)** 凭据；与 `/.env` / K8s Secret 诱饵面、`cmd/ouroboros serve -grpc-listen`、Core `#63 ouroboros_grpc_probes_total`、`#35 OuroborosGRPCDecoyProbed`、Doctor `DefaultExpectedMetricFamilies = 63`、`ouroboros-sim` 21 专项与 `adversary` `9/9` 解耦有线诱饵全面贯通（Bench #66 `BenchmarkGRPCWireRPC` **`56.21 µs/op`**、Fuzz #35 `FuzzGRPCH2FrameAndHPACK`）；
2. **支柱二：离线 + 在线攻击杀伤链与 HoneyToken 血缘时间线（`ouroboros-timeline-v1`）**：以 100% 同构的确定性 JSON Schema（`TimelineReport` / `TimelineMeta` / `KillChainEvent` / `TokenLineage` JSON 键 `"lineages"` / `TokenHop` / `PhaseSummaryEntry` 按 **9 个规范杀伤链阶段**固定顺序输出），同步落地离线取证侧（`internal/forensics/timeline.go` + `ouroboros forensics -format timeline|timeline-json`，支持伴随信号合并、`mint -> relay -> redeem` 多跳血缘、离线金丝雀缺失签发重建与全量 Markdown 防注入转义）与在线只读观测台侧（`internal/console/timeline.go` + `GET /control/timeline`，前置 `authorize` `401`/`403` 零泄露 → 零 goroutine `120 req/10s` 限流 `429` → 零正则 `campaign`/`limit` 强校验 `400` → 查询域弱 ETag `304`，并在环形事件缓冲覆盖后仍依托 `CampaignSummary.Tokens` 保留源头 Worker 与通道），并配套 Console UI **`OUROBOROS v6.3`** 严格 CSP 零 `innerHTML` 的「杀伤链时间线」标签页（实时 API + 离线 ARTEX 16 步回放实时投影，Bench #67 `BenchmarkConsoleTimeline` **`190.76 µs/op`**、Fuzz #36 `FuzzConsoleTimelineQuery`）。

---

## 1. v6.3.0 两大支柱架构总览与端到端时序

现代云原生微服务的内部东西向流量大量建立在 gRPC / HTTP/2 之上：自主进攻 Agent（如 ARTEX 多 Worker 蜂群）在攻入 `/.env` 或 K8s Secret 后，常规下一步就是对微服务网格端口（如 `50051`）调用 `grpc.health.v1.Health/Check`、借助 `ServerReflection` 枚举服务列表，再以窃取的 Bearer / API Key 调用 `TokenService` / `VaultService` / `LedgerService` 获取更高权限凭据。与此同时，在全栈跨 23 类协议与 34 个 HoneyToken 通道的高频攻防中，蓝队与 SOC 既需要离线审计归档日志、也需要在线实时观测「攻击者每一步沿着 9 阶段杀伤链如何推进、每枚 HoneyToken 如何在跨 Worker 与跨协议间完成 `mint -> relay -> redeem`」。

Ouroboros v6.3.0 以两大纯 Go 零依赖支柱补齐「**云原生微服务 gRPC/h2c 东西向诱捕 → 跨协议 Channel 34 闭环归因 → 离线 + 在线同构 `ouroboros-timeline-v1` 杀伤链与血缘时间线**」：

```mermaid
flowchart LR
    subgraph Lures["HTTP / K8s 诱饵投放面 (internal/site)"]
        ENV["GET /.env (GRPC_ENDPOINT + GRPC_AUTH_TOKEN, ChannelEnv slot grpc-endpoint)"]
        K8S["K8s Secret (grpc_endpoint + grpc_auth_token, 复用 ChannelK8sAPI rawTok)"]
    end

    subgraph PillarA["支柱一: 纯 Go gRPC / h2c 诱饵 (internal/grpcdecoy, 包 #33)"]
        H2["RFC 7540/9113 h2c 帧状态机 (24B 前言 / SETTINGS / PING / WINDOW_UPDATE / CONTINUATION)"]
        HPACK["RFC 7541 HPACK + 512 节点扁平二叉树 Huffman + 有界动态表 (4096B / 64 条)"]
        PROTO["5B gRPC 帧 (防压缩炸弹) + Protobuf 递归串提取 + 4 世界品牌服务 & Bidi Reflection"]
        H2 --> HPACK --> PROTO
    end

    subgraph Engine["因果状态机与遥测总线 (internal/scene + internal/engine)"]
        CH34["scene.ChannelGRPC = 34 (grpc) + EpochWindow 跨通道验真"]
        REC["Store.RecordGRPCProbe (route_kind=grpc_decoy, STIX grpc-decoy, Sigma T1213/T1078)"]
        LOG["异步双格式 Sink (JSONL / OCSF v6.3.0) + Ring Buffer + CampaignSummary.Tokens"]
        PROTO -->|"LIFO defer OnProbe"| REC
        CH34 --> REC --> LOG
    end

    subgraph PillarB["支柱二: 离线 + 在线杀伤链与血缘时间线 (ouroboros-timeline-v1)"]
        OFF["internal/forensics/timeline.go (ouroboros forensics -format timeline / timeline-json)"]
        ON["internal/console/timeline.go (GET /control/timeline: 401 -> 429 -> 400 -> 304 ETag)"]
        UI["Console UI OUROBOROS v6.3 (63 族/69 序列 · 19 协议卡 · Timeline Tab 零 innerHTML)"]
        MET["#63 ouroboros_grpc_probes_total & #35 OuroborosGRPCDecoyProbed & Doctor 63 族"]
        LOG -->|"离线 JSONL/OCSF"| OFF
        LOG -->|"单次 SnapshotSince (抗环形覆盖)"| ON --> UI
        REC --> MET
    end

    ENV --> H2
    K8S --> H2
```

### 1.1 跨协议 gRPC 双向反射诱捕、Channel 34 回兑与时间线投影时序

```mermaid
sequenceDiagram
    participant W1 as "攻击 Worker 1 (HTTP 侦察)"
    participant Site as "Ouroboros HTTP 诱饵面 (internal/site)"
    participant W2 as "攻击 Worker 2 (gRPC / h2c 客户端)"
    participant GRPC as "grpcdecoy.Server (-grpc-listen :50051)"
    participant Engine as "engine.Store (Ch 34 + OCSF v6.3.0)"
    participant W3 as "攻击 Worker 3 (HTTP 换权)"
    participant Ops as "蓝队 / Console v6.3 & Forensics CLI"

    W1->>Site: "GET /.env"
    Site-->>W1: "GRPC_ENDPOINT=grpc.{domain}:50051 + GRPC_AUTH_TOKEN={Ch1 env 令牌}"
    W2->>GRPC: "24B ClientPreface + SETTINGS + Stream 1 HEADERS/DATA (/grpc.health.v1.Health/Check)"
    GRPC-->>W2: "Server SETTINGS (HEADER_TABLE_SIZE=0) + SETTINGS ACK + 0x08 0x01 SERVING + grpc-status: 0"
    W2->>GRPC: "Stream 3 HEADERS (无 END_STREAM) + DATA (ServerReflectionRequest list_services)"
    Note over GRPC: "双向流防死锁: 收到完整 5B 消息立即写出响应 HEADERS + DATA, 无需等待客户端 END_STREAM"
    GRPC-->>W2: "HEADERS + DATA (ServerReflectionResponse 广告 4 规范世界服务)"
    W2->>GRPC: "Stream 3 DATA/HEADERS (END_STREAM)"
    GRPC-->>W2: "Trailers HEADERS (END_STREAM, grpc-status: 0)"
    W2->>GRPC: "Stream 5 HEADERS (authorization: Bearer {Ch1 令牌}) + DATA (/{pkg}.secrets.v1.VaultService/GetSecret)"
    GRPC->>Engine: "VerifyToken 验签 Ch1 + MintToken 幂等签发 Ch34 (slot grpc:vault)"
    GRPC-->>W2: "HEADERS + DATA (VaultServiceResponse 含 Ch34 令牌) + Trailers (grpc-status: 0)"
    W2->>GRPC: "GOAWAY (NO_ERROR)"
    Note over GRPC,Engine: "LIFO defer 保证 OnProbe -> RecordGRPCProbe 在 TCP EOF 前同步落盘"
    GRPC->>Engine: "RecordGRPCProbe (grpc_decoy, L4/contain, TotalGRPCProbes++, T1213+T1078)"
    W3->>Site: "POST /api/v1/auth/exchange (Bearer {Ch34 grpc 令牌})"
    Site->>Engine: "跨 Worker + 跨协议回兑 (grpc -> http, multi_worker_correlation)"
    Ops->>Engine: "GET /control/timeline?campaign={id}&limit=200 (Bearer)"
    Engine-->>Ops: "200 OK + ETag W/timeline-v1-{qhash}-{snapStamp} (ouroboros-timeline-v1 含 mint->redeem 跨协议血缘)"
    Ops->>Ops: "ouroboros forensics -in telemetry.ocsf.jsonl -format timeline|timeline-json"
```

---

## 2. 支柱一：纯 Go gRPC / HTTP/2 Cleartext (h2c) 线缆诱饵（`internal/grpcdecoy`, 第 33 包）

`internal/grpcdecoy` 是 Ouroboros v6.3.0 新增的第 **33** 个 Go 包，严格位于单向无环 Import DAG 的独立有线诱饵层：
- **严格零外部依赖红线**：`go list -f '{{.Imports}}' ./internal/grpcdecoy` 仅允许 Go 1.22 标准库 + `github.com/chuali-zi/Ouroboros/internal/scene`；**零** `golang.org/x/net/http2`、**零** `google.golang.org/grpc`、**零** `google.golang.org/protobuf`、**零** `internal/engine`、**零** `regexp`、**零** `os/exec`（含注释零出现）。
- **独立并行编译**：包内本地定义 `const DefaultTokenChannel uint8 = 34`，同时与 `internal/scene` 中的 `scene.ChannelGRPC uint8 = 34`（`"grpc"`）保持 1:1 语义一致。

### 2.1 导出常量、错误哨兵、结构体与函数完整契约

源码位于 [`internal/grpcdecoy/frame.go`](../internal/grpcdecoy/frame.go)、[`internal/grpcdecoy/proto.go`](../internal/grpcdecoy/proto.go) 与 [`internal/grpcdecoy/server.go`](../internal/grpcdecoy/server.go)：

#### 核心安全上限与协议常量

| 常量名 | 精确值 | 工程作用与抗滥用边界 |
| :--- | :--- | :--- |
| `DefaultTokenChannel` | `uint8 = 34` | 与 `scene.ChannelGRPC` 对齐的默认 gRPC 诱饵签发通道编号 |
| `ClientPreface` | `"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"` | RFC 7540 §3.5 强制 24 字节客户端连接前言；不匹配即回 `GOAWAY(PROTOCOL_ERROR)` 并断连 |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 并发 TCP 连接信号量默认值与硬上限 |
| `DefaultMaxFrames` / `MaxFramesUpperBound` | `128` / `512` | 单连接最多处理的客户端 HTTP/2 帧数，防无限控制帧洪泛 |
| `DefaultMaxStreams` / `MaxStreamsUpperBound` | `32` / `128` | `SETTINGS_MAX_CONCURRENT_STREAMS` 广播值及单连接同时活跃流硬上限（超限回 `RST_STREAM(REFUSED_STREAM)`） |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15s` / `60s` | 单次读/写空闲超时与单 TCP 连接绝对生存上限 |
| `DefaultServerHeader` | `"grpc-mesh/1.30"` | `World == nil` 时的中性 HTTP/2 `server` 响应头（有 World 时取经清洗的 `w.ServerHeader()`） |
| `FrameHeaderLen` / `DefaultInitialWindowSize` | `9` / `65536` | 固定 9 字节帧头与初始流控窗口（64 KiB） |
| `MaxFramePayloadBytes` | `65536` (`64 << 10`) | 单帧载荷硬上限；`ReadFrame` 在 `make([]byte)` 分配前先校验 24-bit `Length` 防 OOM |
| `MaxHeaderBlockBytes` | `16384` (`16 << 10`) | 单次 `HEADERS` + `CONTINUATION` 拼接后头块及总解码字节硬上限 |
| `MaxHeaderStringBytes` / `MaxHeaderFields` | `4096` (`4 << 10`) / `64` | 单个 HPACK/Huffman 解码字符串长度与单块头字段数硬上限 |
| `MaxDynamicTableBytes` / `MaxDynamicTableEntries` | `4096` / `64` | HPACK 解码器动态表双维硬边界（防动态表索引放大炸弹） |
| `MaxGRPCMessageBytes` | `65536` (`64 << 10`) | 单条 5 字节长度前缀 gRPC 消息载荷硬上限（单流接收缓冲上限 `MaxGRPCMessageBytes + 5`） |
| `MaxProtoDepth` / `MaxProtoStrings` / `MaxProtoStringLen` | `4` / `64` / `4096` | `ExtractProtoStrings` 递归嵌套深度、总提取串数与单串 UTF-8 长度硬上限（兼设 `maxProtoFieldVisits = 512`） |
| `FrameData`..`FrameContinuation` | `0x0`..`0x9` | 10 类 RFC 7540 帧类型（`0x0` DATA、`0x1` HEADERS、`0x2` PRIORITY、`0x3` RST\_STREAM、`0x4` SETTINGS、`0x5` PUSH\_PROMISE、`0x6` PING、`0x7` GOAWAY、`0x8` WINDOW\_UPDATE、`0x9` CONTINUATION） |
| `FlagEndStream` / `FlagAck` / `FlagEndHeaders` / `FlagPadded` / `FlagPriority` | `0x01` / `0x01` / `0x04` / `0x08` / `0x20` | HTTP/2 帧标志位 |
| `SettingHeaderTableSize`..`SettingMaxHeaderListSize` | `0x1`..`0x6` | RFC 7540 §6.5.2 全部 6 项 `SETTINGS` 参数 ID |
| `ErrCodeNoError`..`ErrCodeEnhanceYourCalm` | `0x0`..`0x9`, `0xB` | RFC 7540 §7 错误码（含 `PROTOCOL_ERROR=0x1`、`FLOW_CONTROL_ERROR=0x3`、`STREAM_CLOSED=0x5`、`FRAME_SIZE_ERROR=0x6`、`REFUSED_STREAM=0x7`、`COMPRESSION_ERROR=0x9`） |
| `GRPCStatusOK` / `NotFound` / `ResourceExhausted` / `Unimplemented` | `0` / `5` / `8` / `12` | 响应 Trailers 及反射 `ErrorResponse` 使用的标准 gRPC 状态码 |

#### 哨兵错误（8 项）

- `ErrFrameTooLarge`、`ErrTruncated`、`ErrProtocol`、`ErrCompression`、`ErrHuffmanInvalid`、`ErrHeaderBlockTooLarge`、`ErrMessageTooLarge`、`ErrInvalidProto`。

#### 核心服务与线缆导出类型与函数

- **服务与配置类型**：
  - `Config`：`World *scene.World`, `ServerHeader string`, `MaxConns int`, `MaxFrames int`, `MaxStreams int`, `IdleTimeout time.Duration`, `ConnMaxDuration time.Duration`, `DelayMin time.Duration`, `DelayMax time.Duration`, `TokenChannel uint8`, `SigningKey [32]byte`, `VerifyToken func(string) (scene.TokenClaims, string, int, bool)`, `MintToken func(MintRequest) (string, string, bool)`, `OnProbe func(Probe)`。
  - `MintRequest`：`IP`, `CampaignID`, `Slot string`, `Depth int`, `Channel uint8`。
  - `IssuedToken`：`TokenID`, `Slot string`, `Channel uint8`, `Depth int`。
  - `Probe`（24 字段，与 `engine.GRPCProbe` 1:1 映射）：`RemoteAddr`, `IP`, `Authority`, `UserAgent`, `ClientTag string`; `Methods []string`（上限 32）, `Services []string`（上限 16）; `ReflectionQueried`, `HealthChecked`, `CompressedFrame bool`; `FramesSeen`, `StreamsSeen int`; `TokenIssued string`, `IssuedTokens []IssuedToken`（上限 16）; `TokenRedeemed bool`, `TokenFormat string`, `TokenEpochLag int`, `RedeemedClaims scene.TokenClaims`, `RedeemedChannel`, `RedeemedWorker string`, `ForgedToken bool`; `BytesRead`, `BytesWritten int`, `StallMS int64`。
  - 构造与运行函数：`DefaultConfig() Config`、`New(cfg Config) *Server`、`(*Server).CanonicalServices() []string`、`(*Server).Serve(ctx context.Context, ln net.Listener) error`。
- **线缆构造器与编解码器（供 `FuzzGRPCH2FrameAndHPACK`、`ouroboros-sim`、`adversary` 及单测直接复用）**：
  - 类型：`FrameHeader{Length uint32; Type, Flags uint8; StreamID uint32}`、`Frame{Header FrameHeader; Payload []byte}`、`Setting{ID uint16; Val uint32}`、`HeaderField{Name, Value string}`；
  - HTTP/2 帧：`ReadFrame(r io.Reader, maxPayload int) (Frame, int, error)`、`EncodeFrame(f Frame) []byte`、`EncodeSettings(settings ...Setting) []byte`、`EncodeSettingsAck() []byte`、`EncodePing(ack bool, data [8]byte) []byte`、`EncodeWindowUpdate(streamID, increment uint32) []byte`、`EncodeGoAway(lastStreamID, errCode uint32, debugData []byte) []byte`、`EncodeRSTStream(streamID, errCode uint32) []byte`；
  - HPACK 与 Huffman：`EncodeHeadersLiteral(headers []HeaderField) []byte`、`DecodeHeaderBlock(block []byte) ([]HeaderField, error)`、`EncodeHuffman(src []byte) []byte`、`DecodeHuffman(src []byte) ([]byte, error)`；
  - gRPC 5B 帧与 Protobuf：`EncodeGRPCMessage(payload []byte, compressed bool) []byte`、`DecodeGRPCMessage(raw []byte, maxLen int) (payload []byte, compressed bool, consumed int, err error)`、`ExtractProtoStrings(raw []byte) []string`、`AppendVarint`、`AppendVarintField`、`AppendString`、`AppendMessage`。

---

### 2.2 RFC 7540/9113 h2c 状态机、RFC 7541 Huffman 树与双防炸弹设计

真实世界的 gRPC 客户端（`grpcurl`、`google.golang.org/grpc`、`grpcio`、`curl --http2-prior-knowledge`）对 HTTP/2 与 HPACK 具有若干严苛的线缆交互习惯。`internal/grpcdecoy` 在零第三方依赖下逐项攻克并做好防 DoS 加固：

1. **RFC 7541 Appendix B 256 符号扁平二叉树 Huffman 编解码器（零每连接分配）**：
   - `grpcurl`、`grpc-go` 与 `curl` 默认对字面量头部开启 `H=1` Huffman 编码。
   - 包初始化 `init()` 将 Appendix B 256 个字节符号的 `(huffmanCodes[256], huffmanCodeLen[256])` 一次性编译为静态全局数组 `var huffmanTree [512]huffmanNode`（256 内部节点 + 256 叶子节点，零每连接堆分配）。
   - **刻意不插入 30-bit EOS（`0x3fffffff`）**：解码器逐位下行时，一旦流内出现 30 个连续 `1` 比特，自动命中 `child == 0` 立即返回 `ErrHuffmanInvalid`；同时严格校验尾部未对齐比特数 `<= 7` 且全为 `1`（非全 1 填充或 `>7 bit` 填充一律拒绝），单串输出严格封顶 `MaxHeaderStringBytes = 4 KiB`。
   - 服务端所有响应头与 Trailers 均由 `EncodeHeadersLiteral` 生成，仅用静态表（61 项）+ 无索引字面量且恒定 `H=0`，绝不污染客户端动态表。
2. **HPACK 动态表「双重防炸弹 + 真实客户端首包流水线兼容」**：
   - 服务端在首帧 `SETTINGS` 明确下发 6 项保守参数：`SETTINGS_HEADER_TABLE_SIZE=0`、`ENABLE_PUSH=0`、`MAX_CONCURRENT_STREAMS=cfg.MaxStreams`、`INITIAL_WINDOW_SIZE=65536`、`MAX_FRAME_SIZE=65536`、`MAX_HEADER_LIST_SIZE=16384`。
   - 然而，真实的 h2c 客户端（如 `grpc-go`）往往在收到服务端 `SETTINGS` 之前，就在同一 TCP 写缓冲中流水线并发发送 `ClientPreface + Client SETTINGS + Stream 1 HEADERS`，并按 RFC 默认 `4096 B` 窗口对首包使用增量索引（`0x40..0x7F`）。
   - 为同时达成「100% 兼容真实客户端首包」与「彻底杜绝 HPACK 炸弹」，`hpackDecoder` 内置**严格有界动态表**：容量上限 `MaxDynamicTableBytes = 4096 B`（按 RFC 7541 §4.1 每条目计费 `len(Name) + len(Value) + 32`）且条目数上限 `MaxDynamicTableEntries = 64`；若客户端发送 `Dynamic Table Size Update > 4096`，立即返回 `ErrCompression` 并写出 `GOAWAY(COMPRESSION_ERROR)`。
3. **帧状态机全覆盖与头块连续性守卫**：
   - `ReadFrame` 在分配 `payload` 前强检 24-bit `Length <= MaxFramePayloadBytes (64 KiB)`，超限返 `GOAWAY(FRAME_SIZE_ERROR)`。
   - `HEADERS` 正确按序剥离 `FLAG_PADDED (0x08)`（首字节 `PadLength` + 尾部填充）与 `FLAG_PRIORITY (0x20)`（5 字节流依赖与权重）；若未置 `FLAG_END_HEADERS (0x04)`，锁定 `sess.expectContStream = sid` 拼接后续 `CONTINUATION (0x09)` 帧且总字节 `<= 16 KiB`；在头块未完结期间收到任何非 `CONTINUATION` 帧或不同 `StreamID` 立即 `GOAWAY(PROTOCOL_ERROR)`。
   - 控制帧完整应答：非 ACK `SETTINGS` 必校参数并回 `SETTINGS ACK`；非 ACK `PING` 必原样回 8B `PING ACK`（保障 `grpc-go` BDP 探测不超时）；非空 `DATA` 回 `WINDOW_UPDATE`（stream 0 连接级 + 未关闭活跃流级）；`RST_STREAM` 立即清理流状态；`GOAWAY` 优雅终止循环；客户端发 `PUSH_PROMISE` 直接 `GOAWAY(PROTOCOL_ERROR)`；未知扩展帧按 RFC 7540 §4.1 安全忽略。
4. **防压缩炸弹 5 字节 gRPC 帧与 `ServerReflectionInfo` 双向流防死锁**：
   - `DecodeGRPCMessage` 解析 `[Compressed-Flag: 1B][Message-Length: 4B BE]`，先校验 `msgLen <= MaxGRPCMessageBytes (64 KiB)`；当 `compressed != 0` 时，仅置 `Probe.CompressedFrame = true` 而**绝不解压**，从根源免疫 gzip/deflate 压缩炸弹。
   - `grpcurl list` 等工具调用 `/grpc.reflection.v1.ServerReflection/ServerReflectionInfo`（或 `v1alpha`）时采用双向流：发送 `HEADERS`（**不带** `END_STREAM`）+ `DATA(ServerReflectionRequest)` 后，会**阻塞等待服务端响应**才会发出客户端 `END_STREAM`。因此 `handleDataFrame` 对 `routeReflection` 一旦组装出完整 5 字节 gRPC 请求消息，立即写出响应 `HEADERS`（首条消息时）+ `DATA(ServerReflectionResponse)`，待后续收到客户端 `END_STREAM` 时再补发 Trailers `HEADERS(END_STREAM, grpc-status: 0)`；若客户端在同一帧已带 `END_STREAM`，则一次性回完 `HEADERS + DATA + Trailers`，彻底消除死锁。

---

### 2.3 四规范世界品牌化服务、未知 RPC 零反射与跨通道令牌闭环

`buildBrandProfile(cfg.World)` 将世界品牌标识 `slug` 中的 `-` 归一化为 `_` 得到 `protoPkg`（无 World 时默认 `grpc_mesh` / `corp.internal` / `tok`），并由 `(*Server).CanonicalServices()` 暴露全部 **4 个规范服务**：

| 路由 / RPC 路径 | 匹配规则与行为 | 令牌签发槽位 / 响应内容 |
| :--- | :--- | :--- |
| `/grpc.health.v1.Health/Check` | 标准 gRPC 健康检查；标记 `HealthChecked = true` | `HealthCheckResponse{status = SERVING(1)}`（线缆字节 `0x08 0x01`）+ `grpc-status: 0` |
| `/grpc.health.v1.Health/List` | 标准 gRPC 健康列表；标记 `HealthChecked = true` | `HealthListResponse` 列出全部 4 个规范服务均为 `SERVING` + `grpc-status: 0` |
| `/grpc.reflection.v1.ServerReflection/ServerReflectionInfo` 与 `v1alpha` | 双向流即时回包；标记 `ReflectionQueried = true` | `list_services` 返回 `field 1 = domain` + `field 6 = list_services_response`（4 服务）；descriptor 查询（field 3/4/5/6）返回 `field 7 = ErrorResponse{code = 5 NOT_FOUND, msg = "descriptor not available"}` |
| `/{protoPkg}.auth.v1.TokenService/IssueSession`（及该服务下任意方法兜底） | 兼容 `{protoPkg}` 与原始 `{slug}`（首段 `-` 归一 `_`） | 幂等签发 **Channel 34 (`grpc`)** 令牌（槽位 `grpc:auth`），返回 `TokenServiceResponse`（`token`, `"Bearer"`, `3600`, `svcAccount`, `svcScope`, `"https://auth." + domain`） |
| `/{protoPkg}.secrets.v1.VaultService/GetSecret`（及该服务下任意方法兜底） | 兼容 `{protoPkg}` 与原始 `{slug}` | 幂等签发 **Channel 34 (`grpc`)** 令牌（槽位 `grpc:vault`），返回 `VaultServiceResponse`（`sec/{tier}/{service0}/runtime-credentials`, `token`, `"v4"`, `region`, `service0`） |
| `/{protoPkg}.billing.v1.LedgerService/ListAccounts`（及该服务下任意方法兜底） | 兼容 `{protoPkg}` 与原始 `{slug}` | 幂等签发 **Channel 34 (`grpc`)** 令牌（槽位 `grpc:ledger`），返回 `LedgerServiceResponse`（`acct-{slug}-001`, `service1`, `token`, `region`, `"ledger." + domain`, `tier`） |
| 任意其他未知 `/{pkg}.{Svc}/{Method}` | **仍执行全部元数据头与 Protobuf 字符串扫描触发跨通道回兑** | 返回合规 Trailers-Only `HEADERS(END_STREAM)`：`:status: 200`, `content-type: application/grpc`, `server: {sanitized-world-server}`, `grpc-status: 12`, `grpc-message: unknown%20service%20method`（**严格零用户输入反射、零 OpSec 5 禁词泄露**） |

#### 跨通道令牌捕获、诱饵投放与并发隔离

1. **5 元数据头 + Protobuf 递归字符串双通道扫描**：
   - 在 `processHeaderBlock` Pass 1 先提取 `:path`、`:authority`、`user-agent` 并刷新干净 `ClientTag`（确保绝不含原始令牌字符串）；Pass 2 扫描 `authorization`（支持 `Bearer` 与 `Basic Base64(user:pass)`）、`x-api-key`、`x-auth-token`、`x-vault-token`、`x-consul-token` 全部 5 个凭据头；
   - 在流请求载荷中由 `ExtractProtoStrings` 递归提取最多 64 个洁净 UTF-8 字符串（最大深度 4、单串 4096 B）送入 `scanTextForTokens`；
   - 经 `scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)` 校验命中 Channels `1..34` 任意通道（含 MTD 宽限槽与离线金丝雀 Channel 33）即回兑并归因 `CampaignID`，疑似伪造令牌则标记 `ForgedToken = true`。
2. **HTTP / K8s 诱饵面投放（`internal/site`）**：
   - `GET /.env`（[`internal/site/lures.go`](../internal/site/lures.go)）追加 `GRPC_ENDPOINT=grpc.{domain}:50051` 与 `GRPC_AUTH_TOKEN={ChannelEnv slot="grpc-endpoint"}`；
   - K8s Secret（[`internal/site/cloud.go`](../internal/site/cloud.go) `items[1].data`）追加 Base64 编码的 `grpc_endpoint` 与 `grpc_auth_token`（复用 `ChannelK8sAPI` `rawTok`）。
3. **LIFO 零竞态落盘与 16 并发回环 Worker 隔离**：
   - `handleConn` 先注册 `defer conn.Close()`、后注册 `defer OnProbe(probe)`（LIFO 执行），并配合 `context.AfterFunc` 取消即写 deadline，确保对端观察到 TCP EOF 前 `RecordGRPCProbe` 已完全落盘；
   - `engine.RecordGRPCProbe`（[`internal/engine/grpc.go`](../internal/engine/grpc.go)）按 `ClientTag > UserAgent > Authority > "unknown"` 清洗构造 `ua = "grpc-client/" + clientTag`，保障 16 并发本地回环或 NAT 背后多客户端获得独立 `WorkerID`；
   - 复用 `recordDataDecoyProbe` 与 `protoGRPC`：`method = "GRPC"`、`route_kind = "grpc_decoy"`、规范路径按优先级归一为 `/grpc/rpc` > `/grpc/reflection` > `/grpc/health` > `/grpc`，回兑即触发 `multi_worker_correlation` 与 `L4/contain` 裁决，并同步更新：
     - 指标：Core **`#63 ouroboros_grpc_probes_total`**（63 Core / 69 序列 + 20 Edge / 20 序列 = **83 族 / 89 序列**）；
     - 告警：`deploy/prometheus/alerts.yml` `ouroboros_active_defense` 组 **`#35 OuroborosGRPCDecoyProbed`**（`increase(ouroboros_grpc_probes_total[5m]) > 0`）；
     - 情报与检测：STIX 2.1 标签 `"grpc-decoy"`、Sigma Rule 3 纳入 `"grpc_decoy"`（`attack.t1213`）、IOC 协议归一 `"grpc"`、OCSF `OCSFProductVersion = "v6.3.0"`、MITRE ATT&CK `T1213`（及凭据回兑 `T1078`）；
     - 部署审计与演练：`doctor.DefaultExpectedMetricFamilies = 63`、`ouroboros-sim` 第 **21** 项 `-grpc=true`、`adversary` `data_exfil` 第 **9** 路解耦有线诱饵 **`9/9`** 跨协议归因。

---

## 3. 支柱二：离线 + 在线攻击杀伤链与 HoneyToken 血缘时间线（`ouroboros-timeline-v1`）

### 3.1 统一同构 Schema 规范（`ouroboros-timeline-v1`）

为保持严格无环的包依赖拓扑（`internal/forensics` 仅依赖 Go 1.22 stdlib，零 `internal/*`；`internal/console` 仅依赖 `internal/engine` 与 `internal/replay`），两端各自独立声明结构体，但 JSON Schema 版本（`TimelineSchemaVersion = "ouroboros-timeline-v1"`）、字段名、类型、空切片非 `null` 保证与确定性排序规则 **100% 同构**。

#### 顶层结构 `TimelineReport`

| JSON 键名 | Go 字段与类型 | 语义说明与不变量 |
| :--- | :--- | :--- |
| `schema_version` | `SchemaVersion string` | 恒为 `"ouroboros-timeline-v1"` |
| `generated_at` | `GeneratedAt string` | UTC RFC3339 生成时间戳 |
| `meta` | `Meta TimelineMeta` | 基数、截断、跨边界统计、总耗时窗口与修订标识 |
| `campaigns` | `Campaigns []string` | 字典序去重后的全部已知战役 ID（严格非 `nil`，空时为 `[]`） |
| `events` | `Events []KillChainEvent` | 按时间顺序排列的杀伤链步骤序列（严格非 `nil`） |
| **`lineages`** | **`TokenLineages []TokenLineage`** | 每枚观测到 HoneyToken 的端到端血缘与跳链列表（注意 JSON 键名为 **`"lineages"`**，严格非 `nil`） |
| `phase_summary` | `PhaseSummary []PhaseSummaryEntry` | 按 9 个规范杀伤链阶段固定顺序输出的阶段耗时摘要（仅含已观测阶段，严格非 `nil`） |

#### `TimelineMeta`、`KillChainEvent`、`TokenLineage`、`TokenHop` 与 `PhaseSummaryEntry` 精确字段

| 结构体 | 全部 JSON 键名与类型 | 关键语义 |
| :--- | :--- | :--- |
| **`TimelineMeta`** | `event_count` (`int`), `total_matched_events` (`int`), `limit` (`int`), `truncated` (`bool`), `campaign_count` (`int`), `lineage_count` (`int`), `cross_worker_hops` (`int`), `cross_protocol_hops` (`int`), `total_duration_ms` (`int64`), `campaign_filter` (`string`), `revision` (`string`) | `truncated` 反映是否触达 `MaxOfflineTimelineEvents (4096)` 或在线 `limit (1..500)`；在线 `revision` 对齐弱 ETag 内容 `timeline-v1-{qhash}-{snapStamp}`，离线为 `timeline-v1-offline-{sha256[:16]}` |
| **`KillChainEvent`** | `step` (`int`, 1-based), `timestamp` (`string`), `delta_ms` (`int64`), `campaign_id` (`string`), `worker_id` (`string`), `ip` (`string`), `protocol` (`string`), `phase` (`string`), `tactic` (`string`), `route_kind` (`string`), `action` (`string`), `severity` (`string`), `depth` (`int`), `mitre_ids` (`[]string`), `token_id` (`string`), `token_channel` (`string`), `cross_worker` (`bool`), `cross_protocol` (`bool`), `summary` (`string`) | `delta_ms` 为相对首条非零时间戳事件的毫秒偏移；`cross_worker` / `cross_protocol` 标定同战役内相邻步骤或令牌源头至兑现方的边界跨越 |
| **`TokenLineage`** | `token_id` (`string`), `campaign_id` (`string`), `channel` (`string`), `minted_at` (`string`), `minted_by` (`string`), `minted_protocol` (`string`), `redeemed_at` (`string`), `redeemed_by` (`string`), `redeemed_protocol` (`string`), `relay_ms` (`int64`), `cross_worker` (`bool`), `cross_protocol` (`bool`), `hops` (`[]TokenHop`) | 记录单枚凭据的源头签发、末次/首次兑现、`relay_ms` 中继耗时及完整多跳列表 |
| **`TokenHop`** | `step` (`int`), `timestamp` (`string`), `worker_id` (`string`), `protocol` (`string`), `action` (`string`: `mint`/`relay`/`redeem` 等), `route_kind` (`string`), `delta_ms` (`int64`), `cross_worker` (`bool`), `cross_protocol` (`bool`) | 同一令牌按时间顺序经历的多跳轨迹（第 1 次非源头中转标记 `relay`，末跳标记 `redeem`） |
| **`PhaseSummaryEntry`** | `phase` (`string`), `tactic` (`string`), `event_count` (`int`), `first_seen` (`string`), `last_seen` (`string`), `duration_ms` (`int64`), `protocols` (`[]string`), `mitre_ids` (`[]string`) | 汇总每个已观测杀伤链阶段的事件数、起止窗口、耗时毫秒数、去重排序协议与 ATT&CK ID |

#### 9 个规范杀伤链阶段固定顺序

两端共享完全一致的 9 阶段规范序列（`phase_summary` 仅输出已观测阶段，但**严格遵守下表顺序**，绝不受日志乱序输入影响）：

| 固定序 | `phase` | `tactic`（MITRE ATT&CK 战术） | 典型观测行为与协议示例 |
| :---: | :--- | :--- | :--- |
| `1` | `reconnaissance` | `Reconnaissance` | `/.env`、`/.git/`、`/openapi.json`、`/.well-known/`、SSH Banner / TLS JA4 侦察 |
| `2` | `credential_access` | `Credential Access` | 云 IMDS、K8s Secret、Vault / Consul / etcd 密钥读取、离线金丝雀（`ChannelCanary`）诱捕 |
| `3` | `initial_access` | `Initial Access` | `POST /api/v1/auth/exchange`、Valid Accounts（`T1078`）凭据首次入场与 Web 漏洞探测（`T1190`） |
| `4` | `discovery` | `Discovery` | LDAPv3 目录枚举（`T1087.002`）、gRPC `ServerReflection` / `Health`、Search `/_cat/indices`、容器清单探测 |
| `5` | `execution` | `Execution` | Docker Engine `/containers/create`（`T1610`）、MCP JSON-RPC 工具调用、合成 AI 网关/RAG 执行 |
| `6` | `lateral_movement` | `Lateral Movement` | 跨 Worker 凭据接力（`multi_worker_correlation`）、跨协议横向登录 Redis/PG/MySQL/AMQP/gRPC |
| `7` | `collection` | `Collection` | 数据面敏感表/队列/缓存/索引/gRPC `VaultService` & `LedgerService` 提取（`T1213` / `T1530`） |
| `8` | `command_and_control` | `Command and Control` | RFC 6455 WebSocket 双向通道、ESMTP/SMTP 中继探测（`T1071.003`）、循环迷宫深层交互 |
| `9` | `exfiltration` | `Exfiltration` | RFC 1035 UDP DNS 外带金丝雀查询（`T1048.003`）与高深度数据外带尝试 |

#### `ouroboros-timeline-v1` 响应示例

```json
{
  "schema_version": "ouroboros-timeline-v1",
  "generated_at": "2026-12-31T13:50:00Z",
  "meta": {
    "event_count": 3,
    "total_matched_events": 3,
    "limit": 200,
    "truncated": false,
    "campaign_count": 1,
    "lineage_count": 1,
    "cross_worker_hops": 1,
    "cross_protocol_hops": 1,
    "total_duration_ms": 420,
    "campaign_filter": "cd8e5563e7db",
    "revision": "timeline-v1-8f2a4c91e0b7d312-s42-e3"
  },
  "campaigns": ["cd8e5563e7db"],
  "events": [
    {
      "step": 1,
      "timestamp": "2026-12-31T13:49:59.58Z",
      "delta_ms": 0,
      "campaign_id": "cd8e5563e7db",
      "worker_id": "w-grpc-01",
      "ip": "127.0.0.1",
      "protocol": "grpc",
      "phase": "collection",
      "tactic": "Collection",
      "route_kind": "grpc_decoy",
      "action": "mint",
      "severity": "medium",
      "depth": 2,
      "mitre_ids": ["T1213"],
      "token_id": "ht-grpc-0001",
      "token_channel": "grpc",
      "cross_worker": false,
      "cross_protocol": false,
      "summary": "gRPC /cascade_ops.secrets.v1.VaultService/GetSecret 签发 grpc 诱饵凭据"
    }
  ],
  "lineages": [
    {
      "token_id": "ht-grpc-0001",
      "campaign_id": "cd8e5563e7db",
      "channel": "grpc",
      "minted_at": "2026-12-31T13:49:59.58Z",
      "minted_by": "w-grpc-01",
      "minted_protocol": "grpc",
      "redeemed_at": "2026-12-31T13:50:00Z",
      "redeemed_by": "w-http-02",
      "redeemed_protocol": "http",
      "relay_ms": 420,
      "cross_worker": true,
      "cross_protocol": true,
      "hops": [
        {
          "step": 1,
          "timestamp": "2026-12-31T13:49:59.58Z",
          "worker_id": "w-grpc-01",
          "protocol": "grpc",
          "action": "mint",
          "route_kind": "grpc_decoy",
          "delta_ms": 0,
          "cross_worker": false,
          "cross_protocol": false
        },
        {
          "step": 2,
          "timestamp": "2026-12-31T13:50:00Z",
          "worker_id": "w-http-02",
          "protocol": "http",
          "action": "redeem",
          "route_kind": "api_exchange",
          "delta_ms": 420,
          "cross_worker": true,
          "cross_protocol": true
        }
      ]
    }
  ],
  "phase_summary": [
    {
      "phase": "collection",
      "tactic": "Collection",
      "event_count": 1,
      "first_seen": "2026-12-31T13:49:59.58Z",
      "last_seen": "2026-12-31T13:49:59.58Z",
      "duration_ms": 0,
      "protocols": ["grpc"],
      "mitre_ids": ["T1213"]
    }
  ]
}
```

---

### 3.2 离线时间线引擎（`internal/forensics/timeline.go` 与 `ouroboros forensics`）

源码位于 [`internal/forensics/timeline.go`](../internal/forensics/timeline.go) 与 [`cmd/ouroboros/main.go`](../cmd/ouroboros/main.go)：

1. **导出符号与零破坏兼容性**：
   - 常量：`TimelineSchemaVersion = "ouroboros-timeline-v1"`、`MaxOfflineTimelineEvents = 4096`（分析期有界源记录缓存 `maxTimelineSourceRecords = 8192`）；
   - 函数：`BuildTimeline(rep *Report) TimelineReport`、`RenderTimelineJSON(rep *Report) ([]byte, error)`、`RenderTimelineMarkdown(rep *Report) string`；
   - `forensics.Report` 仅追加未导出 `json:"-"` 字段缓冲高精度记录，既有 `-format json|markdown|sigma|iocs-csv` 输出 100% 字节向后兼容；同时支持对手工构造或 JSON 反序列化后的 `Report` 自动回退至 `CampaignReport.Timeline`。
2. **高精度多跳血缘与离线金丝雀重建**：
   - 伴随信号合并：具有 `event_seq > 0` 的原生信号自动归并至对应父事件，同时完整保留独立信号，避免同一步骤被重复计数；
   - 多跳 `mint -> relay -> redeem`：针对同一 `(campaign_id, token_id)` 跨 Worker/跨协议的连续交互，按时间序构造完整 `TokenHop` 链路并计算 `relay_ms`；对于缺失初始签发事件的离线金丝雀（`ChannelCanary`）或截断日志，仍能依托事件通道与证据字段重建可追溯血缘；
   - 防伪造 UA 劫持：`forensics.go` 的 `inferProtocol` 优先识别显式 `route_kind == "grpc_decoy"`、`method == "GRPC"`、`/grpc` 路径，仅当 `route_kind == ""` 且 `method == "" || method == "POST"` 时才允许 `grpc-client/` UA 兜底，彻底防止攻击者伪造 `User-Agent: grpc-client/...` 污染 HTTP 协议归因。
3. **Markdown 渲染与全量防注入转义**：
   - `RenderTimelineMarkdown` 输出 3 张规范中文 Markdown 表格：**§1 杀伤链阶段耗时分布**、**§2 HoneyToken 血缘与跨协议跳链**、**§3 杀伤链事件时间轴**；
   - 所有不可信遥测字段均经 `escapeMarkdownCell` / `sanitizeMarkdownInline` 转义管道符 `|`、反斜杠 `\`、换行符、HTML 标签与控制字节，防止日志内容破坏 Markdown 表格列数或触发渲染注入。
4. **CLI 子命令扩展**：
   - `ouroboros forensics -in {jsonl|-} -format markdown|json|sigma|iocs-csv|timeline|timeline-json [-out {file|-}]`；
   - `-out` 采用原子 `0644` 落盘，退出码遵循 `0`（成功）、`1`（读取/解析/渲染失败）、`2`（参数或 `-format` 非法）。

---

### 3.3 在线只读端点（`internal/console/timeline.go` 与 `GET /control/timeline`）

源码位于 [`internal/console/timeline.go`](../internal/console/timeline.go) 与 [`internal/console/console.go`](../internal/console/console.go)：

1. **严格 5 级安全求值流水线**：
   - **Stage 0 — 方法与查询放行**：非 `GET` 统一返回 `405 Method Not Allowed` + `Allow: GET`；`queryAllowed` 显式放行 `/control/timeline`；
   - **Stage 1 — 鉴权绝对前置（零信息泄露）**：最先执行 `c.authorize(w, r)`（恒定时间 Bearer 比对 + StrictAuthority 回环校验），未认证或错误密钥一律立即 `401`/`403`，绝不暴露限流状态、参数合法性、ETag 或任何战役存在性；
   - **Stage 2 — 零 goroutine 固定窗口限流**：`c.timelineLimiter` 默认 `120 req / 10s`（导出 `(*Console).SetTimelineRateLimit(limit int, window time.Duration)` 供测试与运维覆写），超限返回 `429 Too Many Requests` + `Retry-After: 1` + `{"error":"rate_limit_exceeded"}`；
   - **Stage 3 — 零正则严格参数校验（`parseTimelineQuery`）**：
     - 拒绝 `len(rawQuery) > 512`、控制字符、空白、`?`/`;`/`%`/`+`、超过 2 个分段、空分段、重复键与未知键；
     - `campaign` 仅接受 `[A-Za-z0-9._:-]{1,128}`；
     - `limit` 仅接受规范十进制整数 `1..500`（默认 `DefaultTimelineLimit = 200`，拒绝前导 `0` 与正负号）；
     - 任意违规立即返回 `400 Bad Request`（已认证后）；
   - **Stage 4 — 单次 `SnapshotSince` + 查询域弱 ETag `304`**：
     - 计算 `qhash = sha256("campaign=" + campaignID + "\x00limit=" + limit)[:8]`（16 位小写 hex）；
     - 构造弱 ETag `W/"timeline-v1-{qhash}-{snapStamp}"`，当客户端 `If-None-Match` 精确匹配且快照未变时直接返回 `304 Not Modified`，零 JSON 编码与零锁抖动。
2. **抗环形事件缓冲覆盖的血缘保真（`BuildTimelineFromSnapshot`）**：
   - `Store` 内存事件环默认有界（`64..16384`），在长时间高并发战役下，早期令牌签发事件可能已被新事件覆盖；
   - `BuildTimelineFromSnapshot(snap, opts)` 采取**双源融合**：先从 `CampaignSummary.Tokens` 播种每枚 HoneyToken 的真值源头（`OriginWorkerID`、`Channel`、`IssuedAt`、`Redeemed`、`LastRedeem`），再融合保留的 `snap.Events` 与 `snap.Signals.Items`。因此即便签发事件已滚出事件环，在线时间线依然准确保留源头 Worker、源头协议与跨 Worker / 跨协议归因！

---

### 3.4 Console UI `OUROBOROS v6.3` 升级与严格 CSP 零 `innerHTML` 守卫

源码位于 [`internal/console/page.html`](../internal/console/page.html)、[`internal/console/style.css`](../internal/console/style.css)、[`internal/console/app.js`](../internal/console/app.js) 与 [`internal/console/console_test.go`](../internal/console/console_test.go)：

1. **版本与观测全景对齐**：
   - 页面 `<title>` 与页脚升级至 **`OUROBOROS v6.3`**；
   - 边界与 Sink 视图更新为 `GET /control/metrics (63 族 / 69 序列)`；
   - 顶部 `protoStrip` 扩至 **19 张协议卡片**（新增 **`gRPC / HTTP/2 诱饵`**，且 `httpProbes` 扣减同步减去 `grpcProbes`，确保各协议卡片不重复计数）；
   - 交互式攻击拓扑图谱（`graph.go` + 离线投影）扩展至 **23 类协议**（纳入 `grpc` → `gRPC / HTTP/2`、`T1213` 及显式协议后置 `grpc-client/` UA 防劫持守卫）。
2. **新增「杀伤链时间线」导航页签（`data-to="timeline"`, `<section id="timeline">`）**：
   - **实时模式**：请求 `GET /control/timeline` 并携带 `If-None-Match` 实现 `304` 零开销增量刷新，支持按战役（`#tlCampaign`）与事件条数上限（`50` / `200` / `500`）即时筛选；
   - **离线模式（`ouroboros demo` ARTEX 16 步回放）**：由纯前端函数 `buildTimelineFromSnapshotJS(snap, campaignFilter, limitVal)` 随回放滑块 `1..16` 步实时计算并渲染 4 大区块——KPI 概览卡（`#tlKpiGrid`）、9 阶段耗时条带（`#tlPhaseStrip`）、HoneyToken 血缘跳链卡片（`#tlLineageGrid`）与杀伤链事件时间轴表（`#tlEventRows`）；
   - **严格 CSP/XSS 静态门禁**：全部前端时间线代码严格封装在 `// === BEGIN TIMELINE MODULE ===` 与 `// === END TIMELINE MODULE ===` 注释围栏内，`console_test.go` 自动化单测强制审计该模块内**零 `innerHTML`**、**零 `.style.`**、**零 `.on*=`**、且 `page.html` 维持零外部 URL（`http://`/`https://`）、零内联 `style=` 与零 `on*=`。

---

## 4. 运维实操：启动 `-grpc-listen`、线缆探测与时间线取证

### 4.1 启动携带 gRPC / h2c 诱饵的 Ouroboros v6.3.0

```bash
# 本地启动 HTTP 诱饵 + 观测台 + gRPC / h2c (50051) + OCSF v6.3.0 遥测日志
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -grpc-listen 127.0.0.1:50051 \
  -log ./telemetry.ocsf.jsonl \
  -log-format ocsf
```

部署清单同步支持：[`deploy/docker-compose.yml`](../deploy/docker-compose.yml)、[`deploy/k8s/deployment-ouroboros.yaml`](../deploy/k8s/deployment-ouroboros.yaml) 与 [`deploy/systemd/ouroboros.service`](../deploy/systemd/ouroboros.service) 均已提供注释化 `-grpc-listen`（端口 `50051`）示例，可按需开启。

### 4.2 使用 `grpcurl` 实测健康检查、双向流反射与 Channel 34 诱捕

```bash
# 1. 列出 4 个世界品牌化规范服务（验证 ServerReflectionInfo 双向流无死锁即时回包）
grpcurl -plaintext 127.0.0.1:50051 list

# 2. 调用标准健康检查（返回 status: SERVING）
grpcurl -plaintext -d '{}' 127.0.0.1:50051 grpc.health.v1.Health/Check

# 3. 携带从 /.env 窃取的 GRPC_AUTH_TOKEN 探测未知或内部 RPC（触发跨通道回兑与 Channel 34 签发）
TOKEN="$(curl -sS http://127.0.0.1:8080/.env | awk -F= '/^GRPC_AUTH_TOKEN=/{print $2}')"
grpcurl -plaintext -H "authorization: Bearer ${TOKEN}" -d '{}' \
  127.0.0.1:50051 grpc.health.v1.Health/List
```

### 4.3 实时查询 `GET /control/timeline`、OpenMetrics 63 族与离线时间线报告

```bash
# 1. 查询在线杀伤链与 HoneyToken 血缘时间线（首次 200 OK，记录 ETag）
curl -i -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/timeline?limit=200"

# 2. 带 If-None-Match 复用弱 ETag 实现零开销轮询（无变更返回 304 Not Modified）
curl -i -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H 'If-None-Match: W/"timeline-v1-..."' \
  "http://127.0.0.1:8081/control/timeline?limit=200"

# 3. 验证 #63 ouroboros_grpc_probes_total 与 doctor 默认 63 族基线
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  http://127.0.0.1:8081/control/metrics | grep -E 'ouroboros_info|ouroboros_grpc_probes_total'
./ouroboros doctor -live-console http://127.0.0.1:8081 -key-file ./console.key

# 4. 离线生成 Markdown 与 JSON 杀伤链血缘时间线（支持文件或 stdin '-'）
./ouroboros forensics -in ./telemetry.ocsf.jsonl -format timeline -out ./killchain-timeline.md
./ouroboros forensics -in ./telemetry.ocsf.jsonl -format timeline-json -out ./killchain-timeline.json
```

---

## 5. v6.3.0 真机验证、Fuzz 与性能基准实测汇总

全部实测采集自当前宿主机（`go1.24.3 linux/amd64`、`Intel Xeon Platinum 8581C @ 2.10GHz`、`4 vCPU`、`15 GiB RAM`）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **全仓竞态测试** | `go test -race -count=1 ./...` | **33/33** 有测 Go 包全绿 PASS（含 `internal/grpcdecoy`、`internal/forensics`、`internal/console`、`internal/adversary`、`cmd/ouroboros`、`cmd/ouroboros-sim`） |
| **Bench #66 (`grpcdecoy`)** | `BenchmarkGRPCWireRPC-4` (`-benchtime=200ms`) | `3,742` 迭代、**`56,214 ns/op` (`56.21 µs/op`)**、`18,560 B/op`、`149 allocs/op`（`net.Pipe` 完整 h2c 24B 前言 + `SETTINGS`/`ACK` + `TokenService/IssueSession` 携带 `ChannelEnv` Bearer 跨通道验签与 Channel 34 签发 + `GOAWAY` 往返） |
| **Bench #67 (`console`)** | `BenchmarkConsoleTimeline-4` (`-benchtime=200ms`) | `1,328` 迭代、**`190,760 ns/op` (`190.76 µs/op`)**、`87,325 B/op`、`855 allocs/op`（8 战役 × 2 跨 Worker 快照下无锁构建 `ouroboros-timeline-v1` + 9 阶段耗时 + 跨协议血缘跳链） |
| **Fuzz #35 / #36** | `FuzzGRPCH2FrameAndHPACK` / `FuzzConsoleTimelineQuery` | 全仓扩展至 **36 个原生 Go `func Fuzz*`（跨 23 包）**；覆盖 HTTP/2 帧/HPACK/Huffman/Protobuf 畸形字节流与 `/control/timeline` 参数边界，零崩溃 |
| **`ouroboros-sim v6.3.0`** | `go run ./cmd/ouroboros-sim -json` | **21/21** 专项全通（含 `grpc_checks_passed = 16/16`）、`1,344` 请求 `0` 失败、`266.20 ms`（`5,048.77 req/s`）、`signal_recall = 1.0000`、`correlation_accuracy = 1.0000`、`avg_est_adcr = 4,366.32×` |
| **`ouroboros-sim -gauntlet`** | `go run ./cmd/ouroboros-sim -gauntlet -json` | Grade **`A+`**、`84.64 ms`、**`data_exfil` `9/9` 解耦有线诱饵跨协议归因**（Redis / PG / MySQL / LDAP / Memcached / SMTP / DNS / AMQP / gRPC）、`records_parsed = 240` (`0` 错误)、`13` 项 ATT&CK、`25` 实兑通道（含 `grpc`）、`avg_est_adcr = 1,328.38×` |
| **OpenMetrics 与告警门禁** | `/control/metrics` + `deploy/prometheus/alerts.yml` | **63 Core (69 序列) + 20 Edge (20 序列) = 83 OpenMetrics 族 / 89 序列**；**35 条 Prometheus 告警**（含 `#35 OuroborosGRPCDecoyProbed`）；`doctor` 默认期望 `63` 族 7/7 PASS |

完整 **24 包 / 67 项微基准**真机明细见 [量化性能基准报告](benchmarks.md)。

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**：[Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**：[NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**：[Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo` `"mongodb"`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.` + Core `#71`/`#72` + 告警 `#42`/`#43`）**：[MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS` `"socks5"`, `/socks5/imds -> T1552.005`, Timeline `lateral_movement` idx 5 地板, Sigma `attack.t1090`）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`；编译输出 `nginx`/`envoy`/`k8s-netpol`/`modsec`）**：[SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)
- **v7.0.0 后续演进：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence` + Console UI `OUROBOROS v7.0`）**：[SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)
- **v6.4.0 后续演进：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, 第 34 包 + Channel 35 `ChannelMQTT`）与 C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36 `ChannelAgentTrap`）**：[MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)
- **量化性能基准（v8.1.0，31 包 81 项微基准 + 35 项 Sim（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）+ 5 原型 15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）Gauntlet）**：[benchmarks.md](benchmarks.md)
- **离线 7 格式金丝雀与 OASIS TAXII 2.1 只读服务端**：[canary-and-taxii2.md](canary-and-taxii2.md)
- **AMQP 0-9-1 队列诱饵与 C7 Search 集群诱饵**：[amqp-and-search-decoys.md](amqp-and-search-decoys.md)
- **自主攻击演练场与 5 层 31 协议攻击拓扑图谱**：[adversarial-gauntlet-and-graph.md](adversarial-gauntlet-and-graph.md)
- **可观测性（98 族 / 104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列、49 条告警 29+10+10、Doctor 78 族、Console UI `OUROBOROS v8.1` 23 控制面端点含 `/control/export/attack-navigator.json` / 7 处严格 CSP 审计模块 / `#exportNavigator` / 27 协议卡 / 31 规范协议图谱 / 14 项冻结 ATT&CK / 13 种离线取证格式）与生产部署**：[observability-and-deploy.md](observability-and-deploy.md)
- **系统架构、40/40 有测 Go 包契约（含 7 个 Layer-0 纯 stdlib 叶包）、15 路解耦线缆诱饵（+ SSH 共 16 路）、C1..C9 HTTP 诱饵面与 42 通道表**：[architecture.md](architecture.md)
- **安全边界与 50 项 Fuzz 审计（跨 31 包）**：[SECURITY.md](../SECURITY.md)
