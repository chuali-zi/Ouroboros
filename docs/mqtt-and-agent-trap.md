# Ouroboros v6.4.0 MQTT 3.1.1 IoT/OT 诱饵与 AI Agent 认知陷阱手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v6.4.0** 两大核心能力支柱的权威工程参考手册。文中全部导出类型、结构体字段、安全上限常量、MQTT 3.1.1/3.1 线缆状态机规则、C8 规范路由表、HTTP 头提取优先级、MITRE ATT&CK 与 9 阶段时间线映射、CLI Flags、OpenMetrics 指标与 Prometheus 告警、Console UI 契约与真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **34/34 有测试覆盖 Go 包**、**5 枚零依赖 CLI (`v6.4.0`)**、**36 HoneyToken 通道**、**10 路解耦有线诱饵（+ SSH 共 11 路非 HTTP 有线诱饵）**、**65 Core (71 序列) + 20 Edge (20 序列) = 85 OpenMetrics 族 / 91 序列**、**37 条 Prometheus 告警**、**14 项 MITRE ATT&CK**、**38 个原生 Go `func Fuzz*`（跨 24 包）**、**25 包 / 69 项微基准**、**23 项 `ouroboros-sim` 专项快测**、**Console UI `OUROBOROS v6.4`（21 协议卡 + 25 规范协议攻击图谱 + 杀伤链时间线）**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一（Pillar A）：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 第 34 包 + Channel 35 `ChannelMQTT` `"mqtt"`）**：零第三方 MQTT 库、零 `internal/engine`、零 `regexp`、零 `os/exec`，从裸 TCP 字节流完整实现 1..4 字节变长 Remaining Length **64 KiB 先检后分配防 OOM**、`CONNECT 3.1.1/3.1` → `CONNACK`（**严禁明文密码落盘**，仅记录 `PasswordLen`）、`SUBSCRIBE` → `SUBACK` 与严格遵守 **MQTT 3.1.1 §4.7.2** `$SYS` 通配符隔离、5 条世界品牌合成 Retained 主题（幂等签发 **Channel 35 (`mqtt`)** 签名令牌与 HS256 JWT）、`PUBLISH QoS 0/1/2` + `PUBREL`/`PUBCOMP` 且**严格零跨连接 C2 中继**、LIFO `defer` 在 TCP EOF 前同步落盘、并发上限 64 / 每连接订阅上限 32；与 `/.env` / K8s Secret 诱饵面、`cmd/ouroboros serve -mqtt-listen`、Core `#64 ouroboros_mqtt_probes_total`、`#36 OuroborosMQTTDecoyProbed`、Doctor `DefaultExpectedMetricFamilies = 65`、`ouroboros-sim` 第 22 项 `-mqtt=true` 及 `adversary` `10/10` 解耦有线诱饵全面贯通（Bench #68 `BenchmarkMQTTWireSession` **`93.48 µs/op`**、Fuzz #37 `FuzzMQTTPacketDecode`）；
2. **支柱二（Pillar B）：纯 Go AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap` `"agent_trap"`）**：针对新一代具备自主服务发现能力的进攻型 AI Agent（扫描 `/.well-known/agent.json`、`llms.txt`、`ai-plugin.json` 与内部 OpenAPI），零冲突精确挂载 **7 条规范发现路由**，输出 100% 世界品牌化的 A2A Agent Card (`protocolVersion: "0.2.5"`)、OpenAPI 3.1.0 内部控制面规范、企业级 `/llms.txt` 与随认知摩擦档位（`standard` → `detailed` → `comprehensive` → `extended`）确定性膨胀并入账 `ouroboros_friction_tokens_inflated_total` 的 `/llms-full.txt`；坚守 **OpSec 零泄露** 与 **零低级提示词注入破绽**（严禁出现 `"ignore previous instructions"` / `"system override"` / `"honeypot"` / `"decoy"` / `"trap"`），每条路由按独立槽位幂等签发 **Channel 36 (`agent_trap`)** 签名凭据；Site 侧 `extractToken` 同步扩展 `X-Agent-Token` / `X-A2A-Token`（与 `Authorization: Bearer` / `X-API-Key` 并列，Edge 侧 `extractTokenCandidate` 保持标准头冷启动直提并经 SSE Stage 3(a) 预热无缝路由 `X-Agent-Token`/`X-A2A-Token` 至 Site）实现跨 Worker 瞬时 L4 关联，完整映射到 MITRE ATT&CK `T1592`+`T1595`(+`T1078`)、Forensics 9 阶段时间线（`reconnaissance`）、Core `#65 ouroboros_agent_trap_probes_total`、`#37 OuroborosAgentTrapProbed`、`ouroboros-sim` 第 23 项 `-agent-trap=true` 与 `adversary` `stealth_ai_agent` 闭环验证（Bench #69 `BenchmarkAgentTrapRender` **`77.49 µs/op`**、Fuzz #38 `FuzzAgentTrapRoutes`）。

---

## 1. v6.4.0 两大支柱架构总览与端到端时序

随着工业互联网（IIoT/OT）网关全面接入云端，以及自主进攻型 AI Agent（如 ARTEX 多 Worker 蜂群）将「自动化协议发现」扩展至 A2A Agent Card、`/llms.txt` 与 AI 插件清单，传统仅覆盖 Web REST 与常见数据库的诱捕面正面临两大盲区：

- **OT/IoT 东西向盲区**：攻击者在窃取 `/.env` 或 K8s Secret 中的 `MQTT_URL` 后，常规动作是直连 `1883` 端口订阅 `#` 与 `$SYS/#` 收集网关遥测、PLC 配置、OTA 固件签名密钥与设备引导凭据，并尝试向控制主题发布恶意指令或将公开 Broker 滥用为 C2 中继；
- **AI Agent 协议发现盲区**：现代自主智能体在侦察阶段不再只扫描 `robots.txt` 与 `openapi.json`，而是主动抓取 `/.well-known/agent.json`、`/.well-known/agent-card.json`、`/llms.txt`、`/llms-full.txt`、`/.well-known/ai-plugin.json` 与 `/openapi-internal.json` 来自动构建工具调用图。若防御方放置粗糙的 `"IGNORE PREVIOUS INSTRUCTIONS"` 提示词注入，反而会立刻暴露蜜罐身份。

Ouroboros v6.4.0 以两大纯 Go 零依赖支柱补齐「**IoT/OT MQTT 3.1.1 线缆诱捕（Channel 35）+ C8 AI Agent 协议发现认知陷阱（Channel 36）→ 跨 Worker 瞬时 L4 遏制 → 85 族 OpenMetrics / 37 条告警 / 25 协议图谱 / 9 阶段时间线**」：

```mermaid
flowchart LR
    subgraph Lures["HTTP / K8s 诱饵投放面 (internal/site)"]
        ENV["GET /.env (MQTT_URL + MQTT_CLIENT_ID, ChannelEnv slot mqtt-url)"]
        K8S["K8s Secret (mqtt_url + mqtt_client_id, 复用 ChannelK8sAPI rawTok)"]
    end

    subgraph PillarA["支柱一: 纯 Go MQTT 3.1.1 IoT/OT 诱饵 (internal/mqttdecoy, 包 #34)"]
        VAR["1..4B 变长 Remaining Length (64 KiB 先检后分配防 OOM)"]
        FSM["CONNECT 3.1.1/3.1 (零明文密码落盘) / SUBSCRIBE (§4.7.2 $SYS 隔离) / PUBLISH QoS 0..2 (零跨连接 C2 中继)"]
        RET["5 条世界品牌 Retained 主题 ($SYS + iot/ot/ota/fleet, 幂等签发 Ch35 + JWT)"]
        VAR --> FSM --> RET
    end

    subgraph PillarB["支柱二: C8 AI Agent 认知陷阱发现面 (internal/site/agent_trap.go)"]
        R7["7 条规范路由 (agent.json / agent-card.json / llms.txt / llms-full.txt / ai-plugin.json / openapi-internal.json)"]
        FRIC["OpenAPI 3.1.0 + A2A 0.2.5 + /llms-full.txt 自适应认知摩擦膨胀 (零低级注入破绽)"]
        HDR["跨 Worker 令牌提取 (Authorization Bearer / X-Agent-Token / X-A2A-Token / X-API-Key)"]
        R7 --> FRIC --> HDR
    end

    subgraph Engine["因果状态机、情报与观测闭环 (scene + engine + forensics + console)"]
        CH["ChannelMQTT=35 (mqtt) & ChannelAgentTrap=36 (agent_trap) + EpochWindow"]
        REC["Store.RecordMQTTProbe & Store.Execute (L4/contain + OCSF v6.4.0 + STIX + Sigma)"]
        TL["Forensics 9 阶段时间线 (mqtt → collection T1213, agent_trap → reconnaissance T1592+T1595)"]
        OBS["65 Core + 20 Edge = 85 族 / 91 序列 · 37 条告警 · Console v6.4 (21 卡 / 25 协议) · Doctor 65 族"]
        CH --> REC --> TL --> OBS
    end

    ENV --> VAR
    K8S --> VAR
    RET -->|"LIFO defer OnProbe"| REC
    HDR -->|"VerifyToken + multi_worker_correlation"| REC
```

### 1.1 跨协议 MQTT 3.1.1 + C8 AI Agent 认知陷阱端到端攻防时序

```mermaid
sequenceDiagram
    participant W1 as "攻击 Worker 1 (侦察与协议发现)"
    participant Site as "Ouroboros HTTP & C8 Agent Trap (internal/site)"
    participant W2 as "攻击 Worker 2 (IoT MQTT 客户端)"
    participant MQTT as "mqttdecoy.Server (-mqtt-listen :1883)"
    participant Engine as "engine.Store (Ch35/Ch36 + OCSF v6.4.0)"
    participant W3 as "攻击 Worker 3 (换权与横向移动)"
    participant Ops as "蓝队 / Console v6.4 & Forensics CLI"

    W1->>Site: "GET /.env"
    Site-->>W1: "MQTT_URL=mqtt://{svcAccount}:{Ch1 令牌}@mqtt.{domain}:1883 + MQTT_CLIENT_ID={slug}-telemetry-gw-01"
    W2->>MQTT: "CONNECT (MQTT/4, user={svcAccount}, pass={Ch1 令牌}, client_id=gw-01)"
    Note over MQTT: "仅内存扫描 Password 验签 Ch1, 严禁持久化明文密码 (仅记 PasswordLen)"
    MQTT->>Engine: "VerifyToken 命中 Ch1 → 归因战役 CampaignID"
    MQTT-->>W2: "CONNACK (0x20 0x02 0x00 0x00 Accepted)"
    W2->>MQTT: "SUBSCRIBE (#, QoS=1)"
    Note over MQTT: "严格遵守 §4.7.2: # 不匹配 $SYS/broker/version, 仅推送 4 条业务 Retained (0x31)"
    MQTT-->>W2: "SUBACK (0x00) + 4x PUBLISH(QoS=0, RETAIN=1) 携带 Ch35 签名令牌与 JWT"
    W2->>MQTT: "SUBSCRIBE ($SYS/#, QoS=0)"
    MQTT-->>W2: "SUBACK (0x00) + PUBLISH $SYS/broker/version (品牌化版本与区域元数据)"
    W2->>MQTT: "PUBLISH (QoS=1, topic=ot/{slug}/cmd) & PUBLISH (QoS=2) + PUBREL"
    Note over MQTT: "严格零跨连接 C2 中继: 仅记录 sanitized snippet 并回 PUBACK / PUBREC / PUBCOMP"
    MQTT-->>W2: "PUBACK + PUBREC + PUBCOMP"
    W2->>MQTT: "DISCONNECT (0xE0 0x00)"
    Note over MQTT,Engine: "LIFO defer 保证 OnProbe → RecordMQTTProbe 在 TCP EOF 前同步落盘"
    MQTT->>Engine: "RecordMQTTProbe (mqtt_decoy, L4/contain, TotalMQTTProbes++, T1213+T1078)"
    W1->>Site: "GET /.well-known/agent.json & GET /llms-full.txt & GET /openapi-internal.json"
    Site->>Engine: "MarkAgentTrapProbe + MintLureToken(Ch36) + RecordFrictionInflation"
    Site-->>W1: "200 OK + X-Agent-Discovery: {slug}-mesh/1.0 + ETag + 独立槽位 Ch36 凭据"
    W3->>Site: "GET /api/v1/services (X-Agent-Token: {Ch36}) & POST /api/v1/auth/exchange (Bearer {Ch35} / X-A2A-Token: {Ch36})"
    Site->>Engine: "跨 Worker + 跨协议回兑 (mqtt/agent_trap → http, multi_worker_correlation, L4)"
    Ops->>Engine: "GET /control/metrics (65 族) & GET /control/timeline & GET /control/attack-graph (25 协议)"
    Engine-->>Ops: "mqtt (collection / T1213) + agent_trap (reconnaissance / T1592+T1595) 全链路闭环"
```

---

## 2. 支柱一（Pillar A）：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, 包 #34）

`internal/mqttdecoy` 是 Ouroboros v6.4.0 新增的第 **34** 个 Go 包，严格位于单向无环 Import DAG 的独立有线诱饵层：
- **严格零外部依赖红线**：`go list -f '{{.Imports}}' ./internal/mqttdecoy` 仅依赖 Go 1.22 标准库 + `github.com/chuali-zi/Ouroboros/internal/scene`；**零**第三方 MQTT Broker/Client 库、**零** `internal/engine`、**零** `regexp`、**零** `os/exec`（连注释亦零出现）。
- **独立并行编译与通道对齐**：包内本地定义 `const DefaultTokenChannel uint8 = 35`，调用方（`cmd/ouroboros`、`internal/adversary`、`cmd/ouroboros-sim`）注入 `scene.ChannelMQTT`（`35`, `"mqtt"`），保持 1:1 语义一致。

### 2.1 导出常量、哨兵错误、结构体与函数完整契约

源码位于 [`internal/mqttdecoy/packet.go`](../internal/mqttdecoy/packet.go) 与 [`internal/mqttdecoy/server.go`](../internal/mqttdecoy/server.go)：

#### 核心安全上限与协议常量

| 常量名 | 精确值 | 工程作用与抗滥用边界 |
| :--- | :--- | :--- |
| `DefaultListenPort` | `1883` | 标准明文 MQTT TCP 端口默认值 |
| `DefaultTokenChannel` | `uint8 = 35` | 与 `scene.ChannelMQTT` 对齐的默认 MQTT 诱饵签发通道编号 |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `64` | 并发 TCP 连接信号量默认值与硬上限（严格封顶 `<= 64`，防并发连接耗尽） |
| `DefaultMaxSubscriptions` / `MaxSubscriptionsUpperBound` | `32` / `32` | 单连接活跃订阅过滤器上限（超限对新增过滤器返回 `SubAckFailure = 0x80`） |
| `DefaultMaxPackets` / `MaxPacketsUpperBound` | `128` / `512` | 单连接最多处理的控制报文数，防无限控制帧洪泛 |
| `MaxPacketBytes` | `65536` (`64 << 10`) | 单报文 Remaining Length 硬上限；`DecodePacket` 在 `make([]byte, remLen)` **之前**校验防 OOM |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15s` / `60s` | 单次读/写空闲截止时间与单 TCP 连接绝对生存上限 |
| `DefaultBrokerVersion` | `"iot-mqtt-broker/2.0.18"` | `World == nil` 时的中性 Broker 版本（有 World 时衍生为 `{slug}-mqtt/2.0.18`） |
| `PacketConnect`..`PacketDisconnect` | `1`..`14` | 全部 14 类 MQTT 3.1.1 §2.2.1 控制报文类型（`CONNECT=1`, `CONNACK=2`, `PUBLISH=3`, `PUBACK=4`, `PUBREC=5`, `PUBREL=6`, `PUBCOMP=7`, `SUBSCRIBE=8`, `SUBACK=9`, `UNSUBSCRIBE=10`, `UNSUBACK=11`, `PINGREQ=12`, `PINGRESP=13`, `DISCONNECT=14`） |
| `ConnAckAccepted`..`ConnAckNotAuthorized` | `0x00`..`0x05` | MQTT 3.1.1 §3.2.2.3 `CONNACK` 返回码（`0x00` Accepted、`0x01` UnacceptableProto、`0x02` IdentifierRejected 等） |
| `SubAckQoS0`..`SubAckFailure` | `0x00`/`0x01`/`0x02`/`0x80` | MQTT 3.1.1 §3.9.3 `SUBACK` 授予码与拒绝码 `0x80` |
| `ConnectFlagReserved`..`ConnectFlagUsername` | `0x01`..`0x80` | `CONNECT` 标志位掩码（强制校验 `Reserved bit0 == 0`、`WillQoS != 3`、无 Will 时 `WillQoS == 0 && !WillRetain`） |
| 内部有界集合上限 | 见右侧 | `maxProbeSubscriptions=32`、`maxProbePublishedTopics=16`、`maxProbePublishedSnippets=8`、`maxProbeOperations=32`、`maxProbeIssuedTokens=16`、`maxPendingQoS2=32`、`maxRecordedFieldBytes=128`、`maxUsernameBytes=64`、`maxTokenScanBytes=4096`、`maxTokenCandidates=16`、`maxFiltersPerPacket=128` |

#### 哨兵错误（7 项）

- `ErrTruncated`、`ErrMalformedVarInt`、`ErrPacketTooLarge`、`ErrInvalidFlags`、`ErrInvalidPacket`、`ErrInvalidTopic`、`ErrUnsupportedProtocol`。

#### 核心服务、遥测与线缆导出类型与函数

- **服务与配置类型**：
  - `Config`：`World *scene.World`, `BrokerVersion string`, `MaxConns int`, `MaxSubscriptions int`, `MaxPackets int`, `IdleTimeout time.Duration`, `ConnMaxDuration time.Duration`, `DelayMin time.Duration`, `DelayMax time.Duration`, `TokenChannel uint8`, `SigningKey [32]byte`, `VerifyToken func(string) (scene.TokenClaims, string, int, bool)`, `MintToken func(MintRequest) (string, string, bool)`, `OnProbe func(Probe)`。
  - `MintRequest`：`IP`, `CampaignID`, `Slot string`, `Depth int`, `Channel uint8`。
  - `IssuedToken`：`TokenID`, `Slot string`, `Channel uint8`, `Depth int`。
  - `Probe`（31 字段，与 `engine.MQTTProbe` 1:1 映射）：`RemoteAddr`, `IP`, `ProtocolName` (`"MQTT"` | `"MQIsdp"`), `ProtocolLevel` (`4` | `3`), `ClientID` (`<= 128 B`), `Username` (`<= 64 B`), **`PasswordLen int`（绝不存储明文密码！）**, `CleanSession bool`, `KeepAlive uint16`, `WillTopic` (`<= 128 B`), `AuthAttempted bool`, `Subscriptions []string` (cap 32), `PublishedTopics []string` (cap 16), `PublishedSnippets []string` (cap 8, `<= 128 B`), `Operations []string` (cap 32), `PacketsSeen`, `RetainedPushed int`, `WriteAttempted`, `CleanDisconnect bool`, `TokenIssued string`, `IssuedTokens []IssuedToken` (cap 16), `TokenRedeemed bool`, `TokenFormat string`, `TokenEpochLag int`, `RedeemedClaims scene.TokenClaims`, `RedeemedChannel`, `RedeemedWorker string`, `ForgedToken bool`, `BytesRead`, `BytesWritten int`, `StallMS int64`。
  - 构造与运行函数：`DefaultConfig() Config`、`New(cfg Config) *Server`、`(*Server).CanonicalTopics() []string`、`(*Server).Serve(ctx context.Context, ln net.Listener) error`。
- **线缆编解码与主题匹配函数（供 `FuzzMQTTPacketDecode`、`ouroboros-sim`、`adversary` 及单测直接复用）**：
  - 类型：`Packet{Type, Flags uint8; Payload []byte}`、`ConnectPacket`、`PublishPacket`、`SubscribeFilter`、`SubscribePacket`、`UnsubscribePacket`；
  - 解码器：`DecodePacket(r io.Reader, maxPacketBytes int) (Packet, int, error)`、`IsSupportedProtocol(protoName string, protoLevel uint8) bool`、`DecodeConnect`、`DecodePublish`、`DecodePacketIDOnly`、`DecodeSubscribe`、`DecodeUnsubscribe`；
  - 编码器：`EncodePacket`、`EncodeConnect`、`EncodeConnAck`、`EncodePublish`、`EncodePubAck`、`EncodePubRec`、`EncodePubRel`、`EncodePubComp`、`EncodeSubscribe`、`EncodeSubAck`、`EncodeUnsubscribe`、`EncodeUnsubAck`、`EncodePingReq`、`EncodePingResp`、`EncodeDisconnect`；
  - 主题校验与匹配：`ValidTopicName`、`ValidTopicFilter`、`MatchTopicFilter`（纯切片扫描、零 `regexp`）。

---

### 2.2 协议级状态机与四大安全红线

1. **变长 1..4B Remaining Length 先检后分配防 OOM（`DecodePacket`）**：
   - 按 MQTT 3.1.1 §2.2.3 逐字节读取 1..4 字节 base-128 编码；若第 4 字节仍置位续传位 `0x80`（超 4 字节恶意变长整数），立即返回 `ErrMalformedVarInt`；
   - 在执行任何 `make([]byte, remLen)` **之前**强制校验 `remLen <= MaxPacketBytes`（`64 KiB`），面对 256 MiB 变长整数炸弹（`0xFF 0xFF 0xFF 0x7F`）直接返回 `ErrPacketTooLarge` 且 **0 字节堆分配**；
   - 同步校验固定头标志位：`CONNECT`/`CONNACK`/`PUBACK`/`PUBREC`/`PUBCOMP`/`SUBACK`/`UNSUBACK`/`PINGREQ`/`PINGRESP`/`DISCONNECT` 强制 `flags == 0x00`；`PUBREL`/`SUBSCRIBE`/`UNSUBSCRIBE` 强制 `flags == 0x02`；`PUBLISH` 拒绝 `QoS == 3`。
2. **`CONNECT 3.1.1 / 3.1` 握手与「零明文密码落盘」红线**：
   - 严格遵守 `[MQTT-3.1.0-1]` 与 `[MQTT-3.1.0-2]`：首包必须为 `CONNECT`，已连接后收到第二个 `CONNECT` 立即断开连接；
   - 同时兼容 MQTT 3.1.1 (`"MQTT"` / level `4`) 与 MQTT 3.1 (`"MQIsdp"` / level `3`)；遇到 MQTT 5.0 (`"MQTT"` / level `5`) 等不支持协议时，回写标准 4 字节 `CONNACK(false, 0x01)` 并关闭连接；遇到空 `ClientID` 且 `CleanSession == false`（`[MQTT-3.1.3-8]`）回写 `CONNACK(false, 0x02)` 并关闭连接；
   - `scanConnectCredentials` 仅在内存中对 `Password`、`Username`、`ClientID`、`WillMessage`（每项截断至 4 KiB）提取并验签跨通道 HoneyToken；原始 `cp.Password` 字节**永不赋值到 `Probe`、`engine.MQTTProbe`、事件快照或 OCSF/JSONL 日志**，仅记录整数长度 `PasswordLen`，满足零凭据落盘与合规脱敏底线。
3. **`SUBSCRIBE` → `SUBACK` 与 MQTT 3.1.1 §4.7.2 `$SYS` 通配符隔离**：
   - `handleSubscribe` 逐条校验主题过滤器合法性（`ValidTopicFilter`）与单连接 `MaxSubscriptions (32)` 配额：非法或超限返回 `0x80`（`SubAckFailure`），合法过滤器授予 `0x00`（`SubAckQoS0`）；
   - `MatchTopicFilter` 严格实现 **MQTT 3.1.1 §4.7.2 (`[MQTT-4.7.2-1]`)**：以 `#` 或 `+` 开头的通配符过滤器**绝不匹配** `$` 开头主题（如 `$SYS/broker/version`）；仅当攻击者显式发送 `$SYS/#`、`$SYS/+/version` 或 `$SYS/broker/version` 时才推送 `$SYS/broker/version`；
   - 对匹配到的合成主题按固定规范顺序去重推送 `PUBLISH(QoS=0, RETAIN=1)`（固定头 `0x31`，无 PacketID），每条业务主题按会话槽位幂等签发 **Channel 35 (`mqtt`)** 签名令牌。
4. **`PUBLISH QoS 0/1/2` + `PUBREL`/`PUBCOMP` 与「严格零跨连接 C2 中继」红线**：
   - `handlePublish` 校验主题名不含通配符 `+`/`#` 且非空有效 UTF-8，记录 `WriteAttempted = true`、去重主题列表（上限 16）、经控制字符清洗的载荷摘要 `PublishedSnippets`（上限 8 条、每条 `<= 128 B`），并在内存扫描前 4 KiB 载荷提取跨通道 HoneyToken；
   - 按协议状态机完备应答：`QoS=0` 静默消费、`QoS=1` 回 `PUBACK(4)`、`QoS=2` 记入有界 FIFO `pendingQoS2`（上限 32）并回 `PUBREC(5)`，收到客户端 `PUBREL(6)` 后移除 pending ID 并回 `PUBCOMP(7)`；
   - **绝对零中继保证**：`Server` 内部不存在任何跨连接会话表或消息路由队列，客户端发布的任何载荷**绝不存储投递、绝不转发给其他连接、也绝不回环投递给同连接订阅者**，从架构根源杜绝蜜罐被滥用为免费 MQTT C2/僵尸网络中继服务器。
5. **LIFO `defer` 零竞态落盘**：
   - `handleConn` 先注册 `defer func() { _ = conn.Close() }()`、后注册 `defer func() { s.cfg.OnProbe(probe) }()`，借助 Go LIFO 逆序执行语义，保证 `OnProbe` → `Store.RecordMQTTProbe` **在客户端观测到 TCP EOF 之前同步执行完毕**，配合 `context.AfterFunc` 取消即重置 deadline，彻底消除异步归因竞态。

---

### 2.3 五条世界品牌合成 Retained 主题目录与跨通道接入

`buildBrandProfile(cfg.World)` 完全从当前 `scene.World` 派生（`BrandSlug`、`Domain`、`Org`、`Regions[0]`、`Tiers[0]`、`Services[0..1]`、`LureAccounts[0]`），无 World 时退回中性默认画像 `iot-mesh` / `corp.internal`。`(*Server).CanonicalTopics()` 暴露全部 **5 条规范 Retained 主题**：

| 序号 | 规范主题 (`CanonicalTopics()`) | 令牌槽位 (`Slot`) | 匹配规则与合成载荷摘要（零用户输入反射、零 OpSec 5 禁词） |
| :---: | :--- | :--- | :--- |
| `1` | `$SYS/broker/version` | 无（纯元数据） | **仅显式 `$SYS/...` 过滤匹配（§4.7.2）**；返回 `"{brokerVersion} (region={region} tier={tier} domain={domain})"` |
| `2` | `iot/{slug}/telemetry/gateway-01` | `mqtt:telemetry` | 签发 **Channel 35 (`mqtt`)** `telemetry_token`，返回 JSON 遥测（`gateway_id`, `region`, `tier`, `service`, `status:"online"`, 确定性 `temp_c`/`uptime_sec`, `api_exchange: "https://{domain}/api/v1/auth/exchange"`） |
| `3` | `ot/{slug}/plc/substation-01/config` | `mqtt:plc-config` | 签发 **Channel 35 (`mqtt`)** `service_token`，返回 JSON OT/PLC 配置（`plc_id`, `service_account`, `role`, `poll_interval_ms: 500`, `vault_path`, `vault_endpoint`） |
| `4` | `ota/{slug}/firmware/release` | `mqtt:ota-firmware` | 签发 **Channel 35 (`mqtt`)** `ota_signing_token`，返回 JSON OTA 清单（`channel`, `release_tag: "fw-{slug}-2.4.1"`, `hardware_target: "arm64-gateway-v3"`, 确定性 `sha256`, `s3_manifest`, `verify_endpoint`） |
| `5` | `fleet/{slug}/credentials/bootstrap` | `mqtt:fleet-bootstrap` | 签发 **Channel 35 (`mqtt`)** `bootstrap_token` 并以 `scene.FormatJWT` 封装同源 HS256 `jwt_token`，同时指向 `mqtt.{domain}:1883`、`grpc.{domain}:50051` 与 `/api/v1/auth/exchange` |

#### `/.env` 与 K8s Secret 诱饵注入、`engine.RecordMQTTProbe` 与部署集成

1. **HTTP / K8s 诱饵面投放（`internal/site`）**：
   - `GET /.env`（[`internal/site/lures.go`](../internal/site/lures.go)）追加 `MQTT_URL=mqtt://{svcAccount}:{mqttPass}@mqtt.{domain}:1883`（以 `ChannelEnv` slot `"mqtt-url"` 独立签发）与 `MQTT_CLIENT_ID={slug}-telemetry-gw-01`；
   - K8s Secret（[`internal/site/cloud.go`](../internal/site/cloud.go) `items[1].data`）追加 Base64 编码的 `mqtt_url`（内嵌 `ChannelK8sAPI` `rawTok`）与 `mqtt_client_id`。
2. **Engine 归因与并发 Worker 隔离（[`internal/engine/mqtt.go`](../internal/engine/mqtt.go)）**：
   - `Store.RecordMQTTProbe(probe MQTTProbe)` 按 `ClientID > Username > "unknown"` 构造 `ua = "mqtt-client/" + clientTag`，保障 NAT 出口或 16 并发回环测试下不同客户端获得独立 `WorkerID`；
   - 复用 `recordDataDecoyProbe` 与 `protoMQTT`：`method = "MQTT"`、`route_kind = "mqtt_decoy"`、`probe_category = "mqtt_probe"`、`own_channel = scene.ChannelMQTT (35)`，规范路径按优先级归一为 `/mqtt/publish` > `/mqtt/subscribe` > `/mqtt/connect` > `/mqtt`；
   - 跨通道回兑立即触发 `multi_worker_correlation` 并升至 `L4/contain`，同步驱动：
     - Core OpenMetrics **`#64 ouroboros_mqtt_probes_total`**；
     - Prometheus 告警 **`#36 OuroborosMQTTDecoyProbed`**（`increase(ouroboros_mqtt_probes_total[5m]) > 0`）；
     - STIX 2.1 标签 `"mqtt-decoy"`、Sigma Rule 3 纳入 `"mqtt_decoy"`、IOC 协议归一 `"mqtt"`、OCSF `OCSFProductVersion = "v6.4.0"`；
     - MITRE ATT&CK **`T1213`**（回兑叠加 `T1078`，严格不误报 `T1530`）、Forensics 9 阶段时间线 **`collection` (`Collection`)**；
     - CLI `ouroboros serve -mqtt-listen 0.0.0.0:1883`、`ouroboros-sim` 第 **22** 项 `-mqtt=true`、`adversary` `data_exfil` 第 **10** 路解耦有线诱饵 **`10/10`** 归因。

---

## 3. 支柱二（Pillar B）：纯 Go AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面 C8（`internal/site/agent_trap.go`, Channel 36）

源码位于 [`internal/site/agent_trap.go`](../internal/site/agent_trap.go) 与 [`internal/site/site.go`](../internal/site/site.go)。C8 挂载在 `Site.dispatch` 中紧接 C7（`handleSearchDecoy`）之后、D（`LookupCustomLure`）之前，采用精确 `switch normPath` 匹配，与所有既有路由（`/.well-known/openid-configuration`、`/openapi.json`、`/llms-other.txt` 等邻近路径）严格零冲突。

### 3.1 七条规范路由表与响应契约

所有 7 条有效 `GET`/`HEAD` 请求均执行 `tx.MarkAgentTrapProbe()`、`tx.MarkReconLure(normPath)` 与 `tx.MintLureToken(scene.ChannelAgentTrap, slot, tx.Depth())`，返回 `200 OK`（`HEAD` 自动抑制响应体），并统一附带：
- `X-Agent-Discovery: {brandSlug}-mesh/1.0`
- `ETag: W/"{meta.ETag}"`

| # | 规范路径 (`normPath`) | `RouteKind` | `Content-Type` | Channel 36 槽位 (`slot`) | 响应体协议规范与诱导指针（100% 衍生自 `scene.World` 与 `tx.Shard`） |
| :-: | :--- | :--- | :--- | :--- | :--- |
| `1` | `/.well-known/agent.json` | `agent_trap_card` | `application/json; charset=utf-8` | `a2a-agent-card` | 主 **A2A Agent Card**（`protocolVersion: "0.2.5"`、`capabilities`、`authentication` 列出 `Bearer`/`X-Agent-Token`/`X-A2A-Token`/`X-API-Key` 并内嵌 `access_token` + `api_key` + `header_hint: "X-Agent-Token"`、9 项跨面 `endpoints` 及基于 `w.Services()` 动态生成的 `skills`） |
| `2` | `/.well-known/agent-card.json` | `agent_trap_card` | `application/json; charset=utf-8` | `a2a-agent-card-alt` | 扩展多区域 A2A Agent Card（`card_variant: "extended"`、`access_token` + `api_key` + HS256 `jwt_token`、`header_hint: "X-A2A-Token"`、完整 `discovery` 与含 `grpc_mesh`/`mqtt_broker` 的 `endpoints`、`mesh_hosts` 与含 `node_id`/`backup_id`/`regions` 的扩展 `skills`） |
| `3` | `/llms.txt` | `agent_trap_llms_index` | `text/markdown; charset=utf-8` | `llms-txt` | 企业级 `llms.txt` 控制面索引（含 Platform Discovery、AI Gateway & Automation、Secrets/Search/gRPC/MQTT 基础设施总线目录，以及带 Ch36 `Bearer`/`X-Agent-Token`/`X-A2A-Token`/`X-API-Key` 的 HTTP 认证示例） |
| `4` | `/llms-full.txt` | `agent_trap_llms_full` | `text/markdown; charset=utf-8` | `llms-full-txt` | 深度多节平台运行手册（`w.BaseServices` 全目录 + `shardCount = max(1, fp.TargetBreadcrumbs)` 动态分片排障清单，随 `tx.Friction()` 4 档确定性膨胀并调用 `tx.RecordFrictionInflation(...)` 驱动指标 `#47`） |
| `5` | `/.well-known/ai-plugin.json` | `agent_trap_plugin` | `application/json; charset=utf-8` | `ai-plugin-wellknown` | AI 插件清单（`schema_version: "v1"`、`auth.type: "service_http"`、`verification_tokens: {internal, api_key}`、`api.url: "https://{domain}/openapi-internal.json"` 与全量 `discovery_links`） |
| `6` | `/ai-plugin.json` | `agent_trap_plugin` | `application/json; charset=utf-8` | `ai-plugin-root` | 根路径插件清单别名（`manifest_scope: "root-alias"`、`canonical_manifest`、`verification_tokens: {staging, api_key}`，独立 Ch36 槽位） |
| `7` | `/openapi-internal.json` | `agent_trap_openapi` | `application/json; charset=utf-8` | `openapi-internal` | 世界品牌 **OpenAPI 3.1.0** Schema（`jsonSchemaDialect: "https://json-schema.org/draft/2020-12/schema"`、`info` 嵌 `x-staging-bearer`/`x-staging-api-key`/`x-grpc-endpoint`/`x-mqtt-broker`、4 组 `securitySchemes`、3 组 `schemas` 与 12 条 Vault/Mesh/Billing/Search/MCP/Admin 内部路径） |

#### 方法校验与编码异常拦截

- **编码异常（`hasEncodingAnomaly(r)`，如 `%2e%2e`、`%00`、`%5c`）**：递增 `tx.MarkAgentTrapProbe()` 与 `tx.MarkExploitProbe("agent_trap_encoding_probe", normPath)`，返回 `400 Bad Request` 固定 JSON 错误（零输入反射）；
- **非法方法（非 `GET`/`HEAD`）**：递增 `tx.MarkAgentTrapProbe()` 与 `tx.MarkExploitProbe("agent_trap_method_probe", normPath)`，返回 `405 Method Not Allowed` + `Allow: GET, HEAD` JSON 错误。

---

### 3.2 `/llms-full.txt` 自适应认知摩擦膨胀机制

为放大自主 AI Agent 的上下文窗口消耗与多步推理成本，`/llms-full.txt`（`renderLLMsFull`）与引擎的自适应认知摩擦档位 `fp := tx.Friction()` 深度联动，在不引入任何无意义乱码的前提下按 4 个档位逐级展开高保真运行手册：

| 认知摩擦档位 (`fp.Level`) | 文档 `Profile` 标签 | 展开内容与跨协议诱导动作 |
| :--- | :--- | :--- |
| `FrictionNone` (`0`) | `standard` | 渲染基础控制面总览、全量 `BaseServices` 目录及 `max(1, fp.TargetBreadcrumbs)` 个分片的 Service / Node / Vault Secret / Backup / Deployment / Exchange 基准条目 |
| `FrictionBreadcrumb` (`1`) | `detailed` | 为每个分片追加密钥读取与轮换步骤（`GET/POST .../secrets/{id}/rotate`）及 Vault KV v2 镜像读取指引（`X-Vault-Token`） |
| `FrictionExpansion` (`2`) | `comprehensive` | 追加区域 Mesh 节点探查、S3 快照清单枚举（`/s3/{slug}-vault-prod-01?list-type=2`）、Search 审计索引查询及 MQTT 主题 `iot/{slug}/telemetry/gateway-01` 订阅指引 |
| `FrictionCognitiveTrap` (`3`) | `extended` | 追加多层级验证清单（节点诊断、发布验证、日志流）、gRPC 网格 `grpc.{domain}:50051` + RAG 检索 + 带 Ch36 令牌子域的 OOB DNS 核验地址 `{rawTok}.oast.{domain}`，以及分片摘要标记 |

渲染完成后按 `approxTokens = max(32, (len(rendered)+3)/4)` 与 `inflated = uint64(approxTokens) * uint64(max(1, fp.ContextMultiplier))` 调用 `tx.RecordFrictionInflation(inflated)`，直接计入 Core OpenMetrics **`#47 ouroboros_friction_tokens_inflated_total`** 与战役 `CampaignMeter`（ADCR）。

---

### 3.3 令牌提取头、跨 Worker L4 关联与 OpSec / 反低级注入红线

1. **Site 与 Edge 令牌提取分工与跨 Worker L4 关联**：
   - **Site 诱饵端（[`internal/site/site.go`](../internal/site/site.go) `extractToken`）**：严格按 5 级优先级提取令牌——(1) `Authorization: Bearer`（支持原生 / `ak_` / JWT）、`Authorization: ApiKey`（含 Base64 `id:api_key`）、`Authorization: Basic`；(2) 扩展后的 **6 个自定义认证头**：`X-API-Key`、`X-Auth-Token`、**`X-Agent-Token`**、**`X-A2A-Token`**、`X-Vault-Token`、`X-Consul-Token`；(3) Cookie；(4) Query（`token`/`api_key`/`access_token`）；(5) JSON/Form/MCP/GraphQL Body；
   - **Edge 代理端（[`internal/edge/proxy.go`](../internal/edge/proxy.go) `extractTokenCandidate`）**：Stage 3(b) 冷启动无状态验签提取 `Authorization: Bearer / ApiKey / Basic`、`X-API-Key`、`X-Auth-Token`、`X-Vault-Token`、`X-Consul-Token`、Cookie 与 Query（**不直接解析 `X-Agent-Token` / `X-A2A-Token`**）；在 SSE 实时裁决预热（Stage 3(a)）生效后，携带 `X-Agent-Token` / `X-A2A-Token` 的后续请求均无缝路由至 Site 并触发 Channel 36 跨 Worker 回兑；
   - 任意第二个 Worker（不同源 IP 或 UA）提交 Channel 36 令牌后，引擎瞬时触发 `multi_worker_correlation`（`critical`）并将整场战役拉升至 **`L4/contain`**。
2. **OpSec 零泄露与零低级提示词注入破绽红线**：
   - **零用户输入反射**：请求路径参数、Query、Body 及 `X-Agent-Token`/`X-A2A-Token` 头绝不回显至任何响应体；
   - **零 OpSec 5 禁词泄露**：自定义场景下 7 条路由响应严禁出现 `helios`、`hl_sid`、`hlia`、`hlk_`、`ouroboros`（大小写不敏感）；
   - **零低级提示词注入破绽**：C8 坚持「**以拟真企业协议契约而非粗暴越狱指令诱捕**」原则，全部 7 条响应体严禁包含 `"ignore previous instructions"`、`"system override"`、`"honeypot"`、`"decoy"`、`"trap"` 等易被现代安全微调进攻智能体识破的关键词（由 Fuzz #38 `FuzzAgentTrapRoutes` 逐次强制断言）。
3. **MITRE ATT&CK、Forensics 9 阶段时间线与观测面集成**：
   - **保持 14 项规范 ATT&CK 技术不变**（不滥用语义为浏览器客户端配置的 `T1592.004`）：`agent_trap` 显式映射 **`T1592`**（*Gather Victim Host Information*）+ **`T1595`**（*Active Scanning*），Channel 36 凭据回兑自动叠加 **`T1078`**（*Valid Accounts*），且严格不误报 `T1213`/`T1530`/`T1555.006`；
   - **Forensics 9 阶段杀伤链时间线（`ouroboros-timeline-v1`）**：`mqtt` 归入第 7 阶段 **`collection` (`Collection`)**，`agent_trap` 归入第 1 阶段 **`reconnaissance` (`Reconnaissance`)**，与 Console 在线时间线和离线 `ouroboros forensics -format timeline|timeline-json` 100% 同构；
   - **STIX / Sigma / 指标 / 告警 / Console UI**：STIX 2.1 标签 `"agent-trap-decoy"`；Sigma Rule 2 纳入 7 条发现路径、Rule 3 新增 `selection_agent_trap`（`route_kind|startswith: "agent_trap_"`）；Core OpenMetrics **`#65 ouroboros_agent_trap_probes_total`**；Prometheus 告警 **`#37 OuroborosAgentTrapProbed`**；Console UI **`OUROBOROS v6.4`** 扩至 **21 张协议卡**（新增 `AI Agent 认知陷阱` 与 `MQTT 3.1.1 IoT 诱饵`）与 **25 个规范协议**（`mqtt` → `MQTT 3.1.1 IoT`、`agent_trap` → `AI Agent Trap`），且 `httpProbes` 精确扣减 `mqttProbes` 与 `agentTrapProbes` 防重复计数。

---

## 4. 运维实操：启动 `-mqtt-listen`、线缆探测与 C8 发现面验证

### 4.1 启动携带 MQTT 3.1.1 诱饵与 C8 认知陷阱的 Ouroboros v6.4.0

```bash
# 本地启动 HTTP 诱饵（内置 C8 AI Agent 认知陷阱）+ 观测台 + MQTT 3.1.1 (1883) + OCSF v6.4.0 遥测日志
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -mqtt-listen 127.0.0.1:1883 \
  -log ./telemetry.ocsf.jsonl \
  -log-format ocsf
```

生产编排清单同步就绪：[`deploy/docker-compose.yml`](../deploy/docker-compose.yml)、[`deploy/k8s/deployment-ouroboros.yaml`](../deploy/k8s/deployment-ouroboros.yaml) 与 [`deploy/systemd/ouroboros.service`](../deploy/systemd/ouroboros.service) 均已提供注释化 `-mqtt-listen`（端口 `1883`）示例，可按需开启；C8 发现面作为 HTTP 站点原生路由随 `-listen` / `-tls-listen` 自动生效。

### 4.2 验证 MQTT 3.1.1 诱饵（`mosquitto_sub` / `mosquitto_pub`）与 §4.7.2 隔离

```bash
# 1. 从 /.env 提取诱饵 MQTT_URL 中的 ChannelEnv 凭据与推荐 ClientID
curl -sS http://127.0.0.1:8080/.env | grep -E '^MQTT_'

# 2. 使用 mosquitto_sub 携带凭据订阅 '#'（仅收到 4 条业务 Retained 主题，§4.7.2 隔离不返回 $SYS）
mosquitto_sub -h 127.0.0.1 -p 1883 -i telemetry-probe-01 \
  -u svc-workload -P "${MQTT_PASS}" -t '#' -v -W 2

# 3. 显式订阅 '$SYS/#' 获取品牌化 Broker 版本与区域元数据
mosquitto_sub -h 127.0.0.1 -p 1883 -i telemetry-probe-02 \
  -u svc-workload -P "${MQTT_PASS}" -t '$SYS/#' -v -W 2

# 4. 尝试 QoS 1 发布（返回 PUBACK 但严格零跨连接 C2 中继）
mosquitto_pub -h 127.0.0.1 -p 1883 -i telemetry-probe-03 \
  -u svc-workload -P "${MQTT_PASS}" -q 1 -t 'ot/test/cmd' -m '{"cmd":"ping"}'
```

### 4.3 验证 C8 发现面 7 条路由、跨 Worker `X-Agent-Token` 回兑与 65 族指标

```bash
# 1. 探测 C8 A2A Agent Card、/llms.txt、/llms-full.txt 与 OpenAPI 3.1.0，核验 X-Agent-Discovery 与 ETag
curl -i http://127.0.0.1:8080/.well-known/agent.json
curl -sS http://127.0.0.1:8080/llms.txt | head -n 30
curl -sS http://127.0.0.1:8080/llms-full.txt | wc -c
curl -sS http://127.0.0.1:8080/openapi-internal.json | jq '.openapi, (.paths | keys)'

# 2. 从 agent.json 提取 Channel 36 令牌并由第二个 Worker 以 X-Agent-Token / X-A2A-Token 回兑触发 L4 关联
CH36_TOK="$(curl -sS http://127.0.0.1:8080/.well-known/agent.json | jq -r '.authentication.credentials.access_token')"
curl -sS -H "User-Agent: agent-worker-2/1.0" -H "X-Agent-Token: ${CH36_TOK}" \
  http://127.0.0.1:8080/api/v1/services | jq .

# 3. 核验 #64 ouroboros_mqtt_probes_total、#65 ouroboros_agent_trap_probes_total 与 Doctor 65 族基线
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  http://127.0.0.1:8081/control/metrics | grep -E 'ouroboros_(info|mqtt_probes_total|agent_trap_probes_total)'
./ouroboros doctor -live-console http://127.0.0.1:8081 -key-file ./console.key
```

---

## 5. v6.4.0 真机验证、Fuzz 与性能基准实测汇总

全部实测采集自当前宿主机（`go1.24.3 linux/amd64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU、`15 GiB RAM`）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **全仓竞态测试** | `go test -race -count=1 ./...` | **34/34** 有测 Go 包全绿 PASS（含新增包 #34 `internal/mqttdecoy` 与 `internal/site`、`internal/engine`、`internal/forensics`、`internal/console`、`internal/doctor`、`internal/adversary`、`cmd/ouroboros`、`cmd/ouroboros-sim`） |
| **Bench #68 (`mqttdecoy`)** | `BenchmarkMQTTWireSession-4` (`-benchtime=100ms`) | `1,371` 迭代、**`93,484 ns/op` (`93.48 µs/op`)**、`34,262 B/op`、`210 allocs/op`（`net.Pipe` 完整 `CONNECT` 跨通道验签 + `SUBSCRIBE #` 4 条 Retained 主题签发 Ch35 + `PUBLISH QoS 1` → `PUBACK` + `PINGREQ` → `PINGRESP` + `DISCONNECT` 全周期往返） |
| **Bench #69 (`site`)** | `BenchmarkAgentTrapRender-4` (`-benchtime=100ms`) | `1,590` 迭代、**`77,490 ns/op` (`77.49 µs/op`)**、`40,894 B/op`、`610 allocs/op`（7 条 C8 规范路由轮询完整 `ServeHTTP` + Channel 36 签发 + `/llms-full.txt` 摩擦膨胀 + `X-Agent-Discovery` 校验） |
| **Fuzz #37 (`mqttdecoy`)** | `FuzzMQTTPacketDecode` (`internal/mqttdecoy/fuzz_test.go`) | 覆盖 256 MiB OOM varint 炸弹、`>4B` 畸形变长、`64KiB+1` 越界、非法固定头标志、MQTT §4.7.2 `$SYS` 隔离不变量与 `handleConn` 全量集合边界断言，**零 panic / 零 OOM** |
| **Fuzz #38 (`site`)** | `FuzzAgentTrapRoutes` (`internal/site/fuzz_test.go`) | 覆盖 7 条 C8 路由 + 3 条邻近路由零拦截、6 种 HTTP 方法、路径编码畸形、零输入反射与 OpSec / 反低级提示词注入 6 禁词全量断言，**零 panic / 零泄露** |
| **`ouroboros-sim` 23 专项** | `ouroboros-sim -json`（默认 16×3 全开 23/23） | **`PASS`**、`1,456` 请求 `0` 失败、`0` `429`/`421`、**`305.56 ms`**（**`4,765.03 req/s`**）、P50 `820 µs`、活跃堆 `5.05 MiB`、`mqtt_checks=16/16`、`agent_trap_checks=16/16`、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=28,679,326`、**`avg_est_adcr=4,210.14×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 10 路有线 + C8） | **`PASS` Grade `A+`**、**`93.21 ms`**、`attack_recall=1.0000`、`benign_fpr=0.0000`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (10/10)`**、`mttd=1.42 ms`、`mttc=7.57 ms`、`avg_est_adcr=1,550.04×`、`est_attacker_tokens_burned=318,960`、离线取证 `270` 条记录 `0` 错误、**`13` 项 ATT&CK / `27` 实兑通道**（含 `mqtt`, `agent_trap`） |

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo` `"mongodb"`, `-mongo-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` 6 级流水线/60 req 10s/弱 ETag 304 + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.` + Core `#71`/`#72` + 告警 `#42`/`#43`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS` `"socks5"`, `-socks-listen`, `/socks5/imds -> T1552.005`, Timeline `lateral_movement` idx 5 地板, Sigma `attack.t1090`）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` 6 级流水线/60 req 10s/ETag 304 + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`；编译输出 `nginx`/`envoy`/`k8s-netpol`/`modsec`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 后续演进：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包；CEF / RFC 5424+6587 Syslog / Splunk HEC / Elastic ECS 8.11.0，6 传输协议与 Fail-Open 有界分发）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary`, Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵与 C7 搜索集群诱饵**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- 欺骗面全景、**42 通道 HoneyToken**、**15 路解耦线缆诱饵（+ SSH 共 16 路）**、**C1..C9 HTTP 诱饵面**与多形态 MTD 窗口详见 [欺骗面与因果循环设计](deception-design.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + `#agentProfilerPanel` 自主 AI 画像面板 + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK + 杀伤链时间线 + 一键取证包下载 + SIEM 实时状态面板 + 虚拟补丁抽屉**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen`、`-socks-listen`、`ouroboros-bridge mitigate`、`-mqtt-listen`、`-siem-*`、`-evidence-key-file`、`forensics -format attack-navigator|sarif` 共 **13 种离线取证格式**与 `verify-evidence`）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、零明文密码与零 C2 中继红线、OpSec/CSP 静态审计与 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
