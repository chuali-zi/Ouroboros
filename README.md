# Ouroboros（衔尾蛇）v6.4.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 第 34 包 + `-mqtt-listen` + Channel 35 `ChannelMQTT`，零第三方 MQTT 库、`engine`/`regexp`/`os/exec`，变长 1..4B Remaining Length 64 KiB 先检后分配防 OOM、`CONNECT 3.1.1/3.1` 零明文密码落盘、`SUBSCRIBE` 严格遵守 MQTT 3.1.1 §4.7.2 `$SYS` 通配符隔离、5 条世界品牌合成 Retained 主题签发 Ch35 + JWT、`PUBLISH QoS 0/1/2` + `PUBREL`/`PUBCOMP` 严格零跨连接 C2 中继、LIFO `defer` 同步落盘与 `/.env`/K8s Secret 诱饵注入）、纯 Go AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`，零冲突挂载 7 条规范路由 `/.well-known/agent.json` / `/.well-known/agent-card.json` / `/llms.txt` / `/llms-full.txt` / `/.well-known/ai-plugin.json` / `/ai-plugin.json` / `/openapi-internal.json`，A2A 0.2.5 + OpenAPI 3.1.0 + 自适应认知摩擦膨胀 `/llms-full.txt` + 零 OpSec 泄露与零低级提示词注入破绽 + `Authorization: Bearer`/`X-Agent-Token`/`X-A2A-Token`/`X-API-Key` 跨 Worker L4 关联）、纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, Channel 34）与离线/在线攻击杀伤链血缘时间线（`ouroboros-timeline-v1`）、纯 Go 7 格式离线金丝雀诱饵资产生成器（`internal/canary`, Channel 33）、OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）、AMQP 0-9-1 (RabbitMQ) 与合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` + 双端 `Authorization: ApiKey`）、全栈 14 项 MITRE ATT&CK、Core 65 族 / Edge 20 族 = 85 族 OpenMetrics（91 序列）与 37 条 Prometheus 告警、Console UI `OUROBOROS v6.4`（21 张协议卡 + 25 规范协议图谱 + 杀伤链时间线）、纯 Go 签名策略分发包（`internal/bundle`）与联邦集群指挥面及 Edge 防回滚热更新、自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）、云密钥控制面（Vault / Consul / etcd v3）、Per-IP 突发自动分流、策略漂移 CI 审计、LDAPv3 / Memcached / MySQL v10 / Docker & OCI / TLS JA4 / WebSocket / `GET /mcp` SSE / 24/7 日志轮转与 Webhook 重试 / 多节点 HMAC 联邦 / 认知摩擦 AI 网关 / Redis・PG・SMTP・UDP DNS・Git/S3 迷宫、离线五格式场景编译器及 23 项专项 CI/CD 回归闸门。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v6.4.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2 / v5.0 / v5.1 / v5.2 / v5.3 / v6.0 / v6.1 / v6.2 / v6.3` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v6.4.0`**，**34/34 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v6.4.0` | 核心主动防御循环蜜罐、MQTT 3.1.1 IoT/OT 线缆诱饵、C8 AI 智能体认知陷阱、gRPC/h2c 东西向微服务诱捕面、离线/在线杀伤链血缘时间线引擎、联邦签名包发布节点、集群指挥面、OASIS TAXII 2.1 只读威胁情报服务端、部署安全自检（`ouroboros doctor`）与离线取证 CLI：**v6.4.0 新增纯 Go MQTT 3.1.1/3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 包 #34 + `-mqtt-listen` + Channel 35 `ChannelMQTT` + 零明文密码落盘 + §4.7.2 `$SYS` 隔离 + 5 合成 Retained 主题 + 零跨连接 C2 中继 + `/.env`/K8s Secret 注入 + STIX `"mqtt-decoy"` + Core `#64 ouroboros_mqtt_probes_total`）、纯 Go AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`, 7 条规范路由 + A2A 0.2.5 / OpenAPI 3.1.0 / 自适应膨胀 `/llms-full.txt` + `X-Agent-Token`/`X-A2A-Token` 跨 Worker 提取 + 零低级提示词注入破绽 + STIX `"agent-trap-decoy"` + Core `#65 ouroboros_agent_trap_probes_total`）与 Console UI `OUROBOROS v6.4`（7 主导航 + 21 张协议态势卡 + 25 规范协议 / 36 通道 / 14 ATT&CK 纯 SVG 攻击拓扑 + 杀伤链时间线 + `#openTaxii` 抽屉 + `/control/cluster` 集群指挥面 + 18 个强鉴权控制面端点）**；完整覆盖 Core OpenMetrics **65 族 / 71 序列**、`ouroboros doctor` 默认期望 65 族（7+1 项自检）、gRPC/h2c（`-grpc-listen`, Channel 34）、离线金丝雀 Channel 33 跨 MTD 首兑入账（`-canary-key-file`）、AMQP 0-9-1（`-amqp-listen`）、C7 Search 集群、签名策略包托管 `GET /federation/bundle`（+ `SIGHUP` 热重载）、Vault/Consul/etcd v3（`C6`）、LDAPv3/Memcached/MySQL v10、Docker/OCI 容器 API（`C5`）、原生 TLS JA4、WebSocket、HTTP REST + MCP SSE + GraphQL + `DiagWorkflow` + 云 IMDS/K8s + 深度 Git/S3 + AI 网关/RAG + SSH/Redis/PG/SMTP/UDP DNS、多节点 HMAC 联邦网、24/7 轮转日志与 Webhook 重试、**36 通道** HoneyToken、`CampaignMeter`、OCSF `2004` (`v6.4.0`) / STIX 2.1 / Sigma v2 & IOC 导出与 SSE `/control/verdicts/stream` |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v6.4.0` | 预渗透到动态防御策略、联邦集群拓扑编译、策略漂移 CI 审计与签名分发包签发/验签器：支持 `sign-bundle`（签名前强检 `edge.LoadPolicyBytes` 与可选 `scene.Compile`，原子 `0644` 落盘或 `-` stdout）与 `verify-bundle`（严格退出码 `0`/`1`/`2`）、`compile`（6 规则 `TruthGate` + `UAFG v1.0` + Edmonds-Karp 最小割 + 4+1 产物含 `-nodes` `federation-mesh.json`）、`drift` 漂移审计、`diff -retire-out`、`preflight` 8 项闸门与 `feedback` 闭环 |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v6.4.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**：支持大小写不敏感 `Authorization: ApiKey`（直传 / `ak_` / Elasticsearch `Base64(id:api_key)` 四编码）、`X-Vault-Token`/`X-Consul-Token` 提取（结合 SSE 预热 Stage 3(a) 无缝导流 `X-Agent-Token`/`X-A2A-Token` 至 C8/Site）、远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新（`-policy-url`/`-policy-key-file`/`-policy-poll`）、Per-IP 突发自动分流（`BurstTracker`, `27.80 ns/op, 0 allocs`）、原生 HTTPS 终结 `-tls-listen`、16 节点 0-alloc 一致性哈希诱饵池（`18.92 ns/op`）、L3/L4 自适应 Tarpit（`<= 5s`）、`atomic.Pointer[Policy]` 热重载、`300s` 0-alloc 熔断器、`VerdictCache` + SSE 与回环 `/edge/{stats,metrics (20 族),reload}` |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v6.4.0` | 离线 **五格式**场景编译器、语义 Diff 工具与 **多格式离线金丝雀诱饵资产生成器**：支持 **`canary`** 子命令（调用 `internal/canary` 包 #32，确定性生成 `.env.production` / `kubeconfig.yaml` / `aws_credentials` / `docker_config.json` / `terraform.tfvars` / `ssh_config` / `architecture-canary.svg` 全 7 格式资产与 `canary-manifest.json`，支持 `-canary-key-file` 0600 共享密钥隔离与原子 `0644` 落盘），并完整保留 `compile`/`inspect`/`diff` 五格式摄入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）与 `scene.Compile()` `<= 32 KiB` 强检 |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v6.4.0` | 纯 Go 多 Worker 并发基准、**CI/CD 回归闸门**与 **5 原型 10 路解耦有线诱饵 + C8 认知陷阱自主攻击演练场**仿真器：支持 **`-gauntlet`**（`internal/adversary` 本地全真回环 5 原型 + **10 路解耦有线协议诱饵含 MQTT / gRPC / AMQP** + C8 AI Agent Trap + Search/`T1530` + 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze` 输出 `ouroboros-gauntlet-v1` Text/JSON/Markdown 计分卡）以及默认全开 **23 项专项**（含第 22 项 `-mqtt=true` 与第 23 项 `-agent-trap=true`）并发快测与 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 回归闸门 |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐（含 **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, Channel 35 `ChannelMQTT`）与纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）及 Console UI `OUROBOROS v6.4`（21 协议卡 + 25 协议图谱 + 85 族 OpenMetrics + 37 条告警）**、纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵与离线/在线同构攻击杀伤链及 HoneyToken 血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）、纯 Go 7 格式离线金丝雀诱饵资产生成器与 Channel 33 跨 MTD 首兑自动入账闭环、纯 Go OASIS TAXII 2.1 只读威胁情报服务端 5 端点、AMQP 0-9-1 消息队列诱饵、合成 Elasticsearch / OpenSearch 搜索集群诱饵与双端 `Authorization: ApiKey` 提取、纯 Go 签名策略/场景分发包与联邦集群指挥面、25 协议 / 36 通道 / 14 ATT&CK 纯 SVG 5 层攻击拓扑图谱、自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 认知陷阱对抗演练场、云密钥控制面 Vault/Consul/etcd v3、RFC 4511 LDAPv3 / Memcached / MySQL v10 / Docker & OCI 容器逃逸诱捕面、`ouroboros doctor` 7+1 项自检、原生 TLS JA4、RFC 6455 WebSocket 与 `GET /mcp` SSE、24/7 日志轮转与 Webhook 重试、多节点 HMAC 联邦网、认知摩擦与合成 AI 网关/RAG、离线 **14 项 ATT&CK** 取证引擎、Redis/PostgreSQL/ESMTP SMTP/UDP DNS 与深度 Git/S3 循环迷宫）、离线五格式场景编译器与金丝雀生成器、Fail-Open 边缘代理、预渗透动态防御与策略签名/漂移编译器、原生 **85 族 OpenMetrics** 总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实 MQTT IoT/OT Broker、真实自主 AI Agent 控制网、真实 gRPC 微服务网格、真实消息队列/搜索引擎、真实云密钥库/控制面、真实企业目录/缓存、真实容器引擎、真实邮件中继、真实推理模型、公网可写 TIP 或反击武器** | 纯内存确定性合成状态，MQTT 3.1.1 诱饵绝不持久化明文密码且严格零跨连接/同连接 C2 消息中继；C8 认知陷阱严格零用户输入反射、零 OpSec 5 禁词与零低级提示词注入破绽；gRPC/h2c 诱饵绝不解压压缩帧且无真实下游 RPC 调用；离线金丝雀文件绝不落盘签名密钥且 SVG 零主动内容；TAXII 2.1 与 Timeline 服务端严格回环只读（鉴权绝对前置）；零真实 RabbitMQ/AMQP 队列存储、零真实 Elasticsearch/OpenSearch 集群、零真实 Vault/Consul/etcd 密钥或集群回连、零真实目录/AD 域控、零共享缓存状态污染、零真实容器/Docker Socket、零真实 LLM 推理、零外发邮件、无真实 MySQL/PostgreSQL/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、演练场 100% 限于本地回环 `127.0.0.1:0`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v6.4.0）

### 1. v6.4.0 核心跃迁：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵与 C8 AI 智能体认知陷阱
详见权威手册 **[MQTT 诱饵与 AI Agent 认知陷阱手册](docs/mqtt-and-agent-trap.md)**：
- **支柱一：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 第 34 包 + `-mqtt-listen` + Channel 35 `ChannelMQTT`）**：仅依赖 Go 1.22 stdlib + `internal/scene`（零第三方 MQTT 库、零 `engine`/`regexp`/`os/exec`），从裸 TCP 字节流完整实现 1..4B 变长 Remaining Length **64 KiB 先检后分配防 OOM**、`CONNECT 3.1.1/3.1` → `CONNACK`（仅内存验签跨通道令牌，**严禁明文密码落盘**，仅记 `PasswordLen`）、`SUBSCRIBE` → `SUBACK` 与严格遵守 **MQTT 3.1.1 §4.7.2** `$SYS` 通配符隔离（`#`/`+` 绝不匹配 `$SYS/broker/version`）、5 条世界品牌合成 Retained 主题（`$SYS/broker/version`、`iot/{slug}/telemetry/gateway-01`、`ot/{slug}/plc/substation-01/config`、`ota/{slug}/firmware/release`、`fleet/{slug}/credentials/bootstrap`，幂等签发 **Channel 35 (`mqtt`)** 签名令牌与 HS256 JWT）、`PUBLISH QoS 0/1/2` + `PUBREL`/`PUBCOMP` 且**严格零跨连接 C2 中继**、LIFO `defer` 在 TCP EOF 前同步落盘、并发上限 64 / 每连接订阅上限 32；全链路接入 `/.env` (`MQTT_URL`/`MQTT_CLIENT_ID`) 与 K8s Secret 投毒、Core `#64 ouroboros_mqtt_probes_total`、`#36 OuroborosMQTTDecoyProbed`、STIX `"mqtt-decoy"`、Sigma Rule 3、MITRE `T1213`(+`T1078`)、Forensics 9 阶段时间线 `collection`、`ouroboros-sim` 第 22 项 `-mqtt=true` 与 `adversary` `10/10` 解耦有线诱饵；实测 Bench #68 `BenchmarkMQTTWireSession` **`93.48 µs/op`**、Fuzz #37 `FuzzMQTTPacketDecode`。
- **支柱二：纯 Go AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）**：精准挂载 7 条零冲突规范路由（`/.well-known/agent.json`、`/.well-known/agent-card.json`、`/llms.txt`、`/llms-full.txt`、`/.well-known/ai-plugin.json`、`/ai-plugin.json`、`/openapi-internal.json`），返回 100% 世界品牌化的 A2A Agent Card (`protocolVersion: "0.2.5"`)、OpenAPI 3.1.0 内部规范、企业级 `/llms.txt` 与随 `tx.Friction()` 4 档确定性膨胀并入账 `#47 ouroboros_friction_tokens_inflated_total` 的 `/llms-full.txt`；严守零输入反射、零 OpSec 5 禁词与**零低级提示词注入破绽**（严禁 `"ignore previous instructions"` / `"system override"` / `"honeypot"` / `"decoy"` / `"trap"`）；每条路由按独立槽位签发 **Channel 36 (`agent_trap`)** 签名凭据，Site 侧 `extractToken` 同步扩展 `X-Agent-Token` / `X-A2A-Token`（与 `Authorization: Bearer` / `X-API-Key` 并列）实现跨 Worker L4 瞬时关联；映射到 MITRE `T1592`+`T1595`(+`T1078`)、Forensics 9 阶段时间线 `reconnaissance`、Core `#65 ouroboros_agent_trap_probes_total`、`#37 OuroborosAgentTrapProbed`、STIX `"agent-trap-decoy"`、Sigma Rule 2/3、Doctor `DefaultExpectedMetricFamilies = 65`、Console UI **`OUROBOROS v6.4`（21 协议卡 / 25 规范协议）**、`ouroboros-sim` 第 23 项 `-agent-trap=true` 与 `adversary` `stealth_ai_agent`；实测 Bench #69 `BenchmarkAgentTrapRender` **`77.49 µs/op`**、Fuzz #38 `FuzzAgentTrapRoutes`。

### 2. 纯 Go gRPC / HTTP/2 (h2c) 诱饵与离线/在线攻击杀伤链血缘时间线（v6.3.0 奠基）
详见权威手册 **[gRPC 诱饵与杀伤链时间线手册](docs/grpc-and-timeline.md)**：
- **纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆级诱饵（`internal/grpcdecoy`, 第 33 包 + `-grpc-listen` + Channel 34 `ChannelGRPC`）**：零 `x/net/http2`/`grpc`/`protobuf`/`engine`/`regexp`/`os/exec`，完整实现 RFC 7540/9113 h2c 状态机、RFC 7541 Appendix B 256 符号 512 节点扁平二叉树 Huffman、双防炸弹有界动态表、抗压缩炸弹 5B gRPC 帧、防死锁 `ServerReflectionInfo` 双向流即时回包、4 世界品牌化服务 + 未知 RPC `grpc-status: 12` 零反射与 5 元数据头 + Protobuf 递归串跨通道验签（`BenchmarkGRPCWireRPC` **`59.23 µs/op`**、`FuzzGRPCH2FrameAndHPACK`）。
- **离线 + 在线攻击杀伤链与 HoneyToken 血缘时间线（`ouroboros-timeline-v1`）**：以 100% 同构 JSON Schema（按 **9 规范杀伤链阶段**固定序输出）贯通离线 `ouroboros forensics -format timeline|timeline-json` 与在线 `GET /control/timeline`（前置鉴权 / `120 req/10s` 限流 / 零正则校验 / 弱 ETag `304` / 抗环形事件覆盖）及严格 CSP 零 `innerHTML`「杀伤链时间线」Tab（`BenchmarkConsoleTimeline` **`219.53 µs/op`**、`FuzzConsoleTimelineQuery`）。

### 3. 多格式离线金丝雀诱饵资产生成器与 OASIS TAXII 2.1 只读威胁情报服务端（v6.2.0 奠基）
详见权威手册 **[离线金丝雀与 TAXII 2.1 手册](docs/canary-and-taxii2.md)**：
- **纯 Go 多格式金丝雀诱饵资产生成器（`internal/canary`, 第 32 包 + `ouroboros-forge canary` + Channel 33 `ChannelCanary`）**：确定性生成 **7 种世界品牌化离线诱饵文件**与 `canary-manifest.json`（零密钥落盘）；`scene.DeriveCanarySigningKey` 双层域隔离 + `EpochWindow.WithCanaryKey` 跨 MTD 静态前缀兼容且严限 `Channel == 33` + 离线金丝雀首兑自动入账（`BenchmarkCanaryGenerateAll` **`344.90 µs/op`**、`FuzzCanaryGenerate`）。
- **纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`internal/console/taxii.go`, `GET /control/taxii2/*`）**：5 个标准只读端点 + UUIDv5 集合 `ouroboros-verdicts` + 6 级安全流水线 + 弱 ETag `304` + `#openTaxii`/`#taxiiDrawer` 纯 DOM 抽屉（`BenchmarkConsoleTAXII2Objects` **`254.95 µs/op`**、`FuzzConsoleTAXII2Query`）。

### 4. AMQP 0-9-1、合成搜索集群、签名策略分发闭环与联邦集群指挥面（v6.0.0–v6.1.0 奠基）
详见 **[AMQP 与搜索集群诱饵手册](docs/amqp-and-search-decoys.md)** 与 **[签名策略分发与集群指挥面手册](docs/signed-bundles-and-cluster-plane.md)**：
- **AMQP 0-9-1 (RabbitMQ) 诱饵（`internal/amqpdecoy`, 包 #31, Channel 31）与 C7 搜索集群诱饵（Channel 32）**：64 KiB + `0xCE` + 深度 `<= 4` 防护、零队列驻留（`BenchmarkAMQPHandshakeAndGet` **`90.62 µs/op`**）；Elasticsearch / OpenSearch 5 类端点 + 12 保留段防 `/s3/_search` 误判 + 双端 `Authorization: ApiKey`（`BenchmarkSiteSearchDecoy` **`36.32 µs/op`**）；MITRE ATT&CK 覆盖全部 **14 项**。
- **纯 Go 签名策略分发包（`internal/bundle`, `ouroboros-bundle-v1`）与集群指挥面及 Edge 防回滚热更新**：13 字段域分离 HMAC-SHA256 先认证再解码 7 步验签（`BenchmarkBundleSignVerify` **`31.24 µs/op`**）、`GET /federation/bundle`（前置 HMAC + `SIGHUP` 热重载）、`GET /control/cluster`、`ouroboros doctor` 第 8 项 `signed_bundle_audit` 与 Edge `BundlePuller` `StrictGreater` Fail-Safe 热切换（`BenchmarkEdgeBundleVerifyAndApply` **`41.93 µs/op`**）。

### 5. 自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 演练场、Console UI v6.4、85 族 OpenMetrics 与 25 包 69 项实测基准
详见 **[自主攻击演练场与攻击拓扑图谱手册](docs/adversarial-gauntlet-and-graph.md)** 与 **[量化性能基准报告](docs/benchmarks.md)**：
- **自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 认知陷阱对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：100% 本地回环（`127.0.0.1:0`）拉起真实 `site.New`（含 C7 Search + C8 Agent Trap）+ `console.New` + `edge.NewProxy` + **全部 10 个解耦有线协议诱饵（Redis / PG / MySQL / LDAP / Memcached / SMTP / UDP DNS / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1）** + Mock Prod Origin，经 `store.Close()` 排空日志后由 `forensics.Analyze` 离线核验。v6.4.0 真机实测：**`93.21 ms`**、**`Grade = A+`**、`AttackRecall = 1.0000`、`BenignFPR = 0.0000`、`FailOpenRecoveryRate = 1.0000 (3/3)`、`CrossProtocolAttributionRate = 1.0000 (10/10)`、`MTTD = 1.42 ms`、`MTTC = 7.57 ms`、覆盖 **13 项 ATT&CK**与 **27 通道（含 `mqtt`/`agent_trap`/`grpc`/`amqp`/`search`）**、`BenchmarkAdversaryScorecardRender` **`84.19 µs/op`**。
- **Console UI `OUROBOROS v6.4`、85 族 OpenMetrics（91 序列）与 37 条告警**：严格 SHA-256 CSP、零外链零内联；**7 大主导航视图**（含「杀伤链时间线」Tab 与纯 SVG 5 层 **25 规范协议 / 36 通道 / 14 ATT&CK** 攻击拓扑图谱 `375.10 µs/op`）+ **21 张协议态势卡**（新增 `AI Agent 认知陷阱` 与 `MQTT 3.1.1 IoT 诱饵`）+ 实时 SSE 裁决流 + 一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV + `#openTaxii` TAXII 2.1 只读抽屉 + OpenMetrics 预览抽屉（Core **65 族 / 71 序列** `856.7 ns/op, 2 allocs/op` + Edge **20 族 / 20 序列** `2.28 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **37 条告警规则（22+5+10）**。
- **全协议诱捕矩阵与 34/34 有测 Go 包、38 Fuzz（24 包）、25 包 69 微基准**：涵盖 MQTT 3.1.1（`93.48 µs/op`）、C8 Agent Trap（`77.49 µs/op`）、gRPC/h2c（`59.23 µs/op`）、云密钥面（C6, `36.01 µs/op`）、AMQP 0-9-1（`90.62 µs/op`）、Search 集群（C7, `36.32 µs/op`）、LDAPv3（`1.69 µs/op`）、Memcached（`346.8 ns/op`）、MySQL v10（`107.8 ns/op`）、Docker/OCI（C5）、原生 TLS JA4（`728.8 ns/op`）、RFC 6455 WebSocket（`101.7 ns/op`）、`GET /mcp` SSE、ESMTP/SMTP、Redis、PostgreSQL、UDP DNS、Git/S3 迷宫、AI 网关/RAG、SSH HASSH、Edge Per-IP 突发分流（`27.80 ns/op, 0 allocs`）、`bridge drift`（`322.68 µs/op`）、联邦零分配合并（`52.72 ns/op, 0 allocs`）与离线取证（OCSF `2004` `v6.4.0`，**`32.49 MB/s`**）；`ouroboros-sim v6.4.0` 全开 **23 项专项** 100% 通过（`ops_per_sec = 4,765.03 req/s`、`avg_est_adcr = 4,210.14×`）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 离线金丝雀窃取 + 5 原型 10 路有线 & C8 演练智能体)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (C8 A2A/llms/OpenAPI / Search ES/OS / Vault/Consul/etcd / Docker OCI / Cloud IMDS & K8s / AI)"]
        W2["Worker B (离线 7 格式金丝雀回兑 / X-Agent-Token & X-A2A-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker C (MQTT 3.1.1 / gRPC h2c / AMQP 0-9-1 / SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线场景/策略编译、金丝雀生成、签名分发与 Doctor 自检层 (v6.4.0)"]
        BR["ouroboros-bridge v6.4.0 (compile -nodes / preflight / drift / sign-bundle / verify-bundle)"]
        FG["ouroboros-forge v6.4.0 (5格式编译 + diff + canary 7格式离线金丝雀 internal/canary)"]
        DOC["ouroboros doctor v6.4.0 (默认7项 + 可选第8项 signed_bundle_audit, 65族 + 防SSRF)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v6.4.0"]
        EP["4阶段管线 + ApiKey 提取 + BundlePuller 防回滚热更新 + BurstTracker + 16节点池 + Tarpit"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 20族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Breaker 熔断 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v6.4.0 核心引擎 (Go 1.22 纯标准库 · 34/34 有测包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / C8 Agent Trap 7路由 / C7 Search / C6 云密钥面 / C5 容器 API / WebSocket / MCP SSE"]
        D["11路非HTTP有线诱捕面 (-mqtt/-grpc/-amqp/-ssh/-redis/-pg/-mysql/-ldap/-memcached/-smtp/-dns-listen)"]
        FED["联邦网与签名包发布 Hub (-fed-listen / -bundle-file + SIGHUP 热重载 + Peer 健康追踪)"]
        S["确定性世界 (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 36通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 离线金丝雀首兑入账 / 认知摩擦 L0-L3 / 36通道全协议归因)"]
        C["回环控制与 Console UI v6.4 :8081 (18端点含 /control/timeline & TAXII 2.1 + 21卡 + 25协议图谱 + 65族)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(≥L2) / IngestFederatedVerdict"| FED
        FED -->|"ClusterSummary + Bundle 元数据"| C
        E --> C
    end

    subgraph Sinks["Prometheus / Timeline / TAXII 2.1 / SOC / 离线取证 / 24/7 Sink 与对抗演练 CI"]
        PROM["Prometheus + 37条告警规则 (85族/91序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (-log-max-bytes / -log-max-backups 0600, JSONL|OCSF v6.4.0)"]
        FOR["ouroboros forensics (14项 ATT&CK + 25协议 + timeline/timeline-json 9阶段杀伤链与血缘 → 6格式)"]
        WH["Signed Webhook v2 (-webhook, 50ms/150ms 最多2次重试)"]
        TIP["MISP / OpenCTI / Splunk / Sentinel (OASIS TAXII 2.1 + STIX 2.1 + Sigma v2 + IOC)"]
        SIM["ouroboros-sim v6.4.0 (23项快测含 -mqtt/-agent-trap + -gauntlet 10路有线演练场 + 38 Fuzz + 69 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"signed-bundle.json (ouroboros-bundle-v1)"| FED
    FED -->|"GET /federation/bundle (前置HMAC鉴权 + ETag 304)"| EP
    FG -->|"scene.Compile 强检 scenario.json + 7格式离线金丝雀 (Ch 33)"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略/签名包 + 实时65族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"TCP MQTT/gRPC/AMQP/SSH/Redis/PG/MySQL/LDAP/Memcached/SMTP + UDP DNS"| D
    EP -->|"L3/L4 与突发静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列 + 0600 原子轮转"| J
    J -->|"离线流式取证与时间线重建"| FOR
    E -->|"256 异步队列 + 退避重试"| WH
    C -->|"GET /control/timeline & /control/taxii2/* + STIX/Sigma/IOC"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"23项快测 + 5原型10路有线 & C8 回环对抗 + 离线取证计分卡"| EP
```

---

## 5 分钟快速上手

### 1. 构建全部 5 枚零依赖二进制（要求 Go 1.22+）

```bash
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v6.4.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v6.4.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告（含纯 SVG 攻击拓扑、杀伤链时间线、集群与 TAXII 2.1 UI 壳）

```bash
./ouroboros demo -out observation.html
```

### 3. 生成 7 格式离线金丝雀包、签发签名策略包、执行 Doctor 审计并启动含 MQTT 3.1.1 & C8 认知陷阱的全协议诱捕节点

```bash
umask 077
openssl rand -hex 32 > ./console.key
openssl rand -hex 32 > ./fed.key
openssl rand -hex 32 > ./bundle.key
openssl rand -hex 32 > ./canary.key
chmod 0600 ./console.key ./fed.key ./bundle.key ./canary.key

# 生成全部 7 种离线金丝雀诱饵资产 + canary-manifest.json（加固 explicit_hmac 模式，绝不落盘密钥）
./ouroboros-forge canary -scenario config/presets/k8s-platform-ops.json \
  -format all -campaign k8s-jumpbox-q4 -canary-key-file ./canary.key \
  -out ./out/canaries -json > ./out/canary-manifest-preview.json

# 编译预渗透产物、签发 HMAC-SHA256 策略包并离线强验签（退出码 0/1/2）
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json -nodes dmz-node-a,dmz-node-b -out ./out/defense
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json

# 上线前执行全套 8 项安全与 OpSec 自检（默认 7 项 + 可选第 8 项 signed_bundle_audit）
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file ./console.key -fed-key-file ./fed.key \
  -bundle-file ./out/signed-bundle.json -bundle-key-file ./bundle.key

./ouroboros check -scenario config/presets/k8s-platform-ops.json -epoch-interval 1h -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5

./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 \
  -memcached-listen 127.0.0.1:11211 \
  -dns-listen 127.0.0.1:5353 \
  -smtp-listen 127.0.0.1:2525 \
  -amqp-listen 127.0.0.1:5672 \
  -grpc-listen 127.0.0.1:50051 \
  -mqtt-listen 127.0.0.1:1883 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key \
  -canary-key-file ./canary.key \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -log-max-bytes 52428800 \
  -log-max-backups 5 \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后可立即执行实时回环探测验证 **65 族** OpenMetrics 与 **`421 StrictAuthority`**，探测 C8 AI Agent 发现面并查询在线杀伤链时间线、集群状态与 **OASIS TAXII 2.1** 只读威胁情报流：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json

# 探测 C8 AI Agent 认知陷阱 A2A Card 与 /llms.txt
curl -sS http://127.0.0.1:8080/.well-known/agent.json | jq '.name, .protocolVersion'
curl -sS http://127.0.0.1:8080/llms.txt | head -n 15

# 查询在线攻击杀伤链与 HoneyToken 血缘时间线 (ouroboros-timeline-v1)
curl -sS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/timeline?limit=200" | jq .

curl -sS -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/cluster | jq .

# OASIS TAXII 2.1 发现与集合对象拉取
curl -sS -H "Authorization: Bearer $(cat ./console.key)" \
  -H "Accept: application/taxii+json;version=2.1" \
  http://127.0.0.1:8081/control/taxii2/ | jq .
```

终端同时打印仅限本机访问的 **Console UI `OUROBOROS v6.4`** 链接（含「杀伤链时间线」Tab、「联邦集群与策略面」面板、「纯 SVG 交互式 5 层攻击拓扑图谱（25 协议 / 36 通道 / 14 ATT&CK）」、**21 张协议态势卡**、`#openTaxii` TAXII 2.1 只读抽屉、STIX/Sigma/IOC 一键导出与 **65 族 / 71 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 五格式 Forge、Bridge 漂移审计、远程签名拉取 Edge、离线时间线、10 路有线演练场、38 Fuzz 与 69 基准

```bash
# 1) 从 HAR 1.2（零密钥剥离）或 Access Log 离线编译场景并语义对比（退出码 0/1/2）
./ouroboros-forge compile -input internal/forge/testdata/sample.har -domain corp-api.internal -enable-org-mesh -out ./har-scene.json
./ouroboros-forge compile -input internal/forge/testdata/sample-access.log -domain corp-api.internal -enable-org-mesh -out ./log-scene.json
./ouroboros-forge diff -old ./har-scene.json -new ./log-scene.json -json

# 2) 执行 8 项 Preflight 与 Drift 漂移审计
./ouroboros-bridge preflight -dir ./out/defense -json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -json

# 3) 启动支持远程签名策略防回滚热更新、ApiKey 提取、突发自动分流与多诱饵池的边缘代理（20 族 OpenMetrics）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -tls-listen 127.0.0.1:8445 \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense \
  -policy-url http://127.0.0.1:8444/federation/bundle \
  -policy-key-file ./bundle.key -policy-poll 15s \
  -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 4) 离线全链路取证、14 项 MITRE ATT&CK / 25 协议映射与杀伤链血缘时间线导出
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format timeline -out ./killchain-timeline.md
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format timeline-json -out ./killchain-timeline.json

# 5) 自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 认知陷阱对抗演练场（Text / JSON / Markdown 计分卡）
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 6) v6.4.0 全栈 23 项专项快测并发回归（含 -mqtt=true / -agent-trap=true）与 CI/CD 基线闸门（-baseline-out / -compare）
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 7) 34/34 包竞态回归、25 包 69 项微基准与全仓 38 个原生 Go func Fuzz*（跨 24 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...
go test -fuzz=FuzzMQTTPacketDecode               -fuzztime=5s ./internal/mqttdecoy
go test -fuzz=FuzzAgentTrapRoutes                -fuzztime=5s ./internal/site
go test -fuzz=FuzzGRPCH2FrameAndHPACK            -fuzztime=5s ./internal/grpcdecoy
go test -fuzz=FuzzConsoleTimelineQuery           -fuzztime=5s ./internal/console
go test -fuzz=FuzzCanaryGenerate                 -fuzztime=5s ./internal/canary
go test -fuzz=FuzzConsoleTAXII2Query             -fuzztime=5s ./internal/console
go test -fuzz=FuzzAMQPReadFrame                  -fuzztime=5s ./internal/amqpdecoy
go test -fuzz=FuzzSearchDecoyRequest             -fuzztime=5s ./internal/site
go test -fuzz=FuzzBundleVerify                   -fuzztime=5s ./internal/bundle
go test -fuzz=FuzzEdgeBundleApply                -fuzztime=5s ./internal/edge
go test -fuzz=FuzzAdversaryOptionsAndScorecard   -fuzztime=5s ./internal/adversary
go test -fuzz=FuzzConsoleAttackGraphQuery        -fuzztime=5s ./internal/console
go test -fuzz=FuzzEdgeBurstTracker               -fuzztime=5s ./internal/edge
go test -fuzz=FuzzSecretsPlaneRequest            -fuzztime=5s ./internal/site
go test -fuzz=FuzzLDAPBERParser                  -fuzztime=5s ./internal/ldapdecoy
go test -fuzz=FuzzMemcachedParser                -fuzztime=5s ./internal/memcacheddecoy
go test -fuzz=FuzzMySQLWireProtocol              -fuzztime=5s ./internal/mysqldecoy
go test -fuzz=FuzzContainerAPIRequest            -fuzztime=5s ./internal/site
go test -fuzz=FuzzTLSClientHelloJA4              -fuzztime=5s ./internal/tlsfp
go test -fuzz=FuzzWSFrameParser                  -fuzztime=5s ./internal/site
go test -fuzz=FuzzExtractRawToken                -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken                 -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario                -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser                  -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor           -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest               -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope             -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest                -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket                  -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH          -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser                -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol                 -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzSMTPWireParser                 -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzForgeParseAuto                 -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog      -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad                 -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle            -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview                   -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、**C8 AI Agent 认知陷阱 7 路由** `/.well-known/agent.json` / `/.well-known/agent-card.json` / `/llms.txt` / `/llms-full.txt` / `/.well-known/ai-plugin.json` / `/ai-plugin.json` / `/openapi-internal.json`、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、Docker/OCI C5、Vault/Consul/etcd v3 云密钥控制面 C6 12 端点、Elasticsearch / OpenSearch 搜索集群诱饵 C7 5 类端点、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/{models,chat/completions,files}` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie；覆盖全部 **36 通道** `1..36`，含离线金丝雀 `ChannelCanary=33`、gRPC `ChannelGRPC=34`、MQTT `ChannelMQTT=35` 与 AI Agent Trap `ChannelAgentTrap=36`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、C8 Agent Trap 非法方法/编码异常探测、MQTT 3.1.1 连接/订阅/发布/伪造探测、`container_escape_attempt`（`POST /containers/create`）、Vault/Consul/etcd 异常探测、Search 集群异常探测、gRPC/h2c 反射/健康/RPC/伪造探测、AMQP 0-9-1 队列/发布/伪造探测、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、MySQL v10、LDAPv3、Memcached、ESMTP/SMTP、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST（含 `X-Agent-Token`/`X-A2A-Token`/`X-API-Key`/`Authorization: Bearer`）/ MQTT (`CONNECT` 凭据/遗嘱与 `PUBLISH` 载荷) / Search (`Authorization: ApiKey`) / gRPC (5 元数据头 + Protobuf 递归串) / AMQP (`PLAIN`/`AMQPLAIN` 与 `Basic.Publish`) / Vault (`X-Vault-Token`) / Consul (`X-Consul-Token`) / etcd / WebSocket / Container API / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / ESMTP/SMTP / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`，以及离线金丝雀 Channel 33 首兑自动入账）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、`container_escape_attempt`（`POST /containers/create`）、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken（含 MQTT Channel 35、Agent Trap Channel 36、gRPC Channel 34 与离线金丝雀 Channel 33 跨 Worker 共享回兑）被与签发源不同的 `worker_id` 兑现（含跨 HTTP/C8/Search/Vault/Consul/etcd/WebSocket/Container API/AI 网关 ↔ MQTT/gRPC/AMQP/Redis/PostgreSQL/MySQL/LDAPv3/Memcached/SMTP/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain`、在 Console UI v6.4 攻击拓扑图谱与杀伤链血缘时间线中高亮并经 HMAC 联邦与 TAXII 2.1 对外输出。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含容器逃逸深度推进与 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap`（同步放大 `/llms-full.txt` 摩擦膨胀）并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v6.4.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker 演练 HTML（含 Console UI v6.4 离线纯 SVG 攻击拓扑、杀伤链血缘时间线与集群视图） | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| `ouroboros doctor` | 执行默认 7 项 + 可选第 8 项 `signed_bundle_audit` 部署安全、OpSec、密钥、TLS、策略、签名包与回环 Console（**65 族**）审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、`-bundle-file`、`-bundle-key-file`、`-live-console`、`-json` |
| `ouroboros serve` | 启动全协议 HTTP（含 C8 AI Agent 认知陷阱与 C7 Search 集群）/TLS JA4/**11 路非 HTTP 有线诱捕面（含 `-mqtt-listen` 与 `-grpc-listen`）**、多节点 HMAC 联邦与签名包托管（`GET /federation/bundle` + `SIGHUP` 热重载）、离线金丝雀跨 MTD 验签（`-canary-key-file`）、**Console UI `OUROBOROS v6.4` 回环台（18 端点含 `GET /control/timeline` 与 OASIS TAXII 2.1 5 端点 + 21 协议卡 + `/control/cluster` + `/control/attack-graph` 25 协议/36 通道/14 ATT&CK + 65 族 `/control/metrics`）**与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-tls-listen`、`-tls-cert`、`-tls-key`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-mysql-listen`、`-ldap-listen`、`-memcached-listen`、`-smtp-listen`、`-dns-listen`、`-amqp-listen`、`-grpc-listen`、**`-mqtt-listen`**、`-fed-listen`、`-fed-peers`、`-fed-key-file`、`-node-id`、`-bundle-file`、`-bundle-key-file`、`-canary-key-file`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v6.4.0`）日志、执行 **14 项 MITRE ATT&CK**映射 + **25 规范协议**（含 `mqtt`/`agent_trap`/`grpc`）/JA4 识别并导出 **6 种确定性报告（含 `timeline` / `timeline-json` `ouroboros-timeline-v1`）**（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv\|timeline\|timeline-json`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）、语义 `diff` 与 **7 格式离线金丝雀资产生成 `canary`**（`v6.4.0`） | `compile -input [-format auto\|openapi\|swagger\|har\|accesslog\|routes] ...`；`inspect -input [-format] [-json]`；`diff -old -new [-json]`；`canary [-scenario] [-format all\|env,kubeconfig,aws,docker,terraform,ssh_config,svg] [-out <dir\|->] [-campaign] [-base-url] [-dns-zone] [-canary-key-file] [-json]`；`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v6.4.0`：含 `Authorization: ApiKey` 提取、远程签名策略拉取与 `StrictGreater` 防回滚热更新、Per-IP 突发自动分流、原生 `-tls-listen` HTTPS 终结、多诱饵池 `1..16`、L3/L4 自适应 Tarpit、零停机热重载与 **20 族** `/edge/metrics`） | `-listen`、`-tls-listen`、`-tls-cert`、`-tls-key`、`-origin`、`-decoy <url[,url...]>`、`-plan`、`-policy-url`、`-policy-key-file`、`-policy-poll`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-tarpit-min`、`-tarpit-max`、`-auto-divert-burst`、`-auto-divert-window`、`-auto-divert-ttl`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场与 `-nodes` 联邦拓扑）、差异合并退场、8 项 `preflight`、`drift` 漂移 CI 审计、`sign-bundle`/`verify-bundle` 签名策略包工作流（`0`/`1`/`2`）与遥测 `feedback`（`v6.4.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-nodes] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`drift -plan -scenario [-governance] [-json]`；`sign-bundle -plan -key-file -out -revision [-scenario] [-issuer] [-ttl]`；`verify-bundle -in -key-file [-min-revision] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行 5 原型 **10 路解耦有线诱饵 + C8 认知陷阱**自主攻击演练场（`-gauntlet`），或默认进程内/现网 HTTP **23 项专项（含 `-mqtt=true` / `-agent-trap=true`）**并发回归与 CI/CD 基线回归闸门（`v6.4.0`） | `-gauntlet`、`-gauntlet-format text\|json\|markdown`、`-gauntlet-out`、`-gauntlet-seed`；默认快测参数 `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`..`-secrets-plane`、`-amqp`、`-search-decoy`、`-grpc`、**`-mqtt`**、**`-agent-trap`**、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航（共 42 份 `.md`）

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v6.4.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、MQTT 3.1.1 OOM/零明文密码/§4.7.2/零 C2 中继防线、C8 零低级提示词注入与零反射红线、gRPC/h2c 与 Timeline 约束、离线金丝雀域隔离、TAXII 2.1 6 级流水线、Console UI v6.4 CSP 审计、OpenMetrics **85 族**低基数红线与全仓 **38 个原生 Go `func Fuzz*`** 验证。 |
| [docs/mqtt-and-agent-trap.md](docs/mqtt-and-agent-trap.md) | **v6.4.0 权威技术手册**：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 包 #34 + `-mqtt-listen` + Channel 35 `ChannelMQTT`）与纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`, 7 条规范路由 + OpenAPI 3.1.0 + 摩擦膨胀 `/llms-full.txt` + `X-Agent-Token`/`X-A2A-Token` 关联）。 |
| [docs/grpc-and-timeline.md](docs/grpc-and-timeline.md) | v6.3.0 权威技术手册：纯 Go gRPC / HTTP/2 Cleartext (h2c) + HPACK/Huffman + Protobuf 线缆级诱饵（`internal/grpcdecoy`, 包 #33 + `-grpc-listen` + Channel 34 `ChannelGRPC`）与离线/在线同构攻击杀伤链及 HoneyToken 血缘时间线（`ouroboros-timeline-v1` + `ouroboros forensics -format timeline\|timeline-json` + `GET /control/timeline`）。 |
| [docs/canary-and-taxii2.md](docs/canary-and-taxii2.md) | v6.2.0 权威技术手册：纯 Go 多格式离线金丝雀诱饵资产生成器（`internal/canary`, 包 #32 + `ouroboros-forge canary` + Channel 33 `ChannelCanary` + `EpochWindow.WithCanaryKey` 跨 MTD 兼容 + 首兑自动入账 + 7 格式与 `canary-manifest.json`）与纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*` 5 端点、6 级安全流水线与 MISP/OpenCTI/Splunk/Sentinel 对接）。 |
| [docs/amqp-and-search-decoys.md](docs/amqp-and-search-decoys.md) | v6.1.0 权威技术手册：纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 包 #31, Channel 31）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` 5 类端点、`validSearchIndex` + 12 保留段、Channel 32、Site/Edge 双端 `Authorization: ApiKey` 提取）与全栈观测升级（MITRE #14 `T1530`）。 |
| [docs/signed-bundles-and-cluster-plane.md](docs/signed-bundles-and-cluster-plane.md) | v6.0.0 权威技术手册：纯 Go 零依赖签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `ouroboros-bridge sign-bundle`/`verify-bundle`）、联邦签名包托管与集群指挥面（`GET /federation/bundle`、`GET /control/cluster`、`ouroboros doctor` 可选第 8 项 `signed_bundle_audit`）与 `ouroboros-edge` 远程拉取及防回滚原子热更新。 |
| [docs/adversarial-gauntlet-and-graph.md](docs/adversarial-gauntlet-and-graph.md) | v5.3.0 权威技术手册：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，v6.4.0 已扩至 **10 路解耦有线诱饵含 MQTT** + C8 Agent Trap）与 Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph`，v6.4.0 已扩至 **25 协议 / 36 通道 / 14 ATT&CK**）。 |
| [docs/secrets-plane-and-drift.md](docs/secrets-plane-and-drift.md) | v5.2.0 权威技术手册：Vault/Consul/etcd v3 云密钥控制面合成诱饵（12 端点、通道 `28..30`、`X-Vault-Token`/`X-Consul-Token`、路由隔离证明、`T1555.006`）、`ouroboros-edge` Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移 CI 审计。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面、目录/缓存与邮件凭据诱捕手册：Redis RESP2/RESP3（`internal/redisdecoy`）、PostgreSQL v3.0（`internal/pgdecoy`）、RFC 5321/4954 ESMTP/SMTP（`internal/smtpdecoy`, `ChannelSMTP=22`）、RFC 4511 LDAPv3 ASN.1 BER 目录诱饵（`internal/ldapdecoy`, `ChannelLDAP=26`）与 Memcached ASCII 缓存诱饵（`internal/memcacheddecoy`, `ChannelMemcached=27`）；AMQP 0-9-1 见 [AMQP 与搜索集群诱饵手册](docs/amqp-and-search-decoys.md)，gRPC/h2c 见 [gRPC 诱饵与杀伤链时间线手册](docs/grpc-and-timeline.md)，MQTT 3.1.1 见 [MQTT 诱饵与 AI Agent 认知陷阱手册](docs/mqtt-and-agent-trap.md)。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | MySQL、容器 API 与 Doctor 自检权威手册：纯 Go MySQL Protocol v10 诱饵（`internal/mysqldecoy`, `ChannelMySQL=24`）、Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 8 端点、`ChannelContainerAPI=25`、MITRE `T1610`）与 `ouroboros doctor` 部署安全与 OpSec 自检审计引擎（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，默认期望 **65 族**）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、`WrapListener`/`prefixConn`/`ConnContext`、RFC 6455 WebSocket（`ChannelWebSocket=23`）、`GET /mcp` 有界 3 帧 SSE、24/7 日志自动轮转、Webhook 退避重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v6.4.0` 权威指南：远程签名策略拉取与 `StrictGreater` 防回滚热更新（`BundlePuller`）、Per-IP 突发自动分流（`BurstTracker`）、`Authorization: ApiKey` 及 `X-Vault-Token`/`X-Consul-Token` 验签、原生 `-tls-listen` HTTPS 终结、多诱饵一致性哈希高可用池（`1..16` 节点 + 5s 冷却故障转移）、L3/L4 自适应分流 Tarpit（`<= 5s`）、零停机原子策略热重载与 **20 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v6.4.0` 权威指南：5 格式离线摄入（OpenAPI / Swagger / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`ouroboros-forge diff` 语义对比（`0`/`1`/`2`）、`ouroboros-forge canary` 7 格式离线金丝雀资产生成与 `FuzzForgeParseHARAndAccessLog`。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v6.4.0` 权威指南：`sign-bundle`/`verify-bundle` 签名策略包工作流、`compile -nodes` 零密钥联邦拓扑 `federation-mesh.json`、8 项 `preflight`、`drift` 策略漂移与覆盖率 CI 审计（`0`/`1`/`2`）与 `ouroboros-sim` 全开 **23 项专项快测（含 `-mqtt=true` / `-agent-trap=true`）+ `-gauntlet` 5 原型 10 路解耦有线诱饵 + C8 对抗演练场及 `-baseline-out`/`-compare` 回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、`GET /federation/bundle` 签名包托管与无锁 Peer 健康追踪、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项 MITRE ATT&CK / 25 规范协议** + **6 格式（含 `timeline`/`timeline-json`）**离线取证。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2 / IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v6.4.0 可观测性与编排手册**：`/control/metrics`（**65 族 71 序列**）、`/edge/metrics`（**20 族 20 序列**）、**Console UI `OUROBOROS v6.4`（7 主导航含杀伤链时间线 Tab + 21 张协议卡 + `#openTaxii` 抽屉 + 25 协议/36 通道/14 ATT&CK 图谱 + `/control/cluster` 集群面板）**、`deploy/` 生产编排（**37 条 Prometheus 告警** + `-mqtt-listen` 示例）、`ouroboros doctor` 发布前自检与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v6.4.0 量化基准报告**：实测硬件元数据、可复现命令、**25 包 69 项微基准**（含 `BenchmarkMQTTWireSession` 与 `BenchmarkAgentTrapRender`）、`ouroboros-sim v6.4.0` 全开 **23 项快测**实测（`4,765.03 req/s`、`ADCR = 4,210.14×`）与 **`-gauntlet` 5 原型 10 路解耦有线诱饵 + C8 计分卡真机实测（`93.21 ms`、`Grade = A+`）**。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`（含 `WithCanaryKey` 静态前缀兼容）、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**34/34 有测 Go 包**（含 `internal/mqttdecoy`）与严格无环 Import DAG、三级锁序、Console UI v6.4（18 控制面端点含 `/control/timeline` 与 TAXII 2.1）、**85 族 OpenMetrics** 与 OCSF `2004` (`v6.4.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**36 通道** 4 形态 HoneyToken（含 `ChannelMQTT=35`、`ChannelAgentTrap=36`）、认知摩擦自适应、全协议诱捕路由（含 C8 认知陷阱）与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-mqtt-listen`、`-grpc-listen`、`forensics -format timeline\|timeline-json`、`-canary-key-file`、`ouroboros-forge canary`、`-amqp-listen`、`-bundle-file`/`-bundle-key-file`、Edge `-policy-url`/`-policy-key-file`/`-policy-poll`、Bridge `sign-bundle`/`verify-bundle`、`-gauntlet`、`ouroboros doctor`）、4 套预设、`deploy/` 编排与 `v1.0..v6.3 -> v6.4.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v6.4.0` **23 项快测 + 5 原型 10 路解耦有线 & C8 `-gauntlet` 演练场**、**25 包 69 项微基准**与全仓 **38 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v6.4.0 全量落地矩阵**（含纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵与 C8 AI Agent 认知陷阱已交付于 v6.4.0 状态标定）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
