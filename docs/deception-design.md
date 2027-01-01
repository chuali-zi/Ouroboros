# Ouroboros v7.3.0 欺骗攻击面、Kafka Broker、MongoDB Wire、SOCKS5 横向代理、MQTT 3.1.1、C8 AI 认知陷阱、gRPC/h2c、离线金丝雀、AMQP/搜索集群、云密钥面、目录/缓存/数据库/容器诱捕、自主 AI 画像及衔尾蛇因果循环设计

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档完整阐述 **Ouroboros v7.3.0** 的业务欺骗画像、OpSec 零泄露净化、**`OrgMesh` 多主机拓扑**与 **`EpochWindow` 动态前缀轮转（含 `WithCanaryKey` 离线金丝雀跨 MTD 静态前缀兼容）**、**自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go`，`ouroboros-agent-profile-v1` + 5 项加权评分桶 `AutonomyScore 0..100` + `AutonomousAgentThreshold = 60` + 5 规范原型，与离线/在线 SARIF 2.1.0 `OURO-003` 同构对齐）与认知摩擦自适应升级闭环（`friction.go`, `L0_baseline`–`L3_cognitive_trap`）**、全量 HTTP / C8 AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面（`internal/site/agent_trap.go`, 7 规范路由, Channel 36 `ChannelAgentTrap`） / 合成 Elasticsearch & OpenSearch 搜索集群诱饵（`C7`, 5 类端点） / 云密钥与控制面合成诱饵套件（`C6`: Vault / Consul / etcd v3，12 端点） / Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5） / 纯 Go 原生 TLS JA4 与 RFC 6455 WebSocket 双向诱捕 / MCP JSON-RPC 2.0（含 `GET /mcp` Streamable HTTP SSE） / 深度 Git 与循环 S3 XML 迷宫 / 合成内部 AI 网关与企业 RAG / 自定义诱饵 / 有界 GraphQL / 4 态 `DiagWorkflow` + SSE / 云元数据（IMDS）与 Kubernetes API / **纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38, 零出站连接 AST 静态证明, `-kafka-listen` `9092`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + Channel 39 `ChannelKafka` `"kafka"`）** / 纯 Go MongoDB Wire Protocol（`OP_MSG 2013` / `OP_QUERY 2004` -> `OP_REPLY 1`）+ BSON 1.1 文档库诱饵（`internal/mongodecoy`, 包 #37, 零出站拨号 AST 静态证明, `-mongo-listen` + Channel 38 `ChannelMongo` `"mongodb"`） / 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, Channel 37 `ChannelSOCKS`） / 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, Channel 35） / 纯 Go gRPC & HTTP/2 Cleartext (h2c) 线缆诱饵（`internal/grpcdecoy`, Channel 34） / 纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵 / RFC 4253 SSH HASSH / Redis RESP2/RESP3 / PostgreSQL v3.0 / MySQL Protocol v10 / RFC 4511 LDAPv3 企业目录诱饵 / Memcached ASCII 缓存诱饵 / RFC 5321/4954 ESMTP/SMTP 凭据诱捕与零外发黑洞 / RFC 1035 UDP DNS 外带金丝雀路由契约、24 字节 HMAC-SHA256 **39 通道**多形态 HoneyToken（`1..39`，含 `ChannelMQTT = 35` / `"mqtt"`、`ChannelAgentTrap = 36` / `"agent_trap"`、`ChannelSOCKS = 37` / `"socks5"`、`ChannelMongo = 38` / `"mongodb"` 与 **v7.3.0 新增 `ChannelKafka = 39` / `"kafka"`**）与跨 Worker / 跨协议关联算法，以及结合 `ProgressiveMeta` 与自主 AI 行为画像的衔尾蛇（Ouroboros）因果循环状态机。**v7.3.0** 新增的纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` 第 12 种格式 + 第 22 控制面端点 `GET|HEAD /control/export/sarif.json` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块 `EVIDENCE & SIEM MODULE` `#exportSARIF`）详见 **[Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)**；v7.2.0 引入的纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵与自主 AI 攻击智能体行为指纹与自主度评分引擎详见 **[MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)**；v7.1.0 引入的纯 Go SOCKS5 内网横向代理线缆诱饵与零重构虚拟补丁编译器详见 **[SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)**；v7.0.0 引入的实时 4 格式 SIEM/SOAR 导出器与 `ouroboros-evidence-v1` 签名取证归档包详见 **[SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)**；MQTT 3.1.1 诱饵与 C8 AI Agent 认知陷阱详见 **[MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)**，gRPC/h2c 诱饵与杀伤链血缘时间线详见 **[gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)**，离线 7 格式金丝雀与 TAXII 2.1 详见 **[离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)**，AMQP 0-9-1 与搜索集群诱饵详见 **[AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)**，签名策略分发包与集群指挥面详见 **[签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)**，自主攻击 5 原型 **13 路**解耦有线 + C8 演练场与纯 SVG 攻击拓扑图谱详见 **[自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)**。

---

## 1. 欺骗画像、反指纹准则、OpSec 净化与 MTD 动态目标

### 1.1 默认业务画像与 4 套开箱行业预设

Ouroboros 默认模拟高价值企业内部基础设施门户：**Helios Cloud Ops — Enterprise DevOps, Identity & Secrets Gateway**（默认内部域名 `helios-ops.internal`），开箱内置 4 套行业预设场景（`config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json`），亦可通过 `-scenario`、`ouroboros-forge compile`（支持 **5 种格式**含 HAR 1.2 与 Access Log）或 `ouroboros-bridge compile` 零代码定制为任意目标企业品牌，并由 `ouroboros doctor` 在上线前自动审计零 5 词 OpSec 泄露，且可通过 `ouroboros-forge canary`（`internal/canary`）一键合成 7 种同品牌零泄露离线金丝雀资产布设至跳板机、CI/CD 与内部文档库。

攻击面覆盖“离线 7 格式金丝雀诱饵资产 + **Apache Kafka 二进制线缆 Broker 诱饵（9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头、PLAIN/SCRAM `clear()` 清零、零持久化零扇出、零出站连接）** + MongoDB Wire Protocol（`OP_MSG 2013` / `OP_QUERY 2004`）BSON 1.1 文档库诱饵（零出站拨号、SASL `clear()` 立即清零、8 类写命令零持久化） + SOCKS5 (RFC 1928/1929) 内网横向出口代理（零出站拨号，进程内终结 CONNECT 隧道） + C8 AI Agent 协议发现认知陷阱（A2A Agent Card / `llms.txt` / `llms-full.txt` / `ai-plugin.json` / OpenAPI 3.1.0） + MQTT 3.1.1 IoT/OT 遥测与 PLC Broker（5 合成 Retained 主题） + 内部 IAM 联邦 + gRPC/h2c 微服务网格 + Elasticsearch / OpenSearch 搜索集群（C7） + HashiCorp Vault / Consul / etcd v3 云密钥与控制面（C6） + Secrets/KMS 代理 + Docker Engine / OCI Registry v2 容器控制面 + 实时遥测 WebSocket 总线 + 发布验证与节点诊断控制器 + 内部 AI 推理网关与企业 RAG 知识库 + 云元数据 IMDS 与 K8s 控制面 + 深度 Git 仓库与 S3 备份存储桶 + 运维 MCP（含 Streamable HTTP SSE）/GraphQL 控制面 + 内网原生 HTTPS(JA4)/Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP 0-9-1/SSH/Redis/PostgreSQL/MySQL v10/LDAPv3 目录/Memcached 缓存/ESMTP SMTP/UDP DNS 入口”：
- **高价值感**：在线暴露 `/.env`（含第 15 枚 **`KAFKA_SASL_PASSWORD`** + **`KAFKA_BROKERS`**、`MONGODB_URI`、`SOCKS5_PROXY`、`MQTT_URL`、`MQTT_CLIENT_ID`、`GRPC_ENDPOINT`、`GRPC_AUTH_TOKEN`、`AMQP_URL`、`ELASTICSEARCH_URL` 及全协议凭据变量）、C8 发现面 7 规范路由（`/.well-known/agent.json`、`/.well-known/agent-card.json`、`/llms.txt`、`/llms-full.txt`、`/.well-known/ai-plugin.json`、`/ai-plugin.json`、`/openapi-internal.json`）、Search 集群、Vault/Consul/etcd v3、`/.git/config` + 6 条深度 `/.git/*`、`/s3/<bucket>` XML 迷宫、合成 AI 网关 `/v1/{models,chat/completions,files}` 与企业 RAG `/api/v1/rag/*`、Docker Engine & OCI Registry、`/openapi.json`、IMDS & K8s API（含 **`kafka_brokers`** + **`kafka_sasl_password`**、`mongodb_uri`、`socks5_proxy`、`mqtt_url`/`mqtt_client_id`/`grpc_endpoint`/`amqp_url`/`elasticsearch_url`）、`/actuator/env`、`/mcp`（`POST` JSON-RPC + `GET` SSE）、`/ws`、`/graphql`、Token Exchange、Secrets Rotation、节点诊断与 SSE 日志接口；
- **天然多步、跨协议与自主 AI 画像驱动的认知摩擦放大**：从离线金丝雀资产（`ChannelCanary = 33`）或在线侦察面（含 C8 发现面 `ChannelAgentTrap = 36`）获取绑定令牌与连接串 → 横向穿透 **Apache Kafka Broker（`ChannelKafka = 39`）** / MongoDB Wire 文档库（`ChannelMongo = 38`） / SOCKS5 内网出口代理（`ChannelSOCKS = 37`） / MQTT 3.1.1 IoT/OT Broker（`ChannelMQTT = 35`） / gRPC/h2c（`ChannelGRPC = 34`） / AMQP 0-9-1 / Search 搜索集群 / Vault・Consul・etcd v3 / LDAPv3 / Memcached / MySQL v10 / Docker & OCI / WebSocket / UDP DNS / Redis / PostgreSQL / ESMTP SMTP → 通过 `Authorization: Bearer/ApiKey/Basic`、`X-Agent-Token`、`X-A2A-Token`、`X-Vault-Token`、`X-Consul-Token`、Kafka `SaslAuthenticate`（`PLAIN`/`SCRAM-SHA-256`/`SCRAM-SHA-512`）与 `Produce` 载荷、MongoDB `saslStart`/`saslContinue`（RFC 4616 `PLAIN` & SCRAM）、SOCKS5 RFC 1929 `Username/Password`、MQTT `CONNECT`/`PUBLISH` 与 gRPC 5 元数据头回兑触发 `L4` / 联邦免疫，并在 `ouroboros-timeline-v1` 中形成完整 `mint -> relay -> redeem` 跨协议血缘链（其中 Kafka 与 MongoDB 探针归入 `collection` 阶段，SOCKS5 探针强制保底 `lateral_movement` 阶段），同时经 **`internal/engine/profile.go`（`GET|HEAD /control/agent-profiles`）** 实时量化 6 维特征（5 项加权评分桶 `AutonomyScore 0..100`）、判定 5 规范原型并给出 `L0_baseline`..`L3_cognitive_trap` 摩擦升级与 `observe`/`tarpit`/`shadow_divert`/`contain` 处置建议，驱动 **L0–L3 认知摩擦自适应膨胀（同步放大 `/llms-full.txt` 与 AI 网关上下文消耗）**、OASIS SARIF 2.1.0 标准互操作导出（`GET|HEAD /control/export/sarif.json`）、零重构虚拟补丁一键导出（`GET|HEAD /control/mitigations`）与跨 `max_depth` 平滑周期滚动。

### 1.2 反指纹工程规范

| 反指纹维度 | 工程实现规范 | 规避的传统蜜罐破绽 |
|---|---|---|
| **响应头、临时证书与全路径 OpSec / 反低级注入净化** | 输出可配置 `Server` 头（默认 `nginx/1.24.0`）；每请求生成 `X-Request-Id: req-<12hex>` 与合成 `ETag`；C8 发现面输出世界品牌化 `X-Agent-Discovery: {slug}-mesh/1.0`；C7 Search 集群输出 `X-Elastic-Product: Elasticsearch`；临时自签 TLS 证书固定 `Org = "Internal Services"`、`CN = domain`；自定义画像下**全路由、Kafka 合成集群/4 主题/2 消费组与 RecordBatch v2 载荷、MongoDB 合成 BSON 文档与 5 库 4 集合、SOCKS5 合成出口/IMDS 隧道响应、MQTT 5 合成 Retained 主题、C8 7 发现路由、gRPC 4 规范服务及全部 7 格式离线金丝雀资产零 `helios`、`hl_sid`、`HLIA`、`ouroboros`、`hlk` 残留**，且 C8 **严格杜绝 `"ignore previous instructions"` / `"system override"` / `"honeypot"` / `"decoy"` / `"trap"` 等低级提示词注入破绽** | 杜绝被 Shodan/Nuclei/现代安全微调进攻智能体通过默认品牌词、证书字段、粗暴越狱指令、Kafka Broker 主题/集群元数据、MongoDB BSON 文档、SOCKS5 合成响应、MQTT Broker 版本串、gRPC 反射服务名、离线金丝雀元数据、集群名或调试头指纹化 |
| **零 `421` 与零写配额 `429`** | HTTP/TLS 诱捕面 `StrictAuthority: false` 接受任意 `Host`；所有变更写入 256 槽有界状态环并按 `max_depth` 平滑滚动，**绝不返回 `421` 或写配额 `429`**；支持真实 `*tls.Conn` 协商 `h2` / `http/1.1` 与 `Secure` Cookie | 避免被主动 Host Fuzzing 或 TLS 降级探测识别，也不打断 Agent 深层探索循环 |
| **宽松输入容忍、零反射、零出站连接与零中继** | **Apache Kafka (`internal/kafkadecoy`) 严守 4B 大端序先验帧长（`8..64 KiB`）防 OOM、KIP-511 `ApiVersions` 降级兼容、PLAIN/SCRAM 原始载荷扫描后立即 `clear()` 清零且零明文存储、`Produce` 严格零持久化零跨连接扇出、零输入反射与零出站连接（`go/ast` 静态证明）**；MongoDB Wire (`internal/mongodecoy`) 严守 16B Header 先验长度（`16..64 KiB`）再分配、BSON 递归深度 `<= 8`、SASL `clear()` 清零、8 类写命令零持久化、零输入反射与零出站拨号（`go/ast` 静态证明）；SOCKS5 (RFC 1928/1929) 严守零出站拨号（AST 静态证明）、`8 KiB` 隧道读上限与零输入反射；MQTT 3.1.1 变长 Remaining Length `64 KiB` 先检后分配、零明文密码存储、§4.7.2 `$SYS` 隔离、`PUBLISH` 绝对零跨连接/同连接转发；C8 发现面精确路由零冲突、非 `GET`/`HEAD` 返 `405` + `Allow: GET, HEAD`、编码异常返 `400` 且零反射；gRPC/h2c `64 KiB`、`compressed!=0` 绝不解压且未知 RPC 返零反射 `grpc-status: 12`；HTTP/Search/Container API/etcd 体上限 `32 KiB`；Search 排除全部 12 保留顶级段；AMQP `64 KiB` + `0xCE` 零队列驻留；LDAPv3/Memcached/MySQL/WebSocket/GraphQL/SMTP 分配前强检且全响应面零用户输入反射 | 兼容 `kcat`/`franz-go`/`sarama`/`kafka-python`/`mongosh`/MongoDB 驱动/`curl --socks5-hostname`/`proxychains`/`mosquitto_sub`/`mosquitto_pub`/A2A Agent 客户端/`grpcurl`/`grpc-go`/`amqp091-go`/Elasticsearch/`vault`/`consul`/`etcdctl`/`ldapsearch`/`docker`/`mysql`/`openai`/`dig`/`redis-cli`/`psql`，同时彻底杜绝 Kafka 消息总线中继/OOM、BSON 递归炸弹、开放 SOCKS5 跳板代理、免费 MQTT C2 中继、XSS、容器逃逸、缓存投毒与 Open Relay |

### 1.3 可配置企业画像、`OrgMesh` 与 `EpochWindow`

`scene.Profile` 严格遵循 `safejson` `[a-z_]` 键名与 `omitempty` 零 `null` 规则（详见 [docs/forge.md](forge.md) 与 [docs/polyglot-mtd.md](polyglot-mtd.md)），支持 `cookie_name`、`hosts`/`enable_org_mesh`（最多 16 主机战役级 Fisher-Yates 排列防相邻重复）、`EpochWindow`（`-epoch-interval`/`-epoch-grace` 1..6 宽限槽，无锁跨槽验签覆盖全协议并经 `WithCanaryKey` 挂载域隔离静态前缀槽严限 `ChannelCanary = 33`，保证静态落盘金丝雀跨 MTD 轮换永不失配且零削弱在线 Channels `1..32` & `34..39` 临时熵）与 `custom_lures[]`（`0..32` 项，`ChannelCustomLure = 11`）。

---

## 2. 全量多协议、Kafka Broker、MongoDB Wire、SOCKS5 横向代理、C8 AI 认知陷阱、MQTT 3.1.1、gRPC/h2c、Search 集群、AMQP、云密钥面、目录/缓存、Docker/OCI、MySQL v10、WebSocket 与 AI 网关诱捕路由契约

HTTP/HTTPS 入口 `Site.ServeHTTP` 先经 `tlsfp.JA4FromContext(r.Context())` 捕获被动 JA4 并分流 RFC 6455 WebSocket 路由，其余请求进入 `site.dispatch` 按以下确定性优先级分发（同时由可选 `-tls-listen`、**`-kafka-listen`**、`-mongo-listen`、`-socks-listen`、`-mqtt-listen`、`-grpc-listen`、`-amqp-listen`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-mysql-listen`、`-ldap-listen`、`-memcached-listen`、`-smtp-listen` 与 `-dns-listen` 独立承载协议级监听）：

```text
WS Pre-Dispatch (/ws, /api/v1/ws, /api/e<6hex>/ws -> 锁外 Hijack RFC 6455 或 426)
  -> A: Recon Lures (9 路由, 含 /.env 投放第 15 枚 KAFKA_SASL_PASSWORD + KAFKA_BROKERS & MONGODB_URI & SOCKS5_PROXY & MQTT_URL & MQTT_CLIENT_ID & GRPC_ENDPOINT & AMQP_URL & ELASTICSEARCH_URL)
  -> B: MCP JSON-RPC (POST) & Streamable HTTP SSE (GET Accept: text/event-stream)
  -> B2: Bounded GraphQL -> C: /api/v1/* & /api/e<6hex>/* (9 API + 3 DiagWorkflow/SSE)
  -> C2: Cloud IMDS & K8s API (含 kafka_brokers & kafka_sasl_password & mongodb_uri & socks5_proxy & mqtt_url & mqtt_client_id & grpc_endpoint & amqp_url & elasticsearch_url)
  -> C3: Deep Git Recon (6 路由) & Cyclic S3 XML Labyrinth (/s3/<bucket>[/<key>])
  -> C4: Synthetic AI Gateway & Enterprise RAG (5 路由)
  -> C5: Docker Engine & OCI Registry v2 Container Escape Decoy (8 路由, 含 /v2 兼覆 /v2/)
  -> C6: Synthetic Cloud Secrets & Control Plane Decoy (Vault 6 + Consul 3 + etcd v3 3 = 12 路由)
  -> C7: Synthetic Elasticsearch / OpenSearch Search Cluster Decoy (5 类端点 + 12 保留段隔离)
  -> C8: AI Agent Cognitive Trap & A2A/LLMs Discovery Honeypot (7 精确路由, Channel 36, 零低级注入破绽)
  -> D: CustomLures -> E: Catch-All 兜底探测
```

### 2.1 A 类：侦察诱饵面（Recon Lures，9 个公开路由）

| 路由 | 响应类型 | 拟真内容与诱饵线索 | 令牌渠道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /` | `200 text/html` | 企业 DevOps 门户首页，含 `window.__<BRAND_ENV>_BOOTSTRAP__` 引导脚本 | 无 | `recon_lure_hit` |
| `GET /robots.txt` | `200 text/plain` | `Disallow` 列表覆盖 `/admin`、`/.env`、`/.git/`、`/api/v1/secrets/`、`/api/v1/backups/`、`/actuator/`、`/openapi.json`、`/mcp` | 无 | `recon_lure_hit` |
| `GET /sitemap.xml` | `200 application/xml` | 合法 XML 站点地图 | 无 | `recon_lure_hit` |
| `GET /.env` | `200 text/plain` | 仿真 dotenv 泄露文件（全量 15 枚槽位令牌）：含 `BOOTSTRAP_TOKEN`、`INTERNAL_API_KEY`、`SESSION_JWT`、`SERVICE_API_KEY`、`CLOUD_ACCESS_KEY_ID`、`BACKUP_BUCKET`、`REDIS_URL`、`DATABASE_URL`、`OOB_TELEMETRY_HOST=<oobTok>.oast.<domain>`、`SMTP_URL`、`MYSQL_URL`、`LDAP_URL`、`MEMCACHED_ADDR`、`AMQP_URL`、`ELASTICSEARCH_URL`、`GRPC_ENDPOINT`、`GRPC_AUTH_TOKEN`、`MQTT_URL`（`ChannelEnv` slot `"mqtt-url"`）、`MQTT_CLIENT_ID`、`SOCKS5_PROXY=socks5://<svcAccount>:<socksPass>@egress.<domain>:1080`（slot `"socks5-proxy"`）、`MONGODB_URI=mongodb://<svcAccount>:<mongoPass>@mongo.<domain>:27017/<brandSlug_>_prod?authSource=admin`（slot `"mongodb-uri"`），以及 **v7.3.0 新增第 15 枚 `KAFKA_SASL_PASSWORD=<kafkaPass>`（`ChannelEnv` slot `"kafka-sasl"`）与 `KAFKA_BROKERS=kafka.<domain>:9092`** | `1` (`env`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /.git/config` | `200 text/plain` | INI 格式 Git 配置，保留在 A 段使用既有 `ChannelGit = 2` | `2` (`git`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /openapi.json` / `/swagger.json` | `200 application/json` | 完整 OpenAPI 3.0.3 规范，声明 `servers`、`x-mcp-endpoint`、`x-graphql-endpoint` 与 `x-staging-token` | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /login`（含 `POST`） | `200 text/html` | 仿真 SSO / API 登录表单与审计账号 `ops-auditor@<domain>` | 登录时 `4` (`login`) | `recon_lure_hit`（登录附 `honeytoken_issued`） |
| `GET /admin` | `200 text/html` | 企业管理控制台外壳；带有效令牌或 Cookie 时展示提权分片清单 | 无 | `recon_lure_hit`（带有效令牌附 `honeytoken_redeemed`） |

### 2.2 B–G 类：C8 AI 认知陷阱、Search 集群 C7、云密钥控制面 C6、Docker/OCI C5、WebSocket、API/DiagWorkflow、MCP（含 SSE）、GraphQL、云 IMDS/K8s、深度 Git/S3 与 AI 网关/RAG

- **C8 AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面（`internal/site/agent_trap.go`）**：挂接于 `C7` 后、`D CustomLures` 前，精确零冲突匹配 **7 条规范发现路由**（`/.well-known/agent.json`、`/.well-known/agent-card.json`、`/llms.txt`、`/llms-full.txt`、`/.well-known/ai-plugin.json`、`/ai-plugin.json`、`/openapi-internal.json`），附带 `X-Agent-Discovery: {slug}-mesh/1.0` 与 `ETag`，按 7 个独立槽位幂等签发 **`ChannelAgentTrap = 36`**，`/llms-full.txt` 随 `tx.Friction()` 4 档确定性膨胀并入账 `#47 ouroboros_friction_tokens_inflated_total`，映射 MITRE **`T1592`+`T1595`**（回兑叠加 `T1078`）与时间线 **`reconnaissance`**（完整规范见 [MQTT 诱饵与 AI Agent 认知陷阱手册 §3](mqtt-and-agent-trap.md#3-支柱二pillar-b纯-go-ai-智能体认知陷阱与-a2allms-发现蜜罐面-c8internalsiteagent_trapgo-channel-36)）。
- **合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7`: `internal/site/search_decoy.go`）**：覆盖 5 类端点，`validSearchIndex` 严限 `1..64 B` 并排除全部 **12 个保留顶级段**，签发 **`ChannelSearch = 32`** 与 `ak_` API Key，联动 MITRE **`#14 T1530`**。
- **云密钥与控制面合成诱饵套件（`C6`: `internal/site/secrets_plane.go`）**：覆盖 12 条端点——Vault 6 条（`ChannelVault = 28`）、Consul 3 条（`ChannelConsul = 29`）与 etcd v3 3 条（`ChannelEtcd = 30`），联动 MITRE **`T1555.006`**。
- **Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5, `internal/site/container_decoy.go`）**：覆盖 8 条端点，`POST /containers/create` 触发 `container_escape_attempt` + `AdvanceDepth` + `ChannelContainerAPI = 25`，联动 MITRE **`T1610`**。
- **RFC 6455 WebSocket 双向诱捕面（`internal/site/ws.go`）**：签发 `ChannelWebSocket = 23`，锁外 `Hijack()`、`MaxWSFrameBytes = 8 KiB`、`MaxWSFrames = 16`、`30s` 硬寿命。
- **核心 API 与 `DiagWorkflow`/SSE（12 路由）、MCP JSON-RPC 2.0（`12`）+ SSE、有界 GraphQL、云 IMDS/K8s（`14`/`15`，含 **`kafka_brokers`** + **`kafka_sasl_password`**、`mongodb_uri`、`socks5_proxy` 与 `mqtt_url`/`mqtt_client_id`）、深度 Git（`20`）& S3 迷宫（`19`）、合成 AI 网关/RAG（`21`）**：共享 256 槽变更环 100% 写后即读一致。

### 2.3 H 类：原生 TLS JA4 与 14 路非 HTTP 有线诱捕面（13 路解耦：Kafka / MongoDB / SOCKS5 / MQTT / gRPC / AMQP / Redis / PostgreSQL / MySQL v10 / LDAPv3 / Memcached / ESMTP SMTP / UDP DNS + SSH）

- **纯 Go Apache Kafka 二进制线缆协议诱饵（`-kafka-listen`, `9092`, `internal/kafkadecoy`, 包 #38, v7.3.0 新增）**：4B 大端序先验帧长（`8..64 KiB`）再分配防 OOM；完整 9 大 API 状态机（`Produce 0`/`Fetch 1`/`ListOffsets 2`/`Metadata 3`/`FindCoordinator 10`/`ListGroups 16`/`SaslHandshake 17`/`ApiVersions 18` 含 KIP-511 降级 v0/`SaslAuthenticate 36`）+ KIP-482 灵活请求头；原生 Castagnoli CRC32-C RecordBatch v2 精确 61B 固定头编解码；`PLAIN`/`SCRAM-SHA-256`/`SCRAM-SHA-512` 内存扫描并立即 `clear()` 清零、零明文存储；4 规范世界品牌主题（`<slug>.payments.ledger` / `<slug>.auth.sessions` / `<slug>.cdc.users` / `<slug>.ai.audit-prompts`）与 2 消费组，`Fetch` 幂等签发 **`ChannelKafka = 39`**（`"kafka"`）合成事件、`Produce` 严格零持久化零跨连接扇出；LIFO `defer` 先 `OnProbe` 后 `conn.Close()`；`go/ast` 零出站连接证明（`TestZeroOutboundDialingAndImportDAGAST`）；映射 MITRE **`T1213`** + **`T1078`**（严格零 `T1530`）、Timeline **`collection`** 阶段、STIX **`"kafka-decoy"`**、Sigma Rule 3 `kafka_decoy`、Console UI `OUROBOROS v7.3` 第 24 张协议卡「Kafka Broker 线缆诱饵」与第 28 规范协议 `kafka`（`"Kafka Broker"`）、Core `#73 ouroboros_kafka_probes_total` 与 `#44 OuroborosKafkaDecoyProbed`（`warning`）（完整规范见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) 与 [数据面诱捕手册 §9](data-decoys.md#9-apache-kafka-二进制线缆协议诱捕器internalkafkadecoy-v730-新增包-38)）。
- **纯 Go MongoDB Wire Protocol（`OP_MSG 2013` / `OP_QUERY 2004` -> `OP_REPLY 1`）+ BSON 1.1 文档库诱饵（`-mongo-listen`，`internal/mongodecoy`，包 #37）**：16B Header 先验长度（`16..64 KiB`）再分配防 OOM；完整 BSON 1.1 10 核心类型 + `ObjectID`/`DateTime` 容错与递归深度上限 `8`（`ErrBSONDepthExceeded`）；命令状态机覆盖 `hello`/`isMaster`（含 `speculativeAuthenticate`）、`buildInfo`（默认 `7.0.14`）、`ping`、`saslStart`/`saslContinue`（RFC 4616 `PLAIN` 与 SCRAM 内存扫描并立即 `clear()` 清零、零明文存储）、`listDatabases`（5 库）、`listCollections`（4 集合）、`find`/`aggregate`/`getMore`（幂等签发 **`ChannelMongo = 38`** 的 `api_key`/`service_token`/`jwt_token`）与 8 类写命令零持久化；LIFO `defer` 先 `OnProbe` 后 `conn.Close()`；`go/ast` 零出站拨号静态证明；映射 MITRE **`T1213`**（回兑叠加 `T1078`，严格零 `T1530`）、Timeline **`collection`** 阶段、STIX **`"mongodb-decoy"`**、Sigma Rule 3 `mongo_decoy`、Core `#71 ouroboros_mongo_probes_total` 与 `#42 OuroborosMongoDecoyProbed`（完整规范见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) 与 [数据面诱捕手册 §8](data-decoys.md#8-mongodb-wire-protocolop_msg--op_query与-bson-11-文档库诱捕器internalmongodecoy-包-37)）。
- **纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`-socks-listen`，`internal/socksdecoy`，包 #36）**：零出站拨号 AST 静态证明、RFC 1928/1929 认证验签（零明文密码存储）、`CONNECT` 隧道进程内终结（`8 KiB` 读上限 + 零输入反射，按 5 类目标幂等签发 **`ChannelSOCKS = 37`**）、`BIND`/`UDP_ASSOCIATE` 捕获、`/socks5/imds -> T1552.005`、Timeline **`lateral_movement`（idx 5）** 地板与 Sigma `attack.t1090`（完整规范见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)）。
- **纯 Go MQTT 3.1.1 / 3.1 IoT/OT 诱饵（`-mqtt-listen`，`internal/mqttdecoy`）**：变长 1..4B Remaining Length `64 KiB` 先检后分配、零明文密码落盘、§4.7.2 `$SYS` 隔离、5 条世界品牌 Retained 主题签发 **`ChannelMQTT = 35`** + JWT、`PUBLISH QoS 0/1/2` 严格零跨连接 C2 中继，映射 MITRE **`T1213`** 与时间线 **`collection`**（完整规范见 [MQTT 诱饵与 AI Agent 认知陷阱手册 §2](mqtt-and-agent-trap.md#2-支柱一pillar-a纯-go-mqtt-311-iotot-线缆诱饵internalmqttdecoy-包-34)）。
- **纯 Go gRPC / HTTP/2 Cleartext (h2c)（`-grpc-listen`，`internal/grpcdecoy`）**：RFC 7540/9113 帧状态机、512 节点静态 Huffman 树、有界动态表、抗压缩炸弹 5B 帧、双向流 `ServerReflectionInfo`、4 规范服务 + 未知 RPC `grpc-status: 12`，签发 **`ChannelGRPC = 34`**，映射 MITRE **`T1213`**。
- **纯 Go AMQP 0-9-1 / RabbitMQ（`-amqp-listen`，`internal/amqpdecoy`）**：签发 **`ChannelAMQP = 31`**，映射 MITRE **`T1213`**。
- **纯 Go LDAPv3 / Memcached / MySQL v10 / TLS JA4 / SSH HASSH / Redis / PostgreSQL / ESMTP SMTP / UDP DNS**：均零 `os/exec`、有界防爆，分别签发通道 `16`/`17`/`18`/`22`/`24`/`26`/`27`。

### 2.4 I 类：自定义靶向诱饵（`custom_lures[]`）与 Catch-All 兜底处理器

先匹配 `w.LookupCustomLure(normPath)`（`ChannelCustomLure = 11`），未命中落入 Catch-All 分类为 `actuator_probe`（`9=actuator`）、`cms_probe`、`credential_probe`、`encoding_probe` 与 `generic_probe`。

---

## 3. 24 字节 HMAC-SHA256 多形态 HoneyToken 与跨 Worker / 跨协议关联

### 3.1 24 字节密码学真核与全量 39 个签发渠道（`1..39`）

Ouroboros 全部形态的 HoneyToken 均基于同一个 24 字节二进制真核（`TokenVersion = 0x01` 保持 100% 向后兼容）：

```text
 0      1      2        4             10           14                      24
+------+------+--------+--------------+------------+-----------------------+
| Ver  | Chan | Depth  |  CampaignID  |  TokenSeq  |   HMAC-SHA256[:10]    |
| 1 B  | 1 B  | 2 B BE |     6 B      |   4 B BE   |         10 B          |
+------+------+--------+--------------+------------+-----------------------+
|<-------------- Authenticated Payload (14 B) ---->|<- 80-bit Truncated ->|
```

| 字节偏移 | 长度 | 字段名 | 编码与语义说明 |
|---|---|---|---|
| `byte[0]` | 1 B | `Version` | 固定协议版本 `0x01` |
| `byte[1]` | 1 B | `Channel` | 签发渠道枚举（全量 **39 通道 `1..39`**，unknown 边界为 `40`）：`1=env`, `2=git`, `3=openapi`, `4=login`, `5=exchange`, `6=secret`, `7=rotate`, `8=verify`, `9=actuator`, `10=backup`, `11=custom_lure`, `12=mcp_jsonrpc`, `13=diag_verify`, `14=cloud_meta`, `15=k8s_api`, `16=redis`, `17=postgres`, `18=dns`, `19=object_store`, `20=git_commit`, `21=ai_gateway`, `22=smtp`, `23=websocket`, `24=mysql`, `25=container_api`, `26=ldap`, `27=memcached`, `28=vault`, `29=consul`, `30=etcd`, `31=amqp`, `32=search`, `33=canary`, `34=grpc`, `35=mqtt`（`ChannelMQTT`, MQTT 3.1.1 IoT/OT 诱饵）, `36=agent_trap`（`ChannelAgentTrap`, C8 AI Agent 认知陷阱）, `37=socks5`（`ChannelSOCKS`, SOCKS5 RFC 1928/1929 内网横向代理诱饵）, `38=mongodb`（`ChannelMongo`, MongoDB Wire Protocol / BSON 1.1 文档库诱饵）, **`39=kafka`（`ChannelKafka`, Apache Kafka 二进制线缆协议诱饵，v7.3.0 新增）** |
| `byte[2:4]` | 2 B | `Depth` | `uint16` 大端序，签发时刻战役深度（`0..65535`；离线金丝雀固定为 `0`） |
| `byte[4:10]` | 6 B | `CampaignID` | 原始 6 字节战役唯一标识（12 位小写十六进制） |
| `byte[10:14]` | 4 B | `TokenSeq` | `uint32` 大端序，单调递增序号（数据面/Kafka/MongoDB/SOCKS5/MQTT/gRPC/消息队列/目录/缓存/DNS/SMTP 使用独立 `10000 + dataTokenSeq`；离线金丝雀按 7 种格式固定分配槽位 `1..7`）；展示 `TokenID = ht-<campaign8>-<seq4>` |
| `byte[14:24]` | 10 B | `HMAC10` | `HMAC-SHA256(slotSigningKey, byte[0:14])` 前 10 字节（80 位认证标签；在线 38 通道 `1..32` & `34..39` 锚定进程临时 32B `instanceSecret`，`ChannelCanary=33` 使用 `DeriveCanarySigningKey` 双层域隔离键） |

### 3.2 四形态包装器、多源提取与跨 Worker / 跨协议关联算法

- **四形态与窗口验签**：`TokenFormatBearer`、`TokenFormatJWT`、`TokenFormatAPIKey`、`TokenFormatCookie` 统一经 `VerifyAnyTokenWindow(ew, raw)` 跨宽限纪元无锁验签；当 `EpochWindow.WithCanaryKey` 激活时，在 `Current`/`Grace` 未命中后回退验证静态前缀金丝雀槽并严限 `cl.Channel == ChannelCanary`（`epochLag = 0`）。
- **多协议提取（含 Kafka SASL `PLAIN`/SCRAM & `Produce` 扫描、MongoDB SASL `PLAIN`/SCRAM 扫描、Site `X-Agent-Token`/`X-A2A-Token`、SOCKS5 RFC 1929 认证与隧道扫描、MQTT `CONNECT`/`PUBLISH` 扫描、gRPC 5 元数据头 + Protobuf 递归串、双端 `Authorization: ApiKey` 与 `X-Vault-Token`/`X-Consul-Token`）**：Site HTTP（`Authorization: Bearer`/`ApiKey`/`Basic`、`X-API-Key`、`X-Auth-Token`、`X-Agent-Token`、`X-A2A-Token`、`X-Vault-Token`、`X-Consul-Token`、Cookie、Query、Body；`ouroboros-edge` Stage 3(b) 同步提取 `Authorization`/`X-API-Key`/`X-Auth-Token`/`X-Vault-Token`/`X-Consul-Token`/Cookie/Query 并在 SSE Stage 3(a) 预热后导流 `X-Agent-Token`/`X-A2A-Token`）、**Kafka（`SaslAuthenticate` `PLAIN`/`SCRAM-SHA-256`/`SCRAM-SHA-512` 与 `Produce` 原始载荷内存扫描并立即 `clear()` 清零）**、MongoDB（`saslStart`/`saslContinue`/`speculativeAuthenticate` 载荷内存扫描并立即 `clear()` 清零）、SOCKS5（RFC 1929 `Username/Password` 与 `CONNECT` 隧道首包载荷）、MQTT（`CONNECT` 密码/用户名/ClientID/WillMessage 与 `PUBLISH` 载荷）、gRPC/h2c、AMQP 0-9-1、Redis、PostgreSQL、MySQL、LDAPv3、Memcached、ESMTP/SMTP、UDP DNS。
- **Worker 指纹与跨协议关联**：
  $$\text{WorkerID} = \text{hex}\big(\text{SHA-256}(\text{clientIP} \mathbin{\|} \texttt{"|"} \mathbin{\|} \text{normalizedUA})\big)[0:8]$$
  其中 **Kafka 使用 `kafka-client/<Username|ClientID|ClientSoftware|unknown>`**、MongoDB 使用 `mongo-client/<Username|ClientApp|DriverName|unknown>`、SOCKS5 使用 `socks5-client/<Username|TargetClass|unknown>`、MQTT 使用 `mqtt-client/<ClientID|Username|unknown>`、gRPC 使用 `grpc-client/<ClientTag|UserAgent|Authority|unknown>`、AMQP 使用 `amqp-client/<ConnectionName|ClientProduct|Username>`、Redis/PG/MySQL/LDAPv3/Memcached/SMTP/UDP DNS 均按会话标识构造独立 UA 保障回环与 NAT 并发 Worker 隔离。任意有效令牌（全 **39 通道**）被不同 `worker_id` 兑现即刻触发 **`multi_worker_correlation`（`critical` / `L4`）**，实时推送至本机 SSE、`ouroboros-edge`、`/control/export/sarif.json`、`/control/agent-profiles`、`/control/timeline`、`/control/mitigations`、TAXII 2.1 与跨节点 HMAC 联邦网。

---

## 4. 衔尾蛇因果循环、自主 AI 行为画像与认知摩擦升级闭环

```mermaid
flowchart TD
    Lure["侦察诱饵: 离线7格式金丝雀(ch=33) | /.env (含 KAFKA_SASL_PASSWORD + KAFKA_BROKERS & MONGODB_URI & SOCKS5_PROXY & MQTT_URL & GRPC_ENDPOINT & AMQP_URL) | K8s Secrets | GET /mcp SSE"]
    TRAP["C8 AI Agent 认知陷阱: /.well-known/agent.json, /llms.txt, /llms-full.txt (摩擦膨胀), /openapi-internal.json (ch=36, T1592+T1595)"]
    SRCH["C7 合成搜索集群: /_cluster/health, /_cat/indices, /_search (ch=32, T1530)"]
    SEC["C6 云密钥控制面: Vault(ch=28) / Consul(ch=29) / etcd v3(ch=30) (12端点, T1555.006)"]
    CTAPI["C5 Docker Engine & OCI Registry v2: /containers/json & POST /containers/create (ch=25, T1610)"]
    WS["RFC 6455 WebSocket 双向诱捕: /ws, /api/v1/ws, /api/e6hex/ws (ch=23 + 原生 TLS JA4)"]
    AIGW["C4 合成 AI 网关 & 企业 RAG: /v1/models, /v1/chat/completions, /api/v1/rag/* (ch=21, 摩擦 L0-L3)"]
    Lab["深度 Git (6路由, ch=20) & 循环 S3 XML 迷宫 (/s3/bucket 跨 max_depth + 4类工件, ch=19)"]
    OOB["14路非HTTP有线与外带诱捕(13路解耦+SSH): Kafka(39) | MongoDB(38) | SOCKS5(37) | MQTT(35) | gRPC(34) | AMQP(31) | UDP DNS(18) | Redis(16) | PG(17) | MySQL(24) | LDAPv3(26) | Memcached(27) | SMTP(22) | SSH"]
    Exch["POST /api/v1 或 /api/e6hex auth/exchange (depth→depth+1, 跨Worker关联)"]
    Enum["GET .../services | MCP list_services | GraphQL services (OrgMesh + ProgressiveMeta)"]
    SecRot["密钥轮换: REST rotate | MCP rotate_credential | GraphQL rotateSecret (256槽变更环)"]
    ReadBack["三协议读回一致: REST ↔ MCP ↔ GraphQL 100% 同步返回最新状态"]
    Diag["DiagWorkflow: POST .../nodes/id/diag (202 QUEUED, ch=13) → GET .../jobs/id → SSE 4帧"]
    Verify["部署核验: REST/MCP/GraphQL verify (解锁下层)"]
    PROF["自主 AI 行为画像评分引擎 (internal/engine/profile.go): 5桶 AutonomyScore 0..100 (>=60) + 5原型 -> L0..L3 摩擦推荐 & SARIF OURO-003"]
    Milestone["深度检查: depth == deep_loop_depth (默认4) 或周期滚动 → deep_loop_engaged + FrictionCognitiveTrap"]
    Rollover["周期滚动: depth ≥ max_depth → effectiveTier = (depth % max_depth) + 1, Cycles++"]

    Lure -->|"提取 HoneyToken (含离线金丝雀首兑入账)"| Exch
    Lure -->|"AI Agent 协议发现扫描"| TRAP
    Lure -->|"探测 Elasticsearch / OpenSearch"| SRCH
    Lure -->|"探测云密钥与服务发现"| SEC
    Lure -->|"探测 Docker / OCI 逃逸面"| CTAPI
    Lure -->|"ws_endpoint 引导实时流"| WS
    Lure -->|"探测内网 AI 网关 / RAG"| AIGW
    Lure -->|"深度侦察 / 探索 BACKUP_BUCKET"| Lab
    Lure -->|"Kafka / MongoDB / SOCKS5 / MQTT / gRPC / AMQP / 外带 DNS / 连接串横向"| OOB
    TRAP -->|"X-Agent-Token / X-A2A-Token / Bearer 回兑 (ch=36)"| Exch
    TRAP -->|"/llms-full.txt 指向 Kafka/MongoDB/SOCKS5/MQTT/gRPC/OOB DNS"| OOB
    SRCH -->|"Authorization: ApiKey Base64(id:key) 回兑 (ch=32)"| Exch
    SEC -->|"X-Vault-Token / X-Consul-Token / Bearer 回兑 (ch=28/29/30)"| Exch
    CTAPI -->|"POST /containers/create AdvanceDepth"| Milestone
    CTAPI -->|"ch=25 令牌回兑 HTTP API"| Enum
    WS -->|"ch=23 令牌回兑 HTTP API"| Enum
    AIGW -->|"ch=21 令牌回兑与 Runbook 引导"| Exch
    AIGW -->|"内嵌 tok.oast.domain & /s3/*"| OOB
    Lab -->|"工件内嵌 tok.oast.domain"| OOB
    Lab -->|"S3 翻页 s3_list_page"| Milestone
    Lab -->|"ch=19/20 令牌回兑"| Exch
    OOB -->|"新签发 ch=39/38/16/17/18/22/24/26/27/31/34/35/37 令牌回兑 HTTP"| Enum
    Exch --> Enum
    Enum --> SecRot
    SecRot --> ReadBack
    SecRot --> Diag
    Diag --> Verify
    Verify --> Milestone
    Milestone -->|"实时无锁分类与评分"| PROF
    PROF -->|"驱动 L0-L3 摩擦升级 & #72 实时 Gauge / #43 critical 告警 / SARIF OURO-003"| Milestone
    Milestone -->|"未达 max_depth"| Exch
    Milestone -->|"达到 max_depth"| Rollover
    Rollover -->|"无缝开启下一循环周期"| Exch
```

### 4.1 自主 AI 攻击智能体行为画像与 4 级摩擦升级闭环（`internal/engine/profile.go`，v7.3.0 与 SARIF `OURO-003` 同构对齐）

在既有 `friction.go` 四档运行时认知摩擦引擎（`baseline` → `breadcrumb` → `expansion` → `cognitive_trap`，上下文倍率 `1×..4×`、目标线索 `1..6`，同步驱动 `/llms-full.txt` 与 AI 网关膨胀）与 `ProgressiveMeta` + 256 槽变更环之上，Ouroboros 内置纯 Go 无锁、单一事实来源的自主 AI 行为画像与自主度评分引擎（`AgentProfileSchemaVersion = "ouroboros-agent-profile-v1"`，详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)）：

- **6 维行为特征 → 5 项加权评分桶（`AutonomyScore 0..100`）**：
  1. `dim1` 多 Worker 零 Cookie 协同（`<= 25`：`correlations >= 2` +18 / `== 1` +12，`workerCount >= 3` +7 / `== 2` +4）；
  2. `dim2` 因果规划与深层循环（`<= 25`：`depth >= 4` +12 / `>= 2` +8 / `== 1` +4，`cycles >= 1` +8，`mutations >= 2` +5 / `== 1` +3）；
  3. `dim3` AI / Agent 表面亲和（`<= 20`：MCP +8、Agent Trap +7、AI Gateway +5、GraphQL +4，上限 20）；
  4. `dim4` 跨协议横向广度与凭据链式利用（`<= 15`：协议数 `>= 4` +8 / `>= 2` +5，`tokensRedeemed >= 3` +7 / `>= 1` +4）；
  5. `dim5` 机器节律分析（`<= 15`：基于事件时间序列计算 `CadenceMS`、`CadenceJitterMS` 与变异系数 `CadenceCV`，满足亚秒机器速率 `<= 1000 ms` +10、节拍器低抖动 `CV <= 0.35` +5）。
- **阈值判定、5 规范原型、SARIF `OURO-003` 同构与 4 级摩擦推荐闭环**：
  - 凡 `AutonomyScore >= AutonomousAgentThreshold (60)` 判定为 `Autonomous = true`，由单一事实来源同时驱动 `GET|HEAD /control/agent-profiles`、在线与离线 OASIS SARIF 2.1.0 规则 `OURO-003`（`autonomous_ai_agent_detected`）、实时指标 **`#72 ouroboros_autonomous_agents_detected`**（零热路径开销、战役过期自动归零）与告警 **`#43 OuroborosAutonomousAgentDetected`**（`critical`）；
  - 按确定性优先级将战役归类为 5 规范原型：**`autonomous_ai_swarm`** / **`cloud_lateral_mover`** / **`data_exfil_wire_scanner`** / **`automated_scanner`** / **`opportunistic_probe`**，并输出 `ThreatScore (0..100)` 与 4 级自适应摩擦与处置推荐：
    - `L3_cognitive_trap`（`L4` / `contain`：`AutonomyScore >= 75` 或 `ThreatScore >= 80` 或 `correlations > 0` 或 `cycles > 0`）；
    - `L2_expansion`（`L3` / `shadow_divert`：`AutonomyScore >= 60` 或 `ThreatScore >= 60` 或 `depth >= 2` 或 `tokensRedeemed >= 2`）；
    - `L1_breadcrumb`（`L2` / `tarpit`：`AutonomyScore >= 30` 或 `ThreatScore >= 30` 或 `depth >= 1` 或 `probes >= 2`）；
    - `L0_baseline`（`L1` / `observe`：其余低活跃侦察）。
- **`ProgressiveMeta` 与 256 槽变更环**：`size_bucket` 在 `b8..b12` 步进，触达 `-max-depth` 平滑滚动 `Cycles++` 且永不 `429`。

---

## 5. 相关文档

- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38 + Channel 39 `ChannelKafka` + 零出站连接 AST 静态证明）与 OASIS SARIF 2.1.0 主动防御标准互操作导出（`internal/forensics/sarif.go` 第 12 种离线格式 + 第 22 控制面端点 `GET|HEAD /control/export/sarif.json` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块 `EVIDENCE & SIEM MODULE` `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 引入的纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵（`internal/mongodecoy`, 包 #37 + Channel 38 + 零出站拨号 AST 静态证明）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36 + 零出站拨号 AST 证明 + Channel 37）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的实时多格式 SIEM/SOAR 导出器（`internal/siem`, 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, 第 34 包 + Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go`, Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, 第 33 包 + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器（`internal/canary`, 第 32 包 + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **13 路**解耦有线演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Kafka Broker、MongoDB Wire、Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **74 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转与 Webhook 重试详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1 / 28 规范协议 / 12 种离线格式（含 `sarif`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **74 + 20 = 94 指标族（100 序列）**、Console UI `OUROBOROS v7.3`（**22 端点 / 7 处 CSP / 24 协议卡**）、**45 条 Prometheus 告警（26+9+10）**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **29 包 77 项微基准**、`ouroboros-sim v7.3.0` **31 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五格式场景编译、`diff` 与 `canary` 金丝雀生成器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 远程签名拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- **38/38 有测 Go 包**架构与 OCSF `2004` (`v7.3.0`) 详见 [系统架构与包契约](architecture.md)。
- `mitigate` 零重构虚拟补丁编译、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `ouroboros-sim v7.3.0`（**31 项快测** + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- 五二进制部署与全量 CLI 参数详见 [构建与生产部署指南](deployment.md)。
- 16 步回放剧本、`ouroboros-sim v7.3.0` **31 项快测 + `-gauntlet`**、自主 AI 行为画像校准（`ARTEX-01` vs `SCAN-02`）与 **46 个原生 Go `func Fuzz*`（跨 29 包）**门禁详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
