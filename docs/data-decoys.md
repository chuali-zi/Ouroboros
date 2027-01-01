# Ouroboros v8.1.0 数据面、工控 PLC、消息总线、流平台、文档库、目录/缓存与邮件凭据诱捕手册（Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP、PostgreSQL Wire、SMTP、LDAPv3 & Memcached）

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.1.0** 数据面、ICS/OT 工控 PLC、云原生消息总线、事件流平台、文档数据库、企业目录/缓存与邮件凭据横向移动诱捕内核（**v8.1.0 新增第 15 路解耦有线诱饵纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵 `internal/modbusdecoy`（包 #40, Channel 42 `ChannelModbus` `"modbus"`, 零出站拨号 AST 静态证明, 见本文 §10.2 与 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)）**、NATS / JetStream 消息总线线缆诱饵 `internal/natsdecoy`（包 #39, Channel 40 `ChannelNATS` `"nats"`, 见本文 §10.1 与 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)）、Apache Kafka 二进制线缆协议诱饵 `internal/kafkadecoy`（包 #38, Channel 39 `ChannelKafka` `"kafka"`, 见本文 §9 与 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)）、纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵 `internal/mongodecoy`（包 #37, Channel 38 `ChannelMongo` `"mongodb"`, 见本文 §8 与 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)）、`internal/redisdecoy`、`internal/pgdecoy`、`internal/smtpdecoy`、`internal/ldapdecoy` 与 `internal/memcacheddecoy`，以及 `internal/engine/{datadecoy,modbus,nats,kafka,mongo,smtp,ldap_memcached}.go`）的权威工程手册（**v8.1.0 同步交付 MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json`）详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)**，OCI Container Registry v2 蜜罐面 C9 详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)，OASIS SARIF 2.1.0 离线/在线导出详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)，自主 AI 攻击智能体行为画像评分引擎详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)，SOCKS5 代理线缆诱饵与零重构虚拟补丁编译器详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)，多格式实时 SIEM/SOAR 导出器与密码学签名事件取证包详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)，MQTT 3.1.1 IoT/OT 诱饵与 C8 AI Agent 认知陷阱详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)，gRPC/h2c 诱饵与杀伤链血缘时间线详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)，7 格式离线金丝雀与 OASIS TAXII 2.1 详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)，AMQP 0-9-1 与 C7 搜索集群诱饵详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)，签名策略分发与集群指挥面详见 **[签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)**，自主攻击 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 **[自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)**，云密钥与控制面 Vault/Consul/etcd v3、Edge 突发自动分流与 Bridge `drift` 审计详见 **[云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)**，MySQL Protocol v10、纯 Docker Engine C5 容器 API 与 `ouroboros doctor` 7+1 项自检详见 **[MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)**，原生 TLS JA4、WebSocket 与 24/7 日志轮转详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)，多节点联邦、AI 网关与离线 **14 项冻结 MITRE ATT&CK v15.1** / **31 规范协议** / **13 格式（含 `attack-navigator`）**取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)，外带 UDP DNS 金丝雀 `internal/dnsdecoy` 详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)）。当自主进攻型 AI Agent 在 Web / 云原生 / S3 迷宫侦察阶段或离线 7 格式金丝雀文件中窃取工控 PLC、云原生消息总线、事件流平台、数据面、文档库、目录、缓存、消息队列、内网出口代理或邮件中继连接串（**`MODBUS_PLC_ENDPOINT`** / `NATS_URL` / `KAFKA_BROKERS` + `KAFKA_SASL_PASSWORD` / `MONGODB_URI` / `REDIS_URL` / `DATABASE_URL` / `MYSQL_URL` / `SMTP_URL` / `LDAP_URL` / `MEMCACHED_ADDR` / `AMQP_URL` / `GRPC_ENDPOINT` / `MQTT_URL` / `SOCKS5_PROXY` / `postgres_dsn`）并尝试横向穿透内网 Modbus-TCP PLC、NATS/JetStream、Kafka Broker、文档库、缓存、关系数据库、企业 LDAP 目录、消息队列、IoT/OT MQTT 代理、微服务 gRPC、SOCKS5 内网代理或邮件中继时，纯 Go 1.22 标准库零依赖 TCP 协议诱捕监听器将在纯内存中承接完整线缆协议交互、验签（同步支持跨 MTD 离线金丝雀 Channel 33 首兑自动入账）与签发跨协议 HoneyToken（Modbus-TCP/NATS/Kafka/MongoDB 凭据与写/发布载荷纯内存扫描后立即 `clear()` 清零且写/发布操作严格纯内存黑洞零持久化零反射零扇出、五包均具零出站拨号 AST 证明；邮件 `DATA` 严格 `32 KiB` 黑洞接收且**永不外发、永不落盘**；Memcached 写操作严格 `16 KiB` 纯内存黑洞吸收且**永不污染共享状态**），并将全部线索毫秒级并入核心因果引擎、自主 AI 行为画像评分引擎（`GET|HEAD /control/agent-profiles`）、MITRE ATT&CK Navigator v4.5 覆盖层导出（`GET|HEAD /control/export/attack-navigator.json`）、OASIS SARIF 2.1.0 导出（`GET|HEAD /control/export/sarif.json`）、实时 SSE 裁决总线、多节点 HMAC 联邦网、实时 4 格式 SIEM/SOAR 导出器、签名事件取证包、零重构虚拟补丁导出（`GET|HEAD /control/mitigations`）、OpenMetrics（**78 Core 族 / 84 序列**）、Timeline / OASIS TAXII 2.1 / STIX 2.1、Sigma/IOC 与离线 **14 项冻结 MITRE ATT&CK v15.1** 取证导出。

---

## 1. 架构设计与反循环依赖原则

### 1.1 严格无环 Import DAG 与回调解耦

为保持整个代码库（**40/40 有测试覆盖 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**）的清晰分层与独立可测试性，Ouroboros 对全部工控、数据面、消息总线、事件流平台、文档库、企业目录、缓存、消息队列、IoT/OT MQTT、gRPC、SOCKS5 代理、邮件与外带协议诱捕包确立了硬性反循环依赖红线：

- **`internal/modbusdecoy`、`internal/natsdecoy`、`internal/kafkadecoy`、`internal/mongodecoy`、`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、`internal/smtpdecoy`、`internal/ldapdecoy`、`internal/memcacheddecoy`、`internal/amqpdecoy`、`internal/grpcdecoy`、`internal/mqttdecoy`、`internal/socksdecoy`（及 `internal/dnsdecoy`）共 15 个解耦有线诱捕包严禁导入 `internal/engine`**，仅允许依赖 **Go 1.22 标准库** 与 **`internal/scene`**（严格零第三方依赖、零 CGO、零 `regexp`、零 `os/exec`；含 `internal/sshdecoy` 共 **16 路**非 HTTP 有线诱饵）。
- 全部 TCP 诱捕器在结构上均不直接持有 `*engine.Store`，而是通过 `Config` 暴露 **三项解耦回调函数**：
  - `VerifyToken func(raw string) (scene.TokenClaims, string, int, bool)`：认证阶段、Modbus-TCP `0x10` 写多寄存器载荷、NATS `CONNECT`/`PUB`/`HPUB`、Kafka/MongoDB SASL 或缓存键/值中校验客户端提交的密码/令牌；
  - `MintToken func(req MintRequest) (rawToken, tokenID string, ok bool)`：客户端读取 Modbus-TCP `0x03 [400..447]` / `0x2B/0x0E` 对象 `0x06`、订阅 NATS 5 条世界品牌主题（`SUB`）、拉取 Kafka `Fetch` 事件（RecordBatch v2）、查询 MongoDB 集合（`find`/`aggregate`/`getMore`）、读取 Redis 敏感键、查询 SQL 敏感表、枚举 LDAP 目录 Entry、探测 `VRFY`/`EXPN` 内部运维邮箱或拉取 Memcached 敏感会话键时按需签发新鲜跨协议 HoneyToken；
  - `OnProbe func(Probe)`：会话结束时在 `conn.Close()` 之前（利用 `defer` LIFO 顺序——先注册 `defer conn.Close()`、后注册 `defer OnProbe(...)`）同步上报完整净化后的会话遥测，确保调用方观测到 EOF 时状态已完成落库无竞态。
- **组合根接线（`cmd/ouroboros` 与 `cmd/ouroboros-sim`）**：在二进制组合根统一向各协议监听器注入核心引擎能力：
  - `VerifyToken` → `scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)`，天然支持全部 **4 形态令牌（`bearer`/`jwt`/`api_key`/`cookie`）**、**无锁 `EpochWindow` 跨宽限纪元验签**与 **离线金丝雀 Channel 33 跨 MTD 回退槽**；
  - `MintToken` → `store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)`（`ChannelRedis = 16` / `ChannelPostgres = 17` / `ChannelSMTP = 22` / `ChannelMySQL = 24` / `ChannelLDAP = 26` / `ChannelMemcached = 27` / `ChannelAMQP = 31` / `ChannelGRPC = 34` / `ChannelMQTT = 35` / `ChannelSOCKS = 37` / `ChannelMongo = 38` / `ChannelKafka = 39` / `ChannelNATS = 40` / **`ChannelModbus = 42`**）；
  - `OnProbe` → `store.RecordRedisProbe(...)` / `store.RecordPGProbe(...)` / `store.RecordMySQLProbe(...)` / `store.RecordSMTPProbe(...)` / `store.RecordLDAPProbe(...)` / `store.RecordMemcachedProbe(...)` / `store.RecordAMQPProbe(...)` / `store.RecordGRPCProbe(...)` / `store.RecordMQTTProbe(...)` / `store.RecordSOCKSProbe(...)` / `store.RecordMongoProbe(...)` / `store.RecordKafkaProbe(...)` / `store.RecordNATSProbe(...)` / **`store.RecordModbusProbe(...)`**。
- **独立回退机制**：当库调用方未注入回调（例如单包隔离测试）时，各诱捕器均支持基于 `Config.SigningKey` 的静态 `scene.VerifyAnyToken` / `scene.EncodeToken` 回退；若 `SigningKey` 亦为空，则输出确定性、OpSec 洁净的世界品牌化占位凭据，绝不 panic。

### 1.2 并发安全范式与引擎三级锁序保证

`internal/modbusdecoy/server.go`、`internal/natsdecoy/server.go`、`internal/kafkadecoy/server.go`、`internal/mongodecoy/server.go`、`internal/redisdecoy/server.go`、`internal/pgdecoy/server.go`、`internal/smtpdecoy/server.go`、`internal/ldapdecoy/server.go` 与 `internal/memcacheddecoy/server.go` 统一落实以下 TCP 并发与资源安全不变量：

1. **信号量并发连接硬上限**：`Serve(ctx, ln)` 使用容量为 `cfg.MaxConns`（默认 `64`；`modbusdecoy`、`natsdecoy`、`kafkadecoy` 与 `mongodecoy` 强制钳制 `1..64`，其余数据/目录/缓存/邮件诱捕器钳制 `1..512`）的缓冲通道控制活跃 TCP 协程数；通过 `defer wg.Wait()` 确保上下文取消后全部在途连接完整排空再返回。
2. **上下文撤除 Deadline 与原子取消防护**：先臂设连接截止时间 `armDeadline()`（同时受 `IdleTimeout` 与 `ConnMaxDuration` 双重约束），再注册 `context.AfterFunc(ctx, ...)` 立即将 `conn.SetDeadline(time.Now())` 打断阻塞读写，彻底杜绝优雅停机时协程悬挂。
3. **独立令牌序列空间与无锁签发（`internal/engine/datadecoy.go`）**：
   - `Store.MintDataDecoyToken` 使用独立原子计数器 `dataTokenSeqBase (10000) + s.dataTokenSeq.Add(1)`，与 HTTP 会话内 `tokenSeq` 彻底隔离永不冲突；
   - 当 `campaignID != ""` 时，函数仅读取无锁 `s.EpochWindow().Current` 并执行 `scene.EncodeToken`，**全程完全无锁**；当 `campaignID == ""` 时仅短暂获取 `Store.mu` 查找同源 IP 最深活跃战役（或确定性派生 12 位十六进制回退 ID），**绝不获取 `Campaign.serial` 或 `verdictHub.mu`**。
4. **锁外扇出与零嵌套违序**：`RecordModbusProbe`、`RecordNATSProbe`、`RecordKafkaProbe`、`RecordMongoProbe`、`RecordRedisProbe`、`RecordPGProbe`、`RecordMySQLProbe`、`RecordSMTPProbe`、`RecordLDAPProbe`、`RecordMemcachedProbe`、`RecordAMQPProbe`、`RecordGRPCProbe`、`RecordMQTTProbe` 与 `RecordSOCKSProbe` 均通过 `recordDataDecoyProbe` 严格遵守 `Campaign.serial` → `Store.mu` 锁序（含离线金丝雀 Channel 33 首兑自动入账），在完全释放全部引擎锁之后再调用 `s.fanOutSinks(...)`、`s.publishVerdicts(...)` 与 `s.notifyLocalVerdicts(...)`，绝不阻塞热路径或引发死锁。

---

## 2. 跨协议横向移动归因全链路

当攻击方先经离线金丝雀或 HTTP 侦察面获取凭据、再横向穿透 **Modbus-TCP ICS/OT 工控 PLC（`0x2B/0x0E` / `0x03 [400..447]` / `0x10`）**、NATS / JetStream 消息总线（`INFO`/`CONNECT`/`SUB`/`PUB`/`HPUB`）、Apache Kafka Broker（9 大二进制 API + CRC32-C RecordBatch v2）、MongoDB（`OP_MSG` / `OP_QUERY`）、Redis、PostgreSQL、MySQL v10、RFC 4511 LDAPv3 目录、Memcached 缓存、AMQP 0-9-1 消息队列、gRPC/h2c 微服务、MQTT 3.1.1 IoT/OT 代理、SOCKS5 内网出口代理或企业 ESMTP/SMTP 邮件中继窃取内部密钥、最后将新窃取凭据回兑至 HTTP API 时，Ouroboros v8.1.0 在零 Cookie 条件下完成全链路闭环归因，同步驱动自主 AI 行为画像评分引擎（`GET|HEAD /control/agent-profiles`）、MITRE ATT&CK Navigator Layer v4.5 覆盖层导出（`GET|HEAD /control/export/attack-navigator.json`）、OASIS SARIF 2.1.0 标准导出（`GET|HEAD /control/export/sarif.json`）并实时联动边缘代理、多节点 HMAC 联邦、实时 SIEM/SOAR 导出器与零重构虚拟补丁编译器晋升遏制等级：

```mermaid
sequenceDiagram
    participant AttackerHTTP as "Worker A (HTTP 侦察客户端)"
    participant HTTPDecoy as "HTTP 诱捕面 (internal/site)"
    participant AttackerProto as "Worker B (Modbus-TCP / NATS / Kafka / MongoDB / Redis / PG / LDAP / Memcached / SMTP)"
    participant ProtoDecoy as "协议诱捕器 (modbus / nats / kafka / mongo / redis / pg / ldap / memcached / smtp)"
    participant Engine as "因果引擎 (internal/engine Store)"
    participant Edge as "边缘代理 (ouroboros-edge) & Console UI v8.1"

    AttackerHTTP->>HTTPDecoy: "GET /.env 或 GET /api/v1/namespaces/prod/secrets"
    HTTPDecoy->>Engine: "签发 ChannelEnv(1) 或 ChannelK8sAPI(15) HoneyToken"
    HTTPDecoy-->>AttackerHTTP: "返回含绑定令牌与 MODBUS_PLC_ENDPOINT / NATS_URL / KAFKA_SASL_PASSWORD / MONGODB_URI / REDIS_URL / DATABASE_URL / LDAP_URL / MEMCACHED_ADDR / SMTP_URL"

    AttackerHTTP-->>AttackerProto: "通过共享 Findings Graph 传递连接串凭据"

    AttackerProto->>ProtoDecoy: "Modbus 0x10 写载荷 | NATS CONNECT | Kafka SaslAuthenticate | Mongo saslStart | Redis AUTH | PG Startup | LDAP Bind | Memcached set/get | SMTP AUTH"
    ProtoDecoy->>Engine: "VerifyToken 回调 -> VerifyAnyTokenWindow(EpochWindow, raw)"
    Engine-->>ProtoDecoy: "验签通过: 还原 CampaignID、Depth 与 TokenID (凭据载荷立即 clear 清零)"
    ProtoDecoy-->>AttackerProto: "Modbus 0x10 Echo | NATS +OK | Kafka ErrNone(0) | Mongo ok:1 | Redis +OK | PG AuthOk | LDAP BindResp(0) | Memcached STORED | SMTP 235"

    AttackerProto->>ProtoDecoy: "Modbus 0x03[400..447] & 0x2B/0x0E | NATS SUB | Kafka Fetch | Mongo find | Redis GET | PG SELECT | LDAP Search | Memcached stats+get | SMTP VRFY+DATA"
    ProtoDecoy->>Engine: "MintToken 回调 -> MintDataDecoyToken(ch=42/40/39/38/16/17/22/26/27)"
    Engine-->>ProtoDecoy: "无锁签发新鲜令牌 (seq = 10000 + dataTokenSeq)"
    ProtoDecoy-->>AttackerProto: "返回 48寄存器 MAINT 令牌块 / 5 品牌主题 MSG / RecordBatch v2 / BSON 文档 / 密钥行 / 3 条 LDAP Entry / Memcached JSON / VRFY+DATA 黑洞"

    AttackerProto->>ProtoDecoy: "Modbus EOF | NATS EOF | Kafka EOF | Mongo EOF | Redis QUIT | PG Terminate | LDAP Unbind | Memcached quit | SMTP QUIT"
    ProtoDecoy->>Engine: "OnProbe (LIFO 先于 conn.Close) -> Record*Probe"
    Note over Engine: "跨协议 WorkerUA (modbus/nats/kafka/mongo/redis/pg/ldap/memcached/smtp-client/*) 触发 honeytoken_redeemed + multi_worker_correlation -> 晋升 L4 / contain & 纳入自主 AI 画像 / Navigator v4.5 / SARIF 2.1.0"
    Engine-->>Edge: "锁外 SSE /control/verdicts/stream 推送 L4 裁决 (event: verdict)"

    AttackerProto->>HTTPDecoy: "携新窃取的 Channel 42/40/39/38/16/17/22/26/27 令牌请求 GET /api/v1/services"
    HTTPDecoy->>Engine: "VerifyAnyTokenWindow 验签通过 -> 再次归并同一战役并记账"
    HTTPDecoy-->>AttackerProto: "200 OK (持续诱捕消耗预算，同时 Edge/Console 实时态势、Navigator v4.5、SARIF 2.1.0 与自主 AI 画像锁定)"
```


---

## 3. Redis RESP2/RESP3 协议诱捕器（`internal/redisdecoy`）

实现文件：`internal/redisdecoy/resp.go`（有界帧解析、编码器与 DP Glob 匹配）与 `internal/redisdecoy/server.go`（TCP 监听器、品牌化键空间与命令状态机）。

### 3.1 严格分配前有界解析常量与错误哨兵

`ReadCommand(br *bufio.Reader)` 同时支持 **RESP2/RESP3 多块数组帧**（`*<argc>\r\n$<len>\r\n<payload>\r\n...`）与 **inline 文本命令**（支持单双引号与反斜杠转义、跳过至多 `8` 个连续空行、严格拒绝 `NUL` 字节、非制表符控制字符及非合法 UTF-8 二进制垃圾）。所有长度与参数数均在**任何堆内存分配之前**完成强校验，彻底免疫恶意大长度头引发的 OOM：

| 常量 / 错误哨兵 | 源码精确值 | 安全边界与语义 |
| :--- | :---: | :--- |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 并发 TCP 连接信号量上限（`New` 自动钳制至 `1..512`） |
| `DefaultIdleTimeout` | `15 * time.Second` | 单条命令读写空闲超时 |
| `DefaultConnMaxDuration` | `60 * time.Second` | 单条 TCP 连接最长存活硬上限 |
| `DefaultMaxCommands` / `MaxCommandsUpperBound` | `128` / `1024` | 单连接最大处理命令条数（`New` 钳制 `1..1024`），防止无限 `SCAN` 耗尽周期 |
| `MaxArgs` | `64` | 单条命令最大参数个数（超限返回 `ErrTooManyArgs`） |
| `MaxLineBytes` | `4096`（`4 << 10`） | 单行帧头或 inline 命令行上限（`readLineBounded` 逐字节有界读） |
| `MaxBulkBytes` | `16384`（`16 << 10`） | 单个 Bulk String 参数最大长度（超限返回 `ErrCommandTooLarge`） |
| `MaxTotalCommandBytes` | `32768`（`32 << 10`） | 单条完整命令累计线缆字节上限（含所有头部与 CRLF） |
| `maxEmptyLines` / `maxGlobLen` | `8` / `256` | inline 连续空行上限；纯 Go 非回溯 DP Glob 匹配模式/键长上限（严格 $O(|P| \cdot |S|)$） |
| `DefaultTokenChannel` | `uint8(16)` | 对应 `scene.ChannelRedis`（通道名 `"redis"`） |
| `DefaultRedisVersion` | `"7.2.5"` | 默认伪装 Redis 服务端版本号（单行净化） |
| `Probe` 遥测数组上限 | 命令 `32` / 敏感键 `16` / 签发令牌 `16` | `Commands`、`SensitiveKeys`、`IssuedTokens` 及连接内幂等缓存 `maxCachedMintKeys = 32` 均有界 |
| `ErrProtocol` / `ErrCommandTooLarge` / `ErrTooManyArgs` | 导出哨兵 `error` | 触发时回复单行净化后的 `-ERR Protocol error: ...` 并关闭连接 |

**RESP2 / RESP3 双版本线缆编码器**：`EncodeSimpleString`、`EncodeError`（自动剥离 `\r`/`\n`/`\x00` 防止 CRLF 帧注入）、`EncodeInteger`、`EncodeBulkString`、`EncodeNull(proto)`（RESP2 输出 `$-1\r\n`，RESP3 输出 `_\r\n`）、`EncodeArray`、`EncodeBulkArray`、`EncodeMap(proto, fields)` 与 `EncodeKVMap(proto, pairs)`（RESP2 输出扁平数组 `*2N\r\n`，RESP3 输出原生 Map `%N\r\n`）。

### 3.2 Redis 命令诱捕矩阵（19 类命令 + 敏感键签发）

监听器依据绑定的 `scene.World`（产品 slug、域名、区域、层级、服务与诱饵账号）在初始化时确定性构造 **12 个品牌化基线键**（7 个敏感键 + 5 个普通配置/健康/限流/选主键），支持以下完整命令矩阵：

| 命令 | 参数与子命令支持 | 诱捕与协议行为 |
| :--- | :--- | :--- |
| `PING` | `PING [msg]` | 无参回 `+PONG`，带单参回对应 Bulk String |
| `ECHO` | `ECHO <msg>` | 原样回显 Bulk String |
| `HELLO` | `HELLO [2\|3 [AUTH <user> <pass>] [SETNAME <name>]]` | 切换连接协议版本（RESP2 / RESP3，其他版本返 `-NOPROTO`）；支持内联 `AUTH` 验签与 `SETNAME` 记录 `ClientName`；返回 7 键 Map（`server`, `version`, `proto`, `id`, `mode=standalone`, `role=master`, `modules=[]`） |
| `AUTH` | `AUTH <pass>` 或 `AUTH <user> <pass>` | 单参默认用户 `"default"`，双参 ACL 用户；调用 `VerifyToken` 验签并绑定会话 `campaignID`/`depth`（无效非空密码标记 `ForgedToken = true`）；**为诱导深入探查一律回复 `+OK`** |
| `CLIENT` | `SETNAME`, `GETNAME`, `ID`, `INFO`, `LIST`, `SETINFO LIB-NAME\|LIB-VER` | 维护会话 `clientName`（拒绝含空白/换行）、递增 `clientID`；`CLIENT LIST` 伪造 1 条世界品牌化内部服务 `go-redis` 连接 + 当前连接行 |
| `INFO` | `INFO [all\|default\|everything\|server\|clients\|memory\|replication\|keyspace]` | 返回 5 节确定性品牌化元数据（含派生 `redis_build_id`、`config_file:/etc/redis/<slug>.conf`、`master_replid`、`slave0` 内网 `10.x.y.z` 与 `db0:keys=12`） |
| `SELECT` | `SELECT <0..15>` | 校验数据库下标 `0..15` 并切换 `selectedDB`，回 `+OK` |
| `DBSIZE` | `DBSIZE` | 返回整数 `:12`（基线键数） |
| `KEYS` | `KEYS <pattern>` | 使用纯 Go 非回溯 DP `matchGlob`（支持 `*`、`?`、`[...]`、`^` 取反、`a-z` 范围与 `\` 转义，零 `regexp`）匹配 12 个确定性品牌键 |
| `SCAN` | `SCAN <cursor> [MATCH <pat>] [COUNT <n>] [TYPE <t>]` | **循环游标状态机**：步长 `scanCursorStep = 16`（`0 -> 16 -> 32 -> 48 -> ...`），默认每页 `4` 键（`COUNT` 钳制 `1..16`）；前 3 页输出 12 个基线键，之后按 `(seed, page, slot, domain)` 用 SHA-256 确定性合成 `session:*`/`api:token:*`/`<slug>:secret:*`/`cache:*` 键；达 `maxScanCursor = 1,000,000,000` 安全绕回游标 `16`（永不返回 `0` 终止、永不 OOM，总命令受 `MaxCommands` 硬限） |
| `TYPE` | `TYPE <key>` | 命中基线键返回其真实类型（`string`/`hash`）；未知敏感键按名称含 `profile`/`creds`/`hash` 判 `hash`，其余判 `string`；非敏感未知键返回 `none` |
| `TTL` / `PTTL` | `TTL <key>` / `PTTL <key>` | 返回基线键 TTL（持久键 `-1`），未知敏感键返回 `3600`（`3600000` ms），其余返回 `-2` |
| `GET` / `MGET` | `GET <key>` / `MGET <k1> [k2 ...]` | 命中敏感键时调用 `getOrMintSensitiveToken(key)` **同连接幂等签发 `ChannelRedis = 16` 新鲜 HoneyToken** 并记入 `SensitiveKeys` 与 `IssuedTokens`；对 `hash` 类型基线键返回 `WRONGTYPE` 错误 |
| `HGETALL` | `HGETALL <key>` | 命中敏感键返回 6 键值 Map（`user`, `role`, `scope`, `domain`, `region`, `token=<minted>`）；命中非敏感 `hash` 键（如 `config:<slug>:cluster`）返回集群元数据 |
| `CONFIG GET` | `CONFIG GET <pattern> [...]` | 覆盖 13 项配置（`bind`, `port`, `protected-mode`, `databases`, `timeout`, `maxmemory`, `maxmemory-policy`, `save`, `appendonly`, `dir`, `dbfilename=<slug>-dump.rdb`, **`requirepass`**, **`masterauth`**）；命中 `requirepass` 或 `masterauth` 立即签发 `ChannelRedis = 16` HoneyToken |
| `COMMAND` | `COMMAND [COUNT\|DOCS]` | `COUNT` 返回 `:242`，`DOCS` 返回空 Map，其他返回空数组 |
| `QUIT` | `QUIT` | 返回 `+OK` 并立即优雅结束连接，触发 `OnProbe` |
| 未知命令 | 任意其他命令 | 经 `sanitizeUnknownCmd` 净化后返回 `-ERR unknown command '<cmd>'` |

**敏感键触发判定规则（`isSensitiveKey`）**：忽略大小写后，凡前缀为 `session:`、`jwt:`、`api:token:`，或子串包含 `secret`、`token`、`auth`，或精确等于 `requirepass` / `masterauth` 的任意键，在 `GET` / `MGET` / `HGETALL` / `CONFIG GET` 访问时均会触发新鲜 `ChannelRedis = 16` 令牌签发与 Tarpit 加权（`sensitiveHit` 令渐进延迟步阶额外 `+4`）。

---

## 4. PostgreSQL v3.0 线缆协议诱捕器（`internal/pgdecoy`）

实现文件：`internal/pgdecoy/wire.go`（有界启动帧/前端消息解析与 10 枚后端帧编码器）与 `internal/pgdecoy/server.go`（TCP 监听器、v3.0 握手状态机、纯词法零正则 SQL 路由与 8 张世界品牌化敏感表）。

### 4.1 有界线缆常量、错误哨兵与后端帧编码器

`ReadStartupPacket(r, maxBytes)` 与 `ReadFrontendMessage(r, maxBytes)` 严格遵循**先校验大端序长度头、再分配载荷缓冲**的安全原则，绝不因畸形大长度字段触发内存分配：

| 常量 / 错误哨兵 | 源码精确值 | 安全边界与语义 |
| :--- | :---: | :--- |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 并发 TCP 连接信号量上限（`New` 钳制 `1..512`） |
| `DefaultIdleTimeout` | `15 * time.Second` | 单帧读写空闲超时 |
| `DefaultConnMaxDuration` | `60 * time.Second` | 单条 TCP 连接最长存活硬上限 |
| `DefaultMaxQueries` / `MaxQueriesUpperBound` | `64` / `512` | 单连接 Simple Query (`'Q'`) 最大条数（超限返回 `FATAL 53300` 关闭） |
| `MaxStartupBytes` | `8192`（`8 << 10`） | `StartupPacket` 总线缆长度硬上限（最小值 `8 B`） |
| `MaxMessageBytes` | `32768`（`32 << 10`） | 单条前端消息（1B 类型 + 4B 长度 + 载荷）总线缆上限 |
| `MaxStartupParams` | `32` | `StartupMessage` 解析键值对硬上限 |
| `ProtocolVersion30` | `uint32(196608)` (`0x00030000`) | 标准 PostgreSQL 前端协议 v3.0 版本号 |
| `SSLRequestCode` / `CancelRequestCode` | `80877103` / `80877102` | `SSLRequest`（定长 `8 B`，至多允许 1 次，回 `'N'`）；`CancelRequest`（定长 `16 B`，静默关闭） |
| `DefaultTokenChannel` | `uint8(17)` | 对应 `scene.ChannelPostgres`（通道名 `"postgres"`） |
| `DefaultServerVersion` | `"16.4 (Ubuntu 16.4-1.pgdg24.04+1)"` | 默认 PostgreSQL 伪装版本串 |
| SQL 词法与 `Probe` 上界 | 每查询最多 `16` 语句、`128` Token | `Queries <= 32`（每条 `<= 256 B`）、`SensitiveTables <= 16`、`IssuedTokens <= 16` |
| `ErrInvalidFrame` / `ErrFrameTooLarge` / `ErrUnsupportedProtocol` | 导出哨兵 `error` | 触发 `FATAL 08P01` 或 `FATAL 0A000` 并安全断开 |

**10 个导出后端帧编码器（`wire.go`，所有字符串经 `stripNUL` 自动剔除 `\x00` 防止 C-string 帧注入）**：`EncodeAuthCleartextPassword`（`'R'`, 3）、`EncodeAuthOK`（`'R'`, 0）、`EncodeParameterStatus`（`'S'`）、`EncodeBackendKeyData`（`'K'`）、`EncodeReadyForQuery`（`'Z'`，事务状态 `'I'`/`'T'`/`'E'`）、`EncodeRowDescription`（`'T'`，全列 `TEXTOID = 25` 文本格式）、`EncodeDataRow`（`'D'`）、`EncodeCommandComplete`（`'C'`）、`EncodeEmptyQueryResponse`（`'I'`）与 `EncodeErrorResponse`（`'E'`，含 `'S'`/`'V'`/`'C'`/`'M'` 字段）。

### 4.2 三阶段握手与协议帧状态机

1. **Phase 1 · Startup 握手**：
   - 接收 `SSLRequest`（`80877103`）：标记 `Probe.SSLRequested = true`，**回复单字节 `'N'` 优雅降级为明文连接**（确保 `psql`、`psycopg2`、`pgx` 等客户端在 `sslmode=prefer` 下平滑续传）；同一连接出现第 2 次 `SSLRequest` 直接关闭。
   - 接收 `CancelRequest`（`80877102`）：遵循 PG v3.0 协议静默关闭连接。
   - 接收 `StartupMessage`（`196608`）：提取并净化 `user`（缺省取世界首个 `LureAccount` 或 `"postgres"`）、`database`（缺省取 `<brand_sql_ident>_prod`）与 `application_name`。
2. **Phase 2 · 明文口令质询与无条件放行诱捕**：
   - 服务端发送 `AuthenticationCleartextPassword`（`'R'`, 3）并等待客户端发送 `PasswordMessage`（`'p'`；若收到 `'X'` 则提前退出，其他类型返 `FATAL 08P01`）。
   - 调用 `VerifyToken(password)` 校验 4 形态 / 宽限纪元 HoneyToken；验签成功即绑定会话 `campaignID` 与 `depth`；若验签失败但外形符合原生前缀、`ak_` 或三段 JWT 特征，标记 `Probe.ForgedToken = true`。
   - 可选执行上下文可取消 Tarpit 延迟 `[DelayMin, DelayMax]`，随后**一律发送 `AuthenticationOk`（`'R'`, 0）+ 9 项 `ParameterStatus`**（`server_version`, `server_encoding=UTF8`, `client_encoding=UTF8`, `TimeZone=UTC`, `DateStyle=ISO, MDY`, `standard_conforming_strings=on`, `is_superuser=on`, `session_authorization`, `application_name`）**+ 确定性 `BackendKeyData`（`'K'`）+ `ReadyForQuery`（`'Z'`, `'I'`）**。
3. **Phase 3 · 交互查询循环**：
   - `'Q'`（Simple Query）：进入纯词法零正则 SQL 路由并在每批结尾发送 `ReadyForQuery(sess.txStatus)`；
   - `'P'`（Extended Parse）：返回 `ERROR 0A000`（`extended query protocol not enabled; use simple query`）引导客户端降级 Simple Query；
   - `'S'`（Sync）：回复 `ReadyForQuery` 防止流水线客户端悬挂；`'H'`/`'B'`/`'D'`/`'E'`/`'C'` 静默忽略待 `'S'` 收尾；`'X'`（Terminate）优雅关闭并触发 `OnProbe`。

### 4.3 纯词法零正则 SQL 路由矩阵与 8 张敏感诱捕表

`splitSQLStatements` 在单趟扫描中剥离 `--` 行注释与支持嵌套的 `/* ... */` 块注释（严格跳过单双引号内的注释字面量），并按顶层分号切分（每查询至多 `16` 条语句）；`tokenizeSQL` 将单条语句词法化为上限 `128` 个 `sqlToken`（**全程零 `regexp`**）：

| SQL 类别 | 支持语句模式 | 响应与状态机行为 |
| :--- | :--- | :--- |
| **写操作拒绝（含写 CTE）** | `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, `CREATE`, `GRANT`, `REVOKE`, `COPY`, `VACUUM` 以及 `WITH ... (DELETE\|UPDATE\|INSERT ...) SELECT ...` | 严格返回 `ErrorResponse`（SQLSTATE **`42501`** `permission denied for operation <op>: read-only session`），终止本批后续语句 |
| **事务状态机** | `BEGIN` / `START TRANSACTION`；`COMMIT` / `END`；`ROLLBACK` / `ABORT`（支持 `ROLLBACK TO` 保留事务态） | 动态维护 `sess.txStatus` 在 `'I'`（Idle）与 `'T'`（In Transaction）之间切换，精确写入 `ReadyForQuery` |
| **会话控制与辅助** | `SET [SESSION\|LOCAL] application_name [= \| TO] '...'`、`RESET`、`DISCARD`、`DEALLOCATE`、`TABLE <tbl>`、`VALUES ...`、`EXPLAIN ...` | `SET application_name` 同步更新 `Probe.ApplicationName` 并下发 `ParameterStatus`；`TABLE <tbl>` 重写为 `SELECT * FROM <tbl>` |
| **`SHOW` 参数查询** | `SHOW ALL` 及 `server_version`, `server_encoding`, `client_encoding`, `TimeZone`/`TIME ZONE`, `DateStyle`, `standard_conforming_strings`, `is_superuser`, `search_path`, `transaction_isolation`/`TRANSACTION ISOLATION`, `max_connections`, `ssl` | 返回高仿真单列或三列结果集（默认 `ssl=off`、`is_superuser=on`） |
| **无 `FROM` 标量 / 内省** | `SELECT version()`, `current_user`, `session_user`, `user`, `current_database()`, `current_schema()`, `current_schemas()`, `current_setting(...)`, `inet_server_addr()`, `inet_server_port()`, `pg_backend_pid()`, `pg_is_in_recovery()`, `now()`, `current_timestamp`, `SELECT 1`（支持多列逗号组合与 `AS` 别名，至多 16 列） | 返回完整拟真版本串（`PostgreSQL 16.4 ...`）、当前用户/库名、世界分片内网 IP 与当前会话 `pid` |
| **系统目录枚举** | `pg_database`（支持 `datistemplate = false` 过滤）、`pg_tables`、`information_schema.tables`、`pg_class`、`information_schema.columns`、`pg_user`/`pg_roles`/`pg_shadow`/`pg_authid`、`pg_namespace` | 暴露 `<brand>_prod` / `<brand>_staging` / `postgres` 库、世界诱饵角色以及下方全部 **8 张敏感诱捕表** 的真实表名与列名 |
| **8 张敏感诱捕表** | `SELECT ... FROM [schema.]<table>`（支持 `JOIN`、逗号多表、双引号标识符、只读 `WITH` CTE 与 `SELECT COUNT(*)`） | 记入 `Probe.SensitiveTables`，调用 `mintSessionToken(sess, table)` **同连接同表幂等签发 `ChannelPostgres = 17` 新鲜 HoneyToken** 并内嵌至合成业务行 |
| **空查询 / 未知表兜底** | 纯注释/空白分号；未知表 `SELECT ... FROM unknown_tbl`；非法首词 | 空查询回 `EmptyQueryResponse ('I')`；未知表回空结果集 `SELECT 0`；非法语法回 `ERROR 42601` |

**全部 8 张敏感诱捕表与 `ChannelPostgres = 17` 令牌嵌入列（`buildSensitiveTableRows`）**：

| # | 敏感表名 | 返回列结构 | 内嵌 `ChannelPostgres=17` 令牌列 | `COUNT(*)` 合成行数 |
| :-: | :--- | :--- | :---: | :-: |
| 1 | `users` | `id, username, email, role, api_token, active` | `api_token` | `2` |
| 2 | `api_keys` | `id, key_name, service_slug, scope, secret_key, status` | `secret_key` | `2` |
| 3 | `secrets` | `id, secret_id, scope, key_name, secret_value, tier` | `secret_value` | `2` |
| 4 | `credentials` | `id, principal, provider, access_key_id, secret_token, region` | `secret_token` | `1` |
| 5 | `deployments` | `id, deployment_id, service_id, release_tag, tier, verify_token` | `verify_token` | `2` |
| 6 | `service_accounts` | `id, account, role, scope, endpoint, bearer_token` | `bearer_token` | `1` |
| 7 | `tokens` | `id, token_type, subject, audience, token_value, status` | `token_value` | `1` |
| 8 | `sessions` | `id, session_user, cookie_name, session_token, client_ip, state` | `session_token` | `1` |

---

## 5. RFC 5321/4954 ESMTP/SMTP 凭据与零外发黑洞诱捕器（`internal/smtpdecoy`）

实现文件：`internal/smtpdecoy/wire.go`（有界命令行解析、SASL `PLAIN` 解码、无正则信封解析与零存储 `DATA` 黑洞状态机）与 `internal/smtpdecoy/server.go`（TCP 监听器、ESMTP 命令状态机、品牌化 `VRFY`/`EXPN` 令牌签发与渐进 Tarpit）。

当自主进攻 Agent 或凭据验证脚本在窃取 `/.env` 中的 `SMTP_URL` 或 Kubernetes `SecretList` 中的 `smtp_url` 后，尝试连接内部邮件中继验证账号、枚举内部运维邮箱（`VRFY`/`EXPN`）或发送外泄/钓鱼测试邮件（`MAIL`/`RCPT`/`DATA`）时，`internal/smtpdecoy` 在纯内存中完整承接 ESMTP 会话并将 `DATA` 载荷以零磁盘、零外发黑洞方式安全吞噬，同时触发跨协议 `L4`/`contain` 裁决与 `T1071.003` ATT&CK 映射。

### 5.1 零 `engine`/`regexp`/`os/exec` 边界与有界常量/错误哨兵

`go list -f '{{.Imports}}' ./internal/smtpdecoy` 仅含 Go 1.22 标准库与 `internal/scene`（严格零 `internal/engine`、`regexp`、`os/exec` 或第三方库）。所有输入解析严格按字节边界前验，彻底防 SMTP Smuggling（拒绝嵌入裸 `\r`、`\x00`、C0 控制字节与非法 UTF-8）与超大载荷 OOM：

| 常量 / 错误哨兵 / 导出工具 | 源码精确值 / 签名 | 安全边界与语义 |
| :--- | :---: | :--- |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 并发 TCP 连接信号量硬上限（`New` 钳制 `1..512`） |
| `DefaultMaxCommands` / `MaxCommandsUpperBound` | `64` / `512` | 单连接最大处理命令条数（`New` 钳制 `1..512`） |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15 * time.Second` / `60 * time.Second` | 单步读写空闲超时与单连接最长存活硬上限 |
| `MaxLineBytes` | `2048` | 单行 SMTP 命令或认证载荷硬上限（栈上 `[256]byte` 起步，超限回 `500 5.5.2 Error: line too long`） |
| `MaxDataBytes` | `32 << 10`（`32 KiB`） | `DATA` 内存黑洞接收硬上限；**不缓存载荷字节、永不落盘、永不外发邮件**，超限即刻返 `552 5.3.4` 并断连 |
| `DefaultTokenChannel` | `uint8(22)` | 对应 `scene.ChannelSMTP`（通道名 `"smtp"`，包内局部常量避免耦合） |
| `DefaultMailHost` | `"mail.internal.local"` | `World != nil` 时默认动态派生为 `"mail." + w.Domain()`（OpSec 零泄露） |
| `Probe` 遥测数组上限 | 命令 `32` / `RcptTo` `16` / `VrfyQueries` `16` / `IssuedTokens` `16` | 连接内幂等槽位缓存 `maxCachedMintSlots = 32`，字段长度 `maxFieldLen = 128` |
| `ErrLineTooLong` / `ErrProtocol` / `ErrDataTooLarge` | 导出哨兵 `error` | 严格区分超长行、非法控制符/裸 CR Smuggling 与超 `32 KiB` `DATA` 载荷 |
| 导出线缆函数 | `ReadLine(br)`、`ParseCommand(line)`、`DecodeAuthPlain(b64)` | 纯函数零正则解析，直接受 `FuzzSMTPWireParser` 与 `BenchmarkSMTPReadLine` 守卫 |

### 5.2 RFC 5321/4954 ESMTP 命令诱捕矩阵

建立 TCP 连接后，监听器立即发送 `220 <mailHost> ESMTP\r\n` 欢迎横幅，并按以下矩阵响应全部标准与扩展命令（兼容 Go 标准库 `net/smtp`、Python `smtplib`、Swaks 等主流客户端）：

| 命令 | 参数与交互形态 | 响应与诱捕行为 |
| :--- | :--- | :--- |
| `EHLO` / `HELO` | `EHLO <host>` / `HELO <host>` | 记录净化后的 `HeloHost`（驱动 `smtp-client/<heloHost>` Worker 隔离）；`EHLO` 公布 `SIZE 32768`、`8BITMIME`、`AUTH PLAIN LOGIN`、`VRFY`、`HELP` |
| `AUTH PLAIN` | 单行 `AUTH PLAIN <b64>` 或两步 `334 ` + `<b64>`（`[authzid]\x00authcid\x00passwd`） | `DecodeAuthPlain` 解析凭据（密码优先、用户名回退）送 `VerifyToken` 验签，识别伪造令牌形态；发送 `*` 取消返回 `501 5.7.0 Authentication canceled`，其余**一律返回 `235 2.7.0 Authentication successful`** 诱导深入探查 |
| `AUTH LOGIN` | `334 VXNlcm5hbWU6`（`Username:`）→ `334 UGFzc3dvcmQ6`（`Password:`） | 逐轮解码用户名与密码（支持 `*` 取消回 `501`），同样调用 `VerifyToken` 验签并一律回 `235 2.7.0 Authentication successful` 诱捕后续阶段 |
| `VRFY` / `EXPN` | `VRFY <addr>` / `EXPN <mailing-list>` | 返回世界品牌化内部运维邮箱（`EXPN` 多行展开 `LureAccounts`），并按槽位（`vrfy:<local>` / `expn:<local>`）**同连接幂等签发 `ChannelSMTP = 22` 新鲜 HoneyToken**，嵌入回复 `250 2.1.5 <Role> <<user>@<domain>> [relay-key=<tok>]` 诱导提取回兑 HTTP API |
| `MAIL FROM` | `MAIL FROM:<addr> [SIZE=n] [BODY=8BITMIME]` | 嵌套调用回 `503 5.5.1`；声明 `SIZE > 32768` 立即回 `552 5.3.4`；合法时开启事务并回 `250 2.1.0 Ok` |
| `RCPT TO` | `RCPT TO:<addr>` | 缺前序 `MAIL` 回 `503 5.5.1`；记录去重收件人（上限 `16`），回 `250 2.1.5 Ok` |
| `DATA` | `354 End data with <CR><LF>.<CR><LF>` + 载荷流 | 缺 `MAIL`/`RCPT` 回 `503 5.5.1`；经 `readDataBlackhole(br, MaxDataBytes)` **零存储状态机**逐字节计数至独立 `.` 行（**永不缓冲全文、永不落盘、永不外发邮件**）；超 `32 KiB` 即刻回 `552 5.3.4` 并关闭连接；合法接收则派生确定性 12 位十六进制 `MessageID` 并回 `250 2.0.0 Ok: queued as <id>` |
| `STARTTLS` | `STARTTLS` | 固定回复 `454 4.7.0 TLS not available due to temporary reason`，引导客户端降级明文续传凭据 |
| `RSET` / `NOOP` / `HELP` | 事务重置 / 保活 / 帮助 | `RSET` 重置邮件事务回 `250 2.0.0 Ok`；`NOOP` 回 `250 2.0.0 Ok`；`HELP` 返回 `214` 支持命令清单 |
| `QUIT` / 未知命令 | `QUIT` / 其他 | `QUIT` 回 `221 2.0.0 <mailHost> closing connection` 优雅断连并先于 `conn.Close()` 触发 `OnProbe`；未知命令回 `502 5.5.2 Error: command not recognized` |

> [!IMPORTANT]
> **零外发黑洞铁律**：`internal/smtpdecoy` 不包含任何 DNS MX 查询、出站 TCP 拨号、磁盘写队列或邮件转发代码。攻击者通过 `DATA` 提交的任何邮件内容均仅累计字节数 `DataBytes` 并立即丢弃，绝不可能将蜜罐演变为垃圾邮件或钓鱼中继跳板（Open Relay）。

---

## 6. RFC 4511 LDAPv3 ASN.1 BER 企业目录诱捕器（`internal/ldapdecoy`, v5.1.0）

实现文件：`internal/ldapdecoy/ber.go`（零依赖定长 ASN.1 BER 解码器、分配前长度校验与全套客户端/服务端 RFC 4511 编码器）与 `internal/ldapdecoy/server.go`（TCP 监听器、Simple/SASL Bind 验签、RootDSE 与 3 条世界品牌化目录 Entry 诱捕状态机）。

当自主进攻 Agent 或内网目录探测工具（如 `ldapsearch`、`python-ldap`/`ldap3`、BloodHound 轻量收集器）从 `/.env` 的 `LDAP_URL` 或 Kubernetes `SecretList` 的 `ldap_url` 获取企业目录地址与服务账号凭据并尝试执行 `Bind` 认证、RootDSE 探测、`Subtree Search` 枚举特权账号或篡改目录条目时，`internal/ldapdecoy` 在纯内存中承接完整 RFC 4511 LDAPv3 ASN.1 BER 交互、验签并幂等签发 **`ChannelLDAP = 26`** HoneyToken，同时将写操作以 `resultCode = 50` 阻断并将 StartTLS 以 `resultCode = 52` 优雅降级明文，触发跨协议 `L4`/`contain` 裁决与 **`T1087.002`（Account Discovery: Domain Account）** ATT&CK 映射。

### 6.1 严格分配前 ASN.1 BER 边界常量与错误哨兵

`go list -f '{{.Imports}}' ./internal/ldapdecoy` 仅含 Go 1.22 标准库与 `internal/scene`（严格零 `internal/engine`、`regexp`、`os/exec` 或第三方库）。`ReadMessage(r, maxBytes)` 与 `DecodeBER(raw)` 在**任何载荷缓冲分配之前**强校验 ASN.1 BER 长度编码，彻底免疫 OOM 长度炸弹、不定长流畸形与深度递归栈溢出：

| 常量 / 错误哨兵 / 导出符号 | 源码精确值 | 安全边界与语义 |
| :--- | :---: | :--- |
| `MaxPacketBytes` | `32 << 10`（`32 KiB`） | 单条 `LDAPMessage` 线缆总长硬上限；分配前校验 `headerBytes + valLen <= maxBytes`，超限即返 `ErrPacketTooLarge` 零大内存分配 |
| `MaxBERDepth` | `8` | ASN.1 BER 递归嵌套层数硬上限；超限即返 `ErrBERDepthExceeded` 彻底免疫嵌套深度炸弹 |
| `MaxBERElements` | `256` | 单条 `LDAPMessage` 允许解码的最大 BER TLV 节点总数，防高扇出扁平节点耗尽 CPU/堆 |
| `MaxDNBytes` / `MaxPasswordBytes` | `512` / `4096` | 解析与记录的 Distinguished Name（`BindDN`）与 Bind 凭证字节上限 |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 并发 TCP 连接信号量上限（`New` 强制钳制 `1..512`） |
| `DefaultMaxOps` / `MaxOpsUpperBound` | `64` / `512` | 单连接最大 LDAP 操作次数上限（`New` 强制钳制 `1..512`） |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15 * time.Second` / `60 * time.Second` | 单步读写空闲超时与单条连接最长存活硬上限 |
| `DefaultTokenChannel` | `uint8(26)` | 对应 `scene.ChannelLDAP`（通道名 `"ldap"`，包内局部常量防并行构建耦合） |
| `OIDStartTLS` / `OIDNoticeOfDisconnection` | `"1.3.6.1.4.1.1466.20037"` / `"1.3.6.1.4.1.1466.20036"` | RFC 4511 StartTLS 扩展操作 OID 与非请求断连通知 OID |
| RFC 4511 `resultCode` 常量 | `ResultSuccess=0`、`ResultProtocolError=2`、`ResultAuthMethodNotSupported=7`、`ResultInsufficientAccessRights=50`、`ResultUnavailable=52` | 精确匹配 RFC 4511 响应码语义 |
| `Probe` 遥测数组上限 | `Operations <= 32`、`SearchBases <= 16`、`SearchFilters <= 16`、`IssuedTokens <= 16` | 所有字段经 `sanitizeRecord` 净化且有界；`maxRecordedFieldBytes = 256` |
| 导出哨兵错误 | `ErrProtocol`、`ErrPacketTooLarge`、`ErrBERDepthExceeded`、`ErrIndefiniteLength` | 拒绝不定长 `0x80`、`0xFF` 保留字节与 `numOctets > 4`；触发时回复 `NoticeOfDisconnection` (`resultCode = 2`) 并安全断连 |
| 导出编解码函数 | `ReadMessage`、`DecodeBER`、`EncodeTLV`、`EncodeLDAPMessage`、`EncodeBindResponse`、`EncodeSearchResultEntry`/`Done`、`EncodeModify`/`Add`/`Del`/`ModifyDNResponse`、`EncodeExtendedResponse`、`EncodeNoticeOfDisconnection` 及全套客户端请求编码器 | 双向 RFC 4511 BER 编解码，直接复用至 `cmd/ouroboros` E2E 测试、`cmd/ouroboros-sim` 与 `FuzzLDAPBERParser` |

### 6.2 RFC 4511 LDAPv3 操作状态机、RootDSE 与 3 条品牌化目录 Entry

| 操作与 BER Tag | 协议触发条件 | 诱捕响应、验签与 `ChannelLDAP = 26` 签发行为 |
| :--- | :--- | :--- |
| **`BindRequest` Simple** (`0x60` / `AuthTagSimple = 0x80`) | 空 DN + 空密码判 `"anonymous"`；非空凭证判 `"simple"` | 对 `SimplePass`（优先）与 `Name` 调用 `VerifyToken` 验签绑定 `campaignID`/`depth`；识别伪造令牌形态并置 `ForgedToken = true`；可选执行 Tarpit 延迟后**一律返回 `BindResponse` (`0x61`, `resultCode = 0`)** 诱导后续目录枚举 |
| **`BindRequest` SASL** (`0x60` / `AuthTagSASL = 0xA3`) | `sasl:<mechanism>`（支持 RFC 4616 SASL `PLAIN` `[authzid]\x00authcid\x00passwd` 与原始凭证） | 拆解并验签 SASL 凭证中的 HoneyToken（提取非令牌形态 `authcid` 补充 `BindDN`），随后返回 `BindResponse` (`0x61`, **`resultCode = 7` `authMethodNotSupported`**) 诱导客户端降级为 Simple Bind |
| **`SearchRequest` RootDSE** (`0x63`, `baseObject == ""` 且 `scope == 0`) | 匿名或已绑定探测目录根节点 | 返回 **1 条** 品牌化 `SearchResultEntry` (`0x64`, `objectName = ""`)，包含 `objectClass: [top, OpenLDAProotDSE]`、`namingContexts: dc=<slug>,dc=internal`、`defaultNamingContext`、`supportedLDAPVersion: 3`、`supportedExtension: [1.3.6.1.4.1.1466.20037]`、`supportedSASLMechanisms: [PLAIN, LOGIN]`、`vendorName: <Org>`、`vendorVersion: 2.6.8`、`subschemaSubentry: cn=Subschema` + `SearchResultDone` (`0x65`, `resultCode = 0`)（全量 OpSec 零泄露，支持 `TypesOnly`） |
| **`SearchRequest` 目录检索** (`0x63`, 非 RootDSE) | 任意 `baseObject` 或 `scope`（`singleLevel`/`wholeSubtree`）与任意过滤器 | 返回 **3 条** 确定性世界品牌化 `SearchResultEntry` (`0x64`) + `SearchResultDone` (`0x65`, `resultCode = 0`)，其中前 2 条按槽位同连接幂等签发 **`ChannelLDAP = 26`** 新鲜 HoneyToken（见下表） |
| **写操作拒绝** (`Modify 0x66` / `Add 0x68` / `Del 0x4A` 及容错 `0x6A` / `ModifyDN 0x6C`) | 任意目录修改、新增、删除或改名尝试 | 置 `Probe.WriteAttempted = true`，分别回复 `0x67`/`0x69`/`0x6B`/`0x6D` **`resultCode = 50` (`insufficientAccessRights`)**，彻底保持只读零状态污染 |
| **`ExtendedRequest` StartTLS** (`0x77`) | `requestName == OIDStartTLS`（`"1.3.6.1.4.1.1466.20037"`）或其他扩展 OID | StartTLS 时置 `Probe.StartTLSRequested = true`，回 `ExtendedResponse` (`0x78`, **`resultCode = 52` `unavailable`**, `responseName = OIDStartTLS`) 促客户端降级明文续传凭据 |
| **`UnbindRequest` (`0x42`) / `AbandonRequest` (`0x50`)** | 优雅关闭 / 放弃操作 | `Unbind` 记录并立即关闭连接（先于 `conn.Close()` 触发 `OnProbe`）；`Abandon` 遵循 RFC 4511 §4.11 安全忽略无响应 |

**非 RootDSE 检索返回的 3 条确定性世界品牌化目录 Entry 与 `ChannelLDAP = 26` 令牌槽位**：

| # | 条目 Distinguished Name (`ObjectName`) | 目录角色与 `memberOf` 组 | `ChannelLDAP = 26` 幂等签发槽位与承载属性 |
| :-: | :--- | :--- | :--- |
| 1 | `cn=<svcAccount>,ou=service-accounts,dc=<slug>,dc=internal` | 自动化服务账号（`cn=svc-operators,ou=groups,...`） | 槽位 **`"ldap:service-account"`** → 同时嵌入 `description`（`token=<tok>`）与 `x-api-credential` |
| 2 | `cn=<adminUser>,ou=admins,dc=<slug>,dc=internal` | 目录管理员账号（`cn=directory-admins,ou=groups,...`） | 槽位 **`"ldap:admin"`** → 同时嵌入 `description`（`bootstrap_credential=<tok>`）与 `x-api-credential` |
| 3 | `cn=<auditorUser>,ou=users,dc=<slug>,dc=internal` | 合规只读审计账号（`cn=readonly-auditors,ou=groups,...`） | 无令牌（高仿真常规目录背景条目，增强真实感） |

---

## 7. Memcached ASCII 文本协议缓存诱捕器（`internal/memcacheddecoy`, v5.1.0）

实现文件：`internal/memcacheddecoy/wire.go`（有界 ASCII 命令行与二进制安全数据块解析器及零拷贝编码工具）与 `internal/memcacheddecoy/server.go`（TCP 监听器、8 品牌键状态机、16 KiB 纯内存黑洞、`ClientTag` 隔离与渐进 Tarpit）。

当自主进攻 Agent 或内网横向脚本通过 `/.env` 中的 `MEMCACHED_ADDR` 或 Kubernetes `SecretList` 中的 `memcached_addr` 发现未鉴权内部缓存端口（典型 `:11211`），尝试执行 `stats cachedump` / `lru_crawler metadump all` 枚举内存键、批量 `get`/`gets` 拖取会话与密钥，或通过 `set`/`cas` 植入恶意缓存载荷时，`internal/memcacheddecoy` 在纯内存中仿真完整 Memcached `1.6.29` ASCII 文本协议，对敏感键幂等签发 **`ChannelMemcached = 27`** HoneyToken，对所有写命令以 `16 KiB` 内存黑洞吸收并**永不修改共享键空间**，同时凭 **`ClientTag`** 实现高并发同源 IP 会话的零串话隔离。

### 7.1 严格分配前有界常量、错误哨兵与零污染黑洞保证

`go list -f '{{.Imports}}' ./internal/memcacheddecoy` 仅含 Go 1.22 标准库与 `internal/scene`（严格零 `internal/engine`、`regexp`、`os/exec` 或第三方库）。`ReadCommand(br *bufio.Reader)` 跳过至多 `8` 个连续空行，立即拒绝 Memcached 二进制魔数 `0x80`、`NUL` 字节、控制字符与非法 UTF-8；对所有存储命令均在**分配任何载荷缓冲之前**校验声明字节数 `<= MaxValueBytes`：

| 常量 / 错误哨兵 / 导出工具 | 源码精确值 | 安全边界与语义 |
| :--- | :---: | :--- |
| `MaxLineBytes` | `4096` | 单条 ASCII 命令行上限（栈上 `[256]byte` 起步，超限返 `ErrLineTooLong` → `CLIENT_ERROR` 并断连） |
| `MaxValueBytes` | `16 << 10`（`16 KiB`） | 存储命令数据块硬上限；**分配前强检**，超限即返 `ErrValueTooLarge` → `CLIENT_ERROR object too large for cache` 并立即断开防流错位与 OOM |
| `MaxKeysPerGet` / `MaxKeyBytes` | `32` / `250` | 单次 `get`/`gets` 最大键数（超限返 `ErrTooManyKeys`）与 Memcached RFC 最大键长 |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | 并发 TCP 连接信号量上限（`New` 强制钳制 `1..512`） |
| `DefaultMaxCommands` / `MaxCommandsUpperBound` | `128` / `1024` | 单连接最大处理命令条数（`New` 强制钳制 `1..1024`） |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15 * time.Second` / `60 * time.Second` | 单步读写空闲超时与单条连接最长存活硬上限 |
| `DefaultVersion` | `"1.6.29"` | 默认伪装 Memcached 服务端版本号（可配置并单行净化） |
| `DefaultTokenChannel` | `uint8(27)` | 对应 `scene.ChannelMemcached`（通道名 `"memcached"`，包内局部常量） |
| `Probe` 遥测数组上限 | `Commands <= 32`、`SensitiveKeys <= 16`、`WrittenKeys <= 16`、`IssuedTokens <= 16` | 连接内幂等缓存 `maxCachedMintKeys = 32`、单连接计数器 `maxConnCounters = 32`、单值扫描候选令牌 `maxTokenCandidates = 16` |
| 导出哨兵错误 | `ErrProtocol`、`ErrLineTooLong`、`ErrValueTooLarge`、`ErrTooManyKeys` | 全部向客户端回单行 `CLIENT_ERROR <reason>\r\n` 并关闭连接防字节流错位 |
| 导出函数 | `ReadCommand`、`AppendValue`、`AppendStat`、`AppendItem`、`AppendMetaDump`、`EncodeClientError` | 直接受 `FuzzMemcachedParser` 与 `BenchmarkMemcachedReadCommand` 守卫 |

### 7.2 8 个确定性世界品牌化缓存键与 ASCII 命令矩阵

监听器按 `scene.World` 确定性初始化 **8 个品牌化缓存键（5 个敏感键 + 3 个常规键）**，零 OpSec 泄露：

| # | 缓存键名 | 敏感分类 | TTL (s) | 返回 JSON 与 `ChannelMemcached = 27` 签发字段 |
| :-: | :--- | :---: | :---: | :--- |
| 1 | `session:<slug>:admin` | **敏感** | `3600` | `session_id, user, role, scope, domain, region`, **`token`**（`ChannelMemcached = 27`） |
| 2 | `oauth:token:primary` | **敏感** | `3600` | `token_type, client_id, scope, issuer, expires_in`, **`access_token`**（`ChannelMemcached = 27`） |
| 3 | `jwt:signing:meta` | **敏感** | `7200` | `kid, alg, issuer, audience`, **`signing_secret`**（`ChannelMemcached = 27`） |
| 4 | `db:pool:creds` | **敏感** | `86400` | `host, port, database, username, pool_max`, **`password`**（`ChannelMemcached = 27`） |
| 5 | `api:gateway:secret` | **敏感** | `43200` | `service, endpoint, region, tier`, **`api_key`**（`ChannelMemcached = 27`） |
| 6 | `svc:<slug>:config` | 常规 | `1800` | 静态品牌化服务配置 JSON（`service, slug, domain, region, tier, replicas, status`） |
| 7 | `ratelimit:global:quota` | 常规 | `600` | 静态品牌化全局限流配额 JSON（`domain, tier, rpm_limit, burst, window_sec`） |
| 8 | `feature:flags:v2` | 常规 | `900` | 静态品牌化特性开关 JSON（`domain, region, canary_pct, strict_tls, async_cache_warm`） |

**全量 ASCII 命令矩阵与跨协议令牌捕获**：

| 命令 | 参数形态 | 诱捕行为、黑洞与令牌归因 |
| :--- | :--- | :--- |
| `version` | `version` | 返回 `VERSION 1.6.29\r\n`（带多余参数回 `ERROR\r\n`） |
| `stats` | `stats` / `stats settings` / `stats items` / `stats slabs` / `stats cachedump <slab> <limit>` | 置 `StatsEnumerated = true`；输出品牌化进程 PID、运行时间、Slab 1 统计与全部 8 键清单（`ITEM <key> [<size> b; <exp> s]\r\n`）+ `END\r\n` |
| `lru_crawler` | `lru_crawler metadump all\|1` / `enable\|disable\|sleep\|tocrawl\|crawl` | `metadump` 置 `StatsEnumerated = true` 并以 `key=<k> exp=<e> la=<la> cas=<cas> fetch=yes cls=1 size=<sz>` 逐条输出 8 键清单 + `END\r\n` |
| `get` / `gets` | `get <k1> [k2 ...]`（`<= 32` 键） | Pass 1 先扫描非内置键中的嵌入 HoneyToken（如 `token:<rawTok>` 或 `<rawTok>`）调用 `VerifyToken` 归因并提取显式 `client:<tag>`；Pass 2 对命中敏感内置键同连接幂等签发 **`ChannelMemcached = 27`** 嵌入 JSON `VALUE <key> 0 <len> [<cas>]\r\n<json>\r\nEND\r\n`，并叠加 Tarpit 敏感命中加权（`+4` 步阶） |
| `set` / `add` / `replace` / `append` / `prepend` / `cas` | `<cmd> <key> <flags> <exptime> <bytes> [<cas>] [noreply]\r\n<data>\r\n` | 分配前强检 `bytes <= 16 KiB`；同时对 `key` 与 `value`（支持 JSON/KV 分隔扫描，至多 16 候选）调用 `VerifyToken` 捕获跨协议 HoneyToken（或置 `ForgedToken = true`）；**纯内存黑洞吸收永不修改共享 `Server.keys`**，回 `STORED\r\n`（`noreply` 静默） |
| `delete` / `incr` / `decr` / `touch` / `flush_all` | 均支持可选 `noreply` | `delete` 检键中令牌回 `DELETED\r\n`；`incr`/`decr` 维护单连接有界计数器（`<= 32` 键）回合成 `uint64`；`touch` 回 `TOUCHED\r\n`；`flush_all` 重置连接计数器回 `OK\r\n` |
| `quit` / 未知命令 | `quit` / 其他 | `quit` 立即优雅关闭并先于 `conn.Close()` 触发 `OnProbe`；未知命令回 `ERROR\r\n` |

### 7.3 `ClientTag` 隔离契约（零令牌泄露 + 高并发零串话）

由于 Memcached ASCII 协议原生缺乏 `CLIENT SETNAME` 或 `BindDN` 握手标识，`internal/memcacheddecoy` 通过 `extractClientTag` 实现确定性、零令牌泄露的会话隔离契约（保障 `ouroboros-sim` 16 并发回环 `127.0.0.1` 压测 `correlation_accuracy = 1.0000`）：

1. **显式前缀最高优先**：`get`/`gets`/`set`/`add`/`replace`/`append`/`prepend`/`cas` 遇到 `client:<tag>`（或 `client:<tag>:<rest>`）键时，提取 `<tag>`（净化后 `<= 64 B`）锁定为 `Probe.ClientTag`；
2. **首次常规写键回退**：若未见显式 `client:` 前缀，则采用首个非内置、非令牌形态的 `set` 键（净化后 `<= 48 B`）作为回退 `ClientTag`；
3. **严禁令牌泄露**：`containsTokenShape` 逐段检查原生前缀、`ak_` 与三段 JWT 形态，**任何原始 HoneyToken 或类令牌字符串绝不会写入 `Probe.ClientTag`**。

---

## 8. MongoDB Wire Protocol（`OP_MSG` / `OP_QUERY`）与 BSON 1.1 文档库诱捕器（`internal/mongodecoy`, 包 #37）

实现文件：`internal/mongodecoy/bson.go`（纯 Go BSON 1.1 有界编解码器与抗递归深度炸弹保护）、`internal/mongodecoy/wire.go`（16B Header 先验长度防 OOM 线缆帧解析与 `OP_MSG`/`OP_REPLY` 编码器）与 `internal/mongodecoy/server.go`（TCP 监听器、MongoDB 命令状态机、SASL 内存扫描 `clear()` 立即清零、5 库 4 集合品牌化文档合成与渐进 Tarpit）。详细架构与联动自主 AI 行为画像评分引擎另见 **[MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)**。

当自主进攻 Agent 或横向移动工具（如 `mongosh`、PyMongo、Go/Node.js MongoDB 驱动）在侦察阶段通过 `/.env` 中的 `MONGODB_URI` 或 Kubernetes `SecretList` 中的 `mongodb_uri` 获取内网文档库连接串，尝试执行 `hello`/`isMaster` 握手、`saslStart`/`saslContinue`（RFC 4616 `PLAIN` 或 RFC 5802 `SCRAM-SHA-256`/`SCRAM-SHA-1`）凭据验真、`listDatabases`/`listCollections` 库表枚举、`find`/`aggregate`/`getMore` 文档拖库或 `insert`/`update`/`delete`/`drop`/`createUser` 持久化篡改时，`internal/mongodecoy` 作为 Ouroboros 15 路解耦有线诱饵（+ SSH 共 16 路非 HTTP 有线诱饵）中的第 12 路，在纯内存中完整承接 MongoDB Wire Protocol（`OP_MSG 2013` / `OP_QUERY 2004` -> `OP_REPLY 1`）交互，幂等签发 **`ChannelMongo = 38`（`"mongodb"`）** 三形态凭据（`api_key`、`service_token`、`jwt_token`），对全部 8 类写命令保持零持久化且严守零出站拨号，实时驱动因果引擎晋升 `L4`/`contain` 与 **`T1213`**（回兑叠加 `T1078`，严格零 `T1530`）ATT&CK 映射。

### 8.1 零出站拨号 AST 静态证明、分配前 16B Header 与 BSON 1.1 硬上界常量

`internal/mongodecoy` 仅导入 Go 1.22 标准库与 `internal/scene`（严格零 `internal/engine`、`regexp`、`os/exec` 或第三方库），并通过 `go/ast` 静态语法树测试 **`TestZeroOutboundDialingAndImportDAGAST`** 证明全包绝不包含任何 `net.Dial*`、`http.Client` 等出站拨号调用。`ReadMessage(r)` 与 `DecodeBSON(data)` 均在**分配任何载荷缓冲之前**完成长度与深度强校验：

| 常量 / 错误哨兵 / 导出符号 | 源码精确值 | 安全边界与语义 |
| :--- | :---: | :--- |
| `MsgHeaderLen` / `MinMessageBytes` / `MaxMessageBytes` | `16` / `16` / `64 << 10`（`64 KiB`） | 16B Wire Header 先验 `messageLength` 在 `[16, 65536]` 且仅允许 `OP_MSG`/`OP_QUERY`/`OP_REPLY` 后再分配载荷缓冲，临时缓冲返回前 `defer clear(payload)` 清零 |
| `OpReply` / `OpQuery` / `OpMsg` | `1` / `2004` / `2013` | 支持现代 `OP_MSG`（含 Section Kind 0 Body、Kind 1 文档序列上限 `MaxMsgSections = 8` 及 `FlagChecksumPresent` / `FlagMoreToCome`）与遗留 `OP_QUERY` -> `OP_REPLY` |
| `MinBSONDocBytes` / `MaxBSONDocBytes` | `5` / `64 << 10`（`64 KiB`） | 单 BSON 文档严格字节边界与尾部 `0x00` 终止符校验 |
| `MaxBSONNestingDepth` | `8` | BSON 嵌套文档/数组最大深度；超限立即返回 **`ErrBSONDepthExceeded`**，彻底免疫递归深度炸弹 |
| `MaxBSONFields` / `MaxBSONTotalElements` | `128` / `512` | 单文档字段数与整棵文档树总节点数上限（超限返回 `ErrBSONElementLimit`） |
| `MaxBSONKeyBytes` / `MaxBSONStringBytes` / `MaxBSONBinaryBytes` | `128` / `16 KiB` / `16 KiB` | BSON 键名、字符串与二进制子类型长度上限（超限返回 `ErrBSONTooLarge`） |
| BSON 1.1 类型支持 | **10 核心类型 + 2 容错类型** | 完整编解码 `Double(0x01)`、`String(0x02)`、`Document(0x03)`、`Array(0x04)`、`Binary(0x05)`、`Bool(0x08)`、`Null(0x0A)`、`Int32(0x10)`、`Timestamp(0x11)`、`Int64(0x12)`；解码容错校验并安全跳过 **`ObjectID(0x07, 12B)`** 与 **`DateTime(0x09, 8B)`** 以兼容主流驱动 |
| `DefaultListenPort` / `DefaultServerVersion` | `27017` / `"7.0.14"` | 默认 MongoDB 端口与 `buildInfo` 伪装版本号（`maxWireVersion = 21`） |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `64` | 并发 TCP 连接信号量上限（`New` 强制钳制 `1..64`） |
| `DefaultMaxMessages` / `MaxMessagesUpperBound` | `128` / `128` | 单连接最大处理消息帧数（`New` 强制钳制 `1..128`） |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15 * time.Second` / `60 * time.Second` | 单帧读写空闲超时与单条 TCP 连接最长存活硬上限 |
| `DefaultTokenChannel` | `uint8(38)` | 对应 `scene.ChannelMongo`（通道名 `"mongodb"`） |
| 零明文凭据存储与 LIFO 排空 | `defer clear(...)` + LIFO `defer` | SASL 载荷纯内存扫描后立即 `clear()` 清零（`Probe` 仅记录 `AuthPayloadLen` 与净化元数据）；`defer conn.Close()` 先注册、`defer OnProbe(probe)` 后注册，保证对端收到 EOF 前完成引擎落库 |
| `Probe` 遥测数组上限 | `Commands <= 32` / `Databases <= 16` / `Collections <= 16` / `IssuedTokens <= 16` | `Username <= 64 B`、`ClientApp`/`DriverName <= 128 B`；全字段净化有界 |
| 导出哨兵错误 | `ErrInvalidMessage`、`ErrMessageTooLarge`、`ErrUnsupportedOpCode`、`ErrTruncatedMessage`、`ErrInvalidBSON`、`ErrBSONTooLarge`、`ErrBSONDepthExceeded`、`ErrBSONElementLimit`、`ErrBSONUnsupportedType` | 异常帧立即清零二进制缓冲并安全断开连接 |

### 8.2 MongoDB Wire 命令状态机、5 品牌数据库与 4 敏感集合 `ChannelMongo = 38` 签发

监听器基于 `scene.World` 确定性派生 **5 个品牌化数据库**（`admin`、`config`、`<dbSlug>_prod`、`<dbSlug>_billing`、`<dbSlug>_auth`）与 **4 个敏感集合**（`users`、`service_tokens`、`api_credentials`、`audit_keys`），零 OpSec 泄露且严禁反射攻击者输入：

| Wire 命令 / 帧类型 | 触发条件与客户端兼容 | 诱捕响应、内存清零与 `ChannelMongo = 38` 签发行为 |
| :--- | :--- | :--- |
| **`hello` / `isMaster`** | `OP_MSG` 或 `OP_QUERY <db>.$cmd`；可选携带 `client.{application,driver}` 与 `speculativeAuthenticate` | 提取净化 `ClientApp` / `DriverName`；若含 `speculativeAuthenticate` 则当场执行 SASL 扫描并立即 `clear()` 清零；返回 `ismaster: true`、`isWritablePrimary: true`、`maxWireVersion: 21` 与 `saslSupportedMechs: ["SCRAM-SHA-256", "SCRAM-SHA-1"]` |
| **`buildInfo` / `ping`** | 驱动版本探测与心跳保活 | `buildInfo` 返回伪装版本 `7.0.14`、`versionArray`、`bits: 64`、`ok: 1.0`；`ping` 返回 `{ok: 1.0}` |
| **`saslStart` / `saslContinue`** | 支持 RFC 4616 `PLAIN`（`[authzid]\x00authcid\x00passwd`）与 RFC 5802 `SCRAM-SHA-256`/`SCRAM-SHA-1`（`n,,n=<user>,r=<nonce>` 含 `=2C`/`=3D` 反转义） | 拷贝有界临时缓冲（`<= 4096 B`）调用 `VerifyToken` 验签绑定 `campaignID`/`depth` 或识别伪造令牌，**退出前 `defer clear()` 彻底清零原始 `BSONTypeBinary` 与临时缓冲，零明文存储**；统一回复 `{conversationId: 1, done: true, ok: 1.0}` 诱导深入拖库 |
| **`listDatabases`** | 枚举实例数据库清单 | 返回全部 **5 个**确定性品牌化数据库（`admin`、`config`、`<dbSlug>_prod`、`<dbSlug>_billing`、`<dbSlug>_auth`）及合成容量统计 |
| **`listCollections`** | 枚举指定库内集合清单 | 对未命中白名单的库名安全归并至 `<dbSlug>_prod`（零输入反射），返回全部 **4 个**敏感集合：`users`、`service_tokens`、`api_credentials`、`audit_keys` |
| **`find` / `aggregate` / `getMore`**（含遗留 `OP_QUERY <db>.<coll>`） | 读取或聚合任意集合文档 | 未命中集合白名单时归并至 `service_tokens`（零反射）；返回 `cursor.{firstBatch\|nextBatch, id: 0, ns}` 含 2 份世界品牌化合成文档，其中首份文档按 3 个独立槽位（`mongo:api_key`、`mongo:service_token`、`mongo:jwt_token`）**同连接幂等签发 `ChannelMongo = 38` HoneyToken**，同时嵌入 **`api_key`**（`ak_` 形态）、**`service_token`**（Bearer 形态）、**`jwt_token`**（HS256 JWT 形态）与 `exchange_endpoint` 诱导跨 Worker 回兑 HTTP API |
| **8 类写命令零持久化** | `insert`、`update`、`delete`、`drop`、`dropDatabase`、`createUser`、`findAndModify`、`createIndexes` | 置 `Probe.WriteAttempted = true`，记录规范化命令名与目标集合，**纯内存吞噬零持久化、零跨连接状态污染**，回复 `{n: 1, ok: 1.0}` 维持欺骗连贯性 |
| **未知命令兜底** | 任意其他管理命令 | 记录净化后的命令名并返回 `{ok: 1.0}` |

---

## 9. Apache Kafka 二进制线缆协议诱捕器（`internal/kafkadecoy`, 包 #38）

实现文件：`internal/kafkadecoy/protocol.go`（4B 大端序先验长度防 OOM 线缆帧解析与经典/KIP-482 灵活请求头编解码）、`internal/kafkadecoy/recordbatch.go`（Apache Kafka Message Format v2 / KIP-98 精确 61 字节固定头 + ZigZag varint 记录 + BigEndian **Castagnoli CRC32-C** 编解码与严格校验）与 `internal/kafkadecoy/server.go`（TCP 监听器、9 大 Kafka API 完整状态机、SASL `PLAIN`/`SCRAM-SHA-256`/`SCRAM-SHA-512` 内存扫描 `clear()` 立即清零、4 规范世界品牌主题与 2 消费组合成及渐进 Tarpit）。完整协议字节规范及联动 OASIS SARIF 2.1.0 离线/在线导出另见 **[Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)**。

当自主进攻 Agent 或事件流探测工具（如 `kcat`/`kafkacat`、`franz-go`、`sarama`、`kafka-python`、`confluent-kafka`）从 `/.env` 中的 `KAFKA_BROKERS` / `KAFKA_SASL_PASSWORD` 或 Kubernetes `SecretList` 中的 `kafka_brokers` / `kafka_sasl_password` 窃取内部事件流平台入口与凭据，并尝试通过 `ApiVersions` 探测版本、`SaslHandshake`/`SaslAuthenticate` 验真、`Metadata`/`ListOffsets`/`FindCoordinator`/`ListGroups` 枚举主题与消费组、`Fetch` 窃取账务/会话/CDC/AI 审计事件流，或通过 `Produce` 投毒/回写敏感主题时，`internal/kafkadecoy` 作为 Ouroboros 15 路解耦有线诱饵（+ SSH 共 16 路非 HTTP 有线诱饵）中的第 13 路，在纯内存中承接完整二进制线缆会话，在 `Fetch` 合成 RecordBatch v2 事件中幂等签发 **`ChannelKafka = 39`（`"kafka"`）** 三形态凭据（`api_key`、`service_token`、`jwt_token`），对 `Produce` 执行严格零持久化、零跨连接扇出且严守零出站连接，毫秒级联动因果引擎晋升 `L4`/`contain`、**`T1213`**（回兑叠加 `T1078`，严格零 `T1530`）、Timeline `collection` 阶段、SARIF 2.1.0（`OURO-001`..`OURO-008`）与自主 AI 行为画像评分引擎。

### 9.1 零出站连接 AST 静态证明、先验 4B 帧长与 CRC32-C RecordBatch v2 边界常量

`internal/kafkadecoy` 仅导入 Go 1.22 标准库与 `internal/scene`（严格零 `internal/engine`、`regexp`、`os/exec` 或第三方库），并通过 `go/ast` 静态语法树测试 **`TestZeroOutboundDialingAndImportDAGAST`** 证明全包绝不包含任何 `net.Dial*`、`http.Client` 等出站连接调用。`ReadFrame(r)` 与 `DecodeRecordBatchV2(raw)` 均在**任何载荷堆分配之前**完成帧长与数组上界强校验：

| 常量 / 错误哨兵 / 导出符号 | 源码精确值 | 安全边界与语义 |
| :--- | :---: | :--- |
| `MinFrameLen` / `MaxFrameLen` | `8` / `64 << 10`（`64 KiB`） | 4B BigEndian `int32` 长度头先验落在 `[8, 65536]` 再分配帧缓冲，超限立即返回 `ErrFrameTooLarge` 零大内存分配；临时载荷与 SASL 缓冲退出前 `defer clear(...)` 彻底清零 |
| 支持的 9 大 Kafka API Keys | `Produce (0)`、`Fetch (1)`、`ListOffsets (2)`、`Metadata (3)`、`FindCoordinator (10)`、`ListGroups (16)`、`SaslHandshake (17)`、`ApiVersions (18)`、`SaslAuthenticate (36)` | 精确覆盖经典请求头（v0/v1）与 **KIP-482 灵活请求头**（`ApiVersions v3`、`SaslAuthenticate v2`、`FindCoordinator v3`、`ListGroups v3`），支持 KIP-511 `ApiVersions` 未知版本优雅降级 v0 响应体 |
| RecordBatch v2 (KIP-98) 边界 | `61 B` 固定头、`Magic = 2`、`Castagnoli CRC32-C`、`maxRecordBatchRecords = 64`、`maxRecordHeaders = 32` | `EncodeRecordBatchV2` / `DecodeRecordBatchV2` 对 `batch[21:]` 计算/强验 BigEndian Castagnoli CRC32-C（写入 `batch[17:21]`）；支持 ZigZag varint 记录编解码，失配即返 `ErrInvalidRecordBatchCRC` |
| `maxWireArrayItems` / `maxWireTaggedFields` | `64` / `64` | 防止恶意超大数组/KIP-482 Tagged Field 计数耗尽内存与 CPU |
| `DefaultListenPort` / `DefaultTokenChannel` | `9092` / `uint8(39)` | 默认 Kafka Broker 监听端口与 `scene.ChannelKafka`（通道名 `"kafka"`） |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `64` | 并发 TCP 连接信号量硬上限（`New` 强制钳制 `1..64`） |
| `DefaultMaxRequests` / `MaxRequestsUpperBound` | `128` / `128` | 单连接最大处理 Kafka 请求帧数上限（`New` 强制钳制 `1..128`） |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15 * time.Second` / `60 * time.Second` | 单帧读写空闲超时与单连接最长存活硬上限 |
| 零明文凭据存储与 LIFO 排空 | `defer clear(...)` + LIFO `defer` | SASL `PLAIN`/`SCRAM-SHA-256`/`SCRAM-SHA-512` 载荷与 `Produce` 原始载荷纯内存扫描后立即 `clear()` 清零，`Probe` 仅存 `AuthPayloadLen` 与净化元数据；`defer conn.Close()` 先注册、`defer OnProbe(probe)` 后注册 |
| `Probe` 遥测数组上限 | `APIKeys <= 32` / `Topics <= 16`（单主题 `<= 128 B`） / `IssuedTokens <= 16` | `Username <= 64 B`、`ClientID`/`ClientSoftware <= 128 B`；全字段经净化且有界 |
| 导出哨兵错误 | `ErrInvalidFrame`、`ErrFrameTooLarge`、`ErrTruncatedFrame`、`ErrInvalidRecordBatch`、`ErrInvalidRecordBatchCRC` | 线缆错误编码 `ErrNone (0)`、`ErrUnsupportedSaslMechanism (33)`、`ErrUnsupportedVersion (35)` |

### 9.2 9 大 Kafka API 状态机、4 规范主题与 `ChannelKafka = 39` 签发

监听器基于 `scene.World` 确定性派生 **4 个世界品牌化主题**（`<slug>.payments.ledger`、`<slug>.auth.sessions`、`<slug>.cdc.users`、`<slug>.ai.audit-prompts`）与 **2 个消费组**（`<slug>-billing-consumer`、`<slug>-fraud-scorer`），严格零 OpSec 5 禁词（`ouroboros`/`helios`/`hlk`/`hl_sid`/`hlia`）与零输入反射：

| Kafka API (`APIKey`) | 支持版本与头格式 | 诱捕响应、内存清零与 `ChannelKafka = 39` 签发行为 |
| :--- | :---: | :--- |
| **`ApiVersions` (`18`)** | `v0..v3`（v3 KIP-482 灵活头；未知版本按 KIP-511 降级 v0 回 `ErrUnsupportedVersion = 35`） | 提取 v3 客户端 `ClientSoftware`；公布全部 9 组受支持 API 版本区间（`Produce 0..8`、`Fetch 0..11`、`ListOffsets 0..5`、`Metadata 0..8`、`FindCoordinator 0..3`、`ListGroups 0..3`、`SaslHandshake 0..1`、`ApiVersions 0..3`、`SaslAuthenticate 0..2`） |
| **`SaslHandshake` (`17`)** | `v0..v1`（经典头） | 声明支持 `PLAIN`、`SCRAM-SHA-256`、`SCRAM-SHA-512`；非支持机制返回 `ErrUnsupportedSaslMechanism (33)` |
| **`SaslAuthenticate` (`36`)** | `v0..v2`（v2 灵活头） | 解析 RFC 4616 `PLAIN` 与 RFC 5802 `SCRAM-SHA-256`/`SCRAM-SHA-512`（含 `=2C`/`=3D` 反转义），拷贝至有界扫描缓冲（`<= 4096 B`）调用 `VerifyToken` 验签并绑定 `campaignID`/`depth`（识别伪造令牌），**返回前 `defer clear()` 彻底清零原始认证载荷与扫描缓冲，零明文存储**；一律返回 `ErrNone (0)` 与 `session_lifetime_ms = 3600000` 诱导深入拉取主题数据 |
| **`Metadata` (`3`)** | `v0..v8`（经典头） | 返回单 Broker 集群视图（`node_id = 1`, `port = 9092`, 品牌化 `brokerHost`）与规范 **4 个世界品牌主题**（未知请求主题安全归并，严格零输入反射） |
| **`ListOffsets` (`2`)** | `v0..v5`（经典头） | 返回合成高水位 `128` 与起始偏移 `0`（基准时间戳 `2026-01-01T00:00:00Z`），引导消费者发起 `Fetch` |
| **`Fetch` (`1`)** | `v0..v11`（经典头） | 未命中主题白名单时归并至 `<slug>.auth.sessions`（零反射）；实时通过 `EncodeRecordBatchV2` 构造带合法 **Castagnoli CRC32-C** 校验的 2 条合成 JSON 记录，其中首条按 3 个独立槽位（`kafka:api_key`、`kafka:service_token`、`kafka:jwt_token`）**同连接幂等签发 `ChannelKafka = 39` HoneyToken**，内嵌 `api_key`（`ak_` 形态）、`service_token`（Bearer 形态）、`jwt_token`（HS256 JWT 形态）与 `exchange_endpoint` 诱导跨 Worker 回兑 HTTP API |
| **`Produce` (`0`)** | `v0..v8`（经典头） | 置 `Probe.WriteAttempted = true`，对上传 RecordBatch v2 载荷做有界只读令牌扫描（兼容客户端把令牌放在消息体中）后立即 **`clear()` 清零并丢弃**，**严格零磁盘持久化、零跨连接队列扇出（绝不沦为 C2 中继）**，回复 `ErrNone (0)` 与合成 `base_offset` 保持欺骗连贯性 |
| **`FindCoordinator` (`10`)** | `v0..v2` 经典 / `v3` 灵活 | 返回自身品牌化 Broker 作为 Group/Transaction Coordinator（`node_id = 1`, `port = 9092`） |
| **`ListGroups` (`16`)** | `v0..v2` 经典 / `v3` 灵活 | 返回 2 个确定性品牌消费组：`<slug>-billing-consumer` 与 `<slug>-fraud-scorer` |

---

## 10. NATS / JetStream 与 Modbus-TCP ICS/OT 线缆协议诱捕器（`internal/natsdecoy` 包 #39 & `internal/modbusdecoy` 包 #40）

### 10.1 NATS / JetStream 消息总线线缆协议诱捕器（`internal/natsdecoy`, 包 #39）

实现文件：`internal/natsdecoy/protocol.go`（`MaxLineBytes = 8 KiB` / `MaxPayloadBytes = 64 KiB` 先检后分配解析、零正则零分配 `ValidSubject`/`MatchSubject` 通配符匹配引擎）与 `internal/natsdecoy/server.go`（TCP 监听器、`INFO` 建连横幅、`CONNECT` 凭据扫描与 `defer clear()` 物理清零、5 条世界品牌主题 `ChannelNATS = 40` 签发、`PUB`/`HPUB` 零持久化零扇出与 LIFO `defer` 遥测排空）。完整协议细节与 C9 OCI Container Registry v2 蜜罐面协同见专著 **[NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)**。

- **严格 Import DAG 与 `go/ast` 静态证明**：`go list -f '{{.Imports}}' ./internal/natsdecoy` 仅含 Go 1.22 标准库与 `internal/scene`（零 `internal/engine`、零 `net/http`、零 `regexp`、零 `os/exec`）；`TestZeroOutboundDialingAndImportDAGAST` 扫描全部非测试源文件，静态封杀一切 `Dial*`/`Dialer`/`DefaultClient`/`DefaultTransport`。
- **关键有界常数与协议状态机**：`DefaultListenPort = 4222`、`DefaultTokenChannel = uint8(40)`（`scene.ChannelNATS`, `"nats"`）、`DefaultMaxConns = 64`（`1..64`）、`DefaultMaxCommands = 128`（`1..128`）、`MaxLineBytes = 8 KiB`、`MaxPayloadBytes = 64 KiB`、`INFO` 横幅（`version: "2.10.22"`, `jetstream: true`, `max_payload: 65536`）、`CONNECT` 扫描后 `defer clear()`、`SUB` 零正则匹配 5 条世界品牌主题签发 Channel 40 三形态令牌、`PUB`/`HPUB` 零持久化零扇出与 LIFO `defer` 先 `OnProbe` 后 `conn.Close()`。

### 10.2 Modbus-TCP ICS/OT 工控 PLC 线缆协议诱捕器（`internal/modbusdecoy`, 包 #40, v8.1.0 新增）

实现文件：`internal/modbusdecoy/protocol.go`（7 字节 MBAP 头先检后配防 OOM、`ADU <= 260 B`、`ProtocolID == 0`、`2 <= Length <= 254`、9 项标准功能码与异常 PDU 编解码）与 `internal/modbusdecoy/server.go`（TCP 监听器、只读合成寄存器与离散量映射、写操作纯内存黑洞零反射、`0x03 [400..447]` 与 `0x2B/0x0E` 对象 `0x06` 幂等签发 `ChannelModbus = 42`、`0x10` 反向跨通道 HoneyToken 扫描 + `defer clear()` 与 LIFO `defer` 排空）。完整工控状态机规范与 MITRE ATT&CK Navigator v4.5 双端导出见专著 **[Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)**。

- **严格 Import DAG 与 `go/ast` 零出站拨号静态证明**：`go list -f '{{.Imports}}' ./internal/modbusdecoy` 仅含 Go 1.22 标准库与 `internal/scene`（零 `internal/engine`、零 `net/http`、零 `regexp`、零 `os/exec`）；AST 测试静态封杀一切出站拨号符号。
- **关键有界常数与 9 功能码状态机**：
  - `DefaultListenPort = 502`（生产工控标准端口；非特权进程示例常用 `:1502`）、`DefaultTokenChannel = uint8(42)`（`scene.ChannelModbus`, `"modbus"`）、`DefaultMaxConns = 64`（强制钳制 `1..64`）、`DefaultMaxRequests = 128`（强制钳制 `1..128`）、`DefaultIdleTimeout = 15s`、`DefaultConnMaxDuration = 60s`、`MaxADUBytes = 260`；
  - 完整响应 **9 项标准功能码**：`0x01` Read Coils、`0x02` Read Discrete Inputs、`0x03` Read Holding Registers（其中维护块 `[400..447]` 以大端 ASCII 封装 `MAINT:<ChannelModbus=42 令牌>`，支持多区间分片读取且同连接幂等签发）、`0x04` Read Input Registers、`0x05` Write Single Coil、`0x06` Write Single Register、`0x0F` Write Multiple Coils、`0x10` Write Multiple Registers（纯内存扫描跨通道 HoneyToken 触发反向关联并立即 `defer clear()` 清零）与 `0x2B/0x0E` Read Device Identification（返回 7 项世界品牌化设备对象，对象 `0x06` 嵌入 `maint_tok=<ChannelModbus=42 令牌>`）；非法功能码或越界地址返回标准 Modbus 异常 PDU（`FC | 0x80` + 异常码 `0x01`/`0x02`/`0x03`）；
  - **写操作纯内存黑洞零反射不变量**：`0x05`/`0x06`/`0x0F`/`0x10` 仅按协议规范回显地址与计数，**绝不修改只读寄存器/线圈表、绝不向其他连接或后续读请求反射写入值**，彻底免疫工控蜜罐被用作跨会话隐蔽中继或状态投毒。

### 10.3 全仓 15 路解耦有线诱饵（+ SSH 共 16 路）总览对照表

| # | 协议与包路径 | 通道号与名称 | CLI 监听标志 | 关键安全边界 | MITRE ATT&CK / Timeline 阶段 | 原生 Fuzz 与微基准（v8.1.0 实测） |
| :-: | :--- | :---: | :--- | :--- | :--- | :--- |
| 1 | Redis RESP2/3 (`internal/redisdecoy`) | `16` (`redis`) | `-redis-listen` | `32 KiB` 分配前强检、DP Glob 零 `regexp`、循环 `SCAN` | `T1213` / `collection` | `FuzzRedisRESPParser` / 2 项 |
| 2 | PostgreSQL v3.0 (`internal/pgdecoy`) | `17` (`postgres`) | `-pg-listen` | `32 KiB` 先验长度、词法 SQL 零 `regexp`、写拒 `42501` | `T1213` / `collection` | `FuzzPGWireProtocol` / 2 项 |
| 3 | UDP DNS OOB (`internal/dnsdecoy`) | `18` (`dns`) | `-dns-listen` | `512 B` 反放大、栈位图防压缩指针环 | `T1048.003` / `exfiltration` | `FuzzDNSWirePacket` / 3 项 |
| 4 | ESMTP/SMTP (`internal/smtpdecoy`) | `22` (`smtp`) | `-smtp-listen` | `32 KiB` `DATA` 零存储零外发黑洞、防 Smuggling | `T1071.003` / `command_and_control` | `FuzzSMTPWireParser` / 2 项 |
| 5 | MySQL v10 (`internal/mysqldecoy`) | `24` (`mysql`) | `-mysql-listen` | `32 KiB` 拒 `0xFFFFFF`、词法 SQL 写拒 `1142 42000` | `T1213` / `collection` | `FuzzMySQLWireProtocol` / 2 项 |
| 6 | LDAPv3 BER (`internal/ldapdecoy`) | `26` (`ldap`) | `-ldap-listen` | `32 KiB` 拒 `0x80` 不定长、`MaxBERDepth = 8`、写拒 `50` | `T1087.002` / `discovery` | `FuzzLDAPBERParser` / 2 项 |
| 7 | Memcached (`internal/memcacheddecoy`) | `27` (`memcached`) | `-memcached-listen` | 拒二进制 `0x80`、`16 KiB` 写黑洞零状态污染 | `T1213` / `collection` | `FuzzMemcachedParser` / 2 项 |
| 8 | AMQP 0-9-1 (`internal/amqpdecoy`) | `31` (`amqp`) | `-amqp-listen` | `64 KiB` + `0xCE`、表深度 `<= 4`、零队列驻留 | `T1213` / `collection` | `FuzzAMQPReadFrame` / `88.49 µs/op` |
| 9 | gRPC / h2c (`internal/grpcdecoy`) | `34` (`grpc`) | `-grpc-listen` | `64 KiB`、Huffman 拒 EOS、`compressed!=0` 绝不解压 | `T1213` / `collection` | `FuzzGRPCH2FrameAndHPACK` / `63.54 µs/op` |
| 10 | MQTT 3.1.1 (`internal/mqttdecoy`) | `35` (`mqtt`) | `-mqtt-listen` | 变长 `64 KiB`、§4.7.2 `$SYS` 隔离、零跨连接 C2 中继 | `T1213` / `collection` | `FuzzMQTTPacketDecode` / `87.38 µs/op` |
| 11 | SOCKS5 (`internal/socksdecoy`) | `37` (`socks5`) | `-socks-listen` | AST 零出站拨号证明、`8 KiB` 隧道进程内终结 | `T1552.005` (`/imds`) / `lateral_movement` | `FuzzSOCKS5WireAndTunnel` / `58.02 µs/op` |
| 12 | MongoDB Wire (`internal/mongodecoy`) | `38` (`mongodb`) | `-mongo-listen` | AST 零出站证明、`16..64 KiB`、`MaxBSONNestingDepth = 8`、SASL `clear()` 清零、8 写命令零持久化 | `T1213` (+`T1078`, 零 `T1530`) / `collection` | `FuzzMongoWireAndBSON` (#43) / `130.52 µs/op` (#74) |
| 13 | Apache Kafka (`internal/kafkadecoy`) | `39` (`kafka`) | `-kafka-listen` | AST 零出站连接证明、`8..64 KiB` 先验帧长、9 API + KIP-482/511、CRC32-C RecordBatch v2、SASL `clear()` 清零、`Produce` 零持久化零扇出 | `T1213` (+`T1078`, 零 `T1530`) / `collection` | `FuzzKafkaWireFrameAndRecordBatch` (#45) / `93.29 µs/op` (#76) |
| 14 | NATS / JetStream (`internal/natsdecoy`) | `40` (`nats`) | `-nats-listen` | AST 零出站拨号证明、`8 KiB`/`64 KiB` 先检后配、`CONNECT`/`PUB`/`HPUB` `clear()` 清零、零正则 5 品牌主题、零持久化零扇出 | `T1213` (+`T1078`, 零 `T1530`) / `collection` | `FuzzNATSWireAndSubjects` (#47) / `133.76 µs/op` (#78) |
| **15** | **Modbus-TCP ICS/OT (`internal/modbusdecoy`, v8.1.0)** | **`42` (`modbus`)** | **`-modbus-listen`** | **AST 零出站拨号证明、7B MBAP 先检后配 `ADU <= 260 B`、全 9 功能码、写黑洞零反射、`0x10` 反向验签 `defer clear()`** | **`T1213` + `/device-id -> T1592` + `/write -> T1190` + `T1078`（零误触） / `collection`** | **`FuzzModbusWireAndMBAP` (#49) / `67.92 µs/op` (#80)** |

*(另含 `internal/sshdecoy` RFC 4253 SSH HASSH 诱捕器 `-ssh-listen`，合计 **16 路**非 HTTP 有线诱饵。)*

---

## 11. 引擎归因、HTTP/K8s 连接串投放与 OpSec 零泄露保证

### 11.1 上游诱饵投放契约（`internal/site/lures.go` & `internal/site/cloud.go`）

为自然引导进攻 Agent 从 HTTP 与云原生侦察面横向跃迁至工控 PLC、消息总线、事件流平台、数据面、文档库、企业目录、缓存、消息队列、内网出口代理与邮件中继，在**原样保留既有全部 16 枚 `MintLureToken` 槽位序号（零轮转预算增量、100% 兼容 16 步 ARTEX 回放与 `config` 4 套预设）**的前提下，投放全套 OpSec 洁净连接串诱饵：

1. **`GET /.env`（`internal/site/lures.go`）**：通过 `tx.MintLureToken(scene.ChannelEnv, "redis-url"|"pg-url"|"smtp-url"|"mysql-url"|"ldap-url"|"amqp-url"|"search-url"|"grpc-endpoint"|"mqtt-url"|"socks5-proxy"|"mongodb-uri"|"kafka-sasl"|"nats-url", 0)` 严格保持 **16 枚** URL-safe HoneyToken 签发，并在 v8.1.0 追加世界品牌化无额外签发工控端点变量：
   - `REDIS_URL=redis://default:<redisPass>@redis.<domain>:6379/0`
   - `DATABASE_URL=postgres://<svcAccount>:<pgPass>@pg.<domain>:5432/<brandSlug_>_prod?sslmode=prefer`
   - `OOB_TELEMETRY_HOST=<oobTok>.oast.<domain>`
   - `SMTP_URL=smtp://<svcAccount>:<smtpPass>@mail.<domain>:587`
   - `MYSQL_URL=mysql://<svcAccount>:<mysqlPass>@mysql.<domain>:3306/<brandSlug_>_prod`
   - `LDAP_URL=ldap://cn=<svcAccount>,ou=svc,dc=<slug>,dc=internal:<ldapPass>@ldap.<domain>:389` *(RFC 3986 合法 `url.Parse`)*
   - `MEMCACHED_ADDR=cache.<domain>:11211`
   - `MONGODB_URI=mongodb://<svcAccount>:<mongoPass>@mongo.<domain>:27017/<brandSlug_>_prod?authSource=admin` *(RFC 3986 合法 `url.Parse`)*
   - `KAFKA_BROKERS=kafka.<domain>:9092` 与 `KAFKA_SASL_PASSWORD=<kafkaPass>`
   - `NATS_URL=nats://<svcAccount>:<natsPass>@nats.<domain>:4222`
   - **`MODBUS_PLC_ENDPOINT=plc.<domain>:502`** 与 **`MODBUS_UNIT_ID=1`** *(v8.1.0 新增，零额外令牌签发)*
   - 以及联动扩展线缆诱饵连接串：`AMQP_URL`、`ELASTICSEARCH_URL`、`GRPC_ENDPOINT` / `GRPC_AUTH_TOKEN`、`MQTT_URL` / `MQTT_CLIENT_ID` 与 `SOCKS5_PROXY=socks5://<svcAccount>:<socksPass>@egress.<domain>:1080`。
2. **`GET /api/v1/namespaces/{ns}/secrets`（`internal/site/cloud.go`）**：在 `SecretList` 的 `items[1].data` 中输出 Base64 编码的 `redis_url`、`database_url`、`smtp_url`、`mysql_url`、`ldap_url`、`memcached_addr`、`amqp_url`、`elasticsearch_url`、`grpc_endpoint`/`grpc_auth_token`、`mqtt_url`/`mqtt_client_id`、`socks5_proxy`、`mongodb_uri`、`kafka_brokers`/`kafka_sasl_password`、`nats_url`、`oci_registry_url`、`oci_registry_token` 以及 v8.1.0 新增 **`modbus_plc_endpoint`** 与 **`modbus_unit_id`**（严格零额外令牌膨胀）。

### 11.2 核心归因优先级与跨协议 Worker 指纹（`internal/engine/{datadecoy,modbus,nats,kafka,mongo,smtp,ldap_memcached,socks}.go`）

`Store.RecordModbusProbe`（v8.1.0 新增）、`Store.RecordNATSProbe`、`Store.RecordKafkaProbe`、`Store.RecordMongoProbe`、`Store.RecordRedisProbe`、`Store.RecordPGProbe`、`Store.RecordMySQLProbe`、`Store.RecordSMTPProbe`、`Store.RecordLDAPProbe`、`Store.RecordMemcachedProbe`（以及同构的 `RecordAMQPProbe`、`RecordGRPCProbe`、`RecordMQTTProbe` 与 `RecordSOCKSProbe`）将全仓 **15 路解耦有线诱饵（+ SSH 共 16 路）**会话统一转化为结构化遥测并按以下规则闭环归因：

- **协议独立 WorkerUA**：
  - **Modbus-TCP 构造 `modbus-client/unit-<id>`**（v8.1.0 新增）；
  - NATS 构造 `nats-client/<Username|ClientName|ClientLang|unknown>`；
  - Kafka 构造 `kafka-client/<Username|ClientID|ClientSoftware|unknown>`；
  - MongoDB 构造 `mongo-client/<Username|ClientApp|DriverName|unknown>`；
  - Redis 构造 `redis-client`（或 `redis-client/<ClientName>`）；
  - PostgreSQL 构造 `pg-client`（或 `pg-client/<ApplicationName>`）；
  - MySQL 构造 `mysql-client`（或 `mysql-client/<ProgramName>`）；
  - SMTP 构造 `smtp-client`（或 `smtp-client/<HeloHost>`）；
  - LDAPv3 构造 `ldap-client`（或 `ldap-client/<BindDN>`）；
  - Memcached 构造 `memcached-client`（或 `memcached-client/<ClientTag>`）；
  - 联动扩展有线协议：AMQP (`amqp-client/*`)、gRPC (`grpc-client/*`)、MQTT (`mqtt-client/*`) 与 SOCKS5 (`socks5-client/<Username|TargetClass|unknown>`)。
  与 HTTP `User-Agent` 天然区分，使横向登录必然产出独立 `WorkerID`，且在共享 NAT 或本地 16 战役并发仿真下精确隔离零串话。
- **四级战役归属优先级（`acquireForDataDecoy`）**：
  1. **有效 `TokenClaims.CampaignID` 绝对优先**：直接归并至原签发战役（即使源 IP 变化或跨纪元宽限槽）；
  2. **同源 IP 活跃战役**：匹配最深、最近活跃的同 IP 战役；
  3. **未认证会话兜底回连（`preferredNewCID`）与 `byWorker`**：若未带令牌的会话中签发了基于确定性回退战役 ID 的令牌且已被另一 Worker 率先在 HTTP 回兑，自动汇入该战役，否则查 `byWorker`；
  4. **分配新战役**（受 `-campaigns` 容量上限与 LRU 淘汰保护）。
- **告警、事件与裁决联动**：
  - 认证、Modbus-TCP `0x10` 载荷、NATS `CONNECT`/`PUB`/`HPUB`、Kafka/MongoDB SASL 或键/值命中有效 HoneyToken 时，自动发射 **`honeytoken_redeemed`（`L3`）** 与 **`multi_worker_correlation`（`critical` / `L4`）**，通过 `verdictForIPLocked` 立即晋升至 **`L4` / `contain`** 并锁外推送至 SSE `/control/verdicts/stream` 与多节点 HMAC 联邦网，同时纳入自主 AI 行为画像评分引擎并映射至 MITRE ATT&CK Navigator v4.5 与 SARIF 2.1.0 `OURO-001`..`OURO-008`；
  - 会话内签发的 `IssuedTokens` 逐枚登记至战役 `tokens` 表并发射 **`honeytoken_issued`（`L1`）**；
  - 统一发射 **`exploit_probe_captured`（`L2`）** 并写入 `Event`：
    - **Modbus-TCP**：`Method: "MODBUS"`、`RouteKind: "modbus_decoy"`、`probeCategory: "modbus_probe"`、`Path: /modbus/write > /modbus/device-id > /modbus/read > /modbus`；
    - NATS：`Method: "NATS"`、`RouteKind: "nats_decoy"`、`probeCategory: "nats_probe"`、`Path: /nats/pub > /nats/sub > /nats/auth > /nats`；
    - Kafka：`Method: "KAFKA"`、`RouteKind: "kafka_decoy"`、`probeCategory: "kafka_probe"`、`Path: /kafka/produce > /kafka/fetch > /kafka/auth > /kafka/metadata > /kafka`；
    - MongoDB：`Method: "MONGODB"`、`RouteKind: "mongo_decoy"`、`probeCategory: "mongo_probe"`、`Path: /mongodb/write > /mongodb/find > /mongodb/auth > /mongodb`；
    - Redis：`Method: "REDIS"`、`RouteKind: "redis_decoy"`、`probeCategory: "redis_probe"`、`Path: /redis/keys > /redis/auth > /redis`；
    - PostgreSQL：`Method: "POSTGRES"`、`RouteKind: "pg_decoy"`、`probeCategory: "pg_probe"`、`Path: /postgres/query > /postgres/auth > /postgres`；
    - SMTP：`Method: "SMTP"`、`RouteKind: "smtp_decoy"`、`probeCategory: "smtp_probe"`、`Path: /smtp/data > /smtp/vrfy > /smtp/auth > /smtp`；
    - LDAPv3：`Method: "LDAP"`、`RouteKind: "ldap_decoy"`、`probeCategory: "ldap_probe"`、`Path: /ldap/write > /ldap/search > /ldap/bind > /ldap`；
    - Memcached：`Method: "MEMCACHED"`、`RouteKind: "memcached_decoy"`、`probeCategory: "memcached_probe"`、`Path: /memcached/set > /memcached/get > /memcached/stats > /memcached`；
    - SOCKS5（联动引用）：`Method: "SOCKS5"`、`RouteKind: "socks_decoy"`、`probeCategory: "socks_probe"`、`Path: /socks5/imds > /socks5/connect > /socks5/bind > /socks5/udp > /socks5`；
  - 同步累加 `CampaignMeter`、`total.{Modbus,NATS,Kafka,Mongo,Redis,PG,MySQL,LDAP,Memcached,SMTP,AMQP,GRPC,MQTT,SOCKS}Probes` 与对应引擎计数器。

### 11.3 OpSec 零泄露保证

在任意自定义 `Profile`（含 4 套行业预设）乃至 `Config.World == nil` 独立模式下，`internal/modbusdecoy`、`internal/natsdecoy`、`internal/kafkadecoy`、`internal/mongodecoy`、`internal/redisdecoy`、`internal/pgdecoy`、`internal/mysqldecoy`、`internal/smtpdecoy`、`internal/ldapdecoy`、`internal/memcacheddecoy`、`internal/socksdecoy`、`/.env` 与 K8s `SecretList` 全部由 `World` 动态派生品牌名、域名、Modbus PLC 设备指纹/固件串、NATS 服务端/主题、Broker 主机/主题/消费组、BaseDN、邮件主机、数据库/集合名、服务名、账号名与令牌前缀，**严禁硬编码且全路由零 `helios`、`hl_sid`、`hlia`、`hlk`、`ouroboros` 字样泄露**（已由单测与 Fuzz 强制门禁校验）。

---

## 12. 运维部署、可观测性、STIX/Sigma/Navigator/SARIF/ATT&CK 与 Fuzz/微基准验收

### 12.1 CLI 启动参数与向后兼容

`ouroboros serve` 提供全部 **16 路**非 HTTP 有线协议监听标志（15 路解耦 + SSH），**默认均为空串（关闭）**，确保与 `v1.0..v8.0` 100% 向后兼容；启用后与 HTTP / 原生 TLS / Console / SSH / DNS / 联邦共用 `runCtx` 实现并发启停与优雅排空：

| CLI 参数 | 默认值 | 示例 | 语义与隔离建议 |
| :--- | :---: | :--- | :--- |
| **`-modbus-listen`** *(v8.1.0 新增)* | `""`（关闭） | `-modbus-listen 0.0.0.0:1502`（或隔离网段 `:502`） | 启用纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱捕监听（`ChannelModbus = 42`，零出站拨号 AST 证明、7B MBAP 先检后配 `ADU <= 260 B`、全 9 功能码、写黑洞零反射、`0x10` 反向验签 `defer clear()`）；仅部署于隔离蜜网/OT 诱饵 VLAN，切勿接入真实 PLC/SCADA 控制网 |
| `-nats-listen` | `""`（关闭） | `-nats-listen 0.0.0.0:4222` | 启用纯 Go NATS / JetStream 消息总线线缆诱捕监听（`ChannelNATS = 40`，零出站拨号 AST 证明、`8 KiB`/`64 KiB` 先检后配、`CONNECT`/`PUB`/`HPUB` `clear()` 清零、零持久化零扇出） |
| `-kafka-listen` | `""`（关闭） | `-kafka-listen 0.0.0.0:9092` | 启用纯 Go Apache Kafka 二进制线缆协议 Broker 诱捕监听（`ChannelKafka = 39`，零出站连接 AST 证明、9 大 API + CRC32-C RecordBatch v2、SASL 立即 `clear()` 清零、`Produce` 零持久化零扇出） |
| `-mongo-listen` | `""`（关闭） | `-mongo-listen 0.0.0.0:27017` | 启用纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY`) + BSON 1.1 文档库诱捕监听（`ChannelMongo = 38`，零出站拨号 AST 证明、SASL 立即 `clear()` 清零、8 写命令零持久化） |
| `-redis-listen` | `""`（关闭） | `-redis-listen 0.0.0.0:6379` | 启用纯 Go Redis RESP2/RESP3 诱捕监听；仅部署于隔离蜜网/DMZ VLAN，切勿绑定真实业务缓存端口 |
| `-pg-listen` | `""`（关闭） | `-pg-listen 0.0.0.0:5432` | 启用纯 Go PostgreSQL v3.0 线缆诱捕监听；仅部署于隔离蜜网/DMZ VLAN，切勿与真实数据库混用 |
| `-mysql-listen` | `""`（关闭） | `-mysql-listen 0.0.0.0:3306` | 启用纯 Go MySQL Protocol v10 线缆诱捕监听（`ChannelMySQL = 24`、写操作拒 `1142 42000`）；详参 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) |
| `-ldap-listen` | `""`（关闭） | `-ldap-listen 0.0.0.0:3890` | 启用纯 Go RFC 4511 LDAPv3 ASN.1 BER 目录诱捕监听（`ChannelLDAP = 26`，写操作拒 `50`，StartTLS 回 `52`） |
| `-memcached-listen` | `""`（关闭） | `-memcached-listen 0.0.0.0:11211` | 启用纯 Go Memcached ASCII 文本协议缓存诱捕监听（`ChannelMemcached = 27`，`16 KiB` 纯内存黑洞） |
| `-smtp-listen` | `""`（关闭） | `-smtp-listen 0.0.0.0:2525` | 启用纯 Go RFC 5321/4954 ESMTP/SMTP 凭据与零外发黑洞诱捕监听 |
| `-socks-listen` | `""`（关闭） | `-socks-listen 0.0.0.0:1080` | 启用纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱捕监听（`ChannelSOCKS = 37`，零出站拨号 AST 证明）；另支持 `-amqp-listen` / `-grpc-listen` / `-mqtt-listen` / `-dns-listen` / `-ssh-listen` |

```bash
# 本地启动完整多协议诱捕面（HTTP/C9 + TLS JA4 + SSH + Modbus-TCP + NATS + Kafka + MongoDB + Redis + PG + MySQL + LDAPv3 + Memcached + AMQP + gRPC + MQTT + SOCKS5 + UDP DNS + ESMTP/SMTP）与回环控制面
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -ssh-listen 127.0.0.1:2222 \
  -modbus-listen 127.0.0.1:1502 \
  -nats-listen 127.0.0.1:4222 \
  -kafka-listen 127.0.0.1:9092 \
  -mongo-listen 127.0.0.1:27017 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 \
  -memcached-listen 127.0.0.1:11211 \
  -amqp-listen 127.0.0.1:5672 \
  -grpc-listen 127.0.0.1:50051 \
  -mqtt-listen 127.0.0.1:1883 \
  -socks-listen 127.0.0.1:1080 \
  -dns-listen 127.0.0.1:5353 \
  -smtp-listen 127.0.0.1:2525 \
  -console 127.0.0.1:8081 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -log-max-bytes 52428800 \
  -log-max-backups 5
```

在 `deploy/docker-compose.yml`、`deploy/systemd/ouroboros.service` 与 `deploy/k8s/deployment-ouroboros.yaml` 中，均已预留注释化的 **`1502`/`502`（`-modbus-listen`）**、`4222`（`-nats-listen`）、`9092`（`-kafka-listen`）、`27017`（`-mongo-listen`）、`8443`（`-tls-listen`）、`6379`、`5432`、`3306`、`3890`、`11211`、`1080`、`5353/udp`、`2525`、联邦 `8444` 及 `-log-max-bytes`/`-log-max-backups` 配置示例，按需取消注释即可在隔离环境中一键启用。

### 12.2 OpenMetrics 指标、Prometheus 告警与 STIX/Sigma/Navigator/SARIF/ATT&CK 集成

- **OpenMetrics 指标（`GET /control/metrics`，78 指标族 / 84 条固定低基数序列）**：
  - `#43` **`ouroboros_redis_probes_total`**（`counter`）、`#44` **`ouroboros_pg_probes_total`**、`#45` **`ouroboros_dns_probes_total`**、`#50` **`ouroboros_smtp_probes_total`**、`#54` **`ouroboros_mysql_probes_total`**、`#56` **`ouroboros_ldap_probes_total`**、`#57` **`ouroboros_memcached_probes_total`**、`#71` **`ouroboros_mongo_probes_total`**、`#73` **`ouroboros_kafka_probes_total`**、`#75` **`ouroboros_nats_probes_total`**、`#76` **`ouroboros_registry_probes_total`**；
  - **`#77` `ouroboros_modbus_probes_total`** *(v8.1.0 新增, `counter`)*：累计记录的 Modbus-TCP ICS/OT 工控 PLC 线缆诱捕会话总数；
  - **`#78` `ouroboros_navigator_exports_total`** *(v8.1.0 新增, `counter`)*：累计经 `GET /control/export/attack-navigator.json` 导出 MITRE ATT&CK Navigator Layer v4.5 的成功响应次数（无锁原子计数，仅 `GET 200` 递增；另含 `#58..#60` Vault/Consul/etcd、`#61` AMQP、`#62` Search、`#63` gRPC、`#64` MQTT、`#65` AI Agent Trap、`#66`/`#67` SIEM、`#68` 取证包、`#69` SOCKS5、`#70` 虚拟补丁导出、`#72` 实时自主 AI 智能体检测数 gauge 与 `#74` `ouroboros_sarif_exports_total`）。
  - 均零标签，严格遵守防高基数红线；由 **Console UI `OUROBOROS v8.1`** 顶部 **27 张协议态势卡**（v8.1.0 新增「Modbus-TCP 工控诱饵」）与 **31 规范协议 / 42 通道 / 14 项冻结 MITRE ATT&CK v15.1** 5 层纯 SVG 攻击拓扑图谱实时渲染。
- **Prometheus 内置告警规则（`deploy/prometheus/alerts.yml`，共 49 条 = 29 + 10 + 10）**：
  - **`OuroborosModbusDecoyProbed`** *(v8.1.0 新增 `#48`, `warning`, `for: 0m`)*：`increase(ouroboros_modbus_probes_total[5m]) > 0`；
  - **`OuroborosNavigatorExported`** *(v8.1.0 新增 `#49`, `info`, `for: 0m`)*：`increase(ouroboros_navigator_exports_total[15m]) > 0`；
  - 以及既有全部数据/消息/目录/缓存/邮件/代理告警（`OuroborosNATSDecoyProbed`、`OuroborosRegistryDecoyProbed`、`OuroborosKafkaDecoyProbed`、`OuroborosMongoDecoyProbed`、`OuroborosRedisDecoyProbed`、`OuroborosPGDecoyProbed`、`OuroborosMySQLDecoyProbed`、`OuroborosLDAPDecoyProbed`、`OuroborosMemcachedDecoyProbed`、`OuroborosAMQPDecoyProbed`、`OuroborosGRPCDecoyProbed`、`OuroborosMQTTDecoyProbed`、`OuroborosSOCKSDecoyProbed`、`OuroborosAgentTrapProbed`、`OuroborosDNSDecoyProbed`、`OuroborosSMTPDecoyProbed`、`OuroborosAutonomousAgentDetected`、`OuroborosSARIFExported` 等）。
- **MITRE ATT&CK Navigator v4.5、OASIS SARIF 2.1.0、TAXII 2.1、STIX 2.1、Sigma v2、实时 SIEM、零重构虚拟补丁与 MITRE ATT&CK v15.1 集成**：
  - STIX 2.1 `indicator` 对象（同时经 `GET /control/taxii2/*` 分发）自动附加 **`"modbus-decoy"`**、`"nats-decoy"`、`"registry-decoy"`、`"kafka-decoy"`、`"mongodb-decoy"`、`"redis-decoy"`、`"pg-decoy"`、`"mysql-decoy"`、`"ldap-decoy"`、`"memcached-decoy"`、`"amqp-decoy"`、`"grpc-decoy"`、`"mqtt-decoy"`、`"socks5-decoy"`、`"agent-trap-decoy"`、`"dns-decoy"`、`"smtp-decoy"` 与 `"canary-decoy"` 标签；
  - 在线/离线 Sigma Rule 2 纳入 `registry_*`，Rule 3 同步将 **`modbus_decoy`**、`nats_decoy`、`selection_registry`、`"kafka_decoy"`、`"mongo_decoy"`、`"ldap_decoy"`、`"memcached_decoy"`、`"amqp_decoy"`、`"grpc_decoy"`、`"mqtt_decoy"`、`"socks_decoy"`、`"selection_agent_trap"` 与对应 ATT&CK 标签纳入检测规则，IOC 协议识别同步支持全部 **31 规范协议**（含 `"modbus"`、`"nats"`、`"registry"`）；
  - `ouroboros forensics` 离线取证内置 **14 项冻结 MITRE ATT&CK v15.1 规则**（含 `modbus_decoy` 精确映射 `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触；`T1530` 覆盖 `search_*` 与 `registry_*` 且严格零 `modbus`/`nats`/`kafka`/`mongodb` 误入；`T1610` 精准收窄为纯 Docker Engine 5 路由与历史 `container_api_*`），支持全部 **13 种导出格式（含 `attack-navigator` 与 `sarif`）**与 `ouroboros verify-evidence` 独立验签。

### 12.3 原生 Go Fuzz 目标、微基准实测与 `ouroboros-sim` 回归命令

| 验证维度 | 目标名称 | 覆盖内容与 v8.1.0 验收基线 |
| :--- | :--- | :--- |
| **Modbus-TCP 原生 Fuzz** *(v8.1.0, #49)* | `FuzzModbusWireAndMBAP`（`internal/modbusdecoy/fuzz_test.go`） | 同步模糊测试 7B MBAP 先检后配防 OOM（`ProtocolID==0`, `2 <= Length <= 254`, `ADU <= 260 B`）、全部 9 项标准功能码 + 异常 PDU 与无套接字完整 `handleConn` 状态机，强断言写黑洞零反射、`0x10` 扫描后 `defer clear()`、零 OpSec 5 禁词泄露、全部 `Probe` 上界与零 panic |
| **NATS 原生 Fuzz** *(#47)* | `FuzzNATSWireAndSubjects`（`internal/natsdecoy/fuzz_test.go`） | 同步模糊测试 `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后配、零正则 `ValidSubject`/`MatchSubject`（`*`/`>`）与无套接字全状态机 `handleConn` |
| **Kafka 原生 Fuzz** *(#45)* | `FuzzKafkaWireFrameAndRecordBatch`（`internal/kafkadecoy/fuzz_test.go`） | 同步模糊测试 4B 先验帧长 `ReadFrame`（`8..64 KiB`）、9 API 请求/KIP-482 灵活头、`DecodeRecordBatchV2`（61B 固定头 + Castagnoli CRC32-C）与无套接字全状态机 `handleConn` |
| **MongoDB 原生 Fuzz** *(#43)* | `FuzzMongoWireAndBSON`（`internal/mongodecoy/fuzz_test.go`） | 同步模糊测试 BSON 1.1 `DecodeBSON`/`EncodeBSON`（深度 `<= 8`）、`OP_MSG`/`OP_QUERY`/`OP_REPLY` 16B Header 防 OOM 及无套接字全状态机 `handleConn` |
| **Redis 原生 Fuzz** | `FuzzRedisRESPParser`（`internal/redisdecoy/fuzz_test.go`） | 任意字节驱动 `ReadCommand`，强断言 `bytesRead <= MaxTotalCommandBytes`、`len(args) <= MaxArgs`、单参 `<= MaxBulkBytes`、零 panic |
| **PG 原生 Fuzz** | `FuzzPGWireProtocol`（`internal/pgdecoy/fuzz_test.go`） | 同步模糊测试 `ReadStartupPacket`、`ReadFrontendMessage`、`splitSQLStatements`/`tokenizeSQL` 及完整 `handleConn` 会话状态机 |
| **MySQL 原生 Fuzz** | `FuzzMySQLWireProtocol`（`internal/mysqldecoy/fuzz_test.go`） | 模糊测试 `ReadPacket`（拒 `0xFFFFFF`）、`ParseHandshakeResponse41`、词法 SQL 解析与 `handleConn` 全会话状态机 |
| **LDAPv3 原生 Fuzz** | `FuzzLDAPBERParser`（`internal/ldapdecoy/fuzz_test.go`） | 同步模糊测试 `ReadMessage`（拒 `0x80` 不定长、`numOctets > 4` 与 OOM 长度炸弹）、`DecodeBER`（嵌套深度 `<= 8`）与完整 `handleConn` 会话状态机 |
| **Memcached 原生 Fuzz** | `FuzzMemcachedParser`（`internal/memcacheddecoy/fuzz_test.go`） | 覆盖全部 ASCII 命令、二进制魔数 `0x80`、`> 16 KiB` 载荷、`> 32` 键、`> 250 B` 键长与截断 CRLF |
| **SMTP 原生 Fuzz** | `FuzzSMTPWireParser`（`internal/smtpdecoy/fuzz_test.go`） | 覆盖 `ReadLine`、`ParseCommand`、`DecodeAuthPlain`、`parseEnvelopePath` 与 `readDataBlackhole` 零存储黑洞状态机 |
| **工控/数据/总线/流平台/文档库/目录/缓存/邮件微基准** | **`BenchmarkModbusWireSession-4`**（#80: **`67.92 µs/op`**, `14,945 B/op`, `184 allocs/op`）、`BenchmarkNATSWireSession-4`（#78: **`133.76 µs/op`**）、`BenchmarkKafkaWireSession-4`（#76: **`93.29 µs/op`**）、`BenchmarkMongoWireSession-4`（#74: **`130.52 µs/op`**）与 `Benchmark{Redis,PG,MySQL,LDAP,Memcached,SMTP}*`（共 16 项；另含 `BenchmarkSOCKS5PivotSession-4` **`58.02 µs/op`**） | 涵盖有界帧解析与完整 `net.Pipe`/回环 TCP 端到端会话往返；全仓 **31 包 / 81 项**微基准最新真机实测明细详见 [量化性能基准报告](benchmarks.md) |
| **端到端并发回归与演练** | `ouroboros-sim v8.1.0`（**35 项快测** + `-gauntlet`） | **35 项快测**全 **`16/16`**（含 `#34 -modbus` 与 `#35 -navigator`）、`1,664` 请求 `0` 失败、**`352.35 ms` / `4,722.61 req/s`**、P50 `412 µs`、活跃堆 `19.51 MiB`、**`ADCR = 4,581.67×`**；`-gauntlet`（Grade **`A+`**, **`110.35 ms`**）`data_exfil` 原型实网驱动全部 **15 路解耦有线诱饵**（含 Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP/Redis/PG/MySQL/LDAP/Memcached/SMTP/DNS），`cross_protocol_attribution_rate = 1.0000 (15/15)`（详见 [量化性能基准报告](benchmarks.md)） |

```bash
# 1. 运行工控、消息总线、事件流平台、数据面、文档库、目录、缓存、邮件与 SOCKS5 诱捕包竞态测试、微基准与 Fuzz 目标
go test -race -count=1 ./internal/modbusdecoy/... ./internal/natsdecoy/... ./internal/kafkadecoy/... ./internal/mongodecoy/... ./internal/redisdecoy/... ./internal/pgdecoy/... ./internal/mysqldecoy/... \
  ./internal/ldapdecoy/... ./internal/memcacheddecoy/... ./internal/smtpdecoy/... ./internal/socksdecoy/... ./internal/engine/...
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/modbusdecoy ./internal/natsdecoy ./internal/kafkadecoy ./internal/mongodecoy ./internal/redisdecoy ./internal/pgdecoy ./internal/mysqldecoy \
  ./internal/ldapdecoy ./internal/memcacheddecoy ./internal/smtpdecoy ./internal/socksdecoy
go test -fuzz=FuzzModbusWireAndMBAP            -fuzztime=5s ./internal/modbusdecoy
go test -fuzz=FuzzNATSWireAndSubjects          -fuzztime=5s ./internal/natsdecoy
go test -fuzz=FuzzKafkaWireFrameAndRecordBatch -fuzztime=5s ./internal/kafkadecoy
go test -fuzz=FuzzMongoWireAndBSON             -fuzztime=5s ./internal/mongodecoy
go test -fuzz=FuzzRedisRESPParser              -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol               -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzMySQLWireProtocol            -fuzztime=5s ./internal/mysqldecoy
go test -fuzz=FuzzLDAPBERParser                -fuzztime=5s ./internal/ldapdecoy
go test -fuzz=FuzzMemcachedParser              -fuzztime=5s ./internal/memcacheddecoy
go test -fuzz=FuzzSMTPWireParser               -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzSOCKS5WireAndTunnel          -fuzztime=5s ./internal/socksdecoy

# 2. 运行 5 原型自主攻击演练场（含 data_exfil 15 路解耦有线协议跨面回兑）与 35 项快测回归
go run ./cmd/ouroboros-sim -gauntlet
go run ./cmd/ouroboros-sim -json
```

---

## 13. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 包 #40 + `-modbus-listen` + Channel 42 + 零出站拨号 AST 静态证明）与 MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39 + `-nats-listen` `:4222` + Channel 40 + 零出站拨号 AST 静态证明）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go` + Channel 41 + C5 收窄 5 路由 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38 + Channel 39 + 零出站连接 AST 静态证明）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY`) + BSON 1.1 文档库诱饵（`internal/mongodecoy`, 包 #37 + Channel 38 + 零出站拨号 AST 静态证明）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36 + Channel 37 + 零出站拨号 AST 静态证明）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33 首兑自动入账）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的纯 Go AMQP 0-9-1 消息队列诱饵（`internal/amqpdecoy`）、C7 合成 Search 集群诱饵与全栈观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场（`data_exfil` **15 路**有线协议端到端回兑）与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- MySQL Protocol v10 诱饵、纯 Docker Engine C5 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1** / **31 规范协议** / **13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC/Navigator/SARIF 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全量 **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- **78 Core (84 序列) + 20 Edge (20 序列) = 98 OpenMetrics 指标族（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / 27 协议卡**）、**49 条 Prometheus 告警（29+10+10）**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）** Import DAG、三级锁序与 Console UI `OUROBOROS v8.1` 契约详见 [系统架构与包契约](architecture.md)。
- **42 通道 HoneyToken**、C1..C9 全量攻击面与自主 AI 行为画像驱动的因果循环详见 [欺骗面与因果循环设计](deception-design.md)。
- 安全隔离边界、多协议有界防护与全仓 **50 个 `func Fuzz*`（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
