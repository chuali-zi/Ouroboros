# Ouroboros v8.1.0 构建、配置与生产部署指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档提供 **Ouroboros v8.1.0** **5 枚零依赖二进制**（全线统一 **`v8.1.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）的离线构建与多架构可复现发版、全量 CLI 参数契约（含 **v8.1.0 `ouroboros serve`/`check -modbus-listen` 默认空=禁用、标准 `:502` / 非 root `65532:65532` + `cap_drop: ALL` 监听 `0.0.0.0:1502` 映射 `:502` 纯 Go 零出站 Modbus-TCP ICS/OT 工控 PLC 线缆诱饵、`ouroboros forensics -format attack-navigator` 第 13 种离线取证格式、`GET|HEAD /control/export/attack-navigator.json` 第 23 号控制面端点、`ouroboros-sim -modbus` / `-navigator` 35 项快测与 15 路解耦有线（+ SSH 共 16 路）+ C9 演练场**、`-nats-listen`、C9 OCI Container Registry v2 与 C5 纯 Docker Engine 5 路由、`-kafka-listen`、`ouroboros forensics -format sarif`、`GET|HEAD /control/export/sarif.json`、`-mongo-listen`、`GET|HEAD /control/agent-profiles`、`-socks-listen`、`ouroboros-bridge mitigate`、`GET|HEAD /control/mitigations`、`-siem-*` 与 `-evidence-key-file`、`ouroboros verify-evidence`、`-mqtt-listen`、C8 AI Agent 认知陷阱、`-grpc-listen`、`GET /control/timeline`、`ouroboros-forge canary` 与 `-canary-key-file`、OASIS TAXII 2.1、`-amqp-listen`、C7 Search 集群、`-bundle-file`/`-bundle-key-file`、`ouroboros doctor`、`ouroboros-bridge sign-bundle/verify-bundle/drift`、`ouroboros-edge serve -policy-url/-auto-divert-*`、`ouroboros-sim -gauntlet`、全协议有线监听、`-tls-*` 与 `-log-max-bytes`/`-log-max-backups`）、`config/default.json` 与 **4 套行业预设场景（`config/presets/`）**规范，以及 `deploy/` 生产编排套件、**Console UI `OUROBOROS v8.1`（23 强鉴权端点 + 7 处严格 CSP 静态审计模块含第 5 处 `#exportNavigator` 与 `#exportSARIF` 按钮 + `#agentProfilerPanel` 自主 AI 行为画像面板 + `#openMitigations`/`#mitigationDrawer` 虚拟补丁导出抽屉 + 27 张协议卡（新增「Modbus-TCP 工控诱饵」）+ 31 规范协议 / 42 通道 / 14 项冻结 ATT&CK 纯 SVG 图谱）**、OpenMetrics（`/control/metrics` **78 族 84 序列** & `/edge/metrics` **20 族 20 序列**，共 **98 族 / 104 序列**）、**49 条 Prometheus 告警（`29+10+10`）**、OCSF `2004`（**`v8.1.0`**）与带退避重试的 Signed Webhook v2 运维实践。

> **100% 向后兼容承诺（`v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2 / v5.0 / v5.1 / v5.2 / v5.3 / v6.0 / v6.1 / v6.2 / v6.3 / v6.4 / v7.0 / v7.1 / v7.2 / v7.3 / v8.0 -> v8.1.0`）**：升级至 `v8.1.0` 无需修改既有 `scenario.json`、`/control/snapshot`、`/edge/stats` 或 `ouroboros-evidence-v1`（6/7 归档载荷冻结不变）消费方、`ouroboros doctor` 默认 7 项结构（期望增至 `78` 族）、单 `-decoy` / `-plan` 启动脚本或 `ouroboros-bridge` 4 产物目录；`/.env` 严格保持 **16 枚** `MintLureToken` 零日志轮转预算增量（新增 `MODBUS_PLC_ENDPOINT=plc.{domain}:502` 与 `MODBUS_UNIT_ID=1`）；`-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen`、`-socks-listen`、`-siem-*` 与 `-evidence-key-file` 均默认 `""` 关闭，未配置时零额外端口暴露且零额外后台协程。

---

## 1. 源码构建与多架构可复现发版（5 枚纯标准库零依赖二进制）

```bash
# 方式 A：本地快速构建全部 5 枚二进制（要求 Go 1.22+，零外部依赖）
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 方式 B：一键多架构可复现静态发版（默认 VERSION=v8.1.0, linux/amd64, linux/arm64, darwin/arm64 + SHA256SUMS.txt）
./deploy/scripts/build-release.sh

# 或仅构建单架构并校验 SHA-256 清单
TARGETS="linux/amd64" OUT_DIR="dist/v8.1.0-linux" ./deploy/scripts/build-release.sh
(cd dist/v8.1.0-linux && sha256sum -c SHA256SUMS.txt)
```

验证构建结果：

```bash
./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v8.1.0 <go-version> <os>/<arch>
```

---

## 2. 完整 CLI 参考

### 2.1 `ouroboros` 主引擎子命令总览

`ouroboros` 提供 **7 个**子命令：`serve`、`check`、`doctor`、`forensics`、`verify-evidence`、`demo`、`version`。

| 子命令 | 用途 | 示例 |
|---|---|---|
| `ouroboros version` | 输出版本号（`v8.1.0`）、Go 编译器版本与目标平台 | `ouroboros version` |
| `ouroboros demo [-out observation.html]` | 运行零套接字 **16 步**多 Worker 确定性回放并生成自包含离线 HTML（含 Console UI `OUROBOROS v8.1` 离线同构自主 AI 行为画像、纯 SVG 攻击拓扑、杀伤链血缘时间线与集群默认视图，`O_CREATE\|O_EXCL` 防误覆盖） | `ouroboros demo -out report.html` |
| `ouroboros check [flags]` | 编译并校验内置、行业预设或自定义 `-scenario` 配置、纪元轮转与全部引擎限额/日志轮转/监听参数（含 `-modbus-listen`） | `ouroboros check -scenario config/presets/finops-gateway.json -modbus-listen 0.0.0.0:1502 -epoch-interval 1h -epoch-grace 2 -log ./telemetry.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5` |
| `ouroboros doctor [flags]` | 执行默认 7 项 + 可选第 8 项 `signed_bundle_audit` 部署安全与 OpSec 审计（默认核验 **78 族** OpenMetrics，退出码 `0`/`1`/`2`） | `ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file /etc/ouroboros/console.key -bundle-file /etc/ouroboros/signed-bundle.json -bundle-key-file /etc/ouroboros/bundle.key -live-console http://127.0.0.1:8081 -json` |
| `ouroboros serve [flags]` | 启动对外全协议诱捕面（内置 C1..C9 含 C9 OCI Container Registry v2 与 C8 AI Agent 认知陷阱）、可选原生 TLS JA4、可选 **16 路非 HTTP 有线协议簇（15 路解耦含 `-modbus-listen` 零出站 Modbus-TCP、`-nats-listen` 零出站 NATS、`-kafka-listen` 零出站 Kafka、`-mongo-listen` 零出站 MongoDB、`-socks-listen` 零出站代理、`-mqtt-listen` 与 `-grpc-listen` + SSH）**、可选实时异步多格式 SIEM/SOAR 导出（`-siem-*`）、可选签名取证包密钥（`-evidence-key-file`）、可选多节点 HMAC 联邦与签名包托管、可选 `-canary-key-file` 加固离线金丝雀验签及 **Console UI v8.1 回环台（23 端点含 `GET\|HEAD /control/export/attack-navigator.json`、`GET\|HEAD /control/export/sarif.json`、`GET\|HEAD /control/agent-profiles`、`GET\|HEAD /control/mitigations`、`GET\|HEAD /control/incident-bundle.tar.gz`、`GET /control/timeline` 与 OASIS TAXII 2.1 5 端点 + 7 处 CSP 模块 + 27 协议卡 + 31 协议图谱 + 78 族 `/control/metrics`）** | `ouroboros serve -listen 127.0.0.1:8080 -modbus-listen 127.0.0.1:1502 -nats-listen 127.0.0.1:4222 -kafka-listen 127.0.0.1:9092 -mongo-listen 127.0.0.1:27017 -socks-listen 127.0.0.1:1080 -mqtt-listen 127.0.0.1:1883 -grpc-listen 127.0.0.1:50051 -siem-format ecs -siem-url https://siem.internal:9200/ouroboros-events/_doc -siem-token-file /etc/ouroboros/siem.token -evidence-key-file /etc/ouroboros/evidence.key -console 127.0.0.1:8081` |
| `ouroboros forensics [flags]` | 离线流式分析 native JSONL 或 OCSF `2004` 日志、执行全部 **14 项冻结** MITRE ATT&CK 映射 + **31 规范协议（含 `modbus`, `nats`, `registry`）**聚合并导出 **13 种确定性格式（`markdown\|json\|sigma\|iocs-csv\|timeline\|timeline-json\|sarif\|attack-navigator\|cef\|syslog\|splunk-hec\|ecs\|bundle`）**，支持 `-campaign`、`-siem-index` 与 `-evidence-key-file`（退出码 `0`/`1`/`2`） | `ouroboros forensics -in /var/log/ouroboros/events.jsonl -format attack-navigator -campaign camp-01 -out ./ouroboros-camp-01.navigator.json` |
| `ouroboros verify-evidence [flags]` | 独立防炸弹离线验证 `ouroboros-evidence-v1` `.tar.gz` 事件取证归档包（6/7 冻结载荷不变、4 维压缩炸弹上限 + 仅 `TypeReg` + 12 字段 Manifest + 域分离 HMAC-SHA256 验签 + 逐文件 SHA-256；退出码 `0` 通过 / `1` 完整性或签名失败 / `2` 用法/I/O/密钥错误） | `ouroboros verify-evidence -bundle ./evidence-camp-01.tar.gz -key-file /etc/ouroboros/evidence.key -require-signed -json` |

### 2.2 `check` 与 `serve` 共享参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-scenario` | `string` | `""` | 普通文件，≤ `32 KiB`（拒符号链接） | 自定义或行业预设场景路径；留空使用内嵌 `config/default.json` |
| `-campaigns` | `int` | `256` | `1..4096` | 内存中最大活跃战役数 |
| `-max-depth` | `int` | `64` | `4..1024` | 因果深度达到阈值后执行平滑周期滚动，永不返回 `429` |
| `-events` | `int` | `2048` | `64..16384` | 内存事件环形缓冲区容量 |
| `-idle` / `-lifetime` | `int` | `900` / `7200` | `1..86400`（秒） | 单战役空闲过期与绝对生命周期上限 |
| `-delay-min` / `-delay-max` | `time.Duration` | `0` / `0` | `0..10s` / `min..15s` | 两阶段锁外 Tarpit 与 Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP/SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP 渐进延迟上下限 |
| `-epoch-interval` / `-epoch-grace` | `Duration` / `int` | `0` / `2` | `0` 或 `1m..24h` / `1..6` | `EpochWindow` 动态目标前缀与 `/api/e<6hex>/...` 轮转周期与宽限槽（经 `WithCanaryKey` 兼容静态前缀金丝雀） |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任反代注入的 `X-Forwarded-For`/`X-Real-IP`（直连公网必须 `false`） |
| `-log` / `-log-format` | `string` | `""` / `"jsonl"` | 路径或 `"-"`；`"jsonl"` \| `"ocsf"` | 异步遥测日志落盘（`0600`）与 OCSF `2004`（**`v8.1.0`** + `unmapped.ja4`）输出 |
| `-log-max-bytes` | `int64` | `0`（关闭） | `>= 0`；`> 0` 时要求文件型 `-log`（禁空/`"-"`，否则退出码 `2`） | 24/7 有界日志单文件字节上限；超限在单后台协程原子轮转（`Lstat` 拒符号链接、`0600` `O_EXCL`） |
| `-log-max-backups` | `int` | `3` | `0..16`（启用轮转且为 `0` 时自动归一化为 `3`） | 保留的历史轮转备份文件个数（`.1`..`.N`），联动 `#53 ouroboros_sink_log_rotations_total` |
| `-webhook` / `-webhook-secret` | `string` | `""` | `http(s)://` URL + HMAC 密钥 | 异步 Signed Webhook v2（网络错/`5xx` 重试 `50ms`/`150ms` 最多 2 次，受 `stopCtx` 控制不阻停机） |
| **`-modbus-listen`** *(v8.1.0 新增，同在 `check`/`serve` 校验)* | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（标准 `:502`；非 root 容器/systemd 用 `0.0.0.0:1502` + 端口映射/DNAT） | 可选纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱捕面地址校验与启动监听（`internal/modbusdecoy`，包 #40，Channel 42 `"modbus"`） |

### 2.3 `serve` 专属参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-listen` | `string` | `"127.0.0.1:8080"` | 合法数字 `IP:port` 或 `:port` | 对外 HTTP（`/.env` 严格保持 **16 枚** `MintLureToken` 零轮转预算增量，新增 `MODBUS_PLC_ENDPOINT=plc.{domain}:502` 与 `MODBUS_UNIT_ID=1`；K8s Secret `items[1].data` 新增 `modbus_plc_endpoint`/`modbus_unit_id`）/ C9 OCI Container Registry v2 5 组路由 / C8 AI Agent 认知陷阱 7 路由 / Search 集群 C7 / 云密钥面 C6 / 纯 Docker Engine 5 路由 C5 / WebSocket / MCP SSE、合成 AI 网关/RAG、云原生与深度 Git/S3 迷宫诱捕面 |
| `-tls-listen` | `string` | `""`（关闭） | 合法数字 `IP:port` / `:port` | 可选原生 HTTPS/WSS + 被动 TLS ClientHello JA4 诱捕监听 |
| `-tls-cert` / `-tls-key` | `string` | `""`（临时证书） | 必须成对且配合 `-tls-listen`（否则退出 `2`）；均拒符号链接且 `<= 256 KiB`；私钥严格 `0600` | 可选 PEM 证书与私钥；缺省自动生成 24h ECDSA P-256 零 OpSec 泄露证书 |
| **`-modbus-listen`** *(v8.1.0 新增)* | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（标准 `:502`；非 root `65532:65532` + `cap_drop: ALL` / systemd 下用 `0.0.0.0:1502` 并经端口映射/DNAT 转发 `:502`） | 可选纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱捕面（`internal/modbusdecoy`，包 #40，Channel 42 `"modbus"`；`go/ast` 证明绝对零出站连接、7B MBAP 先检后配防 OOM（`ADU <= 260 B`）、9 项标准功能码（`0x01`/`0x02`/`0x03`/`0x04`/`0x05`/`0x06`/`0x0F`/`0x10`/`0x2B/0x0E`）+ 异常 PDU、写操作纯内存黑洞零反射、寄存器 `400..447` 与对象 `0x06` 幂等签发 Ch42、`0x10` 反向跨通道验签后 `defer clear()`、LIFO `defer`、联动 `#77 ouroboros_modbus_probes_total` 与 `#48 OuroborosModbusDecoyProbed`） |
| `-nats-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:4222`、`:4222`） | 可选纯 Go NATS / JetStream 消息总线线缆诱捕面（`internal/natsdecoy`，包 #39，Channel 40 `"nats"`；`go/ast` 证明绝对零出站连接、联动 `#75 ouroboros_nats_probes_total`） |
| `-kafka-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:9092`、`:9092`） | 可选纯 Go Apache Kafka 二进制线缆协议诱捕面（`internal/kafkadecoy`，Channel 39 `"kafka"`；`go/ast` 证明绝对零出站连接、联动 `#73 ouroboros_kafka_probes_total`） |
| `-mongo-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:27017`、`:27017`） | 可选纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱捕面（`internal/mongodecoy`，Channel 38 `"mongodb"`；`go/ast` 证明绝对零出站连接、联动 `#71 ouroboros_mongo_probes_total`） |
| `-socks-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:1080`、`:1080`） | 可选纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱捕面（`internal/socksdecoy`，Channel 37 `"socks5"`；`go/ast` 证明绝对零出站拨号、联动 `#69 ouroboros_socks_probes_total`） |
| `-mqtt-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:1883`） | 可选纯 Go MQTT 3.1.1 / 3.1 IoT/OT Broker 线缆诱捕面（`internal/mqttdecoy`，Channel 35 `mqtt`；零明文密码存储、§4.7.2 `$SYS` 隔离、严格零跨连接 C2 中继） |
| `-grpc-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:50051`） | 可选纯 Go gRPC / HTTP/2 Cleartext (h2c) 线缆诱捕面（`internal/grpcdecoy`，Channel 34 `grpc`；无需独立 TLS flag） |
| `-amqp-listen` | `string` | `""`（关闭） | 合法数字 TCP `IP:port` / `:port`（如 `0.0.0.0:5672`） | 可选纯 Go AMQP 0-9-1 / RabbitMQ 二进制协议诱捕面（`internal/amqpdecoy`，Channel 31 `amqp`） |
| `-ssh-listen` .. `-dns-listen` | `string` | `""`（关闭） | 合法数字 TCP/UDP `IP:port` / `:port` | 可选 SSH / Redis / PG / MySQL v10 / LDAPv3 / Memcached / SMTP / UDP DNS 协议诱捕面 |
| `-fed-listen` / `-fed-peers` / `-fed-key-file` / `-node-id` | `string` | `""`（关闭） | 私有私网地址 / 最多 32 对等 URL / `0600` 密钥文件（`32..128 B`） | 可选多节点 HMAC 威胁裁决联邦网（含 `GET /federation/bundle` 分发路由） |
| `-bundle-file` / `-bundle-key-file` | `string` | `""`（关闭） | `-bundle-key-file` 须配 `-bundle-file`；`-bundle-file` 须配 `-bundle-key-file` 或 `-fed-key-file`（否则退 `2`）；密钥 `0600` `32..128 B` | 启动验签托管签名策略包，支持 `SIGHUP` 防回滚幂等热重载与独立密钥隔离，状态同步呈现于 `/control/cluster` |
| `-canary-key-file` | `string` | `""`（`scenario_derived`） | 非符号链接普通文件、`0600`/`0400`、`32..128 B`（磁盘 `<= 144 B`）；不合规启动即退 `2` 且零回显 | 启用 `explicit_hmac` 加固共享密钥隔离模式，与 `ouroboros-forge canary -canary-key-file` 配对；内存派生后立即 `clear` 擦除 |
| `-siem-format` / `-siem-url` | `string` | `""`（关闭） | 严格互为必选配对（缺一退 `2`）；格式 `cef\|syslog\|splunk-hec\|ecs`；URL 仅允许 `udp://\|tcp://\|tls://\|http://\|https://\|file://` | 启用 Layer-0 纯 stdlib Fail-Open 异步多格式 SIEM/SOAR 实时导出器（`internal/siem`，1024 槽有界队列、全字段防注入转义、LIFO 停机排空；联动 `#66`/`#67` 指标与 `#siemStatusPanel`） |
| `-siem-token-file` / `-siem-index` | `string` | `""` | 均依赖 `-siem-format`+`-siem-url`；token 文件须 `0600`/`0400` 非符号链接（`<= 512 B` 可见 ASCII，用后 `clear` 擦除）；`-siem-index` 仅配 `splunk-hec`（否则退 `2`） | 可选 SIEM HTTP 鉴权令牌文件与 Splunk HEC 目标索引名 |
| `-evidence-key-file` | `string` | `""`（无签名导出） | 需开启 `-console`（`-console off` 退 `2`）；非符号链接普通文件、`0600`/`0400`、`32..128 B`（用后 `clear` 擦除） | 为回环端点 `GET\|HEAD /control/incident-bundle.tar.gz` 启用域分离 HMAC-SHA256 签名（6/7 冻结载荷内写入 `SIGNATURE.hmac`，与 `ouroboros verify-evidence -require-signed` 闭环） |
| `-console` / `-key-file` | `string` | `"127.0.0.1:8081"` / `""` | 数字回环地址或 `"off"`；`0600` 普通文件 | 回环观测台 **Console UI `OUROBOROS v8.1`（23 强鉴权端点含 `GET\|HEAD /control/export/attack-navigator.json`、`GET\|HEAD /control/export/sarif.json`、`GET\|HEAD /control/agent-profiles`、`GET\|HEAD /control/mitigations`、`/control/incident-bundle.tar.gz`、`/control/timeline` 与 TAXII 2.1 5 端点 + 7 处 CSP 模块 + 27 协议卡 + 31 协议图谱）**与 **78 族 OpenMetrics** |

### 2.4 `ouroboros doctor`、`forensics`/`verify-evidence`、`ouroboros-forge`、`ouroboros-edge`、`ouroboros-bridge` 与 `ouroboros-sim` 运维速查

```bash
# 0. ouroboros doctor (v8.1.0)：上线前与运行期 7+1 项安全自检（默认期望 78 族 + 可选第 8 项 signed_bundle_audit）
./ouroboros doctor \
  -scenario config/presets/k8s-platform-ops.json \
  -key-file /etc/ouroboros/console.key \
  -fed-key-file /etc/ouroboros/fed.key \
  -tls-cert /etc/ouroboros/tls.crt -tls-key /etc/ouroboros/tls.key \
  -plan ./out/defense/defense-plan.json \
  -dir ./out/defense \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file /etc/ouroboros/bundle.key \
  -live-console http://127.0.0.1:8081 -json

# 1. ouroboros forensics (13 格式含第 13 种 attack-navigator) & verify-evidence：离线 ATT&CK Navigator v4.5、SARIF 2.1.0、SIEM 转换、签名取证包与防炸弹验签
./ouroboros forensics -in /var/log/ouroboros/telemetry.jsonl -format attack-navigator -out ./ouroboros-offline.navigator.json
./ouroboros forensics -in /var/log/ouroboros/telemetry.jsonl -format sarif -out ./ouroboros-offline.sarif.json
./ouroboros forensics -in /var/log/ouroboros/telemetry.jsonl -format ecs -out ./siem-ecs.ndjson
./ouroboros forensics -in /var/log/ouroboros/telemetry.jsonl -format bundle -campaign camp-01 \
  -evidence-key-file /etc/ouroboros/evidence.key -out ./evidence-camp-01.tar.gz
./ouroboros verify-evidence -bundle ./evidence-camp-01.tar.gz \
  -key-file /etc/ouroboros/evidence.key -require-signed -json

# 2. ouroboros-forge v8.1.0：5 格式编译、语义 diff 与 7 格式离线金丝雀资产生成 canary
./ouroboros-forge compile -input ./capture.har -domain corp-ops.internal -enable-org-mesh -out ./out/scenario-new.json
./ouroboros-forge diff -old ./out/scenario-old.json -new ./out/scenario-new.json -json
./ouroboros-forge canary -scenario ./out/scenario-new.json -format all -campaign corp-ci-q4 \
  -canary-key-file /etc/ouroboros/canary.key -out ./out/canaries -json

# 3. ouroboros-bridge v8.1.0：编译 + mitigate 零重构虚拟补丁 (4 格式) + preflight + drift + sign-bundle / verify-bundle + diff/feedback
./ouroboros-bridge compile -bundle ./team-run-1.bundle.json -report ./team-run-1.defense-report.json \
  -governance ./team-run-1.governance.json -nodes dmz-node-a,dmz-node-b,dmz-node-c -out ./out/defense
./ouroboros-bridge mitigate -in ./out/defense -verdicts ./iocs.json -format nginx      -out ./out/mitig-nginx.conf
./ouroboros-bridge mitigate -in ./out/defense -verdicts ./iocs.json -format k8s-netpol -namespace prod-edge -out ./out/mitig-netpol.yaml
./ouroboros-bridge preflight -dir ./out/defense -governance ./team-run-1.governance.json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -governance ./team-run-1.governance.json -json
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json \
  -key-file /etc/ouroboros/bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file /etc/ouroboros/bundle.key -min-revision 1 -json

# 4. ouroboros-edge v8.1.0：Authorization: ApiKey 提取 + 远程签名策略拉取 + Per-IP 突发自动分流 + 原生 HTTPS + 20 族指标
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32,10.0.0.0/8"
./ouroboros-edge serve -listen 0.0.0.0:8000 -tls-listen 0.0.0.0:8443 \
  -tls-cert /etc/ouroboros/tls.crt -tls-key /etc/ouroboros/tls.key \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense \
  -policy-url http://127.0.0.1:8444/federation/bundle \
  -policy-key-file /etc/ouroboros/bundle.key -policy-poll 15s \
  -console http://127.0.0.1:8081 -key-file /etc/ouroboros/console.key \
  -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 5. ouroboros-sim v8.1.0：5 原型 15 路解耦有线诱饵（+ SSH 16）+ C9 OCI Registry v2 演练场 (-gauntlet) + 35 项快测 CI 基线闸门
./ouroboros-sim -gauntlet -scenario config/presets/finops-gateway.json \
  -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json
./ouroboros-sim -scenario config/presets/finops-gateway.json -baseline-out ./sim-baseline.json -json
./ouroboros-sim -scenario config/presets/finops-gateway.json -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 场景配置契约（`config/default.json`、4 套行业预设与 `safejson`）

`config/default.go` 嵌入 `config/default.json`（`v1.0..v8.0` 场景在 `v8.1.0` 下 100% 向后兼容）；`config/presets/` 内置 4 套 `< 4 KiB` OpSec 零泄露行业预设（`finops-gateway.json`、`saas-idp-mesh.json`、`ai-model-hub.json`、`k8s-platform-ops.json`，完整对照见 [可观测性与生产部署手册 §3](observability-and-deploy.md#3-configpresets-四套行业预设场景)）。

配置文件经 `boundedFile`（`Lstat` + `SameFile` 拒符号链接、`<= 32 KiB`）→ `safejson.Decode`（UTF-8、键名 `[a-z_]`、零 `null`、零重复键、禁未知字段、深度 `<= 12`）→ `scene.Compile` 三级校验：
- 核心必填字段：`version`、`product`、`org`、`domain`、`server_header`、`token_prefix`（`2..8` 位 `[a-z0-9]`）、`seed`（`uint32 != 0`）、`deep_loop_depth`（`2..64`）、`regions`（`1..16`）、`tiers`（`2..16`）、`services`（`2..32`）、`lure_accounts`（`1..16`）；
- 可选扩展字段：`cookie_name`（默认 `"app_sid"`）、`hosts`（`0..16`）、`enable_org_mesh`（默认 `false`）、`custom_lures`（`0..32` 项）。

---

## 4. 生产蜜网、DMZ 部署与官方 `deploy/` 编排套件

### 4.1 密钥、TLS 证书、签名包、Drift/Doctor/Gauntlet 预检与 Nginx / Edge 接入基线

- **隔离网段**：部署于独立 DMZ/蜜网 VLAN，出站默认拒绝（Modbus-TCP、NATS、Kafka、MongoDB 与 SOCKS5 5 路诱饵进程内均已由 `go/ast` 证明绝对零出站连接；若启用 `-siem-url` 推送至内网 SIEM/SOAR，仅放通对应目标 IP:Port 的出站策略）；`-console`（含 `/control/export/attack-navigator.json`、`/control/export/sarif.json`、`/control/agent-profiles`、`/control/mitigations`、`/control/incident-bundle.tar.gz`、`/control/timeline` 与 OASIS TAXII 2.1 `/control/taxii2/*`）与 Edge `-admin` 强制仅回环绑定，远程访问与 TIP/IR 订阅经 SSH 隧道、mTLS 网关或共享回环侧车。
- **非 root 绑定特权端口 `:502` 规范**：容器（`USER 65532:65532` + `cap_drop: ALL`）与硬化 `systemd`（`CapabilityBoundingSet=`）下禁止直接绑定 `< 1024` 特权端口，部署 Modbus-TCP 诱饵时应传入 `-modbus-listen 0.0.0.0:1502`，再经宿主机 Docker 端口映射（`"502:1502"`）、Kubernetes Service 端口映射（`port: 502 -> targetPort: 1502`）或防火墙 DNAT 转发标准 `:502` 流量。
- **`0600` 密钥与 TLS 私钥生成**：`sudo -u ouroboros sh -c 'umask 077 && openssl rand -hex 32 > /etc/ouroboros/evidence.key'`（同法生成 `console.key`、`fed.key`、`bundle.key`、`canary.key`、`siem.token`）；`ouroboros`、`ouroboros-forge canary`、`ouroboros-edge`、`ouroboros-bridge` 与 `ouroboros doctor` 均强检普通文件非符号链接与属主独占权限（`0600`/`0400`），且密钥使用后立即 `clear()` 擦除。
- **前置 Nginx 配合 `-trust-proxy`**：务必设置 `merge_slashes off;`、`client_max_body_size 32k;`、`proxy_set_header X-Forwarded-For $remote_addr;`、`proxy_read_timeout 30s;`（高于 `delayMax + 8s`），且仅当 `-listen` 仅对受信任反代可达时才开启 `-trust-proxy`。如需捕获真实攻击客户端 TLS JA4，请直接暴露 `ouroboros -tls-listen` 或采用 L4 TCP 透传。

### 4.2 官方生产编排套件（`deploy/`，全量升级 `v8.1.0`）

详细拓扑、**98 族 / 104 序列** OpenMetrics、Console UI `OUROBOROS v8.1` 与 **49 条 Prometheus 告警**详见 [可观测性与生产部署手册 §2](observability-and-deploy.md#2-deploy-生产编排套件与共享回环拓扑)：

| 编排形态 | 仓库官方文件 | 核心安全与 v8.1.0 运维要点 |
| :--- | :--- | :--- |
| **Linux `systemd`** | `deploy/systemd/{ouroboros,ouroboros-edge}.service` | 共享 `ouroboros:ouroboros` 与 `UMask=0077`；`ouroboros.service` 默认启用 `-log-max-bytes 52428800 -log-max-backups 5` 并附 **`-modbus-listen 0.0.0.0:1502`**（非特权端口经 DNAT 转发 `:502`）、`-nats-listen 0.0.0.0:4222`、`-kafka-listen 0.0.0.0:9092`、`-mongo-listen 0.0.0.0:27017`、`-socks-listen 0.0.0.0:1080`、`-siem-*`、`-evidence-key-file`、`-mqtt-listen`、`-grpc-listen`、`-canary-key-file`、`-amqp-listen`、联邦与签名包托管注释示例，`ouroboros-edge.service` 配 `ExecReload=/bin/kill -HUP $MAINPID` 与远程签名拉取注释示例 |
| **Docker & Compose** | `deploy/Dockerfile`、`deploy/docker-compose.yml`、`deploy/prometheus/{prometheus,alerts}.yml` | Distroless `v8.1.0`（5 枚二进制 + 4 套预设，`USER 65532:65532`）；`ouroboros-edge` 与 `prometheus` 共享 `ouroboros` 回环；预留注释化的 **`-modbus-listen 0.0.0.0:1502`（端口 `"502:1502"` / `"1502:1502"`）**、`-nats-listen` (`4222:4222`)、`-kafka-listen` (`9092:9092`)、`-mongo-listen` (`27017:27017`)、`-socks-listen` (`1080:1080`)、`-siem-*`、`-evidence-key-file`、`-mqtt-listen` (`1883`)、`-grpc-listen` (`50051`)、`-canary-key-file`、`-amqp-listen`（5672）与签名策略包托管/拉取示例；**49 条告警规则（`29+10+10`）** |
| **Kubernetes Kustomize（7 份）** | `deploy/k8s/*.yaml` | Pod Security `restricted`、`subPath` 避开 `..data` 符号链接、`prepare-console-key` RAM `emptyDir` `0600` 密钥、镜像锁 `ouroboros:v8.1.0`、3 条默认全拒 `NetworkPolicy`，含 **`-modbus-listen` (`0.0.0.0:1502`，非 root `65532:65532` + `cap_drop: ALL`，经 Service 端口映射/DNAT 转发 `:502`)**、`-nats-listen` (`0.0.0.0:4222`)、`-kafka-listen` (`0.0.0.0:9092`)、`-mongo-listen` (`0.0.0.0:27017`)、`-socks-listen` (`0.0.0.0:1080`)、`-siem-*`、`-evidence-key-file`、`-mqtt-listen` (`1883`)、`-grpc-listen` (`50051`)、`-canary-key-file` 与 `-amqp-listen` 注释示例 |
| **多架构可复现发版** | `deploy/scripts/build-release.sh` | 默认 `VERSION=v8.1.0`，静态产出 5 枚二进制与确定性 `SHA256SUMS.txt` |

---

## 5. Modbus-TCP 工控诱饵、ATT&CK Navigator v4.5、NATS/OCI Registry 与 Prometheus 监控

- **纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy` 包 #40，v8.1.0 新增）**：开启 `-modbus-listen 0.0.0.0:1502`（映射标准 `:502`）后与 `/.env`（`MODBUS_PLC_ENDPOINT=plc.{domain}:502` + `MODBUS_UNIT_ID=1`，严格维持 16 枚令牌零轮转预算增量）及 K8s Secret（`modbus_plc_endpoint` / `modbus_unit_id`）形成 IT/OT 横向穿透诱捕闭环；经 `go/ast` 证明绝对零出站连接、7B MBAP 先检后配防 OOM（`ADU <= 260 B`）、9 项标准功能码 + 异常 PDU、写操作零反射、寄存器 `400..447` 与对象 `0x06` 幂等签发 Channel 42 令牌、`0x10` 反向跨通道验签后 `defer clear()`，联动 `#77 ouroboros_modbus_probes_total` 与 `#48 OuroborosModbusDecoyProbed`（详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)）。
- **纯 Go MITRE ATT&CK Navigator Layer v4.5 双端同构导出（v8.1.0 新增）**：离线第 13 格式 `ouroboros forensics -format attack-navigator`（`internal/forensics/navigator.go`）与在线第 23 号端点 `GET|HEAD /control/export/attack-navigator.json`（`internal/console/navigator.go`）100% 契约同构（`ouroboros-attack-navigator-v1`、`versions: {attack:"15", navigator:"4.5", layer:"4.5"}`、`domain: "enterprise-attack"`、`sorting: 3`、14 项冻结技术确定性计分 `1..100` 与 4 档色阶），在线端 6 阶安全管线、60 req/10s 零 goroutine 限流、弱 ETag 304、仅 `GET 200` 触发无锁 `store.RecordNavigatorExport()` 递增 `#78 ouroboros_navigator_exports_total` 并联动 `#49 OuroborosNavigatorExported` 与 Console UI `#exportNavigator`（详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)）。
- **NATS/OCI Registry v2、Apache Kafka、OASIS SARIF 2.1.0、MongoDB、自主 AI 画像、SOCKS5、虚拟补丁编译器、SIEM 与签名事件取证包**：开启 `-nats-listen`、`-kafka-listen`、`-mongo-listen`、`-socks-listen`、`-siem-format`/`-siem-url` 与 `-evidence-key-file` 即可无缝联动 C9 OCI Registry v2、`/control/export/sarif.json`、`/control/agent-profiles`、4 格式遏制编译与签名 `.tar.gz` 归档（详见对应专章手册）。
- **原生 JSONL 与 OCSF `2004`（`OCSFProductVersion = "v8.1.0"` + `unmapped.ja4`）**：`-log-format ocsf` 配合 `-log-max-bytes` / `-log-max-backups` 实现 24/7 `0600` 有界自动轮转，供 `ouroboros forensics`（**14 项冻结 ATT&CK / 31 规范协议 / 13 格式**）与 `ouroboros-bridge feedback` 消费。
- **Prometheus OpenMetrics 监控（98 族 / 104 序列 + 49 条告警）**：全面覆盖 Modbus-TCP 工控诱捕、ATT&CK Navigator v4.5 覆盖层导出审计、NATS 消息总线诱捕、OCI Registry v2 镜像仓库诱捕、Apache Kafka 事件总线诱捕、OASIS SARIF 2.1.0 导出审计、MongoDB 文档库诱捕、自主 AI 智能体实时检测、SOCKS5 横向诱捕、在线虚拟补丁导出、SIEM 投递/丢弃、取证包导出、全协议诱捕、Edge 签名策略包/突发分流/故障转移/Tarpit 与异步下沉指标。

---

## 6. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy` 包 #40 + `-modbus-listen` + Channel 42 + Core `#77` + 告警 `#48`）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`ouroboros forensics -format attack-navigator` 第 13 格式 + `GET|HEAD /control/export/attack-navigator.json` 第 23 号端点 + `#exportNavigator` + Core `#78` + 告警 `#49`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy` 包 #39 + `-nats-listen` `:4222` + Channel 40）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 纯 Docker Engine 5 路由收窄 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy` 包 #38 + `-kafka-listen` + Channel 39）与 OASIS SARIF 2.1.0 离线/在线同构主动防御导出（`ouroboros forensics -format sarif` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处 CSP 模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy` 包 #37 + `-mongo-listen` + Channel 38）与自主 AI 攻击智能体行为画像引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy` 包 #36 + `-socks-listen` + Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy` + `-mqtt-listen` + Channel 35）与 C8 AI 智能体认知陷阱（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + `-grpc-listen` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + `ouroboros-forge canary` + `-canary-key-file`）与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包、联邦托管与集群指挥面、边缘远程拉取**完整操作详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Apache Kafka、MongoDB Wire、Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **14 项冻结 ATT&CK / 31 规范协议 / 13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **78 + 20 = 98 指标族（104 序列）**、Console UI `OUROBOROS v8.1`、**49 条 Prometheus 告警**、`deploy/` 编排与 4 套预设详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五格式场景编译器、`diff` 与 `canary` 金丝雀生成器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 远程签名策略拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- 多协议 MTD 与 STIX 2.1 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `mitigate`、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `ouroboros-sim v8.1.0`（**35 项快测** + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- **40/40 有测 Go 包**架构详见 [系统架构与包契约](architecture.md)。
- 安全边界与 **50 个原生 Go `func Fuzz*`（跨 31 包）** 详见 [安全边界与合规](../SECURITY.md) 与 [主动防御评估体系](evaluation.md)。
