# Ouroboros（衔尾蛇）v8.1.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的企业级多协议动态目标（Polyglot MTD）主动防御循环蜜罐、ICS/OT 工业控制与云原生消息/镜像供应链诱捕、内网横向诱捕、零重构虚拟补丁、自主 AI 行为画像与标准威胁情报互操作闭环平台：纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`，第 40 包，Channel 42 `ChannelModbus` `"modbus"`，第 15 路解耦有线 / +SSH 16 路：`go/ast` 第 5 路静态证明绝对零出站拨号、先检 7B MBAP 头防 OOM `ADU <= 260B`、完整 9 项 Function Codes + 异常 PDU、`0x03 [400..447]` 48 寄存器大端 ASCII 幂等签发 Ch42 令牌块、`0x2B/0x0E` 7 项世界品牌化 Device ID 嵌入 `0x06 maint_tok=` 且 `PDU <= 249B`、`0x10` 跨通道反向兑现与 `defer clear()` 物理零化、零 `0x03` 输入反射、`Probe` 22 字段 / `engine.ModbusProbe` 21 字段零明文写字节、LIFO `defer`、`/.env` 保持 16 枚令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret 同步暴露、`-modbus-listen` 含非 root `:1502` 映射提示、`T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + 回兑 `T1078` 零误触 `T1530`/`T1610`）、MITRE ATT&CK Navigator Layer v4.5 离线/在线同构导出（Layer-0 `internal/forensics/navigator.go` 第 13 离线格式 `ouroboros forensics -format attack-navigator` + 第 23 号 Console 端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶安全管线 / `60 req/10s` 零 goroutine 限流 / 弱 ETag `304` / 仅 `GET 200` 触发无锁 `RecordNavigatorExport()`、官方 Layer v4.5 同构 Schema / 确定性 `score 1..100` / 4 档色阶 / 14 项冻结技术 / 零明文脱敏、Console UI `OUROBOROS v8.1` `#exportNavigator` + 27 张 `protoCards` + 7 大 CSP 模块）、NATS/JetStream 与 C9 OCI Registry v2、Apache Kafka 与 OASIS SARIF 2.1.0、MongoDB Wire 与自主 AI 行为画像、SOCKS5 与零重构虚拟补丁、Core 78 族 (84 序列) + Edge 20 族 (20 序列) = 98 族 / 104 总时间序列 OpenMetrics 与 49 条 Prometheus 告警、多格式实时 SIEM/SOAR 导出器、密码学签名事件取证归档包、全协议诱捕矩阵（42 通道 / 15 路解耦线缆诱饵 + SSH = 16 路 / C1..C9 HTTP 面 / 31 规范协议 / 27 协议卡 / 14 项冻结 ATT&CK）、50 个原生 Go Fuzz（跨 31 包）、31 包 81 项微基准及 35 项专项 CI/CD 回归闸门。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v8.1.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 .. v8.0` `scenario.json` 与 `/control/snapshot`、`/edge/stats`、`ouroboros-evidence-v1` 及历史 `container_api_registry_*` 日志保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v8.1.0`**，**40/40 Go 包测试全覆盖**，**7 个 Layer-0 纯 stdlib 叶包**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v8.1.0` | 核心主动防御循环蜜罐、**纯 Go Modbus-TCP ICS/OT 工控线缆诱饵（`internal/modbusdecoy`, 包 #40, Channel 42, `-modbus-listen`）**、**MITRE ATT&CK Navigator Layer v4.5 双端同构导出（离线第 13 格式 `ouroboros forensics -format attack-navigator` + 第 23 号端点 `GET|HEAD /control/export/attack-navigator.json`）**、NATS/JetStream 线缆诱饵与 C9 OCI Registry v2 蜜罐面、Apache Kafka 线缆诱饵与 OASIS SARIF 2.1.0 离线/在线导出、MongoDB Wire 诱饵与自主 AI 行为画像引擎、SOCKS5 代理诱饵、在线零重构虚拟补丁导出、实时多格式 SIEM/SOAR 导出器、密码学签名事件取证归档与离线验签 CLI（`verify-evidence`）、MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 全协议诱捕面、联邦签名包发布节点、集群指挥面、OASIS TAXII 2.1 只读服务端、部署安全自检（`ouroboros doctor`）与离线取证 CLI：**Console UI `OUROBOROS v8.1`（23 个强鉴权控制面端点 + `#exportNavigator` 一键导出 + 7 大严格 CSP 审计模块 + 27 张协议态势卡含「Modbus-TCP 工控诱饵」+ 31 规范协议 / 42 通道 / 14 项冻结 ATT&CK 纯 SVG 拓扑 + 杀伤链时间线 + 取证包与 SIEM 状态面板 + `#openTaxii` + `/control/cluster`）**；完整覆盖 Core OpenMetrics **78 族 / 84 序列**（含 `#77` Modbus / `#78` Navigator）、`ouroboros doctor` 默认期望 **78 族**（7+1 项自检）、**16 路非 HTTP 有线诱饵**（15 路解耦 + SSH）、多节点 HMAC 联邦网、24/7 轮转日志与 Webhook 重试、**42 通道** HoneyToken、`CampaignMeter`、OCSF `2004` (`v8.1.0`) / STIX 2.1 / Sigma v2 & IOC 导出与 SSE `/control/verdicts/stream` |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v8.1.0` | 预渗透到动态防御策略、零重构虚拟补丁与主动遏制规则编译（`mitigate`：`nginx` / `envoy` / `k8s-netpol` / `modsec` 4 目标、零正则白名单防注入、退出码 `0`/`1`/`2`、原子 `0644` 落盘或 `-` stdout）、联邦集群拓扑编译、策略漂移 CI 审计与签名分发包签发/验签器：完整涵盖 `mitigate`、`sign-bundle`、`verify-bundle`、`compile`（6 规则 `TruthGate` + `UAFG v1.0` + Edmonds-Karp 最小割 + `-nodes` `federation-mesh.json`）、`drift`、`diff -retire-out`、`preflight` 8 项闸门与 `feedback` 闭环 |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v8.1.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**：支持大小写不敏感 `Authorization: ApiKey`、`X-Vault-Token`/`X-Consul-Token` 提取（结合 SSE Stage 3(a) 无缝导流 `X-Agent-Token`/`X-A2A-Token` 至 C8/C9/Site）、远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新（`-policy-url`/`-policy-key-file`/`-policy-poll`）、Per-IP 突发自动分流（`BurstTracker`, `33.47 ns/op, 0 allocs`）、原生 HTTPS 终结 `-tls-listen`、16 节点 0-alloc 一致性哈希诱饵池（`17.51 ns/op`）、L3/L4 自适应 Tarpit（`<= 5s`）、`atomic.Pointer[Policy]` 热重载、`300s` 0-alloc 熔断器（`442.9 ns/op`）、`VerdictCache` + SSE 与回环 `/edge/{stats,metrics (20 族),reload}` |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v8.1.0` | 离线 **五格式**场景编译器、语义 Diff 工具与 **多格式离线金丝雀诱饵资产生成器**：支持 **`canary`** 子命令（调用 `internal/canary` 包 #32，确定性生成 `.env.production` / `kubeconfig.yaml` / `aws_credentials` / `docker_config.json` / `terraform.tfvars` / `ssh_config` / `architecture-canary.svg` 全 7 格式资产与 `canary-manifest.json`，支持 `-canary-key-file` 0600 共享密钥隔离与原子 `0644` 落盘），并完整保留 `compile`/`inspect`/`diff` 五格式摄入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）与 `scene.Compile()` `<= 32 KiB` 强检 |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v8.1.0` | 纯 Go 多 Worker 并发基准、**CI/CD 回归闸门**与 **5 原型 15 路解耦有线诱饵（+ SSH 16 路）+ C9 OCI Registry v2 自主攻击演练场**仿真器：支持 **`-gauntlet`**（`internal/adversary` 本地全真回环 5 原型 + **15 路解耦有线协议诱饵含 Modbus-TCP / NATS / Kafka / MongoDB / SOCKS5 / MQTT / gRPC / AMQP** + C9 OCI Registry v2 `.tar.gz` 解包 + C8 AI Agent Trap + Search/`T1530` + 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze` 输出 `ouroboros-gauntlet-v1` `v8.1.0` Text/JSON/Markdown 计分卡）以及默认全开 **35 项专项**（新增第 34 项 `-modbus=true` 与第 35 项 `-navigator=true`）并发快测与 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 回归闸门 |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐、ICS/OT 工业控制与云原生消息/镜像供应链诱捕、内网横向诱捕、零重构虚拟补丁、自主 AI 行为画像与标准威胁情报互操作闭环平台：包含 **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控线缆诱饵（`internal/modbusdecoy`, 包 #40, 第 5 路零出站拨号 AST 证明, Channel 42 `"modbus"`, 9 项 Function Codes + `0x03 [400..447]` Ch42 令牌块 + `0x2B/0x0E` 7 项世界品牌化 Device ID + `0x10` 跨通道反向回兑零化 + 零 `0x03` 反射）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（离线第 13 格式 `ouroboros forensics -format attack-navigator` + 在线第 23 号端点 `GET\|HEAD /control/export/attack-navigator.json` 6 阶管线 + Console UI `OUROBOROS v8.1` `#exportNavigator` / 27 卡 / 31 协议 + 98 族 OpenMetrics / 104 序列 + 49 条告警）**、NATS/JetStream 线缆诱饵与 C9 OCI Registry v2 蜜罐面、Apache Kafka 线缆诱饵与 OASIS SARIF 2.1.0 离线/在线导出、MongoDB Wire 文档库诱饵与自主 AI 攻击智能体行为画像引擎、SOCKS5 代理诱饵与零重构虚拟补丁编译器、实时多格式 SIEM/SOAR 导出器（`internal/siem`）、密码学签名事件取证归档包（`ouroboros-evidence-v1` 6/7 载荷冻结 + `ouroboros verify-evidence`）、MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 杀伤链时间线 / 7 格式离线金丝雀 / OASIS TAXII 2.1 / AMQP 0-9-1 / Search C7 / 签名策略分发包与集群指挥面 / 5 层攻击拓扑图谱 / 5 原型 15 路解耦有线演练场 / 云密钥控制面 C6 / LDAPv3 / Memcached / MySQL v10 / Docker Engine C5 / `ouroboros doctor` 7+1 项自检（78 族）/ 原生 TLS JA4 / WebSocket / `GET /mcp` SSE / 24/7 日志轮转与 Webhook 重试 / 多节点 HMAC 联邦网 / 认知摩擦与 AI 网关 / 离线 **14 项冻结 ATT&CK / 31 规范协议** 取证引擎 / Redis / PostgreSQL / SMTP / UDP DNS 与 Git/S3 迷宫 / 离线五格式场景编译器 / Fail-Open 边缘代理及生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描（SARIF 2.1.0 与 ATT&CK Navigator v4.5 导出面向主动防御运行期诱捕发现与 GitHub Code Scanning / DefectDojo / MITRE ATT&CK Navigator 互操作）。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实工控 PLC、真实 NATS/Kafka 消息总线、真实 OCI 镜像仓库、MongoDB 数据库、开放 SOCKS5 代理跳板、真实业务后端、公网 SIEM 代理中继、真实 MQTT/gRPC/AMQP/Search/Vault/目录/缓存/容器/邮件中继、真实推理模型或反击武器** | Modbus-TCP、NATS、Kafka、MongoDB 与 SOCKS5 诱饵均经 `go/ast` 静态证明**绝对零出站拨号**（绝不执行任何 `net.Dial*` / `http.Client`），Modbus-TCP 严格零真实 PLC 副作用、零跨连接状态污染、零 `0x03` 输入反射、`0x0F`/`0x10` 载荷 `defer clear()` 即时清零且 `Probe` 零明文写字节；NATS `PUB`/`HPUB` 与 Kafka `Produce` 均零持久化零扇出、C9 OCI Registry v2 严格只读（`GET`/`HEAD`）零写入；自主 AI 行为画像引擎纯内存零 LLM 确定性运行；虚拟补丁编译器全链路零正则严格白名单防注入；SIEM 导出器严格单向 Fail-Open 且禁重定向；取证包验证器强制 4 维反压缩炸弹上限；零 `os/exec`、演练场 100% 限于 `127.0.0.1:0`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v8.1.0）

### 1. v8.1.0 重大里程碑：纯 Go Modbus-TCP 工控线缆诱饵与 MITRE ATT&CK Navigator v4.5 双端导出
详见权威手册 **[Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](docs/modbus-and-attack-navigator.md)**：
- **支柱一：纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`，包 #40，Channel 42 `ChannelModbus` `"modbus"`，第 15 路解耦有线 / +SSH 16 路）**：仅导入 Go 1.22 stdlib 与 `internal/scene`，经 `go/ast` 第 5 路静态单测（`TestZeroOutboundDialingAndImportDAGAST`）证明**绝对零出站拨号**；`ReadFrame` 严格先读 7B MBAP 头校验 `ProtocolID == 0` 且 `2 <= Length <= 254`（ADU `<= 260B`）防 OOM；完整实现 9 项 Function Codes（`0x01`/`0x02`/`0x03`/`0x04`/`0x05`/`0x06`/`0x0F`/`0x10`/`0x2B(MEI 0x0E)`）与异常 PDU（`0x01`/`0x02`/`0x03`）；`0x03 [400..447]` 48 寄存器大端 ASCII 幂等签发 Ch42 维护令牌块（`"MAINT:" + tok`），`0x2B/0x0E` 返回 7 项世界品牌化 Device ID（`0x06` 嵌入 `"maint_tok=" + ch42Tok`，总 PDU `<= 249B`），`0x10` 内存扫描实现跨通道 HoneyToken 反向兑现并 `defer clear()` 物理零化，严禁在 `Probe`（22 字段）与 `engine.ModbusProbe`（21 字段）留存任何原始写字节且 `0x03` 绝不回显写入；严格 4 层 LIFO `defer`；`/.env` 保持 **16 枚** `MintLureToken` 零轮转预算增量并追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID`（K8s Secret 同步暴露）；`-modbus-listen`（非 root 部署使用 `:1502` 映射标准 `:502`）；精准 ATT&CK 映射 **`T1213`** + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + 回兑 `T1078`（零误触 `T1530`/`T1610`）；贯通 STIX `"modbus-decoy"`、Sigma `modbus_decoy`、Timeline `collection`、Core `#77 ouroboros_modbus_probes_total`、告警 `#48 OuroborosModbusDecoyProbed`、Fuzz #49 `FuzzModbusWireAndMBAP` 与 Bench #80 `BenchmarkModbusWireSession`（**`67.92 µs/op`**）。
- **支柱二：MITRE ATT&CK Navigator Layer Format v4.5 双端同构导出（`internal/forensics/navigator.go` + `internal/console/navigator.go`）**：Layer-0 离线第 **13** 格式 `ouroboros forensics -format attack-navigator`（`BuildAttackNavigatorLayer`/`RenderAttackNavigator`/`ValidateAttackNavigator`）+ 在线第 **23** 号 Console 端点 `GET|HEAD /control/export/attack-navigator.json`（6 阶安全管线、零 goroutine `60 req/10s` 限流、查询作用域弱 ETag `W/"attack-nav-v1-{qhash8}-{snapStamp}"` / `304`、零正则 `?campaign={id}` 校验、仅 `GET 200` 触发无锁 `Store.RecordNavigatorExport()`）；双端 100% 同构官方 Layer v4.5 Schema（`versions: {attack:"15", navigator:"4.5", layer:"4.5"}`、`domain: "enterprise-attack"`、`sorting: 3`、严格 ASCII 升序且仅限 14 项冻结 ATT&CK 技术、确定性 `score 1..100` 公式、4 档色阶 `#91cf60`/`#fee08b`/`#fc8d59`/`#d73027`、`comment <= 512B` 脱敏零明文密钥）；Console UI 升级 `OUROBOROS v8.1`（`#exportNavigator` 按钮、**27 张 `protoCards`**、**7 大 CSP 审计模块**）；贯通 Core `#78 ouroboros_navigator_exports_total`、告警 `#49 OuroborosNavigatorExported`、Fuzz #50 `FuzzForensicsAttackNavigatorRenderAndValidate` 与 Bench #81 `BenchmarkForensicsRenderAttackNavigator`（**`72.16 µs/op` / `87.94 MB/s`**）。

### 2. NATS/JetStream、C9 OCI Registry v2、Apache Kafka、SARIF 2.1.0、MongoDB Wire、自主 AI 画像、SOCKS5、虚拟补丁、SIEM 与签名取证包（v7.0.0–v8.0.0 奠基）
详见权威手册 **[NATS 与 OCI 镜像仓库诱饵手册](docs/nats-and-oci-registry.md)**、**[Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](docs/kafka-and-sarif-export.md)**、**[MongoDB 诱饵与自主 AI 画像手册](docs/mongodb-and-agent-profiler.md)**、**[SOCKS5 代理诱饵与零重构虚拟补丁手册](docs/socks5-and-virtual-patching.md)** 与 **[SIEM 导出与事件取证包手册](docs/siem-and-evidence-bundles.md)**：
- **纯 Go NATS/JetStream 线缆诱饵（`internal/natsdecoy`, 包 #39, Channel 40, `133.76 µs/op`）与 C9 OCI Container Registry v2 蜜罐面（`internal/site/registry_decoy.go`, Channel 41, `76.21 µs/op`）**：`go/ast` 零出站拨号、8KiB/64KiB 先检防 OOM、`SUB` 5 主题 Ch40、`PUB`/`HPUB` 零扇出；C5 -> C9 零冲突拆迁、固定时间戳 USTAR `.tar.gz < 2 KiB` 四重 SHA-256 100% 自洽。
- **纯 Go Apache Kafka 二进制线缆诱饵（`internal/kafkadecoy`, 包 #38, Channel 39, `93.29 µs/op`）与 OASIS SARIF 2.1.0 离线/在线同构导出（第 12 格式 + 第 22 端点 `/control/export/sarif.json` + `#exportSARIF`, `2.58 ms/op` / `89.36 MB/s`）**：`go/ast` 零出站证明、KIP-511 `ApiVersions`、9 大 API 与 Castagnoli CRC32-C RecordBatch v2；8 条规则 `OURO-001`..`OURO-008` + 14 ATT&CK + `ValidateSARIF`。
- **纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 零出站文档库诱饵（`internal/mongodecoy`, 包 #37, Channel 38, `130.52 µs/op`）与自主 AI 智能体行为画像引擎（`internal/engine/profile.go` + `/control/agent-profiles` + `#agentProfilerPanel` + `#72` 实时 gauge, `54.66 µs/op`）**：5 组加权确定性自主度评分（`AutonomousAgentThreshold=60`）、5 原型分类、机器节律分析与 `L0..L3` 自适应摩擦推荐。
- **纯 Go SOCKS5 (RFC 1928/1929) 零出站代理诱饵（`internal/socksdecoy`, 包 #36, Channel 37, `58.02 µs/op`）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `/control/mitigations`, `129.61 µs/op`）**：免改代码编译 `nginx` / `envoy` / `k8s-netpol`（IPv4/IPv6 + IMDS 阻断）/ `modsec`（`9900001+`）。
- **纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, Layer-0 stdlib, `15.81 µs/op` / `226.28 MB/s`）与密码学签名事件取证归档包（`ouroboros-evidence-v1` 6/7 冻结载荷, `3.33 ms/op` / `3.80 MB/s`）**：CEF:0 / RFC 5424+6587 Syslog / Splunk HEC / Elastic ECS 8.11.0；4 维反炸弹独立验签 `ouroboros verify-evidence`。

### 3. MQTT 3.1.1、C8 AI 认知陷阱、gRPC/h2c、时间线、金丝雀与 TAXII 2.1（v6.2.0–v6.4.0 奠基）
详见 **[MQTT 诱饵与 AI Agent 认知陷阱手册](docs/mqtt-and-agent-trap.md)**、**[gRPC 诱饵与杀伤链时间线手册](docs/grpc-and-timeline.md)** 与 **[离线金丝雀与 TAXII 2.1 手册](docs/canary-and-taxii2.md)**：
- **MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, Channel 35，`87.38 µs/op`）与 C8 AI Agent 认知陷阱（Channel 36，7 规范路由，`75.50 µs/op`）**：零明文密码存储、§4.7.2 `$SYS` 隔离、零 C2 中继；A2A 0.2.5 + OpenAPI 3.1.0 + 自适应膨胀 `/llms-full.txt` + `X-Agent-Token`/`X-A2A-Token`。
- **gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, Channel 34，`63.54 µs/op`）与同构时间线（`ouroboros-timeline-v1`，`210.04 µs/op`）**：9 规范杀伤链阶段（含 Modbus-TCP / NATS / OCI Registry / Kafka / MongoDB `collection` 与 SOCKS5 `lateral_movement` idx 5 地板），贯通离线 `forensics -format timeline|timeline-json` 与在线 `GET /control/timeline`。
- **7 格式离线金丝雀生成器（`internal/canary`, Channel 33，`326.61 µs/op`）与 OASIS TAXII 2.1 只读服务端（`GET /control/taxii2/*`，`257.99 µs/op`）**。

### 4. AMQP 0-9-1、合成搜索集群 C7、签名策略分发闭环与联邦集群指挥面（v6.0.0–v6.1.0 奠基）
详见 **[AMQP 与搜索集群诱饵手册](docs/amqp-and-search-decoys.md)** 与 **[签名策略分发与集群指挥面手册](docs/signed-bundles-and-cluster-plane.md)**：
- **AMQP 0-9-1 诱饵（`internal/amqpdecoy`, Channel 31，`88.49 µs/op`）与 C7 搜索集群诱饵（Channel 32，`35.59 µs/op`）**：双端 `Authorization: ApiKey` 提取与全栈 **14 项冻结 MITRE ATT&CK**。
- **签名策略分发包（`internal/bundle`, `32.20 µs/op`）与边缘防回滚热更新（`41.26 µs/op`）**：`GET /federation/bundle` 前置 HMAC + `SIGHUP` 热重载、`GET /control/cluster`（含 `siem` 实时状态）与 `ouroboros doctor` 第 8 项 `signed_bundle_audit`。

### 5. 5 原型 15 路解耦有线演练场、Console UI v8.1、98 族 OpenMetrics 与 31 包 81 项实测基准
详见 **[自主攻击演练场与攻击拓扑图谱手册](docs/adversarial-gauntlet-and-graph.md)** 与 **[量化性能基准报告](docs/benchmarks.md)**：
- **自主攻击智能体 5 原型 15 路解耦有线诱饵（+ SSH 16 路）+ C9 OCI Registry v2 对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：100% 本地回环拉起全栈组件与 **全部 15 路解耦有线协议诱饵（含第 15 路 Modbus-TCP ICS/OT）** + C9 OCI Registry v2 + Mock Prod Origin + 离线 `forensics.Analyze`。v8.1.0 真机实测：**`110.35 ms`**、**`Grade = A+`**、`AttackRecall = 1.0000`、`BenignFPR = 0.0000`、`FailOpenRecoveryRate = 1.0000 (3/3)`、`CrossProtocolAttributionRate = 1.0000 (15/15)`、`MTTD = 1.18 ms`、`MTTC = 10.07 ms`、覆盖 **13 项 ATT&CK** 与 **33 实兑通道（新增 `modbus`）**、`BenchmarkAdversaryScorecardRender` **`142.50 µs/op`**。
- **Console UI `OUROBOROS v8.1`、98 族 OpenMetrics（104 序列）与 49 条告警**：严格 SHA-256 CSP、**7 大高敏感前端模块零 `innerHTML`/零 `.style.`/`page.html` 零外链静态审计**；**23 个强鉴权控制面端点**（18 核心含第 23 端点 `GET|HEAD /control/export/attack-navigator.json` 与 `GET|HEAD /control/export/sarif.json`、`GET|HEAD /control/agent-profiles`、`GET|HEAD /control/mitigations`、`GET|HEAD /control/incident-bundle.tar.gz` + 5 TAXII 2.1）、`#exportNavigator` 一键下载 ATT&CK Navigator v4.5、`#agentProfilerPanel` 实时/离线同构画像面板、`#openMitigations` 虚拟补丁抽屉、一键导出 SARIF 2.1.0 与下载取证包、`#siemStatusPanel`、**7 大主导航视图**、**27 张协议态势卡（新增「Modbus-TCP 工控诱饵」）**、**31 规范协议 / 42 通道 / 14 ATT&CK** 纯 SVG 攻击拓扑（`345.59 µs/op`）、Core **78 族 / 84 序列**（`StoreMetricsSnapshot` **`43.75 µs/op`**）+ Edge **20 族 / 20 序列**（`2.26 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **49 条告警规则（29+10+10）**。
- **全仓 40/40 有测 Go 包、50 Fuzz（跨 31 包）、31 包 81 项微基准与 `ouroboros-sim` 35 项快测**：4 项核心热路径严格 `0 allocs`（`EdgeSelectDecoy` `17.51 ns/op`、`EdgeBurstObserve` `33.47 ns/op`、`FederationMerge` `50.16 ns/op`、`EdgeBreakerAllowDivert` `442.9 ns/op`）；`ouroboros-sim v8.1.0` 全开 **35 项专项（含 `-modbus` 与 `-navigator`）** 100% 通过（**`352.35 ms`、`4,722.61 req/s`、`avg_est_adcr = 4,581.67×`**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 离线金丝雀窃取 + 5 原型 15 路有线 & C9 演练智能体)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (C9 OCI Registry v2 / C8 Agent Trap / Search C7 / Vault/Consul/etcd / Docker C5 / Cloud IMDS & K8s / AI)"]
        W2["Worker B (离线 7 格式金丝雀回兑 / X-Agent-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker C (Modbus-TCP / NATS / Kafka / MongoDB / SOCKS5 / MQTT / gRPC / AMQP / SSH / Redis / PG / MySQL / LDAP / Memcached / SMTP / DNS)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线场景/策略/虚拟补丁编译、金丝雀生成、签名分发与 Doctor 自检层 (v8.1.0)"]
        BR["ouroboros-bridge v8.1.0 (compile / mitigate 4格式 / preflight / drift / sign-bundle / verify-bundle)"]
        FG["ouroboros-forge v8.1.0 (5格式编译 + diff + canary 7格式离线金丝雀 internal/canary)"]
        DOC["ouroboros doctor v8.1.0 (默认7项 + 可选第8项 signed_bundle_audit, 78族 + 防SSRF)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理与零重构网关遏制: ouroboros-edge v8.1.0 / Nginx / Envoy / K8s NetPol / ModSec"]
        EP["4阶段管线 + ApiKey 提取 + BundlePuller 防回滚热更新 + BurstTracker + 16节点池 + Tarpit"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 20族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Breaker 熔断 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v8.1.0 核心引擎 (Go 1.22 纯标准库 · 40/40 有测包 · 7 个 Layer-0 叶包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / C9 OCI Registry v2 / C8 Agent Trap / C7 Search / C6 云密钥面 / C5 Docker 5路由 / WS / MCP SSE"]
        D["16路非HTTP有线诱捕面 (15路解耦含 -modbus-listen/-nats-listen/-kafka-listen/-mongo-listen/-socks-listen 零出站 + SSH)"]
        FED["联邦网与签名包发布 Hub (-fed-listen / -bundle-file + SIGHUP 热重载 + Peer 健康追踪)"]
        S["确定性世界 (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 42通道 HoneyToken)"]
        E["因果引擎与自主 AI 画像 (三级锁序 / RecordModbusProbe / 无锁 navigatorExports / 认知摩擦 L0-L3 / 42通道归因)"]
        SIEM["实时 SIEM/SOAR 导出器 (internal/siem 包 #35, CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0, 6协议)"]
        C["回环控制与 Console UI v8.1 :8081 (23端点含 attack-navigator.json + 78族 + 7 CSP模块 + 27协议卡 + 31规范协议)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe (LIFO defer)"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E -->|"锁外 OnEvent → Fail-Open 1024队列"| SIEM
        SIEM -.->|"SetSIEMStatsProvider (零 DAG 耦合)"| C
        FED -->|"ClusterSummary + Bundle 元数据"| C
        E --> C
    end

    subgraph Sinks["ATT&CK Navigator v4.5 / SARIF 2.1.0 / SIEM / 虚拟补丁网关 / 取证验签 / Prometheus / TAXII 2.1 / CI"]
        PROM["Prometheus + 49条告警规则 (98族/104序列 共享回环 Scrape, 含 #48/#49)"]
        J["24/7 自动轮转日志 -log (0600, JSONL|OCSF v8.1.0) & Signed Webhook v2"]
        FOR["ouroboros forensics (13格式含 attack-navigator/sarif/SIEM/bundle) & ouroboros verify-evidence (0/1/2)"]
        TIP["MITRE ATT&CK Navigator v4.5 / GitHub Code Scanning / SIEM & 生产网关 (Splunk / Elastic / Nginx / Envoy)"]
        SIM["ouroboros-sim v8.1.0 (35项快测含 -modbus/-navigator + -gauntlet 15路有线演练场 + 50 Fuzz + 81 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"signed-bundle.json (ouroboros-bundle-v1)"| FED
    BR -->|"mitigate 零重构遏制配置 (nginx/envoy/k8s-netpol/modsec)"| TIP
    FED -->|"GET /federation/bundle (前置HMAC鉴权 + ETag 304)"| EP
    FG -->|"scene.Compile 强检 scenario.json + 7格式离线金丝雀 (Ch 33)"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略/签名包 + 实时78族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"16路非HTTP有线协议 (含 5 路 AST 零出站证明诱饵)"| D
    EP -->|"L3/L4 与突发静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"异步日志 + 退避 Webhook"| J
    J -->|"离线流式取证 / ATT&CK Navigator v4.5 / SARIF / SIEM / 签名取证包"| FOR
    SIEM -->|"udp/tcp/tls/http/https/file 实时推送"| TIP
    C -->|"attack-navigator.json + sarif.json + agent-profiles + mitigations + incident-bundle.tar.gz + TAXII 2.1"| TIP
    C -->|"console_live 签名 .tar.gz → 独立验签"| FOR
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"35项快测 + 5原型15路有线 & C9 回环对抗 + 离线取证计分卡"| EP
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v8.1.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v8.1.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告（含 Console UI v8.1 自主 AI 画像离线同构投影、纯 SVG 攻击拓扑与时间线）

```bash
./ouroboros demo -out observation.html
```

### 3. 启动启用 Modbus-TCP 工控、NATS/JetStream、C9 OCI Registry v2、Apache Kafka、MongoDB Wire、SOCKS5 零出站诱饵与实时 SIEM/SOAR 的全协议节点

```bash
umask 077
openssl rand -hex 32 > ./console.key
openssl rand -hex 32 > ./fed.key
openssl rand -hex 32 > ./bundle.key
openssl rand -hex 32 > ./canary.key
openssl rand -hex 32 > ./siem.token
openssl rand -hex 32 > ./evidence.key
chmod 0600 ./console.key ./fed.key ./bundle.key ./canary.key ./siem.token ./evidence.key

# 生成全部 7 种离线金丝雀诱饵资产 + canary-manifest.json（绝不落盘密钥）
./ouroboros-forge canary -scenario config/presets/k8s-platform-ops.json \
  -format all -campaign k8s-jumpbox-q4 -canary-key-file ./canary.key \
  -out ./out/canaries -json > ./out/canary-manifest-preview.json

# 编译预渗透产物、生成零重构虚拟补丁（nginx/envoy/k8s-netpol/modsec）并签发/验签策略包
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json -nodes dmz-node-a,dmz-node-b -out ./out/defense
./ouroboros-bridge mitigate -in ./out/defense -format nginx -decoy-upstream 127.0.0.1:8080 -out ./out/mitigation-nginx.conf
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json

# 上线前执行全套 8 项安全与 OpSec 自检（默认期望 78 族指标）
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file ./console.key -fed-key-file ./fed.key \
  -bundle-file ./out/signed-bundle.json -bundle-key-file ./bundle.key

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
  -socks-listen 127.0.0.1:1080 \
  -mongo-listen 127.0.0.1:27017 \
  -kafka-listen 127.0.0.1:9092 \
  -nats-listen 127.0.0.1:4222 \
  -modbus-listen 127.0.0.1:1502 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key \
  -canary-key-file ./canary.key \
  -siem-format ecs \
  -siem-url file:///tmp/ouroboros-ecs.ndjson \
  -evidence-key-file ./evidence.key \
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

启动后可立即执行实时回环探测验证 **78 族** OpenMetrics 与 **`421 StrictAuthority`**，一键导出官方 **MITRE ATT&CK Navigator Layer v4.5** 覆盖层、OASIS SARIF 2.1.0 主动防御报告、拉取自主 AI 行为画像、在线导出零重构虚拟补丁或签名事件取证归档包：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json

# HEAD 预检与 GET 导出 MITRE ATT&CK Navigator v4.5 覆盖层（第 23 端点，支持 ?campaign= 与弱 ETag 304，仅 GET 200 递增 #78）
curl -I -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/attack-navigator.json"
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/attack-navigator.json" -o ./ouroboros-attack-navigator.json

# HEAD 预检与 GET 导出 OASIS SARIF 2.1.0 报告（第 22 端点，支持 ?campaign= 与弱 ETag 304，仅 GET 200 递增 #74）
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/sarif.json" -o ./ouroboros-active-defense.sarif.json

# 拉取自主 AI 攻击智能体行为画像（第 21 控制面端点，支持 ?campaign= 与弱 ETag 304）
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/agent-profiles" | jq '.summary'

# 在线拉取零重构虚拟补丁配置 (nginx|envoy|k8s-netpol|modsec，支持 ETag 304，仅 GET 200 递增 #70)
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/mitigations?format=k8s-netpol" -o ./live-netpol.yaml

# 下载在线签名事件取证归档包 (仅 GET 递增 #68) & 独立离线防炸弹强验签
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  http://127.0.0.1:8081/control/incident-bundle.tar.gz -o ./incident-live.tar.gz
./ouroboros verify-evidence -bundle ./incident-live.tar.gz -key-file ./evidence.key -require-signed -json
```

终端同时打印仅限本机访问的 **Console UI `OUROBOROS v8.1`** 链接（含顶栏「导出 ATT&CK Navigator」按钮 `#exportNavigator`、「导出 SARIF 2.1.0」按钮 `#exportSARIF`、「自主 AI 攻击智能体行为画像」面板 `#agentProfilerPanel`、「虚拟补丁导出」抽屉按钮 `#openMitigations`、「下载取证包 (.tar.gz)」按钮、「SIEM / SOAR 实时转发状态」面板、「杀伤链时间线」Tab、「联邦集群与策略面」面板、纯 SVG 5 层 **31 协议**攻击拓扑图谱、**27 张协议态势卡（新增「Modbus-TCP 工控诱饵」）**、`#openTaxii` TAXII 2.1 只读抽屉、STIX/Sigma/IOC 一键导出与 **78 族 / 84 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 离线 ATT&CK Navigator v4.5 / SARIF 2.1.0 / 虚拟补丁编译、35 项快测、5 原型 15 路演练场、50 Fuzz 与 81 基准

```bash
# 1) 离线导出 MITRE ATT&CK Navigator Layer v4.5（第 13 格式）、OASIS SARIF 2.1.0（第 12 格式）、SIEM 与签名取证包
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format attack-navigator -out ./attack-navigator-offline.json
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format sarif            -out ./ouroboros-offline.sarif.json
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format ecs              -out ./events.ecs.ndjson
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format bundle -evidence-key-file ./evidence.key -out ./incident-offline.tar.gz
./ouroboros verify-evidence -bundle ./incident-offline.tar.gz -key-file ./evidence.key -require-signed

# 2) 离线零重构虚拟补丁编译（支持 DefensePlan / Policy JSON / 渗透报告 + 可选 -verdicts iocs.json）
./ouroboros-bridge mitigate -in ./out/defense -format nginx      -out ./mitig-nginx.conf
./ouroboros-bridge mitigate -in ./out/defense -format envoy      -out ./mitig-envoy.yaml
./ouroboros-bridge mitigate -in ./out/defense -format k8s-netpol -namespace prod-edge -out ./mitig-netpol.yaml
./ouroboros-bridge mitigate -in ./out/defense -format modsec     -out ./mitig-modsec.conf

# 3) 自主攻击智能体 5 原型 15 路解耦有线诱饵（含 Modbus-TCP）+ C9 OCI Registry v2 对抗演练场
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 4) v8.1.0 全栈 35 项专项快测并发回归（含 -modbus=true / -navigator=true）与 CI/CD 基线闸门
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 5) 40/40 包竞态回归、31 包 81 项微基准与新增 Fuzz #49/#50（全仓共 50 个原生 Go func Fuzz* 跨 31 包）
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...
go test -fuzz=FuzzModbusWireAndMBAP -fuzztime=5s ./internal/modbusdecoy
go test -fuzz=FuzzForensicsAttackNavigatorRenderAndValidate -fuzztime=5s ./internal/forensics
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`（保持 16 枚令牌并追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID`、`NATS_URL`、`KAFKA_SASL_PASSWORD`/`MONGODB_URI`/`SOCKS5_PROXY`）、`/.git/config`、深度 `/.git/*`、循环 `/s3/{bucket}`、`/openapi.json`、C9 OCI Registry v2 五组路由、C8 AI Agent 认知陷阱 7 路由、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、Docker Engine C5 五路由、Vault/Consul/etcd v3 云密钥控制面 C6 12 端点、Search 搜索集群诱饵 C7 5 类端点、`/graphql` 内省、云 IMDS/K8s（含 `modbus_plc_endpoint`/`modbus_unit_id`/`nats_url`/`oci_registry_url`/`oci_registry_token`）、合成 AI 网关 `/v1/{models,chat/completions,files}` 与 `/api/v1/rag/*`）或自定义诱饵（对应 SARIF 规则 `OURO-008`）。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie；覆盖全部 **42 通道** `1..42`，新增 Channel 42 `modbus`；对应 SARIF 规则 `OURO-007`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、Modbus-TCP/NATS/OCI Registry/Kafka/MongoDB/SOCKS5/C8/MQTT/gRPC/AMQP/Search/Vault/Consul/etcd/Container API/GraphQL/Git/S3/云元数据/SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP/DNS/MCP 异常探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站，实时经 `Options.OnEvent` 推送至异步 SIEM；对应 SARIF 规则 `OURO-006`）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST（含 `X-Agent-Token`/`X-A2A-Token`/`X-API-Key`/`Authorization: Bearer`）或 **16 路非 HTTP 有线诱饵**（含 Modbus-TCP `0x10` 反向回兑、NATS `CONNECT`/`PUB`/`HPUB`、Kafka SASL PLAIN/SCRAM、MongoDB SASL 与 SOCKS5 RFC 1929）/ OCI Registry / Search / Vault / Consul / etcd / WebSocket / Container API / MCP / GraphQL / AI Gateway 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag` 及离线金丝雀 Channel 33 首兑自动入账；对应 SARIF 规则 `OURO-005`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、`container_escape_attempt`、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更；对应 SARIF 规则 `OURO-004`）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/C9/C8/C7/C6/C5/WS/AI ↔ **16 路非 HTTP 有线协议**跨协议兑现），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain`、显著抬升 `AutonomyScore` 触发自主 AI 告警 `#43`（与 SARIF `OURO-001` / `OURO-003`）、在 Console UI v8.1 攻击拓扑图谱与杀伤链血缘时间线高亮，并支持一键导出 ATT&CK Navigator v4.5、SARIF 2.1.0、虚拟补丁与签名取证包。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，触发 `FrictionCognitiveTrap`（同步放大 `/llms-full.txt` 摩擦膨胀）并同步联邦免疫、自主 AI 画像 `deep_loop_engaged` 与 SARIF 规则 `OURO-002`。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v8.1.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker 演练 HTML（含 Console UI v8.1 离线同构自主 AI 行为画像、纯 SVG 攻击拓扑、杀伤链血缘时间线与集群视图） | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、`-modbus-listen` 地址、日志轮转与引擎限额合法性 | `-scenario`、`-modbus-listen`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| `ouroboros doctor` | 执行默认 7 项 + 可选第 8 项 `signed_bundle_audit` 部署安全、OpSec、密钥、TLS、策略、签名包与回环 Console（**78 族**）审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、`-bundle-file`、`-bundle-key-file`、`-live-console`、`-json` |
| `ouroboros serve` | 启动全协议 HTTP（含 C9/C8/C7/C6/C5）/TLS JA4/**16 路非 HTTP 有线诱捕面（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen` 与 `-socks-listen` 五路 AST 零出站诱饵）**、多节点 HMAC 联邦与签名包托管、离线金丝雀验签、实时多格式 SIEM/SOAR 导出（`-siem-*`）、签名事件取证包签发（`-evidence-key-file`）、**Console UI `OUROBOROS v8.1` 回环台（23 端点含 `/control/export/attack-navigator.json` + 78 族 `/control/metrics` + 27 协议卡 + 31 规范协议）**与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`、`-tls-listen`/`-tls-cert`/`-tls-key`、**16 路有线 `-*-listen`（含 `-modbus-listen`）**、`-fed-*`/`-node-id`/`-bundle-*`、`-canary-key-file`、`-siem-format`/`-siem-url`/`-siem-token-file`/`-siem-index`、`-evidence-key-file`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v8.1.0`）日志、执行 **14 项冻结 MITRE ATT&CK / 31 规范协议（含 `modbus` / `nats` / `registry`）**映射，并导出 **13 种确定性格式**（新增 MITRE ATT&CK Navigator v4.5 `attack-navigator` 与 OASIS SARIF 2.1.0 `sarif`，`bundle` 保持 6/7 冻结载荷不变）（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv\|timeline\|timeline-json\|sarif\|attack-navigator\|cef\|syslog\|splunk-hec\|ecs\|bundle`（默认 `markdown`）、`-campaign <id>`、`-siem-index <idx>`、`-evidence-key-file <file>`、`-out <file\|->`（默认 `-`） |
| `ouroboros verify-evidence` | 独立零信任防炸弹验证 `ouroboros-evidence-v1` `.tar.gz` 事件取证归档包（32 MiB/64 文件/16 MiB/64 MiB 上限、仅 `TypeReg`、严格 JSON、恒定时间 HMAC-SHA256 与逐文件 SHA-256；严格退出码 `0`/`1`/`2`） | `-bundle <file.tar.gz>`（必填）、`-key-file <file>`（`0600`, `32..128 B`）、`-require-signed`、`-json` |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）、语义 `diff` 与 **7 格式离线金丝雀资产生成 `canary`**（`v8.1.0`） | `compile`/`inspect`/`diff`/`canary`/`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v8.1.0`：远程签名策略防回滚热更新、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 `-tls-listen`、多诱饵池 `1..16`、L3/L4 自适应 Tarpit 与 **20 族** `/edge/metrics`） | `-listen`..`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（`-nodes` 联邦拓扑）、零重构虚拟补丁编译 `mitigate`（4 格式 `nginx`/`envoy`/`k8s-netpol`/`modsec`，退出码 `0`/`1`/`2`）、`diff -retire-out`、8 项 `preflight`、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 与遥测 `feedback`（`v8.1.0`） | `compile`/`mitigate`/`diff`/`preflight`/`drift`/`sign-bundle`/`verify-bundle`/`feedback`/`version` |
| `ouroboros-sim` | 运行 5 原型 **15 路解耦有线诱饵（含 Modbus-TCP）+ C9 OCI Registry v2** 自主攻击演练场（`-gauntlet`），或默认全开 **35 项专项（新增 `-modbus=true` / `-navigator=true`）**并发回归与 CI/CD 基线回归闸门（`v8.1.0`） | `-gauntlet`..`-gauntlet-seed`；默认快测参数 `-scenario`..`-registry`、**`-modbus`、`-navigator`**、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航（共 48 份 `.md`）

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v8.1.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、**5 路 AST 零出站拨号静态证明（Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5）**、ATT&CK Navigator v4.5 6 阶安全管线与脱敏约束、C9 OCI Registry v2 零反射与 SHA-256 自洽、凭据内存清零、Console UI v8.1 **7 大模块 CSP 审计**、OpenMetrics **98 族（104 序列）**低基数红线与全仓 **50 个原生 Go `func Fuzz*`（跨 31 包）** 验证。 |
| [docs/modbus-and-attack-navigator.md](docs/modbus-and-attack-navigator.md) | **v8.1.0 权威技术手册**：纯 Go Modbus-TCP ICS/OT 工控线缆诱饵（`internal/modbusdecoy`, 包 #40, Channel 42 `ChannelModbus`, 9 项 Function Codes + `0x03 [400..447]` + `0x2B/0x0E` 7 项 Device ID + `0x10` 反向回兑与 `clear()` + 零出站 AST 证明 + `#77` / `#48`）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（离线第 13 格式 `-format attack-navigator` + 第 23 号端点 `GET\|HEAD /control/export/attack-navigator.json` 6 阶管线 + `#exportNavigator` + `#78` / `#49`）。 |
| [docs/nats-and-oci-registry.md](docs/nats-and-oci-registry.md) | v8.0.0 权威技术手册：纯 Go NATS/JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39, Channel 40, `INFO`/`CONNECT` 清零/`SUB` 5 主题/`PUB`/`HPUB` 零扇出 + 零出站 AST 证明）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41, C5 -> C9 零冲突拆迁 + 固定时间戳 USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）。 |
| [docs/kafka-and-sarif-export.md](docs/kafka-and-sarif-export.md) | v7.3.0 权威技术手册：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38, Channel 39, 9 API + KIP-511 + CRC32-C RecordBatch v2 + 零出站 AST 证明）与纯 Go OASIS SARIF 2.1.0 离线/在线同构主动防御导出（`ouroboros forensics -format sarif` + 第 22 端点 `GET\|HEAD /control/export/sarif.json` + `#exportSARIF`）。 |
| [docs/mongodb-and-agent-profiler.md](docs/mongodb-and-agent-profiler.md) | v7.2.0 权威技术手册：纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy`, 包 #37, Channel 38, 零出站连接 AST 证明）与纯 Go 自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET\|HEAD /control/agent-profiles` + 第 7 处 CSP 模块 `#agentProfilerPanel`）。 |
| [docs/socks5-and-virtual-patching.md](docs/socks5-and-virtual-patching.md) | v7.1.0 权威技术手册：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, Channel 37, 零出站拨号 AST 证明）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET\|HEAD /control/mitigations` + 第 6 处 CSP 模块）。 |
| [docs/siem-and-evidence-bundles.md](docs/siem-and-evidence-bundles.md) | v7.0.0 权威技术手册：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, Layer-0 stdlib）与纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET\|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）。 |
| [docs/mqtt-and-agent-trap.md](docs/mqtt-and-agent-trap.md) | v6.4.0 权威技术手册：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, Channel 35 `ChannelMQTT`）与纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）。 |
| [docs/grpc-and-timeline.md](docs/grpc-and-timeline.md) | v6.3.0 权威技术手册：纯 Go gRPC / HTTP/2 Cleartext (h2c) 线缆级诱饵（`internal/grpcdecoy`, Channel 34 `ChannelGRPC`）与离线/在线同构攻击杀伤链及 HoneyToken 血缘时间线（`ouroboros-timeline-v1`）。 |
| [docs/canary-and-taxii2.md](docs/canary-and-taxii2.md) | v6.2.0 权威技术手册：纯 Go 多格式离线金丝雀诱饵资产生成器（`internal/canary`, Channel 33）与纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）。 |
| [docs/amqp-and-search-decoys.md](docs/amqp-and-search-decoys.md) | v6.1.0 权威技术手册：纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, Channel 31）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` + 双端 `Authorization: ApiKey`）与 MITRE #14 `T1530`。 |
| [docs/signed-bundles-and-cluster-plane.md](docs/signed-bundles-and-cluster-plane.md) | v6.0.0 权威技术手册：纯 Go 零依赖签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1`）、联邦签名包托管与集群指挥面（`GET /federation/bundle`、`GET /control/cluster`）及边缘防回滚热更新。 |
| [docs/adversarial-gauntlet-and-graph.md](docs/adversarial-gauntlet-and-graph.md) | v5.3.0 权威技术手册：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，现演进至 15 路解耦有线诱饵 + C9）与 Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（现演进至 31 协议 / 42 通道 / 14 ATT&CK）。 |
| [docs/secrets-plane-and-drift.md](docs/secrets-plane-and-drift.md) | 云密钥控制面、Edge 突发分流与 Bridge 漂移手册：Vault/Consul/etcd v3 云密钥控制面合成诱饵（12 端点、通道 `28..30`、`T1555.006`）、`ouroboros-edge` Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移 CI 审计。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面、工控、目录/缓存、文档库、消息总线与邮件凭据诱捕手册：Modbus-TCP ICS/OT、NATS/JetStream、Apache Kafka Broker、MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1)、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、RFC 4511 LDAPv3 与 Memcached ASCII。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | MySQL、容器 API 与 Doctor 自检权威手册：MySQL Protocol v10 诱饵、纯 Docker Engine 5 路由容器逃逸诱捕面 C5（OCI Registry v2 已独立升级至 C9）与 `ouroboros doctor` 部署安全与 OpSec 自检审计引擎（默认期望 **78 族**）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v8.1.0` 权威指南：远程签名策略拉取与 `StrictGreater` 防回滚热更新、Per-IP 突发自动分流、`Authorization: ApiKey` 提取、原生 `-tls-listen`、多诱饵池、L3/L4 Tarpit 与 **20 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v8.1.0` 权威指南：5 格式离线摄入、`ouroboros-forge diff` 语义对比与 `ouroboros-forge canary` 7 格式离线金丝雀资产生成。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v8.1.0` 权威指南：`mitigate` 零重构虚拟补丁编译、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 漂移审计与 `ouroboros-sim` 全开 **35 项专项快测（含 `-modbus` / `-navigator`）+ `-gauntlet` 15 路有线演练场及回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、`GET /federation/bundle` 签名包托管、认知摩擦与 AI 网关/RAG、**14 项冻结 MITRE ATT&CK / 31 规范协议（含 `modbus` / `nats` / `registry`）** + **13 种 `forensics` 格式（含 MITRE ATT&CK Navigator v4.5 `attack-navigator`、OASIS SARIF 2.1.0 `sarif`、4 种 SIEM 与 6/7 冻结 `bundle`）**及 `verify-evidence`。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2 / IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v8.1.0 可观测性与编排手册**：`/control/metrics`（**78 族 84 序列**）、`/edge/metrics`（**20 族 20 序列**）、**Console UI `OUROBOROS v8.1`（23 控制面端点、7 处 CSP 模块、27 协议卡、31 协议图谱）**、`deploy/` 生产编排（**49 条 Prometheus 告警**，含非 root `-modbus-listen 0.0.0.0:1502`）、`ouroboros doctor`（78 族）与 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v8.1.0 量化基准报告**：实测硬件元数据、可复现命令、**31 包 81 项微基准**（含 `BenchmarkModbusWireSession` **`67.92 µs/op`** 与 `BenchmarkForensicsRenderAttackNavigator` **`72.16 µs/op` / `87.94 MB/s`**）、`ouroboros-sim v8.1.0` 全开 **35 项快测**实测（`4,722.61 req/s`、`ADCR = 4,581.67×`）与 **`-gauntlet` 真机实测（`110.35 ms`、`Grade = A+`、15/15 线缆诱饵、33 通道）**。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包与第 40 包 `internal/modbusdecoy`）**与严格无环 Import DAG、三级锁序与 LIFO 停机顺序、Console UI v8.1（23 控制面端点）、**98 族 OpenMetrics（104 序列）**与 OCSF `2004` (`v8.1.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**42 通道** 4 形态 HoneyToken、认知摩擦自适应、自主 AI 行为画像闭环、**C1..C9** 全协议诱捕路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-modbus-listen` 与非 root `:1502` 映射、`forensics -format attack-navigator`、`-nats-listen`、`-kafka-listen`、`forensics -format sarif`、`-mongo-listen`、`-socks-listen`、`ouroboros-bridge mitigate`、`-siem-*`、`-evidence-key-file` 与 `verify-evidence`）、4 套预设、`deploy/` 编排与 `v1.0..v8.0 -> v8.1.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、自主度评分校准（`ARTEX-01 67` vs `SCAN-02 5`）、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v8.1.0` **35 项快测 + 5 原型 15 路 `-gauntlet` 演练场**、**31 包 81 项微基准**与全仓 **50 个原生 Go `func Fuzz*`（跨 31 包）** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v8.1.0 全量落地矩阵**（含纯 Go Modbus-TCP 工控诱饵与 MITRE ATT&CK Navigator v4.5 双端导出已交付于 v8.1.0 状态标定）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
