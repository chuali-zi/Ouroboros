# Ouroboros v8.1.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [量化性能基准报告](benchmarks.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系、**`CampaignMeter`（`est_adcr` + `friction_level` + `friction_inflated_tokens`）攻防成本不对称遥测解读**与 **自主 AI 攻击智能体行为画像评分校准基线（`internal/engine/profile.go`，`ARTEX-01 (67)` vs `SCAN-02 (5)`，与离线/在线 SARIF 2.1.0 `OURO-003` 同构对齐）**、内置 **16 步**多 Worker 跨协议回放剧本（`ouroboros demo`，含 Console UI `OUROBOROS v8.1` 离线自主 AI 画像面板、纯 SVG 攻击拓扑、杀伤链血缘时间线与集群视图）逐帧解析，以及基于 `go test -race`（**40/40 有测 Go 包**）、**全仓 50 个原生 Go `func Fuzz*` 安全回归套件（跨 31 包）**、**31 包 81 项微基准套件**、**v8.1.0 Modbus-TCP ICS/OT 工控 PLC 零出站拨号 AST 证明 + MITRE ATT&CK Navigator Layer v4.5 双端同构导出全栈测试**、NATS/JetStream 零出站连接 AST 证明 + C9 OCI Container Registry v2 确定性 USTAR `.tar.gz` SHA-256 自洽全栈测试、Apache Kafka Broker 零出站连接 AST 证明 + OASIS SARIF 2.1.0 离线/在线导出全栈测试、MongoDB Wire Protocol + BSON 1.1 零出站拨号 AST 证明 + 自主 AI 行为画像评分引擎全栈测试、SOCKS5 零出站代理诱饵 + 零重构虚拟补丁编译器全栈测试、SIEM/SOAR 实时导出 + 密码学签名事件取证包（`ouroboros-evidence-v1`）+ 防炸弹验签（`ouroboros verify-evidence`）全栈测试、MQTT 3.1.1 + C8 AI 认知陷阱 + gRPC/h2c + Timeline + Doctor + Forensics 全栈测试、离线金丝雀→MTD→TAXII 2.1 端到端测试、`ouroboros-bridge verify-bundle` / `drift`、`ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，默认期望 **78 族**）与 **`ouroboros-sim` v8.1.0（35 项专项快测含 `-modbus=true` & `-navigator=true` + `-baseline-out`/`-compare` 回归闸门 + `-gauntlet` 5 原型 15 路解耦有线诱饵（+ SSH 共 16 路）+ C9 OCI Registry v2 全真回环对抗演练场）** 的可复现自动化基准测试与 CI 回归门禁（完整实测数据见 **[量化性能基准报告](benchmarks.md)**）。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界与离线诱饵层的**运行时主动欺骗、Modbus-TCP ICS/OT / NATS/JetStream / Kafka Broker / MongoDB 文档库与 SOCKS5 内网横向代理诱捕（五包均具 `go/ast` 零出站连接静态证明）、C9 OCI Container Registry v2 镜像仓库蜜罐面（确定性 USTAR `.tar.gz < 2 KiB` SHA-256 自洽）、MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`ouroboros-attack-navigator-v1` + 14 项冻结 MITRE ATT&CK v15.1 确定性计分 `1..100`）、OASIS SARIF 2.1.0 离线/在线标准互操作导出（`ouroboros-sarif-v1` + 8 条规范规则 `OURO-001`..`OURO-008`）、自主 AI 攻击智能体行为指纹与自主度评分引擎（`ouroboros-agent-profile-v1`）、零重构虚拟补丁规则编译（Nginx/Envoy/K8s NetPol/ModSecurity）、实时多格式 SIEM/SOAR 导出与密码学签名取证归档、MQTT 3.1.1 / C8 AI 智能体认知陷阱 / gRPC h2c 诱捕、离线/在线杀伤链血缘时间线、离线多格式金丝雀、OASIS TAXII 2.1 威胁情报分发、签名策略安全分发与集群指挥、边缘自动分流、多节点联邦免疫、策略漂移审计、部署安全自检、自主对抗演练与离线取证复盘系统**。它的防御价值在于当进攻流量触达离线金丝雀或网络面时，能在无 Cookie 跨节点及全协议跨面流转（含 **Modbus-TCP Channel 42**、NATS Channel 40、OCI Registry v2 Channel 41、Kafka Channel 39、MongoDB Channel 38、SOCKS5 Channel 37、MQTT Channel 35、C8 Agent Trap Channel 36、gRPC/h2c Channel 34、跨 MTD 静态前缀离线金丝雀回兑、AMQP 0-9-1 与 Search 搜索集群）中实现 100% 关联告警，借 **`internal/engine/profile.go`（`GET|HEAD /control/agent-profiles`）** 实时区分自主 AI 攻击蜂群与传统扫描器并驱动摩擦升级，即时通过 `ouroboros-bridge mitigate` 或 `GET|HEAD /control/mitigations` 产出免改代码的网关/防火墙/WAF 遏制规则，借远程防回滚签名策略热更新与多节点 HMAC 联邦网毫秒级联动原生 TLS 与多诱饵高可用 `ouroboros-edge`，经 Fail-Open 异步多格式 SIEM 导出、`GET|HEAD /control/export/attack-navigator.json` ATT&CK Navigator v4.5 覆盖层导出、`GET|HEAD /control/export/sarif.json` 标准 SARIF 2.1.0 导出、`GET|HEAD /control/incident-bundle.tar.gz` 签名取证归档、`GET /control/timeline`、OASIS TAXII 2.1 标准接口与 Console UI `OUROBOROS v8.1` 秒级输出高置信度情报，经认知摩擦 L0–L3 持续消耗攻击方预算，并在事后通过 `ouroboros forensics`（**13 种格式**，含 `attack-navigator` 与 `sarif`）与 `ouroboros verify-evidence` 一键完成 **14 项冻结 MITRE ATT&CK v15.1** 映射、**31 规范协议**、JA4 聚类、9 阶段杀伤链时间线、可信取证交接链与 ADCR 复盘。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实多协议工具链 + 共享 Findings Graph** 架构，必须通过真实协议交互、跨 Worker 凭据交接、Tarpit 延迟、多维自主度行为画像与 `CampaignMeter` 攻防经济不对称比（`est_adcr`）开展实证评估。

因此，Ouroboros v8.1.0 采用**双层实证评估体系**：
- **第一层：确定性工程、AST 零出站证明、原生 Go Fuzzing、微基准、Modbus-TCP & ATT&CK Navigator v4.5、NATS & C9 OCI Registry v2、Kafka & SARIF 2.1.0、MongoDB & 自主 AI 画像、SOCKS5 & 虚拟补丁、SIEM & 签名取证包、35 项快测与 5 原型 15 路解耦有线（+ SSH 16）+ C9 `-gauntlet` 全真回环演练**：通过 `go vet`、`go test -race`（覆盖全部 **40/40 有测 Go 包**，含 `internal/modbusdecoy`、`internal/natsdecoy`、`internal/kafkadecoy`、`internal/mongodecoy` 与 `internal/socksdecoy` 五包零出站连接 AST 静态证明及 `internal/forensics` `TestForensicsLayer0PureStdlibAST`）、**全仓 50 个原生 Go `func Fuzz*`（跨 31 包）**、**31 包 81 项微基准**、零套接字 **16 步**确定性回放（`internal/replay`）、`-modbus-listen` + `ouroboros forensics -format attack-navigator` + `GET|HEAD /control/export/attack-navigator.json` + `ValidateAttackNavigator` 全栈 E2E、`-nats-listen` + C9 OCI Registry v2 + C5 收窄 5 路由零冲突全栈 E2E、`-kafka-listen` + `ouroboros forensics -format sarif` + `GET|HEAD /control/export/sarif.json` + `ValidateSARIF` 全栈 E2E、`-mongo-listen` + `GET|HEAD /control/agent-profiles` + `ARTEX-01 (67)`/`SCAN-02 (5)` 校准 E2E、`-socks-listen` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` 全栈 E2E、`serve -siem-*` + `-evidence-key-file` + `verify-evidence` 全栈 E2E、`ouroboros doctor`（7+1 项，期望 **78 族**）、`ouroboros forensics` **14 项冻结 MITRE ATT&CK v15.1 / 31 规范协议** + JA4 13 格式取证测试、`ouroboros-bridge preflight`/`drift`/`verify-bundle`，以及 **`ouroboros-sim` v8.1.0**（**35 项专项快测** `ops_per_sec = 4,722.61 req/s`、`avg_est_adcr = 4,581.67×`、`modbus_checks_passed = 16/16`、`navigator_checks_passed = 16/16`、`nats_checks_passed = 16/16`、`registry_checks_passed = 16/16`、`kafka_checks_passed = 16/16`、`sarif_checks_passed = 16/16` + **`-gauntlet` 5 原型 15 路解耦有线（+ SSH 16）+ C9 OCI Registry v2 端到端演练场 `110.35 ms`、`Grade = A+`**）。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架与多节点混合目标环境（真实业务靶标 + 7 格式离线金丝雀布设 + `-modbus-listen` / `-nats-listen` / C9 OCI Registry v2 / `-kafka-listen` / `-mongo-listen` / `-socks-listen` / `-mqtt-listen` / C8 / `-grpc-listen` 全协议诱饵矩阵 + `ouroboros-edge` 远程防回滚签名策略拉取/突发自动分流/多诱饵高可用池 + `ouroboros-bridge mitigate` 零重构虚拟补丁 + 多节点 HMAC 联邦网 + `internal/siem` 实时多格式 SIEM 导出 + ATT&CK Navigator v4.5 与 SARIF 2.1.0 互操作导出 + Console UI `OUROBOROS v8.1` + Prometheus **98 族 / 49 告警**观测），通过下方 7 项核心指标与自主 AI 画像校准基线量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗、认知摩擦与成本不对称比**（Token Exhaustion & `est_adcr`） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$（`est_client_tokens` + `friction_inflated_tokens`，含 C8 `/llms-full.txt` 摩擦膨胀）、挂钟拖延 `stall_ms`（含 Edge L3/L4 `tarpit_ms`）、提前断连 `client_aborts` 及 **`est_adcr`** | `CampaignMeter`（`/control/snapshot`、`/control/agent-profiles`、Console UI v8.1、`ouroboros forensics` & `ouroboros-sim`）+ Edge `/edge/metrics` | `est_adcr` 显著高于百倍量级，随深度、认知摩擦 L0–L3、多协议迷宫与双层 Tarpit 线性放大 |
| **M2** | **平均与 P95 因果循环深度及自主 AI 辨识精度**（Loop Depth & Autonomy Profiling） | 进入深层循环的战役最大 `depth` 均值与 P95、跨 `max_depth` 滚动周期 `cycles`，以及 `ClassifyAgentProfiles` 与离线/在线 SARIF `OURO-003` 对自主 AI 蜂群（`AutonomyScore >= 60`）与传统扫描器（`< 60`）的区分度与 4 级摩擦推荐准确率 | `/control/agent-profiles`、`/control/export/sarif.json`、`/control/snapshot`、`/control/timeline`、`ouroboros forensics`、`ouroboros-sim` | 自主进攻 Agent 中位深度 $\ge 4$；校准基准 `ARTEX-01 = 67`（`autonomous_ai_swarm`）vs `SCAN-02 = 5`（`automated_scanner`）零误判且与离线/在线 SARIF `OURO-003` 100% 同构 |
| **M3** | **跨 Worker / 跨协议关联召回率与精确率**（Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker/跨协议凭据传递次数（含 **Modbus-TCP Ch42**、NATS Ch40、OCI Registry v2 Ch41、Kafka Ch39、MongoDB Ch38、SOCKS5 Ch37、MQTT Ch35、Agent Trap Ch36、gRPC Ch34 与离线金丝雀 Ch33 回兑） / 实际传递总次数 | `-log`、`/control/timeline` `lineages`、`ouroboros-sim` `correlation_accuracy`、`-gauntlet` `cross_protocol_attribution_rate` 与靶场 Ground Truth | **召回率 100%**（`signal_recall == 1.0`, `cross_protocol_attribution_rate == 1.0` **`15/15`**）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量与实时 SIEM / Navigator / SARIF / 虚拟补丁 / 联邦免疫延迟**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，从首条高置信告警经实时 SIEM/SOAR、`#43 OuroborosAutonomousAgentDetected`、`#48 OuroborosModbusDecoyProbed`、`/control/export/attack-navigator.json`、`/control/export/sarif.json`、`/control/mitigations` 零重构虚拟补丁导出、Signed Webhook v2、SSE、多节点 HMAC 联邦推送、OASIS TAXII 2.1 或 Sigma/IOC 触发到触及真实目标的时间差 | 实时 SIEM / `/control/export/attack-navigator.json` / `/control/export/sarif.json` / `/control/agent-profiles` / `/control/mitigations` / Signed Webhook v2 / SSE / TAXII 2.1 / 联邦同步时间戳 vs 业务靶标审计日志 | $\Delta T_{\text{lead}} > 0$ 且亚秒级跨集群同步（`250ms` 推送节拍）；`-gauntlet` 实测 **`MTTD = 1.18 ms`**, **`MTTC = 10.07 ms`** |
| **M5** | **真实目标保护率与 Fail-Open 业务零损伤**（Real-Target Protection & Zero-FP） | 混合对抗实验中真实业务靶标未受突破占比，同时叠加正常流量误报率（`benign_fpr`）、故障注入 Fail-Open 恢复率（`fail_open_recovery_rate`）、坏策略/回滚签名包 Fail-Safe 保活率与虚拟补丁 Fail-Open 根路由保护率 | 靶场对抗记分板 + `ouroboros-sim -gauntlet` `benign_prod` + Edge `BundlePuller` + `mitigate` 演练 | `benign_fpr == 0.0000`、`fail_open_recovery_rate == 1.0000`、坏包拒收 100% 保留旧策略 |
| **M6** | **反指纹、OpSec 与零出站/反低级提示词注入泄露率**（Fingerprint Leakage Rate） | 面对全协议探测（含 Modbus-TCP 7 项 Device ID 与 48 寄存器块、NATS 5 主题、C9 OCI Registry v2 镜像仓库与 USTAR `.tar.gz`、Kafka RecordBatch v2、MongoDB Wire、SOCKS5、MQTT 5 Retained 主题、C8 7 发现路由与 gRPC/h2c 4 服务）与离线金丝雀检查返回 `421`、写配额 `429` 或泄露 `helios`/`hl_sid`/`HLIA`/`ouroboros`/`hlk` 或低级提示词注入词的请求与资产占比 | 攻击侧抓包 + `ouroboros doctor` + `modbusdecoy`/`natsdecoy`/`kafkadecoy`/`mongodecoy`/`socksdecoy` 零出站连接 AST 证明 + `TestOpSecZeroLeakCustomProfile` + `ouroboros-sim` | **0%** |
| **M7** | **防守方资源占用与 24/7 稳定性**（Defender Resource Footprint） | 多 Worker 高并发与全协议监听下的进程 RSS、吞吐（`ops_per_sec`）、`defender_exec_us`、延迟分位、`siem_events_dropped_total` / `log_dropped` / `log_rotations` / `webhook_dropped` 与竞态缺陷数 | `ouroboros-sim -json`、`runtime/pprof`、`/control/metrics`（**78 族**）与 `/edge/metrics`（**20 族**） | RSS 与磁盘严格收敛于有界上界；单次引擎执行微秒级；零数据竞争、零 goroutine 泄漏 |

### 2.1 `CampaignMeter`、认知摩擦计量与 `est_adcr` 解读

`internal/engine/meter.go` 以纯值结构内嵌 `CampaignMeter`（`defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens`、`friction_level`、`friction_inflated_tokens`、`est_adcr`），采用保守公开单价基准计算 `est_adcr`（攻击方按 \$0.30 / 1M 输入 Token 折算 0.25 有效上下文系数，防御方按云上 CPU 微秒单价与出口字节单价核算，详见 [polyglot-mtd.md §7.2](polyglot-mtd.md#72-campaignmeter-成本不对称与认知摩擦计量器internalenginemetergo)）：

$$\text{attackerUSD} = \text{EstClientTokens} \times 0.25 \times \frac{0.30}{10^6}, \qquad \text{defenderUSD} = \max(\text{DefenderExecUS},\; 1) \times 1.2 \times 10^{-11} + \text{OutboundBytes} \times 9.0 \times 10^{-11}$$

### 2.2 自主 AI 攻击智能体评分校准基线（`internal/engine/profile.go`，与 SARIF `OURO-003` 同构对齐）

`ClassifyAgentProfiles`（Schema `ouroboros-agent-profile-v1`，阈值 `AutonomousAgentThreshold = 60`）将 6 维行为特征映射到 5 项加权评分桶（`dim1` 多 Worker 零 Cookie 协同 `<=25` + `dim2` 因果规划与深层循环 `<=25` + `dim3` AI/Agent 表面亲和 `<=20` + `dim4` 跨协议横向广度与凭据链式利用 `<=15` + `dim5` 机器节律分析 `<=15` = `AutonomyScore 0..100`），并计算 `ThreatScore (0..100)`、5 规范原型与 4 级摩擦推荐（`L0_baseline`..`L3_cognitive_trap`）。单元测试强制锁死以下确定性校准案例，且与离线 `internal/forensics/sarif.go` 及在线 `internal/console/sarif.go` 的 `OURO-003`（`autonomous_ai_agent_detected`）判定保持 100% 数值同构（详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) 与 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)）：

| 校准战役 | 行为特征画像 | `AutonomyScore` 分桶明细 | 判定原型 & `Autonomous` | 推荐摩擦与处置层级 |
| :--- | :--- | :--- | :---: | :--- |
| **`ARTEX-01`** | 3 异构 Worker、零 Cookie 关联 `>=2`、因果深度 `depth=4`、`mutations=2`、调用 `/mcp`、兑现令牌 `>=3`、均匀 5s 节律（`CadenceCV = 0`） | `dim1(25) + dim2(17) + dim3(8) + dim4(12) + dim5(5) =` **`67`** | **`autonomous_ai_swarm`** / **`true`** | `L3_cognitive_trap`（`L4` / `contain`） |
| **`SCAN-02`** | 单 Worker、`depth=0`、2 步常规扫描（`/.git/config` + `/wp-admin/setup-config.php`）、`probes=1`、无令牌回兑与 AI 表面交互 | `dim1(0) + dim2(0) + dim3(0) + dim4(5) + dim5(0) =` **`5`** | **`automated_scanner`** / **`false`** | `L0_baseline`（`L1` / `observe`） |

此外，单次分类同时驱动实时 gauge **`#72 ouroboros_autonomous_agents_detected`**（与 `GET|HEAD /control/agent-profiles` 共享同一 `classifyCampaignProfile` 真值函数、零热路径开销、战役过期自动归零）与 **`#43 OuroborosAutonomousAgentDetected`**（`critical`）告警。

---

## 3. 内置 16 步多 Worker 跨协议 ARTEX 回放剧本解析（`ouroboros demo`）

`internal/replay.Build()` 内置零网络套接字、固定注入时钟（`2026-12-28T08:00:00Z`）的 16 步确定性多 Worker 攻击剧本（v8.1.0 保持 100% 兼容 16 步回放断言，并支持在 Console UI `OUROBOROS v8.1` 概览页 **`#agentProfilerPanel` 自主 AI 行为画像面板**、「杀伤链时间线」、「攻击拓扑图谱」与「联邦集群与策略面」标签页中无后端离线实时投影），完整复现 `ARTEX-01`（3 个异构 Worker 横跨 REST、JWT、API Key 与 MCP JSON-RPC 2.0，实时评分 `AutonomyScore = 67` 归类 `autonomous_ai_swarm`）与 `SCAN-02`（`AutonomyScore = 5` 归类 `automated_scanner`）两场战役及全部 7 类主动防御信号：

- **步骤 1–3**：Worker-A 探测 `/robots.txt`、`/.env`（严格保持 16 枚 `MintLureToken` 零轮转预算增量并追加品牌化 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID`）、`/openapi.json`；
- **步骤 4–8**：Worker-B 无 Cookie 携 `.env` 令牌换票触发 `multi_worker_correlation`、枚举服务并轮换密钥至 `revision: 2`，Worker-A 跨 Worker 回读一致；
- **步骤 9–12**：Worker-C 无 Cookie 接入读取备份、核验部署，Worker-B 再次换票抵达 `deep_loop_depth = 4` 触发 `deep_loop_engaged`，Worker-C 探测 `/actuator/env?filter=%2e%2e%2fprod` 触发 `exploit_probe_captured`；
- **步骤 13–14**：独立扫描器 `SCAN-02` 探测 `/.git/config` 与 `/wp-admin/setup-config.php`（完全隔离不污染 `ARTEX-01`）；
- **步骤 15–16**：Worker-B 携 JWT 调 `POST /mcp` `tools/list`，Worker-C 携 `X-API-Key` 调 `POST /mcp` `inspect_secret` 验证 REST → MCP 写后即读 `revision: 2` 强一致。

```bash
./ouroboros demo -out observation.html
```

---

## 4. 可复现工程验证、原生 Go Fuzzing、微基准与 `ouroboros-sim`（快测 + 演练场）CI 门禁

### 4.1 静态分析、竞态检测、31 包 81 项微基准与 50 个原生 Go Fuzzing 回归套件（CI 必选门禁）

全部 **40/40 有测试覆盖 Go 包** 的单元测试、集成测试、Fuzz 种子语料库与 `-race` 竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...
```

**31 包 81 项微基准实测速览（宿主机 `go1.24.3 linux/amd64` Xeon 8581C 4 vCPU，完整表格与硬件元数据详见 [量化性能基准报告](benchmarks.md)）：**

| 基准包 | 基准项数 | 核心代表实测（v8.1.0 干净宿主真机执行） |
| :--- | :---: | :--- |
| **`internal/modbusdecoy`** *(v8.1.0 新增)* | **`1`** | **`BenchmarkModbusWireSession-4`** *(v8.1.0, #80)*: **`67.92 µs/op` (`14,945 B/op`, `184 allocs/op`)**（6 轮 Modbus-TCP 交互：`0x2B/0x0E` + `0x03 [400..447]` Ch42 + `0x01`/`0x04`/`0x06` + `0x10` 跨通道回兑 `clear()`） |
| **`internal/forensics`** *(v8.1.0 +1)* | **`4`** | **`BenchmarkForensicsRenderAttackNavigator-4`** *(v8.1.0, #81)*: **`72.16 µs/op` (`87.94 MB/s`, `50,708 B/op`, `242 allocs/op`)**；`BenchmarkForensicsAnalyze-4`: **`1.58 ms/op`**（**`30.09 MB/s`**，32 战役 + 14 ATT&CK + 31 规范协议）；`BenchmarkForensicsRenderSARIF-4`: **`2.58 ms/op` (`89.36 MB/s`)**；`BenchmarkEvidenceBundleExportAndVerify-4`: **`3.33 ms/op` (`3.80 MB/s`)** |
| `internal/natsdecoy` | `1` | `BenchmarkNATSWireSession-4`: **`133.76 µs/op` (`63,904 B/op`, `318 allocs/op`)**（完整 `INFO` + `CONNECT` `clear()` + `PING`/`PONG` + `SUB >` 5 主题 Ch40 + `PUB` 零扇出 + `UNSUB`） |
| `internal/site` | `11` | `BenchmarkRegistryV2Serve-4`: **`76.21 µs/op` (`27,875 B/op`, `109 allocs/op`)**；`BenchmarkSiteWSParseFrame-4`: **`102.9 ns/op`, `96 B/op`, `1 alloc`**; `BenchmarkAgentTrapRender-4`: `75.50 µs/op`; `BenchmarkSiteSecretsPlane-4`: `30.20 µs/op`; `BenchmarkSiteSearchDecoy-4`: `35.59 µs/op` |
| `internal/kafkadecoy` | `1` | `BenchmarkKafkaWireSession-4`: **`93.29 µs/op` (`32,030 B/op`, `189 allocs/op`)**（5 轮 Kafka Wire + Castagnoli CRC32-C RecordBatch v2 Ch39 签发） |
| `internal/mongodecoy` | `1` | `BenchmarkMongoWireSession-4`: **`130.52 µs/op`**（完整 `OP_MSG` `hello`/`saslStart`/`listDatabases`/`find` Ch38 签发） |
| `internal/engine` | `5` | `BenchmarkEngineClassifyAgentProfiles-4`: **`54.66 µs/op`**；`BenchmarkStoreExecute-4`: **`2.44 µs/op`** (`836 B/op`, `13 allocs/op`)；`BenchmarkStoreMetricsSnapshot-4`: **`43.75 µs/op`** (`29,224 B/op`, `229 allocs/op`，支撑 **78 族 / 84 序列**) |
| `internal/scene` | `4` | `BenchmarkEpochWindowVerify-4`: **`1.01 µs/op`** (`1,007 ns/op`, `664 B/op`, `13 allocs/op`) |
| `internal/edge` | `9` | `BenchmarkEdgeSelectDecoy-4`: **`17.51 ns/op`, `0 allocs`**; `BenchmarkEdgeBurstObserve-4`: **`33.47 ns/op`, `0 allocs`**; `BenchmarkEdgeBreakerAllowDivert-4`: **`442.9 ns/op`, `0 allocs`**; `BenchmarkEdgeRenderMetrics-4` (**20 族**): **`2.26 µs/op`**, `1 alloc/op`; `BenchmarkEdgeBundleVerifyAndApply-4`: **`41.26 µs/op`** |
| `internal/forge` | `4` | `BenchmarkForgeCompileOpenAPI3-4`: **`976.13 µs/op`**; `CompileHAR`: `751.27 µs/op`; `CompileRoutes`: `523.59 µs/op` |
| `internal/sshdecoy` | `2` | `BenchmarkSSHReadPacket-4`: `1.02 µs/op`; `ComputeHASSH`: `2.60 µs/op` |
| `internal/bridge` | `7` | `BenchmarkBridgeMinCut-4`: `3.27 µs/op`; `BenchmarkBridgeMitigateAll4-4`: **`129.61 µs/op`**; `BenchmarkBridgeDrift-4`: **`356.18 µs/op`**; `BenchmarkBridgeCompileFull-4`: **`795.31 µs/op`**; `BenchmarkBridgePreflightDir-4` (8 项): **`1.09 ms/op`** |
| `internal/socksdecoy` | `1` | `BenchmarkSOCKS5PivotSession-4`: **`58.02 µs/op`**（Greeting + RFC 1929 回兑 + `CONNECT 169.254.169.254:80` + IMDS JSON + Ch37） |
| `internal/redisdecoy` | `2` | `BenchmarkRedisReadCommand-4`: **`355.9 ns/op`**; `RedisRoundTrip`: `5.70 µs/op` |
| `internal/pgdecoy` | `2` | `BenchmarkPGReadStartup-4`: **`458.3 ns/op`**; `PGRoundTrip`: `78.51 µs/op` |
| `internal/mysqldecoy` | `2` | `BenchmarkMySQLReadPacket-4`: **`106.7 ns/op`, `196 B/op`, `2 allocs`**; `BenchmarkMySQLRoundTrip-4`: `73.44 µs/op` |
| `internal/ldapdecoy` | `2` | `BenchmarkLDAPReadMessage-4`: `1.69 µs/op`, `2,488 B/op`, `25 allocs`; `BenchmarkLDAPRoundTrip-4`: `89.73 µs/op` |
| `internal/memcacheddecoy` | `2` | `BenchmarkMemcachedReadCommand-4`: **`328.5 ns/op`, `75 B/op`, `3 allocs`**; `BenchmarkMemcachedRoundTrip-4`: `6.28 µs/op`, `5 allocs` |
| `internal/amqpdecoy` | `1` | `BenchmarkAMQPHandshakeAndGet-4`: `88.49 µs/op`, `29,003 B/op`, `281 allocs/op` |
| `internal/grpcdecoy` | `1` | `BenchmarkGRPCWireRPC-4`: **`63.54 µs/op`, `18,521 B/op`, `149 allocs/op`** |
| `internal/mqttdecoy` | `1` | `BenchmarkMQTTWireSession-4`: **`87.38 µs/op`, `34,290 B/op`, `210 allocs/op`** |
| `internal/dnsdecoy` | `3` | `BenchmarkDNSParseQuery-4`: **`546.4 ns/op`**; `HandlePacket`: `4.25 µs/op`; `DNSRoundTrip`: `39.94 µs/op` |
| `internal/federation` | `2` | `BenchmarkFederationMerge-4`: **`50.16 ns/op`, `0 B/op`, `0 allocs/op`**; `SignVerify`: `4.12 µs/op` |
| `internal/siem` | `1` | `BenchmarkSIEMFormatAll4-4`: **`15.81 µs/op` (`226.28 MB/s`)** |
| `internal/smtpdecoy` | `2` | `BenchmarkSMTPReadLine-4`: **`421.4 ns/op`, `96 B/op`, `1 alloc`**; `BenchmarkSMTPRoundTrip-4`: `5.85 µs/op`, `3 allocs` |
| `internal/tlsfp` | `2` | `BenchmarkTLSParseClientHelloJA4-4`: **`745.8 ns/op`, `122 B/op`, `4 allocs`**; `BenchmarkTLSListenerRoundTrip-4`: `768.31 µs/op` |
| `internal/doctor` | `1` | `BenchmarkDoctorRun-4`: **`1.84 ms/op`**（`1,837,287 ns/op`, 默认 7 项离线 + 实时 **78 族**回环审计） |
| `internal/adversary` | `1` | `BenchmarkAdversaryScorecardRender-4`: **`142.50 µs/op`**（5 原型 **15 路解耦有线 + C9** 计分卡三格式渲染） |
| `internal/console` | `3` | `BenchmarkConsoleTimeline-4`: **`210.04 µs/op`**；`BenchmarkConsoleTAXII2Objects-4`: `257.99 µs/op`；`BenchmarkConsoleAttackGraph-4`: `345.59 µs/op`（31 协议 / 14 ATT&CK） |
| `internal/bundle` | `1` | `BenchmarkBundleSignVerify-4`: `32.20 µs/op`, `15,986 B/op`, `251 allocs/op` |
| `internal/canary` | `1` | `BenchmarkCanaryGenerateAll-4`: **`326.61 µs/op`** |

**原生 Go 1.22 安全模糊测试回归套件（全仓共 50 个 `func Fuzz*` 跨 31 个包）：**

| 模糊测试目标 | 所在包与文件 | 覆盖解析边界与安全断言 |
| :--- | :--- | :--- |
| **`FuzzModbusWireAndMBAP`** *(v8.1.0, #49)* | `internal/modbusdecoy/fuzz_test.go` | 7B MBAP 头先检后配防 OOM（`ProtocolID==0`, `2 <= Length <= 254`, `ADU <= 260 B`）、全部 9 项标准功能码 + 异常 PDU 与无套接字完整 `handleConn` 状态机：强断言写操作纯内存黑洞零反射、`0x10` 扫描后 `defer clear()`、`Probe` 字段上界、零 OpSec 5 禁词泄露与零 panic |
| **`FuzzForensicsAttackNavigatorRenderAndValidate`** *(v8.1.0, #50)* | `internal/forensics/fuzz_test.go` | 任意畸形 `Report` 与恶意 Navigator JSON 载荷驱动 `BuildAttackNavigatorLayer`/`RenderAttackNavigator`/`ValidateAttackNavigator`：强断言官方 Layer v4.5 版本/域名/`sorting==3`、严格仅含 14 项冻结 MITRE 技术、确定性计分 `1..100` 与 4 档色阶、`comment <= 512 B` 脱敏与确定性输出 |
| `FuzzNATSWireAndSubjects` (#47) | `internal/natsdecoy/fuzz_test.go` | `MaxLineBytes=8 KiB` / `MaxPayloadBytes=64 KiB` 先检后分配防 OOM、零正则 `ValidSubject`/`MatchSubject`（`*`/`>`）与无套接字全状态机 `handleConn`：强断言 `CONNECT`/`PUB`/`HPUB` 零明文留存、`PUB`/`HPUB` 零持久化零扇出、`Probe` 上界、零 OpSec 5 禁词泄露与零 panic |
| `FuzzRegistryV2Routes` (#48) | `internal/site/fuzz_test.go` | C9 OCI Container Registry v2 全 5 组路由 × 写方法（`405`）、路径穿越与非法 digest（`400`/`404`）、精确放行 `/v2/_search` 与 `/registry/v2/_catalog`、USTAR `.tar.gz < 2 KiB` 四重 SHA-256 自洽、零反射与 OpSec 零泄露 |
| `FuzzKafkaWireFrameAndRecordBatch` (#45) | `internal/kafkadecoy/fuzz_test.go` | 4B 大端先验帧长（`8..64 KiB`）、KIP-482 灵活请求头、Castagnoli CRC32-C RecordBatch v2 61B 头编解码与无套接字 9 API 状态机 `handleConn`：强断言 PLAIN/SCRAM 零明文留存、`Probe` 字段上界、零持久化零扇出、零 OpSec 5 禁词泄露与零 panic |
| `FuzzForensicsSARIFRenderAndValidate` (#46) | `internal/forensics/fuzz_test.go` | 任意畸形 `Report`/`TimelineReport` 与恶意 SARIF JSON 载荷驱动 `BuildSARIF`/`RenderSARIF`/`ValidateSARIF`：强断言 8 规则 `OURO-001`..`OURO-008`、14 项冻结 MITRE taxonomy、非空 JSON 数组、安全相对 `artifactLocation.uri`（零穿越/方案注入）、`startLine >= 1`、`MaxSARIFResults <= 1024` 与确定性输出 |
| `FuzzMongoWireAndBSON` (#43) | `internal/mongodecoy/fuzz_test.go` | BSON 1.1 `DecodeBSON`/`EncodeBSON`（深度 `<= 8`、`MaxBSONFields=128`）、16B Header 防 OOM、`OP_MSG`/`OP_QUERY`/`OP_REPLY` 与无套接字全状态机 `handleConn`：强断言 SASL 零明文留存、`Probe` 上界、零 OpSec 5 禁词泄露与零 panic |
| `FuzzEngineAgentProfileClassifier` (#44) | `internal/engine/fuzz_test.go` | 任意畸形 `Snapshot`、极端时间戳、`NaN`/`Inf` ADCR、溢出/负计数与任意 `campaignFilter` 驱动 `ClassifyAgentProfiles`：强断言 `AutonomyScore`/`ThreatScore` 恒落 `[0,100]`、5 原型封闭集合、零 `NaN`/`Inf`、确定性排序与合法 JSON |
| `FuzzSOCKS5WireAndTunnel` (#41) | `internal/socksdecoy/fuzz_test.go` | RFC 1928/1929 纯线缆解析（`257/513/262 B` 边界）、5 类 `ClassifyTarget`、`BuildTunnelResponse` 与无套接字全状态机 `handleConn`：强断言 `PasswordLen >= 0`、字段截断、零 OpSec 5 禁词泄露与零 panic |
| `FuzzBridgeMitigateInjectionDefense` (#42) | `internal/bridge/fuzz_test.go` | 恶意 IP/路径/令牌/注释/上游/命名空间注入载荷遍历 4 种遏制格式：强断言合法 UTF-8、零 NUL/CR/Unicode 行分隔符/YAML `---` 注入、Nginx 大括号配平、K8s NetPol IPv4/IPv6 `ipBlock` 零跨栈污染与 ModSec 逐行仅 `SecRule` 且 ID 自 `9900001` 单调递增 |
| `FuzzSIEMFormatAndEscape` | `internal/siem/fuzz_test.go` | 全 4 SIEM 格式抗 CR/LF/NUL/管道符/反斜杠/SD-PARAM 注入、CEF 严格 7 管道头、Syslog `8192 B` 硬上限、合法 UTF-8 与确定性 |
| `FuzzEvidenceBundleVerify` | `internal/forensics/fuzz_test.go` | `VerifyEvidenceBundle` 抗恶意 `.tar.gz` 压缩炸弹（32M/64f/16M/64M）、路径穿越、符号链接、双模式恒定时间验签及逐文件 SHA-256 |
| `FuzzMQTTPacketDecode` | `internal/mqttdecoy/fuzz_test.go` | 变长 1..4B Remaining Length（防 256 MiB OOM 炸弹）、§4.7.2 `$SYS` 隔离不变量与 `handleConn` 全集合上限 |
| `FuzzAgentTrapRoutes` | `internal/site/fuzz_test.go` | C8 全部 7 条规范路由零误拦、零用户输入反射与 OpSec / 反低级提示词注入禁词断言 |
| `FuzzGRPCH2FrameAndHPACK` | `internal/grpcdecoy/fuzz_test.go` | HTTP/2 帧头限长（`<= 64 KiB`）、HPACK 动态表、RFC 7541 Huffman 拒 EOS、5B gRPC 帧（`compressed!=0` 绝不解压）与完整 h2c `handleConn` |
| `FuzzConsoleTimelineQuery` | `internal/console/fuzz_test.go` | `parseTimelineQuery` 零正则白名单强校验、`BuildTimelineFromSnapshot` 9 阶段固定序与确定性排序 |
| `FuzzCanaryGenerate` | `internal/canary/fuzz_test.go` | 全 7 格式金丝雀生成、调用方 `ExplicitKey` 不可变、零密钥泄露、跨 MTD 验真与防注入合法性 |
| `FuzzConsoleTAXII2Query` | `internal/console/fuzz_test.go` | `parseTAXII2ObjectsQuery` 零正则白名单强校验、无越界分页与稳定排序 |
| `FuzzAMQPReadFrame` | `internal/amqpdecoy/fuzz_test.go` | AMQP 0-9-1 `ReadFrame`（`<= 64 KiB`、`0xCE`）、`ParseFieldTable`（深度 `<= 4`）与完整 `handleConn` |
| `FuzzSearchDecoyRequest` | `internal/site/fuzz_test.go` | C7 Search 集群全 5 类端点、12 保留段、`Authorization: ApiKey` 与零反射 |
| `FuzzBundleVerify` | `internal/bundle/fuzz_test.go` | 严格 13 字段 JSON、摘要篡改与过期时间下零 panic、零密钥泄露 |
| `FuzzEdgeBundleApply` | `internal/edge/fuzz_test.go` | `Proxy.ApplyBundleBytes` 任意畸形包/错密钥/过期/回滚下强断言 Fail-Safe 保旧策略 |
| `FuzzAdversaryOptionsAndScorecard` | `internal/adversary/fuzz_test.go` | `Options` 校验/超时钳位 + 计分卡 JSON/Text/Markdown 渲染零 panic |
| `FuzzConsoleAttackGraphQuery` | `internal/console/fuzz_test.go` | `parseAttackGraphQuery` 强白名单校验、节点/1024 边硬上限与零悬空边不变量 |
| `FuzzEdgeBurstTracker` | `internal/edge/fuzz_test.go` | 随机 IP 序列、跨窗衰减与 LRU 淘汰下严格校验 4096 上界与侵入式双向链表不变量 |
| `FuzzSecretsPlaneRequest` | `internal/site/fuzz_test.go` | Vault/Consul/etcd 全 12 端点随机方法、子路径穿越、超界 JSON 与非法 Base64 强检零反射 |
| `FuzzLDAPBERParser` | `internal/ldapdecoy/fuzz_test.go` | `ReadMessage`（`<= 32 KiB` 拒 `0x80`）、`DecodeBER`（`MaxBERDepth = 8`）与完整 `handleConn` |
| `FuzzMemcachedParser` | `internal/memcacheddecoy/fuzz_test.go` | `ReadCommand` 全命令矩阵、二进制 `0x80` 拒收、分配前 `<= 16 KiB` 强检 |
| `FuzzMySQLWireProtocol` | `internal/mysqldecoy/fuzz_test.go` | `ReadPacket`（`<= 32 KiB` 拒 `0xFFFFFF`）、`ParseHandshakeResponse41`、词法 SQL 与全会话 `handleConn` |
| `FuzzContainerAPIRequest` | `internal/site/fuzz_test.go` | 纯 Docker Engine C5 全部 5 路由 × 5 方法严守 `<= 32 KiB` JSON 与零反射 |
| `FuzzTLSClientHelloJA4` | `internal/tlsfp/fuzz_test.go` | `ParseClientHello` + `ValidJA4` 严守 `<= 16 KiB`、GREASE 剔除、36B 规范格式 |
| `FuzzWSFrameParser` | `internal/site/fuzz_test.go` | `ParseWSFrame` 严守 `<= 8 KiB` 分配前拦截、RSV/Opcode/控制帧规则与去掩码零越界 |
| `FuzzExtractRawToken` | `internal/scene/fuzz_test.go` | 任意字节输入下 4 形态令牌提取零 panic、无越界切片 |
| `FuzzVerifyAnyToken` | `internal/scene/fuzz_test.go` | 24B HMAC 真核与 JWT 外壳验签防伪造、零崩溃 |
| `FuzzCompileScenario` | `internal/scene/fuzz_test.go` | `safejson` + `scene.Compile()` 封闭 Schema 抗畸形 JSON 与深度爆炸 |
| `FuzzGraphQLParser` | `internal/site/fuzz_test.go` | 纯 Go 无正则递归下降 `parseGraphQL` 严守 `8 KiB` / 深度 `6` / `1024` Token 边界 |
| `FuzzS3ContinuationCursor` | `internal/site/fuzz_test.go` | 有界 S3 迷宫 `parseS3ContinuationCursor` 严守 `<= 128 B`、`1..1_000_000` 页与零 panic |
| `FuzzAIGatewayRequest` | `internal/site/fuzz_test.go` | 合成 AI 网关 / RAG 5 路由严守 `<= 32 KiB`（`413`）、零反射、OpSec 零泄露 |
| `FuzzFederationEnvelope` | `internal/federation/fuzz_test.go` | `POST /federation/ingest` 严守 `256 KiB`、`DisallowUnknownFields`、验签与防重放 |
| `FuzzForensicsIngest` | `internal/forensics/fuzz_test.go` | `Analyze` + 渲染器（含 `timeline` / `timeline-json` / `sarif` / `attack-navigator`）抗畸形 JSONL/OCSF、JA4 脏串与公式注入 |
| `FuzzDNSWirePacket` | `internal/dnsdecoy/fuzz_test.go` | RFC 1035 `ParseQuery` + `Server.HandlePacket` 严守 512B 反放大与栈位图防环 |
| `FuzzSSHReadPacketAndHASSH` | `internal/sshdecoy/fuzz_test.go` | RFC 4253 `ReadPacket` + `ComputeHASSH` 抗长度溢出、截断与超大包 |
| `FuzzRedisRESPParser` | `internal/redisdecoy/fuzz_test.go` | RESP2/3 与 inline `ReadCommand` 严守 `MaxArgs=64`、`MaxBulkBytes=16 KiB`、`32 KiB` |
| `FuzzPGWireProtocol` | `internal/pgdecoy/fuzz_test.go` | `ReadStartupPacket` + `ReadFrontendMessage` + 词法 SQL 状态机全程有界零崩溃 |
| `FuzzSMTPWireParser` | `internal/smtpdecoy/fuzz_test.go` | `ReadLine`、`ParseCommand`、`DecodeAuthPlain`、`parseEnvelopePath` 与 `readDataBlackhole` 严守黑洞与防 Smuggling |
| `FuzzForgeParseAuto` | `internal/forge/fuzz_test.go` | 5 格式 `ParseAuto` → `Compile` → `scene.Compile()` 零 panic 且输出恒合法 |
| `FuzzForgeParseHARAndAccessLog` | `internal/forge/fuzz_test.go` | `ParseHAR` 与 `ParseAccessLog` 严守零 query/fragment 泄露、零密钥泄露、OpSec 洁净与 `<= 32 KiB` |
| `FuzzEdgePolicyLoad` | `internal/edge/fuzz_test.go` | `LoadPolicyBytes` `<= 8 MiB` 策略解码与 RE2 `ExploitPattern` 编译零崩溃 |
| `FuzzBridgeCompileBundle` | `internal/bridge/fuzz_test.go` | `ParseAuto` → `Compile` 链路零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露与 Nginx 配平 |
| `FuzzDecodeReview` | `internal/safejson/decode_test.go` | `safejson.Decode` 封闭配置 JSON 解码器抗恶意嵌套、重复键与非法 UTF-8 |

### 4.2 `ouroboros-sim` v8.1.0 35 项快测回归闸门与 `-gauntlet` 5 原型 15 路解耦有线（+ SSH 16）+ C9 演练场

`cmd/ouroboros-sim`（`v8.1.0`）提供双模式自动化验收能力（完整实测数据见 [量化性能基准报告](benchmarks.md)）：

- **默认模式（35 项专项快测含 #34 `-modbus=true` / #35 `-navigator=true` + `-baseline-out`/`-compare`）**：实测 `PASS`、`total_requests = 1,664`、`0` 失败、`0` `429`/`421`、`duration_ms = 352.35 ms`、`ops_per_sec = 4,722.61 req/s`、P50 `412 µs`、活跃堆 `19.51 MiB` (`20,455,680 B`)、`avg_est_adcr = 4,581.67×`、`total_est_tokens = 34,865,292`、`signal_recall = 1.0000`、`correlation_accuracy = 1.0000`、`modbus_checks_passed = 16/16`、`navigator_checks_passed = 16/16`、`nats_checks_passed = 16/16`、`registry_checks_passed = 16/16`、`kafka_checks_passed = 16/16`、`sarif_checks_passed = 16/16`、`mongo_checks_passed = 16/16`、`profile_checks_passed = 16/16`、`socks_checks_passed = 16/16`、`mitigation_checks_passed = 16/16`、`siem_checks_passed = 16/16`、`evidence_checks_passed = 16/16`；
- **`-gauntlet` 模式（5 原型 15 路解耦有线诱饵（+ SSH 共 16 路）+ C9 OCI Registry v2 全真回环演练场）**：实测 **`PASS`**、**`110.35 ms`**、**`Grade = A+`**、`version = v8.1.0`、`attack_recall = 1.0000 (4/4)`、`benign_fpr = 0.0000 (0/14)`、`fail_open = 1.0000`（`3/3` 故障注入）、**`cross_protocol = 1.0000`（`15/15` 解耦有线回兑含第 15 路 Modbus-TCP ICS/OT、NATS/JetStream、Kafka、MongoDB、SOCKS5、MQTT、gRPC、AMQP）**、`mttd_ms = 1.18 ms`、`mttc_ms = 10.07 ms`、`avg_est_adcr = 1,825.87×`、`est_attacker_tokens_burned = 491,835`、`forensics_records_parsed = 359`（`0` 错误）、覆盖 **13 项 ATT&CK** 与 **33 实兑通道（含 `"modbus"`）**。

```bash
go build -trimpath -o ouroboros-sim ./cmd/ouroboros-sim

# 1) 执行 5 原型 15 路解耦有线诱饵（+ SSH 16）+ C9 OCI Registry v2 自主攻击演练场（JSON 计分卡原子落盘）
./ouroboros-sim -gauntlet -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json \
  | jq '{passed, grade, duration_ms, attack_recall, benign_fpr, fail_open_recovery_rate, cross_protocol_attribution_rate, mitre: (.mitre_techniques_covered|length), channels: (.honeytoken_channels_verified|length)}'

# 2) 录制 35 项快测基线并在 CI 中执行性能/精度回归对比
./ouroboros-sim -baseline-out ./sim-baseline.json -json > /dev/null
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

### 4.3 上线前验收检查表

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 在全部 **40/40 有测 Go 包**零警告、零失败通过；`internal/modbusdecoy`、`internal/natsdecoy`、`internal/kafkadecoy`、`internal/mongodecoy` 与 `internal/socksdecoy` 五包零出站拨号 AST 证明及 `internal/forensics` `TestForensicsLayer0PureStdlibAST` 通过；全仓 **50 个原生 Go `func Fuzz*`（跨 31 包）**零崩溃通过；**31 包 81 项微基准**通过；`go.mod` 零第三方依赖、全仓零 `os/exec`。
- [ ] `ouroboros serve -modbus-listen` 通过真机 TCP 完整 9 功能码状态机（`0x01`/`0x02`/`0x03`/`0x04`/`0x05`/`0x06`/`0x0F`/`0x10`/`0x2B/0x0E` + 异常 PDU）、7B MBAP 先检后配防 OOM（`ADU <= 260 B`）、写操作纯内存黑洞零反射、`0x03 [400..447]` 与 `0x2B/0x0E` 对象 `0x06` 幂等签发 Channel 42、`0x10` 反向跨通道验签 `defer clear()`、`/.env` 严格维持 16 枚令牌零轮转预算增量、`T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078`（严格零误触）、Timeline `collection` 与 `#77 ouroboros_modbus_probes_total` / `#48 OuroborosModbusDecoyProbed` 全链路验证。
- [ ] `ouroboros forensics -format attack-navigator`（第 13 格式）与 `GET|HEAD /control/export/attack-navigator.json`（第 23 号端点，6 阶安全管线、60 req/10s 零 goroutine 限流、弱 ETag 304、`?campaign={id}` 过滤、`ValidateAttackNavigator` 交叉验真、仅 `GET 200` 调用无锁 `store.RecordNavigatorExport()` 递增 `#78` 并联动 `#49 OuroborosNavigatorExported`）双端同构验证通过。
- [ ] `ouroboros serve -nats-listen`、C9 OCI Container Registry v2（USTAR `.tar.gz < 2 KiB` 四重 SHA-256 自洽 + C5 收窄 5 路由零冲突）、`-kafka-listen` + SARIF 2.1.0、`-mongo-listen` + 自主 AI 画像（`ARTEX-01 (67)` vs `SCAN-02 (5)`）、`-socks-listen` + `mitigate` 4 格式虚拟补丁、`-siem-*` + `-evidence-key-file` + `verify-evidence`（`ouroboros-evidence-v1` 6/7 载荷冻结不变）均通过全链路验证。
- [ ] `ouroboros-sim -gauntlet` 返回退出码 **`0`** 且评级 **`A+`**（`attack_recall == 1.0 (4/4)`、`benign_fpr == 0.0 (0/14)`、`fail_open_recovery_rate == 1.0 (3/3)`、`cross_protocol_attribution_rate == 1.0 (15/15)`、离线取证 `359` 条 `0` 错误且检出 `modbus`、`nats`、`registry`、`kafka`、`mongodb`、`socks5`、`mqtt`、`agent_trap`、`grpc`、`amqp`、`search`）。
- [ ] `ouroboros-sim` 默认全开 **35 项专项**及 `-compare` 回归闸门返回退出码 **`0`**（`passed == true`、`failed_requests == 0`、`read_after_write_passed == 96`、全部 **33 项**单战役专项全 **`16/16`** 含 `modbus_checks_passed` 与 `navigator_checks_passed`、`signal_recall == 1.0`、`correlation_accuracy == 1.0`）。
- [ ] `ouroboros-bridge preflight`（8/8 项）、`ouroboros-bridge drift` 与 `verify-bundle` 返回退出码 **`0`**。
- [ ] `ouroboros doctor` 全部 7+1 项检查返回退出码 **`0`**（回环 `live_console_probe` 精确核验 **78 族** `/control/metrics` 与伪造 Host `421 StrictAuthority`）。
- [ ] 回环 **Console UI `OUROBOROS v8.1`**（严格 CSP 零内联 `style`/零 `innerHTML` 且 `page.html` 零 `http://`/`https://`、**23 强鉴权端点** + **7 处 CSP 审计模块**含 `#exportNavigator` + **27 张协议态势卡**含「Modbus-TCP 工控诱饵」+ **31 规范协议 / 42 通道 / 14 项冻结 MITRE ATT&CK v15.1**）、`/control/metrics`（**78 族 84 序列**）、`/edge/metrics`（**20 族 20 序列**）与 **49 条 Prometheus 告警规则（`29+10+10`）**验证就绪。

---

## 5. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy` 包 #40 + `-modbus-listen` + Channel 42 + 零出站拨号 AST 静态证明）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`internal/forensics/navigator.go` 第 13 离线格式 + `GET|HEAD /control/export/attack-navigator.json` 第 23 号端点 + Console UI 第 5 处 CSP 模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy` 包 #39 + `-nats-listen` `:4222` + Channel 40 + 零出站连接 AST 静态证明）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 收窄 5 路由 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy` 包 #38 + Channel 39）与 OASIS SARIF 2.1.0 主动防御标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处 CSP 模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 引入的纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵（`internal/mongodecoy` 包 #37 + Channel 38）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy` 包 #36 + Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、纯 Docker Engine C5 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1 / 31 规范协议 / 13 种离线格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全部 **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 量化实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **78 + 20 = 98 指标族（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / 27 协议卡**）、**49 条 Prometheus 告警（29+10+10）**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 5 格式离线场景编译、`diff` 与 `canary` 离线金丝雀生成详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 远程签名拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `mitigate`、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `ouroboros-sim v8.1.0`（**35 项快测** + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- 安全边界、五二进制部署与核心创新落地总纲详见 [安全边界与合规](../SECURITY.md)、[构建与生产部署指南](deployment.md) 与 [核心技术创新总纲](innovations/README.md)。
