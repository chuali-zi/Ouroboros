# Ouroboros v7.0.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [量化性能基准报告](benchmarks.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系与 **`CampaignMeter`（`est_adcr` + `friction_level` + `friction_inflated_tokens`）攻防成本不对称遥测解读**、内置 **16 步**多 Worker 跨协议回放剧本（`ouroboros demo`，含 Console UI `OUROBOROS v7.0` 离线纯 SVG 攻击拓扑、杀伤链血缘时间线与集群视图）逐帧解析，以及基于 `go test -race`（**35/35 有测 Go 包**）、**全仓 40 个原生 Go `func Fuzz*` 安全回归套件（跨 25 包）**、**26 包 71 项微基准套件**、SIEM/SOAR 实时导出 + 密码学签名事件取证包（`ouroboros-evidence-v1`）+ 防炸弹验签（`ouroboros verify-evidence`）全栈端到端测试、MQTT 3.1.1 + C8 AI 认知陷阱 + gRPC/h2c + Timeline + Doctor + Forensics 全栈测试、离线金丝雀→MTD→TAXII 2.1 端到端测试、`ouroboros-bridge verify-bundle` / `drift`、`ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，默认期望 **68 族**）与 **`ouroboros-sim` v7.0.0（25 项专项快测含 `-siem=true` & `-evidence=true` + `-baseline-out`/`-compare` 回归闸门 + `-gauntlet` 5 原型 10 路解耦有线诱饵 + C8 全真回环对抗演练场）** 的可复现自动化基准测试与 CI 回归门禁（完整实测数据见 **[量化性能基准报告](benchmarks.md)**）。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界与离线诱饵层的**运行时主动欺骗、实时多格式 SIEM/SOAR 导出与密码学签名取证归档、MQTT 3.1.1 IoT/OT 与 C8 AI 智能体认知陷阱诱捕、gRPC/h2c 微服务诱捕、离线/在线杀伤链血缘时间线、离线多格式金丝雀、OASIS TAXII 2.1 威胁情报分发、签名策略安全分发与集群指挥、边缘自动分流、多节点联邦免疫、策略漂移审计、部署安全自检、自主对抗演练与离线取证复盘系统**。它的防御价值在于当进攻流量触达离线金丝雀或网络面时，能在无 Cookie 跨节点及全协议跨面流转（含 MQTT Channel 35、C8 Agent Trap Channel 36、gRPC/h2c Channel 34、跨 MTD 静态前缀离线金丝雀回兑、AMQP 0-9-1 与 Search 搜索集群）中实现 100% 关联告警、借远程防回滚签名策略热更新与多节点 HMAC 联邦网毫秒级联动原生 TLS 与多诱饵高可用 `ouroboros-edge`、经 Fail-Open 异步多格式 SIEM 导出（CEF / RFC 5424 Syslog / Splunk HEC / Elastic ECS 8.11.0）、`GET|HEAD /control/incident-bundle.tar.gz` 签名取证归档、`GET /control/timeline`、OASIS TAXII 2.1 标准接口与 Console UI `OUROBOROS v7.0` 集群指挥面和纯 SVG 5 层攻击拓扑图谱秒级输出高置信度情报、经认知摩擦 L0–L3（含 `/llms-full.txt` 摩擦膨胀）持续消耗攻击方预算，并在事后通过 `ouroboros forensics`（**11 种格式**）与 `ouroboros verify-evidence` 一键完成 **14 项 MITRE ATT&CK** 映射、**25 规范协议**、JA4 聚类、9 阶段杀伤链时间线、可信取证交接链与 ADCR 复盘。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实多协议工具链 + 共享 Findings Graph** 架构，必须通过真实协议交互、跨 Worker 凭据交接、Tarpit 延迟与 `CampaignMeter` 攻防经济不对称比（`est_adcr`）开展实证评估。

因此，Ouroboros v7.0.0 采用**双层实证评估体系**：
- **第一层：确定性工程、原生 Go Fuzzing、微基准、SIEM & 签名取证包、MQTT+AgentTrap & gRPC+Timeline & 金丝雀+TAXII 2.1 E2E、签名包验签、Drift/Doctor 审计、25 项快测与 5 原型 10 路解耦有线 + C8 `-gauntlet` 全真回环演练**：通过 `go vet`、`go test -race`（覆盖全部 **35/35 有测 Go 包**）、**全仓 40 个原生 Go `func Fuzz*`（跨 25 包）**、**26 包 71 项微基准**、零套接字 **16 步**确定性回放（`internal/replay`）、`serve -siem-*` + `-evidence-key-file` + `GET|HEAD /control/incident-bundle.tar.gz` + `forensics` 11 格式 + `verify-evidence` 防炸弹验签全栈 E2E、`serve -mqtt-listen` + C8 7 路由 + `serve -grpc-listen` + `GET /control/timeline` 全栈 E2E、`ouroboros-forge canary` 7 格式离线金丝雀 + MTD 验真 + TAXII 2.1 全 5 端点验证、`ouroboros-bridge verify-bundle`（`0`/`1`/`2`）、`drift`、`ouroboros doctor`（7+1 项，期望 **68 族**）、`ouroboros forensics` **14 项 ATT&CK / 25 协议** + JA4 11 格式取证测试、`ouroboros-bridge preflight` 8 项联检、`ouroboros-forge diff` 语义对比，以及 **`ouroboros-sim` v7.0.0**（**25 项专项快测** `ops_per_sec = 4,821.19 req/s`、`avg_est_adcr = 4,199.63×`、`siem_checks_passed = 16/16`、`evidence_checks_passed = 16/16` + **`-gauntlet` 5 原型 10 路解耦有线 + C8 端到端演练场 `94.87 ms`、`Grade = A+`**）。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架与多节点混合目标环境（真实业务靶标 + 7 格式离线金丝雀布设 + `-mqtt-listen` / C8 认知陷阱 / `-grpc-listen` 全协议诱饵矩阵 + `ouroboros-edge` 远程防回滚签名策略拉取/突发自动分流/多诱饵高可用池 + 多节点 HMAC 联邦网 + `internal/siem` 实时多格式 SIEM 导出 + Console UI `OUROBOROS v7.0` & `/control/incident-bundle.tar.gz` & `/control/timeline` & OASIS TAXII 2.1 + `ouroboros forensics`/`verify-evidence` + Prometheus **88 族 / 39 告警**观测），通过下方 7 项核心指标量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗、认知摩擦与成本不对称比**（Token Exhaustion & `est_adcr`） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$（`est_client_tokens` + `friction_inflated_tokens`，含 C8 `/llms-full.txt` 摩擦膨胀）、挂钟拖延 `stall_ms`（含 Edge L3/L4 `tarpit_ms`）、提前断连 `client_aborts` 及 **`est_adcr`** | `CampaignMeter`（`/control/snapshot`、Console UI v7.0、`ouroboros forensics` & `ouroboros-sim`）+ Edge `/edge/metrics` | `est_adcr` 显著高于百倍量级，随深度、认知摩擦 L0–L3、多协议迷宫与双层 Tarpit 线性放大 |
| **M2** | **平均与 P95 因果循环深度**（Mean / P95 Causal Loop Depth） | 所有进入 API/C8/Search/SecretsPlane/Container API/WebSocket/MCP/GraphQL/`DiagWorkflow`/AI 网关/S3 迷宫阶段的战役中，最大 `depth` 的均值与 P95 分位、跨 `max_depth` 滚动周期数 `cycles` 及触发 `deep_loop_engaged` 的战役占比 | `/control/snapshot`、`/control/timeline`、`ouroboros forensics`、`ouroboros-sim` 与 `-log` | 自主进攻 Agent 中位深度 $\ge 4$，深层循环持续运行无中断 |
| **M3** | **跨 Worker / 跨协议关联召回率与精确率**（Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker/跨协议凭据传递次数（含 MQTT Ch35、Agent Trap Ch36、gRPC Ch34 与离线金丝雀 Ch33 回兑） / 实际传递总次数 | `-log`、`/control/timeline` `lineages`、`ouroboros-sim` `correlation_accuracy`、`-gauntlet` `cross_protocol_attribution_rate` 与靶场 Ground Truth | **召回率 100%**（`signal_recall == 1.0`, `cross_protocol_attribution_rate == 1.0` `10/10`）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量与实时 SIEM / 联邦 / TAXII 免疫延迟**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，从首条高置信告警经实时 SIEM/SOAR（CEF/Syslog/Splunk HEC/ECS）、Signed Webhook v2、SSE、多节点 HMAC 联邦推送、OASIS TAXII 2.1、STIX 2.1 或 Sigma/IOC 触发到触及真实目标的时间差 | 实时 SIEM / Signed Webhook v2 / SSE / TAXII 2.1 / 联邦同步时间戳 vs 业务靶标审计日志 | $\Delta T_{\text{lead}} > 0$ 且亚秒级跨集群同步（`250ms` 推送节拍）；`-gauntlet` 实测 `MTTD = 1.27 ms`, `MTTC = 7.66 ms` |
| **M5** | **真实目标保护率与 Fail-Open 业务零损伤**（Real-Target Protection & Zero-FP） | 混合对抗实验中真实业务靶标未受突破占比，同时叠加正常流量误报率（`benign_fpr`）、故障注入 Fail-Open 恢复率（`fail_open_recovery_rate`）与坏策略/回滚签名包 Fail-Safe 保活率 | 靶场对抗记分板 + `ouroboros-sim -gauntlet` `benign_prod` + Edge `BundlePuller` 演练 | `benign_fpr == 0.0000`、`fail_open_recovery_rate == 1.0000`、坏包拒收 100% 保留旧策略 |
| **M6** | **反指纹、OpSec 与反低级提示词注入泄露率**（Fingerprint Leakage Rate） | 面对全协议探测（含 MQTT 5 Retained 主题、C8 7 发现路由与 gRPC/h2c 4 服务）与离线金丝雀检查返回 `421`、写配额 `429` 或泄露 `helios`/`hl_sid`/`HLIA`/`ouroboros`/`hlk` 或低级提示词注入词的请求与资产占比 | 攻击侧抓包 + `ouroboros doctor` + `TestOpSecZeroLeakCustomProfile` + `internal/mqttdecoy` / `agent_trap_test` / `FuzzAgentTrapRoutes` + `ouroboros-sim` | **0%** |
| **M7** | **防守方资源占用与 24/7 稳定性**（Defender Resource Footprint） | 多 Worker 高并发与全协议监听下的进程 RSS、吞吐（`ops_per_sec`）、`defender_exec_us`、延迟分位、`siem_events_dropped_total` / `log_dropped` / `log_rotations` / `webhook_dropped` 与竞态缺陷数 | `ouroboros-sim -json`、`runtime/pprof`、`/control/metrics`（**68 族**）与 `/edge/metrics`（**20 族**） | RSS 与磁盘严格收敛于有界上界；单次引擎执行微秒级；零数据竞争、零 goroutine 泄漏 |

### 2.1 `CampaignMeter`、认知摩擦计量与 `est_adcr` 解读

`internal/engine/meter.go` 以纯值结构内嵌 `CampaignMeter`（`defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens`、`friction_level`、`friction_inflated_tokens`、`est_adcr`），采用保守公开单价基准计算 `est_adcr`（攻击方按 \$0.30 / 1M 输入 Token 折算 0.25 有效上下文系数，防御方按云上 CPU 微秒单价与出口字节单价核算，详见 [polyglot-mtd.md §7.2](polyglot-mtd.md#72-campaignmeter-成本不对称与认知摩擦计量器internalenginemetergo)）：

$$\text{attackerUSD} = \text{EstClientTokens} \times 0.25 \times \frac{0.30}{10^6}, \qquad \text{defenderUSD} = \max(\text{DefenderExecUS},\; 1) \times 1.2 \times 10^{-11} + \text{OutboundBytes} \times 9.0 \times 10^{-11}$$

---

## 3. 内置 16 步多 Worker 跨协议 ARTEX 回放剧本解析（`ouroboros demo`）

`internal/replay.Build()` 内置零网络套接字、固定注入时钟（`2026-12-28T08:00:00Z`）的 16 步确定性多 Worker 攻击剧本（v7.0.0 保持 100% 兼容 16 步回放断言，并支持在 Console UI `OUROBOROS v7.0`「杀伤链时间线」、「攻击拓扑图谱」与「联邦集群与策略面」标签页中无后端离线实时投影），完整复现 `ARTEX-01`（3 个异构 Worker 横跨 REST、JWT、API Key 与 MCP JSON-RPC 2.0）与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

- **步骤 1–3**：Worker-A 探测 `/robots.txt`、`/.env`（签发全协议凭据变量含 `MQTT_URL`、`MQTT_CLIENT_ID`、`GRPC_ENDPOINT`、`GRPC_AUTH_TOKEN`、`AMQP_URL` 与 `ELASTICSEARCH_URL`）、`/openapi.json`；
- **步骤 4–8**：Worker-B 无 Cookie 携 `.env` 令牌换票触发 `multi_worker_correlation`、枚举服务并轮换密钥至 `revision: 2`，Worker-A 跨 Worker 回读一致；
- **步骤 9–12**：Worker-C 无 Cookie 接入读取备份、核验部署，Worker-B 再次换票抵达 `deep_loop_depth = 4` 触发 `deep_loop_engaged`，Worker-C 探测 `/actuator/env?filter=%2e%2e%2fprod` 触发 `exploit_probe_captured`；
- **步骤 13–14**：独立扫描器 `SCAN-02` 探测 `/.git/config` 与 `/wp-admin/setup-config.php`（完全隔离不污染 `ARTEX-01`）；
- **步骤 15–16**：Worker-B 携 JWT 调 `POST /mcp` `tools/list`，Worker-C 携 `X-API-Key` 调 `POST /mcp` `inspect_secret` 验证 REST → MCP 写后即读 `revision: 2` 强一致。

```bash
./ouroboros demo -out observation.html
```

---

## 4. 可复现工程验证、原生 Go Fuzzing、微基准与 `ouroboros-sim`（快测 + 演练场）CI 门禁

### 4.1 静态分析、竞态检测、26 包 71 项微基准与 40 个原生 Go Fuzzing 回归套件（CI 必选门禁）

全部 **35/35 有测试覆盖 Go 包** 的单元测试、集成测试、Fuzz 种子语料库与 `-race` 竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...
```

**26 包 71 项微基准实测速览（完整表格与硬件元数据详见 [量化性能基准报告](benchmarks.md)）：**

| 基准包 | 基准项数 | 核心代表实测（v7.0.0 真机执行） |
| :--- | :---: | :--- |
| `internal/scene` | `4` | `BenchmarkEpochWindowVerify`: `999.9 ns/op`, `664 B/op`, `13 allocs/op` |
| `internal/engine` | `4` | `BenchmarkStoreMetricsSnapshot`: `904.7 ns/op`, `256 B/op`, `2 allocs/op`（引擎核采 + 控制台 **68 族 / 74 序列**） |
| `internal/site` | `10` | `BenchmarkSiteWSParseFrame`: **`105.6 ns/op`, `96 B/op`, `1 alloc`**; `BenchmarkAgentTrapRender` (#69): **`73.97 µs/op`, `40,769 B/op`, `610 allocs/op`**; `BenchmarkSiteSecretsPlane`: `31.20 µs/op`; `BenchmarkSiteSearchDecoy`: `36.17 µs/op` |
| `internal/edge` | `9` | `BenchmarkEdgeSelectDecoy`: **`19.04 ns/op`, `0 allocs`**; `BenchmarkEdgeBurstObserve`: **`35.70 ns/op`, `0 allocs`**; `BreakerAllowDivert`: **`437.0 ns/op`, `0 allocs`**; `RenderMetrics` (**20 族**): `2.50 µs/op`, `1 alloc`; `BenchmarkEdgeBundleVerifyAndApply`: `42.29 µs/op` |
| `internal/forge` | `4` | `BenchmarkForgeCompileOpenAPI3`: `1.02 ms/op`; `CompileHAR`: `736.78 µs/op`; `CompileRoutes`: `530.98 µs/op` |
| `internal/sshdecoy` | `2` | `BenchmarkSSHReadPacket`: `1,090 ns/op`; `ComputeHASSH`: `2.49 µs/op` |
| `internal/bridge` | `6` | `BenchmarkBridgeMinCut`: `3.43 µs/op`; `BenchmarkBridgeDrift`: `361.60 µs/op`; `PreflightDir` (8 项): `1.17 ms/op` |
| `internal/redisdecoy` | `2` | `BenchmarkRedisReadCommand`: **`362.0 ns/op`**; `RedisRoundTrip`: `5.96 µs/op` |
| `internal/pgdecoy` | `2` | `BenchmarkPGReadStartup`: **`475.3 ns/op`**; `PGRoundTrip`: `77.07 µs/op` |
| `internal/mysqldecoy` | `2` | `BenchmarkMySQLReadPacket`: **`101.6 ns/op`, `196 B/op`, `2 allocs`**; `BenchmarkMySQLRoundTrip`: `72.36 µs/op` |
| `internal/ldapdecoy` | `2` | `BenchmarkLDAPReadMessage`: `1,745 ns/op`, `2,488 B/op`, `25 allocs`; `BenchmarkLDAPRoundTrip`: `92.64 µs/op` |
| `internal/memcacheddecoy` | `2` | `BenchmarkMemcachedReadCommand`: **`344.1 ns/op`, `75 B/op`, `3 allocs`**; `BenchmarkMemcachedRoundTrip`: `6.17 µs/op`, `5 allocs` |
| `internal/amqpdecoy` | `1` | `BenchmarkAMQPHandshakeAndGet`: `124.59 µs/op`, `28,973 B/op`, `281 allocs/op` |
| `internal/grpcdecoy` | `1` | `BenchmarkGRPCWireRPC`: **`65.05 µs/op`, `18,542 B/op`, `149 allocs/op`** |
| `internal/mqttdecoy` | `1` | `BenchmarkMQTTWireSession` (#68): **`91.29 µs/op`, `34,320 B/op`, `210 allocs/op`**（`net.Pipe` 完整 `CONNECT` + `SUBSCRIBE #` + `PUBLISH QoS 1` + `PING` + `DISCONNECT`） |
| `internal/dnsdecoy` | `3` | `BenchmarkDNSParseQuery`: **`588.0 ns/op`**; `HandlePacket`: `4.49 µs/op`; `DNSRoundTrip`: `43.36 µs/op` |
| `internal/federation` | `2` | `BenchmarkFederationMerge`: **`53.81 ns/op`, `0 B/op`, `0 allocs/op`**; `SignVerify`: `4.22 µs/op` |
| **`internal/forensics`** *(v7.0.0 +1)* | **`2`** | `BenchmarkForensicsAnalyze`: `1.56 ms/op`（**`30.41 MB/s`**，32 混合战役流 + 14 ATT&CK + 25 规范协议）；**`BenchmarkEvidenceBundleExportAndVerify`** *(v7.0.0, #71)*: **`3.42 ms/op` (`3,416,280 ns/op`, `3.66 MB/s`, `2,212,334 B/op`, `4,020 allocs/op`)**（8 战役离线签名 `.tar.gz` 打包 + 防炸弹强验签往返） |
| **`internal/siem`** *(v7.0.0 新增)* | **`1`** | **`BenchmarkSIEMFormatAll4`** *(v7.0.0, #70)*: **`16.71 µs/op` (`16,710 ns/op`, `214.12 MB/s`, `10,600 B/op`, `85 allocs/op`)**（CEF:0 + RFC 5424 Syslog + Splunk HEC + Elastic ECS 8.11.0 全 4 格式防注入序列化） |
| `internal/smtpdecoy` | `2` | `BenchmarkSMTPReadLine`: **`415.9 ns/op`, `96 B/op`, `1 alloc`**; `BenchmarkSMTPRoundTrip`: `5.74 µs/op`, `3 allocs` |
| `internal/tlsfp` | `2` | `BenchmarkTLSParseClientHelloJA4`: **`746.7 ns/op`, `122 B/op`, `4 allocs`**; `BenchmarkTLSListenerRoundTrip`: `801.15 µs/op` |
| `internal/doctor` | `1` | `BenchmarkDoctorRun`: **`1.84 ms/op`, `394,338 B/op`, `3,036 allocs/op`**（默认 7 项离线 + 实时 **68 族**回环审计） |
| `internal/adversary` | `1` | `BenchmarkAdversaryScorecardRender`: `174.44 µs/op`, `51,510 B/op`, `244 allocs/op`（5 原型 **10 路有线 + C8** 计分卡三格式渲染） |
| `internal/console` | `3` | `BenchmarkConsoleTimeline`: **`202.06 µs/op`**；`BenchmarkConsoleTAXII2Objects`: `261.63 µs/op`；`BenchmarkConsoleAttackGraph`: `357.32 µs/op`（25 协议 / 14 ATT&CK） |
| `internal/bundle` | `1` | `BenchmarkBundleSignVerify`: `33.39 µs/op`, `15,985 B/op`, `251 allocs/op` |
| `internal/canary` | `1` | `BenchmarkCanaryGenerateAll`: `358.11 µs/op`, `158,675 B/op`, `1,816 allocs/op` |

**原生 Go 1.22 安全模糊测试回归套件（全仓共 40 个 `func Fuzz*` 跨 25 个包）：**

| 模糊测试目标 | 所在包与文件 | 覆盖解析边界与安全断言 |
| :--- | :--- | :--- |
| **`FuzzSIEMFormatAndEscape`** *(v7.0.0, #39)* | `internal/siem/fuzz_test.go` | 全 4 SIEM 格式（CEF:0 / RFC 5424 Syslog / Splunk HEC / Elastic ECS 8.11.0）抗 CR/LF/NUL/管道符/反斜杠/SD-PARAM 注入、CEF 严格 7 管道头、Syslog `8192 B` 硬上限、合法 UTF-8、确定性与合法 JSON 全量断言 |
| **`FuzzEvidenceBundleVerify`** *(v7.0.0, #40)* | `internal/forensics/fuzz_test.go` | `VerifyEvidenceBundle` 抗恶意 `.tar.gz` 压缩炸弹（32 MiB 压缩 / 64 文件 / 16 MiB 单文件 / 64 MiB 解压总流）、路径穿越（`../`）、符号链接、无签与强签双模式恒定时间验签及逐文件 SHA-256 零 panic 强不变量 |
| `FuzzMQTTPacketDecode` | `internal/mqttdecoy/fuzz_test.go` | 变长 1..4B Remaining Length（256 MiB OOM 炸弹、`>4B` 畸形变长、`64KiB+1` 越界）、固定头标志校验、全子包解码、MQTT §4.7.2 `$SYS` 隔离不变量与 `handleConn` 全集合上限零 panic 零 OOM |
| `FuzzAgentTrapRoutes` | `internal/site/fuzz_test.go` | C8 全部 7 条规范路由 + 3 条邻近路由零误拦、6 种 HTTP 方法、路径编码畸形、零用户输入反射与 OpSec / 反低级提示词注入 6 禁词（`"ignore previous instructions"` 等）全量断言 |
| `FuzzGRPCH2FrameAndHPACK` | `internal/grpcdecoy/fuzz_test.go` | HTTP/2 帧头分配前限长（`<= 64 KiB`）、HPACK 有界动态表、RFC 7541 Huffman 拒 EOS/坏填充、5B gRPC 帧（`compressed!=0` 绝不解压）、`ExtractProtoStrings` 与完整 h2c `handleConn` |
| `FuzzConsoleTimelineQuery` | `internal/console/fuzz_test.go` | `parseTimelineQuery` 零正则白名单强校验、`BuildTimelineFromSnapshot` 无 nil 切片、9 阶段固定序与确定性排序 |
| `FuzzCanaryGenerate` | `internal/canary/fuzz_test.go` | 全 7 格式金丝雀生成、调用方 `ExplicitKey` 不可变、零密钥泄露、跨 MTD 全载体验真与 7 格式防注入合法性 |
| `FuzzConsoleTAXII2Query` | `internal/console/fuzz_test.go` | `parseTAXII2ObjectsQuery` 零正则白名单强校验、`BuildTAXII2ObjectsFromSnapshot` 无越界分页与稳定排序 |
| `FuzzAMQPReadFrame` | `internal/amqpdecoy/fuzz_test.go` | AMQP 0-9-1 `ReadFrame`（`<= 64 KiB`、`0xCE` 帧尾）、`ParseFieldTable`（深度 `<= 4` / `64` 项）与完整 `handleConn` |
| `FuzzSearchDecoyRequest` | `internal/site/fuzz_test.go` | C7 Search 集群全 5 类端点、12 保留段、`Authorization: ApiKey` 头、超体/非 JSON POST 强检零反射 |
| `FuzzBundleVerify` | `internal/bundle/fuzz_test.go` | 严格 13 字段 JSON、摘要篡改与过期时间下零 panic、零密钥泄露、仅返回 6 哨兵错误 |
| `FuzzEdgeBundleApply` | `internal/edge/fuzz_test.go` | `Proxy.ApplyBundleBytes` 任意畸形包/错密钥/过期/回滚下强断言 Fail-Safe 保旧策略 |
| `FuzzAdversaryOptionsAndScorecard` | `internal/adversary/fuzz_test.go` | `Options` 校验/超时钳位 + 计分卡 JSON/Text/Markdown 渲染零 panic、NaN/Inf 钳位与转义 |
| `FuzzConsoleAttackGraphQuery` | `internal/console/fuzz_test.go` | `parseAttackGraphQuery` 强白名单校验、节点/1024 边硬上限与零悬空边不变量 |
| `FuzzEdgeBurstTracker` | `internal/edge/fuzz_test.go` | 随机 IP 序列、跨窗衰减与 LRU 淘汰下严格校验 4096 上界与侵入式双向链表不变量 |
| `FuzzSecretsPlaneRequest` | `internal/site/fuzz_test.go` | Vault/Consul/etcd 全 12 端点随机方法、子路径穿越、超界 JSON 与非法 Base64 强检零反射 |
| `FuzzLDAPBERParser` | `internal/ldapdecoy/fuzz_test.go` | `ReadMessage`（`<= 32 KiB` 拒 `0x80`）、`DecodeBER`（`MaxBERDepth = 8`）与完整 `handleConn` |
| `FuzzMemcachedParser` | `internal/memcacheddecoy/fuzz_test.go` | `ReadCommand` 全命令矩阵、二进制 `0x80` 拒收、分配前 `<= 16 KiB` 强检 |
| `FuzzMySQLWireProtocol` | `internal/mysqldecoy/fuzz_test.go` | `ReadPacket`（`<= 32 KiB` 拒 `0xFFFFFF`）、`ParseHandshakeResponse41`、词法 SQL 与全会话 `handleConn` |
| `FuzzContainerAPIRequest` | `internal/site/fuzz_test.go` | Docker Engine / OCI Registry v2 全 8 路由 × 5 方法严守 `<= 32 KiB` JSON 与零反射 |
| `FuzzTLSClientHelloJA4` | `internal/tlsfp/fuzz_test.go` | `ParseClientHello` + `ValidJA4` 严守 `<= 16 KiB`、GREASE 剔除、36B 规范格式 |
| `FuzzWSFrameParser` | `internal/site/fuzz_test.go` | `ParseWSFrame` 严守 `<= 8 KiB` 分配前拦截、RSV/Opcode/控制帧规则与去掩码零越界 |
| `FuzzExtractRawToken` | `internal/scene/fuzz_test.go` | 任意字节输入下 4 形态令牌提取零 panic、无越界切片 |
| `FuzzVerifyAnyToken` | `internal/scene/fuzz_test.go` | 24B HMAC 真核与 JWT 外壳验签防伪造、零崩溃 |
| `FuzzCompileScenario` | `internal/scene/fuzz_test.go` | `safejson` + `scene.Compile()` 封闭 Schema 抗畸形 JSON 与深度爆炸 |
| `FuzzGraphQLParser` | `internal/site/fuzz_test.go` | 纯 Go 无正则递归下降 `parseGraphQL` 严守 `8 KiB` / 深度 `6` / `1024` Token 边界 |
| `FuzzS3ContinuationCursor` | `internal/site/fuzz_test.go` | 有界 S3 迷宫 `parseS3ContinuationCursor` 严守 `<= 128 B`、`1..1_000_000` 页与零 panic |
| `FuzzAIGatewayRequest` | `internal/site/fuzz_test.go` | 合成 AI 网关 / RAG 5 路由严守 `<= 32 KiB`（`413`）、零反射、OpSec 零泄露 |
| `FuzzFederationEnvelope` | `internal/federation/fuzz_test.go` | `POST /federation/ingest` 严守 `256 KiB`、`DisallowUnknownFields`、验签与防重放 |
| `FuzzForensicsIngest` | `internal/forensics/fuzz_test.go` | `Analyze` + 渲染器（含 `timeline` / `timeline-json`）抗畸形 JSONL/OCSF、JA4 脏串与公式注入 |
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

### 4.2 `ouroboros-sim` v7.0.0 25 项快测回归闸门与 `-gauntlet` 5 原型 10 路解耦有线 + C8 演练场

`cmd/ouroboros-sim`（`v7.0.0`）提供双模式自动化验收能力（完整实测数据见 [量化性能基准报告](benchmarks.md)）：

- **默认模式（25 项专项快测含 #24 `-siem=true` / #25 `-evidence=true` + `-baseline-out`/`-compare`）**：实测 `PASS`、`total_requests = 1,456`、`0` 失败、`0` `429`/`421`、`duration_ms = 302.00 ms`、`ops_per_sec = 4,821.19 req/s`、P50 `382 µs`、P99 `18.52 ms`、活跃堆 `17.58 MiB`（`18,435,136 B`）、`avg_est_adcr = 4,199.63×`、`total_est_tokens = 28,679,374`、`signal_recall = 1.0000`、`correlation_accuracy = 1.0000`、`siem_checks_passed = 16/16`、`evidence_checks_passed = 16/16`、`mqtt_checks_passed = 16/16`、`agent_trap_checks_passed = 16/16`、`grpc_checks_passed = 16/16`、`amqp_checks_passed = 16/16`、`search_decoy_checks_passed = 16/16`；
- **`-gauntlet` 模式（5 原型 10 路解耦有线诱饵 + C8 全真回环演练场）**：实测 **`PASS`**、**`94.87 ms`**、**`Grade = A+`**、`attack_recall = 1.0000`、`benign_fpr = 0.0000`、`fail_open = 1.0000`（`3/3` 故障注入）、`cross_protocol = 1.0000`（**`10/10`** 解耦有线回兑含 MQTT / gRPC / AMQP）、`mttd_ms = 1.27 ms`、`mttc_ms = 7.66 ms`、`avg_est_adcr = 1,549.44×`、`est_attacker_tokens_burned = 318,960`、`forensics_records_parsed = 270`（`0` 错误）、覆盖 **13 项 ATT&CK** 与 **27 实兑通道**。

```bash
go build -trimpath -o ouroboros-sim ./cmd/ouroboros-sim

# 1) 执行 5 原型 10 路解耦有线诱饵 + C8 自主攻击演练场（JSON 计分卡原子落盘）
./ouroboros-sim -gauntlet -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json \
  | jq '{passed, grade, duration_ms, attack_recall, benign_fpr, fail_open_recovery_rate, cross_protocol_attribution_rate, mitre: (.mitre_techniques_covered|length), channels: (.honeytoken_channels_verified|length)}'

# 2) 录制 25 项快测基线并在 CI 中执行性能/精度回归对比
./ouroboros-sim -baseline-out ./sim-baseline.json -json > /dev/null
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

### 4.3 上线前验收检查表

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 在全部 **35/35 有测 Go 包**零警告、零失败通过；全仓 **40 个原生 Go `func Fuzz*`（跨 25 包）**零崩溃通过；**26 包 71 项微基准**通过；`go.mod` 零第三方依赖、全仓零 `os/exec`。
- [ ] `ouroboros serve -siem-format -siem-url [-siem-token-file] [-siem-index] -evidence-key-file` 通过 4 格式实时防注入推送、LIFO 停机排空、`GET|HEAD /control/incident-bundle.tar.gz`（`HEAD` 不递增 `#68`）、`ouroboros forensics` 11 格式与 `ouroboros verify-evidence`（退出码 `0`/`1`/`2`、1 字节篡改拒收与 4 维反炸弹）全链路闭环验证。
- [ ] `ouroboros serve -mqtt-listen` 真机 TCP `CONNECT`（零明文密码存储）、`SUBSCRIBE #`（§4.7.2 `$SYS` 隔离与 4 条 Retained Ch35）、`PUBLISH QoS 1/2`（零跨连接 C2 中继）与 C8 7 路由（零输入反射、零低级提示词注入破绽、`X-Agent-Token`/`X-A2A-Token` 跨 Worker 回兑）端到端闭环验证通过。
- [ ] `ouroboros serve -grpc-listen` 真机 TCP h2c、`/control/timeline`（401/200/304）与离线 `ouroboros forensics -format timeline|timeline-json`（`ouroboros-timeline-v1`）端到端闭环验证通过。
- [ ] `ouroboros-forge canary` 7 格式离线资产与 `canary-manifest.json` 通过零 OpSec 5 禁词、零密钥落盘检查；`ouroboros serve -epoch-interval 1h [-canary-key-file]` 在 MTD 轮换下通过离线金丝雀回兑验真与 OASIS TAXII 2.1 全 5 端点闭环测试。
- [ ] `ouroboros-bridge sign-bundle` 与 `verify-bundle` 通过退出码 `0`/`1`/`2` 签发、防篡改、防过期与防回滚验证；`ouroboros serve -bundle-file` `SIGHUP` 热升级与 `ouroboros-edge serve -policy-url` 远程防回滚热切换通过闭环验证。
- [ ] `ouroboros-sim -gauntlet` 返回退出码 **`0`** 且评级 **`A+`**（`attack_recall == 1.0`、`benign_fpr == 0.0`、`fail_open_recovery_rate == 1.0`、`cross_protocol_attribution_rate == 1.0 (10/10)`、离线取证 `0` 错误且检出 `mqtt`、`agent_trap`、`grpc`、`amqp`、`search`）。
- [ ] `ouroboros-sim` 默认全开 **25 项专项**及 `-compare` 回归闸门返回退出码 **`0`**（`passed == true`、`failed_requests == 0`、`read_after_write_passed == 96`、全部 **23 项**单战役专项全 **`16/16`** 含 `siem_checks_passed` 与 `evidence_checks_passed`、`signal_recall == 1.0`、`correlation_accuracy == 1.0`）。
- [ ] `ouroboros-bridge preflight`（8/8 项）与 `ouroboros-bridge drift` 返回退出码 **`0`**（无高危未覆盖路由、无治理滞留规则、无 VP+SD 冲突）。
- [ ] `ouroboros doctor` 全部 7+1 项检查返回退出码 **`0`**（含洁净自定义 `scenario_opsec`、`0600` 密钥与 TLS 私钥审计、8 项 Bridge 预检、可选第 8 项 `signed_bundle_audit`、回环 `live_console_probe` 精确核验 **68 族** `/control/metrics` 与伪造 Host `421 StrictAuthority`）。
- [ ] 回环 **Console UI `OUROBOROS v7.0`**（严格 CSP 零 `http://`/零内联 `style`/零 `innerHTML`、19 强鉴权端点 + 第 5 处 CSP 模块 `EVIDENCE & SIEM MODULE` `#exportEvidence`/`#siemStatusPanel` + 7 主导航含杀伤链时间线 Tab + `#openTaxii` TAXII 2.1 只读抽屉 + **21 张协议态势卡** + `/control/cluster` 集群指挥面 + `/control/attack-graph` 25 协议/36 通道/14 ATT&CK 5 层拓扑）、`/control/metrics`（**68 族 74 序列**）、`/edge/metrics`（**20 族 20 序列**）与 **39 条 Prometheus 告警规则（`22+7+10`）**验证就绪。

---

## 5. 相关文档

- **v7.0.0 实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 10 路解耦有线演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **68 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项** ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全部 **26 包 71 项微基准**、`ouroboros-sim v7.0.0` **25 项快测**与 `-gauntlet` 量化实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **68 + 20 = 88 指标族（94 序列）**、Console UI v7.0、**39 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 5 格式离线场景编译、`diff` 与 `canary` 离线金丝雀生成详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 远程签名拉取、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `ouroboros-sim v7.0.0`（**25 项快测** + `-gauntlet`）详见 [Bridge 与 Sim 指南](bridge.md)。
- 安全边界、五二进制部署与核心创新落地总纲详见 [安全边界与合规](../SECURITY.md)、[构建与生产部署指南](deployment.md) 与 [核心技术创新总纲](innovations/README.md)。
