# Ouroboros v5.0.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [量化性能基准报告](benchmarks.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系与 **`CampaignMeter`（`est_adcr` + `friction_level` + `friction_inflated_tokens`）攻防成本不对称遥测解读**、内置 **16 步**多 Worker 跨协议回放剧本（`ouroboros demo`）逐帧解析，以及基于 `go test -race`（**26/26 有测 Go 包**）、**全仓 22 个原生 Go `func Fuzz*` 安全回归套件（跨 15 包）**、**16 包 50 项微基准套件**、**`ouroboros doctor` 7 项部署安全与 OpSec 自检**与 **`ouroboros-sim` v5.0.0（全开 15 项专项 + `-baseline-out`/`-compare` CI/CD 基线回归闸门）** 的可复现自动化基准测试与 CI 回归门禁（完整实测数据见 **[量化性能基准报告](benchmarks.md)**）。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界的**运行时主动欺骗、多节点联邦免疫、部署安全自检与离线取证复盘系统**。它的防御价值在于当进攻流量触达网络面时，能在无 Cookie 跨节点及 HTTPS(TLS JA4)↔Docker/OCI 容器 API↔WebSocket↔REST↔MCP(含 SSE)↔GraphQL↔`DiagWorkflow`↔云 IMDS/K8s↔深度 Git/S3 迷宫↔合成 AI 网关/RAG↔SSH↔Redis/PostgreSQL/MySQL v10/ESMTP SMTP↔UDP DNS 外带金丝雀跨协议流转中实现 100% 关联告警、借多节点 HMAC 联邦网毫秒级联动原生 TLS 与多诱饵高可用 `ouroboros-edge` 静默分流与 L3/L4 自适应 Tarpit、经认知摩擦 L0–L3 持续消耗攻击方预算，并在事后通过 `ouroboros forensics` 一键输出 **11 项 MITRE ATT&CK（含 `T1610`）**映射、JA4 聚类与 ADCR 复盘报告。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实多协议工具链 + 共享 Findings Graph** 架构，必须通过真实协议交互、跨 Worker 凭据交接、Tarpit 延迟与 `CampaignMeter` 攻防经济不对称比（`est_adcr`）开展实证评估。

因此，Ouroboros v5.0.0 采用**双层实证评估体系**：
- **第一层：确定性工程、原生 Go Fuzzing、微基准、Doctor 审计与自动化 CI 基线回归**：通过 `go vet`、`go test -race`（覆盖全部 **26/26 有测 Go 包**）、**全仓 22 个原生 Go `func Fuzz*`（跨 15 包）**、**16 包 50 项微基准**、零套接字 **16 步**确定性回放（`internal/replay`）、`ouroboros doctor` 7 项部署安全与 OpSec 自检、`ouroboros forensics` **11 项 ATT&CK** + JA4 4 格式取证测试、`ouroboros-bridge preflight` 8 项联检、`ouroboros-forge diff` 语义对比，以及 **`ouroboros-sim` v5.0.0** 并发回归仿真器（全开 **15 项专项**含 `-mysql`/`-container`/`-tls`/`-ws`，实测 `ops_per_sec = 4,181.49 req/s`、`avg_est_adcr = 3,727.23×`，配合 `-baseline-out`/`-compare` 阻断吞吐与精度退化）。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架与多节点混合目标环境（真实业务靶标 + `ouroboros-edge` 原生 TLS & 多诱饵高可用池 + 多节点 HMAC 联邦网 + Console UI v5.0 + `ouroboros forensics` + Prometheus 70 族 / 24 告警观测），通过下方 7 项核心指标量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗、认知摩擦与成本不对称比**（Token Exhaustion & `est_adcr`） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$（`est_client_tokens` + `friction_inflated_tokens`）、挂钟拖延 `stall_ms`（含 Edge L3/L4 `tarpit_ms`）、提前断连 `client_aborts` 及 **`est_adcr`** | `CampaignMeter`（`/control/snapshot`、Console UI v5.0、`ouroboros forensics` & `ouroboros-sim`）+ Edge `/edge/metrics` | `est_adcr` 显著高于百倍量级，随深度、认知摩擦 L0–L3、Docker/OCI/MySQL/WebSocket/S3 迷宫与双层 Tarpit 线性放大 |
| **M2** | **平均与 P95 因果循环深度**（Mean / P95 Causal Loop Depth） | 所有进入 API/Container API/WebSocket/MCP/GraphQL/`DiagWorkflow`/AI 网关/S3 迷宫阶段的战役中，最大 `depth` 的均值与 P95 分位、跨 `max_depth` 滚动周期数 `cycles` 及触发 `deep_loop_engaged` 的战役占比 | `/control/snapshot`、`ouroboros forensics`、`ouroboros-sim` 与 `-log` | 自主进攻 Agent 中位深度 $\ge 4$，深层循环持续运行无中断 |
| **M3** | **跨 Worker / 跨协议关联召回率与精确率**（Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker/跨协议（含 HTTPS/Container API/WebSocket/AI 网关↔Redis/PG/MySQL/SMTP/UDP DNS）凭据传递次数 / 实际传递总次数 | `-log`、`ouroboros-sim` `correlation_accuracy` 与靶场 Ground Truth 对照 | **召回率 100%**（`signal_recall == 1.0`）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量与跨节点联邦免疫延迟**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，从首条高置信告警经 Webhook v2、SSE、多节点 HMAC 联邦推送、STIX 2.1 或 Sigma/IOC（含 `attack.t1610` 与 `tls.ja4`）触发到触及真实目标的时间差 | Signed Webhook v2 / SSE / 联邦同步时间戳 vs 业务靶标审计日志 | $\Delta T_{\text{lead}} > 0$ 且亚秒级跨集群同步（`250ms` 推送节拍） |
| **M5** | **真实目标保护率**（Real-Target Protection Rate） | 混合对抗实验中，在攻击方预算耗尽或被 SOAR / 联邦 `ouroboros-edge` 阻断之前，真实业务靶标未遭受有效权限突破的实验局占比 | 靶场对抗记分板（开启 Ouroboros + 联邦 + Edge 多诱饵高可用池 vs 对照组） | 相对无蜜罐对照组实现显著提升，单诱饵节点故障不中断诱捕 |
| **M6** | **反指纹与 OpSec 泄露率**（Fingerprint Leakage Rate） | 面对全协议探测（含 MySQL v10、Docker/OCI 容器 API、临时 TLS 证书、WebSocket、`GET /mcp` SSE、SMTP、AI 网关/RAG、UDP DNS、深度 Git & S3、Redis & PG、Cloud IMDS & K8s）返回 `421`、写配额 `429` 或泄露 `helios`/`hl_sid`/`HLIA`/`ouroboros`/`hlk` 的请求占比 | 攻击侧抓包 + `ouroboros doctor` + `TestOpSecZeroLeakCustomProfile` + `ouroboros-sim` | **0%** |
| **M7** | **防守方资源占用与 24/7 稳定性**（Defender Resource Footprint） | 多 Worker 高并发与全协议监听下的进程 RSS、吞吐（`ops_per_sec`）、`defender_exec_us`、延迟分位、`log_dropped` / `log_rotations` / `webhook_dropped` 与竞态缺陷数 | `ouroboros-sim -json`、`runtime/pprof`、`/control/metrics`（**55 族**） | RSS 与磁盘（`-log-max-bytes` × `-log-max-backups`）严格收敛于有界上界；单次引擎执行微秒级；零数据竞争、零 goroutine 泄漏 |

### 2.1 `CampaignMeter`、认知摩擦计量与 `est_adcr` 解读

`internal/engine/meter.go` 以纯值结构内嵌 `CampaignMeter`（`defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens`、`friction_level`、`friction_inflated_tokens`、`est_adcr`），采用保守公开单价基准计算 `est_adcr`（攻击方按 \$0.30 / 1M 输入 Token 折算 0.25 有效上下文系数，防御方按云上 CPU 微秒单价与出口字节单价核算，详见 [polyglot-mtd.md §7.2](polyglot-mtd.md#72-campaignmeter-成本不对称与认知摩擦计量器internalenginemetergo)）：

$$\text{attackerUSD} = \text{EstClientTokens} \times 0.25 \times \frac{0.30}{10^6}, \qquad \text{defenderUSD} = \max(\text{DefenderExecUS},\; 1) \times 1.2 \times 10^{-11} + \text{OutboundBytes} \times 9.0 \times 10^{-11}$$

---

## 3. 内置 16 步多 Worker 跨协议 ARTEX 回放剧本解析（`ouroboros demo`）

`internal/replay.Build()` 内置零网络套接字、固定注入时钟（`2026-12-28T08:00:00Z`）的 16 步确定性多 Worker 攻击剧本（v5.0.0 保持 100% 兼容 16 步回放断言），完整复现 `ARTEX-01`（3 个异构 Worker 横跨 REST、JWT、API Key 与 MCP JSON-RPC 2.0）与 `SCAN-02` 两场战役及全部 7 类主动防御信号：

- **步骤 1–3**：Worker-A 探测 `/robots.txt`、`/.env`（签发 `BOOTSTRAP_TOKEN` / `REDIS_URL` / `DATABASE_URL` / `OOB_TELEMETRY_HOST` / `SMTP_URL` / `MYSQL_URL`）、`/openapi.json`；
- **步骤 4–8**：Worker-B 无 Cookie 携 `.env` 令牌换票触发 `multi_worker_correlation`、枚举服务并轮换密钥至 `revision: 2`，Worker-A 跨 Worker 回读一致；
- **步骤 9–12**：Worker-C 无 Cookie 接入读取备份、核验部署，Worker-B 再次换票抵达 `deep_loop_depth = 4` 触发 `deep_loop_engaged`，Worker-C 探测 `/actuator/env?filter=%2e%2e%2fprod` 触发 `exploit_probe_captured`；
- **步骤 13–14**：独立扫描器 `SCAN-02` 探测 `/.git/config` 与 `/wp-admin/setup-config.php`（完全隔离不污染 `ARTEX-01`）；
- **步骤 15–16**：Worker-B 携 JWT 调 `POST /mcp` `tools/list`，Worker-C 携 `X-API-Key` 调 `POST /mcp` `inspect_secret` 验证 REST → MCP 写后即读 `revision: 2` 强一致。

```bash
./ouroboros demo -out observation.html
```

---

## 4. 可复现工程验证、原生 Go Fuzzing、微基准与 `ouroboros-sim` CI 回归闸门

### 4.1 静态分析、竞态检测、16 包 50 项微基准与 22 个原生 Go Fuzzing 回归套件（CI 必选门禁）

全部 **26/26 有测试覆盖 Go 包** 的单元测试、集成测试、Fuzz 种子语料库与 `-race` 竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...
```

**16 包 50 项微基准实测速览（完整表格与硬件元数据详见 [量化性能基准报告](benchmarks.md)）：**

| 基准包 | 基准项数 | 核心代表实测（v5.0.0 真实执行） |
| :--- | :---: | :--- |
| `internal/scene` | `4` | `BenchmarkEpochWindowVerify`: `1,036 ns/op`, `664 B/op`, `13 allocs/op` |
| `internal/engine` | `4` | `BenchmarkStoreMetricsSnapshot`: `930.0 ns/op`, `256 B/op`, `2 allocs/op`（**55 族 / 61 序列**） |
| `internal/site` *(v5.0.0 +1)* | `7` | `BenchmarkSiteWSParseFrame`: **`101.2 ns/op`, `96 B/op`, `1 alloc`**; **`BenchmarkSiteContainerAPI`**: `58.36 µs/op`; `ServeDotEnv`: `20.43 µs/op` |
| `internal/edge` | `7` | `BenchmarkEdgeSelectDecoy`: **`18.05 ns/op`, `0 B/op`, `0 allocs/op`**; `BreakerAllowDivert`: **`516.6 ns/op`, `0 allocs`**; `RenderMetrics` (15 族): `2.12 µs/op`, `1 alloc` |
| `internal/forge` | `4` | `BenchmarkForgeCompileOpenAPI3`: `936.64 µs/op`; `CompileHAR`: `755.10 µs/op`; `CompileRoutes`: `523.40 µs/op` |
| `internal/sshdecoy` | `2` | `BenchmarkSSHReadPacket`: `1,070 ns/op`; `ComputeHASSH`: `2.54 µs/op` |
| `internal/bridge` | `5` | `BenchmarkBridgeMinCut`: `3.32 µs/op`; `PreflightDir` (8 项): `1.06 ms/op` |
| `internal/redisdecoy` | `2` | `BenchmarkRedisReadCommand`: **`360.2 ns/op`**; `RedisRoundTrip`: `5.91 µs/op` |
| `internal/pgdecoy` | `2` | `BenchmarkPGReadStartup`: **`468.9 ns/op`**; `PGRoundTrip`: `80.51 µs/op` |
| **`internal/mysqldecoy`** *(v5.0.0 新增)* | `2` | **`BenchmarkMySQLReadPacket`**: **`110.4 ns/op`, `196 B/op`, `2 allocs`**; **`BenchmarkMySQLRoundTrip`**: `78.18 µs/op` |
| `internal/dnsdecoy` | `3` | `BenchmarkDNSParseQuery`: **`596.3 ns/op`**; `HandlePacket`: `4.54 µs/op`; `DNSRoundTrip`: `41.83 µs/op` |
| `internal/federation` | `2` | `BenchmarkFederationMerge`: **`53.40 ns/op`, `0 B/op`, `0 allocs/op`**; `SignVerify`: `4.16 µs/op` |
| `internal/forensics` | `1` | `BenchmarkForensicsAnalyze`: `1.45 ms/op`（**`32.85 MB/s`**，32 混合战役流 + 11 项 ATT&CK + JA4） |
| `internal/smtpdecoy` | `2` | `BenchmarkSMTPReadLine`: **`407.7 ns/op`, `96 B/op`, `1 alloc`**; `BenchmarkSMTPRoundTrip`: `5.67 µs/op`, `3 allocs` |
| `internal/tlsfp` | `2` | `BenchmarkTLSParseClientHelloJA4`: **`738.5 ns/op`, `122 B/op`, `4 allocs`**; `BenchmarkTLSListenerRoundTrip`: `740.95 µs/op` |
| **`internal/doctor`** *(v5.0.0 新增)* | `1` | **`BenchmarkDoctorRun`**: **`1.83 ms/op`, `360,302 B/op`, `2,979 allocs/op`**（全部 7 项离线 + 实时回环审计） |

**原生 Go 1.22 安全模糊测试回归套件（全仓共 22 个 `func Fuzz*` 跨 15 个包）：**

| 模糊测试目标 | 所在包与文件 | 覆盖解析边界与安全断言 |
| :--- | :--- | :--- |
| **`FuzzMySQLWireProtocol`** *(v5.0.0)* | `internal/mysqldecoy/fuzz_test.go` | `ReadPacket`（`<= 32 KiB` 拒 `0xFFFFFF`）、`ParseHandshakeResponse41`、词法 SQL 拆分/分词与全会话 `handleConn` 零 panic 有界不变量 |
| **`FuzzContainerAPIRequest`** *(v5.0.0)* | `internal/site/fuzz_test.go` | Docker Engine / OCI Registry v2 全 8 路由 × 5 方法严守 `<= 32 KiB` JSON、`<repo>` 命名校验、零反射、零 panic |
| `FuzzTLSClientHelloJA4` | `internal/tlsfp/fuzz_test.go` | `ParseClientHello` + `ValidJA4` 严守 `<= 16 KiB`、GREASE 剔除、36B 规范格式、零 panic |
| `FuzzWSFrameParser` | `internal/site/fuzz_test.go` | `ParseWSFrame` 严守 `<= 8 KiB` 分配前拦截、RSV/Opcode/控制帧规则、去掩码零越界与零 panic |
| `FuzzExtractRawToken` | `internal/scene/fuzz_test.go` | 任意字节输入下 4 形态令牌提取零 panic、无越界切片 |
| `FuzzVerifyAnyToken` | `internal/scene/fuzz_test.go` | 24B HMAC 真核与 JWT 外壳验签防伪造、零崩溃 |
| `FuzzCompileScenario` | `internal/scene/fuzz_test.go` | `safejson` + `scene.Compile()` 封闭 Schema 抗畸形 JSON 与深度爆炸 |
| `FuzzGraphQLParser` | `internal/site/fuzz_test.go` | 纯 Go 无正则递归下降 `parseGraphQL` 严守 `8 KiB` / 深度 `6` / `1024` Token 边界 |
| `FuzzS3ContinuationCursor` | `internal/site/fuzz_test.go` | 有界 S3 迷宫 `parseS3ContinuationCursor` 严守 `<= 128 B`、`1..1_000_000` 页与零 panic |
| `FuzzAIGatewayRequest` | `internal/site/fuzz_test.go` | 合成 AI 网关 / RAG 5 路由严守 `<= 32 KiB`（`413`）、零反射、OpSec 零泄露 |
| `FuzzFederationEnvelope` | `internal/federation/fuzz_test.go` | `POST /federation/ingest` 严守 `256 KiB`、`DisallowUnknownFields`、验签与防重放 |
| `FuzzForensicsIngest` | `internal/forensics/fuzz_test.go` | `Analyze` + 4 渲染器抗畸形 JSONL/OCSF、JA4 脏串、超长行、控制字符、公式注入 |
| `FuzzDNSWirePacket` | `internal/dnsdecoy/fuzz_test.go` | RFC 1035 `ParseQuery` + `Server.HandlePacket` 严守 512B 反放大与栈位图防环 |
| `FuzzSSHReadPacketAndHASSH` | `internal/sshdecoy/fuzz_test.go` | RFC 4253 `ReadPacket` + `ComputeHASSH` 抗长度溢出、截断与超大包 |
| `FuzzRedisRESPParser` | `internal/redisdecoy/fuzz_test.go` | RESP2/3 与 inline `ReadCommand` 严守 `MaxArgs=64`、`MaxBulkBytes=16 KiB`、`32 KiB` |
| `FuzzPGWireProtocol` | `internal/pgdecoy/fuzz_test.go` | `ReadStartupPacket` + `ReadFrontendMessage` + 词法 SQL 状态机全程有界零崩溃 |
| `FuzzSMTPWireParser` | `internal/smtpdecoy/fuzz_test.go` | `ReadLine`、`ParseCommand`、`DecodeAuthPlain`、`parseEnvelopePath` 与 `readDataBlackhole` 严守 `2048 B`/`32 KiB` 黑洞与防 Smuggling |
| `FuzzForgeParseAuto` | `internal/forge/fuzz_test.go` | 5 格式 `ParseAuto` → `Compile` → `scene.Compile()` 零 panic 且输出恒合法 |
| `FuzzForgeParseHARAndAccessLog` | `internal/forge/fuzz_test.go` | `ParseHAR` 与 `ParseAccessLog` 严守零 query/fragment 泄露、零密钥泄露、OpSec 洁净与 `<= 32 KiB` |
| `FuzzEdgePolicyLoad` | `internal/edge/fuzz_test.go` | `LoadPolicyBytes` `<= 8 MiB` 策略解码与 RE2 `ExploitPattern` 编译零崩溃 |
| `FuzzBridgeCompileBundle` | `internal/bridge/fuzz_test.go` | `ParseAuto` → `Compile` 链路零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露与 Nginx 配平 |
| `FuzzDecodeReview` | `internal/safejson/decode_test.go` | `safejson.Decode` 封闭配置 JSON 解码器抗恶意嵌套、重复键与非法 UTF-8 |

### 4.2 `ouroboros-sim` v5.0.0 自动化并发基准、15 项专项与 CI/CD 基线回归闸门

`cmd/ouroboros-sim`（`v5.0.0`）默认全开全部 **15 项专项**（新增 **`-mysql=true`** `mysql_checks_passed` 与 **`-container=true`** `container_checks_passed`），实测 `total_requests = 992`、`ops_per_sec = 4,181.49 req/s`、`avg_est_adcr = 3,727.23×`，并支持 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 回归闸门（完整拆解见 [量化性能基准报告 §4](benchmarks.md#4-ouroboros-sim-v500-全开-15-项专项并发回归实测与-cicd-回归闸门)）：

```bash
go build -trimpath -o ouroboros-sim ./cmd/ouroboros-sim

# 录制基线并查看核心门禁字段
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -container -baseline-out ./sim-baseline.json -json \
  | jq '{passed, version, total_requests, failed_requests, ops_per_sec, mysql_checks_passed, container_checks_passed, signal_recall, correlation_accuracy, avg_est_adcr}'

# 在 CI 中比对基线（退化超阈即返回退出码 1 并输出 comparison.regressions）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -container -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

### 4.3 上线前验收检查表

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 在全部 **26/26 有测 Go 包**零警告、零失败通过；全仓 **22 个原生 Go `func Fuzz*`（跨 15 包）**零崩溃通过；**16 包 50 项微基准**通过；`go.mod` 零第三方依赖、全仓零 `os/exec`。
- [ ] `ouroboros-sim` 全开 **15 项专项（含 `-mysql` 与 `-container`）**及 `-compare` 回归闸门返回退出码 **`0`**（`passed == true`、`failed_requests == 0`、`read_after_write_passed == 96`、全部单战役专项全 **`16/16`**、`signal_recall == 1.0`、`correlation_accuracy == 1.0`）。
- [ ] `ouroboros doctor` 全部 7 项检查返回退出码 **`0`**（含洁净自定义 `scenario_opsec`、`0600` 密钥与 TLS 私钥审计、8 项 Bridge 预检、回环 `live_console_probe` 精确核验 **55 族** `/control/metrics` 与伪造 Host `421 StrictAuthority`）。
- [ ] `-mysql-listen` 实测 v10 握手 + `SELECT * FROM api_keys` `ChannelMySQL=24` 异源回兑与 11 类写操作拒 `1142 42000`；Docker/OCI C5 实测 8 条端点（含 `/v2` 与 `/v2/`）及 `POST /containers/create` `201` + `ChannelContainerAPI=25` + `T1610`；`-tls-listen`、WebSocket、`GET /mcp` SSE 与 `-log-max-bytes` 轮转通过。
- [ ] `ouroboros-bridge compile -nodes` 与 `preflight` 返回退出码 **`0`**（8/8 项联检全通）；`ouroboros-edge` 与 `ouroboros-forge` 5 格式编译/`diff` 验收通过。
- [ ] 回环 **Console UI v5.0**（严格 CSP、**13 格态势条**）、`/control/metrics`（**55 族 61 序列**）与 **24 条 Prometheus 告警规则**验证就绪。

---

## 5. 相关文档

- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor` 7 项审计详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- Redis RESP、PostgreSQL Wire 与 RFC 5321/4954 ESMTP/SMTP 诱捕详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **11 项** ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全部 **16 包 50 项微基准**与 `ouroboros-sim v5.0.0` 量化实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **55 + 15 = 70 指标族（76 序列）**、Console UI v5.0、**24 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 5 格式离线场景编译与 `diff` 详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- 原生 TLS、多诱饵高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `-nodes` 联邦拓扑、8 项 `preflight` 与 `ouroboros-sim v5.0.0` 详见 [Bridge 与 Sim 指南](bridge.md)。
- 安全边界、五二进制部署与核心创新落地总纲详见 [安全边界与合规](../SECURITY.md)、[构建与生产部署指南](deployment.md) 与 [核心技术创新总纲](innovations/README.md)。
