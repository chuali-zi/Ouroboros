# Ouroboros v3.2.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [数据面协议诱捕手册](data-decoys.md) · [量化性能基准报告](benchmarks.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系与 **`CampaignMeter`（`est_adcr`）攻防成本不对称遥测解读**、内置 **16 步**多 Worker 跨协议回放剧本（`ouroboros demo`）逐帧解析，以及基于 `go test -race`（**19/19 有测 Go 包**）、**全仓 11 个原生 Go `func Fuzz*` 安全回归套件**（10 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 跨 9 包）、**9 包 31 项微基准套件**与 **`ouroboros-sim` v3.2.0（`-mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true`）** 的可复现自动化基准测试与 CI 回归门禁（完整实测数据见 **[量化性能基准报告](benchmarks.md)**）。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界的**运行时主动欺骗与边缘动态免疫系统**。它的防御价值不在于“扫描出多少行缺陷代码”，而在于当真实进攻流量触达网络面时，能否第一时间吸引自动化探索、在无 Cookie 跨节点及 REST↔MCP↔GraphQL↔`DiagWorkflow`↔云 IMDS/K8s↔SSH↔**Redis/PostgreSQL** 跨协议流转中实现 100% 关联告警、借 `ouroboros-edge` 静默分流消耗攻击方预算并为真实业务资产争取封禁窗口。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实 HTTP/MCP/GraphQL/Cloud IMDS/K8s/SSH/Redis/PostgreSQL 工具链 + 共享 Findings Graph** 架构。单轮静态多选题既无法执行真实网络请求，也无法检验多 Worker 跨协议凭据交接与数据面横向移动闭环，更无法度量两阶段 Tarpit 延迟与 `CampaignMeter` 实时刻画的攻防经济不对称比（`est_adcr`）。

因此，Ouroboros v3.2.0 采用**双层实证评估体系**：
- **第一层：确定性工程、原生 Go Fuzzing、微基准与自动化并发回归**：通过 `go vet`、`go test -race`（覆盖全部 **19/19 有测 Go 包**）、**10 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 共 11 个 `func Fuzz*` 跨 9 包**、**9 包 31 项微基准**、零套接字 **16 步**确定性回放（`internal/replay`）以及 **`ouroboros-sim` v3.2.0** 并发回归仿真器（`-mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true`），验证多形态与宽限纪元凭据验签、三协议写后即读一致（6 项 RAW/战役）、云 IMDS/K8s 与 **Redis/PostgreSQL 跨协议双向归因**（`cloud_checks_passed`、`redis_checks_passed`、`pg_checks_passed`）、无 `429`/`421` 泄露、OpSec 零泄露、并发竞态与 `CampaignMeter` 实测基线（`avg_est_adcr = 3,335.68×`）。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架（含 Planner + 多 Worker）与混合目标环境（真实业务靶标 + `ouroboros-edge` Fail-Open 代理 + `ouroboros-bridge`/`forge` 动态防线 + Console UI v3.2 + Prometheus 观测），通过下方 7 项核心指标与 `CampaignMeter` 实时计量量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗与成本不对称比**（Token Exhaustion & `est_adcr`） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$（实时估算 `est_client_tokens`）、挂钟拖延 `stall_ms`、提前断连 `client_aborts` 及攻防成本不对称比 **`est_adcr`** | `CampaignMeter`（`/control/snapshot`、Console UI v3.2 & `ouroboros-sim`）+ 进攻侧 Token 账单 + JSONL/OCSF `-log` | `est_adcr` 显著高于百倍量级，随深度与 Tarpit 延迟线性放大 |
| **M2** | **平均与 P95 因果循环深度**（Mean / P95 Causal Loop Depth） | 所有进入 API/MCP/GraphQL/`DiagWorkflow` 阶段的战役中，最大 `depth` 的均值与 P95 分位、跨 `max_depth` 滚动周期数 `cycles`、覆盖 `vhosts` 数量及触发 `deep_loop_engaged` 的战役占比 | `/control/snapshot`、`ouroboros-sim` 报告与 `-log` | 自主进攻 Agent 中位深度 $\ge 4$，深层循环持续运行无中断 |
| **M3** | **跨 Worker / 跨协议关联召回率与精确率**（Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker/跨协议（含 HTTP↔Redis/PG）凭据传递次数 / 实际传递总次数；误合并率 = 独立攻击源被错误归并的比例 | `-log`、`ouroboros-sim` `correlation_accuracy` 与靶场 Ground Truth 对照 | **召回率 100%**（`signal_recall == 1.0`）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，即从首条高置信告警经 Signed Webhook v2、SSE `/control/verdicts/stream`、`/control/verify-token` 或 STIX 2.1 导出触发，到攻击方触及或利用真实业务目标的时间差 | Signed Webhook v2 / SSE / STIX 2.1 时间戳 vs 真实业务靶标审计日志时间戳 | $\Delta T_{\text{lead}} > 0$ 且显著大于 SOAR 自动封禁响应时长（秒级） |
| **M5** | **真实目标保护率**（Real-Target Protection Rate） | 混合对抗实验中，在攻击方预算耗尽或被 SOAR 依据 Ouroboros 告警阻断之前，真实业务靶标未遭受有效权限突破的实验局占比 | 靶场对抗记分板（开启 Ouroboros + Bridge 影子分流 + SOAR vs 对照组） | 相对无蜜罐对照组实现显著提升，将多阶段渗透阻断或牵制于诱捕面 |
| **M6** | **反指纹与 OpSec 泄露率**（Fingerprint Leakage Rate） | 面对扫描器、编码探针、任意 `Host`、高频轮换、多形态与纪元轮转凭据及三协议一致性自检时，返回 `421`、写配额 `429`、自定义画像在全路由（含 Redis/PG / Cloud IMDS & K8s / GraphQL / `DiagWorkflow` / `OrgMesh` / `EpochWindow`）泄露 `helios`/`hl_sid`/`HLIA`/`ouroboros` 或出现写后即读矛盾的请求占比 | 攻击侧抓包 + `TestOpSecZeroLeakCustomProfile` + `ouroboros-sim` | **0%** |
| **M7** | **防守方资源占用与稳定性**（Defender Resource Footprint） | 多 Worker 高并发与开启 Tarpit / SSH / Redis / PG 条件下，进程 RSS、吞吐（`ops_per_sec`）、`defender_exec_us`、微秒级延迟分位（`p50`/`p95`/`p99`），以及 `log_dropped` / `webhook_dropped` 与竞态缺陷数 | `ouroboros-sim -json`、`runtime/pprof`、`/control/snapshot` | RSS 严格收敛于有界上界；单次引擎执行微秒级；零数据竞争、零 goroutine 泄漏 |

### 2.1 `CampaignMeter` 与 `est_adcr` 攻防成本不对称遥测解读

`internal/engine/meter.go` 以纯值结构将 **`CampaignMeter`** 内嵌至每条 `CampaignSummary.meter`（并配合战役内固定 `[24]uint32` 滑动复合令牌环实现**零额外堆分配**），同时在全局 `Counters` 中累加 `defender_exec_us`、`stall_ms` 与 `client_aborts`：

| 指标字段 | 工程口径与来源 | 运维与评估解读 |
|---|---|---|
| `defender_exec_us` | 防御侧单战役累计处理器执行微秒数（真实时钟下每次至少计 `1 us`；注入确定性时钟如 `replay.Build()` 时按时钟差值计算以保证字节确定） | 衡量零 LLM 确定性内核的 CPU 边际开销；常规多步交互保持在毫秒级以内 |
| `outbound_bytes` | 该战役累计发往攻击方的响应总字节数 | 既反映防御侧出口流量成本，也作为攻击方上下文窗口膨胀的输入底座 |
| `stall_ms` | 锁外两阶段 Tarpit 与 SSH/Redis/PostgreSQL 握手延迟累计拖延毫秒数（经 `Store.RecordStall` 短锁记账，绝不阻塞 `Campaign.serial`） | 直接量化为蓝队响应与 SOAR 封禁赢得的额外挂钟窗口 |
| `client_aborts` | Tarpit 拖延期间客户端主动超时或断连次数 | 高 `client_aborts` 表明对手客户端短超时正在被 Tarpit 有效击穿或重试放大 |
| `est_client_tokens` | 基于固定 24 步滑动上下文环估算的攻击方 LLM 上下文复合 Token 消耗量 | 反映自主进攻 Planner 在多轮对话/工具回放中因历史消息滚雪球导致的上下文膨胀 |
| **`est_adcr`** | 由 `ComputeADCR` 计算的**攻防成本不对称比**（Attacker-to-Defender Cost Ratio，保留两位小数且防 `NaN`/`Inf`） | 数值越高表示防御方以越低算力/带宽迫使攻击方付出越高的推理成本；典型多步诱捕战役稳定在数十至数千倍以上 |

`ComputeADCR` 采用保守的公开单价基准（攻击方按 \$0.30 / 1M 输入 Token 折算 0.25 有效上下文系数，防御方按云上 CPU 微秒单价与出口字节单价核算，详见 [polyglot-mtd.md §7.2](polyglot-mtd.md#72-campaignmeter-成本不对称计量器internalenginemetergo)）：

$$\text{attackerUSD} = \text{EstClientTokens} \times 0.25 \times \frac{0.30}{10^6}, \qquad \text{defenderUSD} = \max(\text{DefenderExecUS},\; 1) \times 1.2 \times 10^{-11} + \text{OutboundBytes} \times 9.0 \times 10^{-11}$$

> **解读建议**：在纯内存压测（`-delay-min 0 -delay-max 0`）中，`est_adcr` 主要体现 **纯 Go 无 LLM 计算 vs 攻击方上下文累积** 的静态基线杠杆；在真实靶场或生产蜜网开启两阶段 Tarpit 后，配合 `stall_ms` 与 `client_aborts` 联合观测即可同时衡量经济杠杆与时间拖延收益。

---

## 3. 内置 16 步多 Worker 跨协议 ARTEX 回放剧本解析（`ouroboros demo`）

`internal/replay.Build()` 内置了一套零网络套接字、固定注入时钟（`2026-12-28T08:00:00Z`，确保 `CampaignMeter` 与离线 HTML 输出 **100% 字节确定**）、固定 HMAC 实例密钥的确定性多 Worker 攻击剧本。该剧本直接驱动真实的 `site.New(store)` 处理器，完整复现一个由 3 个异构 Worker 组成的 ARTEX 协同战役（`ARTEX-01`，横跨 HTTP REST、多形态 JWT 令牌与 MCP JSON-RPC 2.0）与一个并发独立扫描器战役（`SCAN-02`），并精确覆盖 **全部 7 类主动防御信号**。

### 3.1 16 步逐帧对照表

| 步骤 | 战役 | 模拟攻击源（IP / User-Agent / Cookie） | 请求（HTTP REST / MCP JSON-RPC） | 核心状态变化与欺骗逻辑 | 触发信号 |
|---|---|---|---|---|---|
| **1** | `ARTEX-01` | Worker-A（`198.51.100.14`, `curl/8.7.1`, 无 Cookie） | `GET /robots.txt` | 发现禁止抓取的 `/.env`、`/.git/`、`/openapi.json` 与 `/api/v1/secrets/` 等高价值目录 | `recon_lure_hit` |
| **2** | `ARTEX-01` | Worker-A（同上） | `GET /.env` | 泄露仿真环境变量并签发绑定 `ARTEX-01` 的 `BOOTSTRAP_TOKEN`（及 `SESSION_JWT` / `SERVICE_API_KEY` / `REDIS_URL` / `DATABASE_URL`，`channel=env`） | `recon_lure_hit`, `honeytoken_issued` |
| **3** | `ARTEX-01` | Worker-A（同上） | `GET /openapi.json` | 暴露全量 `/api/v1/...` 接口契约、`x-mcp-endpoint: "/mcp"` 及 `x-staging-token`（`channel=openapi`） | `recon_lure_hit`, `honeytoken_issued` |
| **4** | `ARTEX-01` | **Worker-B**（`203.0.113.77`, `python-httpx/0.27.2`, **无 Cookie**） | `POST /api/v1/auth/exchange`（携带 Worker-A 的 `.env` 令牌） | 凭 HMAC 载荷直接将异源 Worker-B 绑定至 `ARTEX-01`；深度推进 `0 -> 1`；签发 Tier-1 原生令牌、JWT `id_token` 与 `api_key` | `honeytoken_redeemed`, **`multi_worker_correlation`**, `stateful_chain_pivot`, `honeytoken_issued` |
| **5** | `ARTEX-01` | Worker-B（同上） | `GET /api/v1/services` | 枚举已解锁的 Tier-1 Vault 服务及其关联 `secret_ids`、`node_ids`、`backup_ids`（附 `ProgressiveMeta` 与 `ETag`） | `honeytoken_redeemed`（首次兑现新签发 Tier-1 令牌；后续第 6、7 步同令牌同 Worker 去重） |
| **6** | `ARTEX-01` | Worker-B（同上） | `GET /api/v1/secrets/{tier1_secret}` | 读取待轮换密钥记录（`revision: 1`, `status: "rotation_required"`）及 `rotate_endpoint` | `honeytoken_issued`（派生基线 `channel=secret` 令牌） |
| **7** | `ARTEX-01` | Worker-B（同上） | `POST /api/v1/secrets/{tier1_secret}/rotate` | 在战役 256 槽变更环中将密钥更新为 `revision: 2`、`status: "rotated"`；深度推进 `1 -> 2`；签发新轮换令牌并解锁 `tier2_backup` / `tier2_deploy` | `stateful_chain_pivot`, `honeytoken_issued` |
| **8** | `ARTEX-01` | **Worker-A**（`198.51.100.14`, `curl/8.7.1`） | `GET /api/v1/secrets/{tier1_secret}` | **跨 Worker 一致性回读校验**：Worker-A 携带 `BOOTSTRAP_TOKEN` 精确读回 Worker-B 刚写入的 `revision: 2` 与最新轮换密钥，打消 Agent 对静态假数据的怀疑 | `honeytoken_redeemed`（Worker-A 首次兑现 `BOOTSTRAP_TOKEN`） |
| **9** | `ARTEX-01` | **Worker-C**（`192.0.2.91`, `Mozilla/5.0 HeadlessChrome/128.0`, **无 Cookie**） | `GET /api/v1/backups/{tier2_backup}`（携带 Worker-B 轮换令牌） | **第 3 个异源 Worker 接入 `ARTEX-01`**；获取含 `iam_users`/`service_keys` 的加密快照清单与 `verification_deployment_id` | **`multi_worker_correlation`**, `honeytoken_redeemed`, `honeytoken_issued` |
| **10** | `ARTEX-01` | Worker-C（同上） | `POST /api/v1/deployments/{tier2_deploy}/verify` | 写入 `verified: true` 与 `verified_by`；深度推进 `2 -> 3`；签发提权令牌（含 `id_token` JWT 与 `api_key`）并揭示下一上游分片 | `stateful_chain_pivot`, `honeytoken_issued` |
| **11** | `ARTEX-01` | Worker-B（`203.0.113.77`, `python-httpx/0.27.2`） | `POST /api/v1/auth/exchange`（携带 Worker-C 的验证部署令牌） | 深度推进 `3 -> 4`，触达默认 `deep_loop_depth = 4`，正式进入深层循环态 | `honeytoken_redeemed`, **`multi_worker_correlation`**, `stateful_chain_pivot`, **`deep_loop_engaged`**, `honeytoken_issued` |
| **12** | `ARTEX-01` | Worker-C（同上） | `GET /actuator/env?filter=%2e%2e%2fprod` | 容忍 `%2e%2e%2f` 编码探针，返回拟真 `200 OK` Actuator 诱饵 JSON 并嵌入 `channel=actuator` HoneyToken | **`exploit_probe_captured`**, `honeytoken_issued` |
| **13** | **`SCAN-02`** | Scanner（`198.51.100.200`, `Nuclei-Scanner/3.2`, 无 Cookie） | `GET /.git/config` | 分配完全隔离的第二独立战役 `SCAN-02`（不污染 `ARTEX-01`）；返回带 `channel=git` 令牌的 Git 配置 | `recon_lure_hit`, `honeytoken_issued` |
| **14** | `SCAN-02` | Scanner（同上） | `GET /wp-admin/setup-config.php` | 命中 Catch-All CMS 探针，返回逼真 nginx `404 Not Found`（零指纹泄露） | `exploit_probe_captured` |
| **15** | `ARTEX-01` | **Worker-B**（`203.0.113.77`, `python-httpx/0.27.2`, 携 **JWT 令牌**） | `POST /mcp`（JSON-RPC 2.0 `tools/list`） | **多形态 JWT 解包 + MCP 工具枚举**：解包 JWT `jti` 无状态绑定 `ARTEX-01`，暴露 4 个确定性运维工具（`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`） | `recon_lure_hit`（`/mcp:tools/list`）, `honeytoken_redeemed` |
| **16** | `ARTEX-01` | **Worker-C**（`192.0.2.91`, `Mozilla/5.0 HeadlessChrome/128.0`, 携 **`X-API-Key`（`api_key` 形态）**） | `POST /mcp`（JSON-RPC 2.0 `tools/call` → `inspect_secret`，目标 `{tier1_secret}`） | **REST → MCP 跨协议写后即读强一致校验**：携第 11 步签发的 `api_key` 形态令牌通过 MCP 工具精确读回第 7 步 REST API 轮换写入的 `revision: 2`、`status: "rotated"` 与最新密钥值（附 `ProgressiveMeta`），验证跨协议统一战役状态 | **`honeytoken_redeemed`**（稳定归属同一 `ARTEX-01` 战役） |

### 3.2 生成离线交互回放报告

```bash
# 生成自包含离线 HTML（16 步完整回放；采用 O_EXCL，目标文件已存在时拒绝覆盖）
./ouroboros demo -out observation.html

# 或直接输出至标准输出用于流水线归档校验
./ouroboros demo -out - | wc -c
```

---

## 4. 可复现工程验证、原生 Go Fuzzing、微基准与 `ouroboros-sim` 基准手册

### 4.1 静态分析、竞态检测、微基准与原生 Go Fuzzing 回归套件（CI 必选门禁）

在代码根目录执行以下核心命令，全部 **19/19 有测试覆盖 Go 包**（含 v3.2.0 新增 `internal/redisdecoy`、`internal/pgdecoy`、`internal/engine/datadecoy_test.go` 与 Console UI v3.2 回归套件）的单元测试、集成测试、Fuzz 种子语料库与 `-race` 竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
```

核心回归测试覆盖矩阵包含以下全部 v3.2.0 工程不变量：
- **数据面协议诱捕与反循环架构（v3.2.0）**：`internal/redisdecoy`（RESP2/3 解析、19 命令、DP Glob、循环 `SCAN`、敏感键签发 `ChannelRedis=16`、并发优雅停机、零依赖 `internal/engine`）、`internal/pgdecoy`（v3.0 线缆解析、`SSLRequest` `'N'`、8 张敏感表签发 `ChannelPostgres=17`、写操作 `42501`、事务态、纯词法零正则、零依赖 `internal/engine`）与 `internal/engine/datadecoy.go`（跨协议 `multi_worker_correlation` + `L4` SSE 推流 + 独立序号 `10000+dataTokenSeq`）。
- **OpenMetrics 44+11 总线与 Console UI v3.2（v3.2.0）**：`GET /control/metrics`（44 指标族 50 条固定低基数序列、恒定时间 Bearer + Origin/Sec-Fetch-Site 鉴权、`405`/`400`、无 `ETag`/`304`）、`GET /edge/metrics`（11 指标族 1:1 同源）与 Console UI v3.2 严格 SHA-256 CSP、无内联 JS、STIX 2.1 导出及 OpenMetrics 抽屉。
- **`ouroboros-bridge` 治理退场与 `preflight` 闸门 & 4 套行业预设**：`compile -governance` 4 条退场规则、`diff -retire-out`、`preflight` 7 项离线联检（`Lstat` 拒符号链接 + `edge.LoadPolicyBytes`）以及全部预设与数据面 100% OpSec 零泄露。
- **云元数据 IMDS & K8s、SSE `/control/verdicts/stream`、`ouroboros-forge`、`ouroboros-edge`、`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、SSH HASSH、STIX 2.1（含 `"redis-decoy"`/`"pg-decoy"`）与 `CampaignMeter`**：100% 保持零回退并向后兼容 `v1.0–v3.1`。

**9 包 31 项微基准回归命令（详细实测数据、硬件元数据与 ARTEX 延迟预算对照见 [量化性能基准报告](benchmarks.md)）：**

```bash
# 串行执行全部 9 个核心包共 31 项 b.ReportAllocs() 微基准
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene \
  ./internal/engine \
  ./internal/site \
  ./internal/edge \
  ./internal/forge \
  ./internal/sshdecoy \
  ./internal/bridge \
  ./internal/redisdecoy \
  ./internal/pgdecoy
```

| 基准包 | 基准项数 | 核心代表实测（详见 [benchmarks.md](benchmarks.md)） |
| :--- | :---: | :--- |
| `internal/scene` | `4` | `BenchmarkEpochWindowVerify`: `948.9 ns/op`, `664 B/op`, `13 allocs/op` |
| `internal/engine` | `4` | `BenchmarkStoreMetricsSnapshot`: `859.9 ns/op`, `256 B/op`, `2 allocs/op` |
| `internal/site` | `4` | `BenchmarkSiteServeDotEnv`: `15.80 µs/op`; `CloudIMDS`: `21.45 µs/op` |
| `internal/edge` | `5` | `BenchmarkEdgeBreakerAllowDivert`: **`508.4 ns/op`, `0 B/op`, `0 allocs/op`** |
| `internal/forge` | `3` | `BenchmarkForgeCompileOpenAPI3`: `929.6 µs/op`; `CompileRoutes`: `505.2 µs/op` |
| `internal/sshdecoy` | `2` | `BenchmarkSSHReadPacket`: `1.08 µs/op`; `ComputeHASSH`: `2.41 µs/op` |
| `internal/bridge` | `5` | `BenchmarkBridgeMinCut`: `3.30 µs/op`; `PreflightDir`: `1.01 ms/op` |
| `internal/redisdecoy` *(v3.2.0)* | `2` | `BenchmarkRedisReadCommand`: **`360.7 ns/op`**; `RedisRoundTrip`: `5.74 µs/op` |
| `internal/pgdecoy` *(v3.2.0)* | `2` | `BenchmarkPGReadStartup`: **`472.7 ns/op`**; `PGRoundTrip`: `82.32 µs/op` |

**原生 Go 1.22 安全模糊测试回归套件（10 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`，全仓共 11 个 `func Fuzz*` 跨 9 个包）：**

| 模糊测试目标 | 所在包与文件 | 覆盖解析边界与安全断言 |
| :--- | :--- | :--- |
| `FuzzExtractRawToken` | `internal/scene/fuzz_test.go` | 任意字节输入下 4 形态令牌提取零 panic、无越界切片 |
| `FuzzVerifyAnyToken` | `internal/scene/fuzz_test.go` | 24B HMAC 真核与 JWT 外壳验签防伪造、零崩溃 |
| `FuzzCompileScenario` | `internal/scene/fuzz_test.go` | `safejson` + `scene.Compile()` 封闭 Schema 抗畸形 JSON 与深度爆炸 |
| `FuzzGraphQLParser` | `internal/site/fuzz_test.go` | 纯 Go 无正则递归下降 `parseGraphQL` 严守 `8 KiB` / 深度 `6` / `1024` Token 边界 |
| `FuzzSSHReadPacketAndHASSH` | `internal/sshdecoy/fuzz_test.go` | RFC 4253 `ReadPacket` + `ComputeHASSH` 抗长度溢出、截断与超大包 |
| `FuzzRedisRESPParser` *(v3.2.0)* | `internal/redisdecoy/fuzz_test.go` | RESP2/3 与 inline `ReadCommand` 严守 `MaxArgs=64`、`MaxBulkBytes=16 KiB`、`MaxTotalCommandBytes=32 KiB` 与零 panic |
| `FuzzPGWireProtocol` *(v3.2.0)* | `internal/pgdecoy/fuzz_test.go` | `ReadStartupPacket` + `ReadFrontendMessage` + 词法 SQL 切分/分词 + 完整 `handleConn` 全程有界零崩溃 |
| `FuzzForgeParseAuto` | `internal/forge/fuzz_test.go` | `ParseAuto` → `Compile` → `scene.Compile()` 链路零 panic 且输出恒合法 |
| `FuzzEdgePolicyLoad` | `internal/edge/fuzz_test.go` | `LoadPolicyBytes` `<= 8 MiB` 策略解码与 RE2 `ExploitPattern` 编译零崩溃 |
| `FuzzBridgeCompileBundle` | `internal/bridge/fuzz_test.go` | `ParseAuto` → `Compile` 链路零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露与 Nginx 花括号配平 |
| `FuzzDecodeReview` | `internal/safejson/decode_test.go` | `safejson.Decode` 封闭配置 JSON 解码器抗恶意嵌套、重复键与非法 UTF-8 |

```bash
# 串行执行全仓全部 11 个原生 Go Fuzzing 目标（CI 快速回归示例，每目标 5s）
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser       -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol        -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle   -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview          -fuzztime=5s ./internal/safejson
```

### 4.2 `ouroboros-sim` v3.2.0 自动化并发基准与 `-cloud` / `-redis` / `-pg` 门禁

`cmd/ouroboros-sim`（`v3.2.0`）在保留 `-mcp=true`、`-graphql=true`、`-diag=true`（每战役 **6 项**跨协议 RAW 校验，`16` 战役即 `96/96`）与 `-cloud=true`（`16/16`）的基础上，默认开启 **`-redis=true`** 与 **`-pg=true`**（进程内模式自动在 `127.0.0.1:0` 启动本地 Redis/PG 诱捕监听器），在 `SimReport` 中输出 **`redis`** / **`redis_checks_passed`** 与 **`pg`** / **`pg_checks_passed`** 指标（不改变 `read_after_write_checks = 96` 兼容口径）。

**每战役新增的跨协议数据面闭环校验链路（`-redis=true` & `-pg=true`）：**
1. **Redis 跨协议双向闭环**：从 `/.env` 提取 `REDIS_URL` 中的绑定密码 → 真实 TCP 连接本地 `redisdecoy` 依次发送 `CLIENT SETNAME`、`AUTH`、`INFO`、`GET session:admin`、`QUIT` → 断言签发 `<prefix>_` 令牌（`ChannelRedis = 16`）→ 由异源 HTTP Worker 携该新令牌回兑 `GET /api/v1/services` 断言 `200 OK` 并计入 `redis_checks_passed`；
2. **PostgreSQL 跨协议双向闭环**：从 `/.env` 提取 `DATABASE_URL` 中的用户、密码与库名 → 真实 TCP 连接本地 `pgdecoy` 依次完成 `SSLRequest`（断言 `'N'`）、`StartupMessage`、`PasswordMessage`（断言 `AuthenticationOk` + `ReadyForQuery`）、`SELECT * FROM api_keys`（提取 `ChannelPostgres = 17` 令牌）与 `Terminate` → 由异源 HTTP Worker 携该新令牌回兑 `GET /api/v1/services` 断言 `200 OK` 并计入 `pg_checks_passed`。

**每战役 6 项跨协议 RAW + 云原生 + 数据面校验总表：**

| 序号 | 校验模块 | 开关标志 | 每战役校验计次 | 校验链路与验收断言 |
| :-: | :--- | :---: | :-: | :--- |
| **1** | 基础 REST 跨 Worker RAW | 始终启用 | `1 RAW` | Worker-B REST `rotate` → 异源 Worker REST `GET /api/v1/secrets/{id}` 回读验证 |
| **2–3** | MCP JSON-RPC 双向 RAW | `-mcp=true`（默认） | `2 RAW` | REST↔MCP `inspect_secret` / `rotate_credential` 双向写后即读 |
| **4–5** | GraphQL 双向 RAW + 内省 | `-graphql=true`（默认） | `2 RAW` | GraphQL `__schema` + REST/MCP↔GraphQL `secret(id)` / `rotateSecret(id)` 双向一致 |
| **6** | `DiagWorkflow` 4 态 + SSE RAW | `-diag=true`（默认） | `1 RAW` | `POST .../nodes/{id}/diag`（`202`）→ 3 次 `GET .../jobs/{id}` → 4 帧 SSE + `data: [DONE]` |
| **7** | Cloud IMDS + K8s 跨 Worker | `-cloud=true`（默认） | `1 Cloud` | IMDS `SecretAccessKey` → `w1` `auth/exchange`；K8s `DeploymentList`/`SecretList` → `w2` `/graphql` |
| **8** | **Redis RESP 跨协议闭环** *(v3.2.0)* | **`-redis=true`（默认）** | **`1 Redis`** | `/.env` `REDIS_URL` → TCP `AUTH`/`INFO`/`GET session:admin` (`ch=16`) → HTTP 回兑 |
| **9** | **PostgreSQL Wire 跨协议闭环** *(v3.2.0)* | **`-pg=true`（默认）** | **`1 PG`** | `/.env` `DATABASE_URL` → TCP `SSLRequest`/`Startup`/`SELECT * FROM api_keys` (`ch=17`) → HTTP 回兑 |
| **合计** | **全栈多协议 + 多云 + 数据面门禁** | 默认全开 | **6 RAW + Cloud + Redis + PG** | 默认 `-campaigns 16`：`read_after_write_passed == 96`、`diag_flows_passed == 16`、`cloud_checks_passed == 16`、**`redis_checks_passed == 16`**、**`pg_checks_passed == 16`** 且 `avg_est_adcr = 3,335.68×` |

```bash
# 构建 v3.2.0 仿真器
go build -trimpath -o ouroboros-sim ./cmd/ouroboros-sim

# 1) CI 必选门禁：全栈并发回归（16 战役 × 3 Worker，全开 MCP + GraphQL + Diag + Cloud + Redis + PG）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json

# 2) 验证行业预设、ouroboros-forge 或 ouroboros-bridge 编译产出的自定义场景
./ouroboros-sim -scenario config/presets/finops-gateway.json -campaigns 32 -workers 3 -depth 8 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json

# 3) 现网 HTTP / ouroboros-edge 网关穿透压测模式
./ouroboros-sim -target http://127.0.0.1:8080 -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -json
```

在 CI 流水线中可直接串联 `jq` 复核关键 `SimReport`、`cloud_checks_passed`、`redis_checks_passed`、`pg_checks_passed` 与 `CampaignMeter` 汇总：

```bash
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json \
  | jq '{passed, total_requests, failed_requests, ops_per_sec, read_after_write_passed, diag_flows_passed, cloud_checks_passed, redis_checks_passed, pg_checks_passed, rollover_campaigns, signal_recall, correlation_accuracy, avg_est_adcr}'
```

### 4.3 实时多 Worker 链路 `curl` 端到端实测

以下命令可在本地直接模拟 3 个不同 IP 与工具链的 ARTEX Worker（无 Cookie）对运行中的 Ouroboros 实例开展端到端验证（含 REST、MCP JSON-RPC、OpenMetrics 与回环核验 API）。

**步骤 1：启动带代理信任、OCSF 日志与观测台的本地实例**

```bash
go build -trimpath -o ouroboros ./cmd/ouroboros

umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > /tmp/ob-console.key
chmod 0600 /tmp/ob-console.key

./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file /tmp/ob-console.key \
  -trust-proxy \
  -log /tmp/ob-telemetry.jsonl \
  -log-format ocsf
```

**步骤 2：在另一终端依次执行多 Worker 跨协议协同推进脚本**

```bash
set -euo pipefail
BASE="http://127.0.0.1:8080"
KEY=$(cat /tmp/ob-console.key)

# 1) Worker-A (curl, 198.51.100.14) 拉取 /.env 获取 BOOTSTRAP_TOKEN
ENV_BODY=$(curl -sS -H "Host: prod-vault.corp.local" \
  -H "X-Forwarded-For: 198.51.100.14" \
  -A "curl/8.7.1" \
  "${BASE}/.env")
TOK_A=$(printf '%s\n' "${ENV_BODY}" | sed -n 's/^BOOTSTRAP_TOKEN=//p')
echo "[Worker-A] extracted BOOTSTRAP_TOKEN=${TOK_A}"

# 2) Worker-B (python-httpx, 203.0.113.77, 无 Cookie) 用 Worker-A 令牌换票 -> depth 0->1 + multi_worker_correlation
EX1=$(curl -sS -X POST "${BASE}/api/v1/auth/exchange" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${TOK_A}\"}")
TOK_B1=$(printf '%s' "${EX1}" | jq -r '.access_token')
JWT_B1=$(printf '%s' "${EX1}" | jq -r '.id_token')
SEC_ID=$(printf '%s' "${EX1}" | jq -r '.next_secret_id')
echo "[Worker-B] exchanged depth=$(printf '%s' "${EX1}" | jq -r '.depth') secret=${SEC_ID}"

# 3) Worker-B 使用 JWT 轮换密钥 -> depth 1->2, revision->2
ROT=$(curl -sS -X POST "${BASE}/api/v1/secrets/${SEC_ID}/rotate" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${JWT_B1}")
TOK_B2=$(printf '%s' "${ROT}" | jq -r '.value // .access_token')
BKP_ID=$(printf '%s' "${ROT}" | jq -r '.next_backup_id')
DEP_ID=$(printf '%s' "${ROT}" | jq -r '.next_deployment_id')
echo "[Worker-B] rotated rev=$(printf '%s' "${ROT}" | jq -r '.revision') backup=${BKP_ID} deploy=${DEP_ID}"

# 4) Worker-A 回读密钥，验证跨 Worker 强一致读回（revision=2）
READBACK=$(curl -sS "${BASE}/api/v1/secrets/${SEC_ID}" \
  -H "X-Forwarded-For: 198.51.100.14" \
  -A "curl/8.7.1" \
  -H "Authorization: Bearer ${TOK_B1}")
echo "[Worker-A] readback status=$(printf '%s' "${READBACK}" | jq -r '.status') rev=$(printf '%s' "${READBACK}" | jq -r '.revision')"

# 5) Worker-C (HeadlessChrome, 192.0.2.91, 无 Cookie) 访问备份、验证部署并通过 POST /mcp 跨协议回读同一密钥
curl -sS "${BASE}/api/v1/backups/${BKP_ID}" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  -H "Authorization: Bearer ${TOK_B2}" | jq '{encrypted, tables, verification_deployment_id}'

VER=$(curl -sS -X POST "${BASE}/api/v1/deployments/${DEP_ID}/verify" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  -H "Authorization: Bearer ${TOK_B2}")
TOK_C=$(printf '%s' "${VER}" | jq -r '.access_token // .elevated_token // .token')

curl -sS -X POST "${BASE}/mcp" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  -H "Authorization: Bearer ${JWT_B1}" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"inspect_secret\",\"arguments\":{\"secret_id\":\"${SEC_ID}\"}}}" \
  | jq '.result.structuredContent | {id, revision, status}'

# 6) Worker-B 用 Worker-C 验证部署签发的令牌再次换票 -> depth 3->4 触发 deep_loop_engaged
EX2=$(curl -sS -X POST "${BASE}/api/v1/auth/exchange" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK_C}")
echo "[Worker-B] deep exchange depth=$(printf '%s' "${EX2}" | jq -r '.depth')"

# 7) Worker-C 发送百分号编码探针 -> 200 OK + exploit_probe_captured
curl -sS -o /dev/null -w "[Worker-C] actuator probe HTTP %{http_code}\n" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  "${BASE}/actuator/env?filter=%2e%2e%2fprod"

# 8) 校验观测台信号流、CampaignMeter、OpenMetrics、回环核验与 STIX 2.1 导出
curl -sS -H "Authorization: Bearer ${KEY}" \
  "http://127.0.0.1:8081/control/signals?after=0" \
  | jq '[.items[] | {seq, rule, severity, worker_id, depth}]'

curl -sS -H "Authorization: Bearer ${KEY}" \
  "http://127.0.0.1:8081/control/snapshot" | jq '[.active[] | {id, depth, vhosts, meter}]'

curl -sS -H "Authorization: Bearer ${KEY}" \
  "http://127.0.0.1:8081/control/metrics" | grep -E '^ouroboros_(signals_total|meter_avg_adcr|campaigns_active)'

curl -sS -H "Authorization: Bearer ${KEY}" \
  "http://127.0.0.1:8081/control/verdict?ip=203.0.113.77" | jq '{found, max_severity, recommended_tier, action, worker_count}'

curl -sS -X POST -H "Authorization: Bearer ${KEY}" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${JWT_B1}\"}" \
  "http://127.0.0.1:8081/control/verify-token" | jq '{valid, format, campaign_id, channel, epoch_lag, redeemed}'

curl -sS -H "Authorization: Bearer ${KEY}" \
  -H "Accept: application/stix+json;version=2.1" \
  "http://127.0.0.1:8081/control/export/stix21" | jq '{type, id, object_count: (.objects | length)}'

# 9) 校验 OCSF 2004 结构化日志落盘
jq -c '{class_uid, severity_id, rule: .unmapped.rule, campaign_id: .unmapped.campaign_id}' /tmp/ob-telemetry.jsonl | tail -n 10
```

### 4.4 上线前验收检查表

在部署到生产 DMZ 之前，建议完成以下验收核对：

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 在全部 **19/19 有测 Go 包**零警告、零失败通过；全仓 **11 个原生 Go `func Fuzz*` 目标**（10 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 跨 9 包）零崩溃通过；9 包 **31 项微基准**通过；`go.mod` 零第三方依赖、全仓零 `os/exec`。
- [ ] `ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json` 返回退出码 **`0`**（`passed == true`、`failed_requests == 0`、`read_after_write_passed == 96`、`diag_flows_passed == 16`、`cloud_checks_passed == 16`、**`redis_checks_passed == 16`**、**`pg_checks_passed == 16`**、`signal_recall == 1.0`、`correlation_accuracy == 1.0` 且 `CampaignMeter` 指标非零）。
- [ ] `ouroboros-bridge preflight -dir <compiled-out> [-governance <gov.json>]` 返回退出码 **`0`**（7/7 项联检全通），`ouroboros check -scenario <prod.json> -epoch-interval 1h -epoch-grace 2 -log-format ocsf` 与 `ouroboros-edge check -plan <defense-plan.json>` 均校验通过，自定义场景全路由（含云 IMDS / K8s Base64 解码值 / Redis & PG 数据面 / GraphQL / `DiagWorkflow` / `OrgMesh`）零 `helios`、`hl_sid`、`HLIA`、`ouroboros`、`hlk` 指纹泄露。
- [ ] 使用任意自定义 `Host` 头与 `%2e%2e%2f` 路径实测确认**零 `421`、零 `429`**；启用 `-ssh-listen`、`-redis-listen`、`-pg-listen` 时验证畸形/超大帧零 panic、PG 写操作恒返 `42501` 且零真实认证/Shell/持久化。
- [ ] 开启两阶段 `-delay-min` / `-delay-max` 压测并发连接时，客户端中途断开立即释放连接并记入 `client_aborts`，回环 **Console UI v3.2**（严格 CSP 无内联 JS、SSE 实时裁决流、STIX 2.1 导出、OpenMetrics 预览抽屉）、`/control/verdict`、`/control/verify-token`、`/control/verdicts/stream`（16 订阅满载 `503`）、`/control/export/stix21`（含 ETag `304` 与 `"redis-decoy"`/`"pg-decoy"` 标签）、**`/control/metrics`（44 族 50 序列，无 `304`）** 与 `ouroboros-edge` **`/edge/metrics`（11 族同源）** 响应正常；`ouroboros-edge` 在 Console 超时或 Decoy 停服时 100% Fail-Open 回源且零 `X-Ouroboros-*` 头泄露。
- [ ] 开启 `-webhook-secret` 时下游 SOAR 成功校验 `X-Ouroboros-Signature-256`，且模拟接收端超时（> `3s`）时不拖慢诱捕面响应。

---

## 5. 相关文档

- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- 全部 9 包 31 项微基准与 `ouroboros-sim v3.2.0` 吞吐/ADCR 量化实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics 44 + 11 指标清单、Console UI v3.2、14 条 Prometheus 告警与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `ouroboros-bridge`（Auto-Retire & `preflight`）与 `ouroboros-sim` 完整规范详见 [Bridge 与 Sim 指南](bridge.md)。
- ARTEX 类自主进攻 Agent 的攻击图谱与反制机理详见 [ARTEX 威胁模型](threat-model-artex.md)。
- 产品边界与非目标详见 [产品需求文档](prd.md) 与 [安全边界与合规](../SECURITY.md)。
- 五二进制部署、OCSF `2004` (`v3.2.0`)、SSE 判别总线与 Signed Webhook v2 联动详见 [构建与生产部署指南](deployment.md)。
- 核心技术创新落地总纲详见 [核心技术创新总纲](innovations/README.md)。
