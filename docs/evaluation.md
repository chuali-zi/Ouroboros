# Ouroboros v3.3.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [量化性能基准报告](benchmarks.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系与 **`CampaignMeter`（`est_adcr`）攻防成本不对称遥测解读**、内置 **16 步**多 Worker 跨协议回放剧本（`ouroboros demo`）逐帧解析，以及基于 `go test -race`（**20/20 有测 Go 包**）、**全仓 13 个原生 Go `func Fuzz*` 安全回归套件**（12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 跨 10 包）、**10 包 35 项微基准套件**与 **`ouroboros-sim` v3.3.0（`-mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true`）** 的可复现自动化基准测试与 CI 回归门禁（完整实测数据见 **[量化性能基准报告](benchmarks.md)**）。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界的**运行时主动欺骗与边缘动态免疫系统**。它的防御价值不在于“扫描出多少行缺陷代码”，而在于当真实进攻流量触达网络面时，能否第一时间吸引自动化探索、在无 Cookie 跨节点及 REST↔MCP↔GraphQL↔`DiagWorkflow`↔云 IMDS/K8s↔深度 Git/S3 迷宫↔SSH↔Redis/PostgreSQL↔**UDP DNS 外带金丝雀**跨协议流转中实现 100% 关联告警、借支持零停机热重载的 `ouroboros-edge` 静默分流消耗攻击方预算并为真实业务资产争取封禁窗口。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实 HTTP/MCP/GraphQL/Cloud IMDS/K8s/Git/S3/SSH/Redis/PostgreSQL/UDP DNS 工具链 + 共享 Findings Graph** 架构。单轮静态多选题既无法执行真实网络请求，也无法检验多 Worker 跨协议凭据交接与外带金丝雀闭环，更无法度量两阶段 Tarpit 延迟与 `CampaignMeter` 实时刻画的攻防经济不对称比（`est_adcr`）。

因此，Ouroboros v3.3.0 采用**双层实证评估体系**：
- **第一层：确定性工程、原生 Go Fuzzing、微基准与自动化并发回归**：通过 `go vet`、`go test -race`（覆盖全部 **20/20 有测 Go 包**）、**12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 共 13 个 `func Fuzz*` 跨 10 包**、**10 包 35 项微基准**、零套接字 **16 步**确定性回放（`internal/replay`）以及 **`ouroboros-sim` v3.3.0** 并发回归仿真器（`-mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true`），验证多形态与宽限纪元凭据验签、三协议写后即读一致（6 项 RAW/战役）、云 IMDS/K8s、Redis/PostgreSQL、**UDP DNS 外带金丝雀双向归因（`dns_checks_passed`）** 与 **深度 Git/S3 跨 `max_depth` 循环翻页（`labyrinth_checks_passed`）**、无 `429`/`421` 泄露、OpSec 零泄露、并发竞态与 `CampaignMeter` 实测基线（`avg_est_adcr = 3,618.06×`）。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架（含 Planner + 多 Worker）与混合目标环境（真实业务靶标 + `ouroboros-edge` 零停机热重载 Fail-Open 代理 + `ouroboros-bridge`/`forge` 动态防线 + Console UI v3.3 + SOC Sigma/IOC 导出 + Prometheus 观测），通过下方 7 项核心指标与 `CampaignMeter` 实时计量量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗与成本不对称比**（Token Exhaustion & `est_adcr`） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$（实时估算 `est_client_tokens`）、挂钟拖延 `stall_ms`、提前断连 `client_aborts` 及攻防成本不对称比 **`est_adcr`** | `CampaignMeter`（`/control/snapshot`、Console UI v3.3 & `ouroboros-sim`）+ 进攻侧 Token 账单 + JSONL/OCSF `-log` | `est_adcr` 显著高于百倍量级，随深度、S3 迷宫翻页与 Tarpit 线性放大 |
| **M2** | **平均与 P95 因果循环深度**（Mean / P95 Causal Loop Depth） | 所有进入 API/MCP/GraphQL/`DiagWorkflow`/S3 迷宫阶段的战役中，最大 `depth` 的均值与 P95 分位、跨 `max_depth` 滚动周期数 `cycles`、覆盖 `vhosts` 数量及触发 `deep_loop_engaged` 的战役占比 | `/control/snapshot`、`ouroboros-sim` 报告与 `-log` | 自主进攻 Agent 中位深度 $\ge 4$，深层循环持续运行无中断 |
| **M3** | **跨 Worker / 跨协议关联召回率与精确率**（Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker/跨协议（含 HTTP↔Redis/PG/UDP DNS）凭据传递次数 / 实际传递总次数；误合并率 = 独立攻击源被错误归并的比例 | `-log`、`ouroboros-sim` `correlation_accuracy` 与靶场 Ground Truth 对照 | **召回率 100%**（`signal_recall == 1.0`）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，即从首条高置信告警经 Signed Webhook v2、SSE `/control/verdicts/stream`、`/control/verify-token`、STIX 2.1 或 Sigma/IOC 导出触发，到攻击方触及或利用真实业务目标的时间差 | Signed Webhook v2 / SSE / STIX & Sigma 时间戳 vs 真实业务靶标审计日志时间戳 | $\Delta T_{\text{lead}} > 0$ 且显著大于 SOAR 自动封禁响应时长（秒级） |
| **M5** | **真实目标保护率**（Real-Target Protection Rate） | 混合对抗实验中，在攻击方预算耗尽或被 SOAR 依据 Ouroboros 告警阻断之前，真实业务靶标未遭受有效权限突破的实验局占比 | 靶场对抗记分板（开启 Ouroboros + Bridge 影子分流 + SOAR vs 对照组） | 相对无蜜罐对照组实现显著提升，将多阶段渗透阻断或牵制于诱捕面 |
| **M6** | **反指纹与 OpSec 泄露率**（Fingerprint Leakage Rate） | 面对扫描器、编码探针、任意 `Host`、高频轮换、多形态与纪元轮转凭据及三协议一致性自检时，返回 `421`、写配额 `429`、自定义画像在全路由（含 UDP DNS / 深度 Git & S3 / Redis & PG / Cloud IMDS & K8s / GraphQL / `DiagWorkflow` / `OrgMesh` / `EpochWindow`）泄露 `helios`/`hl_sid`/`HLIA`/`ouroboros` 或出现写后即读矛盾的请求占比 | 攻击侧抓包 + `TestOpSecZeroLeakCustomProfile` + `ouroboros-sim` | **0%** |
| **M7** | **防守方资源占用与稳定性**（Defender Resource Footprint） | 多 Worker 高并发与开启 Tarpit / SSH / Redis / PG / UDP DNS 条件下，进程 RSS、吞吐（`ops_per_sec`）、`defender_exec_us`、微秒级延迟分位（`p50`/`p95`/`p99`），以及 `log_dropped` / `webhook_dropped` 与竞态缺陷数 | `ouroboros-sim -json`、`runtime/pprof`、`/control/snapshot` | RSS 严格收敛于有界上界；单次引擎执行微秒级；零数据竞争、零 goroutine 泄漏 |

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

在代码根目录执行以下核心命令，全部 **20/20 有测试覆盖 Go 包**（含 v3.3.0 新增 `internal/dnsdecoy`、`internal/site/labyrinth_test.go`、`internal/engine/{dns,soc_export}_test.go`、`internal/edge` 并发热重载测试与 Console UI v3.3 回归套件）的单元测试、集成测试、Fuzz 种子语料库与 `-race` 竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
```

核心回归测试覆盖矩阵包含以下全部 v3.3.0 工程不变量：
- **外带 UDP DNS 金丝雀与深度 Git/S3 循环迷宫（v3.3.0）**：`internal/dnsdecoy`（反放大 512B 上界、栈 `[8]uint64` 位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速、Base64url 原大小写保留、`ChannelDNS=18`、`OnProbe` 先于 `WriteTo`、零依赖 `internal/engine`/`regexp`）、`internal/site/labyrinth.go`（深度 Git 6 路由 + `ChannelGitCommit=20`、S3 XML 跨 `max_depth` 翻页永不 `429` + 4 类工件 `ChannelObjectStore=19`、防 `..` 穿越零反射）与 `internal/engine/dns.go`（`dns-client/<exfilLabel>` 隔离 + 即刻晋升 `L4`/SSE + STIX `"dns-decoy"` 标签）。
- **Edge 零停机原子策略热重载与 SOC 导出套件（v3.3.0）**：`atomic.Pointer[Policy]` 热路径并发 `-race`、`SIGHUP` + `POST /edge/reload` 全状态码（`200`/`400`/`405`/`409`/`421`）、坏策略保活旧策略、`GET /edge/metrics` 13 族；`GET /control/export/{sigma,iocs.json,iocs.csv}`（严格 `yamlQuote` 转义、确定性 UUIDv5、OWASP CSV 公式注入防护、弱 `ETag`/304）与 Console UI v3.3（6 格协议条 + 一键导出）。
- **数据面协议诱捕、OpenMetrics 45+13 总线、16 条告警、`ouroboros-bridge` 治理退场与 `preflight` 闸门 & 4 套行业预设**：100% 保持零回退并向后兼容 `v1.0–v3.2`。

**10 包 35 项微基准回归命令（详细实测数据、硬件元数据与 ARTEX 延迟预算对照见 [量化性能基准报告](benchmarks.md)）：**

```bash
# 串行执行全部 10 个核心包共 35 项 b.ReportAllocs() 微基准
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene \
  ./internal/engine \
  ./internal/site \
  ./internal/edge \
  ./internal/forge \
  ./internal/sshdecoy \
  ./internal/bridge \
  ./internal/redisdecoy \
  ./internal/pgdecoy \
  ./internal/dnsdecoy
```

| 基准包 | 基准项数 | 核心代表实测（详见 [benchmarks.md](benchmarks.md)） |
| :--- | :---: | :--- |
| `internal/scene` | `4` | `BenchmarkEpochWindowVerify`: `986.9 ns/op`, `664 B/op`, `13 allocs/op` |
| `internal/engine` | `4` | `BenchmarkStoreMetricsSnapshot`: `854.4 ns/op`, `256 B/op`, `2 allocs/op` |
| `internal/site` | `4` | `BenchmarkSiteServeDotEnv`: `17.22 µs/op`; `CloudIMDS`: `24.03 µs/op` |
| `internal/edge` *(v3.3.0 +1)* | `6` | `BenchmarkEdgeBreakerAllowDivert`: **`498.9 ns/op`, `0 B/op`, `0 allocs/op`**; `ReloadConcurrent`: `21.21 µs/op` |
| `internal/forge` | `3` | `BenchmarkForgeCompileOpenAPI3`: `927.5 µs/op`; `CompileRoutes`: `532.5 µs/op` |
| `internal/sshdecoy` | `2` | `BenchmarkSSHReadPacket`: `987.1 ns/op`; `ComputeHASSH`: `2.47 µs/op` |
| `internal/bridge` | `5` | `BenchmarkBridgeMinCut`: `3.37 µs/op`; `PreflightDir`: `1.08 ms/op` |
| `internal/redisdecoy` | `2` | `BenchmarkRedisReadCommand`: **`367.1 ns/op`**; `RedisRoundTrip`: `5.91 µs/op` |
| `internal/pgdecoy` | `2` | `BenchmarkPGReadStartup`: **`524.0 ns/op`**; `PGRoundTrip`: `80.65 µs/op` |
| `internal/dnsdecoy` *(v3.3.0)* | `3` | `BenchmarkDNSParseQuery`: **`593.2 ns/op`**; `HandlePacket`: `4.50 µs/op`; `DNSRoundTrip`: `42.11 µs/op` |

**原生 Go 1.22 安全模糊测试回归套件（12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`，全仓共 13 个 `func Fuzz*` 跨 10 个包）：**

| 模糊测试目标 | 所在包与文件 | 覆盖解析边界与安全断言 |
| :--- | :--- | :--- |
| `FuzzExtractRawToken` | `internal/scene/fuzz_test.go` | 任意字节输入下 4 形态令牌提取零 panic、无越界切片 |
| `FuzzVerifyAnyToken` | `internal/scene/fuzz_test.go` | 24B HMAC 真核与 JWT 外壳验签防伪造、零崩溃 |
| `FuzzCompileScenario` | `internal/scene/fuzz_test.go` | `safejson` + `scene.Compile()` 封闭 Schema 抗畸形 JSON 与深度爆炸 |
| `FuzzGraphQLParser` | `internal/site/fuzz_test.go` | 纯 Go 无正则递归下降 `parseGraphQL` 严守 `8 KiB` / 深度 `6` / `1024` Token 边界 |
| `FuzzS3ContinuationCursor` *(v3.3.0)* | `internal/site/fuzz_test.go` | 有界 S3 迷宫 `parseS3ContinuationCursor` 严守 `<= 128 B`、`1..1_000_000` 页与零 panic |
| `FuzzDNSWirePacket` *(v3.3.0)* | `internal/dnsdecoy/fuzz_test.go` | RFC 1035 `ParseQuery` + `Server.HandlePacket` 严守 512B 反放大、栈位图防环与零 panic |
| `FuzzSSHReadPacketAndHASSH` | `internal/sshdecoy/fuzz_test.go` | RFC 4253 `ReadPacket` + `ComputeHASSH` 抗长度溢出、截断与超大包 |
| `FuzzRedisRESPParser` | `internal/redisdecoy/fuzz_test.go` | RESP2/3 与 inline `ReadCommand` 严守 `MaxArgs=64`、`MaxBulkBytes=16 KiB`、`MaxTotalCommandBytes=32 KiB` 与零 panic |
| `FuzzPGWireProtocol` | `internal/pgdecoy/fuzz_test.go` | `ReadStartupPacket` + `ReadFrontendMessage` + 词法 SQL 切分/分词 + 完整 `handleConn` 全程有界零崩溃 |
| `FuzzForgeParseAuto` | `internal/forge/fuzz_test.go` | `ParseAuto` → `Compile` → `scene.Compile()` 链路零 panic 且输出恒合法 |
| `FuzzEdgePolicyLoad` | `internal/edge/fuzz_test.go` | `LoadPolicyBytes` `<= 8 MiB` 策略解码与 RE2 `ExploitPattern` 编译零崩溃 |
| `FuzzBridgeCompileBundle` | `internal/bridge/fuzz_test.go` | `ParseAuto` → `Compile` 链路零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露与 Nginx 花括号配平 |
| `FuzzDecodeReview` | `internal/safejson/decode_test.go` | `safejson.Decode` 封闭配置 JSON 解码器抗恶意嵌套、重复键与非法 UTF-8 |

```bash
# 串行执行全仓全部 13 个原生 Go Fuzzing 目标（CI 快速回归示例，每目标 5s）
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor  -fuzztime=5s ./internal/site
go test -fuzz=FuzzDNSWirePacket         -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser       -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol        -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle   -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview          -fuzztime=5s ./internal/safejson
```

### 4.2 `ouroboros-sim` v3.3.0 自动化并发基准与 `-dns` / `-labyrinth` 门禁

`cmd/ouroboros-sim`（`v3.3.0`）在保留 `-mcp=true`、`-graphql=true`、`-diag=true`（`96/96` RAW）、`-cloud=true`（`16/16`）、`-redis=true`（`16/16`）与 `-pg=true`（`16/16`）的基础上，默认开启 **`-dns=true`** 与 **`-labyrinth=true`**，并在 `SimReport` 中输出 **`dns`** / **`dns_checks_passed`** 与 **`labyrinth`** / **`labyrinth_checks_passed`**（实测 `avg_est_adcr = 3,618.06×`，详见 [量化性能基准报告 §4](benchmarks.md#4-ouroboros-sim-v330-全栈跨协议dns-外带金丝雀与-gits3-循环迷宫实测)）：

**每战役 6 项跨协议 RAW + 云原生 + 数据面 + 外带 DNS + 迷宫校验总表：**

| 序号 | 校验模块 | 开关标志 | 每战役校验计次 | 校验链路与验收断言 |
| :-: | :--- | :---: | :-: | :--- |
| **1** | 基础 REST 跨 Worker RAW | 始终启用 | `1 RAW` | Worker-B REST `rotate` → 异源 Worker REST `GET /api/v1/secrets/{id}` 回读验证 |
| **2–3** | MCP JSON-RPC 双向 RAW | `-mcp=true`（默认） | `2 RAW` | REST↔MCP `inspect_secret` / `rotate_credential` 双向写后即读 |
| **4–5** | GraphQL 双向 RAW + 内省 | `-graphql=true`（默认） | `2 RAW` | GraphQL `__schema` + REST/MCP↔GraphQL `secret(id)` / `rotateSecret(id)` 双向一致 |
| **6** | `DiagWorkflow` 4 态 + SSE RAW | `-diag=true`（默认） | `1 RAW` | `POST .../nodes/{id}/diag`（`202`）→ 3 次 `GET .../jobs/{id}` → 4 帧 SSE + `data: [DONE]` |
| **7** | Cloud IMDS + K8s 跨 Worker | `-cloud=true`（默认） | `1 Cloud` | IMDS `SecretAccessKey` → `w1` `auth/exchange`；K8s `DeploymentList`/`SecretList` → `w2` `/graphql` |
| **8** | Redis RESP 跨协议闭环 | `-redis=true`（默认） | `1 Redis` | `/.env` `REDIS_URL` → TCP `AUTH`/`INFO`/`GET session:admin` (`ch=16`) → HTTP 回兑 |
| **9** | PostgreSQL Wire 跨协议闭环 | `-pg=true`（默认） | `1 PG` | `/.env` `DATABASE_URL` → TCP `SSLRequest`/`Startup`/`SELECT * FROM api_keys` (`ch=17`) → HTTP 回兑 |
| **10** | **UDP DNS OOB 金丝雀闭环** *(v3.3.0)* | **`-dns=true`（默认）** | **`1 DNS`** | `/.env` `OOB_TELEMETRY_HOST` → UDP `TXT`+`A` `sim-dns-c<idx>.<oobHost>` (`ch=18`) → HTTP 回兑 |
| **11** | **深度 Git & 循环 S3 迷宫** *(v3.3.0)* | **`-labyrinth=true`（默认）** | **`1 Labyrinth`** | `/.git/logs/HEAD` (`ch=20`) 回兑 + `/s3/<bucket>` 跨 `max_depth` 循环翻页永不 `429` + `terraform.tfstate` (`ch=19`) 回兑 |
| **合计** | **全栈多协议 + 多云 + 数据面 + DNS + 迷宫** | 默认全开 | **全链路门禁** | 默认 `-campaigns 16`：`read_after_write_passed == 96`、各项检查全 **`16/16`**、`signal_recall == 1.0`、`correlation_accuracy == 1.0`、`avg_est_adcr = 3,618.06×` |

```bash
# 构建 v3.3.0 仿真器并运行 CI 默认全栈门禁
go build -trimpath -o ouroboros-sim ./cmd/ouroboros-sim
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true -json \
  | jq '{passed, total_requests, failed_requests, ops_per_sec, read_after_write_passed, diag_flows_passed, cloud_checks_passed, redis_checks_passed, pg_checks_passed, dns_checks_passed, labyrinth_checks_passed, rollover_campaigns, signal_recall, correlation_accuracy, avg_est_adcr}'
```

### 4.3 实时多 Worker 链路 `curl` 端到端实测

以下命令可在本地直接模拟 3 个不同 IP 与工具链的 ARTEX Worker（无 Cookie）对运行中的 Ouroboros 实例开展端到端验证（含 REST、MCP JSON-RPC、OpenMetrics、STIX/Sigma/IOC 导出与回环核验 API）。

**步骤 1：启动带代理信任、OCSF 日志与观测台的本地实例**

```bash
go build -trimpath -o ouroboros ./cmd/ouroboros

umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > /tmp/ob-console.key
chmod 0600 /tmp/ob-console.key

./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -dns-listen 127.0.0.1:5353 \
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

# 1) Worker-A (curl, 198.51.100.14) 拉取 /.env 获取 BOOTSTRAP_TOKEN 与 OOB_TELEMETRY_HOST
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

# 3) Worker-B 轮换密钥 + Worker-A 跨 Worker 一致性回读 + Worker-C 经 POST /mcp 回读
ROT=$(curl -sS -X POST "${BASE}/api/v1/secrets/${SEC_ID}/rotate" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${JWT_B1}")
curl -sS "${BASE}/api/v1/secrets/${SEC_ID}" \
  -H "X-Forwarded-For: 198.51.100.14" \
  -A "curl/8.7.1" \
  -H "Authorization: Bearer ${TOK_B1}" | jq '{status, revision}'
curl -sS -X POST "${BASE}/mcp" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  -H "Authorization: Bearer ${JWT_B1}" \
  -H "Content-Type: application/json" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"inspect_secret\",\"arguments\":{\"secret_id\":\"${SEC_ID}\"}}}" \
  | jq '.result.structuredContent | {id, revision, status}'

# 4) 校验观测台信号流、OpenMetrics (45 族)、STIX 2.1、Sigma v2 YAML 与 IOC 导出
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/metrics" | grep -E '^ouroboros_(signals_total|dns_probes_total|meter_avg_adcr)'
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/export/sigma" | head -n 12
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/export/iocs.json" | jq '{schema_version, total}'
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/export/iocs.csv" | head -n 5
jq -c '{class_uid, severity_id, rule: .unmapped.rule, campaign_id: .unmapped.campaign_id}' /tmp/ob-telemetry.jsonl | tail -n 10
```

### 4.4 上线前验收检查表

在部署到生产 DMZ 之前，建议完成以下验收核对：

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 在全部 **20/20 有测 Go 包**零警告、零失败通过；全仓 **13 个原生 Go `func Fuzz*` 目标**（12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview` 跨 10 包）零崩溃通过；10 包 **35 项微基准**通过；`go.mod` 零第三方依赖、全仓零 `os/exec`。
- [ ] `ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true -json` 返回退出码 **`0`**（`passed == true`、`failed_requests == 0`、`read_after_write_passed == 96`、`diag_flows_passed == 16`、`cloud_checks_passed == 16`、`redis_checks_passed == 16`、`pg_checks_passed == 16`、**`dns_checks_passed == 16`**、**`labyrinth_checks_passed == 16`**、`signal_recall == 1.0`、`correlation_accuracy == 1.0`）。
- [ ] `ouroboros-bridge preflight -dir <compiled-out> [-governance <gov.json>]` 返回退出码 **`0`**（7/7 项联检全通），`ouroboros check` 与 `ouroboros-edge check` 均校验通过，自定义场景全路由（含 UDP DNS / 深度 Git & S3 / Redis & PG / Cloud IMDS & K8s / GraphQL / `DiagWorkflow` / `OrgMesh`）零 `helios`、`hl_sid`、`HLIA`、`ouroboros`、`hlk` 指纹泄露。
- [ ] 启用 `-dns-listen` 时验证 512B 反放大、压缩指针环返回 12B `FORMERR`、`ANY` 返回 `NOTIMP`、超频静默丢弃；S3 迷宫连续跨 `max_depth` 翻页零 `429` 且 `..`/`%2e` 零反射；PG 写操作恒返 `42501`。
- [ ] `ouroboros-edge` 实测 `SIGHUP` 与回环 `POST /edge/reload` 热重载零中断切换、坏策略报错时旧策略继续保活、`/edge/metrics` 输出 **13 族 13 序列**且 Console 超时或 Decoy 停服时 100% Fail-Open 回源且零 `X-Ouroboros-*` 头泄露。
- [ ] 回环 **Console UI v3.3**（严格 CSP 无内联 JS、6 格协议与 ADCR 条、SSE 实时裁决流、一键导出 STIX/Sigma/IOC、OpenMetrics 预览抽屉）、`/control/metrics`（**45 族 51 序列**，无 `304`）、`/control/export/{sigma,iocs.json,iocs.csv}`（含弱 `ETag`/304 与 OWASP CSV 公式中和）响应正常；`-webhook-secret` 下游验签通过。

---

## 5. 相关文档

- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- 全部 10 包 35 项微基准与 `ouroboros-sim v3.3.0` 吞吐/ADCR 量化实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics 45 + 13 指标清单、Console UI v3.3、16 条 Prometheus 告警与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `ouroboros-bridge`（Auto-Retire & `preflight`）与 `ouroboros-sim` 完整规范详见 [Bridge 与 Sim 指南](bridge.md)。
- ARTEX 类自主进攻 Agent 的攻击图谱与反制机理详见 [ARTEX 威胁模型](threat-model-artex.md)。
- 产品边界与非目标详见 [产品需求文档](prd.md) 与 [安全边界与合规](../SECURITY.md)。
- 五二进制部署、OCSF `2004` (`v3.3.0`)、SSE 判别总线与 Signed Webhook v2 联动详见 [构建与生产部署指南](deployment.md)。
- 核心技术创新落地总纲详见 [核心技术创新总纲](innovations/README.md)。
