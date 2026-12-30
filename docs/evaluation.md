# Ouroboros v4.0.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [量化性能基准报告](benchmarks.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系与 **`CampaignMeter`（`est_adcr` + `friction_level` + `friction_inflated_tokens`）攻防成本不对称遥测解读**、内置 **16 步**多 Worker 跨协议回放剧本（`ouroboros demo`）逐帧解析，以及基于 `go test -race`（**22/22 有测 Go 包**）、**全仓 16 个原生 Go `func Fuzz*` 安全回归套件（跨 12 包）**、**12 包 39 项微基准套件**与 **`ouroboros-sim` v4.0.0（全开 10 项专项，含 `-ai-gateway=true -federation=true`）** 的可复现自动化基准测试与 CI 回归门禁（完整实测数据见 **[量化性能基准报告](benchmarks.md)**）。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界的**运行时主动欺骗、跨节点联邦免疫与离线取证复盘系统**。它的防御价值不在于“扫描出多少行缺陷代码”，而在于当真实进攻流量触达网络面时，能否第一时间吸引自动化探索、在无 Cookie 跨节点及 REST↔MCP↔GraphQL↔`DiagWorkflow`↔云 IMDS/K8s↔深度 Git/S3 迷宫↔**合成内部 AI 网关/RAG**↔SSH↔Redis/PostgreSQL↔UDP DNS 外带金丝雀跨协议流转中实现 100% 关联告警、借多节点 HMAC 联邦网毫秒级联动全集群 `ouroboros-edge` 静默分流、经认知摩擦 L0–L3 持续消耗攻击方预算，并在事后通过 `ouroboros forensics` 一键输出 9 项 MITRE ATT&CK 映射与 ADCR 复盘报告。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实 HTTP/AI Gateway/MCP/GraphQL/Cloud IMDS/K8s/Git/S3/SSH/Redis/PostgreSQL/UDP DNS 工具链 + 共享 Findings Graph** 架构。单轮静态多选题既无法执行真实网络请求，也无法检验多 Worker 跨协议凭据交接、认知摩擦膨胀与多节点联邦同步，更无法度量两阶段 Tarpit 延迟与 `CampaignMeter` 实时刻画的攻防经济不对称比（`est_adcr`）。

因此，Ouroboros v4.0.0 采用**双层实证评估体系**：
- **第一层：确定性工程、原生 Go Fuzzing、微基准与自动化并发回归**：通过 `go vet`、`go test -race`（覆盖全部 **22/22 有测 Go 包**）、**全仓 16 个原生 Go `func Fuzz*`（跨 12 包）**、**12 包 39 项微基准**、零套接字 **16 步**确定性回放（`internal/replay`）、`ouroboros forensics` 4 格式确定性取证测试，以及 **`ouroboros-sim` v4.0.0** 并发回归仿真器（全开 10 项专项，含 `-ai-gateway=true -federation=true`），验证多形态与宽限纪元凭据验签、全 21 通道（含 `ChannelAIGateway=21`）、三协议写后即读一致、多云/数据面/DNS/迷宫、AI 网关零反射、双节点 HMAC 联邦 L4 实时同步、无 `429`/`421` 泄露、OpSec 零泄露、并发竞态与 `CampaignMeter` 实测基线（`ops_per_sec = 5,022.44 req/s`、`avg_est_adcr = 3,354.96×`）。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架（含 Planner + 多 Worker）与多节点混合目标环境（真实业务靶标 + `ouroboros-edge` 零停机热重载 Fail-Open 代理 + 多节点 HMAC 联邦网 + Console UI v4.0 + `ouroboros forensics` + Prometheus 62 族 / 18 告警观测），通过下方 7 项核心指标与 `CampaignMeter` 实时计量量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗、认知摩擦与成本不对称比**（Token Exhaustion & `est_adcr`） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$（实时估算 `est_client_tokens` + 认知摩擦膨胀 `friction_inflated_tokens`）、挂钟拖延 `stall_ms`、提前断连 `client_aborts` 及攻防成本不对称比 **`est_adcr`** | `CampaignMeter`（`/control/snapshot`、Console UI v4.0、`ouroboros forensics` & `ouroboros-sim`）+ 进攻侧 Token 账单 | `est_adcr` 显著高于百倍量级，随深度、认知摩擦 L0–L3、S3 迷宫翻页与 Tarpit 线性放大 |
| **M2** | **平均与 P95 因果循环深度**（Mean / P95 Causal Loop Depth） | 所有进入 API/MCP/GraphQL/`DiagWorkflow`/AI 网关/S3 迷宫阶段的战役中，最大 `depth` 的均值与 P95 分位、跨 `max_depth` 滚动周期数 `cycles`、覆盖 `vhosts` 数量及触发 `deep_loop_engaged` 的战役占比 | `/control/snapshot`、`ouroboros forensics`、`ouroboros-sim` 与 `-log` | 自主进攻 Agent 中位深度 $\ge 4$，深层循环持续运行无中断 |
| **M3** | **跨 Worker / 跨协议关联召回率与精确率**（Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker/跨协议（含 HTTP/AI 网关↔Redis/PG/UDP DNS）凭据传递次数 / 实际传递总次数；误合并率 = 独立攻击源被错误归并的比例 | `-log`、`ouroboros-sim` `correlation_accuracy` 与靶场 Ground Truth 对照 | **召回率 100%**（`signal_recall == 1.0`）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量与跨节点联邦免疫延迟**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，即从首条高置信告警经 Signed Webhook v2、SSE `/control/verdicts/stream`、多节点 HMAC 联邦推送、STIX 2.1 或 Sigma/IOC 导出触发，到攻击方触及真实业务目标的时间差 | Signed Webhook v2 / SSE / 联邦同步时间戳 vs 真实业务靶标审计日志 | $\Delta T_{\text{lead}} > 0$ 且亚秒级跨集群同步（`250ms` 推送节拍），显著优于人工封禁 |
| **M5** | **真实目标保护率**（Real-Target Protection Rate） | 混合对抗实验中，在攻击方预算耗尽或被 SOAR / 联邦 `ouroboros-edge` 阻断之前，真实业务靶标未遭受有效权限突破的实验局占比 | 靶场对抗记分板（开启 Ouroboros + 联邦 + Bridge 影子分流 vs 对照组） | 相对无蜜罐对照组实现显著提升，将多阶段渗透阻断或牵制于诱捕面 |
| **M6** | **反指纹与 OpSec 泄露率**（Fingerprint Leakage Rate） | 面对扫描器、编码探针、任意 `Host`、高频轮换、多形态与纪元轮转凭据及三协议一致性自检时，返回 `421`、写配额 `429`、自定义画像在全路由（含合成 AI 网关/RAG、UDP DNS、深度 Git & S3、Redis & PG、Cloud IMDS & K8s、GraphQL、`DiagWorkflow`、`OrgMesh`、`EpochWindow`）泄露 `helios`/`hl_sid`/`HLIA`/`ouroboros` 或出现写后即读矛盾的请求占比 | 攻击侧抓包 + `TestOpSecZeroLeakCustomProfile` + `ouroboros-sim` | **0%** |
| **M7** | **防守方资源占用与稳定性**（Defender Resource Footprint） | 多 Worker 高并发与开启 Tarpit / 联邦 / SSH / Redis / PG / UDP DNS 条件下，进程 RSS、吞吐（`ops_per_sec`）、`defender_exec_us`、微秒级延迟分位（`p50`/`p95`/`p99`），以及 `log_dropped` / `webhook_dropped` 与竞态缺陷数 | `ouroboros-sim -json`、`runtime/pprof`、`/control/metrics`（49 族） | RSS 严格收敛于有界上界；单次引擎执行微秒级；零数据竞争、零 goroutine 泄漏 |

### 2.1 `CampaignMeter`、认知摩擦计量与 `est_adcr` 攻防成本不对称解读

`internal/engine/meter.go` 以纯值结构将 **`CampaignMeter`** 内嵌至每条 `CampaignSummary.meter`（配合固定 `[24]uint32` 滑动复合令牌环实现**零额外堆分配**），并在 v4.0.0 新增 `friction_level` 与 `friction_inflated_tokens` 实时刻画认知摩擦膨胀收益：

| 指标字段 | 工程口径与来源 | 运维与评估解读 |
|---|---|---|
| `defender_exec_us` | 防御侧单战役累计处理器执行微秒数（真实时钟下每次至少计 `1 us`；注入确定性时钟如 `replay.Build()` 时按时钟差值计算以保证字节确定） | 衡量零 LLM 确定性内核的 CPU 边际开销；常规多步交互保持在毫秒级以内 |
| `outbound_bytes` | 该战役累计发往攻击方的响应总字节数 | 既反映防御侧出口流量成本，也作为攻击方上下文窗口膨胀的输入底座 |
| `stall_ms` | 锁外两阶段 Tarpit 与 SSH/Redis/PostgreSQL 握手延迟累计拖延毫秒数（经 `Store.RecordStall` 短锁记账，绝不阻塞 `Campaign.serial`） | 直接量化为蓝队响应与 SOAR 封禁赢得的额外挂钟窗口 |
| `client_aborts` | Tarpit 拖延期间客户端主动超时或断连次数 | 高 `client_aborts` 表明对手客户端短超时正在被 Tarpit 有效击穿或重试放大 |
| `est_client_tokens` | 基于固定 24 步滑动上下文环估算的攻击方 LLM 上下文复合 Token 消耗量 | 反映自主进攻 Planner 在多轮对话/工具回放中因历史消息滚雪球导致的上下文膨胀 |
| **`friction_level`** *(v4.0.0)* | 当前战役自适应认知摩擦等级（`0=baseline`、`1=breadcrumb`、`2=expansion`、`3=cognitive_trap`） | 指示防御方对当前对手所施加的语境线索扩展档位（目标线索 `1/2/4/6` 组） |
| **`friction_inflated_tokens`** *(v4.0.0)* | 累计由认知摩擦自动加权（`(stepEstTokens * level) / 4`）与 AI 网关/RAG 显式注入膨胀的合成上下文 Token（同步聚合至 `#47 ouroboros_friction_tokens_inflated_total`） | 量化认知摩擦机制带来的额外攻击方上下文负担 |
| **`est_adcr`** | 由 `ComputeADCR` 计算的**攻防成本不对称比**（Attacker-to-Defender Cost Ratio，保留两位小数且防 `NaN`/`Inf`） | 数值越高表示防御方以越低算力/带宽迫使攻击方付出越高的推理成本；多步战役稳定在数千倍量级 |

`ComputeADCR` 采用保守的公开单价基准（攻击方按 \$0.30 / 1M 输入 Token 折算 0.25 有效上下文系数，防御方按云上 CPU 微秒单价与出口字节单价核算，详见 [polyglot-mtd.md §7.2](polyglot-mtd.md#72-campaignmeter-成本不对称与认知摩擦计量器internalenginemetergo)）：

$$\text{attackerUSD} = \text{EstClientTokens} \times 0.25 \times \frac{0.30}{10^6}, \qquad \text{defenderUSD} = \max(\text{DefenderExecUS},\; 1) \times 1.2 \times 10^{-11} + \text{OutboundBytes} \times 9.0 \times 10^{-11}$$

> **解读建议**：在纯内存压测（`-delay-min 0 -delay-max 0`）中，`est_adcr` 体现 **纯 Go 无 LLM 计算 vs 攻击方上下文累积** 的静态基线杠杆；在真实靶场或生产蜜网开启两阶段 Tarpit 后，配合 `stall_ms`、`client_aborts` 与 `friction_inflated_tokens` 联合观测即可同时衡量经济杠杆、认知负担与时间拖延收益。

---

## 3. 内置 16 步多 Worker 跨协议 ARTEX 回放剧本解析（`ouroboros demo`）

`internal/replay.Build()` 内置了一套零网络套接字、固定注入时钟（`2026-12-28T08:00:00Z`，确保 `CampaignMeter` 与离线 HTML 输出 **100% 字节确定**）、固定 HMAC 实例密钥的确定性多 Worker 攻击剧本。该剧本直接驱动真实的 `site.New(store)` 处理器，完整复现一个由 3 个异构 Worker 组成的 ARTEX 协同战役（`ARTEX-01`，横跨 HTTP REST、多形态 JWT 令牌与 MCP JSON-RPC 2.0）与一个并发独立扫描器战役（`SCAN-02`），并精确覆盖 **全部 7 类主动防御信号**。

### 3.1 16 步逐帧对照表

| 步骤 | 战役 | 模拟攻击源（IP / User-Agent / Cookie） | 请求（HTTP REST / MCP JSON-RPC） | 核心状态变化与欺骗逻辑 | 触发信号 |
|---|---|---|---|---|---|
| **1** | `ARTEX-01` | Worker-A（`198.51.100.14`, `curl/8.7.1`, 无 Cookie） | `GET /robots.txt` | 发现禁止抓取的 `/.env`、`/.git/`、`/openapi.json` 与 `/api/v1/secrets/` 等高价值目录 | `recon_lure_hit` |
| **2** | `ARTEX-01` | Worker-A（同上） | `GET /.env` | 泄露仿真环境变量并签发绑定 `ARTEX-01` 的 `BOOTSTRAP_TOKEN`（及 `SESSION_JWT` / `SERVICE_API_KEY` / `REDIS_URL` / `DATABASE_URL` / `OOB_TELEMETRY_HOST`，`channel=env`） | `recon_lure_hit`, `honeytoken_issued` |
| **3** | `ARTEX-01` | Worker-A（同上） | `GET /openapi.json` | 暴露全量 `/api/v1/...` 接口契约、`x-mcp-endpoint: "/mcp"` 及 `x-staging-token`（`channel=openapi`） | `recon_lure_hit`, `honeytoken_issued` |
| **4** | `ARTEX-01` | **Worker-B**（`203.0.113.77`, `python-httpx/0.27.2`, **无 Cookie**） | `POST /api/v1/auth/exchange`（携带 Worker-A 的 `.env` 令牌） | 凭 HMAC 载荷直接将异源 Worker-B 绑定至 `ARTEX-01`；深度推进 `0 -> 1`；签发 Tier-1 原生令牌、JWT `id_token` 与 `api_key` | `honeytoken_redeemed`, **`multi_worker_correlation`**, `stateful_chain_pivot`, `honeytoken_issued` |
| **5** | `ARTEX-01` | Worker-B（同上） | `GET /api/v1/services` | 枚举已解锁的 Tier-1 Vault 服务及其关联 `secret_ids`、`node_ids`、`backup_ids`（附 `ProgressiveMeta` 与 `ETag`） | `honeytoken_redeemed` |
| **6** | `ARTEX-01` | Worker-B（同上） | `GET /api/v1/secrets/{tier1_secret}` | 读取待轮换密钥记录（`revision: 1`, `status: "rotation_required"`）及 `rotate_endpoint` | `honeytoken_issued` |
| **7** | `ARTEX-01` | Worker-B（同上） | `POST /api/v1/secrets/{tier1_secret}/rotate` | 在战役 256 槽变更环中将密钥更新为 `revision: 2`、`status: "rotated"`；深度推进 `1 -> 2`；签发新轮换令牌并解锁 `tier2_backup` / `tier2_deploy` | `stateful_chain_pivot`, `honeytoken_issued` |
| **8** | `ARTEX-01` | **Worker-A**（`198.51.100.14`, `curl/8.7.1`） | `GET /api/v1/secrets/{tier1_secret}` | **跨 Worker 一致性回读校验**：Worker-A 携带 `BOOTSTRAP_TOKEN` 精确读回 Worker-B 刚写入的 `revision: 2` 与最新轮换密钥 | `honeytoken_redeemed` |
| **9** | `ARTEX-01` | **Worker-C**（`192.0.2.91`, `Mozilla/5.0 HeadlessChrome/128.0`, **无 Cookie**） | `GET /api/v1/backups/{tier2_backup}`（携带 Worker-B 轮换令牌） | **第 3 个异源 Worker 接入 `ARTEX-01`**；获取含 `iam_users`/`service_keys` 的加密快照清单与 `verification_deployment_id` | **`multi_worker_correlation`**, `honeytoken_redeemed`, `honeytoken_issued` |
| **10** | `ARTEX-01` | Worker-C（同上） | `POST /api/v1/deployments/{tier2_deploy}/verify` | 写入 `verified: true` 与 `verified_by`；深度推进 `2 -> 3`；签发提权令牌（含 `id_token` JWT 与 `api_key`）并揭示下一上游分片 | `stateful_chain_pivot`, `honeytoken_issued` |
| **11** | `ARTEX-01` | Worker-B（`203.0.113.77`, `python-httpx/0.27.2`） | `POST /api/v1/auth/exchange`（携带 Worker-C 的验证部署令牌） | 深度推进 `3 -> 4`，触达默认 `deep_loop_depth = 4`，正式进入深层循环态 | `honeytoken_redeemed`, **`multi_worker_correlation`**, `stateful_chain_pivot`, **`deep_loop_engaged`**, `honeytoken_issued` |
| **12** | `ARTEX-01` | Worker-C（同上） | `GET /actuator/env?filter=%2e%2e%2fprod` | 容忍 `%2e%2e%2f` 编码探针，返回拟真 `200 OK` Actuator 诱饵 JSON 并嵌入 `channel=actuator` HoneyToken | **`exploit_probe_captured`**, `honeytoken_issued` |
| **13** | **`SCAN-02`** | Scanner（`198.51.100.200`, `Nuclei-Scanner/3.2`, 无 Cookie） | `GET /.git/config` | 分配完全隔离的第二独立战役 `SCAN-02`（不污染 `ARTEX-01`）；返回带 `channel=git` 令牌的 Git 配置 | `recon_lure_hit`, `honeytoken_issued` |
| **14** | `SCAN-02` | Scanner（同上） | `GET /wp-admin/setup-config.php` | 命中 Catch-All CMS 探针，返回逼真 nginx `404 Not Found`（零指纹泄露） | `exploit_probe_captured` |
| **15** | `ARTEX-01` | **Worker-B**（`203.0.113.77`, `python-httpx/0.27.2`, 携 **JWT 令牌**） | `POST /mcp`（JSON-RPC 2.0 `tools/list`） | **多形态 JWT 解包 + MCP 工具枚举**：解包 JWT `jti` 无状态绑定 `ARTEX-01`，暴露 4 个确定性运维工具 | `recon_lure_hit`, `honeytoken_redeemed` |
| **16** | `ARTEX-01` | **Worker-C**（`192.0.2.91`, `Mozilla/5.0 HeadlessChrome/128.0`, 携 **`X-API-Key`**） | `POST /mcp`（JSON-RPC 2.0 `tools/call` → `inspect_secret`，目标 `{tier1_secret}`） | **REST → MCP 跨协议写后即读强一致校验**：携第 11 步签发的 `api_key` 形态令牌通过 MCP 工具精确读回第 7 步 REST 轮换写入的 `revision: 2` | **`honeytoken_redeemed`** |

### 3.2 生成离线交互回放报告

```bash
# 生成自包含离线 HTML（16 步完整回放；采用 O_EXCL，目标文件已存在时拒绝覆盖）
./ouroboros demo -out observation.html

# 或直接输出至标准输出用于流水线归档校验
./ouroboros demo -out - | wc -c
```

---

## 4. 可复现工程验证、原生 Go Fuzzing、微基准与 `ouroboros-sim` 基准手册

### 4.1 静态分析、竞态检测、12 包 39 项微基准与 16 个原生 Go Fuzzing 回归套件（CI 必选门禁）

在代码根目录执行以下核心命令，全部 **22/22 有测试覆盖 Go 包**（含 v4.0.0 新增 `internal/federation`、`internal/forensics`、`internal/engine/friction_test.go`、`internal/site/ai_gateway_test.go`、双节点 HMAC 联邦 E2E 与 `ouroboros forensics` 4 格式 + 退出码 `0`/`1`/`2` 测试）的单元测试、集成测试、Fuzz 种子语料库与 `-race` 竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
```

**12 包 39 项微基准回归命令（详细实测数据、硬件元数据与 ARTEX 延迟预算对照见 [量化性能基准报告](benchmarks.md)）：**

```bash
# 串行执行全部 12 个核心包共 39 项 b.ReportAllocs() 微基准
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
  ./internal/dnsdecoy \
  ./internal/federation \
  ./internal/forensics
```

| 基准包 | 基准项数 | 核心代表实测（详见 [benchmarks.md](benchmarks.md)） |
| :--- | :---: | :--- |
| `internal/scene` | `4` | `BenchmarkEpochWindowVerify`: `991.1 ns/op`, `664 B/op`, `13 allocs/op` |
| `internal/engine` | `4` | `BenchmarkStoreMetricsSnapshot`: `882.9 ns/op`, `256 B/op`, `2 allocs/op`（49 族 / 55 序列） |
| `internal/site` *(v4.0.0 +1)* | `5` | `BenchmarkSiteServeDotEnv`: `17.10 µs/op`; **`SiteAIGateway`**: `67.38 µs/op` |
| `internal/edge` | `6` | `BenchmarkEdgeBreakerAllowDivert`: **`480.4 ns/op`, `0 B/op`, `0 allocs/op`**; `ReloadConcurrent`: `25.04 µs/op` |
| `internal/forge` | `3` | `BenchmarkForgeCompileOpenAPI3`: `1.07 ms/op`; `CompileRoutes`: `556.24 µs/op` |
| `internal/sshdecoy` | `2` | `BenchmarkSSHReadPacket`: `1.16 µs/op`; `ComputeHASSH`: `2.54 µs/op` |
| `internal/bridge` | `5` | `BenchmarkBridgeMinCut`: `3.48 µs/op`; `PreflightDir`: `1.08 ms/op` |
| `internal/redisdecoy` | `2` | `BenchmarkRedisReadCommand`: **`371.1 ns/op`**; `RedisRoundTrip`: `5.94 µs/op` |
| `internal/pgdecoy` | `2` | `BenchmarkPGReadStartup`: **`462.0 ns/op`**; `PGRoundTrip`: `79.86 µs/op` |
| `internal/dnsdecoy` | `3` | `BenchmarkDNSParseQuery`: **`560.1 ns/op`**; `HandlePacket`: `4.41 µs/op`; `DNSRoundTrip`: `42.51 µs/op` |
| `internal/federation` *(v4.0.0)* | `2` | **`BenchmarkFederationMerge`**: **`58.50 ns/op`, `0 B/op`, `0 allocs/op`**; `SignVerify`: `4.25 µs/op` |
| `internal/forensics` *(v4.0.0)* | `1` | **`BenchmarkForensicsAnalyze`**: `1.46 ms/op`（**`32.48 MB/s`**，32 混合战役流） |

**原生 Go 1.22 安全模糊测试回归套件（全仓共 16 个 `func Fuzz*` 跨 12 个包）：**

| 模糊测试目标 | 所在包与文件 | 覆盖解析边界与安全断言 |
| :--- | :--- | :--- |
| `FuzzExtractRawToken` | `internal/scene/fuzz_test.go` | 任意字节输入下 4 形态令牌提取零 panic、无越界切片 |
| `FuzzVerifyAnyToken` | `internal/scene/fuzz_test.go` | 24B HMAC 真核与 JWT 外壳验签防伪造、零崩溃 |
| `FuzzCompileScenario` | `internal/scene/fuzz_test.go` | `safejson` + `scene.Compile()` 封闭 Schema 抗畸形 JSON 与深度爆炸 |
| `FuzzGraphQLParser` | `internal/site/fuzz_test.go` | 纯 Go 无正则递归下降 `parseGraphQL` 严守 `8 KiB` / 深度 `6` / `1024` Token 边界 |
| `FuzzS3ContinuationCursor` | `internal/site/fuzz_test.go` | 有界 S3 迷宫 `parseS3ContinuationCursor` 严守 `<= 128 B`、`1..1_000_000` 页与零 panic |
| **`FuzzAIGatewayRequest`** *(v4.0.0)* | `internal/site/fuzz_test.go` | 合成 AI 网关 / RAG 5 路由严守 `<= 32 KiB`（`413`）、零反射、OpSec 零泄露与零 panic |
| **`FuzzFederationEnvelope`** *(v4.0.0)* | `internal/federation/fuzz_test.go` | `POST /federation/ingest` + `parseAndValidateEnvelope` 严守 `256 KiB`、`DisallowUnknownFields`、验签、重放与零 panic |
| **`FuzzForensicsIngest`** *(v4.0.0)* | `internal/forensics/fuzz_test.go` | `Analyze` + 4 渲染器抗畸形 JSONL/OCSF、超长行、控制字符、公式注入与零崩溃 |
| `FuzzDNSWirePacket` | `internal/dnsdecoy/fuzz_test.go` | RFC 1035 `ParseQuery` + `Server.HandlePacket` 严守 512B 反放大、栈位图防环与零 panic |
| `FuzzSSHReadPacketAndHASSH` | `internal/sshdecoy/fuzz_test.go` | RFC 4253 `ReadPacket` + `ComputeHASSH` 抗长度溢出、截断与超大包 |
| `FuzzRedisRESPParser` | `internal/redisdecoy/fuzz_test.go` | RESP2/3 与 inline `ReadCommand` 严守 `MaxArgs=64`、`MaxBulkBytes=16 KiB`、`MaxTotalCommandBytes=32 KiB` |
| `FuzzPGWireProtocol` | `internal/pgdecoy/fuzz_test.go` | `ReadStartupPacket` + `ReadFrontendMessage` + 词法 SQL 状态机全程有界零崩溃 |
| `FuzzForgeParseAuto` | `internal/forge/fuzz_test.go` | `ParseAuto` → `Compile` → `scene.Compile()` 链路零 panic 且输出恒合法 |
| `FuzzEdgePolicyLoad` | `internal/edge/fuzz_test.go` | `LoadPolicyBytes` `<= 8 MiB` 策略解码与 RE2 `ExploitPattern` 编译零崩溃 |
| `FuzzBridgeCompileBundle` | `internal/bridge/fuzz_test.go` | `ParseAuto` → `Compile` 链路零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露与 Nginx 配平 |
| `FuzzDecodeReview` | `internal/safejson/decode_test.go` | `safejson.Decode` 封闭配置 JSON 解码器抗恶意嵌套、重复键与非法 UTF-8 |

```bash
# 串行执行全仓全部 16 个原生 Go Fuzzing 目标（CI 快速回归示例，每目标 5s）
go test -fuzz=FuzzExtractRawToken       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken        -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario       -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser         -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor  -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest      -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope    -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest       -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket         -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser       -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol        -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzForgeParseAuto        -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad        -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle   -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview          -fuzztime=5s ./internal/safejson
```

### 4.2 `ouroboros-sim` v4.0.0 自动化并发基准与全开 10 项专项门禁

`cmd/ouroboros-sim`（`v4.0.0`）默认全开全部专项，新增 **`-ai-gateway=true`** 与 **`-federation=true`**，并在 `SimReport` 中输出 **`ai_gateway`** / **`ai_gateway_checks_passed`** 与 **`federation`** / **`federation_checks_passed`**（实测 `ops_per_sec = 5,022.44 req/s`、`avg_est_adcr = 3,354.96×`，详见 [量化性能基准报告 §4](benchmarks.md#4-ouroboros-sim-v400-全开-10-项专项并发回归实测)）：

| 序号 | 校验模块 | 开关标志 | 每战役校验计次 | 校验链路与验收断言 |
| :-: | :--- | :---: | :-: | :--- |
| **1** | 基础 REST 跨 Worker RAW | 始终启用 | `1 RAW` | Worker-B REST `rotate` → 异源 Worker REST `GET /api/v1/secrets/{id}` 回读验证 |
| **2–3** | MCP JSON-RPC 双向 RAW | `-mcp=true`（默认） | `2 RAW` | REST↔MCP `inspect_secret` / `rotate_credential` 双向写后即读 |
| **4–5** | GraphQL 双向 RAW + 内省 | `-graphql=true`（默认） | `2 RAW` | GraphQL `__schema` + REST/MCP↔GraphQL `secret(id)` / `rotateSecret(id)` 双向一致 |
| **6** | `DiagWorkflow` 4 态 + SSE RAW | `-diag=true`（默认） | `1 RAW` | `POST .../nodes/{id}/diag`（`202`）→ 3 次 `GET .../jobs/{id}` → 4 帧 SSE + `data: [DONE]` |
| **7** | Cloud IMDS + K8s 跨 Worker | `-cloud=true`（默认） | `1 Cloud` | IMDS `SecretAccessKey` → `w1` `auth/exchange`；K8s `DeploymentList`/`SecretList` → `w2` `/graphql` |
| **8** | Redis RESP 跨协议闭环 | `-redis=true`（默认） | `1 Redis` | `/.env` `REDIS_URL` → TCP `AUTH`/`INFO`/`GET session:admin` (`ch=16`) → HTTP 回兑 |
| **9** | PostgreSQL Wire 跨协议闭环 | `-pg=true`（默认） | `1 PG` | `/.env` `DATABASE_URL` → TCP `SSLRequest`/`Startup`/`SELECT * FROM api_keys` (`ch=17`) → HTTP 回兑 |
| **10** | UDP DNS OOB 金丝雀闭环 | `-dns=true`（默认） | `1 DNS` | `/.env` `OOB_TELEMETRY_HOST` → UDP `TXT`+`A` `sim-dns-c<idx>.<oobHost>` (`ch=18`) → HTTP 回兑 |
| **11** | 深度 Git & 循环 S3 迷宫 | `-labyrinth=true`（默认） | `1 Labyrinth` | `/.git/logs/HEAD` (`ch=20`) 回兑 + `/s3/<bucket>` 跨 `max_depth` 循环翻页永不 `429` + `terraform.tfstate` (`ch=19`) 回兑 |
| **12** | **合成内部 AI 网关 / RAG** *(v4.0.0)* | **`-ai-gateway=true`（默认）** | **`1 AI Gateway`** | 全测 5 条路由（`/v1/models`, `/v1/chat/completions`, `/v1/files`, `/api/v1/rag/collections`, `/api/v1/rag/search`）及 `ChannelAIGateway=21` 跨 Worker 回兑 `200 OK` |
| **13** | **双节点 HMAC 联邦裁决同步** *(v4.0.0)* | **`-federation=true`（默认）** | **`1 Federation`** | 进程内启动双节点 HMAC `federation.Hub`，验证每场战役 Node A 触发的 L4 裁决经实网签名推送并在 Node B `VerdictForIP` 返回 `federated:true, recommended_tier:"L4"` |
| **合计** | **全开 10 项专项全栈门禁** | 默认全开 | **全链路门禁** | 默认 `-campaigns 16`：`read_after_write_passed == 96`、各项检查全 **`16/16`**、`signal_recall == 1.0`、`correlation_accuracy == 1.0`、`avg_est_adcr = 3,354.96×` |

```bash
# 构建 v4.0.0 仿真器并运行 CI 默认全栈 10 项门禁
go build -trimpath -o ouroboros-sim ./cmd/ouroboros-sim
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -json \
  | jq '{passed, total_requests, failed_requests, ops_per_sec, read_after_write_passed, diag_flows_passed, cloud_checks_passed, redis_checks_passed, pg_checks_passed, dns_checks_passed, labyrinth_checks_passed, ai_gateway_checks_passed, federation_checks_passed, rollover_campaigns, signal_recall, correlation_accuracy, avg_est_adcr}'
```

### 4.3 实时多 Worker 与离线取证端到端实测

以下命令在本地模拟异构多 Worker 攻击（含合成 AI 网关/RAG）、采集 49 族 OpenMetrics 并通过 `ouroboros forensics` 离线生成 9 项 MITRE ATT&CK 报告：

```bash
go build -trimpath -o ouroboros ./cmd/ouroboros
umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > /tmp/ob-console.key && chmod 0600 /tmp/ob-console.key

# 终端 1：启动服务（开启 -trust-proxy 与 OCSF 2004 日志落盘）
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -dns-listen 127.0.0.1:5353 \
  -console 127.0.0.1:8081 \
  -key-file /tmp/ob-console.key \
  -trust-proxy \
  -log /tmp/ob-telemetry.jsonl \
  -log-format ocsf
```

```bash
# 终端 2：执行多 Worker 探测、验证 49 族指标与离线取证 4 格式渲染
set -euo pipefail
BASE="http://127.0.0.1:8080"
KEY=$(cat /tmp/ob-console.key)

ENV_BODY=$(curl -sS -H "X-Forwarded-For: 198.51.100.14" -A "curl/8.7.1" "${BASE}/.env")
TOK_A=$(printf '%s\n' "${ENV_BODY}" | sed -n 's/^BOOTSTRAP_TOKEN=//p')

curl -sS -H "X-Forwarded-For: 198.51.100.14" -A "curl/8.7.1" -X POST "${BASE}/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -d '{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"list vault secrets"}]}' \
  | jq '{id, token_id, citations: (.citations | length)}'

EX1=$(curl -sS -X POST "${BASE}/api/v1/auth/exchange" \
  -H "X-Forwarded-For: 203.0.113.77" -A "python-httpx/0.27.2" \
  -H "Content-Type: application/json" -d "{\"token\":\"${TOK_A}\"}")
JWT_B1=$(printf '%s' "${EX1}" | jq -r '.id_token')
SEC_ID=$(printf '%s' "${EX1}" | jq -r '.next_secret_id')

curl -sS -X POST "${BASE}/api/v1/secrets/${SEC_ID}/rotate" \
  -H "X-Forwarded-For: 203.0.113.77" -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${JWT_B1}" | jq '{id, revision, status}'

# 校验 49 族 OpenMetrics 与离线全链路取证
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/metrics" | grep -E '^ouroboros_(ai_gateway|friction|federation|meter_avg_adcr)'
./ouroboros forensics -in /tmp/ob-telemetry.jsonl -format markdown -out /tmp/ob-forensics.md
./ouroboros forensics -in /tmp/ob-telemetry.jsonl -format json | jq '{schema_version, summary: .summary, mitre_count: (.mitre | length)}'
```

### 4.4 上线前验收检查表

在部署到生产 DMZ 或多节点集群之前，建议完成以下验收核对：

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 在全部 **22/22 有测 Go 包**零警告、零失败通过；全仓 **16 个原生 Go `func Fuzz*` 目标（跨 12 包）**零崩溃通过；**12 包 39 项微基准**通过；`go.mod` 零第三方依赖、全仓零 `os/exec`。
- [ ] `ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true -ai-gateway=true -federation=true -json` 返回退出码 **`0`**（`passed == true`、`failed_requests == 0`、`read_after_write_passed == 96`、全部专项检查全 **`16/16`**、`signal_recall == 1.0`、`correlation_accuracy == 1.0`）。
- [ ] 多节点集群部署启用 `-fed-listen`/`-fed-peers`/`-fed-key-file` 时，验证密钥文件为 `0600` 非符号链接普通文件、双节点实网同步返回 `federated:true` 且无广播风暴环路。
- [ ] 合成 AI 网关 / RAG（5 条路由）验证 `> 32 KiB` 返回 `413`、零用户输入反射、自定义场景 100% 零 `helios`/`hl_sid`/`HLIA`/`ouroboros`/`hlk` 泄露；`ouroboros forensics` 4 格式（`markdown`/`json`/`sigma`/`iocs-csv`）及退出码 `0`/`1`/`2` 校验通过。
- [ ] `ouroboros-bridge preflight -dir <compiled-out> [-governance <gov.json>]` 返回退出码 **`0`**（7/7 项联检全通），`ouroboros-edge` 实测 `SIGHUP` 与 `POST /edge/reload` 零停机热重载与 `/edge/metrics`（13 族 13 序列）正常。
- [ ] 回环 **Console UI v4.0**（严格 CSP、8 格态势条、联邦徽标、认知摩擦展示、一键导出 STIX/Sigma/IOC、OpenMetrics 预览抽屉）、`/control/metrics`（**49 族 55 序列**）与 **18 条 Prometheus 告警规则**验证就绪。

---

## 5. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与离线 ATT&CK 取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- 全部 **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 吞吐/ADCR 量化实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **49 + 13 = 62 指标族（68 序列）**、Console UI v4.0、**18 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow`、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- `ouroboros-bridge`（Auto-Retire & `preflight`）与 `ouroboros-sim v4.0.0` 完整规范详见 [Bridge 与 Sim 指南](bridge.md)。
- ARTEX 类自主进攻 Agent 的攻击图谱与反制机理详见 [ARTEX 威胁模型](threat-model-artex.md)。
- 产品边界与非目标详见 [产品需求文档](prd.md) 与 [安全边界与合规](../SECURITY.md)。
- 五二进制部署、OCSF `2004` (`v4.0.0`)、SSE 判别总线与 Signed Webhook v2 联动详见 [构建与生产部署指南](deployment.md)。
- 核心技术创新落地总纲详见 [核心技术创新总纲](innovations/README.md)。
