# Ouroboros 核心技术创新总纲与落地矩阵（v2.0 已交付 vs v3.0 演进）

> **文档定位**：Ouroboros（衔尾蛇）14 项原创核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，6 项），明确界定 **Ouroboros v2.0.0 已交付能力** 与 **v3.0 演进蓝图** 的精确边界。  
> **关联文档**：[产品总览](../../README.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖工程底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了 **14 项原创机制**：

- **卷一 · 诱捕物理内核与高置信遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议融合、虚拟诊断工作流、纪元漂移与攻防成本不对称计量，从根源击穿对手的 40-fetch 单主机熔断、响应去重冷却（`recentResponseSigs`）与静态指纹识别。
- **卷二 · 边缘编排、策略编译与闭环治理（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#14）**：将内网授权预渗透成果编译为零生产代码改动的动态免疫防线（`ouroboros-bridge` + `TruthGate` + Edmonds-Karp 最小割 + Fail-Open 影子路由 + 标准原生遥测核验 + 闭环治理重排 + `ouroboros-sim` 回归仿真），把紧急止血周期从数周压缩至分钟级。

全部 14 项创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）**，免疫 DoW 成本倒挂与容器逃逸风险。
3. **常数有界内存与两级锁分离**（`Store.mu` 与 `Campaign.serial` 解耦，锁外可取消 Tarpit 延迟）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$）。
5. **非破坏性防御与 Fail-Open 底线**（零 Hack-Back、诱捕面零 `421`/写配额 `429`、生产边缘强制 `failure_mode_allow: true`）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕物理内核 (01-deception-mechanics.md)"]
        D1["v2.0 已落地: Hosts / CookieName / CustomLures OpSec 净化"]
        D2["v2.0 已落地: ProgressiveMeta 跨 b8-b12 字节桶演化"]
        D3["v2.0 已落地: 4形态 HoneyToken (Bearer/JWT/APIKey/Cookie)"]
        D4["v2.0 已落地: 两阶段对数正态锁外抖动"]
        D5["v2.0 已落地: POST /mcp 确定性 JSON-RPC 2.0 诱捕面"]
        D6["v3.0 规划: OrgMesh / DiagWorkflow / EpochWindow / CampaignMeter / SSH"]
    end

    subgraph Vol2["卷二: 边缘编排与策略编译器 (02-edge-orchestration-and-bridge.md)"]
        B1["v2.0 已落地: ouroboros-bridge (UAFG v1.0 + TG-01..06 TruthGate)"]
        B2["v2.0 已落地: 纯 Go Edmonds-Karp 最小割咽喉优化"]
        B3["v2.0 已落地: 4目标产物 (Scenario/Nginx/Envoy/DefensePlan)"]
        B4["v2.0 已落地: OCSF 2004 + Signed Webhook v2 + /control/verdict & verify-token"]
        B5["v2.0 已落地: feedback 闭环回写 governance-updated.json"]
        B6["v2.0 已落地: ouroboros-sim 零套接字并发回归与压测器"]
        B7["v3.0 规划: world.db SQLite 桥 / STIX 2.1 / SSE 流 / Auto-Retire / L1-L2"]
    end

    B1 --> B2 --> B3
    B3 -->|"scene.Compile 强检"| D1
    D2 --> B4
    D3 --> B4
    D5 --> B4
    B4 --> B5
    B6 -.->|"持续校验 7/7 信号与跨协议 RAW 一致"| D5
```

---

## 2. 全量 14 项核心技术创新矩阵（v2.0 已交付 vs v3.0 规划）

状态图例：
- **已交付（v2.0）**：完整落地至 Ouroboros v2.0.0 代码库并受 `go test -race ./...` 门禁保护。
- **核心已交付（v2.0）+ v3.0 深化**：核心生产能力已在 v2.0.0 落地并可直接使用，高阶扩展能力按规划在 v3.0 演进。
- **规划中（v3.0）**：已完成数学建模、数据结构与安全边界论证，列为 v3.0 实施蓝图。

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0.0 已落地实现 | v3.0 演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（Virtual Org Mesh）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) | **核心已交付（v2.0）+ v3.0 深化** | `Profile.Hosts`（0..16 合法域名）、`Profile.CookieName`（默认 `app_sid`）、`BrandSlug()` / `BrandEnvPrefix()` 全路由 OpSec 零泄露净化（清除硬编码 `helios`/`hl_sid`/`HLIA`/`ouroboros`），按 `depth % len(hosts)` 轮转 `Node.Hostname`/`Service.Endpoint` 并同步写入 OpenAPI `servers` | 完整 `OrgMesh`（`VHostSpec` 角色分级、差异化 `ServerBanner`、战役级 Fisher-Yates 排列 $\pi_C$、`50 B` `CampaignMeshState` 跨子域横向跳追踪） |
| **2** | **自适应渐进熵增与跨桶响应演化（`ProgressiveMeta`）** | [卷一 · 创新二](./01-deception-mechanics.md) | **已交付（v2.0）** | `world.ProgressiveMeta(campaignID, depth, step)` 生成确定性 `telemetry_epoch`、`etag`（`w-<depth>-<step>-<8hex>`）、`timestamp`、`size_bucket`（`8..12` 轮换）、`cluster_digest`、`recent_sync`（1..12 条 `SyncTrace`）与 `sync_notes`，强制连续深度落入不同 `log2` 字节桶 `b8..b12`，内嵌于 `/api/v1/*` 与 `/mcp` 响应并同步输出合成 `ETag` 头 | 扩展至 HTML/文本侦察面同步审计表、OWASP CRS 950–959 词库扩展及可选 L3 侧车 `StateEpochHash` 语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **核心已交付（v2.0）+ v3.0 深化** | 保留 24B HMAC-SHA256 真核，新增通道 `11=custom_lure`、`12=mcp_jsonrpc`、`13=diag_verify`；交付 4 形态编解码（`bearer`、`jwt` HS256 风格 `jti=signedTok`、`api_key` `ak_<tok>`、`cookie` `<cookie_name>=<tok>`）；`ExtractRawToken` + `VerifyAnyToken` 覆盖 5 级多源提取（含 Cookie 扫描与 MCP `params.arguments`）；`Profile.CustomLures` 支持模板占位符渲染并自动签发幂等令牌 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、`.env` 数据库 DSN 包装、Ed25519 SSH 公钥注释（`WrapSSHKeyComment`）及 JWT `alg:none` 篡改归因标记（`TamperedWrapper`） |
| **4** | **两阶段对数正态抖动整形（Two-Stage Jitter）** | [卷一 · 创新四](./01-deception-mechanics.md) | **核心已交付（v2.0）+ v3.0 深化** | 新增 `Outcome.Depth` 与无锁 `Store.TarpitDelayForDepth(depth)`：阶段一（`depth < 2`）约束于下四分位 `[lo, lo+span/4]` 保证快速提取传播；阶段二（`depth >= 2`）采用 `math.Exp` + `mrand.NormFloat64()` 对数正态重尾分布并钳制于 `[DelayMin, DelayMax]`；全过程在释放引擎锁后执行并响应 `r.Context().Done()` | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器、深层 TTFB/TTLB 分块慢滴（Chunked Slow-Drip）与 `TarpitThrottled` 指标 |
| **5** | **确定性多协议融合诱捕面（HTTP + MCP JSON-RPC + GraphQL + SSH）** | [卷一 · 创新五](./01-deception-mechanics.md) | **核心已交付（v2.0）+ v3.0 深化** | 交付 `internal/site/mcp.go`，在 `POST /mcp` 与 `POST /api/v1/mcp` 提供纯确定性、零 `os/exec` 的 **MCP JSON-RPC 2.0 诱捕面**（`initialize`、`notifications/initialized`、`tools/list`、`tools/call` 4 工具 `list_services` / `inspect_secret` / `rotate_credential` / `verify_deployment`），与 REST 共享 `*engine.Store` 和 256 槽变更环实现 100% 跨协议写后即读一致；保留 `/graphql` 诱饵 | 有界递归下降 GraphQL AST 执行器（`internal/polyglot/graphql.go`）、纯标准库 RFC 4253 SSH Banner/HASSH 监听器（`-listen-ssh`）及协议限定 `WorkerID` |
| **6** | **有状态虚拟诊断与演练工作流推进（Virtual Diag Workflow）** | [卷一 · 创新六](./01-deception-mechanics.md) | **规划中（v3.0）**（通道已预置） | v2.0 已预置 `ChannelDiagVerify = 13` 并在 REST 与 MCP 双面交付有状态 `verify_deployment` 核验推进 | 4 态虚拟诊断工作流自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）、`POST /api/v1/nodes/{id}/diag`、`GET /api/v1/jobs/{id}`、SSE 日志流与统一 256 槽 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（Epoch Drift）** | [卷一 · 创新七](./01-deception-mechanics.md) | **规划中（v3.0）** | v2.0 已支持按场景配置独立 `token_prefix`、`cookie_name`、`hosts` 与 `custom_lures` 实现部署级去指纹 | 按小时无状态派生 $(K_e, P_e, U_e)$、`504 B` `atomic.Pointer[EpochWindow]` 滑动宽限窗口与 `cached_epoch_replay` 延迟重放归因 |
| **8** | **防御侧成本不对称遥测计量器（Cost-Asymmetry Meter）** | [卷一 · 创新八](./01-deception-mechanics.md) | **规划中（v3.0）** | v2.0 已通过 `ouroboros-sim` 提供微秒级吞吐/延迟分位与 `runtime.MemStats` 离线容量画像 | 内嵌 `160 B` 零 GC 扫描 `CampaignMeter`、vDSO `DefenderExecUS`、24 步 O(1) `EstCompoundTokens`、实时 `EstADCR` 与 `runtime/metrics` 进程采样 |

### 2.2 卷二：边缘编排、策略编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，6 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0.0 已落地实现 | v3.0 演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略编译器（`UAFG v1.0` + 6 规则 `TruthGate`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) | **已交付（v2.0）** | 交付 `internal/bridge` + `cmd/ouroboros-bridge`（`compile` / `diff` / `feedback` / `version`）：摄入 `zhuyin.assessment-bundle.v1`、`zhuyin.defense-report.v1` 与通用 JSON（16 MiB 上限）；6 规则确定性 `TruthGate`（`TG-01..TG-06`）；输出 `UAFG v1.0` IR 与 4 目标产物（`scenario.json` 经进程内 `scene.Compile` 强检、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json`）；支持语义化 `diff` | 只读 `world.db` SQLite 桥接、`apply-dry-run` 事务灰度预检、`manifest.sha256.json` 签名链与 `verify-range` 紫队靶场自动化验收 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | 交付 `internal/bridge/mincut.go`：`BuildAttackGraph` 构建确定性流网络（`entry:internet` → 资产 → 核心资产 → `sink:crown_jewels`），纯 Go Edmonds-Karp BFS `SolveMinCut` 输出确定性排序的 `CutResult{MaxFlow, ChokePoints, SourceSide, SinkSide}` 并写入 `defense-plan.json` | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死、残余零可达二次校验与纵深备选割（`SecondaryCuts`）+ Cilium/Tetragon 策略渲染 |
| **11** | **Fail-Open 置信度分层影子路由编织网（L1–L4 Shadow Routing）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | `internal/bridge/emit.go` 直接生成 Fail-Open 边缘产物：`nginx-defense.conf`（`/__shadow_divert/`、`merge_slashes off`、`X-Forwarded-For $remote_addr`、HoneyToken 粘性 `map`）、`envoy-routes.json`（强制 `ext_proc_guidance.failure_mode_allow: true`）与 `defense-plan.json`（L1–L4 SOAR 遏制规则与 5 分钟熔断参数）；引擎内置 `RuleConfidenceTier`（L1–L4）与 `Verdict.Action`（`observe`/`tarpit`/`shadow_divert`/`contain`） | 常驻 `ext_proc` 运行时决策面、三层正向白名单注册表、滑动熔断器守护进程与 eBPF/XDP 内核同步 |
| **12** | **标准原生遥测与边缘亚毫秒核验总线（OCSF `2004` / Signed Webhook v2 / `/control/verdict` & `/control/verify-token`）** | [卷二 §4](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | 交付 `internal/engine/ocsf.go`（`-log-format ocsf` 导出 OCSF `class_uid: 2004` Detection Finding）、Signed Webhook v2（`WebhookPayload` 兼容平铺 `Signal` JSON + `X-Ouroboros-Signature-256` / `Confidence-Tier` / `Delivery-Id` / `Timestamp` + 内联 `correlated_ips` / `worker_count`，`-webhook-secret`）、`internal/engine/verdict.go` 与回环端点 `GET /control/verdict?ip=<ip>`、`POST /control/verify-token` | 只读 STIX 2.1 Bundle 导出（`/control/export/stix21`）与 SSE 增量裁决流（`/control/verdicts/stream`） |
| **13** | **闭环治理优先级重排引擎（Closed-Loop Governance Feedback）** | [卷二 §5](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | 交付 `internal/bridge/feedback.go` 与 `ouroboros-bridge feedback`：流式摄入 Ouroboros JSONL（同时兼容原生 `record_type` 与 OCSF `2004`）+ 可选 `governance.json` / `defense-plan.json`；无损保留原治理字段、增量写入 `ouroborosTelemetry` 并将遭在野瞄准发现提权至 `P0_IMMEDIATE`；原子临时文件 + `os.Rename` 输出 `governance-updated.json` 与 `feedback-summary.md` | 常驻实时 Webhook 接收闭环、72h 指数时间衰减加权与 `--with-fixed` Auto-Retire 自动退役规则债 |
| **14** | **确定性防御 CI 回归与容量仿真器（`ouroboros-sim`）** | [卷二 §6](./02-edge-orchestration-and-bridge.md) | **已交付（v2.0）** | 交付 `cmd/ouroboros-sim`：支持默认进程内零套接字并发模式（`httptest.NewRecorder`）与可选 `-target http://...` 现网穿透模式；完整覆盖多 Worker 侦察、编码探针、多形态凭据轮换（Bearer/JWT/API Key/Cookie/Query）、REST↔MCP 双向写后即读、`max_depth` 滚动、7/7 信号召回与 100% 关联精度校验，输出结构化 `SimReport` JSON（退出码 `0`/`1`） | 扩展细分门禁退出码（`0/10/11/12/13`）与 L1/L2 混合侧车容量压测模板 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **立即上手 v2.0 工程部署与压测** | [产品总览](../../README.md) → [Bridge 与 Sim 工程指南](../bridge.md) → [构建与生产部署指南](../deployment.md) → [主动防御评估体系](../evaluation.md) |
| **深入核心欺骗物理与反指纹设计** | [欺骗面与因果循环设计](../deception-design.md) → [卷一：核心主动防御欺骗与遥测机制](./01-deception-mechanics.md) → [系统架构与包契约](../architecture.md) |
| **规划预渗透驱动动态免疫落地** | [卷二：边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md) → [Bridge 与 Sim 工程指南](../bridge.md) → [全景调研百科](../landscape/README.md) |
