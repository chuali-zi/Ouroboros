# Ouroboros 核心技术创新总纲与落地矩阵（v2.5.0 已交付 vs v3.0 演进）

> **文档定位**：Ouroboros（衔尾蛇）14 项原创核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，6 项），明确界定 **Ouroboros v2.0.0–v2.5.0 已交付能力** 与 **v3.0 演进蓝图** 的精确边界。  
> **关联文档**：[产品总览](../../README.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖工程底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了 **14 项原创机制**：

- **卷一 · 诱捕物理内核与高置信遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议融合、虚拟诊断工作流、纪元漂移与攻防成本不对称计量，从根源击穿对手的 40-fetch 单主机熔断、响应去重冷却（`recentResponseSigs`）与静态指纹识别。**v2.5.0 已全量交付 `OrgMesh`、`EpochWindow`、有界 GraphQL + RFC 4253 SSH HASSH、4 态纯内存 `DiagWorkflow` + SSE 与零额外堆分配 `CampaignMeter`**（工程细节见 [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md)）。
- **卷二 · 边缘编排、策略编译与闭环治理（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#14）**：将内网授权预渗透成果编译为零生产代码改动的动态免疫防线（`ouroboros-bridge` + `TruthGate` + Edmonds-Karp 最小割 + Fail-Open 影子路由 + 标准原生遥测核验 + 闭环治理重排 + `ouroboros-sim` 回归仿真），把紧急止血周期从数周压缩至分钟级。**v2.5.0 已在标准遥测总线交付只读 STIX 2.1 Bundle 导出（`GET /control/export/stix21`），并将 `ouroboros-sim` 升级至 6 项跨协议 RAW 校验与 `CampaignMeter` 门禁**。

全部 14 项创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）**，免疫 DoW 成本倒挂与容器逃逸风险。
3. **常数有界内存与两级锁分离**（`Store.mu` 与 `Campaign.serial` 解耦，无锁 `atomic.Pointer[EpochWindow]` 与锁外可取消 Tarpit 延迟）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 v1.0 / v2.0 `scenario.json`）。
5. **非破坏性防御与 Fail-Open 底线**（零 Hack-Back、诱捕面零 `421`/写配额 `429`、生产边缘强制 `failure_mode_allow: true`）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕物理内核 (01-deception-mechanics.md + polyglot-mtd.md)"]
        D1["v2.0-v2.5.0 已交付: OrgMesh 多主机拓扑 + OpSec 净化"]
        D2["v2.0 已交付: ProgressiveMeta 跨 b8-b12 字节桶 + 两阶段对数正态抖动"]
        D3["v2.0-v2.5.0 已交付: 4形态 HoneyToken + EpochWindow 前缀与 /api/e6hex/ 轮转"]
        D4["v2.0-v2.5.0 已交付: HTTP + MCP + 有界 GraphQL + RFC 4253 SSH HASSH"]
        D5["v2.5.0 已交付: 4态纯内存 DiagWorkflow + 4帧 SSE + CampaignMeter"]
        D6["v3.0 深化: CoW VFS/DB Overlay / PoolMeter 调压 / SSH 公钥注释包装"]
    end

    subgraph Vol2["卷二: 边缘编排与策略编译器 (02-edge-orchestration-and-bridge.md)"]
        B1["v2.0 已交付: ouroboros-bridge (UAFG v1.0 + TG-01..06 + Edmonds-Karp Min-Cut)"]
        B2["v2.0 已交付: 4目标产物 (Scenario/Nginx/Envoy/DefensePlan) + feedback 闭环"]
        B3["v2.0-v2.5.0 已交付: OCSF 2004 + Signed Webhook v2 + Verdict/Verify + STIX 2.1"]
        B4["v2.5.0 已交付: ouroboros-sim (REST/MCP/GraphQL/Diag 6项 RAW + CampaignMeter)"]
        B5["v3.0 规划: world.db SQLite 桥 / SSE 裁决流 / Auto-Retire / 常驻 ext_proc"]
    end

    B1 --> B2
    B2 -->|"scene.Compile 强检"| D1
    D3 --> B3
    D4 --> B3
    D5 --> B3
    B3 --> B2
    B4 -.->|"持续校验 7/7 信号 + 6项 RAW + CampaignMeter"| D4
```

---

## 2. 全量 14 项核心技术创新矩阵（v2.5.0 已交付 vs v3.0 规划）

状态图例：
- **已交付于 v2.5.0**：在 Ouroboros v2.5.0 完整落地并通过 `go test -race ./...` 与 `ouroboros-sim` 门禁验收（详见 [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md)）。
- **已交付（v2.0）**：完整落地至 Ouroboros v2.0.0 代码库并持续在 v2.5.0 保持 100% 兼容。
- **核心已交付（v2.0）+ v3.0 深化**：核心生产能力已在 v2.0.0 落地并可直接使用，高阶扩展能力按规划在 v3.0 演进。

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v2.5.0 已落地实现 | v3.0 演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo) | **已交付于 v2.5.0** | `internal/scene/mesh.go`（`MaxMeshHosts=16`、`OrgMeshEnabled`、`MeshHosts`、`MeshOrder`、`MeshHost`、`NormalizeVHost`）：新增 `enable_org_mesh`（默认合成 6 个 OpSec 洁净子域 `iam-fed/vault-core/deploy-ctrl/git-ops/ci-runner/bkp-archive.<domain>`）、栈分配 `[16]uint8` 战役级 Fisher-Yates 排列与防跨周期重复步进 `stride`；`Event.vhost` 与 `CampaignSummary.vhosts`（`<=16`）全链路追踪；叠加 v2.0 `cookie_name`/`hosts`/`custom_lures` 零品牌泄露净化 | 扩展主机级差异化 `ServerBanner` 模板与独立 TLS SNI 证书轮换侧车 |
| **2** | **自适应渐进熵增与跨桶响应演化（`ProgressiveMeta`）** | [卷一 · 创新二](./01-deception-mechanics.md) | **已交付（v2.0）** | `internal/scene/world.go`：`world.ProgressiveMeta(campaignID, depth, step)` 生成确定性 `telemetry_epoch`、`etag`、`timestamp`、`size_bucket`（`8..12` 轮换）、`cluster_digest`、`recent_sync` 与 `sync_notes`，强制连续深度跨越 `b8..b12` 字节桶，v2.5.0 已同步覆盖 `/api/v1/*`、`/api/e<6hex>/*`、`/mcp`、`/graphql` 与 `DiagWorkflow` 响应 | 扩展至 HTML/文本侦察面同步审计表、OWASP CRS 950–959 词库扩展及可选 L3 侧车 `StateEpochHash` 语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **核心已交付（v2.0）+ v3.0 深化** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 13 通道（含 v2.5.0 激活的 `13=diag_verify`）、4 形态编解码（`bearer`/`jwt`/`api_key`/`cookie`）、5 级多源提取（v2.5.0 扩展覆盖 GraphQL `variables.{token,access_token,api_key,jwt}` 与 `EpochWindow` 窗口验签）与 `custom_lures` 模板渲染 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、`.env` 数据库 DSN 包装、Ed25519 SSH 公钥注释（`WrapSSHKeyComment`）及 JWT `alg:none` 篡改归因标记（`TamperedWrapper`） |
| **4** | **两阶段对数正态抖动整形（Two-Stage Jitter）** | [卷一 · 创新四](./01-deception-mechanics.md) | **核心已交付（v2.0）+ v3.0 深化** | `internal/engine`：`Outcome.Depth` + 无锁 `TarpitDelayForDepth(depth)`（`depth < 2` 下四分位快响，`depth >= 2` 对数正态重尾拖延），锁外响应 `r.Context().Done()`；v2.5.0 新增 `Store.RecordStall` 无阻塞记录 `stall_ms` 与 `client_aborts` | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器、深层 TTFB/TTLB 分块慢滴（Chunked Slow-Drip）与 `TarpitThrottled` 指标 |
| **5** | **确定性多协议融合诱捕面（HTTP + MCP + GraphQL + SSH HASSH）** | [卷一 · 创新五](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#4-纯-go-有界-graphql-诱捕面internalsitegraphqlgo) | **已交付于 v2.5.0** | 在 v2.0 REST + `internal/site/mcp.go`（`POST /mcp`、`/api/v1/mcp` 及 v2.5.0 `/api/e<6hex>/mcp`）基础上，v2.5.0 新增 **`internal/site/graphql.go`**（`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/e<6hex>/graphql` 纯 Go 无正则有界解析 `<=8 KiB`/深度 `<=6`/32 字段/16 别名/1024 Token，支持 7 对象类型内省 + 6 查询 + 2 变更并与 REST/MCP 100% 写后即读一致）及 **`internal/sshdecoy/` + `internal/engine/ssh.go`**（`-ssh-listen` 纯 Go RFC 4253 Banner + `SSH_MSG_KEXINIT` MD5 HASSH 指纹 Tarpit，零认证/零 Shell，经 `RecordSSHProbe` 统一归并战役与遥测） | 扩展协议限定维度与更多内网控制面协议（如 gRPC reflection / Redis 只读诱饵） |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | **`internal/engine/diag.go` + `internal/site/diag.go`**：纯内存零 `os/exec` 4 态自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`），复用 256 槽 `mutationLRU`（`job:<id>`），封闭 5 项诊断白名单（`health_check`/`env_audit`/`net_mesh`/`vault_seal`/`runtime_check`）；挂载于 `/api/v1/...` 与 `/api/e<6hex>/...` 的 `POST .../nodes/{id}/diag`（`202 QUEUED`，签发 `ChannelDiagVerify=13`）、`GET .../jobs/{id}` 与 `GET .../deployments/{id}/logs`（有界 4 帧确定性 SSE + `data: [DONE]`） | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0** | **`internal/scene/epoch.go` + `internal/engine/epoch.go`**：CLI 新增 `-epoch-interval`（`0` 或 `1m..24h`）与 `-epoch-grace`（默认 `2`，`1..6`）；按槽 HMAC-SHA256 派生 `(SigningKey, Prefix, APIMount="/api/e<6hex>")`；`Store.epochWin` 无锁 `atomic.Pointer[scene.EpochWindow]` 懒刷新 + `Sweep()` 刷新；支持 `/api/v1/` 与当前/宽限 `/api/e<6hex>/` 双路匹配、`VerifyAnyTokenWindow` 与 `Event.epoch_lag` / `TokenVerification.epoch_lag` 延迟重放归因 | 增加专属 `cached_epoch_replay` 独立规则细分与多实例共享主密钥跨节点同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）** | [卷一 · 创新八](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#72-campaignmeter-成本不对称计量器internalenginemetergo) | **已交付于 v2.5.0** | **`internal/engine/meter.go`**：纯值内嵌 `CampaignSummary.Meter`（`defender_exec_us`、`outbound_bytes`、`stall_ms`、`client_aborts`、`est_client_tokens`、`est_adcr`）+ 固定 `[24]uint32` 滑动复合令牌环（零额外堆分配），全局 `Counters` 汇总 `defender_exec_us`/`stall_ms`/`client_aborts`；确定性 `ComputeADCR` 模型与注入时钟确定性保护（保持 `replay.Build()` 100% 字节确定），`Store.RecordStall` 短 `Store.mu` 锁外记账 | 接入 `runtime/metrics` 进程级 GC/调度器细粒度采样与 Prometheus 指标导出 |

### 2.2 卷二：边缘编排、策略编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，6 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v2.5.0 已落地实现 | v3.0 演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略编译器（`UAFG v1.0` + 6 规则 `TruthGate`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) | **已交付（v2.0）** | `internal/bridge` + `cmd/ouroboros-bridge`（`v2.0.0`，与 v2.5.0 主引擎 100% 兼容）：摄入 `zhuyin.assessment-bundle.v1`、`zhuyin.defense-report.v1` 与通用 JSON（16 MiB 上限）；6 规则确定性 `TruthGate`（`TG-01..TG-06`）；输出 `UAFG v1.0` IR 与 4 目标产物（`scenario.json` 经 `scene.Compile` 强检、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json`）；支持语义化 `diff` | 只读 `world.db` SQLite 桥接、`apply-dry-run` 事务灰度预检、`manifest.sha256.json` 签名链与 `verify-range` 紫队靶场自动化验收 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | `internal/bridge/mincut.go`：`BuildAttackGraph` 构建确定性流网络（`entry:internet` → 资产 → 核心资产 → `sink:crown_jewels`），纯 Go Edmonds-Karp BFS `SolveMinCut` 输出确定性排序的 `CutResult{MaxFlow, ChokePoints, SourceSide, SinkSide}` 并写入 `defense-plan.json` | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死、残余零可达二次校验与纵深备选割（`SecondaryCuts`）+ Cilium/Tetragon 策略渲染 |
| **11** | **Fail-Open 置信度分层影子路由编织网（L1–L4 Shadow Routing）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | `internal/bridge/emit.go` 生成 Fail-Open 边缘产物：`nginx-defense.conf`、`envoy-routes.json`（强制 `ext_proc_guidance.failure_mode_allow: true`）与 `defense-plan.json`（L1–L4 SOAR 遏制规则）；引擎内置 `RuleConfidenceTier`（L1–L4）与 `Verdict.Action`（`observe`/`tarpit`/`shadow_divert`/`contain`） | 常驻 `ext_proc` 运行时决策面、三层正向白名单注册表、滑动熔断器守护进程与 eBPF/XDP 内核同步 |
| **12** | **标准原生遥测、STIX 2.1 导出与边缘亚毫秒核验总线** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [v2.5.0 指南](../polyglot-mtd.md#71-确定性-stix-21-bundle-导出internalenginestixgo--get-controlexportstix21) | **已交付于 v2.5.0** | 在 v2.0 `internal/engine/ocsf.go`（OCSF `2004`，v2.5.0 升级 `OCSFProduct.Version = "v2.5.0"`）、Signed Webhook v2（`-webhook-secret`）及 `GET /control/verdict` / `POST /control/verify-token`（v2.5.0 新增 `epoch_lag`）基础上，v2.5.0 新增 **`internal/engine/stix.go` + `internal/console/console.go`**：回环端点 **`GET /control/export/stix21`**（`application/stix+json;version=2.1`、确定性 RFC 4122 UUIDv5 `bundle--<uuidv5>`、ETag `W/"stix-..."` 与 `304 Not Modified`，含 `identity`/`infrastructure`/`ipv4-addr`/`ipv6-addr`/`indicator`/`observed-data`/`relationship`） | SSE 增量裁决推送流（`/control/verdicts/stream`）与 TAXII 2.1 服务端集合 |
| **13** | **闭环治理优先级重排引擎（Closed-Loop Governance Feedback）** | [卷二 §5](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ v3.0 深化** | `internal/bridge/feedback.go` + `ouroboros-bridge feedback`：流式摄入 Ouroboros JSONL（兼容原生 `record_type` 与 OCSF `2004`）+ 可选 `governance.json` / `defense-plan.json`；无损保留原治理字段、增量写入 `ouroborosTelemetry` 并将遭在野瞄准发现提权至 `P0_IMMEDIATE`；原子临时文件 + `os.Rename` 输出 `governance-updated.json` 与 `feedback-summary.md` | 常驻实时 Webhook 接收闭环、72h 指数时间衰减加权与 `--with-fixed` Auto-Retire 自动退役规则债 |
| **14** | **确定性防御 CI 回归与容量仿真器（`ouroboros-sim`）** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [评估体系](../evaluation.md#42-ouroboros-sim-v250-自动化并发基准与-ci-回归门禁) | **已交付于 v2.5.0** | `cmd/ouroboros-sim`（`v2.5.0`）：支持进程内零套接字与 `-target` 现网模式；v2.5.0 新增 `-graphql=true` 与 `-diag=true`（默认开启），单战役完整执行 **6 项跨协议 RAW 一致性校验**（1 基础 REST + 2 MCP + 2 GraphQL + 1 DiagWorkflow + 4 帧 SSE）及 `CampaignMeter`（`TotalDefenderExecUS`/`TotalOutboundBytes`/`TotalEstTokens`/`AvgEstADCR`）非零断言，输出结构化 `SimReport` JSON（退出码 `0`/`1`） | 扩展细分门禁退出码（`0/10/11/12/13`）与 L1/L2 混合侧车容量压测模板 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v2.5.0 多协议 MTD 与 STIX 2.1** | [产品总览](../../README.md) → [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) → [构建与生产部署指南](../deployment.md) → [主动防御评估体系](../evaluation.md) |
| **深入核心欺骗物理与反指纹设计** | [欺骗面与因果循环设计](../deception-design.md) → [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) → [卷一：核心主动防御欺骗与遥测机制](./01-deception-mechanics.md) → [系统架构与包契约](../architecture.md) |
| **规划预渗透驱动动态免疫落地** | [卷二：边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md) → [Bridge 与 Sim 工程指南](../bridge.md) → [全景调研百科](../landscape/README.md) |
