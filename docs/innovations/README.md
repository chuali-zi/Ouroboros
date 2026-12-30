# Ouroboros 核心技术创新总纲与落地矩阵（v3.0.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，6 项）及 **v3.0.0 平台化交付能力**，明确界定 **Ouroboros v2.0.0–v3.0.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [离线场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v3.0.0** 形成 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）完整主动防御平台：

- **卷一 · 诱捕物理内核与高置信遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议融合、虚拟诊断工作流、纪元漂移与攻防成本不对称计量。**v2.5.0** 交付 `OrgMesh`、`EpochWindow`、有界 GraphQL + RFC 4253 SSH HASSH、4 态纯内存 `DiagWorkflow` + SSE 与零额外堆分配 `CampaignMeter`；**v3.0.0** 进一步交付 **云元数据/K8s 多云诱捕面**（`/latest/meta-data/...` `ChannelCloudMeta=14` 与 `/api/v1/namespaces/{ns}/secrets` `ChannelK8sAPI=15`、`DeploymentList`，零宿主机访问）。
- **卷二 · 边缘编排、策略编译与闭环治理（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#14 + v3.0.0 平台交付）**：在 `ouroboros-bridge` + `TruthGate` + Edmonds-Karp 最小割 + STIX 2.1 + `ouroboros-sim` 基础上，**v3.0.0** 完整交付 **Fail-Open 置信度分层影子分流网关（`cmd/ouroboros-edge`）**、**SSE `/control/verdicts/stream` 实时判别总线**、**离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）** 以及全栈 **7 个原生 Go Fuzzing 目标**与 `ouroboros-sim -cloud=true` 回归校验。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）**，免疫 DoW 成本倒挂与容器逃逸风险。
3. **常数有界内存与严格锁序**（`Store.mu`、`Campaign.serial` 与 `verdictHub.mu` 解耦，无锁 `atomic.Pointer[EpochWindow]` 与锁外可取消 Tarpit 延迟）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 v1.0 / v2.0 / v2.5 `scenario.json`）。
5. **非破坏性防御与 Fail-Open 底线**（零 Hack-Back、诱捕面零 `421`/写配额 `429`、生产边缘 `ouroboros-edge` 强制 `50ms` 超时与 `300s` 熔断 Fail-Open 回源）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕物理内核 (01-deception-mechanics.md + polyglot-mtd.md)"]
        D1["v2.0-v2.5.0 已交付: OrgMesh 多主机拓扑 + ProgressiveMeta + 4形态 HoneyToken"]
        D2["v2.5.0 已交付: EpochWindow + GraphQL + DiagWorkflow/SSE + SSH HASSH + CampaignMeter"]
        D3["v3.0.0 已交付: 云元数据 IMDS (ch=14) 与 K8s API (ch=15) 多云诱捕面"]
    end

    subgraph Vol2["卷二: 边缘编排与编译平台 (02-edge-orchestration-and-bridge.md + forge/edge)"]
        B1["v2.0 已交付: ouroboros-bridge (UAFG v1.0 + TG-01..06 + Edmonds-Karp Min-Cut)"]
        B2["v3.0.0 已交付: ouroboros-forge 离线 OpenAPI/Swagger/Routes 场景编译器"]
        B3["v3.0.0 已交付: ouroboros-edge Fail-Open 4阶段影子分流网关 + 300s Breaker"]
        B4["v3.0.0 已交付: SSE /control/verdicts/stream 实时判别总线 + OCSF v3.0.0 + STIX 2.1"]
        B5["v3.0.0 已交付: ouroboros-sim (-cloud=true) + 7个原生 Go Fuzzing 目标"]
    end

    B1 -->|"scenario.json + defense-plan.json"| B3
    B2 -->|"scene.Compile 强检"| D1
    D3 --> B4
    D2 --> B4
    B4 -->|"SSE 实时预热 + 50ms RPC"| B3
    B5 -.->|"7/7 信号 + 6项 RAW + Cloud 校验"| D3
```

---

## 2. v3.0.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v3.0.0**：在 Ouroboros v3.0.0 完整落地并通过 `go test -race ./...`、原生 Go Fuzzing 与 `ouroboros-sim -cloud=true` 门禁验收。
- **已交付于 v2.5.0**：在 Ouroboros v2.5.0 完整落地并在 v3.0.0 持续演进。
- **已交付（v2.0）**：完整落地至 Ouroboros v2.0.0 代码库并持续在 v3.0.0 保持 100% 兼容。
- **核心已交付（v2.0）+ 后续深化**：核心生产能力已落地可直接使用，高阶扩展持续演进。

### 2.0 v3.0.0 平台级核心能力交付表

| v3.0.0 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **Fail-Open 置信度分层影子分流网关 (`cmd/ouroboros-edge`)** | **已交付于 v3.0.0** | `internal/edge` + `cmd/ouroboros-edge`（4 阶段管线、300s 滑动窗口 `Breaker`、`VerdictCache`、`50ms` Fail-Open、`/edge/stats`），详见 [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **SSE `/control/verdicts/stream` 实时判别总线** | **已交付于 v3.0.0** | `internal/engine/verdict_stream.go` + `internal/console/console.go`（`MaxVerdictSubscribers=16`、`64` 缓冲、`503` 保护、`event: ready`/`event: verdict`/`: keepalive`），详见 [系统架构与包契约](../architecture.md) |
| **离线 OpenAPI/Swagger 场景编译器 (`cmd/ouroboros-forge`)** | **已交付于 v3.0.0** | `internal/forge` + `cmd/ouroboros-forge`（`ParseAuto` `4 MiB` 上界、保留路径防冲突、`{param}` 规范化、高价值路由优先、`scene.Compile()` `<= 32 KiB`），详见 [离线场景编译器指南](../forge.md) |
| **云元数据/K8s 多云诱捕面** | **已交付于 v3.0.0** | `internal/site/cloud.go` + `internal/scene/{world,token}.go`（`/latest/meta-data/...` `ChannelCloudMeta=14`、`/api/v1/namespaces/{ns}/secrets` `ChannelK8sAPI=15`、`/apis/apps/v1/namespaces/{ns}/deployments`），详见 [欺骗面与因果循环](../deception-design.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v3.0.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo) | **已交付于 v2.5.0** | `internal/scene/mesh.go`：`enable_org_mesh` 自动合成 6 个 OpSec 洁净子域、栈分配 `[16]uint8` 战役级 Fisher-Yates 排列与防跨周期重复步进 `stride`；v3.0.0 扩展 `TestOpSecZeroLeakCustomProfile` 全量覆盖云 IMDS 与 K8s 路由 | 扩展主机级差异化 `ServerBanner` 模板与独立 TLS SNI 证书轮换侧车 |
| **2** | **自适应渐进熵增与跨桶响应演化（`ProgressiveMeta`）** | [卷一 · 创新二](./01-deception-mechanics.md) | **已交付（v2.0）** | `internal/scene/world.go`：`world.ProgressiveMeta` 强制连续深度跨越 `b8..b12` 字节桶，覆盖 `/api/v1/*`、`/api/e<6hex>/*`、`/mcp`、`/graphql`、`DiagWorkflow` 与 K8s `SecretList` ETag | 扩展至 HTML/文本侦察面同步审计表与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v3.0.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **15 通道**（v3.0.0 新增 `14=cloud_meta`、`15=k8s_api`）、4 形态编解码、5 级多源提取与 `FuzzExtractRawToken` / `FuzzVerifyAnyToken` 模糊测试 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装及 `TamperedWrapper` |
| **4** | **两阶段对数正态抖动整形（Two-Stage Jitter）** | [卷一 · 创新四](./01-deception-mechanics.md) | **核心已交付（v2.0）+ 后续深化** | `internal/engine`：无锁 `TarpitDelayForDepth(depth)` 锁外执行并响应 `r.Context().Done()`，配合 `Store.RecordStall` 短锁记账 `stall_ms` 与 `client_aborts` | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议融合诱捕面（HTTP + MCP + GraphQL + SSH HASSH + 云元数据/K8s 多云诱捕面）** | [卷一 · 创新五](./01-deception-mechanics.md) · [欺骗面设计](../deception-design.md) | **已交付于 v3.0.0** | REST + MCP + 有界 GraphQL + RFC 4253 SSH HASSH（含 `FuzzGraphQLParser`、`FuzzSSHReadPacketAndHASSH`）；**v3.0.0 新增 `internal/site/cloud.go` 云元数据/K8s 多云诱捕面**（`/latest/meta-data/...`、`SecretList`、`DeploymentList`，零宿主机访问） | 扩展 gRPC reflection / Redis 只读诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）、封闭 5 项白名单与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0** | `internal/scene/epoch.go` + `internal/engine/epoch.go`：`-epoch-interval` / `-epoch-grace` 无锁 `atomic.Pointer[scene.EpochWindow]` 轮转前缀与 `/api/e<6hex>/...` 路由并标记 `epoch_lag` | 细化独立 `cached_epoch_replay` 规则与多实例主密钥同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）** | [卷一 · 创新八](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#72-campaignmeter-成本不对称计量器internalenginemetergo) | **已交付于 v2.5.0** | `internal/engine/meter.go`：纯值内嵌 `CampaignSummary.Meter` + 固定 `[24]uint32` 环零额外堆分配，确定性 `ComputeADCR` 模型与注入时钟确定性保护 | 接入 `runtime/metrics` 进程级采样与 Prometheus 指标导出 |

### 2.2 卷二：边缘编排、策略编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v3.0.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略编译器（`UAFG v1.0` + 6 规则 `TruthGate`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) | **已交付（v2.0）** | `internal/bridge` + `cmd/ouroboros-bridge`（`v2.0.0`，与 v3.0.0 主引擎及 `ouroboros-edge` 100% 兼容）：6 规则 `TruthGate`、`UAFG v1.0`、4 目标产物与 `diff` | 只读 `world.db` SQLite 桥接与 `apply-dry-run` 事务灰度预检 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`，产物直接写入 `defense-plan.json` | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 置信度分层影子分流网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v3.0.0** | **`internal/edge` + `cmd/ouroboros-edge` (`v3.0.0`)**：纯 Go 双上游 Fail-Open 代理，实现 Allowlist → Virtual-Patch → Shadow-Diversion（L3/L4 Verdict / HoneyToken / `defense-plan.json`）→ Origin 四阶段管线、`300s` 滑动窗口 `Breaker`（`max-divert-ips 50`）、`VerdictCache`（`60s`/`4096`）、`50ms` Fail-Open、零 `X-Ouroboros-*` 头、`GET /edge/stats` 与 `FuzzEdgePolicyLoad` | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **标准原生遥测、STIX 2.1 导出与 SSE `/control/verdicts/stream` 实时判别总线** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [系统架构](../architecture.md) | **已交付于 v3.0.0** | OCSF `2004`（`OCSFProductVersion = "v3.0.0"`）、Signed Webhook v2、`GET /control/verdict`、`POST /control/verify-token`、`GET /control/export/stix21`；**v3.0.0 新增 `internal/engine/verdict_stream.go` + `GET /control/verdicts/stream` SSE 实时判别总线**（上限 `16` 订阅者、`64` 缓冲、`503` 保护、`event: ready` / `event: verdict` / `: keepalive`） | 扩展 TAXII 2.1 服务端集合与多区域跨集群裁决联邦 |
| **13** | **闭环治理优先级重排引擎（Closed-Loop Governance Feedback）** | [卷二 §5](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/feedback.go` + `ouroboros-bridge feedback`：摄入 JSONL / OCSF `2004` 并将遭在野瞄准发现提权至 `P0_IMMEDIATE`，原子写出 `governance-updated.json` | 72h 指数时间衰减加权与 `--with-fixed` Auto-Retire 自动退役规则债 |
| **14** | **确定性防御 CI 回归仿真器（`ouroboros-sim`）与原生 Go Fuzzing 门禁** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [评估体系](../evaluation.md) | **已交付于 v3.0.0** | `cmd/ouroboros-sim`（`v3.0.0`）：在 6 项跨协议 RAW + `CampaignMeter` 基础上，**v3.0.0 新增 `-cloud=true`（`cloud_checks_passed`）** 验证 IMDS/K8s 跨 Worker 凭据兑现；全仓交付 **7 个原生 Go Fuzzing 模糊目标** | 扩展细分门禁退出码与大规模混合侧车容量压测模板 |
| **15** | **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v3.0.0** | **`internal/forge` + `cmd/ouroboros-forge` (`v3.0.0`)**：`ParseAuto`（`4 MiB` 上界）兼容 OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单，具备 17 精确 + 4 前缀保留路径防冲突、`{param}` 规范化、18 关键词高价值路由优先、`safejson` `<= 32 KiB` `scene.Compile()` 强检、原子 `O_EXCL` 写出与 `FuzzForgeParseAuto` | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v3.0.0 五二进制全栈平台** | [产品总览](../../README.md) → [离线场景编译器指南](../forge.md) → [Fail-Open 边缘代理指南](../edge-proxy.md) → [构建与生产部署指南](../deployment.md) |
| **深入核心欺骗物理与云原生诱捕面** | [欺骗面与因果循环设计](../deception-design.md) → [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) → [卷一：核心主动防御欺骗与遥测机制](./01-deception-mechanics.md) → [系统架构与包契约](../architecture.md) |
| **规划预渗透驱动动态免疫与 CI 验收** | [卷二：边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md) → [Bridge 与 Sim 工程指南](../bridge.md) → [主动防御评估体系](../evaluation.md) → [全景调研百科](../landscape/README.md) |
