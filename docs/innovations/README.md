# Ouroboros 核心技术创新总纲与落地矩阵（v3.1.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，6 项）及 **v3.0.0–v3.1.0 平台化与生产可观测交付能力**，明确界定 **Ouroboros v2.0.0–v3.1.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [可观测性与生产部署手册](../observability-and-deploy.md) · [量化性能基准报告](../benchmarks.md) · [离线场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v3.1.0** 形成统一版本的 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）、**17/17 有测试覆盖 Go 包**与生产级可观测编排平台：

- **卷一 · 诱捕物理内核与高置信遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议融合、虚拟诊断工作流、纪元漂移与攻防成本不对称计量。**v2.5.0** 交付 `OrgMesh`、`EpochWindow`、有界 GraphQL + RFC 4253 SSH HASSH、4 态纯内存 `DiagWorkflow` + SSE 与零额外堆分配 `CampaignMeter`；**v3.0.0** 交付云元数据/K8s 多云诱捕面；**v3.1.0** 交付 **4 套开箱行业预设场景（`config/presets/`）** 与 **原生 OpenMetrics 指标导出（`/control/metrics` 42 指标族 48 条固定低基数序列）**。
- **卷二 · 边缘编排、策略编译与闭环治理（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#14 + v3.0.0/v3.1.0 平台交付）**：在 `ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、SSE `/control/verdicts/stream` 与 `ouroboros-sim` 基础上，**v3.1.0** 进一步交付 **`ouroboros-edge` `GET /edge/metrics`（11 指标族同源）**、**`ouroboros-bridge` 治理 Auto-Retire（`compile -governance` + `diff -retire-out`）与 `preflight` 7 项离线闸门**、**`deploy/` 全套容器/Compose/Prometheus/systemd/K8s/可复现发版编排套件**，以及 **7 包 27 项微基准 + 全仓 9 项原生 Go Fuzzing**。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）**，免疫 DoW 成本倒挂与容器逃逸风险。
3. **常数有界内存、严格三级锁序与严格 Import DAG**（`Store.mu`、`Campaign.serial` 与 `verdictHub.mu` 解耦；无锁 `atomic.Pointer[EpochWindow]`；`internal/bridge` 零依赖 `internal/edge`）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 `v1.0 / v2.0 / v2.5 / v3.0` `scenario.json`）。
5. **非破坏性防御与 Fail-Open 底线**（零 Hack-Back、诱捕面零 `421`/写配额 `429`、生产边缘 `ouroboros-edge` 强制 `50ms` 超时与 `300s` 零分配熔断 Fail-Open 回源）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕物理内核 (01-deception-mechanics.md + polyglot-mtd.md)"]
        D1["v2.0-v2.5.0 已交付: OrgMesh + ProgressiveMeta + 4形态 HoneyToken + EpochWindow"]
        D2["v2.5.0-v3.0.0 已交付: GraphQL + DiagWorkflow/SSE + SSH HASSH + Cloud IMDS/K8s + CampaignMeter"]
        D3["v3.1.0 已交付: 4套行业预设 (config/presets) + OpenMetrics /control/metrics (42指标族)"]
    end

    subgraph Vol2["卷二: 边缘编排、编译平台与生产运维 (02-edge-orchestration-and-bridge.md)"]
        B1["v3.1.0 已交付: ouroboros-bridge (UAFG + TruthGate + Min-Cut + Auto-Retire + Preflight 7项联检)"]
        B2["v3.0.0-v3.1.0 已交付: ouroboros-forge 离线 OpenAPI/Swagger/Routes 场景编译器"]
        B3["v3.0.0-v3.1.0 已交付: ouroboros-edge Fail-Open 代理 + /edge/metrics (11指标族) + 0分配 Breaker"]
        B4["v3.0.0-v3.1.0 已交付: SSE 判别总线 + OCSF v3.1.0 + STIX 2.1 + deploy/ 生产编排与 12条告警"]
        B5["v3.1.0 已交付: ouroboros-sim (-cloud=true) + 9项原生 Fuzz + 7包 27项微基准 (17/17 有测包)"]
    end

    B1 -->|"scenario.json + defense-plan.json (preflight 闸门)"| B3
    B2 -->|"scene.Compile 强检"| D1
    D3 --> B4
    D2 --> B4
    B4 -->|"SSE 实时预热 + 50ms RPC + OpenMetrics Scrape"| B3
    B5 -.->|"7/7 信号 + 6项 RAW + Cloud + ADCR 实测"| D2
```

---

## 2. v3.1.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v3.1.0**：在 Ouroboros v3.1.0 完整落地并通过 `go test -race ./...`（17/17 包）、全仓 9 项原生 Go Fuzzing、7 包 27 项微基准与 `ouroboros-sim` 门禁验收。
- **已交付于 v3.0.0**：在 Ouroboros v3.0.0 完整落地并在 v3.1.0 持续演进。
- **已交付于 v2.5.0**：在 Ouroboros v2.5.0 完整落地并在 v3.1.0 持续演进。
- **已交付（v2.0）** / **核心已交付（v2.0）+ 后续深化**：完整落地至 v2.0.0 代码库并持续兼容，高阶扩展持续演进。

### 2.0 v3.0.0–v3.1.0 平台级与生产可观测核心能力交付表

| 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **原生 OpenMetrics 可观测性总线（`/control/metrics` 42 指标族 + `/edge/metrics` 11 指标族）** | **已交付于 v3.1.0** | `internal/engine/metrics.go` + `internal/console/metrics.go` + `internal/edge/metrics.go`（48 条核心固定低基数序列 + 11 条 Edge 同源序列，锁分离 `840 ns/op`，零第三方依赖），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **治理 Auto-Retire（`compile -governance` / `diff -retire-out`）& `preflight` 7 项离线闸门** | **已交付于 v3.1.0** | `internal/bridge/{governance,preflight,diff,emit}.go` + `cmd/ouroboros-bridge`（`v3.1.0`；状态/`expiresAt`/`ttlDays` 自动退役、非破坏性合并、`PolicyValidatorFunc` 注入 `edge.LoadPolicyBytes` 保持零循环依赖、`FuzzBridgeCompileBundle`），详见 [Bridge 与 Sim 指南](../bridge.md) |
| **4 套行业预设场景（`config/presets/`）与 `deploy/` 生产编排套件** | **已交付于 v3.1.0** | `config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json` + `config/presets_test.go`（补齐 **17/17 有测包**）+ `deploy/`（Distroless Dockerfile、共享回环 Compose、Prometheus + 12 条告警、`systemd`、7 份 K8s Kustomize `restricted` + `NetworkPolicy`、`build-release.sh`），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **7 包 27 项微基准套件与全仓 9 项原生 Go Fuzzing 实测基线** | **已交付于 v3.1.0** | `internal/{scene,engine,site,edge,forge,sshdecoy,bridge}/bench_test.go` + 8 个专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`（共 9 个 `func Fuzz*` 跨 7 包），实测数据详见 [量化性能基准报告](../benchmarks.md) |
| **Fail-Open 置信度分层影子分流网关（`cmd/ouroboros-edge`）** | **已交付于 v3.0.0**（v3.1.0 新增 `/edge/metrics`） | `internal/edge` + `cmd/ouroboros-edge`（4 阶段管线、300s 零分配 `Breaker`、`VerdictCache`、`50ms` Fail-Open、`/edge/stats` & `/edge/metrics`），详见 [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **SSE `/control/verdicts/stream` 实时判别总线** | **已交付于 v3.0.0**（v3.1.0 新增丢包指标） | `internal/engine/verdict_stream.go` + `internal/console/console.go`（`MaxVerdictSubscribers=16`、`64` 缓冲、`503` 保护、`ouroboros_verdict_stream_dropped_total`），详见 [系统架构与包契约](../architecture.md) |
| **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）** | **已交付于 v3.0.0**（v3.1.0 统一版本号与基准） | `internal/forge` + `cmd/ouroboros-forge`（`ParseAuto` `4 MiB` 上界、保留路径防冲突、`{param}` 规范化、高价值路由优先、`scene.Compile()` `<= 32 KiB`），详见 [离线场景编译器指南](../forge.md) |
| **云元数据/K8s 多云诱捕面** | **已交付于 v3.0.0** | `internal/site/cloud.go` + `internal/scene/{world,token}.go`（`/latest/meta-data/...` `ChannelCloudMeta=14`、`/api/v1/namespaces/{ns}/secrets` `ChannelK8sAPI=15`、`/apis/apps/v1/namespaces/{ns}/deployments`），详见 [欺骗面与因果循环](../deception-design.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v3.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo) | **已交付于 v3.1.0** | `internal/scene/mesh.go` + `config/presets/`（v3.1.0 交付 4 套自带 4 节点 `OrgMesh` 与 3 条靶向诱饵的行业预设，经 `config/presets_test.go` 验证全路由零泄露） | 扩展主机级差异化 `ServerBanner` 模板与独立 TLS SNI 证书轮换侧车 |
| **2** | **自适应渐进熵增与跨桶响应演化（`ProgressiveMeta`）** | [卷一 · 创新二](./01-deception-mechanics.md) | **已交付（v2.0）** | `internal/scene/world.go`：`world.ProgressiveMeta` 强制连续深度跨越 `b8..b12` 字节桶，覆盖 `/api/v1/*`、`/api/e<6hex>/*`、`/mcp`、`/graphql`、`DiagWorkflow` 与 K8s `SecretList` ETag | 扩展至 HTML/文本侦察面同步审计表与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v3.0.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **15 通道**（含 `14=cloud_meta`、`15=k8s_api`）、4 形态编解码、5 级多源提取与 `FuzzExtractRawToken` / `FuzzVerifyAnyToken` 模糊测试 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装及 `TamperedWrapper` |
| **4** | **两阶段对数正态抖动整形（Two-Stage Jitter）** | [卷一 · 创新四](./01-deception-mechanics.md) | **核心已交付（v2.0）+ 后续深化** | `internal/engine`：无锁 `TarpitDelayForDepth(depth)` 锁外执行并响应 `r.Context().Done()`，配合 `Store.RecordStall` 短锁记账并经 OpenMetrics `ouroboros_meter_tarpit_ms_total` / `ouroboros_meter_client_aborts_total` 暴露 | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议融合诱捕面（HTTP + MCP + GraphQL + SSH HASSH + 云元数据/K8s 多云诱捕面）** | [卷一 · 创新五](./01-deception-mechanics.md) · [欺骗面设计](../deception-design.md) | **已交付于 v3.0.0** | REST + MCP + 有界 GraphQL + RFC 4253 SSH HASSH + `internal/site/cloud.go` 云元数据/K8s 多云诱捕面（零宿主机访问），全线覆盖微基准与原生 Fuzz | 扩展 gRPC reflection / Redis 只读诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）、封闭 5 项白名单与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [v2.5.0 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0** | `internal/scene/epoch.go` + `internal/engine/epoch.go`：`-epoch-interval` / `-epoch-grace` 无锁 `atomic.Pointer[scene.EpochWindow]`（实测 `972.6 ns/op` 跨宽限槽验签）并经 `ouroboros_epoch_*` 指标导出 | 细化独立 `cached_epoch_replay` 规则与多实例主密钥同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）与原生 OpenMetrics 总线** | [卷一 · 创新八](./01-deception-mechanics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v3.1.0** | `internal/engine/{meter,metrics}.go` + `internal/console/metrics.go`：纯值内嵌 `CampaignSummary.Meter` + 固定 `[24]uint32` 环，v3.1.0 完整接入 **Prometheus `GET /control/metrics`**（`ouroboros_meter_*` 与全部 42 指标族 48 条固定时间序列，实测 `avg_est_adcr = 3,311.97×`） | 扩展可选 `runtime/metrics` Go 运行时 GC/内存低基数指标分组 |

### 2.2 卷二：边缘编排、策略编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v3.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略编译器（`UAFG v1.0` + `TruthGate` + `preflight`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0** | `internal/bridge` + `cmd/ouroboros-bridge`（**`v3.1.0`**）：6 规则 `TruthGate`、`UAFG v1.0`、4 目标产物、**`preflight` 7 项离线发布前联检**（反循环依赖注入 `edge.LoadPolicyBytes`）与 `FuzzBridgeCompileBundle` | 只读 `world.db` SQLite 桥接与远端 GitOps PR 自动化集成 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`（实测 `3.22 µs/op`），产物直接写入 `defense-plan.json` | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 置信度分层影子分流网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v3.1.0** | `internal/edge` + `cmd/ouroboros-edge`（`v3.1.0`）：四阶段管线、300s 零分配 `Breaker`（`386 ns/op, 0 allocs`）、`VerdictCache`、`50ms` Fail-Open、零 `X-Ouroboros-*` 头、`GET /edge/stats` + **原生 `GET /edge/metrics`（11 指标族）** 与 `FuzzEdgePolicyLoad` | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **标准原生遥测、STIX 2.1、SSE 判别总线与 OpenMetrics 生产编排** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v3.1.0** | OCSF `2004`（`OCSFProductVersion = "v3.1.0"`）、Signed Webhook v2、STIX 2.1、SSE `/control/verdicts/stream`、**OpenMetrics `/control/metrics` & `/edge/metrics`** 及 **`deploy/` 全套生产编排（Distroless / 共享回环 Compose / Prometheus 12 条告警 / systemd / K8s Kustomize `restricted` / `build-release.sh`）** | 扩展 TAXII 2.1 服务端集合与多区域跨集群裁决联邦 |
| **13** | **闭环治理优先级重排与规则 Auto-Retire 自动退场引擎** | [卷二 §5](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0** | `internal/bridge/{feedback,governance,diff}.go`：`feedback` 在野提权 `P0_IMMEDIATE`；**v3.1.0 新增 `compile -governance <file>`（按状态、`expiresAt` 与 `ttlDays` 自动退役过期/已修复规则，写 `# AUTO-RETIRED` 注释）与 `diff -retire-out <file>`（非破坏性合并已修复发现）** | 72h 指数时间衰减加权与工单系统双向状态同步 |
| **14** | **确定性防御 CI 回归仿真器（`ouroboros-sim`）、全仓 Fuzzing 与微基准门禁** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [基准报告](../benchmarks.md) | **已交付于 v3.1.0** | `cmd/ouroboros-sim`（`v3.1.0`：6 项 RAW + `-cloud=true` + `ADCR = 3,311.97×`）；**17/17 有测 Go 包**；全仓 **9 个 `func Fuzz*`**（8 个专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`）与 **7 包 27 项微基准** | 扩展大规模多节点混合侧车长稳压力测试模板 |
| **15** | **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v3.0.0**（v3.1.0 统一版本号与基准） | `internal/forge` + `cmd/ouroboros-forge`（`v3.1.0`）：`ParseAuto`（`4 MiB` 上界）兼容 OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单，具备保留路径防冲突、`{param}` 规范化、`scene.Compile()` `<= 32 KiB` 强检与 3 项微基准（`< 0.9 ms`） | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v3.1.0 五二进制、预设与生产编排** | [产品总览](../../README.md) → [可观测性与生产部署手册](../observability-and-deploy.md) → [Fail-Open 边缘代理指南](../edge-proxy.md) → [构建与生产部署指南](../deployment.md) |
| **审阅量化性能基准与核心欺骗物理** | [量化性能基准报告](../benchmarks.md) → [欺骗面与因果循环设计](../deception-design.md) → [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) → [系统架构与包契约](../architecture.md) |
| **实施预渗透驱动动态免疫、治理退场与 CI 门禁** | [Bridge 与 Sim 工程指南](../bridge.md) → [离线场景编译器指南](../forge.md) → [主动防御评估体系](../evaluation.md) → [卷二：边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md) |
