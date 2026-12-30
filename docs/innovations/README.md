# Ouroboros 核心技术创新总纲与落地矩阵（v3.3.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，7 项）及 **v3.0.0–v3.3.0 平台化、数据面与外带 DNS 诱捕、循环迷宫、零停机边缘热重载及 SOC 导出交付能力**，明确界定 **Ouroboros v2.0.0–v3.3.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) · [数据面协议诱捕手册](../data-decoys.md) · [可观测性与生产部署手册](../observability-and-deploy.md) · [量化性能基准报告](../benchmarks.md) · [离线场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v3.3.0** 形成统一版本的 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）、**20/20 有测试覆盖 Go 包**与全栈数据面/应用面/外带 DNS 协同主动防御平台：

- **卷一 · 诱捕物理内核与高置信遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议/数据面/外带融合、虚拟诊断工作流、纪元漂移与攻防成本不对称计量。**v2.5.0–v3.2.0** 交付 `OrgMesh`、`EpochWindow`、有界 GraphQL + RFC 4253 SSH HASSH、4 态纯内存 `DiagWorkflow` + SSE、云元数据/K8s 多云诱捕面、4 套行业预设、纯 Go Redis RESP2/RESP3（`internal/redisdecoy`）与 PostgreSQL v3.0（`internal/pgdecoy`）；**v3.3.0** 进一步交付 **纯 Go RFC 1035 UDP DNS 外带金丝雀诱饵（`internal/dnsdecoy`，零 `engine`/`regexp` 依赖、栈位图防环与反放大边界、原大小写 Base64url 提取、`ChannelDNS = 18`）** 与 **深度 Git 6 路由 / 循环 S3 XML 对象存储迷宫（`internal/site/labyrinth.go`，跨 `max_depth` 循环翻页永不 `429`、`ChannelObjectStore = 19`、`ChannelGitCommit = 20`，保留 `ChannelGit = 2` 共 20 通道）**，并将 Core OpenMetrics 扩展至 **45 指标族 / 51 条固定低基数序列**。
- **卷二 · 边缘编排、策略编译、零停机热重载与 SOC 导出治理（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#15 + v3.0.0–v3.3.0 平台交付）**：在 `ouroboros-bridge`（Auto-Retire & `preflight` 7 项闸门）、`ouroboros-forge`、SSE `/control/verdicts/stream` 与 `deploy/` 编排套件基础上，**v3.3.0** 交付 **`ouroboros-edge v3.3.0` 零停机原子策略热重载**（`atomic.Pointer[Policy]` 热路径零锁、`reloadMu` 防 ABA、坏策略旧规则保活、独立 `SIGHUP` + 回环 `POST /edge/reload` 全状态码、`GET /edge/metrics` 13 指标族 13 序列）、**SOC 检测规则与 IOC 一键导出套件**（`/control/export/sigma` Sigma v2 YAML、`/control/export/iocs.json`、`iocs.csv` 含 OWASP CSV 公式注入防护与 ETag/304）、**Console UI v3.3**（6 格跨协议与 ADCR 态势条含 DNS OOB Canary + 一键导出按钮）、**16 条 Prometheus 告警规则**、`ouroboros-sim` `-dns=true -labyrinth=true` 闭环回归，以及 **10 包 35 项微基准 + 全仓 13 个原生 Go `func Fuzz*`**（12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`）。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）**，免疫 DoW 成本倒挂与容器逃逸风险。
3. **常数有界内存、严格三级锁序与严格 Import DAG**（`Store.mu`、`Campaign.serial` 与 `verdictHub.mu` 解耦；无锁 `atomic.Pointer[EpochWindow]` 与 `atomic.Pointer[Policy]`；`internal/bridge` 零依赖 `internal/edge`；`internal/redisdecoy`、`internal/pgdecoy` 与 `internal/dnsdecoy` 均零依赖 `internal/engine` / `regexp`）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2` `scenario.json`）。
5. **非破坏性防御、反放大与 Fail-Open 底线**（零 Hack-Back、UDP DNS `MaxResponseBytes = 512` 与 `ANY` 返 `NOTIMP`、诱捕面与 S3 循环迷宫零 `421`/写配额 `429`、PG 写操作恒返 `42501`、生产边缘 `ouroboros-edge` 强制 `50ms` 超时、`300s` 零分配熔断与坏策略保活热重载）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕物理内核、数据面、外带 DNS 与循环迷宫"]
        D1["v2.0-v3.1.0 已交付: OrgMesh + ProgressiveMeta + EpochWindow + GraphQL/Diag/SSH + Cloud IMDS/K8s"]
        D2["v3.2.0 已交付: Redis RESP2/RESP3 + PostgreSQL v3.0 线缆诱捕 (internal/redisdecoy, pgdecoy)"]
        D3["v3.3.0 已交付: RFC 1035 UDP DNS 外带金丝雀 + 深度 Git/S3 循环迷宫 (20通道 + 45 Core 指标族)"]
    end

    subgraph Vol2["卷二: 边缘编排、原子热重载、SOC 导出与生产运维"]
        B1["v3.1.0-v3.3.0 已交付: ouroboros-bridge (UAFG + TruthGate + Min-Cut + Auto-Retire + Preflight 7项)"]
        B2["v3.0.0-v3.3.0 已交付: ouroboros-forge 离线 OpenAPI/Swagger/Routes 场景编译器"]
        B3["v3.3.0 已交付: ouroboros-edge 原子热重载 (SIGHUP + POST /edge/reload + /edge/metrics 13指标族)"]
        B4["v3.3.0 已交付: Console UI v3.3 (6格协议条 + Sigma v2 / IOC JSON & CSV 导出) + OCSF v3.3.0 + 16条告警"]
        B5["v3.3.0 已交付: ouroboros-sim (-dns/-labyrinth) + 13 Fuzz 目标 + 10包 35项微基准 (20/20 有测包)"]
    end

    B1 -->|"scenario.json + defense-plan.json (preflight 闸门)"| B3
    B2 -->|"scene.Compile 强检"| D1
    D3 --> B4
    D2 --> B4
    B4 -->|"SSE 实时预热 + 50ms RPC + OpenMetrics Scrape"| B3
    B5 -.->|"7/7 信号 + RAW + Cloud + Redis/PG + DNS + Labyrinth + ADCR"| D3
```

---

## 2. v3.3.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v3.3.0**：在 Ouroboros v3.3.0 完整落地并通过 `go test -race ./...`（20/20 包）、全仓 13 个原生 Go `func Fuzz*`、10 包 35 项微基准与 `ouroboros-sim -dns=true -labyrinth=true` 门禁验收。
- **已交付于 v3.2.0** / **已交付于 v3.1.0** / **已交付于 v3.0.0** / **已交付于 v2.5.0** / **已交付（v2.0）**：已在对应里程碑完整落地并在 v3.3.0 持续演进。

### 2.0 v3.0.0–v3.3.0 平台级、跨协议诱捕、边缘热重载与 SOC 导出交付表

| 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **外带 DNS 金丝雀诱饵（纯 Go RFC 1035 UDP DNS）** | **已交付于 v3.3.0** | `internal/dnsdecoy/` + `internal/engine/dns.go` + `cmd/ouroboros` `-dns-listen`（零 `engine`/`regexp`/`os/exec` 依赖、`MaxPacketBytes = MaxResponseBytes = 512`、栈 `[8]uint64` 位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 令牌桶、保留 Base64url 原大小写、`ChannelDNS = 18`、全记录合成 `A`/`AAAA`/`TXT`/`SRV`/`CNAME`/`MX`/`NS`、STIX `"dns-decoy"` 标签、`FuzzDNSWirePacket` + 3 项微基准），详见 [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) |
| **深度 Git 侦察（6 路由）与循环 S3 XML 对象存储迷宫** | **已交付于 v3.3.0** | `internal/site/labyrinth.go` + `internal/site/lures.go`（`/.env` 增 `OOB_TELEMETRY_HOST`、6 条 `/.git/*` 路由签发 `ChannelGitCommit = 20` 区别于 `/.git/config` `ChannelGit = 2`、`/s3/<bucket>` `ListBucketResult` v2 `?continuation-token=` 跨 `max_depth` 循环翻页永不 `429`、4 类工件内嵌 `ChannelObjectStore = 19` 与 `<tok>.oast.<domain>`、`FuzzS3ContinuationCursor`），详见 [外带 DNS 与迷宫手册 §3](../dns-and-labyrinth.md#3-深度-git-侦察与循环-s3-xml-对象存储迷宫internalsitelabyrinthgo) |
| **Edge 零停机原子策略热重载（`SIGHUP` + `POST /edge/reload`）** | **已交付于 v3.3.0** | `internal/edge/{proxy,metrics}.go` + `cmd/ouroboros-edge/main.go`（`atomic.Pointer[Policy]` 热路径零锁、`reloadMu` 防 ABA、坏策略旧规则保活、`POST /edge/reload` 全状态码 `200`/`400`/`405`/`409`/`421`、`#12`/`#13` Edge 指标共 13 族 13 序列、`OuroborosEdgePolicyReloadFailed` 告警、`BenchmarkEdgeProxyReloadConcurrent`），详见 [外带 DNS 与迷宫手册 §4](../dns-and-labyrinth.md#4-ouroboros-edge-v330-零停机原子策略热重载) 与 [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **SOC 检测规则（Sigma v2 YAML）与结构化 IOC（JSON/CSV）一键导出套件** | **已交付于 v3.3.0** | `internal/engine/soc_export.go` + `internal/console/{console,page.html,app.js,style.css}`（`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv` 含 OWASP CSV 公式注入防护与弱 `ETag`/304、Console UI v3.3 6 格协议条与一键导出按钮），详见 [外带 DNS 与迷宫手册 §5](../dns-and-labyrinth.md#5-soc-检测规则与结构化-ioc-一键导出套件) |
| **跨协议数据面诱捕（Redis RESP2/RESP3 & PostgreSQL v3.0 Wire Protocol）** | **已交付于 v3.2.0** | `internal/redisdecoy` + `internal/pgdecoy` + `internal/engine/datadecoy.go` + `internal/site/{lures,cloud}.go`（零依赖 `internal/engine`、`ChannelRedis=16`/`ChannelPostgres=17`、19 命令 Redis + 8 张敏感表纯词法零正则 PG、`FuzzRedisRESPParser` & `FuzzPGWireProtocol`），详见 [数据面协议诱捕手册](../data-decoys.md) |
| **原生 OpenMetrics 可观测性总线（`/control/metrics` 45 族 51 序列 + `/edge/metrics` 13 族 13 序列）** | **已交付于 v3.3.0** | `internal/engine/metrics.go` + `internal/console/metrics.go` + `internal/edge/metrics.go`（45 Core 指标族 51 序列 + 13 Edge 指标族 13 序列、锁分离 `854.4 ns/op`、`RenderMetrics` `1 alloc/op`、16 条 Prometheus 告警规则），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **10 包 35 项微基准套件与全仓 13 个原生 Go `func Fuzz*` 实测基线** | **已交付于 v3.3.0** | 10 个核心包 `bench_test.go`（35 项基准含 `dnsdecoy` 3 项与 `BenchmarkEdgeProxyReloadConcurrent`）+ 12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`（共 13 个 `func Fuzz*` 跨 10 包；20/20 有测 Go 包），详见 [量化性能基准报告](../benchmarks.md) |
| **治理 Auto-Retire（`compile -governance` / `diff -retire-out`）& `preflight` 7 项离线闸门** | **已交付于 v3.1.0** | `internal/bridge/{governance,preflight,diff,emit}.go` + `cmd/ouroboros-bridge`（`v3.3.0`；反循环依赖注入 `edge.LoadPolicyBytes`、`FuzzBridgeCompileBundle`），详见 [Bridge 与 Sim 指南](../bridge.md) |
| **4 套行业预设场景（`config/presets/`）与 `deploy/` 生产编排套件** | **已交付于 v3.1.0**（v3.3.0 增 16 告警、`ExecReload` 与 `5353/udp`） | `config/presets/*.json` + `deploy/`（Distroless `v3.3.0`、共享回环 Compose、Prometheus 16 条告警、`systemd` 含 `SIGHUP` `ExecReload`、7 份 K8s Kustomize `restricted` + `NetworkPolicy`、`build-release.sh`），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）与云元数据/K8s 多云诱捕面** | **已交付于 v3.0.0**（v3.3.0 同版同步） | `internal/forge` + `cmd/ouroboros-forge`（`v3.3.0`）与 `internal/site/cloud.go`（`ChannelCloudMeta=14`, `ChannelK8sAPI=15`），详见 [离线场景编译器指南](../forge.md) 与 [欺骗面与因果循环](../deception-design.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v3.3.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo) | **已交付于 v3.1.0**（v3.3.0 延伸至 DNS/Git/S3） | `internal/scene/mesh.go` + `config/presets/`（4 套行业预设与全协议零泄露净化，覆盖 Redis/PG/DNS/Git/S3 全输出零泄露） | 扩展主机级差异化 `ServerBanner` 模板与独立 TLS SNI 证书轮换侧车 |
| **2** | **自适应渐进熵增、循环 S3 迷宫与跨桶演化（`ProgressiveMeta`）** | [卷一 · 创新二](./01-deception-mechanics.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) | **已交付于 v3.3.0** | `internal/scene/world.go` `ProgressiveMeta` + **v3.3.0 `internal/site/labyrinth.go` 深度 Git 6 路由与循环 S3 XML 跨 `max_depth` 无限翻页迷宫（永不 `429`）** | 扩展至 HTML/文本侦察面同步审计表与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v3.3.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **20 通道**（保留 `2=git`，含 `14=cloud_meta`、`15=k8s_api`、`16=redis`、`17=postgres`、**`18=dns`、`19=object_store`、`20=git_commit`**）、4 形态编解码、独立序列空间与原大小写 DNS 提取 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装及 `TamperedWrapper` |
| **4** | **两阶段对数正态抖动整形（Two-Stage Jitter）** | [卷一 · 创新四](./01-deception-mechanics.md) | **核心已交付（v2.0）+ 后续深化** | `internal/engine` + `internal/{sshdecoy,redisdecoy,pgdecoy}`：无锁 `TarpitDelayForDepth` 锁外执行并响应取消，统一归集 `stall_ms` | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议、数据面与外带 DNS 融合诱捕（HTTP + MCP + GraphQL + Cloud IMDS/K8s + Git/S3 + SSH + Redis + PG + UDP DNS）** | [卷一 · 创新五](./01-deception-mechanics.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) · [数据面诱捕手册](../data-decoys.md) | **已交付于 v3.3.0** | **v3.3.0 完整落地外带 UDP DNS 金丝雀（`internal/dnsdecoy`）与深度 Git/S3 循环迷宫**，与 REST/MCP/GraphQL/Cloud IMDS & K8s/SSH HASSH/Redis RESP/PostgreSQL Wire 共同构成全栈零依赖多协议诱捕矩阵 | 扩展 gRPC reflection / AMQP / MySQL 只读协议诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）、封闭 5 项白名单与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0**（v3.3.0 覆盖 DNS 回调） | `internal/scene/epoch.go` + `internal/engine/epoch.go`：无锁 `atomic.Pointer[scene.EpochWindow]`（实测 `986.9 ns/op`），经 `VerifyToken` 回调无缝延伸至 Redis、PostgreSQL 与 UDP DNS 认证/提取路径 | 细化独立 `cached_epoch_replay` 规则与多实例主密钥同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）与原生 OpenMetrics 总线** | [卷一 · 创新八](./01-deception-mechanics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v3.3.0** | `internal/engine/{meter,metrics}.go` + `internal/console/metrics.go`：纯值内嵌 `CampaignSummary.Meter` + 固定 `[24]uint32` 环，v3.3.0 扩展至 **45 指标族 51 条固定序列**并接入 Console UI v3.3 6 格协议与 ADCR 条（实测 `avg_est_adcr = 3,618.06×`） | 扩展可选 `runtime/metrics` Go 运行时 GC/内存低基数指标分组 |

### 2.2 卷二：边缘编排、策略编译器、原子热重载与 SOC 导出治理（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v3.3.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略编译器（`UAFG v1.0` + `TruthGate` + `preflight`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v3.3.0 同版同步） | `internal/bridge` + `cmd/ouroboros-bridge`（**`v3.3.0`**）：6 规则 `TruthGate`、`UAFG v1.0`、4 目标产物、`preflight` 7 项离线联检与 `FuzzBridgeCompileBundle` | 只读 `world.db` SQLite 桥接与远端 GitOps PR 自动化集成 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`（实测 `3.37 µs/op`），产物直接写入 `defense-plan.json` | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 置信度分层影子分流与零停机原子热重载网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v3.3.0** | `internal/edge` + `cmd/ouroboros-edge`（`v3.3.0`）：四阶段管线、**`atomic.Pointer[Policy]` 零停机热重载（`SIGHUP` + `POST /edge/reload` 全状态码、`reloadMu` 防 ABA、坏策略保活）**、300s 零分配 `Breaker`（`498.9 ns/op, 0 allocs`）、`GET /edge/stats` + `GET /edge/metrics`（**13 族 13 序列**, `1 alloc/op`）与 `BenchmarkEdgeProxyReloadConcurrent` | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **标准原生遥测、STIX 2.1、SOC Sigma/IOC 导出套件、SSE 判别总线、Console UI v3.3 与 OpenMetrics 编排** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [外带 DNS 与迷宫手册 §5](../dns-and-labyrinth.md#5-soc-检测规则与结构化-ioc-一键导出套件) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v3.3.0** | **v3.3.0 交付 SOC Sigma v2 YAML & IOC JSON/CSV 一键导出（含 OWASP CSV 防公式注入与 ETag/304）与 Console UI v3.3 6 格协议条**；OCSF `2004`（`OCSFProductVersion = "v3.3.0"`）、Signed Webhook v2、STIX 2.1（含 `"dns-decoy"`）、SSE `/control/verdicts/stream`、OpenMetrics **45 + 13 指标族**与 **16 条 Prometheus 告警** | 扩展 TAXII 2.1 服务端集合与多区域跨集群裁决联邦 |
| **13** | **闭环治理优先级重排与规则 Auto-Retire 自动退场引擎** | [卷二 §5](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v3.3.0 联动 Edge 热重载） | `internal/bridge/{feedback,governance,diff}.go`：`feedback` 在野提权 `P0_IMMEDIATE`；`compile -governance` 与 `diff -retire-out` 自动退役已修复规则，配合 v3.3.0 `SIGHUP`/`POST /edge/reload` 零停机刷新边缘节点 | 72h 指数时间衰减加权与工单系统双向状态同步 |
| **14** | **确定性防御 CI 回归仿真器（`ouroboros-sim`）、全仓 Fuzzing 与微基准门禁** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [基准报告](../benchmarks.md) | **已交付于 v3.3.0** | `cmd/ouroboros-sim`（`v3.3.0`：6 项 RAW + `-cloud` + `-redis` + `-pg` + **`-dns` + `-labyrinth`** + `ADCR = 3,618.06×`）；**20/20 有测 Go 包**；全仓 **13 个 `func Fuzz*`**（12 枚专用 `fuzz_test.go` 目标 + `FuzzDecodeReview`）与 **10 包 35 项微基准** | 扩展大规模多节点混合侧车长稳压力测试模板 |
| **15** | **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v3.0.0**（v3.3.0 同版同步） | `internal/forge` + `cmd/ouroboros-forge`（`v3.3.0`）：`ParseAuto`（`4 MiB` 上界）兼容 OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单，具备保留路径防冲突、`{param}` 规范化、`scene.Compile()` `<= 32 KiB` 强检与 3 项微基准（`< 1 ms`） | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v3.3.0 五二进制、外带 DNS、Git/S3 迷宫与热重载** | [产品总览](../../README.md) → [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) → [数据面协议诱捕手册](../data-decoys.md) → [可观测性与生产部署手册](../observability-and-deploy.md) → [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **审阅量化性能基准与核心欺骗物理** | [量化性能基准报告](../benchmarks.md) → [欺骗面与因果循环设计](../deception-design.md) → [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) → [系统架构与包契约](../architecture.md) |
| **实施预渗透驱动动态免疫、治理退场、SOC 导出与 CI 门禁** | [Bridge 与 Sim 工程指南](../bridge.md) → [离线场景编译器指南](../forge.md) → [主动防御评估体系](../evaluation.md) → [卷二：边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md) |
