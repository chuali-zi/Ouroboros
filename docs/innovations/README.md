# Ouroboros 核心技术创新总纲与落地矩阵（v4.0.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，7 项）及 **v3.0.0–v4.0.0 多节点 HMAC 联邦裁决网、认知摩擦自适应引擎、合成内部 AI 网关/RAG 诱捕面、离线全链路 ATT&CK 取证引擎、数据面与外带 DNS 诱捕、循环迷宫、零停机边缘热重载及 SOC 导出交付能力**，明确界定 **Ouroboros v2.0.0–v4.0.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) · [数据面协议诱捕手册](../data-decoys.md) · [可观测性与生产部署手册](../observability-and-deploy.md) · [量化性能基准报告](../benchmarks.md) · [离线场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v4.0.0** 形成统一版本的 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）、**22/22 有测试覆盖 Go 包**与跨节点联邦、认知摩擦、全协议诱捕及离线取证一体化主动防御平台：

- **卷一 · 诱捕物理内核、认知摩擦、AI 网关与高置信遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议/数据面/外带融合、虚拟诊断工作流、纪元漂移、攻防成本不对称计量与认知摩擦。**v2.5.0–v3.3.0** 交付 `OrgMesh`、`EpochWindow`、有界 GraphQL + RFC 4253 SSH HASSH、4 态纯内存 `DiagWorkflow` + SSE、云元数据/K8s 多云诱捕面、4 套行业预设、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 1035 UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫；**v4.0.0** 进一步交付 **认知摩擦自适应引擎（`internal/engine/friction.go`，L0–L3 四级画像与 `c.serial` 无竞态保护）** 与 **合成内部 AI 网关 / 企业 RAG 诱捕面（`internal/site/ai_gateway.go`，5 条零真实推理零反射路由、`<= 32 KiB`、`ChannelAIGateway = 21`、全仓 21 通道）**，并将 Core OpenMetrics 扩展至 **49 指标族 / 55 条固定低基数序列**。
- **卷二 · 多节点联邦、离线 ATT&CK 取证、边缘编排、策略编译与闭环治理（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#15 + v3.0.0–v4.0.0 平台交付）**：在 `ouroboros-bridge`（Auto-Retire & `preflight` 7 项闸门）、`ouroboros-forge`、`ouroboros-edge` 零停机原子策略热重载、在线 SOC Sigma/IOC 导出与 `deploy/` 编排套件基础上，**v4.0.0** 交付 **多节点 HMAC 威胁裁决联邦网（`internal/federation/` 纯 Go 标准库叶包、`ouroboros-fed-v1`、`±5m` + 4096 Nonce Ring、8192/10m 零分配合并表与双重防广播风暴）**、**离线全链路取证与 MITRE ATT&CK 映射引擎（`internal/forensics/` 纯 Go 标准库叶包 + `ouroboros forensics`，native + OCSF `2004` 流式解析、9 项 ATT&CK 规则与 4 种确定性输出格式）**、**Console UI v4.0**（8 格态势条 + 联邦徽标 + 认知摩擦可视化）、**18 条 Prometheus 告警规则**（62 族 / 68 序列）、`ouroboros-sim v4.0.0` 全开 10 项回归（含 `-ai-gateway=true -federation=true`），以及 **12 包 39 项微基准 + 全仓 16 个原生 Go `func Fuzz*`（跨 12 包）**。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）**，合成 AI 网关/RAG 纯内存微秒级响应，免疫 DoW 成本倒挂、Prompt Injection 反控与容器逃逸风险。
3. **常数有界内存、严格三级锁序与严格无环 Import DAG**（`Campaign.serial` → `Store.mu` → 锁外独立锁，绝不嵌套；`internal/federation` 与 `internal/forensics` 为纯 Go 标准库叶包；`internal/bridge` 零依赖 `internal/edge`；`internal/redisdecoy`、`internal/pgdecoy`、`internal/dnsdecoy` 均零依赖 `internal/engine` / `regexp`）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3` `scenario.json`）。
5. **非破坏性防御、反放大、防广播风暴与 Fail-Open 底线**（零 Hack-Back、双重防联邦广播风暴、UDP DNS 512B 反放大、AI 网关 `<= 32 KiB` 零反射、S3 迷宫永不 `429`、PG 写拒绝 `42501`、边缘 `50ms` Fail-Open 与 `300s` 零分配熔断）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕内核、认知摩擦、AI 网关、数据面与外带迷宫"]
        D1["v2.0-v3.2.0 已交付: OrgMesh + EpochWindow + GraphQL/Diag/SSH + Cloud IMDS/K8s + Redis/PG"]
        D2["v3.3.0 已交付: RFC 1035 UDP DNS 外带金丝雀 + 深度 Git/S3 循环迷宫"]
        D3["v4.0.0 已交付: 认知摩擦 L0-L3 (friction.go) + 合成 AI 网关/RAG (5路由, 21通道, 49 Core 指标族)"]
    end

    subgraph Vol2["卷二: 多节点联邦、离线 ATT&CK 取证、边缘热重载与生产运维"]
        B1["v3.1.0-v4.0.0 已交付: ouroboros-bridge (UAFG + TruthGate + Min-Cut + Auto-Retire + Preflight 7项)"]
        B2["v3.0.0-v4.0.0 已交付: ouroboros-forge 离线 OpenAPI/Swagger/Routes 场景编译器"]
        B3["v3.3.0-v4.0.0 已交付: ouroboros-edge 原子热重载 (SIGHUP + POST /edge/reload + 13 Edge 指标族)"]
        B4["v4.0.0 已交付: 多节点 HMAC 联邦网 (internal/federation) + 离线 ATT&CK 取证 (internal/forensics)"]
        B5["v4.0.0 已交付: Console UI v4.0 (8格条) + OCSF v4.0.0 + 18告警 + 16 Fuzz + 12包 39项微基准 (22/22包)"]
    end

    B1 -->|"scenario.json + defense-plan.json (preflight 闸门)"| B3
    B2 -->|"scene.Compile 强检"| D1
    D3 --> B4
    D2 --> B5
    B4 -->|"SSE 本地与联邦实时预热 + 50ms RPC"| B3
    B5 -.->|"10项专项 + 7/7 信号 + ADCR"| D3
```

---

## 2. v4.0.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v4.0.0**：在 Ouroboros v4.0.0 完整落地并通过 `go test -race ./...`（**22/22 包**）、全仓 **16 个原生 Go `func Fuzz*`（跨 12 包）**、**12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 全开 10 项门禁验收。
- **已交付于 v3.3.0** / **v3.2.0** / **v3.1.0** / **v3.0.0** / **v2.5.0** / **v2.0**：已在对应里程碑完整落地并在 v4.0.0 持续演进。

### 2.0 v3.0.0–v4.0.0 平台级、多节点联邦、AI 网关、离线取证与跨协议交付表

| 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **多节点 HMAC 威胁裁决联邦网（`ouroboros-fed-v1`）** | **已交付于 v4.0.0** | `internal/federation/` + `internal/engine/verdict.go` + `cmd/ouroboros` `-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id`（纯 Go 标准库无环叶包、`X-Ouroboros-Fed-Sig` 恒定时间验签、`±5m` + 4096 Nonce Ring、8192/10m 零分配合并表 `58.50 ns/op`、双重防广播风暴、`FuzzFederationEnvelope` + 2 项微基准、`#48`/`#49` 指标与 `OuroborosFederationVerdictsActive` 告警），详见 [联邦裁决、AI 网关与离线取证手册 §1](../federation-and-forensics.md#1-多节点-hmac-威胁裁决联邦网internalfederation) |
| **认知摩擦自适应引擎（L0–L3）** | **已交付于 v4.0.0** | `internal/engine/friction.go` + `internal/engine/{engine,meter,metrics}.go`（`FrictionBaseline=0`..`FrictionCognitiveTrap=3`、`c.serial` 保护字段零竞态、`CampaignMeter.{FrictionLevel,FrictionInflatedTokens}`、`#47 ouroboros_friction_tokens_inflated_total` 与 Console UI v4.0 实时展示），详见 [联邦裁决、AI 网关与离线取证手册 §2.1](../federation-and-forensics.md#21-认知摩擦自适应引擎internalenginefrictiongo) |
| **合成内部 AI 网关 / 企业 RAG 诱捕面（5 路由 + `ChannelAIGateway=21`）** | **已交付于 v4.0.0** | `internal/site/ai_gateway.go` + `internal/scene/token.go`（`/v1/models`, `/v1/chat/completions`, `/v1/files`, `/api/v1/rag/collections`, `/api/v1/rag/search` 及 Epoch MTD 挂载、`<= 32 KiB`、`413` 超限、零真实推理、零用户输入反射、OpSec 零泄露、STIX `"ai-gateway-decoy"` 标签、`FuzzAIGatewayRequest`、`BenchmarkSiteAIGateway`、`#46` 指标与 `OuroborosAIGatewayDecoyProbed` 告警），详见 [联邦裁决、AI 网关与离线取证手册 §2.2](../federation-and-forensics.md#22-合成内部-ai-网关与企业-rag-诱捕面internalsiteai_gatewaygo) |
| **离线全链路取证与 9 项 MITRE ATT&CK 映射引擎（`ouroboros forensics`）** | **已交付于 v4.0.0** | `internal/forensics/` + `cmd/ouroboros` `forensics` 子命令（纯 Go 标准库无环叶包、native JSONL + OCSF `2004` 流式解析 `32.48 MB/s`、`256 KiB/行`、`256 MiB` 上限、`4096` 战役上界、`Lstat` 禁符号链接、9 项确定性 ATT&CK 规则、4 种确定性渲染 `markdown`/`json`/`sigma`/`iocs-csv` 含 OWASP 公式中和、退出码 `0`/`1`/`2`、`FuzzForensicsIngest` + `BenchmarkForensicsAnalyze`），详见 [联邦裁决、AI 网关与离线取证手册 §3](../federation-and-forensics.md#3-离线全链路取证与-mitre-attck-映射引擎internalforensics--ouroboros-forensics) |
| **外带 DNS 金丝雀诱饵（纯 Go RFC 1035 UDP DNS）** | **已交付于 v3.3.0** | `internal/dnsdecoy/` + `internal/engine/dns.go` + `cmd/ouroboros` `-dns-listen`（零 `engine`/`regexp`/`os/exec` 依赖、`512B` 反放大、栈 `[8]uint64` 位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速、保留 Base64url 原大小写、`ChannelDNS = 18`、`FuzzDNSWirePacket` + 3 项微基准），详见 [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) |
| **深度 Git 侦察（6 路由）与循环 S3 XML 对象存储迷宫** | **已交付于 v3.3.0** | `internal/site/labyrinth.go` + `internal/site/lures.go`（`ChannelGitCommit = 20`、`ChannelObjectStore = 19`、`/s3/<bucket>` 跨 `max_depth` 循环翻页永不 `429`、`FuzzS3ContinuationCursor`），详见 [外带 DNS 与迷宫手册 §3](../dns-and-labyrinth.md#3-深度-git-侦察与循环-s3-xml-对象存储迷宫internalsitelabyrinthgo) |
| **Edge 零停机原子策略热重载（`SIGHUP` + `POST /edge/reload`）** | **已交付于 v3.3.0** | `internal/edge/{proxy,metrics}.go` + `cmd/ouroboros-edge/main.go`（`atomic.Pointer[Policy]` 热路径零锁、`reloadMu` 防 ABA、坏策略旧规则保活、`GET /edge/metrics` 13 族 13 序列），详见 [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **SOC 检测规则（Sigma v2 YAML）与结构化 IOC（JSON/CSV）一键导出套件** | **已交付于 v3.3.0**（v4.0.0 纳入 `ai_gateway` 与离线取证） | `internal/engine/soc_export.go` + `internal/console/`（`/control/export/{sigma,iocs.json,iocs.csv}` 含 OWASP CSV 公式注入防护与弱 `ETag`/304、Console UI v4.0 8 格态势条与一键导出），详见 [外带 DNS 与迷宫手册 §5](../dns-and-labyrinth.md#5-soc-检测规则与结构化-ioc-一键导出套件) |
| **跨协议数据面诱捕（Redis RESP2/RESP3 & PostgreSQL v3.0 Wire Protocol）** | **已交付于 v3.2.0** | `internal/redisdecoy` + `internal/pgdecoy` + `internal/engine/datadecoy.go`（零依赖 `internal/engine`、`ChannelRedis=16`/`ChannelPostgres=17`、19 命令 Redis + 8 张敏感表 PG），详见 [数据面协议诱捕手册](../data-decoys.md) |
| **原生 OpenMetrics 可观测性总线（49 Core / 55 序列 + 13 Edge / 13 序列 = 62 族 / 68 序列）** | **已交付于 v4.0.0** | `internal/engine/metrics.go` + `internal/console/metrics.go` + `internal/edge/metrics.go`（`882.9 ns/op, 2 allocs/op`、`RenderMetrics` `1 alloc/op`、**18 条 Prometheus 告警规则**），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **12 包 39 项微基准套件与全仓 16 个原生 Go `func Fuzz*` 实测基线** | **已交付于 v4.0.0** | 12 个核心包 `bench_test.go`（39 项基准）+ 16 个 `func Fuzz*` 跨 12 包 + **22/22 有测 Go 包**，详见 [量化性能基准报告](../benchmarks.md) |
| **治理 Auto-Retire（`compile -governance` / `diff -retire-out`）& `preflight` 7 项离线闸门** | **已交付于 v3.1.0**（v4.0.0 同版同步） | `internal/bridge/{governance,preflight,diff,emit}.go` + `cmd/ouroboros-bridge`（`v4.0.0`），详见 [Bridge 与 Sim 指南](../bridge.md) |
| **4 套行业预设场景（`config/presets/`）与 `deploy/` 生产编排套件** | **已交付于 v3.1.0**（v4.0.0 增 18 告警与可选联邦参数） | `config/presets/*.json` + `deploy/`（Distroless `v4.0.0`、共享回环 Compose、Prometheus 18 条告警、`systemd`、7 份 K8s Kustomize `restricted` + `NetworkPolicy`、`build-release.sh`），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）与云元数据/K8s 多云诱捕面** | **已交付于 v3.0.0**（v4.0.0 同版同步） | `internal/forge` + `cmd/ouroboros-forge`（`v4.0.0`）与 `internal/site/cloud.go`（`ChannelCloudMeta=14`, `ChannelK8sAPI=15`），详见 [离线场景编译器指南](../forge.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v4.0.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo) | **已交付于 v3.1.0**（v4.0.0 延伸至 AI 网关/RAG） | `internal/scene/mesh.go` + `config/presets/`（4 套行业预设与全协议零泄露净化，覆盖 AI 网关/RAG、Redis/PG/DNS/Git/S3 全输出零泄露） | 扩展主机级差异化 `ServerBanner` 模板与独立 TLS SNI 证书轮换侧车 |
| **2** | **自适应渐进熵增、认知摩擦 L0–L3 与循环 S3 迷宫（`ProgressiveMeta` + `friction.go`）** | [卷一 · 创新二](./01-deception-mechanics.md) · [联邦与取证手册 §2](../federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面) | **已交付于 v4.0.0** | `ProgressiveMeta` + `internal/site/labyrinth.go` 循环 S3 XML 迷宫 + **v4.0.0 `internal/engine/friction.go` 四级认知摩擦自适应引擎（`FrictionBaseline`..`FrictionCognitiveTrap` 与 `FrictionInflatedTokens` 记账）** | 扩展跨响应面统一认知摩擦联动策略与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v4.0.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **21 通道**（`1..21`，新增 **`21=ai_gateway`**）、4 形态编解码、独立序列空间与原大小写 DNS 提取 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装及 `TamperedWrapper` |
| **4** | **两阶段对数正态抖动整形（Two-Stage Jitter）** | [卷一 · 创新四](./01-deception-mechanics.md) | **核心已交付（v2.0）+ 后续深化** | `internal/engine` + `internal/{sshdecoy,redisdecoy,pgdecoy}`：无锁 `TarpitDelayForDepth` 锁外执行并响应取消，统一归集 `stall_ms` | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议、合成 AI 网关/RAG、数据面与外带 DNS 融合诱捕** | [卷一 · 创新五](./01-deception-mechanics.md) · [联邦与取证手册 §2.2](../federation-and-forensics.md#22-合成内部-ai-网关与企业-rag-诱捕面internalsiteai_gatewaygo) | **已交付于 v4.0.0** | **v4.0.0 新增合成内部 AI 网关 / 企业 RAG（5 路由、`<= 32 KiB`、零推理零反射、`ChannelAIGateway=21`）**，与 REST/MCP/GraphQL/Cloud IMDS & K8s/Git & S3/SSH/Redis/PostgreSQL/UDP DNS 构成全栈零依赖多协议诱捕矩阵 | 扩展 gRPC reflection / AMQP / MySQL 只读协议诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`）、封闭 5 项白名单与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0**（v4.0.0 覆盖 RAG 挂载与联邦） | `internal/scene/epoch.go` + `internal/engine/epoch.go`：无锁 `atomic.Pointer[scene.EpochWindow]`（实测 `991.1 ns/op`），无缝覆盖 HTTP/AI 网关 RAG 挂载、Redis、PostgreSQL 与 UDP DNS | 细化独立 `cached_epoch_replay` 规则与跨节点纪元主密钥同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）与原生 OpenMetrics 总线** | [卷一 · 创新八](./01-deception-mechanics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v4.0.0** | `internal/engine/{meter,metrics,friction}.go` + `internal/console/metrics.go`：新增 `FrictionLevel` / `FrictionInflatedTokens` 计量，v4.0.0 扩展至 **49 Core 指标族（55 序列）+ 13 Edge 指标族（13 序列）**并接入 Console UI v4.0 8 格态势条（实测 `avg_est_adcr = 3,354.96×`） | 扩展可选 `runtime/metrics` Go 运行时 GC/内存低基数指标分组 |

### 2.2 卷二：多节点联邦、离线取证、边缘编排、策略编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v4.0.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略编译器（`UAFG v1.0` + `TruthGate` + `preflight`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v4.0.0 同版同步） | `internal/bridge` + `cmd/ouroboros-bridge`（**`v4.0.0`**）：6 规则 `TruthGate`、`UAFG v1.0`、4 目标产物、`preflight` 7 项离线联检与 `FuzzBridgeCompileBundle` | 只读 `world.db` SQLite 桥接与远端 GitOps PR 自动化集成 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`（实测 `3.48 µs/op`），产物直接写入 `defense-plan.json` | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 置信度分层影子分流与零停机原子热重载网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v3.3.0**（v4.0.0 联动联邦裁决） | `internal/edge` + `cmd/ouroboros-edge`（`v4.0.0`）：四阶段管线、`atomic.Pointer[Policy]` 零停机热重载（`SIGHUP` + `POST /edge/reload`）、300s 零分配 `Breaker`（`480.4 ns/op, 0 allocs`）、SSE 实时消费本地与联邦裁决、`GET /edge/metrics`（**13 族 13 序列**, `1 alloc/op`） | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **多节点 HMAC 联邦裁决网、离线 ATT&CK 取证引擎、标准遥测、Console UI v4.0 与 OpenMetrics 编排** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [联邦与取证手册](../federation-and-forensics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v4.0.0** | **v4.0.0 完整交付多节点 HMAC 联邦裁决网（`internal/federation`）与离线 ATT&CK 取证引擎（`internal/forensics` + `ouroboros forensics`，9 项 ATT&CK 规则 + 4 格式输出）**；Console UI v4.0（8 格态势条 + 联邦徽标）；OCSF `2004`（`OCSFProductVersion = "v4.0.0"`）；STIX 2.1（含 `"ai-gateway-decoy"`）；OpenMetrics **49 + 13 = 62 族 / 68 序列**与 **18 条 Prometheus 告警** | 扩展 TAXII 2.1 服务端集合与联邦节点 mTLS 证书自动轮换 |
| **13** | **闭环治理优先级重排与规则 Auto-Retire 自动退场引擎** | [卷二 §5](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v4.0.0 联动热重载） | `internal/bridge/{feedback,governance,diff}.go`：`feedback` 在野提权 `P0_IMMEDIATE`；`compile -governance` 与 `diff -retire-out` 自动退役已修复规则，配合 `SIGHUP`/`POST /edge/reload` 零停机刷新边缘节点 | 72h 指数时间衰减加权与工单系统双向状态同步 |
| **14** | **确定性防御 CI 回归仿真器（`ouroboros-sim`）、全仓 Fuzzing 与微基准门禁** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [基准报告](../benchmarks.md) | **已交付于 v4.0.0** | `cmd/ouroboros-sim`（`v4.0.0`：全开 **10 项专项**含 `-ai-gateway=true -federation=true`，`ops_per_sec = 5,022.44 req/s`、`avg_est_adcr = 3,354.96×`）；**22/22 有测 Go 包**；全仓 **16 个 `func Fuzz*`（跨 12 包）**与 **12 包 39 项微基准** | 扩展跨可用区大规模多节点联邦长稳压力测试模板 |
| **15** | **离线 OpenAPI/Swagger 场景编译器（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v3.0.0**（v4.0.0 同版同步） | `internal/forge` + `cmd/ouroboros-forge`（`v4.0.0`）：`ParseAuto`（`4 MiB` 上界）兼容 OpenAPI 3.x / Swagger 2.0 / 纯文本路由清单，具备保留路径防冲突、`{param}` 规范化、`scene.Compile()` `<= 32 KiB` 强检与 3 项微基准 | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v4.0.0 联邦裁决、AI 网关/RAG、离线取证与五二进制** | [产品总览](../../README.md) → [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) → [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) → [可观测性与生产部署手册](../observability-and-deploy.md) → [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **审阅量化性能基准与核心欺骗物理** | [量化性能基准报告](../benchmarks.md) → [欺骗面与因果循环设计](../deception-design.md) → [数据面协议诱捕手册](../data-decoys.md) → [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) → [系统架构与包契约](../architecture.md) |
| **实施预渗透驱动动态免疫、治理退场、SOC 导出与 CI 门禁** | [Bridge 与 Sim 工程指南](../bridge.md) → [离线场景编译器指南](../forge.md) → [主动防御评估体系](../evaluation.md) → [卷二：边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md) |
