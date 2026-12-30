# Ouroboros 核心技术创新总纲与落地矩阵（v4.1.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，7 项）及 **v3.0.0–v4.1.0 全栈交付能力（SMTP 凭据诱捕与零外发黑洞、Edge 多诱饵一致性哈希高可用池与 L3/L4 自适应 Tarpit、Forge 五格式 HAR/Access Log 与语义 `diff`、Bridge `-nodes` 联邦拓扑编译与 8 项 `preflight`、多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、10 项 ATT&CK 离线取证、数据面与外带 DNS 诱捕、循环迷宫及 SOC 导出）**，明确界定 **Ouroboros v2.0.0–v4.1.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [数据面与邮件凭据诱捕手册](../data-decoys.md) · [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) · [可观测性与生产部署手册](../observability-and-deploy.md) · [量化性能基准报告](../benchmarks.md) · [离线五格式场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v4.1.0** 形成统一版本的 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）、**23/23 有测试覆盖 Go 包**与跨节点联邦、认知摩擦、全协议诱捕、高可用边缘及离线取证一体化主动防御平台：

- **卷一 · 诱捕物理内核、认知摩擦、AI 网关与数据/邮件/外带遥测（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：聚焦多域拓扑、响应熵增、多形态签名凭据、对数正态抖动、多协议/数据面/邮件/外带融合、虚拟诊断工作流、纪元漂移、攻防成本不对称计量与认知摩擦。在 v2.5.0–v4.0.0 交付 `OrgMesh`、`EpochWindow`、有界 GraphQL、SSH HASSH、4 态 `DiagWorkflow` + SSE、云 IMDS/K8s、4 套行业预设、Redis RESP、PostgreSQL Wire、RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、认知摩擦自适应引擎（L0–L3）与合成内部 AI 网关/RAG（`ChannelAIGateway=21`）的基础上，**v4.1.0** 交付 **纯 Go RFC 5321/4954 ESMTP/SMTP 凭据诱捕与 32 KiB 零外发黑洞（`internal/smtpdecoy/`、`ChannelSMTP = 22`、`SMTP_URL`/`smtp_url` 投放、`FuzzSMTPWireParser` 与 2 项微基准）**，将全仓 HoneyToken 通道扩展至 **22 个（`1..22`）**、Core OpenMetrics 扩展至 **50 指标族 / 56 条固定低基数序列**。
- **卷二 · 多节点联邦、高可用边缘池与 Tarpit、五格式场景编译与 Diff、联邦拓扑编排与离线 ATT&CK 取证（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#15 + v3.0.0–v4.1.0 平台交付）**：在多节点 HMAC 威胁裁决联邦网（`internal/federation/`）、离线取证引擎（`internal/forensics/`）、零停机热重载与 SOC 导出基础上，**v4.1.0** 全面交付：
  1. **`ouroboros-edge v4.1.0` 多诱饵一致性哈希高可用池（`1..16` 节点、无锁 0-alloc Jump Consistent Hash `SelectDecoyIndex` `18.03 ns/op`、5s 冷却故障转移与全死才 Fail-Open）+ L3/L4 自适应分流 Tarpit（`<= 5s`、绝不作用于正常流量、断连即刻取消）+ 15 族 Edge OpenMetrics（`#14 decoy_failovers`, `#15 tarpit_ms`）**；
  2. **`ouroboros-forge v4.1.0` 五格式只读摄入（新增 HAR 1.2 零密钥剥离与纯词法零正则 Access Log）+ 语义 `diff` 子命令（退出码 `0`/`1`/`2`）+ `FuzzForgeParseHARAndAccessLog` + `BenchmarkForgeCompileHAR`**；
  3. **`ouroboros-bridge v4.1.0` `compile -nodes` 联邦拓扑编译器（第 5 产物 `federation-mesh.json` / `ouroboros-mesh-v1`、`<= 16` 节点、零密钥 `shared_key_manifest`、无自环全互联 `fed_peers`、`edge_decoy_pool`）+ 8 项 `preflight`（新增 `federation_mesh_optional`）**；
  4. **第 10 项 MITRE ATT&CK 映射规则 `T1071.003`（Mail Protocols）**、**Console UI v4.1（9 格态势条含 SMTP）**、**65 族 / 71 序列 OpenMetrics**、**20 条 Prometheus 告警规则（9+4+7）**、`OCSFProductVersion = "v4.1.0"`、`ouroboros-sim v4.1.0` 全开 **11 项专项（含 `-smtp=true`）**，以及 **13 包 43 项微基准 + 全仓 18 个原生 Go `func Fuzz*`（跨 13 包）**。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实命令执行（零 `os/exec`）、零开放邮件中继**，SMTP `DATA` 严格 `32 KiB` 零存储黑洞接收，合成 AI 网关/RAG 纯内存微秒级响应。
3. **常数有界内存、严格三级锁序与严格无环 Import DAG**（`Campaign.serial` → `Store.mu` → 锁外独立锁，绝不嵌套；`internal/federation` 与 `internal/forensics` 为纯 Go 标准库叶包；`internal/bridge` 零依赖 `internal/edge`；`internal/redisdecoy`、`internal/pgdecoy`、`internal/dnsdecoy` 与 `internal/smtpdecoy` 均零依赖 `internal/engine`/`regexp`/`os/exec`）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 -> v4.1.0`）。
5. **非破坏性防御、反放大、防广播风暴与 Fail-Open 底线**（零 Hack-Back、双重防联邦广播风暴、UDP DNS 512B 反放大、SMTP 防 Smuggling 与零外发、Edge Tarpit 绝不作用于正常业务、全诱饵池不可用才 Fail-Open 回源）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 诱捕内核、认知摩擦、AI 网关、数据面、邮件黑洞与外带迷宫"]
        D1["v2.0-v3.3.0 已交付: OrgMesh + EpochWindow + GraphQL/Diag/SSH + Cloud + Redis/PG + UDP DNS + Git/S3"]
        D2["v4.0.0 已交付: 认知摩擦 L0-L3 (friction.go) + 合成 AI 网关/RAG (5路由, ChannelAIGateway=21)"]
        D3["v4.1.0 已交付: RFC 5321/4954 SMTP 凭据与 32KiB 零外发黑洞 (ChannelSMTP=22, 22通道, 50 Core 指标族)"]
    end

    subgraph Vol2["卷二: 联邦拓扑编排、高可用边缘池与 Tarpit、五格式 Forge 与 10项 ATT&CK 取证"]
        B1["v4.1.0 已交付: ouroboros-bridge (-nodes 联邦拓扑 federation-mesh.json + Preflight 8项)"]
        B2["v4.1.0 已交付: ouroboros-forge (5格式含 HAR 零密钥剥离 & Access Log + 语义 diff 退出码 0/1/2)"]
        B3["v4.1.0 已交付: ouroboros-edge (16节点一致性哈希高可用池 + L3/L4 Tarpit + 15 Edge 指标族)"]
        B4["v4.0.0-v4.1.0 已交付: HMAC 联邦网 + 离线取证 (10项 ATT&CK 含 T1071.003)"]
        B5["v4.1.0 已交付: Console UI v4.1 (9格条) + OCSF v4.1.0 + 20告警 + 18 Fuzz + 13包 43项微基准 (23/23包)"]
    end

    B1 -->|"scenario.json + defense-plan.json + federation-mesh.json (8项 preflight)"| B3
    B2 -->|"5格式 scene.Compile 强检 + diff"| D1
    D3 --> B4
    D2 --> B5
    B4 -->|"SSE 本地与联邦实时预热 + 50ms RPC"| B3
    B5 -.->|"11项专项 + 7/7 信号 + ADCR"| D3
```

---

## 2. v4.1.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v4.1.0**：在 Ouroboros v4.1.0 完整落地并通过 `go test -race ./...`（**23/23 包**）、全仓 **18 个原生 Go `func Fuzz*`（跨 13 包）**、**13 包 43 项微基准**与 `ouroboros-sim v4.1.0` 全开 **11 项专项**门禁验收。
- **已交付于 v4.0.0** / **v3.3.0** / **v3.2.0** / **v3.1.0** / **v3.0.0** / **v2.5.0** / **v2.0**：已在对应里程碑完整落地并在 v4.1.0 持续演进。

### 2.0 v3.0.0–v4.1.0 平台级核心交付总表

| 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **RFC 5321/4954 ESMTP/SMTP 凭据诱捕与 32 KiB 零外发黑洞（`ChannelSMTP=22`）** | **已交付于 v4.1.0** | `internal/smtpdecoy/` + `internal/engine/smtp.go` + `internal/site/{lures,cloud}.go` + `cmd/ouroboros` `-smtp-listen`（零 `engine`/`regexp`/`os/exec` 依赖、`MaxLineBytes=2048` 防 Smuggling、`MaxDataBytes=32 KiB` 永不外发/落盘、`AUTH PLAIN`/`LOGIN` 验签、`VRFY`/`EXPN` 签发 `ChannelSMTP=22`、`SMTP_URL`/`smtp_url` 投放、`FuzzSMTPWireParser` + 2 项微基准、STIX `"smtp-decoy"`、第 10 项 ATT&CK **`T1071.003`**、`#50` 指标与 `OuroborosSMTPDecoyProbed` 告警），详见 [数据面与邮件凭据诱捕手册 §5](../data-decoys.md#5-rfc-53214954-esmtpsmtp-凭据与零外发黑洞诱捕器internalsmtpdecoyv410-新增) |
| **Edge 多诱饵一致性哈希高可用池（`1..16` 节点）与 L3/L4 自适应分流 Tarpit** | **已交付于 v4.1.0** | `internal/edge/{policy,proxy,metrics}.go` + `cmd/ouroboros-edge`（`-decoy` 逗号分隔上限 16、无锁 0-alloc Jump Consistent Hash `SelectDecoyIndex` `18.03 ns/op`、5s 冷却环序故障转移与全死才 Fail-Open；`-tarpit-min`/`-tarpit-max` 上限 `5s` 绝不作用于正常流量、断连即刻取消；15 族 Edge OpenMetrics `#14 decoy_failovers`/`#15 tarpit_ms` 与 `OuroborosEdgeDecoyFailoverSpike` 告警），详见 [Fail-Open 边缘代理指南](../edge-proxy.md) |
| **Forge 五格式场景编译（HAR 1.2 零密钥剥离 + 纯词法 Access Log）与语义 `diff`** | **已交付于 v4.1.0** | `internal/forge/{parse,diff}.go` + `cmd/ouroboros-forge`（5 格式 `auto\|openapi\|swagger\|har\|accesslog\|routes`、零 `regexp`、HAR 仅凭头名推断认证零密钥值进入 `Spec`、纯词法 `{id}` 归一化；`ouroboros-forge diff -old -new [-json]` 退出码 `0`/`1`/`2`；`FuzzForgeParseHARAndAccessLog` + `BenchmarkForgeCompileHAR` `732.14 µs/op`），详见 [离线场景编译器指南](../forge.md) |
| **Bridge `-nodes` 多节点联邦拓扑编译（`federation-mesh.json`）与 8 项 `preflight`** | **已交付于 v4.1.0** | `internal/bridge/{mesh,emit,preflight}.go` + `cmd/ouroboros-bridge`（`ouroboros-mesh-v1`、`<= 16` 节点、零真实密钥 `shared_key_manifest`、无自环全互联 `fed_peers`、`edge_decoy_pool`；第 8 项 `preflight` `federation_mesh_optional`），详见 [Bridge 与 Sim 指南 §6.2](../bridge.md#62-多节点联邦拓扑编译compile--nodes-comma-listinternalbridgemeshgo-v410-新增) |
| **多节点 HMAC 威胁裁决联邦网（`ouroboros-fed-v1`）** | **已交付于 v4.0.0**（v4.1.0 联动 `-nodes` 与 Edge 多诱饵池） | `internal/federation/` + `internal/engine/verdict.go` + `cmd/ouroboros` `-fed-*`（纯 Go stdlib 叶包、8192/10m 零分配合并表 `52.46 ns/op`、双重防广播风暴），详见 [联邦裁决、AI 网关与离线取证手册 §1](../federation-and-forensics.md#1-多节点-hmac-威胁裁决联邦网internalfederation) |
| **认知摩擦自适应引擎（L0–L3）与合成内部 AI 网关 / 企业 RAG（`ChannelAIGateway=21`）** | **已交付于 v4.0.0** | `internal/engine/friction.go` + `internal/site/ai_gateway.go`（5 条零推理零反射路由、`<= 32 KiB`、`BenchmarkSiteAIGateway` `67.05 µs/op`），详见 [联邦裁决、AI 网关与离线取证手册 §2](../federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面) |
| **离线全链路取证与 10 项 MITRE ATT&CK 映射引擎（`ouroboros forensics`）** | **已交付于 v4.0.0**（v4.1.0 扩充至 10 项含 `T1071.003`） | `internal/forensics/` + `cmd/ouroboros forensics`（纯 Go stdlib 叶包、native + OCSF `2004` 流式解析 `33.93 MB/s`、10 项 ATT&CK 规则、4 种确定性格式、退出码 `0`/`1`/`2`），详见 [联邦裁决、AI 网关与离线取证手册 §3](../federation-and-forensics.md#3-离线全链路取证与-mitre-attck-映射引擎internalforensics--ouroboros-forensics) |
| **外带 DNS 金丝雀（RFC 1035 UDP DNS）与深度 Git/S3 循环迷宫** | **已交付于 v3.3.0** | `internal/dnsdecoy/`（`ChannelDNS=18`, `512B` 反放大）+ `internal/site/labyrinth.go`（`ChannelGitCommit=20`, `ChannelObjectStore=19`），详见 [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) |
| **跨协议数据面诱捕（Redis RESP2/RESP3 & PostgreSQL v3.0 Wire）** | **已交付于 v3.2.0** | `internal/redisdecoy`（`ChannelRedis=16`）+ `internal/pgdecoy`（`ChannelPostgres=17`），详见 [数据面与邮件凭据诱捕手册](../data-decoys.md) |
| **原生 OpenMetrics（50 Core / 56 序列 + 15 Edge / 15 序列 = 65 族 / 71 序列）、Console UI v4.1 与 20 条告警** | **已交付于 v4.1.0** | `internal/engine/metrics.go` + `internal/console/`（9 格态势条）+ `internal/edge/metrics.go` + `deploy/prometheus/alerts.yml`（9+4+7=20 条规则），详见 [可观测性与生产部署手册](../observability-and-deploy.md) |
| **13 包 43 项微基准套件、18 个原生 Go `func Fuzz*` 与 `ouroboros-sim v4.1.0`（11 项专项）** | **已交付于 v4.1.0** | 13 包 `bench_test.go`（43 项）+ 18 个 `func Fuzz*` 跨 13 包 + **23/23 有测 Go 包** + `ouroboros-sim v4.1.0`（`5,138.51 req/s`, `ADCR = 3,341.34×`），详见 [量化性能基准报告](../benchmarks.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v4.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）与 OpSec 净化** | [卷一 · 创新一](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo) | **已交付于 v3.1.0**（v4.1.0 延伸至 SMTP `mail.<domain>`） | `internal/scene/mesh.go` + `config/presets/`（4 套行业预设与全协议含 SMTP/AI 网关/数据面/DNS 零泄露净化） | 扩展主机级差异化 `ServerBanner` 模板与独立 TLS SNI 证书轮换侧车 |
| **2** | **自适应渐进熵增、认知摩擦 L0–L3 与循环 S3 迷宫（`ProgressiveMeta` + `friction.go`）** | [卷一 · 创新二](./01-deception-mechanics.md) · [联邦与取证手册 §2](../federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面) | **已交付于 v4.0.0** | `ProgressiveMeta` + `internal/site/labyrinth.go` + `internal/engine/friction.go` 四级认知摩擦引擎 | 扩展跨响应面统一认知摩擦联动策略与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v4.1.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **22 通道**（`1..22`，新增 **`22=smtp`**）、4 形态编解码、独立序列空间与原大小写 DNS 提取 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装 |
| **4** | **两阶段对数正态抖动整形与边缘 L3/L4 自适应分流 Tarpit** | [卷一 · 创新四](./01-deception-mechanics.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v4.1.0** | Core `TarpitDelayForDepth` + `ssh`/`redis`/`pg`/`smtpdecoy` 渐进延迟 + **v4.1.0 Edge `ouroboros-edge` Stage 3 专属 L3/L4 自适应 Tarpit（`0..5s`、绝不作用于正常流量、断连即刻取消）** | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议、合成 AI 网关/RAG、数据面、邮件黑洞与外带 DNS 融合诱捕** | [卷一 · 创新五](./01-deception-mechanics.md) · [数据面与邮件手册](../data-decoys.md) | **已交付于 v4.1.0** | **v4.1.0 新增 RFC 5321/4954 ESMTP/SMTP 凭据与 32 KiB 零外发黑洞（`ChannelSMTP=22`）**，与 REST/MCP/GraphQL/AI Gateway & RAG/Cloud IMDS & K8s/Git & S3/SSH/Redis/PostgreSQL/UDP DNS 构成全栈零依赖多协议诱捕矩阵 | 扩展 gRPC reflection / AMQP / MySQL 只读协议诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0**（v4.1.0 覆盖全 22 通道含 SMTP） | `internal/scene/epoch.go` + `internal/engine/epoch.go`：无锁 `atomic.Pointer[scene.EpochWindow]`（实测 `1,005 ns/op`），无缝覆盖 HTTP/AI 网关/Redis/PG/UDP DNS/SMTP | 细化独立 `cached_epoch_replay` 规则与跨节点纪元主密钥同步 |
| **8** | **防御侧成本不对称遥测计量器（`CampaignMeter`）与原生 OpenMetrics 总线** | [卷一 · 创新八](./01-deception-mechanics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v4.1.0** | v4.1.0 扩展至 **50 Core 指标族（56 序列）+ 15 Edge 指标族（15 序列）= 65 族 / 71 序列**并接入 **Console UI v4.1 9 格态势条**（实测 `avg_est_adcr = 3,341.34×`） | 扩展可选 `runtime/metrics` Go 运行时 GC/内存低基数指标分组 |

### 2.2 卷二：多节点联邦、高可用边缘编排、五格式编译器与闭环治理（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v4.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge` 策略与联邦拓扑编译器（`UAFG v1.0` + `TruthGate` + `-nodes` + 8 项 `preflight`）** | [卷二 §1](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v4.1.0** | `internal/bridge` + `cmd/ouroboros-bridge`（`v4.1.0`）：6 规则 `TruthGate`、`UAFG v1.0`、4 产物 + **可选第 5 产物 `federation-mesh.json`（`-nodes <= 16`、零密钥 `shared_key_manifest`、无自环全互联）**、**8 项 `preflight`（+`federation_mesh_optional`）** | 只读 `world.db` SQLite 桥接与远端 GitOps PR 自动化集成 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`（实测 `3.31 µs/op`） | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 多诱饵高可用池、L3/L4 自适应 Tarpit 与零停机原子热重载网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v4.1.0** | `internal/edge` + `cmd/ouroboros-edge`（`v4.1.0`）：**16 节点多诱饵一致性哈希池（`SelectDecoyIndex` `18.03 ns/op, 0 allocs`）+ 5s 冷却故障转移与全死才 Fail-Open**、**L3/L4 自适应 Tarpit（`<= 5s`）**、原子热重载、300s 零分配熔断与 **15 族** `/edge/metrics` | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **多节点 HMAC 联邦裁决网、10 项 ATT&CK 离线取证、Console UI v4.1 与 65 族 OpenMetrics 编排** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [联邦与取证手册](../federation-and-forensics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v4.1.0** | 多节点 HMAC 联邦网（联动 `-nodes` 与 Edge 多诱饵池）；离线 ATT&CK 取证引擎扩充至 **10 项规则（+`T1071.003`）**；Console UI v4.1（9 格态势条）；OCSF `2004`（`v4.1.0`）；STIX 2.1（`+"smtp-decoy"`）；OpenMetrics **65 族 / 71 序列**与 **20 条 Prometheus 告警** | 扩展 TAXII 2.1 服务端集合与联邦节点 mTLS 证书自动轮换 |
| **13** | **闭环治理优先级重排与规则 Auto-Retire 自动退场引擎** | [卷二 §5](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v4.1.0 联动热重载与 8 项预检） | `internal/bridge/{feedback,governance,diff}.go`：`feedback` 在野提权 `P0_IMMEDIATE`；`compile -governance` 与 `diff -retire-out` 自动退役已修复规则 | 72h 指数时间衰减加权与工单系统双向状态同步 |
| **14** | **确定性防御 CI 回归仿真器（`ouroboros-sim`）、全仓 18 Fuzz 与 13 包 43 项微基准门禁** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [基准报告](../benchmarks.md) | **已交付于 v4.1.0** | `cmd/ouroboros-sim`（`v4.1.0`：全开 **11 项专项**含 `-smtp=true`，`ops_per_sec = 5,138.51 req/s`、`avg_est_adcr = 3,341.34×`）；**23/23 有测 Go 包**；全仓 **18 个 `func Fuzz*`（跨 13 包）**与 **13 包 43 项微基准** | 扩展跨可用区大规模多节点联邦长稳压力测试模板 |
| **15** | **离线五格式场景编译器与语义 Diff（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v4.1.0** | `internal/forge` + `cmd/ouroboros-forge`（`v4.1.0`）：**5 格式输入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）**、**`diff` 子命令（退出码 `0`/`1`/`2`）**、`FuzzForgeParseHARAndAccessLog` 与 4 项微基准 | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v4.1.0 SMTP 黑洞、Edge 高可用池与 Tarpit、Forge 五格式及 Bridge 联邦拓扑** | [产品总览](../../README.md) → [数据面与邮件凭据诱捕手册](../data-decoys.md) → [Fail-Open 边缘代理指南](../edge-proxy.md) → [离线场景编译器指南](../forge.md) → [Bridge 与 Sim 工程指南](../bridge.md) |
| **审阅多节点联邦、AI 网关/RAG、10 项 ATT&CK 离线取证与 65 族可观测性** | [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) → [可观测性与生产部署手册](../observability-and-deploy.md) → [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) → [系统架构与包契约](../architecture.md) |
| **审阅 13 包 43 项实测基准、18 个 Fuzz 与 CI 回归门禁** | [量化性能基准报告](../benchmarks.md) → [主动防御评估体系](../evaluation.md) → [欺骗面与因果循环设计](../deception-design.md) → [安全边界与合规](../../SECURITY.md) |
