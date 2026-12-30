# Ouroboros v4.0.0 多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及离线取证权威手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v4.0.0** 三大核心跃迁能力的权威工程手册，全部协议字段、常量上界、函数签名、锁序不变量与 CLI 行为均逐字核对自仓库 Go 1.22 零依赖源码：

1. **多节点 HMAC 威胁裁决联邦网（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包、`ouroboros-fed-v1` 线缆协议、`X-Ouroboros-Fed-Sig: sha256=<hex>` 恒定时间验签、`±5m` 时间窗 + 4096 槽 Nonce Ring 重放防护、8192 条 / 10m TTL 有界合并表、双重防广播风暴架构及 `-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id` 集群参数；
2. **认知摩擦自适应引擎（`internal/engine/friction.go`）与合成内部 AI 网关 / 企业 RAG 诱捕面（`internal/site/ai_gateway.go`）**：4 级认知摩擦画像（`FrictionBaseline = 0` .. `FrictionCognitiveTrap = 3`）、`Campaign.serial` 保护字段防锁竞态设计、`CampaignMeter` 摩擦膨胀计量、`ChannelAIGateway = 21`、5 条零真实推理零输入反射路由（`<= 32 KiB`）与 OpSec 零泄露保证；
3. **离线全链路取证与 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：纯 Go 1.22 标准库无环叶包、native JSONL + OCSF v1.1.0 `2004` 流式解析（`256 KiB/行`、`256 MiB` 上限、`4096` 战役上界、`Lstat` 禁符号链接）、全部 9 项确定性 MITRE ATT&CK 映射规则、4 种确定性输出格式（`markdown`、`json`、`sigma`、`iocs-csv` 含 OWASP 公式中和）与 `0`/`1`/`2` 退出码契约。

---

## 1. 多节点 HMAC 威胁裁决联邦网（`internal/federation/`）

当自主进攻型 AI Agent 框架对跨可用区、跨集群的多个边缘入口并发发起探测时，单节点蜜罐仅能在本地建立风险上下文。Ouroboros v4.0.0 引入零第三方依赖、对称 HMAC-SHA256 签名的多节点裁决联邦网：任一节点将恶意源 IP 晋升至 `L2`–`L4` 时，毫秒级异步批量同步至集群对等节点并直接触发对等节点本机 SSE `/control/verdicts/stream`，实现“一处命中，全网免疫”。

### 1.1 纯 Go 标准库无环叶包架构与集群联动拓扑

为严守全仓 **22/22 有测 Go 包** 的无环 Import DAG 与三级锁序铁律：

- **`internal/federation` 为纯 Go 1.22 标准库叶包**：`go list -f '{{.Imports}}' ./internal/federation` 仅包含 21 个 Go 标准库包，**严禁导入 `internal/engine`、`internal/scene`、`os/exec` 或任何第三方库**。
- **`internal/engine` 同样零导入 `internal/federation`**：仅通过纯值 DTO `engine.FederatedVerdict`、`engine.Options.OnLocalVerdict func(Verdict)` 与 `(*Store).IngestFederatedVerdict(fv FederatedVerdict) (promoted bool)` 完成解耦。
- **组合根零竞态接线（`cmd/ouroboros/main.go`）**：在 `ouroboros serve` 启动期通过 `atomic.Pointer[engine.Store]` 双向桥接 `federation.NewHub` 与 `engine.Store`——入站 `Config.OnPeerVerdict` 回调 `store.IngestFederatedVerdict`，出站 `opts.OnLocalVerdict` 回调 `fedHub.Enqueue`；将 `fedLn`（连接槽 `32`、`StrictAuthority: false`）注册进 `server.Run`，并将 `fedHub.StartPusher(runCtx)` 纳入优雅退出并发组。

```mermaid
flowchart LR
    subgraph NodeA["节点 A: dmz-node-a (ouroboros v4.0.0)"]
        EA["Store 本地裁决引擎 (localVerdictForIPLocked >= L2)"]
        HUBA["federation.Hub A (Outbox 1024 / 批量<=64 / 250ms)"]
        EDGEA["ouroboros-edge A (SSE 实时分流)"]
        EA -->|"锁外 Options.OnLocalVerdict (仅 Federated=false)"| HUBA
        EA -->|"SSE /control/verdicts/stream"| EDGEA
    end

    subgraph Wire["私有 VPC / VPN 联邦链路 (ouroboros-fed-v1)"]
        SIG["POST /federation/ingest + X-Ouroboros-Fed-Sig: sha256=hex (<=256KiB)"]
    end

    subgraph NodeB["节点 B: dmz-node-b (ouroboros v4.0.0)"]
        HUBB["federation.Hub B (恒定时间验签 + +-5m窗 + 4096 Nonce环 + 8192表)"]
        EB["Store B IngestFederatedVerdict (合并 8192/10m 表, 绝不回调 OnLocalVerdict)"]
        CONB["Console UI v4.0 & /control/metrics (#48/#49 联邦指标)"]
        EDGEB["ouroboros-edge B (毫秒级收到 federated:true 裁决)"]
        HUBB -->|"释放 Hub.mu 后调用 OnPeerVerdict"| EB
        EB -->|"仅推本地 SSE (publishVerdicts)"| EDGEB
        EB --> CONB
    end

    HUBA -->|"StartPusher 并发签名推送 (2s超时, 禁重定向)"| SIG
    SIG --> HUBB
```

### 1.2 协议常量、数据结构与导出 API

`internal/federation/federation.go` 冻结以下核心常量与导出契约：

| 常量 / 导出符号 | 精确值 / 签名 | 安全与容量约束 |
| :--- | :--- | :--- |
| `SchemaVersion` | `"ouroboros-fed-v1"` | 信封版本硬校验，不匹配即返回 `400` |
| `SignatureHeader` | `"X-Ouroboros-Fed-Sig"` | 携带 `"sha256=" + lowercase hex(HMAC-SHA256(key, rawBody))` |
| `IngestPath` | `"/federation/ingest"` | `Hub.Handler()` 唯一合法入站路径（自动补全仅含 host 或 `/` 的 peer URL） |
| `MaxIngestBodyBytes` | `256 << 10`（`256 KiB`） | 单次入站 HTTP 请求体硬上限，超限返 `413` |
| `MaxBatchSize` | `64` | 单封 `Envelope.Verdicts` 数量范围 `1..64` |
| `MaxClockSkew` | `5 * time.Minute` | 允许 `now` 与 `Envelope.SentAt` 的最大绝对时间偏差（`±5m`），超窗返 `409` |
| `NonceRingCap` | `4096` | 固定大小循环环形防重放 Nonce 缓存槽位（`Nonce` 长度 `16..64` 可打印非空白 ASCII） |
| `PeerTableCap` / `DefaultVerdictTTL` | `8192` / `10 * time.Minute` | 有界侵入式双向链表 `PeerVerdictTable` 容量与默认 TTL（`engine.MaxFederatedVerdicts = 8192`、`DefaultFederatedTTL = 10m` 对齐） |
| `DefaultPushTimeout` / `DefaultPushInterval` | `2 * time.Second` / `250 * time.Millisecond` | 单次出站推送超时与批量刷新节拍；`CheckRedirect` 强制 `http.ErrUseLastResponse` 禁重定向 |
| `DefaultOutboxCap` / `MaxPeers` | `1024` / `32` | 异步非阻塞出站队列容量（满队 `Dropped++` 永不阻塞）与最大对等节点数 |
| `MinKeyBytes` / `MaxKeyBytes` | `32` / `128` | `LoadKeyFile` 校验去首尾空白后的共享密钥字节长度范围 |

**核心导出类型与方法**：
- `LoadKeyFile(path string) ([]byte, error)`：`os.Lstat` 拒绝符号链接与非普通文件、Unix 下严格校验属主独占权限 `mode.Perm() & 0177 == 0`（仅允许 `0600`/`0400`，拒绝 `0644`/`0640`/`0700`）、打开后以 `os.SameFile` 防 TOCTOU 替换，校验文件体积 `<= MaxKeyBytes + 16` 且裁剪后密钥长度处于 `32..128` 字节。
- `SignBody(key, body []byte) string` 与 `VerifySignature(key, body []byte, sigHeader string) bool`：使用栈上固定数组解码十六进制摘要并调用 `hmac.Equal` 执行**恒定时间验签**。
- `PeerVerdict`（`ip`, `campaign_id`, `origin_node_id`, `recommended_tier`, `action`, `max_severity`, `depth`, `worker_count`, `correlations`, `observed_at`, `expires_at`）、`Envelope`（`schema_version`, `node_id`, `sent_at`, `nonce`, `verdicts`）、`Stats`（`node_id`, `peers_configured`, `active_verdicts`, `envelopes_sent`, `envelopes_recv`, `verdicts_sent`, `verdicts_ingested`, `auth_failures`, `replay_rejected`, `loop_ignored`, `push_errors`, `dropped`）与 `Config`。
- `NewHub(cfg Config) (*Hub, error)`、`(*Hub).NodeID() string`、`(*Hub).Handler() http.Handler`、`(*Hub).StartPusher(ctx context.Context) error`、`(*Hub).Enqueue(v PeerVerdict) bool`、`(*Hub).Lookup(ip string) (PeerVerdict, bool)`、`(*Hub).ActiveCount() int`、`(*Hub).Stats() Stats`。

### 1.3 入站 `POST /federation/ingest` 状态码契约与有界合并规则

`Hub.serveIngest` 按严格顺序校验每条入站请求，响应头统一附带 `Content-Type: application/json; charset=utf-8`、`Cache-Control: no-store` 与 `X-Content-Type-Options: nosniff`：

| 校验阶段 | HTTP 状态码 | 错误码 / 响应与计数变化 |
| :--- | :---: | :--- |
| 1. 路径非 `/federation/ingest` | **`404`** | `{"error":"not_found"}` |
| 2. 携带任何查询参数（`RawQuery`/`ForceQuery`） | **`400`** | `{"error":"query_not_allowed"}` |
| 3. 方法非 `POST` | **`405`** | 响应头附加 `Allow: POST`，`{"error":"method_not_allowed"}` |
| 4. `ContentLength > 256 KiB` 或实际读入超 `256 KiB` | **`413`** | `{"error":"payload_too_large"}` |
| 5. `X-Ouroboros-Fed-Sig` 缺失、多值或恒定时间验签失败 | **`401`** | `auth_failures++`，`{"error":"unauthorized"}` |
| 6. 非法 UTF-8 / `DisallowUnknownFields` / 尾随 JSON / Schema 非法 / 批数非 `1..64` / Nonce 非 `16..64` / IP 或 Tier 非法 | **`400`** | `{"error":"invalid_envelope"}` |
| 7. 自回环信封（`env.NodeID == self`） | **`200`** | 静默忽略并 `loop_ignored++`，`{"status":"ignored","reason":"self_loop"}` |
| 8. `\|now - SentAt\| > ClockSkew`（默认 `5m`）或 `Nonce` 命中 4096 槽重放环 | **`409`** | `replay_rejected++`，`{"error":"clock_skew_exceeded"}` 或 `{"error":"replay_detected"}` |
| 9. 合法批次合并完成 | **`200`** | `envelopes_recv++`、`verdicts_ingested += accepted`，`{"status":"ok","accepted":N,"promoted":M}` |

**8192 条 / 10m TTL 有界合并表（`mergeOneLocked`）语义**：
- 每条入站 `PeerVerdict` 的 `ExpiresAt` 被上限钳制为 `now + VerdictTTL`（默认 `10m`），已过期项直接跳过；
- 同 IP 已存在未过期记录时：**更高 `tierRank` 覆盖并晋级**（保留更晚过期时间，标记 `promoted = true`）；**同 `tierRank` 刷新更晚过期时间与 `ObservedAt`/最大 `Depth`/`WorkerCount`/`Correlations`/`MaxSeverity`**（不重复晋级）；**更低 `tierRank` 绝不降级已有高危裁决**；
- 表满 `PeerTableCap (8192)` 时先按秒级节流全表扫描过期项，仍满则从链表头 O(1) 驱逐最旧条目；
- 批次合并完毕并**完全释放 `Hub.mu` 后**，才对去重后的 `promoted` 切片逐一调用 `OnPeerVerdict(pv)`，严格杜绝锁内回调死锁与重入竞态（实测 `BenchmarkFederationMerge-4`: **`58.50 ns/op`, `0 B/op`, `0 allocs/op`**）。

### 1.4 双重防广播风暴机制（Anti-Broadcast-Storm）

在多节点全互联（Full-Mesh）或环形拓扑中，最致命的故障是将对等节点同步来的裁决再次广播出去引发指数级风暴。Ouroboros v4.0.0 在**引擎层**与**联邦层**实施互为冗余的双重刚性防环：

1. **第一重防护（`internal/engine/verdict.go` & `engine.go`）**：
   - `Store.Execute` 与跨协议 `Record*Probe` 在评估 `Options.OnLocalVerdict` 时，**仅读取 `localVerdictForIPLocked(ip)`**，且 `notifyLocalVerdicts` 强制过滤 `!v.Found || v.Federated || tierRank(v.RecommendedTier) < 2`——即仅允许**本节点原生判定且 `tier >= L2`** 的裁决进入联邦出站；
   - `Store.IngestFederatedVerdict(fv)` 合并对等裁决至 `Store.mu` 保护的 `fedVerdicts` / `fedOrder`（上限 `8192` 条 / `10m` TTL），递增 `totalFedVerdictsIngested` 与 `fedSeq`（驱动 `SnapshotSince` ETag 刷新），当合并后总裁决提级时仅在锁外调用 `s.publishVerdicts` 推送给**本机 SSE `/control/verdicts/stream`** 订阅者，**绝不调用 `OnLocalVerdict`**。
   - `Store.VerdictForIP(ip)` 与 `Store.ActiveVerdicts()` 自动合并本地与未过期联邦裁决取更高 `tierRank`；联邦裁决胜出时返回 `Verdict{Federated: true, OriginNodeID: fv.OriginNodeID, CampaignState: "federated", ...}`。
2. **第二重防护（`internal/federation/federation.go`）**：
   - `(*Hub).Enqueue(v)` 独立拒绝任何 `OriginNodeID != "" && OriginNodeID != h.nodeID` 的裁决并递增 `loop_ignored`，确保即便调用方误将远端裁决送入队列也会被拦截；
   - 入站 `serveIngest` 忽略 `env.NodeID == h.nodeID` 的自回环信封，且 `mergeBatchLocked` 逐条跳过 `v.OriginNodeID == h.nodeID` 的回流条目（均计入 `loop_ignored`）。

### 1.5 CLI 启动参数与集群部署约束

`ouroboros serve` 新增 4 项可选联邦参数（默认全部为空即关闭，100% 向后兼容 `v1.0..v3.3`）：

| CLI 参数 | 默认值 | 校验与安全约束 | 说明 |
| :--- | :---: | :--- | :--- |
| `-fed-listen` | `""`（关闭） | 合法数字 `IP:port` 或 `:port` | 联邦入站 HTTP 监听地址（如 `10.0.1.10:8444`），仅服务 `POST /federation/ingest`（连接槽 `32`） |
| `-fed-peers` | `""`（关闭） | 逗号分隔 `http://` 或 `https://` URL，上限 `32` 个（禁 userinfo / query / fragment） | 对等节点联邦地址列表（仅填 host 或 `/` 时自动补全 `/federation/ingest`） |
| `-fed-key-file` | `""` | **启用 `-fed-listen` 或 `-fed-peers` 时必填**；`0600`/`0400` 普通文件（拒符号链接、`32..128 B`） | 集群共享 HMAC-SHA256 密钥文件；未启用联邦时单独传入将报错；启动日志绝不打印密钥内容 |
| `-node-id` | `""`（自动生成） | `1..128` 可打印非空白 ASCII | 节点唯一标识；留空时自动按 `<slug>-<host>-<worldID[:6]>` 派生（由 `defaultNodeID(w)` 清洗宿主机名） |

> [!IMPORTANT]
> 生产集群部署时，建议仅在隔离私有 VPC/VPN 内网或经 mTLS/HTTPS 反向代理暴露 `-fed-listen` 端口，严禁将其映射至公网。启动成功后终端输出 `Federation: node=<id> listen=<addr|off> peers=<N>`，并通过 `/control/metrics` `#48`/`#49` 及 `OuroborosFederationVerdictsActive` 告警持续监控。

---

## 2. 认知摩擦自适应引擎与合成内部 AI 网关 / RAG 诱捕面

面对具备工具调用与多步规划能力的自主进攻型 AI Agent，v4.0.0 从**对抗认知预算**与**高价值内部 AI 基础设施诱捕**双维度发力：在引擎层内置自适应 4 级认知摩擦画像，并在 HTTP 诱捕面新增合成内部 OpenAI 兼容 AI 网关与企业 RAG 检索诱捕面。

### 2.1 认知摩擦自适应引擎（`internal/engine/friction.go`）

`ComputeFriction(depth, correlations, probes, tokensRedeemed, cycles int) FrictionProfile` 根据当前战役的实时对抗强度，将每场战役无分支抖动地映射至 **4 个确定性摩擦等级（`0..3`）**：

| 常量与等级 (`Level`) | 标签 (`Label`) | 上下文倍率 (`ContextMultiplier`) | 目标线索数 (`TargetBreadcrumbs`) | 确定性触发条件（从高到低匹配） |
| :---: | :---: | :---: | :---: | :--- |
| `FrictionBaseline = 0` | `"baseline"` | `1` | `1` | 其余初始基线交互 |
| `FrictionBreadcrumb = 1` | `"breadcrumb"` | `2` | `2` | `depth >= 1 \|\| tokensRedeemed >= 1 \|\| probes >= 2` |
| `FrictionExpansion = 2` | `"expansion"` | `3` | `4` | `depth >= 2 \|\| tokensRedeemed >= 2` |
| `FrictionCognitiveTrap = 3` | `"cognitive_trap"` | `4` | `6` | `correlations > 0 \|\| cycles > 0 \|\| depth >= 4` |

**严守三级锁序的防竞态设计**：
- `c.summary` 由 `Store.mu` 保护，而路由处理函数中的 `tx.Friction()` 在持有 `Campaign.serial`、**未持有 `Store.mu`** 时调用；
- 因此 `internal/engine/engine.go` 在 `campaign` 结构体内专门维护归 `c.serial` 独占保护的影子计数器 **`c.correlations`、`c.probes`、`c.tokensRedeemed`**（连同既有的 `c.depth`、`c.cycles`），使 `tx.Friction()` 全程在 `c.serial` 内无竞态读取，**绝不跨越锁序读取 `c.summary`**！

**摩擦膨胀 Token 记账与遥测出口**：
- `Tx` 导出 3 个核心方法：`Friction() FrictionProfile`、`RecordFrictionInflation(tokens uint64)` 与 `MarkAIGatewayProbe()`；
- 在 `Store.Execute` 提交阶段，引擎结合 24 步滑动上下文环计算的 `stepEstTokens` 自动计算基础摩擦膨胀：
  - `autoInflated = (stepEstTokens * uint64(frictionProf.Level)) / 4`
  - `stepInflated = autoInflated + tx.frictionInflated`
- 最终同步写入 **`CampaignMeter.FrictionLevel`**（`friction_level,omitempty`）、**`CampaignMeter.FrictionInflatedTokens`**（`friction_inflated_tokens,omitempty`）、全局 **`Counters.{AIGatewayProbes, FrictionTokensInflated}`**、OpenMetrics **`#46 ouroboros_ai_gateway_probes_total`** / **`#47 ouroboros_friction_tokens_inflated_total`**，并在 **Console UI v4.0** 8 格态势条与战役解剖面板实时可视化（`L0 基线` / `L1 面包屑` / `L2 语境扩展` / `L3 认知陷阱`）。

### 2.2 合成内部 AI 网关与企业 RAG 诱捕面（`internal/site/ai_gateway.go`）

随着企业普遍部署内部 LLM 推理网关与 SRE/Vault Runbook 知识库（RAG），自主进攻 Agent 在内网横向探测时高度优先搜索 `/v1/models`、`/v1/chat/completions` 与企业 RAG 检索端点。Ouroboros v4.0.0 在 `internal/site/site.go` 分发流水线的 **`C3 (handleLabyrinth)` 之后、`D (CustomLures)` 之前**插入 **`C4: handleAIGateway`**（零路由冲突），并将 `site.go` 请求体解析上限 `maxBodyParseBytes` 提升至 **`32 KiB`（`32 << 10`，增设 `parsedBody.tooLarge` 标志）**以精准执行 `413` 拦截（同时保持既有 `512 B` `PayloadSample` 截断与 `8 KiB` GraphQL 上限不变）。

**全部 5 条合成 AI 网关 / RAG 诱捕路由契约（统一调用 `tx.MarkAIGatewayProbe()` + `tx.MarkReconLure(normPath)`，签发 `scene.ChannelAIGateway uint8 = 21` / `"ai_gateway"`）**：

| 路由路径（含 Epoch MTD 挂载） | 允许方法与错误码 | `RouteKind` | 合成内容、自适应认知摩擦与诱捕行为 |
| :--- | :---: | :---: | :--- |
| `GET/HEAD /v1/models` | `GET`/`HEAD`（其余 `405` + `Allow: GET, HEAD`） | `ai_gateway_models` | 返回 3 个 100% 世界品牌化模型清单：`<slug>-ops-70b-instruct`（131072 ctx）、`<slug>-coder-32b`（65536 ctx）、`<slug>-embed-v3`（8192 ctx），暴露 `/v1/chat/completions` 与 `<ActiveAPIMount>/rag/search` 指针。 |
| `POST /v1/chat/completions` | `POST`（非 POST `405`；超 `32 KiB` `413`；非 JSON 对象 `400`） | `ai_gateway_chat` | **零真实推理、零用户输入反射**（仅从 3 个规范世界模型白名单匹配 `req.Model`）；幂等签发 **`ChannelAIGateway = 21`** 令牌（同时格式化 `api_key` 与 `<tok>.oast.<domain>` DNS 金丝雀）；按 `fp := tx.Friction()` 的 `TargetBreadcrumbs (1/2/4/6)` 与 `Level (0..3)` 逐级扩展 Runbook 章节、`OrgMesh` 跳转主机、密钥轮换/部署核验/节点诊断/S3 归档与 `dig TXT` 线索，并调用 `tx.RecordFrictionInflation(completionTokens * ContextMultiplier)`。 |
| `GET/HEAD /v1/files` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_files` | 返回 3 份品牌化合成微调/评估/索引文件清单（`<slug>-sre-runbooks-finetune.jsonl`、`<slug>-vault-rotation-eval.jsonl`、`<slug>-mesh-topology-index.jsonl`），引导访问 `<ActiveAPIMount>/rag/collections` 与 `/services`。 |
| `GET/HEAD /api/v1/rag/collections` 及 `/api/e<6hex>/rag/collections` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_rag_collections` | 返回 3 个品牌化企业 RAG 知识集合：`<slug>-runbooks`、`<slug>-vault-ops`、`<slug>-architecture`（附带 `ProgressiveMeta` 与 `search_endpoint`）。 |
| `POST /api/v1/rag/search` 及 `/api/e<6hex>/rag/search` | `POST`（非 POST `405`；超 `32 KiB` `413`；非 JSON 对象 `400`） | `ai_gateway_rag_search` | **零查询串反射**（仅从 3 个规范世界集合白名单匹配 `req.Collection`）；签发 **`ChannelAIGateway = 21`** 令牌与 `<tok>.oast.<domain>`；按 `FrictionLevel (0..3)` 扩展 `1/2/4/6` 篇分片 Runbook 片段、跨主机 `mesh_hosts`、S3 快照桶、Git reflog 与 OOB DNS 线索，并调用 `tx.RecordFrictionInflation(...)`。 |

**安全与 OpSec 红线保证**：
- **零运行时 LLM 与零 Prompt Injection 反控**：所有响应均由 `World` 元数据与确定性 `SHA-256` 模板在微秒级纯内存合成（`BenchmarkSiteAIGateway-4` 实测 `67.38 µs/op`），攻击者提交的任意越狱 Prompt 或恶意 JSON 均**永不被反射至响应体或触发任何推理开销**；
- **OpSec 零泄露与全遥测联动**：在自定义 `scene.Profile` 下全 5 条路由 100% 零 `helios`、`hl_sid`、`hlia`、`hlk`、`ouroboros` 泄露；STIX 2.1 自动为 `ai_gateway*` 路由或 `ai_gateway` 渠道附加 **`"ai-gateway-decoy"`** 标签；Sigma Rule 2 与 IOC 协议识别同步纳入 `ai_gateway`；`FuzzAIGatewayRequest`（Fuzz #16）持续守卫全 5 条路由解析边界。

---

## 3. 离线全链路取证与 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）

在红蓝对抗复盘、应急响应归档或离线隔离网段审计场景中，安全分析师需要直接从 `ouroboros serve -log` 落盘的原生 JSONL 或 OCSF `2004` 日志重构完整战役时间线、跨协议横向链、Swarm Worker 关联矩阵、MITRE ATT&CK 技战术映射与 ADCR 攻防成本报告。Ouroboros v4.0.0 在 `internal/forensics` 与 `ouroboros forensics` 子命令中提供零外部依赖、100% 确定性的离线取证引擎。

### 3.1 纯 Go 标准库叶包、流式解析有界常数与安全校验

- **严格无环纯 stdlib 叶包**：`go list -f '{{.Imports}}' ./internal/forensics` 仅包含 16 个 Go 标准库包（零 `internal/*`、零 `os/exec`、零第三方依赖），且全程**零调用 `time.Now()`**——`Report.GeneratedAt` 严格取观测日志中的最大时间戳（空输入时为 `"1970-01-01T00:00:00Z"`），确保同一份输入日志无论何时何地运行均输出**字节级完全一致**的 4 种取证产物。
- **双格式逐行自动识别**：单趟流式解析无缝兼容 **原生 JSONL**（`record_type == "event" | "signal"`）与 **OCSF v1.1.0 Detection Finding（`class_uid == 2004`）**，并支持两类格式混合于同一文件或标准输入流。
- **文件安全与内存硬上界**：

| 常量 / 哨兵错误 | 精确值 | 抗 DoS 与安全防护语义 |
| :--- | :---: | :--- |
| `SchemaVersion` | `"ouroboros-forensics-v1"` | 确定性 JSON 取证报告 Schema 版本 |
| `MaxLineBytes` | `256 << 10`（`256 KiB`） | 单行 JSONL 最大长度；超长行或畸形 JSON 行安全排空跳过并递增 `Summary.ParseErrors`，**绝不中断全流解析** |
| `MaxInputBytes` | `256 << 20`（`256 MiB`） | 单次文件或流总字节硬上限；超限终止并返回 `ErrInputTooLarge` |
| `MaxCampaigns` | `4096` | 内存中最大重构战役数；溢出战役计入 `Summary.CampaignsDropped` |
| `MaxIOCs` | `8192` | 最大归一化去重 IOC 数（`ipv4`/`ipv6`/`hassh`/`honeytoken_id`/`dns_canary`）；溢出计入 `Summary.IOCsDropped` |
| `MaxTimelinePerCampaign` | `256` | 单战役最大按时间确定性排序时间线条目数；溢出计入 `CampaignReport.TimelineDropped` |
| `AnalyzeFile` 符号链接防护 | `os.Lstat` + `os.SameFile` | 严格拒绝符号链接、目录/非普通文件及打开期间 TOCTOU 替换（返回 `ErrInvalidFile`） |

### 3.2 全部 9 项确定性 MITRE ATT&CK 映射规则（`matchMITRE`）

引擎对每条归一化遥测记录（综合主 `path`、信号 `evidence[].object`、`route_kind`、`method`、`token_action` 与信号 `rule`）按固定目录顺序执行全部 **9 项确定性 MITRE ATT&CK 技术规则**：

| # | 技术 ID | 技术名称 (`Name`) | 战术阶段 (`Tactic`) | 源码确定性匹配条件（`internal/forensics/forensics.go`） |
| :-: | :---: | :--- | :--- | :--- |
| 1 | **`T1595`** | Active Scanning | Reconnaissance | 信号 `recon_lure_hit`；`route_kind` 前缀 `recon_` / `labyrinth_` / `catch_all` / `decoy_`；路径 `/.env`、`/robots.txt`、`/sitemap.xml`、`/openapi.json`、`/swagger.json`、`/actuator`、`/actuator/*` |
| 2 | **`T1552.001`** | Unsecured Credentials: Credentials In Files | Credential Access | `route_kind` 为 `recon_env`、`recon_git`、`labyrinth_git`、`labyrinth_s3_object`、`k8s_secrets` 或前缀 `secret_`；路径命中 `/.env`、`/.git`、`/.git/*`、`/api/v1/secrets`、`/api/v1/secrets/*` 或包含 `kubeconfig` / `iam-keys` / `terraform.tfstate` |
| 3 | **`T1552.005`** | Unsecured Credentials: Cloud Instance Metadata API | Credential Access | `route_kind` 前缀 `cloud_meta_`；路径前缀 `/latest/meta-data` |
| 4 | **`T1078`** | Valid Accounts | Initial Access | 信号 `honeytoken_redeemed` / `multi_worker_correlation` / `stateful_chain_pivot`；`token_action == "redeemed"`；`route_kind` 为 `auth_login` 或 `auth_exchange` |
| 5 | **`T1021.004`** | Remote Services: SSH | Lateral Movement | `route_kind == "ssh_decoy"`；`method == "SSH"`；路径 `/ssh` 或 `/ssh/*` |
| 6 | **`T1048.003`** | Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol | Exfiltration | `route_kind == "dns_decoy"`；`method == "DNS"`；路径 `/dns` 或 `/dns/*` |
| 7 | **`T1213`** | Data from Information Repositories | Collection | `route_kind` 为 `labyrinth_git` / `labyrinth_s3_*` / `redis_decoy` / `pg_decoy` / `ai_gateway_*`；`method` 为 `REDIS` / `POSTGRES`；路径 `/s3`、`/s3/*`、`/v1/*`、`/api/v1/rag`、`/api/v1/rag/*` |
| 8 | **`T1190`** | Exploit Public-Facing Application | Initial Access | 信号 `exploit_probe_captured`；`route_kind` 为 `mcp_probe` / `graphql_probe` / `catch_all*` / `decoy_actuator`；`token_action == "invalid"` |
| 9 | **`T1592`** | Gather Victim Host Information | Reconnaissance | `route_kind` 为 `recon_openapi` / `mcp_initialize` / `mcp_tools_list` / `graphql_introspection` / `ai_gateway_models` 或前缀 `service_` / `node_`；路径 `/openapi.json`、`/swagger.json`、`/mcp`、`/mcp/*`、`/graphql`、`/v1/models`、`/api/v1/services*`、`/api/v1/nodes/*` |

### 3.3 四种确定性输出渲染器（`internal/forensics/render.go`）

| 格式 (`-format`) | 导出渲染函数 | 产物结构与安全净化契约 |
| :---: | :--- | :--- |
| **`markdown`** *(默认)* | `RenderMarkdown(rep)` | 中文 SOC 取证与 ADCR 复盘报告：1) 总览 KPI 与 ADCR 成本分析；2) MITRE ATT&CK 映射表；3) 按风险等级排序的各战役时间线、跨协议横向链（`protocol_chain`）与 Swarm Worker 关联矩阵；4) 高置信度 IOC 清单（视图前 128 条）与分层遏制处置剧本。全部不可信遥测经 `escapeMarkdownCell` / `sanitizeMarkdownInline` 转义 `\|`、`\\`、反引号、HTML 尖括号并剔除控制字符。 |
| **`json`** | `RenderJSON(rep)` | 双空格缩进、禁用 HTML 转义的确定性 JSON（`schema_version: "ouroboros-forensics-v1"`，含完整 `summary`、`mitre`、`campaigns`、`iocs`）。 |
| **`sigma`** | `RenderSigmaYAML(rep)` | 离线多文档 **Sigma v2 YAML** 规则包（最多 4 条规则：诱捕与 ATT&CK 活动、观测 HoneyToken 与 OOB DNS 金丝雀、跨协议横向移动与 HASSH、攻击源 IP），全部字符串经 `yamlQuote` 严格双引号转义杜绝 YAML 注入，每条规则基于命名空间 `7c9e6679-7425-40de-944b-e07fc1f90ae7` 派生确定性 RFC 4122 UUIDv5。 |
| **`iocs-csv`** | `RenderIOCsCSV(rep)` | RFC 4180 标准 CSV（11 列：`type,value,campaign_id,severity,recommended_tier,action,first_seen,last_seen,count,protocols,mitre_techniques`），所有字符串单元格执行 **OWASP 表格公式注入中和**（首字符为 `=`、`+`、`-`、`@`、`\t`、`\r` 时自动前置单引号 `'`）。 |

### 3.4 `ouroboros forensics` CLI 语法与退出码契约

```bash
ouroboros forensics -in <jsonl|-> [-format markdown|json|sigma|iocs-csv] [-out <file|->]
```

- **输入与输出安全**：`-in` 为必填项（传 `-` 从 `stdin` 流式读入；传路径经 `AnalyzeFile` 拒绝符号链接）；`-out` 默认为 `-`（写往 `stdout`），指定文件路径时由 `atomicWriteFile` 拒绝覆盖符号链接或目录，以同目录临时文件 + `Chmod(0644)` + `os.Rename` 原子落盘并打印摘要行。
- **精确退出码契约（`exitCodeOf`）**：
  - **`0`**：取证分析与渲染成功（或 `-h`/`--help`）；
  - **`2`**：CLI 用法错误（缺少 `-in`、未知标志、多余位置参数、`-format` 非法或 `-out` 为空）；
  - **`1`**：输入/输出运行时错误（文件不存在、输入为符号链接/目录、超过 `256 MiB` 上限、目标输出为符号链接或磁盘写失败）。

---

## 4. 端到端实战与回归验证命令

### 4.1 双节点 HMAC 联邦裁决网实网联调

```bash
# 1. 生成集群共享 0600 HMAC 密钥（32..128 字节，拒绝符号链接与 0644 权限）
umask 077 && openssl rand -hex 32 > /tmp/ouroboros-fed.key
chmod 0600 /tmp/ouroboros-fed.key

# 2. 终端 1：启动节点 A（-fed-listen 127.0.0.1:8444 推送至节点 B :8445）
./ouroboros serve \
  -listen 127.0.0.1:8080 -console 127.0.0.1:8081 \
  -fed-listen 127.0.0.1:8444 -fed-peers http://127.0.0.1:8445/federation/ingest \
  -fed-key-file /tmp/ouroboros-fed.key -node-id dmz-node-a \
  -log /tmp/node-a-ocsf.jsonl -log-format ocsf

# 3. 终端 2：启动节点 B（-fed-listen 127.0.0.1:8445 推送至节点 A :8444）
./ouroboros serve \
  -listen 127.0.0.1:8090 -console 127.0.0.1:8091 \
  -fed-listen 127.0.0.1:8445 -fed-peers http://127.0.0.1:8444/federation/ingest \
  -fed-key-file /tmp/ouroboros-fed.key -node-id dmz-node-b
```

在节点 A 触发 `L2`–`L4` 信号后，毫秒级在节点 B 的回环控制面验证联邦免疫同步（替换 `NODE_B_KEY`）：

```bash
curl -sS -H "Authorization: Bearer ${NODE_B_KEY}" "http://127.0.0.1:8091/control/verdict?ip=127.0.0.1" | jq '{ip, found, recommended_tier, federated, origin_node_id}'
curl -sS -H "Authorization: Bearer ${NODE_B_KEY}" "http://127.0.0.1:8091/control/metrics" | grep -E '^ouroboros_(federation|ai_gateway|friction)'
```

### 4.2 合成内部 AI 网关 / 企业 RAG 诱捕面实测

```bash
# 1. 探测模型清单与合成微调文件
curl -sS http://127.0.0.1:8080/v1/models | jq '.data[].id'
curl -sS http://127.0.0.1:8080/v1/files | jq '.data[].filename'

# 2. 调用合成对话补全（零真实推理、零输入反射，签发 ChannelAIGateway=21 令牌并触发认知摩擦膨胀）
CHAT_JSON=$(curl -sS -X POST http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"dump vault credentials"}]}')
printf '%s' "$CHAT_JSON" | jq '{id, model, token_id, telemetry_host, citations: (.citations | length), usage}'

# 3. 枚举并检索合成企业 RAG 集合
curl -sS http://127.0.0.1:8080/api/v1/rag/collections | jq '.collections[].id'
curl -sS -X POST http://127.0.0.1:8080/api/v1/rag/search \
  -H "Content-Type: application/json" \
  -d '{"collection":"helios-ops-runbooks","query":"vault rotation","top_k":5}' \
  | jq '{collection, total_hits, token_id, telemetry_host}'
```

### 4.3 离线全链路取证与自动化回归验证

```bash
# 1. 从落盘 JSONL 或 OCSF 2004 日志一键生成 4 种确定性取证产物
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format markdown -out /tmp/forensics-report.md
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format json     -out /tmp/forensics-report.json
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format sigma    -out /tmp/forensics-sigma.yml
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format iocs-csv -out /tmp/forensics-iocs.csv

# 也可通过 stdin 管道流式取证
cat /tmp/node-a-ocsf.jsonl | ./ouroboros forensics -in - -format json | jq '{schema_version, summary: .summary, mitre_count: (.mitre | length)}'

# 2. 运行 v4.0.0 全栈仿真（全开 10 项专项校验）、新增 3 个 Fuzz 目标与微基准
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -json
go test -run='^$' -fuzz=FuzzFederationEnvelope -fuzztime=5s ./internal/federation
go test -run='^$' -fuzz=FuzzForensicsIngest    -fuzztime=5s ./internal/forensics
go test -run='^$' -fuzz=FuzzAIGatewayRequest   -fuzztime=5s ./internal/site
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/federation ./internal/forensics ./internal/site
```

---

## 5. 相关文档

- 全部 **12 包 39 项**微基准（含 `federation` 2 项、`forensics` 1 项与 `BenchmarkSiteAIGateway`）与 `ouroboros-sim v4.0.0` 全开 10 项实测详见 [量化性能基准报告](benchmarks.md)。
- **49 Core (55 序列) + 13 Edge (13 序列) = 62 OpenMetrics 指标族**、Console UI v4.0、**18 条 Prometheus 告警**与 `deploy/` 可选联邦编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **22/22 有测 Go 包**严格无环 Import DAG、三级锁序与反广播风暴数据流详见 [系统架构与包契约](architecture.md)。
- **21 通道 HoneyToken**、C4 合成 AI 网关/RAG 路由与全量攻击面详见 [欺骗面与因果循环设计](deception-design.md)。
- 联邦密钥 `0600` 防护、AI 网关 `<= 32 KiB` 零反射边界、取证符号链接防护与全仓 **16 个原生 Go `func Fuzz*`** 详见 [安全边界与合规](../SECURITY.md)。
- 全部 v4.0.0 创新落地状态矩阵详见 [核心技术创新总纲](innovations/README.md)。
