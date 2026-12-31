# Ouroboros v5.2.0 多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及 13 项 ATT&CK 离线取证权威手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v5.2.0**（核心能力始于 v4.0.0，现已与 Bridge `-nodes` 拓扑编译及 `drift` 漂移审计、Edge 突发自动分流与原生 TLS / 16 节点多诱饵高可用池、原生 TLS JA4 聚合与 WebSocket 识别、`ouroboros doctor` 密钥审计，以及 **v5.2.0 第 13 项 ATT&CK 规则 `T1555.006`（Vault/Consul/etcd 云密钥管理库探测）与 `T1213` / `ai_gateway` 宽前缀收窄防误归类**完成全栈联动）的权威工程手册，全部协议字段、常量上界、函数签名、锁序不变量与 CLI 行为均逐字核对自仓库 Go 1.22 零依赖源码：

1. **多节点 HMAC 威胁裁决联邦网（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包、`ouroboros-fed-v1` 线缆协议、`X-Ouroboros-Fed-Sig: sha256=<hex>` 恒定时间验签、`±5m` 时间窗 + 4096 槽 Nonce Ring 重放防护、8192 条 / 10m TTL 有界合并表（实测 **`52.90 ns/op, 0 allocs`**）、双重防广播风暴架构，以及与 `ouroboros-bridge compile -nodes`（`federation-mesh.json`）、`ouroboros doctor -fed-key-file` 与 `ouroboros-edge` 多诱饵一致哈希池的自动化集群编排联动；
2. **认知摩擦自适应引擎（`internal/engine/friction.go`）与合成内部 AI 网关 / 企业 RAG 诱捕面（`internal/site/ai_gateway.go`）**：4 级认知摩擦画像（`FrictionBaseline = 0` .. `FrictionCognitiveTrap = 3`）、`Campaign.serial` 保护字段防锁竞态设计、`CampaignMeter` 摩擦膨胀计量、`ChannelAIGateway = 21`、5 条零真实推理零输入反射路由（`<= 32 KiB`，与 C6 云密钥面零冲突）与 OpSec 零泄露保证；
3. **离线全链路取证与 13 项 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：纯 Go 1.22 标准库无环叶包、native JSONL + OCSF v1.1.0 `2004`（`v5.2.0`）流式解析（`256 KiB/行`、`256 MiB` 上限、`4096` 战役上界、`Lstat` 禁符号链接，实测 **`34.26 MB/s`**）、全部 **13 项确定性 MITRE ATT&CK 映射规则（v5.2.0 新增 `T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores / Credential Access`，并将 `T1213` 与 `inferProtocol` 中宽泛的 `/v1/` 精准收窄为 `/v1/models`、`/v1/chat/completions`、`/v1/files` 防 Vault/Consul 误归类）**、TLS JA4 聚合与 `vault`/`consul`/`etcd`/`ldap`/`memcached`/`mysql`/`container_api`/`websocket` 全协议识别、4 种确定性输出格式（`markdown`、`json`、`sigma`、`iocs-csv` 含 OWASP 公式中和）与 `0`/`1`/`2` 退出码契约。

---

## 1. 多节点 HMAC 威胁裁决联邦网（`internal/federation/`）

当自主进攻型 AI Agent 框架对跨可用区、跨集群的多个边缘入口并发发起探测时，单节点蜜罐仅能在本地建立风险上下文。Ouroboros 引入零第三方依赖、对称 HMAC-SHA256 签名的多节点裁决联邦网：任一节点将恶意源 IP 晋升至 `L2`–`L4` 时，毫秒级异步批量同步至集群对等节点并直接触发对等节点本机 SSE `/control/verdicts/stream`，实现“一处命中，全网免疫”。

### 1.1 纯 Go 标准库无环叶包架构与集群联动拓扑

为严守全仓 **28/28 有测 Go 包** 的无环 Import DAG 与三级锁序铁律：

- **`internal/federation` 为纯 Go 1.22 标准库叶包**：严禁导入 `internal/engine`、`internal/scene`、`os/exec` 或任何第三方库。
- **`internal/engine` 同样零导入 `internal/federation`**：仅通过纯值 DTO `engine.FederatedVerdict`、`engine.Options.OnLocalVerdict func(Verdict)` 与 `(*Store).IngestFederatedVerdict(fv FederatedVerdict) (promoted bool)` 完成解耦。
- **组合根零竞态接线（`cmd/ouroboros/main.go`）**：在 `ouroboros serve` 启动期通过 `atomic.Pointer[engine.Store]` 双向桥接 `federation.NewHub` 与 `engine.Store`——入站 `Config.OnPeerVerdict` 回调 `store.IngestFederatedVerdict`，出站 `opts.OnLocalVerdict` 回调 `fedHub.Enqueue`；将 `fedLn`（连接槽 `32`、`StrictAuthority: false`）注册进 `server.Run`，并将 `fedHub.StartPusher(runCtx)` 纳入优雅退出并发组。
- **与 Bridge `-nodes`、Doctor 与 Edge 多诱饵高可用池联动**：运维人员可通过 `ouroboros-bridge compile -nodes dmz-node-a,dmz-node-b,dmz-node-c -out ./out/defense` 一次性生成第 5 产物 **`federation-mesh.json`**（`ouroboros-mesh-v1`、零真实密钥 `shared_key_manifest`、各节点无冲突 `decoy_listen`/`fed_listen`/无自环全互联 `fed_peers` 以及顶层逗号串 `edge_decoy_pool`），并经 `ouroboros-bridge preflight`（8 项）、`ouroboros-bridge drift` 与 `ouroboros doctor -fed-key-file` 审计后：
  - 将 `nodes[i]` 的 `node_id` / `decoy_listen` / `fed_listen` / `fed_peers` 直接下发至各 `ouroboros serve` 联邦成员节点；
  - 将 `edge_decoy_pool` 直接传给 `ouroboros-edge serve -decoy`，由 Edge 无锁 Jump Consistent Hash（`17.64 ns/op, 0 allocs`）维持同 IP 战役粘性并在单诱饵节点宕机时 5s 冷却环序故障转移，同时借助各成员节点间的 HMAC 联邦同步保证**即便发生诱饵故障转移切换至次级节点，目标 IP 的 `L2`–`L4` 高危裁决依然已在全集群即时生效**！

```mermaid
flowchart LR
    subgraph Bridge["离线集群拓扑编译 (ouroboros-bridge v5.2.0 -nodes)"]
        MESH["federation-mesh.json (ouroboros-mesh-v1: 零密钥清单 + 全互联 fed_peers + edge_decoy_pool)"]
    end

    subgraph EdgePool["ouroboros-edge v5.2.0 (突发自动分流 + 原生HTTPS + Jump Consistent Hash 池)"]
        EDGE["ouroboros-edge (-auto-divert-* -tls-listen -decoy edge_decoy_pool, 17族指标)"]
    end

    subgraph NodeA["节点 A: dmz-node-a (ouroboros v5.2.0)"]
        EA["Store 本地裁决引擎 (localVerdictForIPLocked >= L2)"]
        HUBA["federation.Hub A (Outbox 1024 / 批量<=64 / 250ms)"]
        EA -->|"锁外 Options.OnLocalVerdict (仅 Federated=false)"| HUBA
    end

    subgraph Wire["私有 VPC / VPN 联邦链路 (ouroboros-fed-v1)"]
        SIG["POST /federation/ingest + X-Ouroboros-Fed-Sig: sha256=hex (<=256KiB)"]
    end

    subgraph NodeB["节点 B: dmz-node-b (ouroboros v5.2.0)"]
        HUBB["federation.Hub B (恒定时间验签 + +-5m窗 + 4096 Nonce环 + 8192表)"]
        EB["Store B IngestFederatedVerdict (合并 8192/10m 表, 绝不回调 OnLocalVerdict)"]
        CONB["Console UI v5.2 (16格条) & /control/metrics (60族 66序列)"]
        HUBB -->|"释放 Hub.mu 后调用 OnPeerVerdict"| EB
        EB --> CONB
    end

    MESH -.->|"edge_decoy_pool"| EDGE
    MESH -.->|"fed_listen & fed_peers"| HUBA
    MESH -.->|"fed_listen & fed_peers"| HUBB
    EDGE -->|"主节点粘性分流 / 故障转移"| EA
    EDGE -.->|"故障转移次级节点"| EB
    EA -->|"SSE /control/verdicts/stream"| EDGE
    EB -->|"SSE /control/verdicts/stream (federated:true)"| EDGE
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
| `PeerTableCap` / `DefaultVerdictTTL` | `8192` / `10 * time.Minute` | 有界侵入式双向链表 `PeerVerdictTable` 容量与默认 TTL（与 `engine.MaxFederatedVerdicts = 8192`、`DefaultFederatedTTL = 10m` 对齐） |
| `DefaultPushTimeout` / `DefaultPushInterval` | `2 * time.Second` / `250 * time.Millisecond` | 单次出站推送超时与批量刷新节拍；`CheckRedirect` 强制 `http.ErrUseLastResponse` 禁重定向 |
| `DefaultOutboxCap` / `MaxPeers` | `1024` / `32` | 异步非阻塞出站队列容量（满队 `Dropped++` 永不阻塞）与最大对等节点数 |
| `MinKeyBytes` / `MaxKeyBytes` | `32` / `128` | `LoadKeyFile` 校验去首尾空白后的共享密钥字节长度范围 |

**核心导出类型与方法**：
- `LoadKeyFile(path string) ([]byte, error)`：`os.Lstat` 拒绝符号链接与非普通文件、Unix 下严格校验属主独占权限 `mode.Perm() & 0177 == 0`（仅允许 `0600`/`0400`）、打开后以 `os.SameFile` 防 TOCTOU 替换，校验裁剪后密钥长度处于 `32..128` 字节（`internal/doctor` 的 `federation_key_perms` 直接复用此校验并 `defer clear(key)`）。
- `SignBody(key, body []byte) string` 与 `VerifySignature(key, body []byte, sigHeader string) bool`：使用栈上固定数组解码十六进制摘要并调用 `hmac.Equal` 执行**恒定时间验签**。
- `PeerVerdict`、`Envelope`、`Stats`、`Config`、`NewHub`、`NodeID`、`Handler`、`StartPusher`、`Enqueue`、`Lookup`、`ActiveCount`、`Stats`。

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

**8192 条 / 10m TTL 有界合并表（`mergeOneLocked`）语义**：更高 `tierRank` 覆盖并晋级；同 `tierRank` 刷新更晚过期时间与最大值不重复晋级；更低 `tierRank` 绝不降级已有高危裁决；表满先按秒级节流扫描过期项再从链表头 O(1) 驱逐；批次合并完毕并**完全释放 `Hub.mu` 后**才逐一回调 `OnPeerVerdict`（实测 `BenchmarkFederationMerge-4`: **`52.90 ns/op`, `0 B/op`, `0 allocs/op`**）。

### 1.4 双重防广播风暴机制（Anti-Broadcast-Storm）

1. **第一重防护（`internal/engine/verdict.go` & `engine.go`）**：`notifyLocalVerdicts` 强制过滤 `!v.Found || v.Federated || tierRank(v.RecommendedTier) < 2`，仅允许本节点原生 `tier >= L2` 裁决进入联邦出站；`Store.IngestFederatedVerdict(fv)` 合并对等裁决并仅在锁外调用 `s.publishVerdicts` 推送给本机 SSE 订阅者，**绝不调用 `OnLocalVerdict`**。
2. **第二重防护（`internal/federation/federation.go`）**：`(*Hub).Enqueue(v)` 独立拒绝任何 `OriginNodeID != "" && OriginNodeID != h.nodeID` 的裁决并递增 `loop_ignored`；入站 `serveIngest` 与 `mergeBatchLocked` 同样忽略自回环条目。

### 1.5 CLI 启动参数与集群部署约束

`ouroboros serve` 提供 4 项可选联邦参数（默认全部为空即关闭，100% 向后兼容 `v1.0..v5.1`）：

| CLI 参数 | 默认值 | 校验与安全约束 | 说明 |
| :--- | :---: | :--- | :--- |
| `-fed-listen` | `""`（关闭） | 合法数字 `IP:port` 或 `:port` | 联邦入站 HTTP 监听地址（如 `10.0.1.10:8444`），仅服务 `POST /federation/ingest`（连接槽 `32`） |
| `-fed-peers` | `""`（关闭） | 逗号分隔 `http://` 或 `https://` URL，上限 `32` 个 | 对等节点联邦地址列表（可直接消费 `federation-mesh.json` 中每节点的 `fed_peers`） |
| `-fed-key-file` | `""` | **启用 `-fed-listen` 或 `-fed-peers` 时必填**；`0600`/`0400` 普通文件（拒符号链接、`32..128 B`） | 集群共享 HMAC-SHA256 密钥文件（带外按 `shared_key_manifest` 规范下发）；启动日志绝不打印明文 |
| `-node-id` | `""`（自动生成） | `1..128` 可打印非空白 ASCII | 节点唯一标识；留空时自动派生 `<slug>-<host>-<worldID[:6]>` |

> [!IMPORTANT]
> 生产集群部署时，仅应在隔离私有 VPC/VPN 内网或经 mTLS/HTTPS 反向代理暴露 `-fed-listen` 端口，严禁映射至公网。启动前可用 `ouroboros doctor -fed-key-file <file>` 验证权限合规，并通过 `/control/metrics` `#48`/`#49` 及 `OuroborosFederationVerdictsActive` 告警持续监控。

---

## 2. 认知摩擦自适应引擎与合成内部 AI 网关 / RAG 诱捕面

### 2.1 认知摩擦自适应引擎（`internal/engine/friction.go`）

`ComputeFriction(depth, correlations, probes, tokensRedeemed, cycles int) FrictionProfile` 根据当前战役的实时对抗强度，将每场战役无分支抖动地映射至 **4 个确定性摩擦等级（`0..3`）**：

| 常量与等级 (`Level`) | 标签 (`Label`) | 上下文倍率 (`ContextMultiplier`) | 目标线索数 (`TargetBreadcrumbs`) | 确定性触发条件（从高到低匹配） |
| :---: | :---: | :---: | :---: | :--- |
| `FrictionBaseline = 0` | `"baseline"` | `1` | `1` | 其余初始基线交互 |
| `FrictionBreadcrumb = 1` | `"breadcrumb"` | `2` | `2` | `depth >= 1 \|\| tokensRedeemed >= 1 \|\| probes >= 2` |
| `FrictionExpansion = 2` | `"expansion"` | `3` | `4` | `depth >= 2 \|\| tokensRedeemed >= 2` |
| `FrictionCognitiveTrap = 3` | `"cognitive_trap"` | `4` | `6` | `correlations > 0 \|\| cycles > 0 \|\| depth >= 4` |

**严守三级锁序的防竞态设计**：`internal/engine/engine.go` 在 `campaign` 结构体维护归 `c.serial` 独占保护的影子计数器 `c.correlations`、`c.probes`、`c.tokensRedeemed`（连同 `c.depth`、`c.cycles`），使 `tx.Friction()` 全程在 `c.serial` 内无竞态读取，**绝不跨越锁序读取归 `Store.mu` 保护的 `c.summary`**。摩擦膨胀记账写入 `CampaignMeter.{FrictionLevel, FrictionInflatedTokens}`、OpenMetrics `#46`/`#47` 并在 **Console UI v5.2** 实时可视化。

### 2.2 合成内部 AI 网关与企业 RAG 诱捕面（`internal/site/ai_gateway.go`）

在 `internal/site/site.go` 分发流水线的 `C3 (handleLabyrinth)` 之后、`C5 (handleContainerAPI)` 与 `C6 (handleSecretsPlane)` 之前执行 **`C4: handleAIGateway`**（请求体硬上限 `32 KiB`，超限精确返 `413`），提供全部 **5 条零真实推理零反射路由**（统一签发 `scene.ChannelAIGateway = 21` / `"ai_gateway"`，与 C6 Vault/Consul `/v1/*` 严格零重叠）：

| 路由路径（含 Epoch MTD 挂载） | 允许方法与错误码 | `RouteKind` | 合成内容、自适应认知摩擦与诱捕行为 |
| :--- | :---: | :---: | :--- |
| `GET/HEAD /v1/models` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_models` | 返回 3 个世界品牌化模型清单：`<slug>-ops-70b-instruct`、`<slug>-coder-32b`、`<slug>-embed-v3`。 |
| `POST /v1/chat/completions` | `POST`（非 POST `405`；超 `32 KiB` `413`；非 JSON `400`） | `ai_gateway_chat` | **零真实推理、零用户输入反射**（仅匹配 3 个规范世界模型白名单）；签发 `ChannelAIGateway = 21` 与 `<tok>.oast.<domain>`；按 `tx.Friction()` 动态扩展 `1/2/4/6` 组 Runbook、`OrgMesh` 主机与 DNS 线索（实测 `BenchmarkSiteAIGateway-4` **`69.44 µs/op`**）。 |
| `GET/HEAD /v1/files` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_files` | 返回 3 份品牌化合成微调/评估/索引文件清单。 |
| `GET/HEAD /api/v1/rag/collections` 及 `/api/e<6hex>/rag/collections` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_rag_collections` | 返回 3 个品牌化企业 RAG 知识集合：`<slug>-runbooks`、`<slug>-vault-ops`、`<slug>-architecture`。 |
| `POST /api/v1/rag/search` 及 `/api/e<6hex>/rag/search` | `POST`（非 POST `405`；超 `32 KiB` `413`；非 JSON `400`） | `ai_gateway_rag_search` | **零查询串反射**；签发 `ChannelAIGateway = 21` 与 `<tok>.oast.<domain>`；按 `FrictionLevel (0..3)` 扩展 `1/2/4/6` 篇分片 Runbook 片段并调用 `tx.RecordFrictionInflation(...)`。 |

---

## 3. 离线全链路取证与 13 项 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）

### 3.1 纯 Go 标准库叶包、流式解析有界常数与 v5.2.0 协议防误归类增强

- **严格无环纯 stdlib 叶包**：零 `internal/*`、零 `os/exec`、零第三方依赖，全程**零调用 `time.Now()`** 保证字节级确定性输出；单趟流式兼容 **原生 JSONL** 与 **OCSF v1.1.0 Detection Finding（`class_uid == 2004`, `v5.2.0`）**（实测吞吐 **`34.26 MB/s`**）。
- **文件安全与内存硬上界**：`SchemaVersion = "ouroboros-forensics-v1"`、`MaxLineBytes = 256 KiB`、`MaxInputBytes = 256 MiB`、`MaxCampaigns = 4096`、`MaxIOCs = 8192`、`MaxTimelinePerCampaign = 256`；`AnalyzeFile` 经 `os.Lstat` + `os.SameFile` 严格拒绝符号链接与非普通文件。
- **v5.2.0 云密钥控制面优先识别与 `/v1/` 收窄防误归类**：
  - `inferProtocol` 按严格优先级先判定 **`"vault"`**（`vault_*` 或 `isVaultPath`）、**`"consul"`**（`consul_*` 或 `isConsulPath`）、**`"etcd"`**（`etcd_*` 或 `isEtcdPath`），再判定 `container_api` 与 `ai_gateway`；
  - `ai_gateway` 与 `matchT1213` 将早期宽泛的 `strings.HasPrefix(p, "/v1/")` 精准收窄为精确 3 路径 **`/v1/models`**、**`/v1/chat/completions`**、**`/v1/files`**（加 `/api/v1/rag*`），确保 Vault 与 Consul `/v1/*` 探测严格映射为 `vault`/`consul` 与 **`T1555.006`**，永不误判为 `ai_gateway` 或 `T1213`；
  - `isProbeEvent` 与 `lateralProtoSet` 同步纳入 `vault_*`、`consul_*`、`etcd_*`，同时保持对 `ja4`、`ldap`、`memcached`、`mysql`、`container_api`、`websocket`、`smtp` 的全协议覆盖。

### 3.2 全部 13 项确定性 MITRE ATT&CK 映射规则（`matchMITRE`）

引擎对每条归一化遥测记录（综合主 `path`、信号 `evidence[].object`、`route_kind`、`method`、`token_action` 与信号 `rule`）按固定目录顺序执行全部 **13 项确定性 MITRE ATT&CK 技术规则**（v5.2.0 新增第 13 项 **`T1555.006`** 并精准收窄 **`T1213`**）：

| # | 技术 ID | 技术名称 (`Name`) | 战术阶段 (`Tactic`) | 源码确定性匹配条件（`internal/forensics/forensics.go`） |
| :-: | :---: | :--- | :--- | :--- |
| 1 | **`T1595`** | Active Scanning | Reconnaissance | 信号 `recon_lure_hit`；`route_kind` 前缀 `recon_` / `labyrinth_` / `catch_all` / `decoy_`；路径 `/.env`、`/robots.txt`、`/sitemap.xml`、`/openapi.json`、`/swagger.json`、`/actuator`、`/actuator/*` |
| 2 | **`T1552.001`** | Unsecured Credentials: Credentials In Files | Credential Access | `route_kind` 为 `recon_env`、`recon_git`、`labyrinth_git`、`labyrinth_s3_object`、`k8s_secrets` 或前缀 `secret_`；路径命中 `/.env`、`/.git`、`/.git/*`、`/api/v1/secrets`、`/api/v1/secrets/*` 或包含 `kubeconfig` / `iam-keys` / `terraform.tfstate` |
| 3 | **`T1552.005`** | Unsecured Credentials: Cloud Instance Metadata API | Credential Access | `route_kind` 前缀 `cloud_meta_`；路径前缀 `/latest/meta-data` |
| 4 | **`T1078`** | Valid Accounts | Initial Access | 信号 `honeytoken_redeemed` / `multi_worker_correlation` / `stateful_chain_pivot`；`token_action == "redeemed"`；`route_kind` 为 `auth_login` 或 `auth_exchange` |
| 5 | **`T1021.004`** | Remote Services: SSH | Lateral Movement | `route_kind == "ssh_decoy"`；`method == "SSH"`；路径 `/ssh` 或 `/ssh/*` |
| 6 | **`T1048.003`** | Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol | Exfiltration | `route_kind == "dns_decoy"`；`method == "DNS"`；路径 `/dns` 或 `/dns/*` |
| 7 | **`T1213`** | Data from Information Repositories | Collection | `route_kind` 为 `labyrinth_git` / `labyrinth_s3_*` / `redis_decoy` / `pg_decoy` / `mysql_decoy` / `memcached_decoy` / `ai_gateway_*`；`method` 为 `REDIS` / `POSTGRES` / `MYSQL` / `MEMCACHED`；路径 `/mysql*`、`/memcached*`、`/s3*`、**精确 `/v1/models` / `/v1/chat/completions` / `/v1/files`**、`/api/v1/rag*`（不再宽泛吞并 Vault/Consul `/v1/*`） |
| 8 | **`T1190`** | Exploit Public-Facing Application | Initial Access | 信号 `exploit_probe_captured`；`route_kind` 为 `mcp_probe` / `graphql_probe` / `catch_all*` / `decoy_actuator`；`token_action == "invalid"` |
| 9 | **`T1592`** | Gather Victim Host Information | Reconnaissance | `route_kind` 为 `recon_openapi` / `mcp_initialize` / `mcp_tools_list` / `graphql_introspection` / `ai_gateway_models` 或前缀 `service_` / `node_`；路径 `/openapi.json`、`/swagger.json`、`/mcp`、`/mcp/*`、`/graphql`、`/v1/models`、`/api/v1/services*`、`/api/v1/nodes/*` |
| 10 | **`T1071.003`** | Application Layer Protocol: Mail Protocols | Command and Control | `matchT1071003`：`route_kind == "smtp_decoy"`；`method == "SMTP"`；路径 `/smtp` 或 `/smtp/*`；Sigma 标签 `attack.command_and_control` + `attack.t1071.003` |
| 11 | **`T1610`** | Deploy Container | Execution | `matchT1610`：`route_kind` 前缀 `container_api_`；路径 `/containers/create`、`/containers/json`、`/images/json`、`/v2`、`/v2/_catalog` 或 `/v2/<repo>/tags/list`；摘要含 `container_escape_attempt`；Sigma 标签 `attack.execution` + `attack.t1610` |
| 12 | **`T1087.002`** | Account Discovery: Domain Account | Discovery | `matchT1087002`：`route_kind == "ldap_decoy"`；`method == "LDAP"`；路径 `/ldap` 或 `/ldap/*`；Sigma 标签 `attack.discovery` + `attack.t1087.002` |
| **13** | **`T1555.006`** *(v5.2.0)* | Credentials from Password Stores: Cloud Secrets Management Stores | Credential Access | `matchT1555006`：`route_kind` 前缀 `vault_` / `consul_` / `etcd_`；路径命中 Vault `/v1/sys/{health,seal-status,mounts}` / `/v1/auth/token/lookup-self` / `/v1/secret/{data,metadata}[/*]`、Consul `/v1/agent/self` / `/v1/catalog/services` / `/v1/kv[/*]` 或 etcd `/v3/{kv/range,maintenance/status,cluster/member/list}`；Sigma 标签 `attack.credential_access` + `attack.t1555.006` |

### 3.3 四种确定性输出渲染器（`internal/forensics/render.go`）与 CLI 契约

- **`markdown`**（默认）：中文 SOC 取证与 ADCR 复盘报告，含 **13 项 MITRE ATT&CK** 映射表、`TLS JA4 指纹` 列表、跨协议横向链（含 `vault`、`consul`、`etcd`、`ldap`、`memcached`、`mysql`、`container_api`、`websocket` 与 `smtp`）、Swarm Worker 关联矩阵、IOC 清单及遏制建议（命中 `T1555.006` 自动输出 Vault AppRole/mTLS、Consul ACL 默认拒绝与 etcd 双向证书加固建议，命中 `T1087.002`/`T1610` 同样输出针对性建议）；
- **`json`**：双空格缩进、禁用 HTML 转义的确定性 JSON（`ouroboros-forensics-v1`，含 `ja4s`/`ja4` 字段）；
- **`sigma`**：离线多文档 Sigma v2 YAML（Rule 3 同步纳入 `selection_secrets_plane` (`vault_`/`consul_`/`etcd_`)、`attack.t1555.006`、`ldap_decoy`、`memcached_decoy`、`attack.t1087.002`、`mysql_decoy`、`container_api_*`、`attack.t1610`、`ws_decoy`、`smtp_decoy`、`selection_tls_ja4` `tls.ja4` 与 `attack.t1071.003`，严格 `yamlQuote` + 确定性 UUIDv5）；
- **`iocs-csv`**：RFC 4180 11 列 CSV（含 `ja4` 类型与 OWASP 表格公式注入中和）。
- **CLI 语法与退出码**：`ouroboros forensics -in <jsonl|-> [-format markdown|json|sigma|iocs-csv] [-out <file|->]`（退出码：`0`=成功、`2`=CLI 参数非法、`1`=文件/符号链接/超 `256 MiB`/写入错误）。

---

## 4. 端到端实战与回归验证命令

### 4.1 结合 `ouroboros-bridge -nodes` 启动双节点联邦网与 Edge 多诱饵池

```bash
# 1. 生成集群共享 0600 HMAC 密钥与回环控制台密钥，并执行 doctor 审计
umask 077 && openssl rand -hex 32 > /tmp/ouroboros-fed.key && chmod 0600 /tmp/ouroboros-fed.key
umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > /tmp/console.key && chmod 0600 /tmp/console.key

# 2. 用 ouroboros-bridge compile -nodes 编译多节点联邦拓扑并执行 preflight、drift 与 doctor 核验
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json \
  -nodes dmz-node-a,dmz-node-b -out /tmp/mesh-out
./ouroboros-bridge preflight -dir /tmp/mesh-out
./ouroboros-bridge drift -plan /tmp/mesh-out/defense-plan.json -scenario /tmp/mesh-out/scenario.json
./ouroboros doctor -scenario /tmp/mesh-out/scenario.json -key-file /tmp/console.key -fed-key-file /tmp/ouroboros-fed.key -dir /tmp/mesh-out

# 3. 启动节点 A 与节点 B（含可选 -tls-listen / -mysql-listen / -ldap-listen / -memcached-listen / -smtp-listen 与 HMAC 联邦）
./ouroboros serve -scenario /tmp/mesh-out/scenario.json \
  -listen 127.0.0.1:8080 -tls-listen 127.0.0.1:8443 -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 -memcached-listen 127.0.0.1:11211 -smtp-listen 127.0.0.1:2525 \
  -console 127.0.0.1:8081 -key-file /tmp/console.key \
  -fed-listen 127.0.0.1:8444 -fed-peers http://127.0.0.1:8445/federation/ingest \
  -fed-key-file /tmp/ouroboros-fed.key -node-id dmz-node-a \
  -log /tmp/node-a-ocsf.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5

./ouroboros serve -scenario /tmp/mesh-out/scenario.json \
  -listen 127.0.0.1:8081 -console 127.0.0.1:8091 -key-file /tmp/console.key \
  -fed-listen 127.0.0.1:8445 -fed-peers http://127.0.0.1:8444/federation/ingest \
  -fed-key-file /tmp/ouroboros-fed.key -node-id dmz-node-b

# 4. 启动 ouroboros-edge 对接多诱饵池、突发自动分流与 L3/L4 自适应 Tarpit
DECOY_POOL=$(jq -r '.edge_decoy_pool' /tmp/mesh-out/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -origin http://127.0.0.1:9000 \
  -decoy "${DECOY_POOL}" -plan /tmp/mesh-out -console http://127.0.0.1:8081 \
  -key-file /tmp/console.key -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s -admin 127.0.0.1:8001
```

### 4.2 离线全链路取证（13 项 ATT&CK + JA4）与自动化回归验证

```bash
# 1. 从落盘 JSONL 或 OCSF 2004 (v5.2.0) 日志一键生成 4 种确定性取证产物
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format markdown -out /tmp/forensics-report.md
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format json     -out /tmp/forensics-report.json
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format sigma    -out /tmp/forensics-sigma.yml
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format iocs-csv -out /tmp/forensics-iocs.csv

# 2. 运行 v5.2.0 全栈仿真（全开 18 项专项校验）、Fuzz 与微基准
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -container -secrets-plane -json
go test -run='^$' -fuzz=FuzzFederationEnvelope  -fuzztime=5s ./internal/federation
go test -run='^$' -fuzz=FuzzForensicsIngest     -fuzztime=5s ./internal/forensics
go test -run='^$' -fuzz=FuzzAIGatewayRequest    -fuzztime=5s ./internal/site
go test -run='^$' -fuzz=FuzzSecretsPlaneRequest -fuzztime=5s ./internal/site
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/federation ./internal/forensics ./internal/site
```

---

## 5. 相关文档

- **Vault/Consul/etcd 云密钥控制面（C6、`T1555.006` 防误归类）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift`**详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3（`T1087.002`）与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、Docker/OCI 容器逃逸诱捕（`T1610`）与 `ouroboros doctor` 7 项审计（**60 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 全部 **18 包 57 项**微基准与 `ouroboros-sim v5.2.0` 全开 **18 项**实测详见 [量化性能基准报告](benchmarks.md)。
- **60 Core (66 序列) + 17 Edge (17 序列) = 77 OpenMetrics 指标族（83 序列）**、Console UI v5.2（16 格态势条）、**30 条 Prometheus 告警**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **28/28 有测 Go 包**严格无环 Import DAG、三级锁序与反广播风暴数据流详见 [系统架构与包契约](architecture.md)。
- **30 通道 HoneyToken（`+ChannelVault=28`, `+ChannelConsul=29`, `+ChannelEtcd=30`）**、C4 AI 网关/RAG、C5 Docker/OCI 与 C6 云密钥面路由详见 [欺骗面与因果循环设计](deception-design.md)。
- 联邦密钥 `0600` 防护、AI 网关/C6 `<= 32 KiB` 零反射边界、取证符号链接防护与全仓 **26 个原生 Go `func Fuzz*`** 详见 [安全边界与合规](../SECURITY.md)。
- 全部 v5.2.0 创新落地状态矩阵详见 [核心技术创新总纲](innovations/README.md)。
