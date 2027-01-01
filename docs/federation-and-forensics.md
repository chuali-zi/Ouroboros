# Ouroboros v7.3.0 多节点 HMAC 联邦裁决网、签名包托管、认知摩擦与 14 项 ATT&CK / SARIF 2.1.0 离线取证权威手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v7.3.0**（核心能力始于 v4.0.0，在 v6.0.0 扩展为集威胁裁决联邦、强制前置 HMAC 鉴权签名策略包托管 `GET /federation/bundle` 与无锁 per-peer 健康追踪 `ClusterSummary()` 于一体的集群枢纽，在 v6.1.0–v6.4.0 依次纳入 14 项 MITRE ATT&CK、7 格式离线金丝雀、gRPC/h2c、离线/在线杀伤链血缘时间线 `ouroboros-timeline-v1`、MQTT 3.1.1 IoT/OT 诱饵与 C8 AI Agent 认知陷阱，在 v7.0.0 升级离线取证引擎至 11 种导出格式含 4 种离线 SIEM 转换与 `bundle` 签名事件取证归档包及独立验签子命令 `ouroboros verify-evidence`，在 v7.1.0 纳入 `socks5` 协议、`/socks5/imds -> T1552.005`、`lateral_movement`（idx 5）地板与 Sigma `attack.t1090`，在 v7.2.0 纳入 `mongodb` / `MongoDB Wire` 与自主 AI 智能体画像器，并在 **v7.3.0 进一步扩展至 12 种离线取证格式——新增第 12 种 `sarif`（`internal/forensics/sarif.go`：`BuildSARIF` / `RenderSARIF` / `ValidateSARIF`、`ouroboros-sarif-v1` / OASIS SARIF 2.1.0 / 8 条规范规则 `OURO-001`..`OURO-008` / 14 项冻结 MITRE ATT&CK v15.1 taxonomy / `MaxSARIFResults = 1024` / 与在线 `GET|HEAD /control/export/sarif.json` 第 22 控制面端点 `OURO-003` 同构自主度判定，且 `ouroboros-evidence-v1` 6/7 载荷冻结不变），并同步扩展至 28 规范协议（新增 `kafka` / `"Kafka Broker"`）、将 `kafka_decoy`/`KAFKA`/`/kafka*` 与 `kafka-client/` UA 兜底精准并入 `T1213`（凭据回兑叠加 `T1078`，严格零 `T1530` 污染）、Timeline 归入 `collection` 阶段、离线/在线 Sigma Rule 3 纳入 `kafka_decoy` 及 Markdown 报告新增 Kafka Broker SASL/ACL 专项加固建议**）的权威工程手册，全部协议字段、常量上界、函数签名、锁序不变量与 CLI 行为均逐字核对自仓库 Go 1.22 零依赖源码（完整 Kafka Broker 诱饵与 OASIS SARIF 2.1.0 导出规范见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)，MongoDB 诱饵与自主 AI 画像规范见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)，SOCKS5 诱饵与零重构虚拟补丁规范见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)，SIEM/SOAR 实时推送与事件取证包端到端规范另见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)）：

1. **多节点 HMAC 威胁裁决联邦网与签名策略包托管（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包、`ouroboros-fed-v1` 线缆协议、`X-Ouroboros-Fed-Sig: sha256=<hex>` 恒定时间验签、`±5m` 时间窗 + 4096 槽 Nonce Ring 重放防护、8192 条 / 10m TTL 有界合并表（严守零堆分配热路径，实测 `51.15 ns/op, 0 B/op`）、双重防广播风暴架构、强制前置 HMAC 鉴权的 `GET /federation/bundle`（无锁 `atomic.Pointer[publishedBundle]` CAS 防回滚托管、`SetBundleAuthKey` 独立密钥隔离、强 ETag `304` 与 `SIGHUP` 热重载）及无锁原子 per-peer 健康追踪 `ClusterSummary()`；
2. **认知摩擦自适应引擎（`internal/engine/friction.go`）与合成内部 AI 网关 / 企业 RAG 诱捕面（`internal/site/ai_gateway.go`）**：4 级认知摩擦画像（`FrictionBaseline = 0` .. `FrictionCognitiveTrap = 3`）、`Campaign.serial` 保护字段防锁竞态设计、`CampaignMeter` 摩擦膨胀计量、`ChannelAIGateway = 21`、5 条零真实推理零输入反射路由（`<= 32 KiB`，与 C6/C7/C8 零冲突）与 OpSec 零泄露保证；
3. **离线全链路取证、14 项冻结 MITRE ATT&CK v15.1 映射、OASIS SARIF 2.1.0 导出、杀伤链时间线、离线 SIEM 转换与密码学签名取证包引擎（`internal/forensics/` + `ouroboros forensics` + `ouroboros verify-evidence`）**：纯 Go 1.22 标准库无环叶包（`TestForensicsLayer0PureStdlibAST` 静态证明）、native JSONL + OCSF v1.1.0 `2004`（`v7.3.0`）流式解析（`256 KiB/行`、`256 MiB` 上限、`4096` 战役上界、`Lstat` 禁符号链接，实测 `BenchmarkForensicsAnalyze` **`1.54 ms/op` / `30.73 MB/s`**）、全部 **14 项冻结确定性 MITRE ATT&CK v15.1 映射规则（含 Kafka & MongoDB `T1213` + `T1078` 零 `T1530` 与 `/socks5/imds -> T1552.005`）**、TLS JA4 聚合与 **28 个规范协议**识别（含 `kafka` / `"Kafka Broker"`、`mongodb` / `"MongoDB Wire"` 与 `socks5` 防 UA 伪造劫持、Timeline `kafka`/`mongodb -> collection` 阶段与 `socks5 -> lateral_movement` idx 5 地板保护）、**12 种确定性导出格式**（`markdown|json|sigma|iocs-csv|timeline|timeline-json|sarif|cef|syslog|splunk-hec|ecs|bundle`，Sigma Rule 3 纳入 `kafka_decoy`、`mongo_decoy`、`socks_decoy` 与 `attack.t1090`）、`-campaign` / `-siem-index` / `-evidence-key-file` 选项、**`BuildSARIF` / `RenderSARIF` / `ValidateSARIF`**（Fuzz #46 `FuzzForensicsSARIFRenderAndValidate`、Bench #77 `BenchmarkForensicsRenderSARIF` **`2.62 ms/op` / `87.92 MB/s`**）、`ParseRecords` / `BuildOfflineEvidenceBundle` / `VerifyEvidenceBundle`（`ouroboros-evidence-v1` 6/7 载荷冻结不变）与独立防炸弹验签子命令 **`ouroboros verify-evidence`**（Fuzz #40 `FuzzEvidenceBundleVerify`、Bench #71 `BenchmarkEvidenceBundleExportAndVerify` **`3.42 ms/op` / `3.68 MB/s`**）及 `0`/`1`/`2` 退出码契约。

---

## 1. 多节点 HMAC 威胁裁决联邦网与签名策略包托管（`internal/federation/`）

当自主进攻型 AI Agent 框架对跨可用区、跨集群的多个边缘入口并发发起探测时，单节点蜜罐仅能在本地建立风险上下文。Ouroboros 引入零第三方依赖、对称 HMAC-SHA256 签名的多节点裁决联邦网与签名策略包分发枢纽：任一节点将恶意源 IP 晋升至 `L2`–`L4` 时，毫秒级异步批量同步至集群对等节点并直接触发对等节点本机 SSE `/control/verdicts/stream`，同时向分布式 `ouroboros-edge` 节点以强制前置鉴权的方式托管最新签名策略包。

### 1.1 纯 Go 标准库无环叶包架构与集群联动拓扑

为严守全仓 **38/38 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**的无环 Import DAG 与三级锁序铁律：

- **`internal/federation` 为纯 Go 1.22 标准库叶包**：严禁导入 `internal/engine`、`internal/scene`、`internal/bundle`、`internal/siem`、`os/exec` 或任何第三方库。
- **`internal/engine` 与 `internal/console` 均零导入 `internal/federation` 与 `internal/siem`**：引擎通过 `engine.FederatedVerdict`、`OnLocalVerdict` / `IngestFederatedVerdict` 与 `Options.OnEvent` 解耦；Console 通过 `SetClusterProvider` 与 `SetSIEMStatsProvider` 注入值 DTO 解耦。
- **组合根零竞态接线（`cmd/ouroboros/main.go`）**：在 `ouroboros serve` 启动期双向桥接 `federation.NewHub`、`engine.Store`、`siem.Dispatcher`、`bundlePublisher`（`-bundle-file` + `SIGHUP` 热重载）与 `front.SetClusterProvider(...)` / `front.SetSIEMStatsProvider(...)`，使 `GET /control/cluster`（含 `siem` 实时状态字段）与 **Console UI `OUROBOROS v7.3`** 实时呈现集群 peer 健康度、托管签名包元数据与 SIEM 投递水位。
- **与 Bridge `-nodes` / `sign-bundle` / `mitigate`、Doctor 与 Edge 多诱饵池联动**：通过 `ouroboros-bridge compile -nodes` 生成 `federation-mesh.json` 并用 `sign-bundle` 签发 `signed-bundle.json`（并可经 `ouroboros-bridge mitigate` 或在线 `GET|HEAD /control/mitigations` 实时导出 Nginx/Envoy/K8s NetworkPolicy/ModSecurity 虚拟补丁）；Edge 节点通过 `-policy-url http://<hub>:8444/federation/bundle` 自动拉取防回滚热更新，同时经 Jump Consistent Hash（`19.09 ns/op, 0 B/op`）与联邦裁决同步保证故障转移期间高危裁决全集群即时生效。

```mermaid
flowchart LR
    subgraph Bridge["离线集群拓扑编译与签名签发 (ouroboros-bridge v7.3.0)"]
        MESH["federation-mesh.json + signed-bundle.json (ouroboros-bundle-v1) + mitigate 虚拟补丁"]
    end

    subgraph EdgePool["ouroboros-edge v7.3.0 (ApiKey提取 + 远程签名拉取 + 突发分流 + Jump Consistent Hash 池)"]
        EDGE["ouroboros-edge (-policy-url -auto-divert-* -decoy edge_decoy_pool, 20族指标)"]
    end

    subgraph NodeA["节点 A: dmz-node-a (ouroboros v7.3.0)"]
        EA["Store 本地裁决引擎 (localVerdictForIPLocked ≥ L2)"]
        HUBA["federation.Hub A (Outbox 1024 + 无锁 atomic.Pointer /bundle + 无锁 peerStates)"]
        EA -->|"锁外 Options.OnLocalVerdict (仅 Federated=false)"| HUBA
    end

    subgraph Wire["私有 VPC / VPN 联邦链路 (ouroboros-fed-v1)"]
        SIG["POST /federation/ingest + GET /federation/bundle (前置HMAC鉴权)"]
    end

    subgraph NodeB["节点 B: dmz-node-b (ouroboros v7.3.0)"]
        HUBB["federation.Hub B (恒定时间验签 + +-5m窗 + 4096 Nonce环 + 8192表)"]
        EB["Store B IngestFederatedVerdict (合并 8192/10m 表, 绝不回调 OnLocalVerdict)"]
        CONB["Console UI v7.3 (22端点 + #exportSARIF + 自主AI画像 + 虚拟补丁导出 + 一键取证包 + SIEM状态 + Timeline + TAXII + 24协议卡 + /control/cluster + 74族)"]
        HUBB -->|"释放 Hub.mu 后调用 OnPeerVerdict"| EB
        HUBB -->|"ClusterSummary + BundleStatus"| CONB
        EB --> CONB
    end

    MESH -.->|"edge_decoy_pool"| EDGE
    MESH -.->|"signed-bundle.json + fed_peers"| HUBA
    MESH -.->|"fed_listen & fed_peers"| HUBB
    HUBA -->|"GET /federation/bundle (强ETag 304)"| EDGE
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
| `SignatureHeader` | `"X-Ouroboros-Fed-Sig"` | 携带 `"sha256=" + lowercase hex(HMAC-SHA256(key, payload))` |
| `TimestampHeader` | `"X-Ouroboros-Fed-Timestamp"` | `GET /federation/bundle` 规范非负 Unix 秒级时间戳（`±clockSkew`） |
| `IngestPath` / `BundlePath` | `"/federation/ingest"` / `"/federation/bundle"` | `Hub.Handler()` 服务入站裁决同步与强制前置鉴权签名策略包分发 |
| `BundleRevisionHeader` / `BundleIDHeader` | `"X-Ouroboros-Bundle-Revision"` / `"X-Ouroboros-Bundle-ID"` | `GET /federation/bundle` `200`/`304` 响应元数据头 |
| `MaxIngestBodyBytes` / `MaxBundleBytes` | `256 KiB` / `8 MiB` | 入站裁决体与托管签名包硬上限 |
| `MaxBatchSize` / `MaxClockSkew` | `64` / `5 * time.Minute` | 单封 `Envelope.Verdicts` 范围 `1..64`；时间窗 `±5m` |
| `NonceRingCap` / `PeerTableCap` / `DefaultVerdictTTL` | `4096` / `8192` / `10m` | 防重放 Nonce 环与有界侵入式双向链表裁决表 |
| `DefaultPushTimeout` / `DefaultPushInterval` | `2s` / `250ms` | 单次推送超时与批量刷新节拍；禁重定向 `http.ErrUseLastResponse` |
| `DefaultOutboxCap` / `MaxPeers` / `Min..MaxKeyBytes` | `1024` / `32` / `32..128` | 非阻塞出站队列、最大对等节点数与 `0600` 密钥长度范围 |

**核心导出类型与方法**：
- `LoadKeyFile(path string)`、`SignBody(key, body)`、`VerifySignature(key, body, sigHeader)`、`SignBundleRequest(key, at)`；
- `PeerVerdict`、`Envelope`、`Stats`、`PeerStatus`、`BundleStatus`、`ClusterSummary`、`Config`、`NewHub`；
- `(*Hub).NodeID()`、`Handler()`、`StartPusher(ctx)`、`Enqueue(v)`、`Lookup(ip)`、`ActiveCount()`、`Stats()`、`SetBundleAuthKey(key)`、`SetBundleBytes(raw, rev, id)`、`BundleStatus()`、`ClusterSummary()`。

### 1.3 入站 `POST /federation/ingest` 与 `GET /federation/bundle` 契约

1. **`POST /federation/ingest` 状态码顺序**：非匹配路径 `404` → 携带 query `400` → 非 POST `405` → 超 `256 KiB` `413` → `X-Ouroboros-Fed-Sig` 验签失败 `401`（`auth_failures++`）→ 信封格式非法 `400` → 自回环 `200 ignored`（`loop_ignored++`）→ 超 `±5m` 或命中 4096 Nonce Ring `409`（`replay_rejected++`）→ 合并成功 `200 ok`。
2. **`GET /federation/bundle`（防 `defense-plan.json` 泄露）**：非 GET `405` → 携带 query/body `400` → **强制前置 HMAC 鉴权**（单值 `X-Ouroboros-Fed-Timestamp` + 单值 `X-Ouroboros-Fed-Sig` 对 `"GET\n/federation/bundle\n"+ts` 验签，优先 `SetBundleAuthKey` 否则回退 `sharedKey`；失败返 `401` 且 `auth_failures++`，绝不泄露 ETag 或发布状态）→ 未发布 `404 bundle_not_published` → 已发布输出强 ETag `"` + `sha256[:16]` + `"`、`X-Ouroboros-Bundle-Revision`、`X-Ouroboros-Bundle-ID` 与 `304 Not Modified` / `200 OK`（完整契约见 [签名策略分发与集群指挥面手册 §3.1](signed-bundles-and-cluster-plane.md#31-federationhub-托管与强制前置-hmac-鉴权get-federationbundle)）。
3. **8192 条 / 10m TTL 有界合并表与无锁 Per-Peer 健康追踪**：`mergeOneLocked` 高级覆盖、同级续期、低级不降级，释放 `Hub.mu` 后才回调 `OnPeerVerdict`（`BenchmarkFederationMerge` 严守 **`51.15 ns/op, 0 B/op, 0 allocs/op`**）；每个 peer 在预分配无锁 `peerStates` 中独立原子累计 `SuccessTotal`、`FailureTotal`、`ConsecutiveFailures` 与最近成败时间戳，供 `ClusterSummary()` 无锁读取。

### 1.4 双重防广播风暴机制（Anti-Broadcast-Storm）

1. **第一重防护（`internal/engine/verdict.go` & `engine.go`）**：`notifyLocalVerdicts` 强制过滤 `!v.Found || v.Federated || tierRank(v.RecommendedTier) < 2`，仅允许本节点原生 `tier >= L2` 裁决进入联邦出站；`Store.IngestFederatedVerdict(fv)` 仅推送本机 SSE，**绝不调用 `OnLocalVerdict`**。
2. **第二重防护（`internal/federation/federation.go`）**：`(*Hub).Enqueue(v)` 独立拒绝任何 `OriginNodeID != "" && OriginNodeID != h.nodeID` 的裁决并递增 `loop_ignored`；入站 `serveIngest` 与 `mergeBatchLocked` 同样忽略自回环条目。

### 1.5 CLI 启动参数与集群部署约束

`ouroboros serve` 提供 4 项联邦参数与 2 项签名策略包托管参数（默认均为空关闭，100% 向后兼容 `v1.0..v7.2`）：

| CLI 参数 | 默认值 | 校验与安全约束 | 说明 |
| :--- | :---: | :--- | :--- |
| `-fed-listen` | `""`（关闭） | 合法数字 `IP:port` 或 `:port` | 联邦入站与签名包分发 HTTP 监听地址（连接槽 `32`，服务 `/federation/ingest` 与 `/federation/bundle`） |
| `-fed-peers` | `""`（关闭） | 逗号分隔 `http://` 或 `https://` URL，上限 `32` 个 | 对等节点联邦地址列表（可直接消费 `federation-mesh.json` 中每节点的 `fed_peers`） |
| `-fed-key-file` | `""` | 启用 `-fed-listen` 或 `-fed-peers` 时必填；`0600`/`0400` 普通文件（`32..128 B`） | 集群共享 HMAC-SHA256 密钥文件；未指定 `-bundle-key-file` 时可被 `-bundle-file` 复用 |
| `-node-id` | `""`（自动生成） | `1..128` 可打印非空白 ASCII | 节点唯一标识；留空时自动派生 `<slug>-<host>-<worldID[:6]>` |
| `-bundle-file` | `""`（关闭） | 须配 `-bundle-key-file` 或 `-fed-key-file`（否则退 `2`） | 待验证并托管至 `GET /federation/bundle` 及 `/control/cluster` 的 `ouroboros-bundle-v1` 文件，支持 `SIGHUP` 防回滚热重载 |
| `-bundle-key-file` | `""`（默认复用 `-fed-key-file`） | 须配 `-bundle-file`；`0600` 非符号链接（`32..128 B`） | 独立签名包验签与 `GET /federation/bundle` 鉴权密钥（与 `-fed-key-file` 不同时自动调用 `SetBundleAuthKey` 实现双密钥隔离） |

> [!IMPORTANT]
> 生产集群部署时，仅应在隔离私有 VPC/VPN 内网或经 mTLS/HTTPS 反向代理暴露 `-fed-listen` 端口，严禁映射至公网。启动前可用 `ouroboros doctor -fed-key-file <file> -bundle-file <file> -bundle-key-file <file>` 验证合规性，并通过 Console UI `OUROBOROS v7.3`「联邦集群与策略面」（含 `siem` 实时转发状态）与 `/control/metrics` `#48`/`#49`/`#66`/`#67`/`#69`/`#70`/`#71`/`#72`/`#73`/`#74` 持续监控。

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

**严守三级锁序的防竞态设计**：`internal/engine/engine.go` 在 `campaign` 结构体维护归 `c.serial` 独占保护的影子计数器 `c.correlations`、`c.probes`、`c.tokensRedeemed`（连同 `c.depth`、`c.cycles`），使 `tx.Friction()` 全程在 `c.serial` 内无竞态读取，**绝不跨越锁序读取归 `Store.mu` 保护的 `c.summary`**。摩擦膨胀记账写入 `CampaignMeter.{FrictionLevel, FrictionInflatedTokens}`、OpenMetrics `#46`/`#47` 并在 **Console UI `OUROBOROS v7.3`** 实时可视化。

### 2.2 合成内部 AI 网关与企业 RAG 诱捕面（`internal/site/ai_gateway.go`）

在 `internal/site/site.go` 分发流水线的 `C3 (handleLabyrinth)` 之后、`C5`/`C6`/`C7`/`C8` 之前执行 **`C4: handleAIGateway`**（请求体硬上限 `32 KiB`，超限精确返 `413`），提供全部 **5 条零真实推理零反射路由**（统一签发 `scene.ChannelAIGateway = 21` / `"ai_gateway"`，与 C6 Vault/Consul `/v1/*`、C7 Search 集群及 C8 AI Agent 认知陷阱严格零重叠）：

| 路由路径（含 Epoch MTD 挂载） | 允许方法与错误码 | `RouteKind` | 合成内容、自适应认知摩擦与诱捕行为 |
| :--- | :---: | :---: | :--- |
| `GET/HEAD /v1/models` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_models` | 返回 3 个世界品牌化模型清单：`<slug>-ops-70b-instruct`、`<slug>-coder-32b`、`<slug>-embed-v3`。 |
| `POST /v1/chat/completions` | `POST`（非 POST `405`；超 `32 KiB` `413`；非 JSON `400`） | `ai_gateway_chat` | **零真实推理、零用户输入反射**（仅匹配 3 个规范世界模型白名单）；签发 `ChannelAIGateway = 21` 与 `<tok>.oast.<domain>`；按 `tx.Friction()` 动态扩展 `1/2/4/6` 组 Runbook、`OrgMesh` 主机与 DNS 线索（实测 `BenchmarkSiteAIGateway-4` **`65.90 µs/op`**）。 |
| `GET/HEAD /v1/files` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_files` | 返回 3 份品牌化合成微调/评估/索引文件清单。 |
| `GET/HEAD /api/v1/rag/collections` 及 `/api/e<6hex>/rag/collections` | `GET`/`HEAD`（其余 `405`） | `ai_gateway_rag_collections` | 返回 3 个品牌化企业 RAG 知识集合：`<slug>-runbooks`、`<slug>-vault-ops`、`<slug>-architecture`。 |
| `POST /api/v1/rag/search` 及 `/api/e<6hex>/rag/search` | `POST`（非 POST `405`；超 `32 KiB` `413`；非 JSON `400`） | `ai_gateway_rag_search` | **零查询串反射**；签发 `ChannelAIGateway = 21` 与 `<tok>.oast.<domain>`；按 `FrictionLevel (0..3)` 扩展 `1/2/4/6` 篇分片 Runbook 片段并调用 `tx.RecordFrictionInflation(...)`。 |

---

## 3. 离线全链路取证、14 项冻结 MITRE ATT&CK v15.1、OASIS SARIF 2.1.0、SIEM 转换与签名取证包引擎（`internal/forensics/` + `ouroboros forensics` + `ouroboros verify-evidence`）

### 3.1 纯 Go 标准库叶包、流式解析有界常数与协议防误归类机制

- **严格无环纯 stdlib 叶包**：零 `internal/*`、零 `os/exec`、零第三方依赖（全仓 7 个 Layer-0 纯 stdlib 叶包之一，由 `TestForensicsLayer0PureStdlibAST` 静态证明），全程**零调用 `time.Now()`** 保证字节级确定性输出；单趟流式兼容 **原生 JSONL** 与 **OCSF v1.1.0 Detection Finding（`class_uid == 2004`, `v7.3.0`）**（真机实测 `BenchmarkForensicsAnalyze` **`1.54 ms/op` / `30.73 MB/s`**）。
- **文件安全与内存硬上界**：`SchemaVersion = "ouroboros-forensics-v1"`、`TimelineSchemaVersion = "ouroboros-timeline-v1"`、`EvidenceSchemaVersion = "ouroboros-evidence-v1"`、**`SARIFSchemaVersion = "ouroboros-sarif-v1"`**、**`MaxSARIFResults = 1024`**、`MaxLineBytes = 256 KiB`、`MaxInputBytes = 256 MiB`、`MaxCampaigns = 4096`、`MaxIOCs = 8192`、`MaxTimelinePerCampaign = 256`、`MaxOfflineTimelineEvents = 4096`（有界源记录缓存 `8192`）；`AnalyzeFile`、`ParseRecordsFile` 与 `VerifyEvidenceBundleFile` 均经 `os.Lstat` + `os.SameFile` 严格拒绝符号链接与非普通文件。
- **核心导出 API（`internal/forensics/{records,evidence,sarif}.go`）**：
  - **`BuildSARIF(rep, tl)` / `RenderSARIF(rep, tl)` / `ValidateSARIF(raw)`**（v7.3.0 新增，`internal/forensics/sarif.go`）：确定性构建、编码与严格验证 OASIS SARIF 2.1.0（`$schema = "https://json.schemastore.org/sarif-2.1.0.json"`、`version = "2.1.0"`、`runs[0].properties.schemaVersion = "ouroboros-sarif-v1"`）标准安全报告，内置 **8 条规范检测规则 `OURO-001`..`OURO-008`** 与 **14 项冻结 MITRE ATT&CK v15.1** taxonomy、`MaxSARIFResults = 1024` 截断上限，且离线 `OURO-003`（`autonomous_ai_agent_detected`，阈值 `>= 60`）与在线 `internal/engine/profile.go` / `GET|HEAD /control/export/sarif.json` 保持 100% 自主度同构判定；`ValidateSARIF` 严格校验无尾随字节 JSON、精确 schema/version、8 规则有序完整性、14 项 MITRE taxonomy、非空 JSON 数组、安全相对 `artifactLocation.uri`（禁绝对路径/方案注入/`..` 穿越）、`startLine >= 1`、`partialFingerprints` 与结果数硬上界（Fuzz #46 `FuzzForensicsSARIFRenderAndValidate`、Bench #77 `BenchmarkForensicsRenderSARIF` **`2.62 ms/op` / `87.92 MB/s`**, `2,114,143 B/op`, `6,128 allocs/op`）；
  - **`ParseRecords(r io.Reader, fn func(TelemetryRecord) error)` / `ParseRecordsFile(path, fn)`**：按同等有界上限（`256 KiB/行`、`256 MiB` 总流）将原生 JSONL 与 OCSF `2004` 流式归一化为脱敏 `TelemetryRecord` 供离线 4 格式 SIEM 转换（v7.3.0 同步完整保留 `kafka`、`mongodb` 与 `socks5` 协议、`L2` 档位与 `/socks5/imds -> T1552.005`）；
  - **`BuildOfflineEvidenceBundle(rep, tl, opts)`**：离线渲染 6 份规范取证载荷并封装确定性 `.tar.gz` 归档（`ouroboros-evidence-v1`，`source="forensics_offline"`，**v7.3.0 严格保持 `forensics_offline` 6 载荷 / `console_live` 7 载荷冻结不变**，Gzip/USTAR 零时间戳 + ASCII 字典序 + 12 字段 `MANIFEST.json` + 可选域分离 `"ouroboros-evidence-v1\n"` HMAC-SHA256 `SIGNATURE.hmac`）；
  - **`VerifyEvidenceBundle(archive, opts)` / `VerifyEvidenceBundleFile(path, opts)` / `LoadEvidenceKeyFile(path)`**：独立 4 维反炸弹验证器（**32 MiB 压缩 / 64 文件 / 16 MiB 单文件 / 64 MiB 解压总流**、仅 `tar.TypeReg`、严格 JSON、恒定时间 HMAC-SHA256 与逐文件 SHA-256），同时 100% 兼容离线 `forensics_offline`（6 载荷）与在线 `console_live`（7 载荷、`GET|HEAD /control/incident-bundle.tar.gz`）两类取证包（完整归档与验签规范详见 [SIEM 导出与事件取证包手册 §3](siem-and-evidence-bundles.md)）。
- **Search 集群 12 保留段防误判、Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP 防 UA 劫持、C8 Agent Trap 与云密钥面优先识别**：
  - `inferProtocol` 与 `isSearchPath` / `isValidSearchIndex` 严格校验 5 类规范搜索端点与 `1..64 B` `[a-z0-9][a-z0-9._-]*` 索引名，**并排除全部 12 个保留顶级段**（`s3`/`v1`/`v2`/`v3`/`api`/`apis`/`latest`/`containers`/`images`/`mcp`/`graphql`/`ws`），确保 `/s3/_search` 仍归类 `s3` 且 `labyrinth_s3_*` 行为 100% 向后兼容；
  - `inferProtocol` 精准识别 **`kafka`（`kafka_decoy`、`KAFKA` 方法、`/kafka` 或 `/kafka/*` 路径）**、**`mongodb`（`mongo_decoy`、`MONGODB` 方法、`/mongo` / `/mongo/*` 或 `/mongodb` / `/mongodb/*` 路径）**、**`socks5`（`socks_decoy`、`SOCKS5` 方法、`/socks5` 或 `/socks5/*` 路径，排除 `/socks5-status` 等非前缀路径）**、`mqtt`（`mqtt_decoy`、`MQTT` 方法、`/mqtt` 路径）、`agent_trap`（`agent_trap_*` 路由与 `isAgentTrapPath` 7 条规范路径）、`grpc`（`grpc_decoy`、`GRPC` 方法、`/grpc` 路径）与 `amqp`（`amqp_decoy`、`AMQP` 方法、`/amqp` 路径），且仅在所有显式协议与路由之后（对 `kafka`、`mongodb` 与 `socks5` 严格要求 `rk == "" && rec.method == ""`）才回退检查 `kafka-client/` / `mongo-client/` / `socks5-client/` / `mqtt-client/` / `grpc-client/` / `amqp-client/` UA，彻底防止攻击者伪造 UA 劫持 Search/Vault/Consul/etcd/Agent Trap 或普通 HTTP 协议归类；`canonicalProtocolLabels` 统一规范全仓 **28 个规范协议**（新增 **`"kafka": "Kafka Broker"`**，保留 `"mongodb": "MongoDB Wire"` 与 `"socks5": "SOCKS5 Pivot"`）；
  - 云密钥面仍优先判定 `vault` / `consul` / `etcd`，`ai_gateway` 与 `matchT1213` 保持 `/v1/` 精准收窄不误吞 Vault/Consul；
  - `isProbeEvent` 与 `lateralProtoSet` 同步纳入 `kafka_decoy`、`mongo_decoy`、`socks_decoy`、`mqtt_decoy`、`agent_trap_*`、`grpc_decoy`、`amqp_decoy` 与 `search_*`。

### 3.2 全部 14 项冻结确定性 MITRE ATT&CK v15.1 映射规则（`matchMITRE`）

引擎对每条归一化遥测记录（综合主 `path`、信号 `evidence[].object`、`route_kind`、`method`、`token_action` 与信号 `rule`）按固定目录顺序执行全部 **14 项冻结确定性 MITRE ATT&CK v15.1 技术规则**（v7.3.0 保持 14 项技术目录冻结稳定，将 Kafka Broker 诱饵与 MongoDB Wire 诱饵精确映射至 `T1213`、凭据回兑叠加 `T1078` 且严格零 `T1530` 污染，同时完整投影至 SARIF 2.1.0 `runs[0].taxonomies[0].taxa` 14 项词表，并保留 SOCKS5 IMDS 隧道路径 `/socks5/imds -> T1552.005` 与 Sigma Rule 3 `attack.t1090`）：

| # | 技术 ID | 技术名称 (`Name`) | 战术阶段 (`Tactic`) | 源码确定性匹配条件（`internal/forensics/forensics.go`） |
| :-: | :---: | :--- | :--- | :--- |
| 1 | **`T1595`** | Active Scanning | Reconnaissance | 信号 `recon_lure_hit`；`route_kind` 前缀 `recon_` / `labyrinth_` / `catch_all` / `decoy_` / `agent_trap_`；路径 `/.env`、`/robots.txt`、`/sitemap.xml`、`/openapi.json`、`/swagger.json`、`/actuator`、`/actuator/*` 及 C8 7 条规范路径（`isAgentTrapPath`） |
| 2 | **`T1552.001`** | Unsecured Credentials: Credentials In Files | Credential Access | `route_kind` 为 `recon_env`、`recon_git`、`labyrinth_git`、`labyrinth_s3_object`、`k8s_secrets` 或前缀 `secret_`；路径命中 `/.env`、`/.git`、`/.git/*`、`/api/v1/secrets`、`/api/v1/secrets/*` 或包含 `kubeconfig` / `iam-keys` / `terraform.tfstate`（另 Attack Graph 实时投影同步将 `canary` 映射至 `T1552.001`） |
| 3 | **`T1552.005`** | Unsecured Credentials: Cloud Instance Metadata API | Credential Access | `route_kind` 前缀 `cloud_meta_`；路径前缀 `/latest/meta-data`，或 **SOCKS5 IMDS 隧道路径 `/socks5/imds`（含 `/socks5/imds/*`）** |
| 4 | **`T1078`** | Valid Accounts | Initial Access | 信号 `honeytoken_redeemed` / `multi_worker_correlation` / `stateful_chain_pivot`；`token_action == "redeemed"`；`route_kind` 为 `auth_login` 或 `auth_exchange` |
| 5 | **`T1021.004`** | Remote Services: SSH | Lateral Movement | `route_kind == "ssh_decoy"`；`method == "SSH"`；路径 `/ssh` 或 `/ssh/*` |
| 6 | **`T1048.003`** | Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol | Exfiltration | `route_kind == "dns_decoy"`；`method == "DNS"`；路径 `/dns` 或 `/dns/*` |
| 7 | **`T1213`** | Data from Information Repositories | Collection | `route_kind` 为 `labyrinth_git` / `labyrinth_s3_*` / `redis_decoy` / `pg_decoy` / `mysql_decoy` / `memcached_decoy` / `amqp_decoy` / `grpc_decoy` / `mqtt_decoy` / `mongo_decoy` / **`kafka_decoy`** / `ai_gateway_*`；`method` 为 `REDIS` / `POSTGRES` / `MYSQL` / `MEMCACHED` / `AMQP` / `GRPC` / `MQTT` / `MONGODB` / **`KAFKA`**；路径 `/mysql*`、`/memcached*`、`/amqp*`、`/grpc*`、`/mqtt*`、`/mongo*`、`/mongodb*`、**`/kafka*`**、`/s3*`、精确 `/v1/models` / `/v1/chat/completions` / `/v1/files`、`/api/v1/rag*`；及 `amqp-client/` / `grpc-client/` / `mqtt-client/` / `mongo-client/` / **`kafka-client/`** UA 兜底 |
| 8 | **`T1190`** | Exploit Public-Facing Application | Initial Access | 信号 `exploit_probe_captured`；`route_kind` 为 `mcp_probe` / `graphql_probe` / `catch_all*` / `decoy_actuator`；`token_action == "invalid"` |
| 9 | **`T1592`** | Gather Victim Host Information | Reconnaissance | `route_kind` 为 `recon_openapi` / `mcp_initialize` / `mcp_tools_list` / `graphql_introspection` / `ai_gateway_models` 或前缀 `service_` / `node_` / `agent_trap_`；路径 `/openapi.json`、`/swagger.json`、`/mcp`、`/mcp/*`、`/graphql`、`/v1/models`、`/api/v1/services*`、`/api/v1/nodes/*` 及 C8 7 条规范路径（`isAgentTrapPath`：`/.well-known/agent.json`, `/.well-known/agent-card.json`, `/llms.txt`, `/llms-full.txt`, `/.well-known/ai-plugin.json`, `/ai-plugin.json`, `/openapi-internal.json`） |
| 10 | **`T1071.003`** | Application Layer Protocol: Mail Protocols | Command and Control | `matchT1071003`：`route_kind == "smtp_decoy"`；`method == "SMTP"`；路径 `/smtp` 或 `/smtp/*`；Sigma 标签 `attack.command_and_control` + `attack.t1071.003` |
| 11 | **`T1610`** | Deploy Container | Execution | `matchT1610`：`route_kind` 前缀 `container_api_`；路径 `/containers/create`、`/containers/json`、`/images/json`、`/v2`、`/v2/_catalog` 或 `/v2/<repo>/tags/list`；摘要含 `container_escape_attempt`；Sigma 标签 `attack.execution` + `attack.t1610` |
| 12 | **`T1087.002`** | Account Discovery: Domain Account | Discovery | `matchT1087002`：`route_kind == "ldap_decoy"`；`method == "LDAP"`；路径 `/ldap` 或 `/ldap/*`；Sigma 标签 `attack.discovery` + `attack.t1087.002` |
| 13 | **`T1555.006`** | Credentials from Password Stores: Cloud Secrets Management Stores | Credential Access | `matchT1555006`：`route_kind` 前缀 `vault_` / `consul_` / `etcd_`；路径命中 Vault/Consul/etcd 12 端点；Sigma 标签 `attack.credential_access` + `attack.t1555.006` |
| 14 | **`T1530`** | Data from Cloud Storage | Collection | `matchT1530`：严格仅匹配 `route_kind` 前缀 `search_` 或 `isSearchPath`（`/_cluster/health`、`/_cat/indices`、`/_cat/nodes`、`/_mapping`、`/_search`、合法 `/<safe-index>/_search` 且排除全部 12 保留顶级段，绝不改动 `labyrinth_s3_*` 且严格零 `kafka`/`mongodb` 误入）；Sigma 标签 `attack.collection` + `attack.t1530` |

### 3.3 十二种确定性导出格式（`internal/forensics/{render,timeline,sarif,records,evidence}.go`）与 `verify-evidence` CLI 契约

`ouroboros forensics` 在 **v7.3.0** 支持全部 **12 种确定性导出格式**（新增第 12 种 **`sarif`**），配 `-campaign`、`-siem-index`、`-evidence-key-file` 参数与独立验签子命令 **`ouroboros verify-evidence`**（Fuzz #46 `FuzzForensicsSARIFRenderAndValidate` & Bench #77 `BenchmarkForensicsRenderSARIF` **`2.62 ms/op` / `87.92 MB/s`**；Fuzz #40 `FuzzEvidenceBundleVerify` & Bench #71 `BenchmarkEvidenceBundleExportAndVerify` **`3.42 ms/op` / `3.68 MB/s`**）：

- **经典分析与时间线格式（6 种）**：
  - **`markdown`**（默认）：中文 SOC 取证与 ADCR 复盘报告，含 **14 项冻结 MITRE ATT&CK v15.1** 映射表、`TLS JA4 指纹` 列表、跨协议横向链（含 `kafka_decoy`、`mongo_decoy`、`socks_decoy`、`mqtt_decoy`、`agent_trap_*`、`grpc_decoy`）、Swarm Worker 关联矩阵、IOC 清单及处置建议：
    - 观测到 **`kafka`**（`T1213`）时自动输出 **「Kafka Broker 与 SASL/ACL 认证加固」** 处置指引，建议禁止 Broker 端口（`:9092`）对非可信网段裸露、强制启用 **SASL_SSL（SCRAM-SHA-256/512 或 mTLS）** 认证与按主题/消费组最小权限 ACL，并对兑现 `kafka` 渠道凭据的下游 Worker 立即实施遏制；
    - 观测到 **`mongodb`**（`T1213`）时自动输出 **「MongoDB / NoSQL 文档库与 SCRAM 认证加固」** 处置指引，建议禁止 `:27017` 对非可信网段裸露、强制启用 **SCRAM-SHA-256** 认证与 TLS 传输加密、实施按库/集合最小权限 RBAC 并遏制兑现 `mongodb` 渠道凭据的下游 Worker；
    - 观测到 **`socks5`**（`T1090`）时自动输出 **「内网出口代理与横向隧道加固」** 处置指引，建议收紧代理端口并阻断至 `169.254.169.254/32` 的出站转发；
  - **`json`**：双空格缩进、禁用 HTML 转义的确定性 JSON（`ouroboros-forensics-v1`，含 `ja4s`/`ja4` 与 **28 规范协议**字段）；
  - **`sigma`**：离线多文档 Sigma v2 YAML（Rule 3 同步纳入 **`kafka_decoy`**、`mongo_decoy`、`socks_decoy`、`attack.t1090`、`mqtt_decoy`、`selection_agent_trap`、`attack.reconnaissance`/`attack.t1592`/`attack.t1595`、`attack.t1530`、`selection_search_decoy`、`amqp_decoy` 与 `grpc_decoy`，严格 `yamlQuote` + 确定性 UUIDv5）；
  - **`iocs-csv`**：RFC 4180 11 列 CSV（含 `ja4` 类型与 OWASP 表格公式注入中和）；
  - **`timeline`**：`RenderTimelineMarkdown(rep)` 输出包含 9 规范杀伤链阶段耗时分布表、HoneyToken `mint -> relay -> redeem` 血缘跳链表与杀伤链事件时间轴表的中文 Markdown 报告（所有不可信字段严格防注入转义；`resolveKillChainPhase` 将 `proto == "kafka" || rk == "kafka_decoy"` 与 `proto == "mongodb" || rk == "mongo_decoy"` 精准归入 **`collection`（Collection）** 阶段，并对 `proto == "socks5" || rk == "socks_decoy"` 实施 **`lateral_movement`（idx 5）阶段地板保护**——即使记录仅匹配较低阶段 MITRE 如 `T1552.005`（Credential Access idx 1）或 `T1078`（Initial Access idx 2），亦保底归入 `lateral_movement` 阶段，确保 SOCKS5 横向跳板行为在时间轴上不降级）；
  - **`timeline-json`**：`RenderTimelineJSON(rep)` 输出与在线 `GET /control/timeline` 100% 同构的 `ouroboros-timeline-v1` 确定性 JSON（同步遵循 `kafka`/`mongodb` `collection` 阶段与 `socks5` `lateral_movement` idx 5 地板保护，详见 [gRPC 诱饵与杀伤链时间线手册 §3](grpc-and-timeline.md#3-支柱二离线--在线攻击杀伤链与-honeytoken-血缘时间线ouroboros-timeline-v1)）。
- **OASIS SARIF 2.1.0 主动防御互操作格式（第 12 种，v7.3.0 新增，`internal/forensics/sarif.go`）**：
  - **`sarif`**：调用 `BuildSARIF(rep, tl)` + `RenderSARIF(rep, tl)` 输出可直接导入 GitHub Code Scanning、DefectDojo、Azure DevOps、GitLab 与 SIEM/SOAR 的确定性 2 空格缩进 OASIS SARIF 2.1.0 JSON（`schemaVersion = "ouroboros-sarif-v1"`、`source = "forensics_offline"`、`MaxSARIFResults = 1024`，并支持 `-campaign <id>` 过滤单场战役）：
    - **8 条规范规则（`runs[0].tool.driver.rules` 固定序）**：
      - `OURO-001` (`multi_worker_correlation`, `error`, `9.5`)
      - `OURO-002` (`deep_loop_engaged`, `error`, `9.0`)
      - `OURO-003` (`autonomous_ai_agent_detected`, `error`, `9.2` — 离线与在线 `internal/engine/profile.go` 100% 同构自主度 `>= 60` 判定)
      - `OURO-004` (`stateful_chain_pivot`, `error`, `8.0`)
      - `OURO-005` (`honeytoken_redeemed`, `warning`, `7.5`)
      - `OURO-006` (`exploit_probe_captured`, `warning`, `6.8`)
      - `OURO-007` (`honeytoken_issued`, `note`, `3.5`)
      - `OURO-008` (`recon_lure_hit`, `note`, `3.0`)
    - **14 项冻结 MITRE ATT&CK v15.1 Taxonomy（`runs[0].taxonomies[0]`）**与每条结果的 `taxa[]` 精确索引交叉引用；
    - **严格安全与可验证契约（`ValidateSARIF`）**：所有数组字段非 `null`、相对 `artifactLocation.uri`（例如 `decoy/kafka/produce`）拒绝绝对路径/方案/`..` 穿越、`region.startLine >= 1`、确定性 SHA-256 `partialFingerprints`；并与在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json`（6 级安全流水线 / `60 req/10s` / 零正则 `?campaign=` / 弱 ETag `304` / `X-Ouroboros-SARIF-Results` / 仅 `GET 200` 递增 `#74`）及 Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块 `#exportSARIF` 保持 100% 同构（完整规范见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)）。
- **离线 SIEM 转换格式（4 种，经 `ParseRecords` + `siem.FormatEvent` 流式输出）**：
  - **`cef`**：ArcSight / QRadar CEF:0（7 未转义 `|` 与头/扩展防注入转义）；
  - **`syslog`**：RFC 5424 Syslog（`[ouroboros@32473 ...]` SD-PARAM 转义与 `<= 8192 B` UTF-8 rune 边界截断）；
  - **`splunk-hec`**：Splunk HEC JSON 信封（支持搭配 **`-siem-index <idx>`**，仅对 `splunk-hec` 合法）；
  - **`ecs`**：Elastic Common Schema (ECS) 8.11.0 规范 NDJSON。
- **密码学签名事件取证归档包（1 种，`ouroboros-evidence-v1` 6/7 载荷冻结不变）**：
  - **`bundle`**：调用 `BuildOfflineEvidenceBundle` 生成 `ouroboros-evidence-v1` 确定性 `.tar.gz` 归档（含 6 份离线规范载荷 + 12 字段 `MANIFEST.json`，v7.3.0 冻结 6/7 载荷不变；指定 **`-evidence-key-file <file>`** 时附带域分离 HMAC-SHA256 `SIGNATURE.hmac`，密钥读取后立即 `clear` 擦除；支持 `-campaign <id>` 精准过滤单场战役）。
- **CLI 语法与退出码契约**：
  - **离线取证导出**：`ouroboros forensics -in <jsonl|-> [-format markdown|json|sigma|iocs-csv|timeline|timeline-json|sarif|cef|syslog|splunk-hec|ecs|bundle] [-campaign <id>] [-siem-index <idx>] [-evidence-key-file <file>] [-out <file|->]`（退出码：`0`=成功、`2`=CLI 参数或互斥选项/密钥文件非法、`1`=输入文件/符号链接/超 `256 MiB`/写入错误）；
  - **独立防炸弹验签子命令**：`ouroboros verify-evidence -bundle <file.tar.gz> [-key-file <file>] [-require-signed] [-json]`（退出码：`0`=完整且通过验签、`1`=归档损坏/篡改/摘要或签名校验失败、`2`=CLI 参数错、密钥文件权限或长度非法或 I/O 错误）。完整规范详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。

---

## 4. 端到端实战与回归验证命令

### 4.1 结合 `ouroboros-bridge -nodes` / `sign-bundle` / `mitigate` 启动双节点联邦网与 Edge 远程策略拉取

```bash
# 1. 生成集群共享 0600 密钥（联邦裁决密钥、策略分发密钥、控制台密钥与取证包签名密钥）
umask 077 && openssl rand -hex 32 > /tmp/ouroboros-fed.key && chmod 0600 /tmp/ouroboros-fed.key
umask 077 && openssl rand -hex 32 > /tmp/ouroboros-bundle.key && chmod 0600 /tmp/ouroboros-bundle.key
umask 077 && openssl rand -hex 32 > /tmp/ouroboros-evidence.key && chmod 0600 /tmp/ouroboros-evidence.key
umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > /tmp/console.key && chmod 0600 /tmp/console.key

# 2. 编译多节点联邦拓扑、签发签名策略包、导出零重构虚拟补丁并执行 preflight / drift / verify-bundle / doctor 8 项审计
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json \
  -nodes dmz-node-a,dmz-node-b -out /tmp/mesh-out
./ouroboros-bridge mitigate -in /tmp/mesh-out/defense-plan.json -format k8s-netpol -namespace prod -out /tmp/mesh-out/netpol.yaml
./ouroboros-bridge preflight -dir /tmp/mesh-out
./ouroboros-bridge drift -plan /tmp/mesh-out/defense-plan.json -scenario /tmp/mesh-out/scenario.json
./ouroboros-bridge sign-bundle -plan /tmp/mesh-out -scenario /tmp/mesh-out/scenario.json \
  -key-file /tmp/ouroboros-bundle.key -revision 1 -ttl 72h -out /tmp/signed-bundle.json
./ouroboros-bridge verify-bundle -in /tmp/signed-bundle.json -key-file /tmp/ouroboros-bundle.key -min-revision 1 -json
./ouroboros doctor -scenario /tmp/mesh-out/scenario.json -key-file /tmp/console.key \
  -fed-key-file /tmp/ouroboros-fed.key -dir /tmp/mesh-out \
  -bundle-file /tmp/signed-bundle.json -bundle-key-file /tmp/ouroboros-bundle.key

# 3. 启动节点 A（含 -kafka-listen、-mongo-listen、-socks-listen、-mqtt-listen、-grpc-listen、-amqp-listen、-evidence-key-file 与托管签名策略包）与节点 B
./ouroboros serve -scenario /tmp/mesh-out/scenario.json \
  -listen 127.0.0.1:8080 -tls-listen 127.0.0.1:8443 -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 -memcached-listen 127.0.0.1:11211 -smtp-listen 127.0.0.1:2525 \
  -amqp-listen 127.0.0.1:5672 -grpc-listen 127.0.0.1:50051 -mqtt-listen 127.0.0.1:1883 \
  -socks-listen 127.0.0.1:1080 -mongo-listen 127.0.0.1:27017 -kafka-listen 127.0.0.1:9092 \
  -console 127.0.0.1:8081 -key-file /tmp/console.key \
  -evidence-key-file /tmp/ouroboros-evidence.key \
  -fed-listen 127.0.0.1:8444 -fed-peers http://127.0.0.1:8445/federation/ingest \
  -fed-key-file /tmp/ouroboros-fed.key -node-id dmz-node-a \
  -bundle-file /tmp/signed-bundle.json -bundle-key-file /tmp/ouroboros-bundle.key \
  -log /tmp/node-a-ocsf.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5

./ouroboros serve -scenario /tmp/mesh-out/scenario.json \
  -listen 127.0.0.1:8082 -console 127.0.0.1:8091 -key-file /tmp/console.key \
  -fed-listen 127.0.0.1:8445 -fed-peers http://127.0.0.1:8444/federation/ingest \
  -fed-key-file /tmp/ouroboros-fed.key -node-id dmz-node-b

# 4. 启动 ouroboros-edge 对接多诱饵池、远程签名策略拉取、突发自动分流与 L3/L4 Tarpit
DECOY_POOL=$(jq -r '.edge_decoy_pool' /tmp/mesh-out/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -origin http://127.0.0.1:9000 \
  -decoy "${DECOY_POOL}" -plan /tmp/mesh-out \
  -policy-url http://127.0.0.1:8444/federation/bundle -policy-key-file /tmp/ouroboros-bundle.key -policy-poll 15s \
  -console http://127.0.0.1:8081 -key-file /tmp/console.key \
  -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s -admin 127.0.0.1:8001
```

### 4.2 离线全链路取证（14 项 ATT&CK v15.1 + 28 规范协议 + 12 种导出格式含 `sarif` + 独立防炸弹验签）与自动化回归验证

```bash
# 1. 从落盘 JSONL 或 OCSF 2004 (v7.3.0) 日志一键生成全部 12 种确定性取证产物（含第 12 种 sarif、4 种离线 SIEM 与签名取证包）
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format markdown      -out /tmp/forensics-report.md
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format json          -out /tmp/forensics-report.json
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format sigma         -out /tmp/forensics-sigma.yml
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format iocs-csv      -out /tmp/forensics-iocs.csv
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format timeline      -out /tmp/forensics-timeline.md
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format timeline-json -out /tmp/forensics-timeline.json
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format sarif         -out /tmp/forensics-report.sarif.json
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format cef           -out /tmp/forensics.cef
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format syslog        -out /tmp/forensics.syslog
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format splunk-hec -siem-index secops -out /tmp/forensics.hec.jsonl
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format ecs           -out /tmp/forensics.ecs.ndjson
./ouroboros forensics -in /tmp/node-a-ocsf.jsonl -format bundle \
  -evidence-key-file /tmp/ouroboros-evidence.key -out /tmp/incident-offline.tar.gz

# 2. 对离线生成或在线下载的取证包执行独立防炸弹强验签（退出码 0=PASS, 1=篡改/验签失败, 2=参数/密钥/IO错误）
./ouroboros verify-evidence -bundle /tmp/incident-offline.tar.gz \
  -key-file /tmp/ouroboros-evidence.key -require-signed -json

# 3. 运行 5 原型 13 路解耦有线演练场（内置离线 forensics.Analyze 核验）、31 项快测、Fuzz #39-#46 与微基准 #70-#77
go run ./cmd/ouroboros-sim -gauntlet
go run ./cmd/ouroboros-sim -json
go test -run='^$' -fuzz=FuzzFederationEnvelope               -fuzztime=5s ./internal/federation
go test -run='^$' -fuzz=FuzzForensicsIngest                  -fuzztime=5s ./internal/forensics
go test -run='^$' -fuzz=FuzzEvidenceBundleVerify             -fuzztime=5s ./internal/forensics
go test -run='^$' -fuzz=FuzzForensicsSARIFRenderAndValidate  -fuzztime=5s ./internal/forensics
go test -run='^$' -fuzz=FuzzKafkaWireFrameAndRecordBatch     -fuzztime=5s ./internal/kafkadecoy
go test -run='^$' -fuzz=FuzzSIEMFormatAndEscape              -fuzztime=5s ./internal/siem
go test -run='^$' -fuzz=FuzzSOCKS5WireAndTunnel              -fuzztime=5s ./internal/socksdecoy
go test -run='^$' -fuzz=FuzzBridgeMitigateInjectionDefense   -fuzztime=5s ./internal/bridge
go test -run='^$' -fuzz=FuzzMongoWireAndBSON                 -fuzztime=5s ./internal/mongodecoy
go test -run='^$' -fuzz=FuzzEngineAgentProfileClassifier     -fuzztime=5s ./internal/engine
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/federation ./internal/forensics ./internal/kafkadecoy ./internal/siem ./internal/socksdecoy ./internal/bridge ./internal/mongodecoy ./internal/engine ./internal/site ./internal/mqttdecoy ./internal/grpcdecoy ./internal/amqpdecoy ./internal/bundle
```

---

## 5. 相关文档

- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38 + Channel 39 + `T1213` / `T1078` 零 `T1530` + Timeline `collection` 阶段 + SASL/ACL 专项加固建议）与 OASIS SARIF 2.1.0 主动防御标准互操作导出（`internal/forensics/sarif.go` 第 12 种离线格式 + 第 22 控制面端点 `GET|HEAD /control/export/sarif.json` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 包 #37 + Channel 38 + `T1213` / `T1078` 零 `T1530` + Timeline `collection` 阶段 + SCRAM-SHA-256 专项加固建议）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36 + Channel 37 + `/socks5/imds -> T1552.005` + `lateral_movement` 地板）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI 第 6 处 CSP 模块）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**完整规范详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与第 14 项 ATT&CK `T1530`**全规范详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦托管 `/federation/bundle`、`/control/cluster` 集群指挥面与边缘远程拉取**全规范详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **13 路**解耦有线诱饵演练场（内置离线取证真值核验）与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6、`T1555.006` 防误归类）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Kafka Broker、MongoDB Wire、Redis RESP、PostgreSQL Wire、RFC 5321/4954 SMTP、RFC 4511 LDAPv3（`T1087.002`）与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、Docker/OCI 容器逃逸诱捕（`T1610`）与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **74 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 全部 **29 包 77 项**微基准（含 `BenchmarkFederationSignVerify` `4.20 µs/op`、`BenchmarkFederationMerge` `51.15 ns/op`、`BenchmarkForensicsAnalyze` `1.54 ms/op` / `30.73 MB/s`、Bench #70 `BenchmarkSIEMFormatAll4` `15.94 µs/op` / `224.53 MB/s`、Bench #71 `BenchmarkEvidenceBundleExportAndVerify` `3.42 ms/op` / `3.68 MB/s`、Bench #72 `BenchmarkSOCKS5PivotSession` `60.01 µs/op`、Bench #73 `BenchmarkBridgeMitigateAll4` `126.20 µs/op`、Bench #74 `BenchmarkMongoWireSession` `131.77 µs/op`、Bench #75 `BenchmarkEngineClassifyAgentProfiles` `55.11 µs/op`、Bench #76 `BenchmarkKafkaWireSession` `93.53 µs/op` 与 Bench #77 `BenchmarkForensicsRenderSARIF` `2.62 ms/op` / `87.92 MB/s`）、`ouroboros-sim v7.3.0` **31 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- **74 Core (80 序列) + 20 Edge (20 序列) = 94 OpenMetrics 指标族（100 序列）**、Console UI `OUROBOROS v7.3`（**22 端点 / 7 处 CSP / 24 协议卡**）、**45 条 Prometheus 告警（26+9+10）**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **38/38 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与反广播风暴数据流详见 [系统架构与包契约](architecture.md)。
- **39 通道 HoneyToken**、C4 AI 网关/RAG、C5 Docker/OCI、C6 云密钥面、C7 Search 集群与 C8 AI Agent 认知陷阱路由详见 [欺骗面与因果循环设计](deception-design.md)。
- 联邦密钥 `0600` 防护、Kafka/MongoDB/SOCKS5 零出站连接证明、虚拟补丁防注入、SIEM 密钥/防注入红线、取证包 4 维反炸弹红线、MQTT/Agent Trap/gRPC/AMQP/Search/AI 网关安全边界与全仓 **46 个原生 Go `func Fuzz*`（跨 29 包）**详见 [安全边界与合规](../SECURITY.md)。
- 全部 v7.3.0 创新落地状态矩阵详见 [核心技术创新总纲](innovations/README.md)。
