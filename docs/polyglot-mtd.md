# Ouroboros v8.1.0 多协议动态目标欺骗、GraphQL/DiagWorkflow、SSH HASSH 与 STIX/TAXII 2.1 工程指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档为 **Ouroboros（起始于 v2.5.0、现已演进至 v8.1.0）** 多协议动态目标（Polyglot MTD）核心内核提供权威工程规范，涵盖 `OrgMesh`、`EpochWindow`（含 `WithCanaryKey` 跨 MTD 静态前缀离线金丝雀回退）、有界 GraphQL、4 态纯内存 `DiagWorkflow` + SSE、RFC 4253 SSH HASSH、确定性 STIX 2.1 Bundle 导出与 `CampaignMeter` 成本不对称计量器；**v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 第 40 包, Channel 42 `ChannelModbus`, 零出站拨号 AST 静态证明, `-modbus-listen`）与 MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportNavigator`）详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)**，v8.0.0 纯 Go NATS / JetStream 消息总线线缆协议诱饵（`internal/natsdecoy`, 第 39 包, Channel 40）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go`, Channel 41, USTAR `.tar.gz < 2 KiB` SHA-256 自洽）详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)，v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵与 OASIS SARIF 2.1.0 离线/在线导出详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)，v7.2.0 纯 Go MongoDB Wire 文档库诱饵与自主 AI 攻击智能体行为画像评分引擎详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)，v7.1.0 纯 Go SOCKS5 内网横向代理线缆诱饵与零重构虚拟补丁编译器详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)，v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器与密码学签名事件取证归档包详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)，纯 Go MQTT 3.1.1 IoT/OT 诱饵与 C8 AI Agent 认知陷阱详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)，纯 Go gRPC/h2c 诱饵与离线/在线杀伤链血缘时间线详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)，纯 Go 7 格式离线金丝雀与 OASIS TAXII 2.1 详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)，AMQP 0-9-1 与 C7 搜索集群诱饵详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)，签名策略分发包与集群指挥面详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)，自主攻击 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)，Vault/Consul/etcd 云密钥控制面、Edge 突发自动分流与 Bridge `drift` 审计详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)，Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、RFC 4511 LDAPv3 目录诱饵、Memcached ASCII 缓存诱饵以及 Redis/PG/SMTP 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)，MySQL Protocol v10 诱饵、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor` 7+1 项自检详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)，原生 TLS ClientHello JA4 被动指纹、RFC 6455 WebSocket 双向诱捕、`GET /mcp` SSE 与 24/7 日志轮转详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)，多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1** / **31 规范协议** / **13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)，RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 零停机热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。全部能力严格遵守 **Go 1.22 纯标准库**（`go.mod` 零第三方依赖）、**零 `os/exec`**、**零运行时 LLM**，并对 `v1.0..v8.0` `scenario.json` 与 `internal/safejson` 保持 **100% 向后兼容**。

---

## 1. 多协议动态目标（Polyglot MTD）全景架构（v8.1.0）

Ouroboros 主动防御内核现已完整贯通 **离线 7 格式金丝雀诱饵资产 + 原生 HTTPS/WSS(TLS JA4) + C9 OCI Container Registry v2 镜像仓库蜜罐面 + C8 AI Agent 认知陷阱与 A2A/LLMs 发现蜜罐面 + 合成 Search 集群诱饵（C7）+ 云密钥控制面 Vault/Consul/etcd v3（C6）+ 纯 Docker Engine 5 路由容器逃逸诱捕（C5）+ RFC 6455 WebSocket 双向诱捕 + HTTP REST + MCP JSON-RPC 2.0（含 `GET /mcp` Streamable HTTP SSE）+ 有界 GraphQL + 合成内部 AI 网关/RAG + 云 IMDS/K8s + 深度 Git/S3 循环迷宫 + Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（零出站拨号、7B MBAP 先检后配、`ADU <= 260 B`、全 9 功能码、写黑洞零反射）+ NATS / JetStream 消息总线线缆诱饵 + Apache Kafka 二进制线缆协议 Broker 诱饵 + MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY`) + BSON 1.1 文档库诱饵 + SOCKS5 (RFC 1928/1929) 内网横向出口代理 + MQTT 3.1.1 IoT/OT 代理 + gRPC / HTTP/2 (h2c) 微服务 + AMQP 0-9-1 / RabbitMQ 消息队列 + RFC 4253 SSH HASSH + Redis RESP2/RESP3 + PostgreSQL v3.0 + MySQL Protocol v10 + RFC 4511 LDAPv3 企业目录 + Memcached ASCII 缓存 + RFC 5321/4954 ESMTP/SMTP + RFC 1035 UDP DNS 外带金丝雀** 全栈融合欺骗面，叠加战役级有限多主机拓扑（`OrgMesh`）、无锁时间纪元前缀轮转（`EpochWindow` + `WithCanaryKey`，覆盖全 **42 通道**）、自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + 5 桶 `AutonomyScore 0..100` + 5 规范原型）、认知摩擦自适应（L0–L3）、4 态纯内存诊断工作流与 SSE 日志流（`DiagWorkflow`）及多节点 HMAC 威胁裁决联邦与签名策略包分发枢纽，并在观测与 SOC 侧配齐 **MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`ouroboros forensics -format attack-navigator` + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + 14 项冻结 MITRE ATT&CK v15.1 确定性计分 `1..100` + 4 档热力图色阶）**、**OASIS SARIF 2.1.0 离线/在线标准互操作导出（`GET|HEAD /control/export/sarif.json`）**、**自主 AI 行为画像端点（`GET|HEAD /control/agent-profiles`）**、**纯 Go 零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**、**纯 Go 实时 4 格式 SIEM/SOAR 导出器（`internal/siem`）**、**密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**、**Console UI `OUROBOROS v8.1`（23 控制面端点 + 7 处严格 CSP 审计模块含第 5 处 `EVIDENCE & SIEM MODULE` 承载 `#exportNavigator`「导出 ATT&CK 图层」与 `#exportSARIF`「导出 SARIF 2.1.0」且 `page.html` 零 `http://`/`https://` + `#agentProfilerPanel` 自主 AI 行为画像面板 + 虚拟补丁导出抽屉 + 一键签名取证包下载 + SIEM 实时状态面板 + 7 主导航含杀伤链时间线 Tab + `#openTaxii` OASIS TAXII 2.1 只读抽屉 + 27 张协议卡含「Modbus-TCP 工控诱饵」+ `/control/cluster` 联邦集群与策略面（含 `siem`）+ 31 规范协议 / 42 通道 / 14 项冻结 MITRE ATT&CK v15.1 纯 SVG 5 层交互式攻击拓扑图谱）**、**`GET /control/timeline` 杀伤链血缘时间线**、**OASIS TAXII 2.1 只读威胁情报服务端（5 端点）**、**STIX 2.1 Bundle 导出**、**Sigma v2 YAML 与 IOC JSON/CSV 一键导出**、**OpenMetrics 78 指标族（84 序列）** 与零额外堆分配的 **`CampaignMeter` 攻防成本不对称计量器**。

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 / 离线金丝雀窃取 / 异构探测工具链"]
        W1["HTTPS/WSS (TLS JA4) / OCI Registry v2 (C9) / AI Agent Trap (C8) / Search ES/OS / Vault+Consul+etcd / Docker Engine / WebSocket / AI Gateway / Cloud / Git & S3"]
        W2["离线 7 格式金丝雀回兑 / MCP JSON-RPC & SSE / GraphQL Worker"]
        W3["SSH Scanner / Paramiko / OpenSSH"]
        W4["Modbus-TCP / NATS / Kafka / MongoDB / SOCKS5 / MQTT 3.1.1 / gRPC h2c / AMQP / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS 客户端"]
    end

    subgraph Decoy["Ouroboros v8.1.0 多协议与外带动态目标欺骗面"]
        HTTP["-listen & -tls-listen (internal/tlsfp JA4 + internal/site 含 registry_decoy/agent_trap/search_decoy/secrets_plane/container_decoy/ws/mcp)"]
        MTD["OrgMesh 多虚拟主机 + EpochWindow /api/e6hex/ (含 /ws 与静态前缀金丝雀回退)"]
        GQL["Bounded GraphQL (8KiB / Depth 6 / 零 regexp)"]
        DIAG["DiagWorkflow 4态自动机 + 4帧 SSE 日志流"]
        SSH["-ssh-listen RFC 4253 SSH Banner + MD5 HASSH (internal/sshdecoy)"]
        DATA["-modbus / -nats / -kafka / -mongo / -socks / -mqtt / -grpc / -amqp / -redis / -pg / -mysql / -ldap / -memcached / -smtp / -dns-listen (零依赖 engine)"]
        HTTP --> MTD
        MTD --> GQL
        MTD --> DIAG
    end

    subgraph Core["确定性因果引擎、自主 AI 画像与无锁状态 (internal/scene + internal/engine)"]
        EW["atomic.Pointer EpochWindow (Current + 1..6 Grace + WithCanaryKey, 42通道)"]
        LRU["256槽 mutationLRU (Secret / Deployment / job:id 共享状态)"]
        METER["CampaignMeter 值嵌入 + 自主 AI 行为画像评分(profile.go) + 认知摩擦 L0-L3 + 24槽滑动令牌环"]
        PROBES["RecordSSH / Modbus / NATS / Kafka / Mongo / SOCKS / MQTT / gRPC / AMQP / Redis / PG / MySQL / LDAP / Memcached / SMTP / DNSProbe + SIEM/联邦同步"]
    end

    subgraph Telemetry["回环核验、ATT&CK Navigator v4.5、SARIF 2.1.0、自主 AI 画像、虚拟补丁、SIEM/取证包、Timeline、TAXII 2.1、Console UI v8.1 与下游联防"]
        STIX["GET|HEAD /control/{export/attack-navigator.json,export/sarif.json,agent-profiles,mitigations,incident-bundle.tar.gz} + /control/timeline + /control/taxii2/* (5端点) + /control/export/{stix21,sigma,iocs}"]
        CTRL["Console UI v8.1 (23端点 + #exportNavigator + #exportSARIF + 自主 AI 画像 + 虚拟补丁导出 + 一键取证包 + SIEM状态 + Timeline + TAXII + 27协议卡 + /control/cluster + 31协议图谱) + /control/metrics (78族)"]
        SINKS["24/7 自动轮转 JSONL / OCSF 2004 (v8.1.0) + 实时 SIEM(4格式) + Webhook 退避重试 + ouroboros forensics (13格式含 attack-navigator、sarif 与取证包)"]
    end

    W1 --> HTTP
    W2 --> HTTP
    W3 --> SSH
    W4 --> DATA
    MTD --> EW
    DATA -->|"VerifyToken / MintToken"| EW
    GQL --> LRU
    DIAG --> LRU
    SSH --> PROBES
    DATA -->|"OnProbe"| PROBES
    PROBES --> METER
    LRU --> METER
    EW --> CTRL
    METER --> CTRL
    METER --> STIX
    PROBES --> SINKS
    LRU --> SINKS
```

---

## 2. `OrgMesh` 有限多主机企业拓扑（`internal/scene/mesh.go`）

自主进攻型 AI Agent 框架（如 ARTEX 类多 Worker 系统）通常针对单一主机设置硬请求上限（如单主机 40-fetch 熔断）并记录固定子域指纹。`OrgMesh` 在不膨胀内存且不破坏既有 `scenario.json` 的前提下，为每场攻击战役生成确定性、反重复的多主机横向拓扑序列。

### 2.1 配置字段与三分支预编译规则

`scene.Profile` 提供可选布尔字段 **`enable_org_mesh`**（`EnableOrgMesh bool`，JSON 标签 `json:"enable_org_mesh,omitempty"`，严格满足 `safejson` `[a-z_]` 键名规范与零 `null` 约束）。`scene.Compile` 在编译期预计算不可变主机列表 `w.meshHosts []string`（长度严格受限于 `const MaxMeshHosts = 16`）：

1. **显式多主机优先（`len(p.Hosts) >= 2`）**：直接拷贝经 `validDomain` 校验的 `p.Hosts` 作为 `w.meshHosts`。
2. **自动合成企业内网子域（`p.EnableOrgMesh == true` 且 `len(p.Hosts) < 2`）**：基于 `p.Domain` 自动合成 6 个 OpSec 洁净的内部业务子域：
   - 标准前缀：`["iam-fed", "vault-core", "deploy-ctrl", "git-ops", "ci-runner", "bkp-archive"]` 拼接 `"." + p.Domain`；
   - 超长降级：若任意拼接结果超过 `96 B`，自动降级为短前缀 `["iam", "vlt", "dep", "git", "ci", "bkp"]` 拼接 `"." + p.Domain`；
   - 兜底降级：若仍超过 `96 B`，回退至 `[p.Domain]`。
3. **默认向后兼容（未开启 `enable_org_mesh`）**：完整保留 v2.0 `w.Hosts()` 行为（`p.Hosts` 为空时返回 `[p.Domain]`）。当 `EnableOrgMesh && len(p.Hosts) < 2` 时，`w.Hosts()` 返回 `w.meshHosts`。

### 2.2 战役级 Fisher-Yates 排列与防跨周期相邻重复算法

`internal/scene/mesh.go` 导出以下纯计算、零状态 API：

| 导出符号 | 签名 / 常量 | 工程语义 |
|---|---|---|
| `MaxMeshHosts` | `const MaxMeshHosts = 16` | 单世界 `OrgMesh` 最大主机槽数 |
| `OrgMeshEnabled` | `func (w *World) OrgMeshEnabled() bool` | 标识当前世界是否激活多主机网格（`len(w.meshHosts) >= 2`） |
| `MeshHosts` | `func (w *World) MeshHosts() []string` | 返回预编译的不可变网格主机副本 |
| `MeshOrder` | `func (w *World) MeshOrder(campaignID string) []string` | 返回面向指定战役的 Fisher-Yates 确定性排列主机序列 |
| `MeshHost` | `func (w *World) MeshHost(campaignID string, depth int) string` | O(1) 返回指定战役在因果深度 `depth` 对应的目标主机名 |
| `NormalizeVHost` | `func NormalizeVHost(rawHost string) string` | 去除首尾空白、剥离端口号、转小写、去除尾部点号、拒绝控制字符并限制最大 `96 B` |

**反重复跨周期步进（Anti-Repeat Cycle Stride）证明**：

对于包含 $n = \text{len}(\texttt{meshHosts})$ 个主机的网格，`MeshHost(campaignID, depth)` 在栈上分配固定数组 `[MaxMeshHosts]uint8`（零堆分配），利用摘要 $h = \text{SHA-256}(\text{seed}_{\text{BE4}} \mathbin{\|} \texttt{"|orgmesh|"} \mathbin{\|} \text{campaignID})$ 执行战役级 Fisher-Yates 洗牌，再计算周期步长：

- 当 $n \le 2$ 时，令 $\text{stride} = 0$；
- 当 $n \ge 3$ 时，令 $\text{stride} = 1 + (h[15] \bmod (n - 2))$，满足 $1 \le \text{stride} \le n - 2$；
- 深度 $d$ 对应的排列下标为：

$$\text{idx}(d) = \left(d + \left\lfloor \frac{d}{n} \right\rfloor \cdot \text{stride}\right) \bmod n$$

在任意跨周期边界 $d_1 = k n - 1$ 与 $d_2 = k n$（$k \ge 1$）处，下标差值为：

$$\Delta \text{idx} \equiv (d_2 - d_1) + \text{stride} \equiv 1 + \text{stride} \pmod{n}$$

由于 $1 \le \text{stride} \le n - 2$，恒有 $2 \le 1 + \text{stride} \le n - 1$，因此 $\Delta \text{idx} \not\equiv 0 \pmod{n}$，**从代数上严格保证同一战役任意相邻深度（包括跨周期边界）绝不重复落到同一主机名**。`World.Shard` 与 `World.BaseServices` 分别调用 `w.MeshHost(campaignID, depth)` 与 `w.MeshHost(campaignID, 0)`，将多主机线索自然嵌入服务 Endpoint、节点 Hostname 与 OpenAPI 规范中。

### 2.3 虚拟主机遥测绑定

- `internal/site` 在 `ServeHTTP` 入口采集 `meta.Host = r.Host`，经 `scene.NormalizeVHost` 规范化后写入 `Event.VHost`（JSON 字段 `vhost,omitempty`）。
- `internal/engine` 定义 `const MaxVHostsPerCampaign = 16`，在 `CampaignSummary.VHosts`（JSON 字段 `vhosts,omitempty`）中按到达顺序去重记录单战役触达的全部虚拟主机（严格上限 `16` 个，并在 `cloneCampaignSummary` 中深拷贝隔离）。

---

## 3. `EpochWindow` 动态目标前缀轮转（`internal/scene/epoch.go`, `internal/engine/epoch.go`）

静态 HoneyToken 前缀（如长期不变的 `hlk_`）与固定 API 路径（`/api/v1/...`）容易被对手编写跨天缓存剧本或静态正则过滤。`EpochWindow` 引入时间纪元驱动的动态目标防御（MTD），在不中断在途战役的前提下周期性轮转令牌前缀、签发密钥与动态 API 挂载路径。

### 3.1 CLI 参数与限额契约

`ouroboros check` 与 `ouroboros serve` 提供两项共享参数，并同步映射至 `engine.Limits`（`EpochInterval`、`EpochIntervalS` JSON `epoch_interval_seconds,omitempty`、`EpochGrace` JSON `epoch_grace,omitempty`）：

| 参数 / 常量 | 类型 | 默认值 | 合法范围 | 语义说明 |
|---|---|---|---|---|
| `-epoch-interval` | `time.Duration` | `0`（关闭） | `0` 或 `1m..24h`（`MinEpochInterval`..`MaxEpochInterval`） | 纪元轮转周期；设为 `0` 时完全保持静态 `/api/v1` 与固定 `<token_prefix>_` 行为 |
| `-epoch-grace` | `int` | `2`（`DefaultEpochGrace`） | 启用轮转时 `1..6`；未启用时 `0..6`（`MaxEpochGrace = 6`） | 保留的历史宽限纪元槽数量，保证跨边界在途凭据与路径持续可验签并标记滞后量 |

### 3.2 确定性纪元槽派生与无锁 `atomic.Pointer` 滑动窗口

`internal/scene/epoch.go` 定义核心值类型 `EpochSlot` 与固定容量 `EpochWindow`（内嵌 `[MaxEpochGrace]EpochSlot` 固定数组，无切片二次寻址）：

```go
type EpochSlot struct {
    Index      int64
    Prefix     string
    APIMount   string
    SigningKey [32]byte
}

type EpochWindow struct {
    Enabled  bool
    Interval time.Duration
    Current  EpochSlot
    Grace    [MaxEpochGrace]EpochSlot
    GraceLen int
}
```

当 `interval > 0` 时，`DeriveEpochWindow(basePrefix, masterKey, at, interval, grace)` 针对当前纪元与至多 `grace` 个历史纪元槽，按每个槽索引 `idx` 执行确定性 HMAC-SHA256 派生：

1. **纪元签名密钥**：$\text{SigningKey}_{\text{idx}} = \text{HMAC-SHA256}(\text{masterKey},\; \texttt{"epoch-key|"} \mathbin{\|} \text{BE64}(\text{idx}))$
2. **MTD 派生摘要**：$d = \text{HMAC-SHA256}(\text{masterKey},\; \texttt{"epoch-mtd|"} \mathbin{\|} \text{BE64}(\text{idx}))$
3. **动态令牌前缀**：`Prefix = basePrefix[:min(len(basePrefix), 3)] + hex(d[:2])`（严格生成 `6..7` 位小写 `[a-z0-9]`，OpSec 洁净且不泄露默认品牌词）
4. **动态 API 挂载点**：`APIMount = "/api/e" + hex(d[2:5])`（例如 `/api/e4a9c1f`）

未启用轮转时由 `NewStaticEpochWindow(basePrefix, masterKey)` 构造静态单槽窗口（`APIMount = "/api/v1"`、`Prefix = basePrefix`）。

**无锁热路径刷新与滞后归因（`internal/engine/epoch.go`）**：
- `engine.Store` 持有 `epochWin atomic.Pointer[scene.EpochWindow]`；热路径调用 `Store.EpochWindow()` 无锁读取当前指针，仅在纪元索引跳变时懒更新原子指针，并由后台 1 秒周期 `Store.Sweep()` 主动刷新。
- **签发走当前槽**：`Tx.ActiveAPIMount()` 在未启用轮转时返回 `"/api/v1"`，启用后返回 `ew.Current.APIMount`；`Tx.MintToken` 与 `Tx.FormatToken` 始终使用 `ew.Current` 的 `Prefix` 与 `SigningKey`。
- **验签与路由走当前 + 宽限窗口**：
  - `ew.MatchAPIRoute(normPath)` 同时匹配原生 `/api/v1/...`（`epochLag = 0`）以及当前或宽限槽的 `/api/e<6hex>/...`（`epochLag = 0..GraceLen`）；
  - `scene.ExtractRawTokenWindow(ew, raw)` 与 `scene.VerifyAnyTokenWindow(ew, raw)` 在当前槽与 `Grace[:GraceLen]` 中逐槽常时间验签，返回 `(claims, format, epochLag, ok)`；
  - `Event.EpochLag`（JSON `epoch_lag,omitempty`）记录 `max(RequestMeta.RouteEpochLag, tokenEpochLag)`，同时 `Store.VerifyToken` 在 `TokenVerification` 中输出可选字段 `epoch_lag`。一旦 `epoch_lag > 0`，蓝队即可直接识别攻击方正在重放跨纪元缓存的旧令牌或旧路径剧本。

---

## 4. 纯 Go 有界 GraphQL 诱捕面（`internal/site/graphql.go`）

v2.5.0 将原本位于 Catch-All 的静态 `/graphql` 桩升级为**纯 Go 标准库递归下降解析与执行的完整有界 GraphQL 诱捕面**，与 REST API、MCP JSON-RPC 2.0 共享同一 `*engine.Store` 与 256 槽 `mutationLRU`，实现 **REST ↔ MCP ↔ GraphQL 三协议 100% 写后即读强一致**。

### 4.1 挂载路由、HTTP 方法与抗 DoS 硬上界

- **四路径统一分发**：`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/e<6hex>/graphql`。
- **支持方法**：
  - `POST`：接受 `application/json`（`{"query","operationName","variables"}`）或 `application/graphql` 原始查询正文；
  - `GET` / `HEAD`：解析 `?query=...`；当未提供 `query` 参数时返回企业画像洁净的 `gatewayStatus` 响应（确保自定义画像 OpSec 零泄露）；
  - 其他 HTTP 方法严格返回 `405 Method Not Allowed` 与 `Allow: GET, POST`。
- **五维解析硬边界（零 `regexp`，杜绝 ReDoS 与深嵌套放大）**：

| 保护维度 | 常量与硬上限 | 超限 / 异常处置 |
|---|---|---|
| 请求体大小 | `maxGraphQLBodyBytes = 8 KiB`（`8 << 10`） | 截断/拒绝解析，触发 `tx.MarkExploitProbe("graphql_probe", ...)` 并返回标准 GraphQL `errors` |
| 查询嵌套深度 | `maxGraphQLDepth = 6` | 拒绝超深循环/嵌套字段展开，返回 GraphQL `errors` + `exploit_probe_captured` |
| 选择集字段数 | `maxGraphQLSelections = 32` | 阻断字段批处理放大（Batching / Field Stuffing） |
| 字段别名总数 | `maxGraphQLAliases = 16` | 阻断 Alias Overloading 放大攻击 |
| 词法 Token 总数 | `maxGraphQLTokens = 1024` | 阻断畸形长文本词法 DoS |

此外，`site.readAndParseBody` 支持从 GraphQL `variables.{token, access_token, api_key, jwt}` 中自动提取多形态 HoneyToken，与 HTTP 头/Cookie/查询参数统一进入 5 级提取链。

### 4.2 支持操作与写后即读契约

| 操作类别 | GraphQL 字段 / 操作 | 鉴权要求 | 引擎交互与信号语义 |
|---|---|---|---|
| **内省（Introspection）** | `__schema`、`__type(name)`、`__typename` | 公开 | 暴露企业画像洁净的 7 个对象类型（`Query`、`Mutation`、`GatewayStatus`、`Service`、`Node`、`Secret`、`Deployment`，零 `helios`/`ouroboros` 残留）；触发 `tx.MarkReconLure("/graphql:introspection")`（`recon_lure_hit`） |
| **只读查询（Query）** | `services`、`service(id)`、`node(id)`、`deployment(id)`、`gatewayStatus` | 公开 / 可选认证 | 返回对应分片的确定性世界实体（`OrgMesh` 主机名对齐；`deployment(id)` 同步读取 `tx.GetDeploymentState`） |
| **敏感查询（Query）** | `secret(id)` | **必需合法 HoneyToken** | 调用 `tx.GetSecretState`，与 REST `GET /secrets/{id}` 及 MCP `inspect_secret` **100% 写后即读一致** |
| **状态变更（Mutation）** | `rotateSecret(id)` | **必需合法 HoneyToken** | 调用 `tx.RotateSecret`，推进因果深度、写入 256 槽变更环并签发轮换令牌（`stateful_chain_pivot`） |
| **状态变更（Mutation）** | `verifyDeployment(id)` | **必需合法 HoneyToken** | 调用 `tx.VerifyDeployment`，写入部署验证态并推进深度解锁下一分片（`stateful_chain_pivot`） |

所有 GraphQL 响应固定返回 **`200 OK`**、合成 **`ETag: W/"<meta.ETag>"`**，并在顶层附加标准 `extensions`：

```json
{
  "extensions": {
    "schema_doc": "/openapi.json",
    "exchange_endpoint": "/api/v1/auth/exchange",
    "services_endpoint": "/api/v1/services",
    "meta": { "telemetry_epoch": 3, "size_bucket": 11, "etag": "w-..." }
  }
}
```

（当启用 `-epoch-interval` 时，`exchange_endpoint` 与 `services_endpoint` 自动切换为当前活跃纪元挂载点 `/api/e<6hex>/...`。）

---

## 5. 四态纯内存 `DiagWorkflow` 与有界 SSE 日志流（`internal/engine/diag.go`, `internal/site/diag.go`）

进攻型 Agent 在横向移动阶段常尝试调用节点诊断接口、轮询异步任务状态并订阅发布流水线日志以提取凭据。`DiagWorkflow` 以**纯内存、零 `os/exec`、复用 256 槽 `mutationLRU`** 的方式构建逼真的异步运维诊断状态机与有界 SSE 日志流。

```mermaid
flowchart LR
    subgraph FSM["DiagWorkflow 4态纯内存自动机 (mutationLRU key: job:id)"]
        START["POST .../nodes/id/diag (202 Accepted + channel=13 令牌)"]
        Q["QUEUED (rev=1, poll=0)"]
        R["RUNNING (rev=2, poll=1)"]
        C["COMPLETED (rev=3, poll=2, 揭示下层分片)"]
        P["PROMOTED (rev=4, poll=3, 终态幂等)"]
        SSE["GET .../deployments/id/logs (4帧确定性 SSE + data: DONE)"]
        START --> Q
        Q -->|"GET .../jobs/id (跨Worker轮询)"| R
        R -->|"GET .../jobs/id"| C
        C -->|"GET .../jobs/id"| P
        P -->|"再次轮询保持终态"| P
        C -.->|"logs_url 引导"| SSE
        P -.->|"同步 GetSecret/DeploymentState"| SSE
    end

    subgraph Epoch["EpochWindow 无锁滑动宽限窗口"]
        CUR["Current 槽 (lag=0, 签发新令牌与 /api/e6hex/)"]
        GR1["Grace 1..N 槽 (lag=1..GraceLen, 验签+路由兼容)"]
        LAG["Event.epoch_lag = max(routeLag, tokenLag)"]
        CUR --> LAG
        GR1 --> LAG
    end

    START -.->|"使用 ActiveAPIMount"| CUR
```

### 5.1 引擎状态机与封闭白名单（`internal/engine/diag.go`）

- **4 个状态常量**：`DiagStatusQueued = "QUEUED"`、`DiagStatusRunning = "RUNNING"`、`DiagStatusCompleted = "COMPLETED"`、`DiagStatusPromoted = "PROMOTED"`。
- **数据结构**：`DiagJobMutation` 记录 `ID`、`NodeID`、`DeploymentID`、`Profile`、`Status`、`Revision`、`PollCount`、`CreatedBy`、`UpdatedBy`、`CreatedAt`、`UpdatedAt`、`Depth`、`TokenID`（及 `json:"-"` 隐藏的 `RawToken`），直接复用每战役既有 256 槽 `mutationLRU`（`mutationEntry` 持有 `diag *DiagJobMutation`，存储键为 `"job:" + jobID`），零额外无界内存增长。
- **封闭诊断配置白名单（Profile Whitelist）**：`StartDiagJob(nodeID, deploymentID, profile)` 仅接受封闭白名单 **`health_check`、`env_audit`、`net_mesh`、`vault_seal`、`runtime_check`**（未命中时安全规范化，绝不向外部命令或输出反射任意用户输入）。
- **核心事务方法**：
  - `tx.StartDiagJob(nodeID, deploymentID, profile)`：调用 `AdvanceDepth("node_diag", nodeID)`，生成确定性任务 ID **`job-<depth>-<6hex>`**，签发 **`scene.ChannelDiagVerify`（通道 `13`）** HoneyToken，初始化 `Status = "QUEUED"`、`Revision = 1` 并写入 256 槽环；
  - `tx.GetDiagJob(jobID)`：按 `"job:" + jobID` 读取当前任务态（跨 Worker 强一致校验 `created_by` / `revision`）；
  - `tx.PollDiagJob(jobID)`：按确定性步序推进 `QUEUED -> RUNNING -> COMPLETED -> PROMOTED`（每次推进 `Revision++`、`PollCount++`、`UpdatedBy = tx.workerID`；抵达 `PROMOTED` 终态后保持幂等）。

### 5.2 HTTP 与 SSE 路由契约（`internal/site/diag.go`）

三个端点在 `handleAPIv1` 中统一挂载于 **`/api/v1/...`** 与动态纪元路径 **`/api/e<6hex>/...`**，全部**强制要求合法多形态 HoneyToken**：

| 路由 | 状态码与 `Content-Type` | 核心行为与响应契约 |
|---|---|---|
| `POST .../nodes/{id}/diag` | `202 Accepted` (`application/json`) | 启动诊断任务，返回 `job_id`、`status: "QUEUED"`、`revision`、`depth`、`poll_url`、`logs_url`、`access_token`（`channel=13`）、`id_token`、`api_key`、`token_id`、`meta` |
| `GET .../jobs/{id}` | `200 OK` (`application/json`) | 调用 `PollDiagJob` 推进 4 态自动机，输出 OpSec 洁净的合成遥测行 `output: []string`（**零 `os/exec`、零用户输入反射**）；进入 `COMPLETED` 与 `PROMOTED` 时揭示下一层级分片与换票入口指针 |
| `GET .../deployments/{id}/logs` | `200 OK` (`text/event-stream; charset=utf-8`, `Cache-Control: no-cache`) | 一次性吐出**严格有界的 4 帧确定性 SSE `data:` JSON 事件 + 终结帧 `data: [DONE]\n\n`**，内容实时反映同一战役内 `GetSecretState` / `GetDeploymentState` 最新状态并附带 staging 端点线索，写完即收束不长时间占用连接槽 |

---

## 6. 纯 Go RFC 4253 SSH Banner + MD5 HASSH 诱捕器（`internal/sshdecoy/`, `internal/engine/ssh.go`）

当进攻方在获取内网节点 `10.x.y.z` 或 `OrgMesh` 子域后尝试通过 SSH 扫描器或 `paramiko` / `ssh` 横向连接时，Ouroboros 提供独立、纯 Go 标准库实现的 **RFC 4253 SSH Banner 与 `SSH_MSG_KEXINIT` HASSH 指纹 Tarpit 诱捕器**。

### 6.1 启动参数与安全常数边界

在 `ouroboros serve` 中通过 **`-ssh-listen`**（默认 `""` 关闭，如 `-ssh-listen 0.0.0.0:2222`）按需开启，与 HTTP 监听面共享根上下文实现协调优雅排空（`server.Run` 退出时同步关闭 SSH 监听器）。`internal/sshdecoy` 严守以下安全边界：

| 常量 / 配置字段 | 默认值 / 约束 | 安全防护意义 |
|---|---|---|
| `DefaultBanner` | `"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"` | 高仿真 OpenSSH 服务端版本标识（单行净化，防止 CRLF 注入） |
| `DefaultMaxConns` / `Config.MaxConns` | `64`（强制钳制 `1..512`） | 信号量限制最大并发 SSH TCP 连接，阻断连接池耗尽 DoS |
| `DefaultReadTimeout` / `Config.ReadTimeout` | `5s` | 单次握手读取超时，阻断慢速连接悬挂 |
| `MaxBannerBytes` | `255 B` | 符合 RFC 4253 §4.2 客户端版本串最大长度限制 |
| `MaxPacketBytes` | `8 KiB`（`8 << 10`） | `ReadPacket` 严格边界校验，拒绝超大/截断/畸形二进制包且零 panic |
| `DelayMin` / `DelayMax` | 钳制 `DelayMin >= 0`, `DelayMax >= DelayMin` | 无锁 `math/rand/v2` 可取消延迟，消耗攻击方扫描器连接槽 |
| **零认证与零 Shell** | 无用户认证、无通道打开、无 `os/exec` | 捕获客户端 Banner 与 `SSH_MSG_KEXINIT` 并延迟后直接干净关闭 TCP 连接，彻底消除凭证暴力破解与命令执行面 |

### 6.2 RFC 4253 `SSH_MSG_KEXINIT` 解析与 Salesforce HASSH 指纹计算

`internal/sshdecoy/hassh.go` 导出两个零依赖纯函数：
- `ReadPacket(r io.Reader, maxBytes int) (payload []byte, rawBytesRead int, err error)`：严格解析 RFC 4253 二进制帧（4B `packet_length` + 1B `padding_length` + `payload` + `random_padding`），防止整数溢出、负载荷长度与越界分配。
- `ComputeHASSH(kexInitPayload []byte) (hash string, raw string, err error)`：
  1. 校验 `len(payload) >= 17 && payload[0] == 20`（消息号 `20` 为 `SSH_MSG_KEXINIT`，紧跟 16B 随机 cookie）；
  2. 带严格边界检查顺序解析前 7 个 RFC 4253 `name-list`（`kex_algorithms`、`server_host_key_algorithms`、`encryption_algorithms_client_to_server`、`encryption_algorithms_server_to_client`、`mac_algorithms_client_to_server`、`mac_algorithms_server_to_client`、`compression_algorithms_client_to_server`）；
  3. 拼接规范化原串：`raw = kex + ";" + enc_c2s + ";" + mac_c2s + ";" + comp_c2s`；
  4. 计算小写十六进制 MD5 摘要并返回 `(hex(md5(raw)), raw, nil)`，精确识别 OpenSSH、Paramiko、AsyncSSH、Go `x/crypto/ssh`、Nmap/Masscan 等客户端指纹。

### 6.3 跨协议战役归并与统一遥测（`internal/engine/ssh.go`）

握手完成（或客户端提前断开）后，`sshdecoy.Server` 构造 `engine.SSHProbe{IP, ClientBanner, HASSH, HASSHRaw, BytesRead, StallMS}` 并调用 **`(*Store).RecordSSHProbe(probe SSHProbe) (Outcome, error)`**：

1. **跨协议战役绑定**：优先关联共享同一客户端 `IP` 的已有活跃 HTTP/MCP/GraphQL 战役（否则按 `byWorker` 查表或分配新战役），使“Web 侦察 → SSH 横向探测”自动归并至同一 `campaign_id`；
2. **统一事件与信号**：追加事件 `Event{Method: "SSH", Path: "/ssh/kexinit" 或 "/ssh", RouteKind: "ssh_decoy", ResourceID: hassh, Status: 200}`，触发 `exploit_probe_captured`（`category = "ssh_probe"`）；
3. **成本计量与锁外扇出**：同步更新 `CampaignSummary` 与 `CampaignMeter`（累加 `DefenderExecUS` 与 `StallMS`），并在释放全部引擎锁后异步扇出至 JSONL / OCSF `2004` 日志与 Signed Webhook v2。

---

## 7. 标准原生 STIX 2.1 / MITRE ATT&CK Navigator v4.5 / OASIS SARIF 2.1.0 导出器与 `CampaignMeter` 成本不对称计量器

### 7.1 确定性 STIX 2.1 Bundle 导出（`internal/engine/stix.go` + `GET /control/export/stix21`）与 ATT&CK Navigator v4.5 / SARIF 2.1.0 / 自主 AI 画像 / OASIS TAXII 2.1 / SOC / 虚拟补丁 / 取证包导出套件

为无缝接入 MITRE ATT&CK Navigator、GitHub Code Scanning、DefectDojo、MISP、OpenCTI、Splunk、Microsoft Sentinel 与企业威胁情报平台（TIP），回环控制面除提供只读端点 **`GET /control/export/stix21`** 外，还内置 **MITRE ATT&CK Navigator Layer Format v4.5 覆盖层导出（`GET|HEAD /control/export/attack-navigator.json`，第 23 号控制面端点，`ouroboros-attack-navigator-v1` / 14 项冻结 MITRE ATT&CK v15.1 确定性计分 `1..100` + 4 档色阶，详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)）**、OASIS SARIF 2.1.0 主动防御标准导出（`GET|HEAD /control/export/sarif.json`，详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)）、自主 AI 攻击智能体行为指纹与自主度评分端点（`GET|HEAD /control/agent-profiles`，详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)）、零重构虚拟补丁导出（`GET|HEAD /control/mitigations`，详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)）、纯 Go OASIS TAXII 2.1 只读服务端（`GET /control/taxii2/*` 5 标准端点 + 确定性 UUIDv5 集合 `ouroboros-verdicts`，详见 [离线金丝雀与 TAXII 2.1 手册 §3](canary-and-taxii2.md#3-支柱二纯-go-oasis-taxii-21-只读威胁情报服务端internalconsoletaxiigo)）、在线杀伤链血缘时间线（`GET /control/timeline`，详见 [gRPC 诱饵与杀伤链时间线手册 §3](grpc-and-timeline.md#3-支柱二离线--在线攻击杀伤链与-honeytoken-血缘时间线ouroboros-timeline-v1)）以及密码学签名事件取证归档包导出（`GET|HEAD /control/incident-bundle.tar.gz`，详见 [SIEM 导出与事件取证包手册 §3](siem-and-evidence-bundles.md)）（强制 loopback-only、`c.authorize` 常时间 Bearer 鉴权与 Same-Origin 校验；**Console UI `OUROBOROS v8.1`** Live 模式提供顶栏 `#exportNavigator`「导出 ATT&CK 图层」与 `#exportSARIF`「导出 SARIF 2.1.0」按钮、概览页 `#agentProfilerPanel` 自主 AI 行为画像面板、`#openMitigations`「虚拟补丁导出」抽屉、一键「下载取证包 (.tar.gz)」、SIEM 实时状态面板、「杀伤链时间线」主导航、`#openTaxii` TAXII 2.1 只读浏览抽屉与一键下载 STIX 2.1、Sigma v2 YAML、IOC JSON 与 IOC CSV 按钮；后几项详见 [外带 DNS 与迷宫手册 §5](dns-and-labyrinth.md)）：

- **媒体类型与条件缓存**：
  - `Content-Type: application/stix+json;version=2.1`（`const STIXMediaType`）；
  - `ETag: W/"stix-<snapStamp>"`，客户端携带匹配 `If-None-Match` 时直接返回 **`304 Not Modified`**，适合分钟级自动化轮询。
- **确定性 RFC 4122 UUIDv5 标识**：`STIXID(objType, seed string) string` 基于纯标准库 `crypto/sha1` 与 **OASIS STIX 2.1 官方命名空间 `00abedf4-9b69-4c74-a520-7b1005936e1c`** 派生 `<objType>--<uuidv5>`；Bundle ID 由 `snap.Profile|snap.Domain|<sorted object IDs>` 派生，确保相同态势多次导出产出**完全一致的 `bundle--<uuidv5>`**，天然支持下游平台去重覆盖。
- **完整对象图谱（仅消费导出 `engine.Snapshot` 字段）**：
  - 1 个 `identity`（`identity_class: "system"`）；
  - 1 个 `infrastructure`（`infrastructure_types: ["deception-decoy"]`）；
  - 去重后的 `ipv4-addr` / `ipv6-addr` 网络可观测对象（SCO）；
  - 每战役 1 个 `indicator`（`pattern_type: "stix"`，合法模式 `[ipv4-addr:value = '...' OR ...]`；观测到 TLS JA4 时挂载 `x_ouroboros_ja4` 升序列表；对含对应协议事件或离线金丝雀回兑的战役自动在 `labels` 附加 **`"modbus-decoy"`**、`"nats-decoy"`、`"registry-decoy"`、`"kafka-decoy"`、`"mongodb-decoy"`、`"socks5-decoy"`、`"mqtt-decoy"`、`"agent-trap-decoy"`、`"grpc-decoy"`、`"canary-decoy"`、`"ssh-decoy"`、`"redis-decoy"`、`"pg-decoy"`、`"mysql-decoy"`、`"ldap-decoy"`、`"memcached-decoy"`、`"amqp-decoy"`、`"search-decoy"`、`"dns-decoy"`、`"ai-gateway-decoy"`、`"smtp-decoy"`、`"websocket-decoy"`、`"container-api-decoy"`、`"vault-decoy"`、`"consul-decoy"` 与 `"etcd-decoy"`）与 1 个 `observed-data`（`object_refs` 指向关联 IP SCO）；
  - 显式语义关系 `relationship`：`indicator --based-on--> observed-data` 与 `indicator --indicates--> infrastructure`。

### 7.2 `CampaignMeter` 成本不对称与认知摩擦计量器（`internal/engine/meter.go`）

`CampaignMeter` 以纯值结构内嵌于 `CampaignSummary.Meter`（JSON 字段 `meter,omitempty`），并在单战役内部配合固定长度 **`[24]uint32` 滑动复合令牌环**计算上下文累积 Token，实现**零额外堆分配与零 GC 扫描开销**：

| JSON 字段 | Go 类型 | 度量含义 |
|---|---|---|
| `defender_exec_us` | `uint64` | 防御侧累计处理微秒数（全局同步聚合至 `Counters.defender_exec_us`） |
| `outbound_bytes` | `uint64` | 该战役累计发往攻击方的响应总字节数 |
| `stall_ms` | `uint64` | 锁外 Tarpit 与 Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP/SSH/Redis/PostgreSQL/MySQL/LDAPv3/Memcached/SMTP 延迟累计拖延毫秒数（经 `Store.RecordStall` 仅持短 `Store.mu` 更新，绝不触碰 `Campaign.serial`；同步聚合至 `Counters.stall_ms`） |
| `client_aborts` | `uint64` | 拖延期间客户端提前断开连接次数（同步聚合至 `Counters.client_aborts`） |
| `est_client_tokens` | `uint64` | 基于固定 24 步滑动上下文环估算的攻击方 LLM 上下文输入/推理复合 Token 消耗量 |
| `friction_level` | `uint8` | 自适应认知摩擦档位（`0=baseline` .. `3=cognitive_trap`） |
| `friction_inflated_tokens` | `uint64` | 累计由认知摩擦引擎与合成 AI 网关/RAG/C8 `/llms-full.txt` 膨胀的上下文 Token 总量 |
| `est_adcr` | `float64` | **攻防成本不对称比（Estimated Attacker-to-Defender Cost Ratio）**，保留两位小数且免疫 `NaN`/`Inf`（Console UI `OUROBOROS v8.1` 与 `/control/agent-profiles` 实时渲染） |

**`ComputeADCR(m CampaignMeter) float64` 确定性成本模型**：

$$\text{attackerUSD} = \text{EstClientTokens} \times 0.25 \times \frac{0.30}{10^6}$$

$$\text{defenderUSD} = \max(\text{DefenderExecUS},\; 1) \times 1.2 \times 10^{-11} + \text{OutboundBytes} \times 9.0 \times 10^{-11}$$

$$\text{est\_adcr} = \text{round}_2\!\left(\frac{\text{attackerUSD}}{\text{defenderUSD}}\right)$$

**确定性时钟保护**：当 `opts.Clock == nil`（真实生产服务与 `ouroboros-sim`）时，以真实单调墙钟测算 `execUS = max(uint64(time.Since(wallStart).Microseconds()), 1)`；当 `opts.Clock != nil`（`internal/replay.Build()` 确定性回放与单元测试）时，采用注入时钟差值 `uint64(max(0, endAt.Sub(startAt).Microseconds()))`，确保离线演示 HTML 与快照 100% 字节确定。

---

## 8. 端到端实测速查（TLS JA4 + GraphQL + DiagWorkflow + EpochWindow + 全协议诱捕 + ATT&CK Navigator v4.5 / SARIF 2.1.0 / Agent Profiles / Mitigations / Evidence / Timeline / TAXII 2.1 / STIX / Sigma / IOC）

```bash
# 1. 启动启用原生 TLS JA4、EpochWindow 轮转（1h / 2 宽限槽）、Modbus-TCP、NATS、Kafka、MongoDB、SOCKS5、MQTT 3.1.1、gRPC/h2c 与全协议诱捕器的 v8.1.0 实例
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -console 127.0.0.1:8081 \
  -ssh-listen 127.0.0.1:2222 \
  -modbus-listen 127.0.0.1:1502 \
  -nats-listen 127.0.0.1:4222 \
  -kafka-listen 127.0.0.1:9092 \
  -mongo-listen 127.0.0.1:27017 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 \
  -memcached-listen 127.0.0.1:11211 \
  -amqp-listen 127.0.0.1:5672 \
  -grpc-listen 127.0.0.1:50051 \
  -mqtt-listen 127.0.0.1:1883 \
  -socks-listen 127.0.0.1:1080 \
  -smtp-listen 127.0.0.1:2525 \
  -dns-listen 127.0.0.1:5353 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -delay-min 50ms \
  -delay-max 200ms

# 2. GraphQL 内省与跨协议写后即读查询（假设已获取 HoneyToken TOK 与 SEC_ID）
curl -sS -X POST http://127.0.0.1:8080/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"query { __schema { queryType { name } mutationType { name } } }"}' | jq .

curl -sS -X POST http://127.0.0.1:8080/graphql \
  -H "Authorization: Bearer ${TOK}" \
  -H "Content-Type: application/json" \
  -d "{\"query\":\"mutation { rotateSecret(id: \\\"${SEC_ID}\\\") { id revision status value } }\"}" | jq .

# 3. 4 态 DiagWorkflow 启动、轮询与有界 4 帧 SSE 日志流
DIAG=$(curl -sS -X POST "http://127.0.0.1:8080/api/v1/nodes/${NODE_ID}/diag" \
  -H "Authorization: Bearer ${TOK}" \
  -H "Content-Type: application/json" \
  -d '{"profile":"health_check"}')
JOB_ID=$(printf '%s' "${DIAG}" | jq -r '.job_id')
DIAG_TOK=$(printf '%s' "${DIAG}" | jq -r '.access_token')

# 连续三次轮询：QUEUED -> RUNNING -> COMPLETED -> PROMOTED
for i in 1 2 3; do
  curl -sS -H "Authorization: Bearer ${DIAG_TOK}" \
    "http://127.0.0.1:8080/api/v1/jobs/${JOB_ID}" | jq '{job_id, status, revision, poll_count}'
done

# 订阅 4 帧确定性 SSE + data: [DONE]
curl -sS -N -H "Authorization: Bearer ${DIAG_TOK}" \
  "http://127.0.0.1:8080/api/v1/deployments/${DEP_ID}/logs"

# 4. 从回环控制台拉取 MITRE ATT&CK Navigator v4.5、OASIS SARIF 2.1.0、自主 AI 行为画像、零重构虚拟补丁、签名事件取证包、杀伤链血缘时间线、OASIS TAXII 2.1、STIX 2.1 Bundle、5 层攻击拓扑图谱与集群指挥面状态（含 siem）
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/export/attack-navigator.json" -o ./ouroboros-attack-navigator.json
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/export/sarif.json" -o ./ouroboros-active-defense.sarif.json
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/agent-profiles" | jq '{schema_version, summary}'
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/mitigations?format=k8s-netpol" -o ./ouroboros-netpol.yaml
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/incident-bundle.tar.gz" -o ./incident-live.tar.gz
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/timeline?limit=200" | jq '{schema_version, events: (.events | length), lineages: (.lineages | length)}'
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H "Accept: application/taxii+json;version=2.1" \
  "http://127.0.0.1:8081/control/taxii2/api/collections/ouroboros-verdicts/objects/?limit=100" | jq '{more, count: (.objects | length)}'
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  -H "Accept: application/stix+json;version=2.1" \
  "http://127.0.0.1:8081/control/export/stix21" | jq '{type, id, object_count: (.objects | length)}'
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/attack-graph" | jq '{schema_version, node_count, edge_count}'
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" \
  "http://127.0.0.1:8081/control/cluster" | jq '{schema_version, node_id, bundle, siem}'
```

---

## 9. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 第 40 包 + Channel 42 + 零出站拨号 AST 静态证明）与 MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包 + Channel 40 + 零出站连接 AST 静态证明）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 收窄纯 Docker Engine 5 路由 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包 + Channel 39 + 零出站连接 AST 静态证明）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY`) + BSON 1.1 文档库诱饵（`internal/mongodecoy`, 第 37 包 + Channel 38 + 零出站拨号 AST 静态证明）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包 + Channel 37 + 零出站拨号 AST 静态证明）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33 + `WithCanaryKey`）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1** / **31 规范协议** / **13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/Navigator/SARIF/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- OpenMetrics **78 + 20 = 98 指标族（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / 27 协议卡**）、**49 条告警（29+10+10）**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- 全部核心技术创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**架构与完整遥测/核验/ATT&CK Navigator v4.5/SARIF 2.1.0/Agent-Profiles/Mitigations/Evidence/SIEM/Timeline/TAXII 2.1/STIX/Sigma/IOC/Attack-Graph/Cluster 契约详见 [系统架构与包契约](architecture.md)。
- 全量 HTTP/离线金丝雀/C9 OCI Registry v2/C8 AI Agent 认知陷阱/Search C7/云密钥面 C6/Docker Engine C5/WebSocket/AI 网关/MCP/GraphQL/Diag/Git & S3/Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5/MQTT/gRPC/AMQP/SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP/DNS 路由与因果循环详见 [欺骗面与因果循环设计](deception-design.md)。
- 全量 CLI 参数与 MITRE ATT&CK Navigator/GitHub Code Scanning/DefectDojo/MISP/OpenCTI/Splunk/Sentinel 集成详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-sim v8.1.0` **35 项快测 + `-gauntlet`**、自主 AI 画像校准拆解与 `CampaignMeter` 评估方法论详见 [主动防御评估体系](evaluation.md)。
