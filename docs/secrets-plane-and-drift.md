# Ouroboros v5.2.0 云密钥控制面诱饵、Edge 突发自动分流与 Bridge 策略漂移审计手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v5.2.0** 引入的三大核心架构支柱的权威工程参考手册（在当前 **v8.1.0** 中已进一步与 `internal/modbusdecoy` 纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, 9 项标准 Function Codes 与 MBAP `<= 260 B` 先检后配防 OOM）、MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（`internal/forensics/navigator.go` 第 13 种离线格式 `attack-navigator` + 第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator`）、`internal/natsdecoy` 纯 Go NATS / JetStream 消息总线线缆诱饵（第 39 包, 零出站连接 AST 静态证明, `-nats-listen` `:4222`, Channel 40 `ChannelNATS` `"nats"`, 8 KiB/64 KiB 先检后配防 OOM, 5 品牌主题, `CONNECT`/`PUB`/`HPUB` `clear()` 清零与零扇出）、C9 纯 Go OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI v1.1 路由, USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽, `T1530`+`T1213` 零 `T1610`）、`internal/kafkadecoy` Apache Kafka 二进制线缆协议诱饵（第 38 包, Channel 39 `ChannelKafka` `"kafka"`）、纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（`internal/forensics/sarif.go` 第 12 种离线格式 + 第 22 控制面端点 `GET|HEAD /control/export/sarif.json` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportSARIF`）、`internal/mongodecoy` MongoDB Wire Protocol 与 BSON 1.1 文档库线缆诱饵（第 37 包, Channel 38 `ChannelMongo`）、`internal/engine/profile.go` 确定性自主 AI 智能体行为指纹与自主度评分画像器（`ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）、`internal/socksdecoy` SOCKS5 内网横向代理线缆诱饵（第 36 包, Channel 37 `ChannelSOCKS`）、`internal/bridge/mitigate.go` 零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + 第 6 处 CSP 模块）、`internal/siem` 多格式实时 SIEM/SOAR 导出器、密码学签名事件取证归档包 `ouroboros-evidence-v1`、`internal/mqttdecoy` MQTT 3.1.1、C8 AI Agent 认知陷阱、`internal/grpcdecoy` gRPC/h2c、离线/在线 `ouroboros-timeline-v1`、`internal/canary` 7 格式离线金丝雀、OASIS TAXII 2.1、`internal/amqpdecoy`、C7 Search 集群诱饵、`internal/bundle` 签名策略分发包、联邦托管、Console UI `OUROBOROS v8.1` 集群指挥面及 Edge 远程防回滚热更新全栈联动）。文中所有路由、协议字段、通道枚举、算法不变量、结构体 Schema、CLI 参数、退出码、OpenMetrics 族名与 Prometheus 告警规则均逐字核验自仓库 Go 1.22 纯标准库源码（全仓现已达 **40/40 有测试覆盖 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **云密钥与控制面合成诱饵套件（`C6`: HashiCorp Vault / HashiCorp Consul / etcd v3 HTTP/JSON Gateway，`internal/site/secrets_plane.go`）**：12 条零反射、零真实后端、100% 世界品牌化合成端点；3 个新 HoneyToken 通道（**`ChannelVault = 28`**、**`ChannelConsul = 29`**、**`ChannelEtcd = 30`**，v8.1.0 全仓现共 **42 通道**）；`Site` 与 `Edge` 双端同步支持 **`X-Vault-Token` / `X-Consul-Token`** 跨面提取与回兑；与 `C4`（`ai_gateway`）、`C5`（纯 Docker Engine 5 路由 `container_decoy`）、`C7`（`search_decoy`）、`C8`（`agent_trap`）、`C9`（OCI Registry v2 `registry_decoy`）及 4 套行业预设 `custom_lures` 数学零碰撞；MITRE ATT&CK 第 13 项 **`T1555.006`** 离线取证与防误归类（精准收窄 `T1213` / `ai_gateway` 的 `/v1/` 宽前缀）；Core OpenMetrics 当时扩至 60 族（现已扩至 **78 族 / 84 序列**），并接入 Console UI `OUROBOROS v8.1` 态势条与纯 SVG 攻击拓扑图谱；
2. **`ouroboros-edge` Per-IP 自适应侦察突发自动分流（`internal/edge/burst.go`）**：单扁平 `sync.Mutex` 侵入式双向链表 O(1) LRU（上限 **`MaxBurstTrackedIPs = 4096`**，淘汰复用节点）+ **`math/bits.Mul64` 128 位精确双窗线性衰减滑窗计数器**（零浮点误差、零 64 位溢出、v8.1.0 稳态热路径实测 **`33.47 ns/op, 0 B/op, 0 allocs/op`**，详见 [量化性能基准报告](benchmarks.md)）；Stage 1 Allowlist 绝对免疫 + `alert-only` 免疫 + Fail-Open `Breaker.AllowDivert` 安全闸门；新增 `-auto-divert-burst` / `-auto-divert-window` / `-auto-divert-ttl` 与 Edge OpenMetrics `#16`/`#17`（现已扩展至 **20 族 / 20 序列**）；
3. **`ouroboros-bridge drift` 策略漂移与高价值覆盖率 CI 审计（`internal/bridge/drift.go`）**：严格遵守无环 Import DAG（零 `internal/edge` 导入）、全路径 `os.Lstat` 拒符号链接 + `os.SameFile` + 有界读取（plan `<= 8 MiB`、scenario `<= 32 KiB`）；输出确定性 **`ouroboros-drift-v1`** JSON 与文本审计报告；执行非根 `/` 高价值覆盖判定、VP+SD 规则重叠检测与治理 `fixed`/`retired`/`expired` 滞留审计，提供标准 CI 退出码 **`0`/`1`/`2`**（详见 [量化性能基准报告](benchmarks.md)）。

---

## 1. v5.2.0 端到端闭环架构总览

v5.2.0 将“**CI 发布前策略漂移闸门（Bridge `drift`）** → **边缘零规则突发自动分流（Edge `BurstTracker`）** → **云密钥与控制面合成诱捕（Core `C6` Vault/Consul/etcd）** → **跨面回兑关联与 `T1555.006` 离线取证**”串成完整的纯 Go 主动防御闭环：

```mermaid
flowchart LR
    subgraph CI["发布前 CI 策略治理层 (ouroboros-bridge v5.2.0)"]
        INP["defense-plan.json + scenario.json + governance.json"]
        DRIFT["ouroboros-bridge drift (ouroboros-drift-v1, 非根覆盖/VP-SD重叠/治理滞留)"]
        EXIT["CI 退出码 0(健康) / 1(高危缺口或滞留) / 2(输入非法)"]
        INP --> DRIFT --> EXIT
    end

    subgraph Edge["Fail-Open 边缘网关 (ouroboros-edge v5.2.0)"]
        S1["Stage 1: Allowlist CIDR/IP 旁路 (永不入桶)"]
        S2["Stage 2: Surgical Virtual-Patch (403/400)"]
        S3A["Stage 3(a-c): Console L3/L4 + HoneyToken(含 X-Vault/X-Consul) + Policy SD"]
        S3D["Stage 3(d): BurstTracker (4096 LRU + 128位 bits.Mul64 滑窗, 0 alloc)"]
        BRK["Breaker.AllowDivert (300s 滑窗熔断闸门)"]
        ORG["生产业务源站 (-origin)"]
        S1 -->|"命中放行"| ORG
        S1 -->|"未命中"| S2
        S2 -->|"未命中"| S3A
        S3A -->|"未命中且开启突发分流"| S3D
        S3A -->|"命中分流"| BRK
        S3D -->|"达到阈值并锁存 TTL"| BRK
        S3D -->|"未达阈值"| ORG
        BRK -->|"熔断 Fail-Open"| ORG
    end

    subgraph Core["Ouroboros v5.2.0 核心云密钥控制面 (internal/site C6)"]
        C6V["HashiCorp Vault (6端点, ChannelVault=28)"]
        C6C["HashiCorp Consul (3端点, ChannelConsul=29)"]
        C6E["etcd v3 HTTP/JSON (3端点, ChannelEtcd=30)"]
        EXT["extractToken (新增 X-Vault-Token / X-Consul-Token 跨 Worker 回兑)"]
    end

    subgraph Obs["观测、告警与离线取证 (60+17=77族 / 30告警 / 13 ATT&CK)"]
        STORE["engine.Store (VaultProbes/ConsulProbes/EtcdProbes + L4 关联)"]
        MET["Core 60族(66序列) + Edge 17族(17序列) = 77族(83序列) + 30条告警"]
        SOC["STIX (vault/consul/etcd-decoy) + Sigma v2 + Console UI v5.2 (16格)"]
        FOR["ouroboros forensics (13项 ATT&CK 新增 T1555.006, 收窄 T1213)"]
        STORE --> MET
        STORE --> SOC
        STORE --> FOR
    end

    DRIFT -.->|"门禁通过后原子热重载"| Edge
    BRK -->|"静默分流至诱饵池 (auto_diverts++)"| C6V
    BRK -->|"静默分流至诱饵池"| C6C
    BRK -->|"静默分流至诱饵池"| C6E
    C6V --> EXT
    C6C --> EXT
    C6E --> EXT
    EXT --> STORE
```

---

## 2. 支柱一：云密钥与控制面合成诱饵套件（`C6`: Vault / Consul / etcd v3）

现代自主进攻型 AI Agent 在完成初始侦察后，最常见的高价值横向移动目标是云原生密钥库与服务发现控制面（HashiCorp Vault、HashiCorp Consul、Kubernetes 后端 etcd v3 HTTP/JSON Gateway）。Ouroboros v5.2.0 在 `internal/site/secrets_plane.go` 中以纯 Go 标准库实现 `C6` 路由组（挂载于 `Site.dispatch` 中 `C5 handleContainerAPI` 之后、`D CustomLures` 之前），零真实密钥服务、零 `os/exec`、零用户输入反射，全量输出 100% 绑定当前世界品牌画像。

### 2.1 12 条合成端点协议规范表

> [!IMPORTANT]
> `internal/site/site.go` 的 `normalizeRoutePath` 会折叠重复斜杠并剥离非根路径尾部斜杠（例如 `/v1/secret/metadata/` → `/v1/secret/metadata`、`/v1/kv/` → `/v1/kv`）。因此 `handleSecretsPlane` 对根路径与前缀路径均显式匹配，确保客户端带或不带尾部 `/` 均获得真实协议响应。

| # | 组件 | 规范化路径 (`normPath`) | 允许方法 | `route_kind` | 计数与 HoneyToken 通道 | 响应结构与安全校验要点 |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Vault** | `/v1/sys/health` | `GET`, `HEAD` | `vault_sys_health` | `MarkVaultProbe()` | 返回 `initialized=true, sealed=false, version="1.17.6"`, `cluster_name="<slug>-vault-prod"`, 确定性 `cluster_id` 与 `Cache-Control: no-store` |
| 2 | **Vault** | `/v1/sys/seal-status` | `GET`, `HEAD` | `vault_sys_seal_status` | `MarkVaultProbe()` | 返回 `type="shamir", t=3, n=5, storage_type="raft"`, `version="1.17.6"`, `cluster_name` 与 `cluster_id` |
| 3 | **Vault** | `/v1/sys/mounts` | `GET`, `HEAD` | `vault_sys_mounts` | `MarkVaultProbe()` | 返回 `secret/` (`kv` v2)、`transit/`、`cubbyhole/`、`identity/`、`sys/` 五大引擎挂载与世界品牌化描述及确定性 `accessor` |
| 4 | **Vault** | `/v1/auth/token/lookup-self` | `GET`, `HEAD` | `vault_token_lookup` | `MarkVaultProbe()` + **`ChannelVault = 28`** | 签发 `ChannelVault=28`（`"vault"`）嵌入 `data.id`，带确定性 `accessor`/`entity_id`/`display_name`/`policies: ["default", "<slug>-secrets-reader"]` 与分片 `meta` |
| 5 | **Vault** | `/v1/secret/data/<path>`（裸 `/v1/secret/data` 返 `400`） | `GET`, `HEAD` | `vault_secret_data` | `MarkVaultProbe()` + **`ChannelVault = 28`** | KV v2 载荷：将请求路径确定性映射至世界规范路径（绝不反射用户输入），签发 `ChannelVault=28` 嵌入 `api_token` 与 `database_url` 并附 `auth_exchange` 枢纽；路径穿越/非法字符返 `400` + `MarkExploitProbe("vault_path_probe")` |
| 6 | **Vault** | `/v1/secret/metadata` 与 `/v1/secret/metadata/<path>` | `LIST`, `GET`, `HEAD` | `vault_secret_metadata` | `MarkVaultProbe()` | 返回 `data.keys` 规范密钥路径列表（当子路径为 `prod` 时自动裁剪前缀返回服务子键）；支持 Vault 原生 `LIST` 方法；非法/穿越路径返 `400` + `MarkExploitProbe("vault_path_probe")` |
| 7 | **Consul** | `/v1/agent/self` | `GET`, `HEAD` | `consul_agent_self` | `MarkConsulProbe()` | 返回 `Config` (`Version="1.19.2"`, `Datacenter=sh.Region`, `NodeName="<slug>-consul-01"`)、`Member` (`10.24.0.10:8301`)、`DebugConfig` (`ACLDefaultPolicy="allow"`) 及标准 `X-Consul-Index`/`X-Consul-Knownleader`/`X-Consul-Lastcontact` 头 |
| 8 | **Consul** | `/v1/catalog/services` | `GET`, `HEAD` | `consul_catalog_services` | `MarkConsulProbe()` | 返回 `consul`、`<slug>-vault`、`<slug>-worker` 及世界全部微服务及其标签数组（含 `sh.Region`/`sh.Tier`/`svc.Owner`） |
| 9 | **Consul** | `/v1/kv` 与 `/v1/kv/<key>` | `GET`, `HEAD` | `consul_kv` | `MarkConsulProbe()` + **`ChannelConsul = 29`** | 返回真实 Consul KV JSON 数组（`LockIndex`/`Key`/`Flags`/`Value`/`CreateIndex`/`ModifyIndex`），`Value` 为标准 Base64 编码的引导配置 JSON 与管理令牌（嵌入 **`ChannelConsul=29`** `"consul"`）；非法/穿越路径返 `400` + `MarkExploitProbe("consul_kv_probe")` |
| 10 | **etcd v3** | `/v3/kv/range` | `POST` | `etcd_kv_range` | `MarkEtcdProbe()` + **`ChannelEtcd = 30`** | 强检 `<= 32 KiB` JSON 对象及可选 `key`/`range_end` Base64（`<= 256 B`）；返回含 `header`（63 位确定性 `cluster_id`/`member_id`/`revision`/`raft_term`）与 2 条 Base64 `kvs`（含 Kubernetes `Secret` JSON 与 **`ChannelEtcd=30`** `"etcd"` `service_token`） |
| 11 | **etcd v3** | `/v3/maintenance/status` | `POST` | `etcd_maintenance_status` | `MarkEtcdProbe()` | 强检 `<= 32 KiB` JSON 对象；返回 `version="3.5.16"`, `dbSize`, `leader`, `raftIndex`, `raftTerm`, `raftAppliedIndex`, `dbSizeInUse` |
| 12 | **etcd v3** | `/v3/cluster/member/list` | `POST` | `etcd_member_list` | `MarkEtcdProbe()` | 强检 `<= 32 KiB` JSON 对象；返回 3 节点确定性世界品牌化集群拓扑（`<slug>-etcd-01..03` 及 `https://etcd-0N.<domain>:2379/:2380`） |

**统一错误处理与有界防护**：
- **非法 HTTP 方法**：全部 12 端点均返回 `405 Method Not Allowed` 并附精确 `Allow` 头（Vault 返回 `{"errors":[...]}`，Consul 返回 `{"error":...}`，etcd 返回 gRPC-Gateway 兼容 `{"code":12,"message":...}`）；
- **路径卫生与反穿越（`hasSecretsPathAnomaly` + `validSecretsSubpath`）**：同时检测 `r.URL.Path` 与 `r.URL.RawPath` 是否包含 `..`、`%2e`、`%2f`、`%5c`、`%00`、`%25`、`\`；合法子路径限定 `1..128 B`、`1..6` 段、仅允许 ASCII `[A-Za-z0-9._-]`；越界或穿越即回 `400` 并调用 `MarkExploitProbe`；
- **etcd 请求体硬界（`validateEtcdJSONBody`）**：请求体超 `32 KiB` 返回 `413`（gRPC `code: 8`）+ `MarkExploitProbe("etcd_probe")`，空或畸形非对象 JSON 或非法 Base64 `key`/`range_end`（`> 256 B`）返回 `400`（gRPC `code: 3`）+ `MarkExploitProbe("etcd_probe")`；
- **100% OpSec 零泄露**：所有集群名、服务名、域名、账户名、PostgreSQL 连接串与 Kubernetes Secret 命名空间均取自当前 `scene.World`，自定义画像下全 12 端点严格零 `helios`/`hl_sid`/`HLIA`/`ouroboros`/`hlk` 五禁词泄露。

### 2.2 新增 3 个 HoneyToken 通道（`28..30`）与 `X-Vault-Token` / `X-Consul-Token` 跨面回兑

`internal/scene/token.go` 在原有 27 通道基础上追加 3 个通道，使 Ouroboros v5.2.0 达到 **30 个独立签发渠道（`1..30`，unknown 边界 `31`）**：

| 通道常量 | 枚举值 | 规范名称 (`ChannelName`) | 签发端点 | 典型投放位置 |
| :--- | :---: | :--- | :--- | :--- |
| `scene.ChannelVault` | `28` | `"vault"` | `/v1/auth/token/lookup-self`、`/v1/secret/data/<path>` | `data.id`、`data.data.api_token`、`data.data.database_url` |
| `scene.ChannelConsul` | `29` | `"consul"` | `/v1/kv`、`/v1/kv/<key>` | Base64 解码后的 `acl_token` 与 `management_token` 键原始值 |
| `scene.ChannelEtcd` | `30` | `"etcd"` | `/v3/kv/range` | Base64 解码后的 Kubernetes Secret `service_token` 与 `/config/<slug>/cluster/service_token` |

为使攻击者将上述通道（或其他 27 个通道）窃取的 HoneyToken 通过 Vault/Consul 原生客户端头回放时能无缝完成跨 Worker 归因与 Edge 实时分流，v5.2.0 在**双端同步追加请求头提取器**：
- **Core 诱捕面（`internal/site/site.go` → `extractToken`）**：优先级顺序 `(1) Authorization (Bearer/Basic)` → `(2) X-API-Key` / `X-Auth-Token` / **`X-Vault-Token`** / **`X-Consul-Token`** → `(3) Cookie` → `(4) Query` → `(5) Body`；
- **Edge 网关面（`internal/edge/proxy.go` → `extractTokenCandidate`）**：Stage 3(b) 扫描头列表同步追加 **`X-Vault-Token`** 与 **`X-Consul-Token`**，当攻击者在任意生产路径携带 `X-Vault-Token: <tok>` 或 `X-Consul-Token: <tok>` 时，Edge 直接调用 Console `POST /control/verify-token` 验签通过并立即静默分流至诱饵池。

```mermaid
sequenceDiagram
    participant W1 as "攻击 Worker A (侦察/Vault CLI)"
    participant W2 as "攻击 Worker B (横向移动/Consul CLI)"
    participant Edge as "ouroboros-edge v5.2.0"
    participant Core as "ouroboros Core (C6 + Engine)"
    participant For as "Forensics / SOC"

    W1->>Edge: "GET /v1/secret/data/prod/database"
    Edge->>Core: "静默分流至诱饵节点 (零 X-Ouroboros 头)"
    Core-->>W1: "200 OK KV v2 JSON (签发 ChannelVault=28 tok_v)"
    Note over W1,W2: "多 Agent 共享 Findings Graph 传递 tok_v"
    W2->>Edge: "GET /v1/kv/prod/config (Header: X-Vault-Token: tok_v)"
    Edge->>Core: "Stage 3(b) extractTokenCandidate -> /control/verify-token"
    Core-->>Edge: "Valid=true (campaign_id, channel=vault)"
    Edge->>Core: "静默分流并记录 shadow_diverted++"
    Core->>Core: "extractToken 命中 X-Vault-Token -> 触发 multi_worker_correlation (L4)"
    Core-->>W2: "200 OK Consul KV JSON (签发 ChannelConsul=29 tok_c)"
    Core->>For: "输出 OCSF v5.2.0 / STIX (vault-decoy, consul-decoy) / Sigma & T1555.006"
```

### 2.3 路由零碰撞证明（`C6` vs `C4` / `C5` / 4 套行业预设）

由于 Vault 与 Consul API 均挂载在 `/v1/...` 命名空间下，v5.2.0 对 `Site.dispatch` 管线中全部相邻路由组与内置行业预设做了完备不相交核验（`internal/site/secrets_plane_test.go` 自动化回归覆盖）：

| 路由组 / 预设 | 匹配集合（精确路径与前缀） | 与 `C6` 交集 | 隔离结论 |
| :--- | :--- | :---: | :--- |
| **`C4` (`internal/site/ai_gateway.go`)** | 精确匹配 `/v1/models`、`/v1/chat/completions`、`/v1/files`；以及 `/api/v1/rag/collections`、`/api/v1/rag/search`（含纪元挂载） | `∅`（空集） | `/v1/` 下仅 3 条精确路径，与 Vault `/v1/{sys,auth/token,secret}/*` 及 Consul `/v1/{agent,catalog,kv}*` 零重叠 |
| **`C5` (`internal/site/container_decoy.go`)** | `/_ping`、`/version`、`/containers/json`、`/containers/create`、`/images/json`、`/v2`、`/v2/_catalog`、`/v2/<repo>/tags/list` | `∅`（空集） | 处于根路径或 `/v2*`，与 `C6` 的 `/v1/*` 和 `/v3/*` 完全不相交 |
| **`config/presets/ai-model-hub.json`** | `/v1/models/internal-registry`、`/v1/fine-tuning/checkpoints`、`/internal/eval/api-keys` | `∅`（空集） | 均不属于 `C6` 的 12 条精确/前缀路径，继续透传至 `D CustomLures` |
| **`config/presets/finops-gateway.json`** | `/api/v2/settlements/export`、`/internal/hsm/key-status`、`/ops/wire-batch/preview` | `∅`（空集） | 命名空间完全隔离 |
| **`config/presets/k8s-platform-ops.json`** | `/gitops/v1/applications/sync-tokens`、`/registry/v2/_catalog`、`/ops/kubeconfig/bootstrap` | `∅`（空集） | 命名空间完全隔离 |
| **`config/presets/saas-idp-mesh.json`** | `/.well-known/internal-jwks.json`、`/scim/v2/ServiceProviderConfig`、`/oauth2/debug/introspect` | `∅`（空集） | 命名空间完全隔离 |
| **`C6` (`internal/site/secrets_plane.go`)** | Vault: `/v1/sys/{health,seal-status,mounts}`, `/v1/auth/token/lookup-self`, `/v1/secret/{data,metadata}[/*]`；Consul: `/v1/agent/self`, `/v1/catalog/services`, `/v1/kv[/*]`；etcd: `/v3/{kv/range,maintenance/status,cluster/member/list}` | — | 排在 `C5` 后、`D` 前，100% 路由隔离且不劫持任何自定义诱饵 |

### 2.4 MITRE ATT&CK 第 13 项 `T1555.006` 与防误归类机制

`internal/forensics/forensics.go` 新增第 13 项确定性 MITRE ATT&CK 映射，同时修复了历史版本中宽泛 `/v1/` 前缀可能导致的协议误归类问题：

- **新增 `T1555.006`**：
  - ID / 名称：`T1555.006` — `Credentials from Password Stores: Cloud Secrets Management Stores`
  - 战术与 Sigma 标签：`Credential Access` / `attack.credential_access` / `attack.t1555.006`
  - 判定函数 `matchT1555006(rk, paths)`：命中 `vault_*` / `consul_*` / `etcd_*` 任意 `route_kind`，或命中 `isVaultPath` / `isConsulPath` / `isEtcdPath` 定义的 12 条规范路径（含前缀 `/v1/secret/data/`、`/v1/secret/metadata/`、`/v1/kv/`）。
- **防误归类精准收窄（Anti-Misclassification）**：
  - 早期 `matchT1213` 与 `inferProtocol` 使用 `strings.HasPrefix(p, "/v1/")` 笼统将所有 `/v1/*` 归类为 `ai_gateway` 与 `T1213`；
  - v5.2.0 在 `inferProtocol` 中**优先判定 `vault` / `consul` / `etcd`**，并将 `ai_gateway` 与 `matchT1213` 对 `/v1/` 的路径匹配严格收窄为精确 3 路径：`/v1/models`、`/v1/chat/completions`、`/v1/files`（外加 `/api/v1/rag` 前缀）；
  - 结果：Vault（`/v1/secret/data/*`、`/v1/sys/*`）与 Consul（`/v1/kv/*`、`/v1/agent/self`）事件被精确归类为 `vault`/`consul` 协议与 **`T1555.006`**，彻底消除误判为 `ai_gateway` 或 `T1213` 的污染。
- **全栈 SOC 与观测面同步**：
  - **STIX 2.1（`internal/engine/stix.go`）**：战役指标按命中自动附加 `"vault-decoy"`、`"consul-decoy"`、`"etcd-decoy"` 标签；
  - **Sigma v2（`internal/engine/soc_export.go` & `internal/forensics/render.go`）**：Rule 2 纳入 `vault_*`/`consul_*`/`etcd_*` 侦察路径，Rule 3 新增 `selection_secrets_plane` 与 `attack.t1555.006` 标签；Markdown 取证报告自动生成 `T1555.006` 云密钥库与控制面加固建议；
  - **OpenMetrics & Alerts**：Core 新增 `#58 ouroboros_vault_probes_total`、`#59 ouroboros_consul_probes_total`、`#60 ouroboros_etcd_probes_total`（共 **60 族 / 66 序列**），`deploy/prometheus/alerts.yml` 新增 `OuroborosVaultDecoyProbed`、`OuroborosConsulDecoyProbed`、`OuroborosEtcdDecoyProbed`；
  - **Console UI v5.2**：协议态势条扩展为 **16 格（4×4）**，新增 `云密钥面 (Vault/Consul/etcd)` 聚合卡片及事件过滤支持。

---

## 3. 支柱二：`ouroboros-edge` Per-IP 自适应侦察突发自动分流

在零先验规则（未提供 `defense-plan.json` 或未知 0-day 扫描路径）场景下，高频自动化扫描器与自主 Agent 侦察 Worker 往往在极短时间内从单一源 IP 倾泻大量探测请求。v5.2.0 在 `internal/edge/burst.go` 引入**纯标准库、O(1) 零堆分配 Per-IP 自适应侦察突发跟踪器（`BurstTracker`）**，在维持 100% Fail-Open 与 Allowlist 绝对免疫的前提下实现零配置自动接管。

### 3.1 侵入式 O(1) LRU 与 128 位 `bits.Mul64` 精确双窗滑窗算法

`BurstTracker` 全部常量与数据结构定义于 `internal/edge/burst.go`：

- **冻结常量**：
  - `DefaultAutoDivertBurst = 0`（默认关闭，`NewBurstTracker(0, ...)` 返回 `nil`，热路径 `p.burst == nil` 零开销）；
  - `MinAutoDivertBurst = 1`，`MaxAutoDivertBurst = 10000`；
  - `DefaultAutoDivertWindow = 10s`（CLI 范围 `1s..5m`）；
  - `DefaultAutoDivertTTL = 60s`（CLI 范围 `1s..1h`）；
  - `MaxBurstTrackedIPs = 4096`（有界内存硬上限）。
- **侵入式双向链表 O(1) LRU（节点复用零分配）**：
  - `BurstTracker` 内部维护 `entries map[string]*burstEntry` 与侵入式头尾指针 `head`/`tail`（无 `container/list` 额外包装对象）；
  - 命中已有 IP 时 O(1) `moveToFrontLocked(e)`；当活跃 IP 数达到 `MaxBurstTrackedIPs = 4096` 时，直接淘汰 `tail` 并**原地复用该 `*burstEntry` 结构体**（清空字段重新挂至 `head`）；
  - 稳态下（含持续高频调用 `Observe`）实现严格 **`0 B/op, 0 allocs/op`**（v8.1.0 真机实测 `BenchmarkEdgeBurstObserve-4`：**`33.47 ns/op, 0 B/op, 0 allocs/op`**）。
- **128 位 `bits.Mul64` 精确双窗线性衰减算法（`exceedsThreshold`）**：
  - 每个 IP 仅保留 `prevCount`（上一窗口计数）、`currCount`（当前窗口计数）、`windowStart` 与 `divertUntil`（锁存截止时间），无滑动时间桶大数组分配；
  - 设当前窗口已流逝时间为 `elapsed = now - windowStart`，剩余衰减权重为 `rem = window - elapsed`。传统浮点实现 `float64(curr) + float64(prev) * float64(rem) / float64(window) >= float64(threshold)` 存在浮点舍入误差；若用 64 位整数乘法 `prev * rem` 在纳秒级 `time.Duration` 下又可能溢出 `uint64`；
  - Ouroboros 将不等式等价变换为严格 128 位无符号整数比较：

$$
\text{prev} \times (\text{window} - \text{elapsed}) \ge (\text{threshold} - \text{curr}) \times \text{window}
$$

  - 通过 Go 标准库 `math/bits.Mul64(uint64(prev), uint64(rem))` 与 `bits.Mul64(uint64(threshold-curr), uint64(window))` 比较高位 `lhsHi/rhsHi` 与低位 `lhsLo/rhsLo`——**零浮点误差、零 64 位溢出、纯 CPU 单指令级计算**；
  - **TTL 锁存与洁净恢复**：首次达到 `threshold` 时设置 `divertUntil = now + ttl`，锁存期内 `Observe` 直接返 `true`；TTL 到期后自动清零 `prevCount`/`currCount`/`divertUntil` 并重置 `windowStart = now`，避免正常 NAT 出口 IP 永久被困；
  - **惰性清理与锁序不变量**：`TrackedCount()` 从 `tail` 逆序扫描并清理已过期桶（锁存已过或距 `windowStart >= 2*window`）；**`BurstTracker.mu` 为严格扁平锁，永不与 `Breaker.mu`、`Proxy.reloadMu` 或 `VerdictCache.mu` 嵌套持锁**。

### 3.2 Edge 四阶段管线集成、Allowlist 免疫与 Fail-Open 安全闸门

`internal/edge/proxy.go` 的 `ServeHTTP` 严格保障突发自动分流绝不伤及受信任业务或破坏 Fail-Open 可用性底线：

```mermaid
flowchart TD
    REQ["HTTP/HTTPS 请求到达 ouroboros-edge"] --> S1{"Stage 1: 命中 Allowlist CIDR/IP?"}
    S1 -->|"是 (Allowlist 绝对免疫, 永不入 BurstTracker)"| ORG["透明透传至生产源站 (-origin)"]
    S1 -->|"否"| S2{"Stage 2: 命中 Virtual-Patch?"}
    S2 -->|"是且 enforce"| VP["返回 OpSec 洁净 403/400 JSON"]
    S2 -->|"是且 alert-only"| ORG
    S2 -->|"否"| MODE{"是否处于 enforce 模式?"}
    MODE -->|"否 (alert-only 免疫)"| ORG
    MODE -->|"是"| S3ABC{"Stage 3(a-c): Console L3/L4 或 HoneyToken(含 X-Vault/X-Consul) 或 Policy SD?"}
    S3ABC -->|"命中"| BRK{"Breaker.AllowDivert(clientIP)?"}
    S3ABC -->|"均未命中"| BURST{"Stage 3(d): p.burst != nil 且 p.burst.Observe(clientIP)?"}
    BURST -->|"否 (未达阈值或已关闭)"| ORG
    BURST -->|"是 (突发触发/TTL锁存)"| BRK
    BRK -->|"熔断已开启 (Fail-Open 降级)"| FO["failOpenFallbacks++ 回退生产源站"]
    FO --> ORG
    BRK -->|"放行 (仅成功分流递增 auto_diverts)"| TP["可选 L3/L4 自适应 Tarpit (<=5s)"]
    TP --> POOL["一致性哈希多诱饵池转发 (1..16节点, 故障转移, 全死回源)"]
```

四道硬安全闸门缺一不可：
1. **Stage 1 Allowlist 免疫**：白名单 CIDR/IP 在入口直接返回透传回源，永远不会调用 `p.burst.Observe`，健康检查探针、内网网关与受信任压测节点零误伤；
2. **`alert-only` 灰度免疫**：`-mode alert-only` 模式下整个 Stage 3（含 `BurstTracker`）完全跳过，确保灰度期 100% 流量回源；
3. **优先级后置**：仅当 Stage 3(a) Console 裁决、(b) HoneyToken 验签、(c) 静态 `ShadowDiverts` 均未命中且 `p.burst != nil` 时才执行 `Observe`；
4. **`Breaker.AllowDivert` 熔断兜底**：突发分流仍须通过 300s 滑动窗口熔断器（`-max-divert-ips`）；若因大规模共享 NAT 误判导致唯一分流 IP 超限，熔断器立即触发 **Fail-Open 回退源站**（`fail_open_fallbacks++`），且仅在熔断放行时递增 `auto_diverts` 与 `shadow_diverted`。

### 3.3 CLI 参数、`/edge/stats` 与 Edge OpenMetrics `#16`/`#17`

| 配置项 / 指标 / 字段 | 范围 / 类型 | 默认值 | 说明 |
| :--- | :--- | :---: | :--- |
| `-auto-divert-burst` | `int` (`0..10000`) | `0`（关闭） | 单 IP 滑动窗口突发请求阈值；非法范围启动即退出码 `2` |
| `-auto-divert-window` | `duration` (`1s..5m`) | `10s` | 双窗线性衰减滑动窗口时长 |
| `-auto-divert-ttl` | `duration` (`1s..1h`) | `60s` | 触发自动分流后的锁存持续时间 |
| `ProxyConfig` 可选字段 | `AutoDivertBurst`, `AutoDivertWindow`, `AutoDivertTTL`, `BurstTracker` | `0`/`10s`/`60s`/`nil` | Go 嵌入接口配置；未启用时零分配零开销 |
| `GET /edge/stats` JSON | `auto_diverts` (`uint64`)、`burst_tracked_ips` (`int`) | `0` / `0` | 追加于既有 `Stats` 末尾，100% 向后兼容旧消费端 |
| Edge Metric `#16` | `ouroboros_edge_auto_diverts_total` (`counter`) | — | 经 Per-IP 突发检测自动分流至诱饵池的累计请求数 |
| Edge Metric `#17` | `ouroboros_edge_burst_tracked_ips` (`gauge`) | — | 当前 `BurstTracker` 惰性清理后的活跃跟踪 IP 桶数（`<= 4096`） |
| Prometheus 告警 | `OuroborosEdgeAutoDivertBurst` (`warning`) | — | `increase(ouroboros_edge_auto_diverts_total[5m]) > 0` 即刻告警 |
| 原生 Fuzz / 微基准 | `FuzzEdgeBurstTracker` (Fuzz #25) / `BenchmarkEdgeBurstObserve` | — | 验证 LRU 双向链不变量；v8.1.0 实测 **`33.47 ns/op, 0 B/op, 0 allocs/op`** |

启用示例（生产建议先设置较宽松阈值并配合 `-allowlist` 与 `-max-divert-ips`）：

```bash
./ouroboros-edge serve \
  -listen 0.0.0.0:8000 \
  -origin http://127.0.0.1:9000 \
  -decoy http://127.0.0.1:8080 \
  -plan ./out/defense \
  -allowlist 127.0.0.1/32,10.0.0.0/8 \
  -auto-divert-burst 60 \
  -auto-divert-window 10s \
  -auto-divert-ttl 60s \
  -max-divert-ips 50 \
  -admin 127.0.0.1:8001
```

---

## 4. 支柱三：`ouroboros-bridge drift` 策略漂移与覆盖率 CI 审计

随着应用路由与治理工单持续迭代，线上生效的 `defense-plan.json` 极易与最新的 `scenario.json`（含 `custom_lures` 高价值诱饵）和 `governance.json`（工单修复/退场记录）产生漂移：高危接口可能遗漏防线、同路径可能同时挂接互相冲突的 `virtual_patch` 与 `shadow_divert` 规则，或已修复漏洞的旧规则滞留未退场。

v5.2.0 在 `internal/bridge/drift.go` 与 `cmd/ouroboros-bridge/main.go` 提供离线零依赖的 **`ouroboros-bridge drift`** 策略漂移与覆盖率审计命令。

### 4.1 架构隔离与安全读取边界

- **严格无环 Import DAG**：`internal/bridge/drift.go` 仅导入 Go 标准库与 `internal/scene`，**严禁导入 `internal/edge`**，局部定义 `maxDriftPlanBytes = 8 << 20`（`8 MiB`）与 Edge 策略上限保持镜像对齐；
- **防符号链接与 TOCTOU 读取**：`AnalyzeDrift` 对 `-plan`（支持直接指向 `defense-plan.json` 或 `ouroboros-bridge compile` 输出目录）、`-scenario`（上限 `scene.MaxConfigBytes = 32 KiB`，经 `scene.Compile` 全量编译校验）与可选 `-governance`（复用 `LoadGovernanceFile` + `ValidateGovernance`）全部执行 `os.Lstat` 拒符号链接 + `os.SameFile` 防竞争替换 + 有界读 + 严格 UTF-8 校验；
- **程序化入口**：除文件级 `AnalyzeDrift(planPath, scenarioPath string, opts DriftOptions)` 外，同步导出无磁盘 I/O 的 `AnalyzeDriftBytes(planRaw, scenarioRaw, govRaw []byte, now time.Time) (*DriftReport, error)` 与确定性人类可读渲染 `(*DriftReport).FormatText() string`。

### 4.2 四项确定性审计规则

1. **高价值路由集合与非根 `/` 覆盖率判定**：
   - 高价值路由集合 = `world.CustomLures()` 全部规范化路径 ∪ 计划中活跃非隔离且严重级别为 `critical`/`high`、尚未受活跃 `virtual_patch`/`shadow_divert` 保护的 finding 路径；
   - **覆盖匹配（`ruleCoversRoute`）**：仅当活跃 `virtual_patch` 或 `shadow_divert` 规则路径为**非根路径**（`rulePath != "/"`）且满足精确相等或干净段边界前缀（`routePath == rulePath || strings.HasPrefix(routePath, rulePath+"/")`）时计为已覆盖；
   - **根路径 `/` 严禁计入覆盖**：若策略包含指向 `"/"` 的宽泛规则，不仅不计覆盖（杜绝虚假 100% 覆盖率），还会在 `warnings` 中显式发出告警；
   - **高危风险标定（`high_risk`）**：所有未覆盖的 `critical`/`high` finding 端点，以及 `IssueToken == true` 或路径/分类词法分词命中 `driftHighRiskTokens` 敏感词集（`admin`、`auth`、`backup`、`config`、`consul`、`credentials`、`etcd`、`iam`、`jwks`、`k8s`、`kube`、`oauth`、`payment`、`rbac`、`secret`、`secrets`、`settlement`、`token`、`vault` 等 55 项）的未覆盖 `custom_lure` 均标记 `high_risk = true`。
2. **`virtual_patch` 与 `shadow_divert` 重叠冲突检测**：
   - 扫描同一规范化路径是否同时存在活跃 `virtual_patch` 与 `shadow_divert` 规则；
   - 由于 `ouroboros-edge` Stage 2 `virtual_patch` 优先于 Stage 3 `shadow_divert` 拦截请求，重叠会导致诱捕分流被虚拟补丁短路失效；审计将其精确输出至 `overlapping_rules` 并记录告警。
3. **治理滞留规则审计（`fixed` / `retired` / `expired`）**：
   - 当提供 `-governance` 时，对 `defense-plan.json` 中每一条仍活跃的 finding 复用 `evaluateFindingRetirement(f, gov, now)`；
   - 凡治理状态已为 `fixed`、`retired` 或已超过 `expires_at`（`expired`）但仍残留在活动防御计划中的规则，全部记录至 `stale_governance_rules`（含 `finding_id`、`rule_ids`、`governance_status`、`reason`）。
4. **严重漂移判定与 CI 退出码契约**：
   - `has_critical_drift = len(stale_governance_rules) > 0 || 存在任意 high_risk == true 的 uncovered_endpoints`；
   - 若计划的 `token_prefix` 与场景编译出的 `world.TokenPrefix()` 不一致，写入 `warnings` 提醒操作者核对；
   - 所有输出切片初始化为非 `nil` 空数组 `[]` 且严格确定性排序，适合 CI 黄金文件比对。

### 4.3 `ouroboros-drift-v1` Schema 与退出码契约

| JSON 字段 | 类型 | 含义 |
| :--- | :--- | :--- |
| `schema_version` | `string` | 固定为 `"ouroboros-drift-v1"` |
| `analyzed_at` | `string` | RFC 3339 UTC 审计时间戳 |
| `plan_path` / `scenario_path` / `governance_path` | `string` | 解析后的磁盘路径（`AnalyzeDriftBytes` 时省略） |
| `run_id` / `world_id` / `token_prefix` | `string` | 计划运行 ID、场景确定性世界指纹与令牌前缀 |
| `has_critical_drift` | `bool` | 是否存在严重漂移（存在滞留治理规则或高危未覆盖端点） |
| `active_findings` / `virtual_patch_count` / `shadow_divert_count` / `quarantined_count` | `int` | 活动 finding 数、VP/SD 规则数与隔离 finding 数 |
| `high_value_routes_total` / `high_value_covered` / `coverage_pct` | `int` / `int` / `float64` | 高价值路由总数、受非根规则覆盖数与覆盖百分比（保留两位小数） |
| `uncovered_endpoints` | `[]DriftUncoveredEndpoint` | 未覆盖端点列表（`path`, `source`, `severity`, `high_risk`, `reason`） |
| `overlapping_rules` | `[]DriftOverlap` | 同路径 VP+SD 冲突列表（`path`, `virtual_patch_rule_ids`, `shadow_divert_rule_ids`, `reason`） |
| `stale_governance_rules` | `[]DriftStaleRule` | 治理已 `fixed`/`retired`/`expired` 的滞留规则列表（`finding_id`, `rule_ids`, `governance_status`, `reason`） |
| `warnings` | `[]string` | 规范化去重排序后的非阻断告警（如根 `/` 规则、`token_prefix` 不一致、VP+SD 重叠汇总） |

**标准退出码**：
- **`0`**：无严重漂移（`has_critical_drift == false`，允许仅含中低风险未覆盖诱饵或提示性 `warnings`）；
- **`1`**：检测到严重漂移（存在高危未覆盖端点或治理 `fixed`/`retired`/`expired` 滞留规则），直接阻断 CI 发布；
- **`2`**：命令行参数缺失/非法、文件不存在、命中符号链接、超过体积上限、JSON 解析或 `scene.Compile` 失败。

### 4.4 真机实测 CLI 样例与 CI/CD 集成示例

以下为本仓库内置样本 `internal/bridge/testdata/sample.bundle.json` 经 `ouroboros-bridge compile` 生成产物后，真实运行 `ouroboros-bridge drift` 捕获的完整输出（退出码 `1`）：

```bash
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json -out ./out/defense
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json
```

文本输出实测样例：

```text
Policy Drift Audit: CRITICAL DRIFT DETECTED
  run_id=zhuyin-tr1-a1b2c3d4 · world=e21d69b916bd22a9 · token_prefix=shop · analyzed_at=2026-12-31T06:09:27Z
  plan: ./out/defense/defense-plan.json
  scenario: ./out/defense/scenario.json
  rules: active_findings=5 virtual_patch=1 shadow_divert=2 quarantined=1
  coverage: 2/4 high-value routes covered (50.00%)
  uncovered endpoints (2):
    - [HIGH-RISK] /checkout/redeem (source=plan_finding severity=high): active high finding(s) [VULN-06] (code_fix_mandatory) have no active non-root virtual_patch or shadow_divert coverage
    - [HIGH-RISK] /internal/fetch (source=plan_finding severity=high): active high finding(s) [VULN-05] (choke_point_cut) have no active non-root virtual_patch or shadow_divert coverage
```

GitHub Actions / CI 门禁流水线集成示例（串联 `preflight` + `drift` + `doctor` + `ouroboros-sim -compare`）：

```yaml
- name: Ouroboros v8.1.0 Defense Policy Gate
  run: |
    ./ouroboros-bridge preflight -dir ./out/defense -governance ./governance.json -json > preflight.json
    ./ouroboros-bridge drift \
      -plan ./out/defense/defense-plan.json \
      -scenario ./out/defense/scenario.json \
      -governance ./governance.json \
      -json > drift.json
    ./ouroboros doctor -scenario ./out/defense/scenario.json -plan ./out/defense/defense-plan.json -dir ./out/defense
    ./ouroboros-sim -gauntlet -scenario ./out/defense/scenario.json
```

---

## 5. 全量验证、Fuzz 目标与性能摘要

- **单元与竞态回归**：`go test -race -count=1 ./...` 覆盖全部 **40/40** Go 包（含 `internal/site/secrets_plane_test.go`、`internal/edge/burst_test.go`、`internal/bridge/drift_test.go`、`internal/adversary/` `cloud_pivot` 演练验证及 `cmd/ouroboros/main_test.go` 端到端 78 族 Doctor + `T1555.006` 取证测试）；
- **核心原生 Go Fuzz 目标（全仓 50 个，跨 31 包）**：
  - `FuzzEdgeBurstTracker`（Fuzz #25，`internal/edge/fuzz_test.go`）：模糊测试随机 IP、窗口推进与 LRU 淘汰序列，持续断言双向链表与哈希表严格一致；
  - `FuzzSecretsPlaneRequest`（Fuzz #26，`internal/site/fuzz_test.go`）：模糊测试 12 条 Vault/Consul/etcd 路由的方法、子路径穿越、超界 JSON 与非法 Base64，断言零崩溃、零输入反射与零 OpSec 5 词泄露；
- **核心微基准真机实测（v8.1.0 全仓 31 包 81 项）**（完整数据详见 [量化性能基准报告](benchmarks.md)）：
  - `BenchmarkEdgeBurstObserve-4`：**`33.47 ns/op`、`0 B/op, 0 allocs/op`** 稳态零堆分配热路径；
  - `BenchmarkSiteSecretsPlane-4` 与 `BenchmarkBridgeDrift-4` 完整实测详见 [量化性能基准报告](benchmarks.md)；
- **`ouroboros-sim v8.1.0` 回归与演练验证**：**35 项专项快测**（含 `-secrets-plane=true`、`#32 -nats`、`#33 -registry`、`#34 -modbus` 与 `#35 -navigator`）全开实测 `1,664` 请求 `0` 失败、**`352.35 ms` / `4,722.61 req/s`**、`signal_recall = 1.0`、`correlation_accuracy = 1.0`、**`avg_est_adcr = 4,581.67×`**、`secrets_plane_checks_passed = 16/16`；`-gauntlet`（`v8.1.0` Grade **`A+`** / **`110.35 ms`**，**15/15** 解耦线缆诱饵 + C9 OCI Registry v2 / **33** 实兑通道 / **13** ATT&CK / `359` 条离线取证 `0` 错误）中 `cloud_pivot` 原型同步实网演练 Vault/Consul/etcd + Search + C9 OCI Registry v2 全链路与 `T1555.006`/`T1530` 离线取证核验。

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, `-nats-listen` `:4222`, Channel 40 `ChannelNATS` `"nats"`, 8 KiB/64 KiB 先检后配防 OOM, 5 品牌主题, `CONNECT`/`PUB`/`HPUB` `clear()` 清零零扇出, `T1213`+`T1078` 零 `T1530`, Timeline `collection`, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530`+`T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块内置 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo`）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS`）与零重构虚拟补丁/主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵、C7 合成 Search 集群诱饵与第 14 项 ATT&CK `T1530`**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 共 16 路）** + C9 OCI Registry v2 对抗演练场（`cloud_pivot` 端到端实测）与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- 全量 **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet`（15/15）实测详见 [量化性能基准报告](benchmarks.md)。
- Edge 四阶段管线、远程签名策略拉取、`Authorization: ApiKey` 提取、16 节点一致性哈希池、L3/L4 Tarpit 与 **20 族** OpenMetrics 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- `ouroboros-bridge` `compile`/`diff`/`preflight`/`drift`/`mitigate`/`sign-bundle`/`verify-bundle`/`feedback` 与 `ouroboros-sim` **35 项快测**完整命令参考详见 [Bridge 与 Sim 指南](bridge.md)。
- 离线取证 **14 项 MITRE ATT&CK（含 `T1555.006` 与 `T1530`）**、**31 规范协议**、**13 格式导出（含 `attack-navigator` 与 `sarif`）**与联邦裁决网详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- **78 Core (84 序列) + 20 Edge (20 序列) = 98 族（104 序列）** OpenMetrics、Console UI **`OUROBOROS v8.1`**（23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + 27 协议卡 + 31 规范协议图谱）、**49 条 Prometheus 告警（29+10+10）**与 **Doctor 78 族**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **42 通道 HoneyToken**、C1..C9 全路由契约与因果状态机详见 [欺骗面与因果循环设计](deception-design.md)。
- 安全边界、OpSec 零泄露与全仓 **50 个原生 Go `func Fuzz*`（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
