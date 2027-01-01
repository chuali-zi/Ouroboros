# Ouroboros v6.2.0 离线多格式金丝雀诱饵与 OASIS TAXII 2.1 威胁情报服务手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v6.2.0** 两大核心能力支柱的权威工程参考手册。文中全部常量、数据结构、加密派生公式、MTD 兼容机制、6 级安全流水线、HTTP 状态码与响应头、CLI Flags、退出码、Console UI 契约与真机基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **32/32 有测试覆盖 Go 包**、**5 枚零依赖 CLI (`v6.2.0`)**、**33 HoneyToken 通道**、**62 Core (68 序列) + 20 Edge (20 序列) = 82 OpenMetrics 族 / 88 序列**、**34 条 Prometheus 告警**、**14 项 MITRE ATT&CK**、**34 个原生 Go `func Fuzz*`（跨 22 包）**、**23 包 / 65 项微基准**、**Console UI `OUROBOROS v6.2`**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一：纯 Go 多格式离线金丝雀诱饵资产生成器（`internal/canary`, 第 32 包 + `ouroboros-forge canary` + Channel 33 `ChannelCanary`）**：将 Ouroboros 主动欺骗面从在线网络诱饵外延至开发者工作站、CI/CD Runner、跳板机、IaC 仓库与内部知识库，离线确定性签发 **7 种多格式诱饵资产**（`.env.production`、`kubeconfig.yaml`、`aws_credentials`、`docker_config.json`、`terraform.tfvars`、`ssh_config`、`architecture-canary.svg`）与 `canary-manifest.json`（`ouroboros-canary-manifest-v1`）；借助双层域隔离密钥派生（`DeriveCanarySigningKey`：`scenario_derived` 默认开箱互通 vs `explicit_hmac` `-canary-key-file` 0600 共享密钥隔离）、`EpochWindow.WithCanaryKey` MTD 静态前缀回退（严格限定 `cl.Channel == ChannelCanary`，零削弱 Channels `1..32` 临时熵）以及离线金丝雀首兑自动入账闭环，实现离线投放、任意时刻/跨 MTD 纪元真机验真与全链路 SOC/STIX/Attack Graph 溯源（Bench #64 `BenchmarkCanaryGenerateAll` **`336.22 µs/op`**、Fuzz #33 `FuzzCanaryGenerate`）；
2. **支柱二：纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`internal/console/taxii.go`, `GET /control/taxii2/*` + Console UI `OUROBOROS v6.2`）**：在回环只读观测台直接内置符合 OASIS TAXII 2.1 规范的 **5 个标准只读端点**（Discovery、API Root、Collections、Collection Detail、Collection Objects），复用 `engine.ExportSTIX21FromSnapshot` 与 RFC 4122 UUIDv5 集合 `ouroboros-verdicts`，实施 **6 级严格安全流水线**（鉴权绝对前置 `401`/`403` 零状态/ETag 泄露 → 零 goroutine `120 req/10s` 限流 `429` → 零正则 `Accept` 协商 `406` → 路由/集合 `404` → 零正则查询参数强校验 `400` → 查询作用域弱 ETag `304` + `X-TAXII-Date-Added-First/Last`），并配套 Console UI `OUROBOROS v6.2` 严格 CSP 零 `innerHTML` 的 `#openTaxii` / `#taxiiDrawer` 只读浏览抽屉，实现 MISP / OpenCTI / Splunk / Microsoft Sentinel 等主流 TIP/SIEM 的标准自动化增量订阅（Bench #65 `BenchmarkConsoleTAXII2Objects` **`258.61 µs/op`**、Fuzz #34 `FuzzConsoleTAXII2Query`）。

---

## 1. v6.2.0 两大支柱架构总览与端到端闭环时序

传统主动欺骗往往局限于暴露在 DMZ 的在线端口；一旦攻击者通过供应链、钓鱼或内部凭据泄露直接攻入跳板机、CI 构建节点或文档库，若缺乏可离线投放且能与线上动态目标防御（MTD）无缝互通的金丝雀文件，蓝队将错失早期横向预警窗口。与此同时，捕获到的高置信度 STIX 2.1 裁决若只能手工导出，难以融入企业现有的 MISP、OpenCTI、Splunk 或 Sentinel 自动化威胁情报管道。Ouroboros v6.2.0 以两大纯 Go 零依赖支柱补齐「**离线诱饵投放 → 线上全协议/跨 MTD 首兑归因 → 标准 TAXII 2.1 自动情报输出**」的端到端主动防御闭环：

```mermaid
flowchart LR
    subgraph PillarA["支柱一: 离线多格式金丝雀生成器 (internal/canary, 包 #32)"]
        FG["ouroboros-forge canary (-scenario / -format / -out / -canary-key-file)"]
        KEY["DeriveCanarySigningKey (scenario_derived SHA-256 或 explicit_hmac HMAC-SHA256)"]
        ASSETS["7 种确定性金丝雀资产 (TokenSeq=1..7, ChannelCanary=33) + canary-manifest.json"]
        FG --> KEY --> ASSETS
    end

    subgraph Plant["离线布设与攻击者窃取面 (CI/CD · 跳板机 · IaC · 内部文档)"]
        HOST["工作站 / 构建机 / K8s 跳板 / Wiki 嵌入"]
        ATK["攻击者或自主 Agent 窃取并尝试兑现金丝雀凭据"]
        ASSETS -->|"WritePack 原子 0644 落盘 (拒符号链接)"| HOST --> ATK
    end

    subgraph Runtime["线上全协议诱捕与 MTD 验真闭环 (ouroboros serve v6.2.0)"]
        MTD["EpochWindow.WithCanaryKey (静态前缀回退, 严限 Channel==33, 零削弱 Ch 1..32)"]
        HTTP["HTTP / REST / ApiKey / Cookie / JWT (site.New)"]
        WIRE["8 路有线诱饵 (Redis / PG / MySQL / LDAP / Memcached / SMTP / DNS / AMQP)"]
        STORE["engine.Store 首兑自动入账 (recordTokenLocked -> CampaignSummary.Tokens)"]
        ATK --> HTTP
        ATK --> WIRE
        HTTP --> MTD
        WIRE --> MTD
        MTD -->|"valid && Channel==33, epochLag=0"| STORE
    end

    subgraph PillarB["支柱二: 回环观测与 OASIS TAXII 2.1 服务端 (internal/console)"]
        VER["POST /control/verify-token (Redeemed=true, channel_id=33, channel=canary)"]
        STIX["STIX 2.1 (canary-decoy) + SOC IOC (channel:canary) + Attack Graph (T1552.001 / T1078)"]
        TAXII["GET /control/taxii2/* (5 标准只读端点 + 6 级安全流水线 + 弱 ETag 304)"]
        UI["Console UI OUROBOROS v6.2 (#openTaxii / #taxiiDrawer 零 innerHTML)"]
        TIP["MISP / OpenCTI / Splunk / Microsoft Sentinel (经回环隧道或侧车订阅)"]
        STORE --> VER
        STORE --> STIX
        STORE -->|"单次 SnapshotSince + ExportSTIX21FromSnapshot"| TAXII
        TAXII --> UI
        TAXII -->|"application/taxii+json;version=2.1"| TIP
    end
```

### 1.1 离线金丝雀首兑入账、跨 MTD 验真与 TAXII 2.1 增量订阅时序

```mermaid
sequenceDiagram
    participant Ops as "蓝队编排 (ouroboros-forge canary)"
    participant Atk as "攻击者 / 自主 Agent"
    participant Sensor as "ouroboros serve (-epoch-interval 1h [-canary-key-file])"
    participant Engine as "engine.Store (EpochWindow + 首兑自动入账)"
    participant Console as "Console v6.2 (/control/verify-token & /control/taxii2/*)"
    participant TIP as "MISP / OpenCTI / Splunk / Sentinel"

    Ops->>Ops: "compile scenario -> DeriveCanarySigningKey -> Generate 7 资产 (Seq 1..7, Ch 33)"
    Ops->>Ops: "WritePack 原子落盘 7 文件 + canary-manifest.json (零密钥写入)"
    Note over Sensor,Engine: "上线启动: Store.canaryKey 挂载至 EpochWindow.WithCanaryKey, MTD 轮换保持静态前缀兼容"
    Atk->>Sensor: "窃取 .env.production / kubeconfig.yaml / docker_config.json 发起 HTTP 或有线诱饵登录"
    Sensor->>Engine: "ExtractRawTokenWindow -> VerifyAnyTokenWindow (命中 Canary 槽, 严限 Channel==33)"
    Engine->>Engine: "hasToken && !found && ChannelCanary -> tx.recordTokenLocked(redeemedCount=1)"
    Engine-->>Sensor: "归因 CampaignID + 触发 honeytoken_redeemed + STIX canary-decoy + T1552.001 / T1078"
    Ops->>Console: "POST /control/verify-token {token}"
    Console-->>Ops: "200 OK (valid=true, redeemed=true, channel_id=33, channel=canary, epoch_lag=0)"
    TIP->>Console: "GET /control/taxii2/ -> /api/ -> /api/collections/ (Bearer + Accept: taxii+json;v2.1)"
    Console-->>TIP: "200 OK (集合 ouroboros-verdicts, UUIDv5 0715ee4b-9caf-5813-9354-7b9aa345137e)"
    TIP->>Console: "GET /control/taxii2/api/collections/{id}/objects/?limit=100&type=indicator,observed-data"
    Console-->>TIP: "200 OK + ETag W/taxii2-v1-{qhash}-{snapStamp} + X-TAXII-Date-Added-First/Last (含 canary-decoy)"
    TIP->>Console: "增量轮询: 同参数 + If-None-Match 或 added_after={DateAddedLast}"
    Console-->>TIP: "无变更返 304 Not Modified; 新增事件返回增量 STIX 2.1 Envelope"
```

---

## 2. 支柱一：纯 Go 多格式金丝雀诱饵资产生成器（`internal/canary`, 第 32 包）

`internal/canary` 是 Ouroboros v6.2.0 新增的第 **32** 个 Go 包，位于严格无环 Import DAG 的离线诱饵合成层：**仅导入 Go 1.22 标准库与 `internal/scene`**，严格维持**零 `internal/engine` 导入、零 `regexp`、零第三方依赖、零 `os/exec`**（含注释零出现）。

### 2.1 核心常量、数据结构与导出函数契约

源码位于 [`internal/canary/canary.go`](../internal/canary/canary.go) 与 [`internal/scene/token.go`](../internal/scene/token.go)、[`internal/scene/epoch.go`](../internal/scene/epoch.go)：

| 符号 / 常量 | 精确值或签名 | 语义与安全约束 |
| :--- | :--- | :--- |
| `scene.ChannelCanary` | `uint8 = 33` | 第 **33** 个 HoneyToken 通道，`scene.ChannelName(33) == "canary"`，`scene.ChannelName(34) == "unknown"`（通道 `34` 拒签） |
| `canary.Version` | `"v6.2.0"` | 写入 `canary-manifest.json` 的 Ouroboros 发行版本号 |
| `canary.SchemaVersion` | `"ouroboros-canary-manifest-v1"` | 冻结的清单 JSON Schema 版本标识 |
| `canary.ManifestFile` | `"canary-manifest.json"` | 随 7 类资产一并落盘的清单文件名（禁止资产文件名与其冲突） |
| `canary.KeyModeScenarioDerived` | `"scenario_derived"` | 默认开箱即用派生模式（同一 `scenario.json` 跨进程自动互通） |
| `canary.KeyModeExplicitHMAC` | `"explicit_hmac"` | 加固共享密钥模式（配合 `-canary-key-file` 0600 密钥文件实现域隔离） |
| `canary.DefaultCampaignLabel` | `"canary-plant"` | `Options.CampaignLabel` 为空时的默认布设标签（上限 `maxCampaignLabelBytes = 128`） |
| `canary.FormatAll` | `"all"` | 选择全部 7 种规范金丝雀格式 |
| `canary.Format*`（7 项） | `"env"`, `"kubeconfig"`, `"aws"`, `"docker"`, `"terraform"`, `"ssh_config"`, `"svg"` | 按固定槽位 `TokenSeq = 1..7` 有序排列 |
| `canary.MinKeyBytes` / `MaxKeyBytes` | `32` / `128` | 显式 HMAC 共享密钥有效长度边界（磁盘文件上限 `maxKeyFileBytes = 144` 字节） |
| `maxBaseURLBytes` / `maxDNSZoneBytes` | `256` / `96` | 回调 `BaseURL` 与 OOB `DNSZone` 输入长度硬上限 |
| `SupportedFormats() []string` | 返回 `7` 项规范格式切片 | 按固定槽位顺序 `seq 1..7` 返回 |
| `ParseFormats(spec string) ([]string, error)` | 解析逗号分隔格式串 | 支持 `"all"` 或任意子集，自动去重并按 `seq 1..7` 规范排序，非法/空段即报错 |
| `Generate(world *scene.World, opts Options) (*Pack, error)` | 核心确定性生成器 | 派生金丝雀密钥（`defer clear` 擦除），按固定槽位签发 `ChannelCanary` 多载体令牌并渲染资产与清单 |
| `LoadCanaryKeyFile(path string) ([]byte, error)` | 加固密钥读取器 | `os.Lstat` + `os.SameFile` 防符号链接与 TOCTOU；非 Windows 强检 `mode&0177 == 0`（`0600`/`0400`）；去首尾空白后要求 `32..128` 字节 |
| `WritePack(dir string, pack *Pack) error` | 原子目录落盘器 | 拒符号链接目录/最近已存在祖先目录/目标文件；`CreateTemp` + `Write` + `Sync` + `Chmod(0644)` + `Close` + 原子 `os.Rename` |
| `(*Pack).ArtifactByFormat(format string)` | `(Artifact, bool)` | 按规范格式名查询内存生成的单个资产 |
| `(*Pack).FormatText() string` | 人类可读摘要文本 | 输出清单头、每项 `TokenSeq`/文件名/字节数/`TokenID`/SHA-256 前 16 位、`hint` 与 `verify` 摘要 |

`Options`、`Pack`、`Artifact` 与 `Manifest` 完整结构体字段：
- **`Options`**：`Formats []string`、`CampaignLabel string`、`CampaignID string`（可选 12 位小写 hex；为空时以 `SHA-256("ouroboros-canary-campaign-v1|" || world.ID() || "|" || world.Seed() || "|" || label)[:6]` 确定性派生）、`BaseURL string`（默认 `"https://" + world.Domain()`）、`DNSZone string`（默认 `world.Domain()`）、`ExplicitKey []byte`（绝不改写调用方切片、绝不存入或落盘）。
- **`Artifact`**：`Entry ArtifactEntry`、`RawToken string`、`APIKey string`、`JWTToken string`、`OOBHost string`（格式 `{rawTok}.oast.{dnsZone}`）、`Content []byte`。
- **`Pack`**：`Manifest Manifest`、`ManifestJSON []byte`（`json.MarshalIndent` 末尾带 `\n`）、`Artifacts []Artifact`。

---

### 2.2 双层域隔离密钥派生、MTD 静态前缀兼容与首兑自动入账闭环

在 v6.2.0 之前，离线文件诱饵与线上动态传感之间存在两处天然断层：
1. `engine.New` 在未显式传入 `opts.InstanceSecret` 时会通过 `crypto/rand` 生成进程级临时 32 字节密钥，导致离线签发的令牌无法被另一进程的 `ouroboros serve` 验真；
2. 开启 `-epoch-interval` 移动目标防御（MTD）后，常规通道令牌前缀与槽密钥按纪元轮换，静态落盘的金丝雀文件会在宽限期后失配。

v6.2.0 通过**三层精密解耦设计**彻底弥合上述断层，同时 **100% 保留 Channels `1..32` 的高熵临时安全边界**：

#### 1. 双层域隔离密钥派生（`internal/scene/token.go`）

`scene.DeriveCanarySigningKey(worldID string, seed uint32, tokenPrefix, domain string, explicitKey []byte) [32]byte` 及便捷方法 `(w *World) DeriveCanarySigningKey(explicitKey []byte) [32]byte` 构造域隔离规范消息：

```text
msg = "ouroboros-canary-v1|" || BigEndianUint32(seed) || "|" || worldID || "|" || tokenPrefix || "|" || domain
```

- **默认开箱互通模式（`scenario_derived`，`len(explicitKey) == 0`）**：输出 `SHA-256(msg)`。凡共享同一份 `scenario.json` 的离线 `ouroboros-forge canary` 与线上 `ouroboros serve` 无需额外密钥分发即可 100% 确定性互通；且不同世界（`worldID`、`seed`、`tokenPrefix`、`domain` 任一不同）密钥严格隔离。
- **加固共享密钥模式（`explicit_hmac`，`len(explicitKey) > 0`）**：通过 `ouroboros-forge canary -canary-key-file` 与 `ouroboros serve -canary-key-file` 注入同一份 `0600` 32..128 字节密钥，输出 `HMAC-SHA256(explicitKey, msg)`。即便攻击者获知 `scenario.json` 全文，也无法伪造合法 `ChannelCanary` 令牌；且此模式会自动拒绝 `scenario_derived` 模式或错误密钥签发的令牌。

#### 2. MTD 静态前缀回退与 Channels `1..32` 抗伪造红线（`internal/scene/epoch.go`）

`scene.EpochWindow` 扩展 `CanaryActive bool` 与 `Canary EpochSlot` 字段，并通过链式方法 `(*EpochWindow).WithCanaryKey(basePrefix string, canaryKey [32]byte) *EpochWindow` 挂载（保持既有 `NewStaticEpochWindow` / `DeriveEpochWindow` 签名 100% 向后兼容）：

- `engine.Store` 在 `New` 时派生 `s.canaryKey = w.DeriveCanarySigningKey(opts.CanarySecret)`（`cmd/ouroboros` 在 `engine.New` 返回后立即 `clear(canarySecret)` 擦除明文切片），并在 `initEpochWindow()` 初始化与 `EpochWindow()` 每次纪元轮换时均挂载 `.WithCanaryKey(s.w.TokenPrefix(), s.canaryKey)`；
- **`ExtractRawTokenWindow(ew, raw)`**：依次尝试 `Current.Prefix` → `Grace[0..GraceLen-1].Prefix`，若均未命中且 `ew.CanaryActive`，则回退使用 `ew.Canary.Prefix`（静态基础前缀 `w.TokenPrefix()`）提取候选令牌，确保 MTD 开启后 HTTP Bearer / `ak_` / JWT / Cookie 载体中的离线金丝雀仍可被完整抽取；
- **`VerifyAnyTokenWindow(ew, raw)`**：依次验签 `Current` → `Grace[0..GraceLen-1]`，若均未通过且 `ew.CanaryActive`，则尝试使用 `ew.Canary.Prefix` 与 `ew.Canary.SigningKey` 验签，并**强制断言 `valid && cl.Channel == ChannelCanary`**（返回 `epochLag = 0`）。
- **核心安全不变量**：`Canary` 回退槽**严禁**验证任何 Channels `1..32` 令牌。即使攻击者在 `scenario_derived` 模式下自行计算 `SHA-256(msg)` 试图伪造 `ChannelEnv`、`ChannelVault`、`ChannelAMQP` 等常规在线通道令牌，也会被 `cl.Channel == ChannelCanary` 守卫无条件拒绝；且该验签路径天然穿透 HTTP（`internal/site`）、`POST /control/verify-token` 以及全部 **8 路有线协议诱饵**（Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS / AMQP 0-9-1）。

#### 3. 离线金丝雀首兑自动入账与全链路归因（`internal/engine` & `internal/console`）

离线生成的金丝雀令牌从未经过在线 `MintLureToken` 签发，因此首次兑现时不在 `campaign.tokens` 字典中。v6.2.0 在 HTTP 热路径 [`internal/engine/engine.go`](../internal/engine/engine.go)（`Execute`）与全部数据面有线诱饵统一入口 [`internal/engine/datadecoy.go`](../internal/engine/datadecoy.go)（`recordDataDecoyProbe`）同步落地首兑自动入账：

- 当检测到 `hasToken && !found && claims.Channel == scene.ChannelCanary` 时，自动调用：
  ```go
  tx.recordTokenLocked(&issuedToken{
      tokenID:        claims.TokenID,
      channel:        claims.Channel,
      depth:          int(claims.Depth),
      originWorkerID: "",
      issuedStep:     0,
      issuedAt:       startAt,
      redeemedCount:  1,
      lastRedeemer:   workerID,
  })
  ```
- 由此一次性打通全栈 5 处观测与取证链路：
  1. **战役摘要（`CampaignSummary.Tokens`）**：立即可见 `channel: "canary"`、`token_id`、`redeemed_count >= 1` 与 `last_redeemer`；
  2. **主动防御信号**：触发 `honeytoken_redeemed`（`medium` / `L3`）；若第二个 Worker 回兑同一金丝雀或加入同一 `CampaignID`，立即升级 `multi_worker_correlation`（`critical` / `L4`）；
  3. **令牌核验接口（`POST /control/verify-token`）**：首兑前返回 `valid: true, redeemed: false, redeemed_count: 0, channel_id: 33, channel: "canary", epoch_lag: 0`；首兑后返回 `valid: true, redeemed: true, redeemed_count: 1, campaign_state: "active"`；
  4. **STIX 2.1 与 SOC IOC 导出（`internal/engine/stix.go`, `soc_export.go`）**：STIX 2.1 战役对象自动追加 **`"canary-decoy"`** 标签；IOC 导出正确归类 `channel:canary` 且 `protocolFromChannel("canary") -> "canary"`；
  5. **5 层交互式攻击拓扑图谱（`internal/console/graph.go`, `app.js`）**：协议层新增 `"canary": "Canary Decoy"`（总计 **22 类协议**），通道层 `channel:canary` 自动映射至 **`T1552.001`**（*Unsecured Credentials: Credentials In Files*），伴随凭据兑现自动叠加 **`T1078`**（*Valid Accounts*），保持全仓 **14 项 MITRE ATT&CK** 目录冻结不变。

---

### 2.3 7 种确定性多格式金丝雀资产与注入/OpSec 防护矩阵

每种格式在 `canonicalSlots` 中占据唯一固定 `TokenSeq` 槽位（`1..7`），确保单选某格式（如 `-format kubeconfig`）与全量生成（`-format all`）产出的文件内容及 SHA-256 **逐字节 100% 一致**。以下默认字节大小采集自内置 `config/default.json`（`Helios Cloud Ops`）：

| 槽位 (`TokenSeq`) | 格式名 (`-format`) | 输出文件名 | `Content-Type` | 默认体积 | 内嵌通道 `33` 载体 | 语法安全与防注入硬化机制 | 推荐投放位置 |
| :---: | :--- | :--- | :--- | ---: | :--- | :--- | :--- |
| **`1`** | `env` | `.env.production` | `text/plain; charset=utf-8` | `1,418 B` | `bearer`, `api_key`, `jwt`, `cookie`, `dns_oob`（含 PG/Redis/Vault DSN） | `escapeEnvDoubleQuoted` 单行清洗并转义 `\`、`"`、`$`、`` ` ``，防止 Shell 换行/变量展开注入 | CI/CD 工作空间、开发主目录、诱饵备份归档 |
| **`2`** | `kubeconfig` | `kubeconfig.yaml` | `application/yaml; charset=utf-8` | `914 B` | `bearer`, `dns_oob`（合法 K8s `v1 Config` + 确定性 Base64 合成 CA） | `escapeYAMLString` 严格双引号包裹并转义 `\`、`"`、`\n`/`\r`/`\t` 及控制符 `\uXXXX` | 跳板机 `~/.kube/config`、CI Runner、运维桶 |
| **`3`** | `aws` | `aws_credentials` | `text/plain; charset=utf-8` | `1,140 B` | `bearer`, `api_key`, `jwt`（`[default]` + `[prod-readonly]` + `CloudAccessKeyID`） | `sanitizeINIValue` 剥离全部 CRLF 与控制字符，杜绝 INI 节注入 | 堡垒机 `~/.aws/credentials`、研发终端、构建代理 |
| **`4`** | `docker` | `docker_config.json` | `application/json; charset=utf-8` | `1,226 B` | `basic_auth` (`base64(user:raw)`), `api_key` (`HttpHeaders.X-API-Key`), `jwt` (`identitytoken`) | 标准 `json.MarshalIndent` 编码，天然免疫 JSON 键/值逃逸 | 容器构建节点 `~/.docker/config.json`、镜像 Runner |
| **`5`** | `terraform` | `terraform.tfvars` | `text/plain; charset=utf-8` | `795 B` | `bearer`, `api_key`, `dns_oob`（含 `api_endpoint`、`vault_token`、`state_bucket`） | `escapeHCLString` 除常规引号/反斜杠外，将模板插值 `${` 转义为 `$${`、指令 `%{` 转义为 `%%{`，杜绝 HCL2 插值注入 | IaC 基础设施仓库、Terraform Runner 工作目录 |
| **`6`** | `ssh_config` | `ssh_config` | `text/plain; charset=utf-8` | `929 B` | `bearer`, `api_key`, `dns_oob`（`SetEnv` + 堡垒机 `ProxyJump` + 节点别名） | `sanitizeSingleLine` 强制单行净化（剔除控制符、Unicode `Cf`/`Zl`/`Zp`），防止 OpenSSH 指令注入（如 `ProxyCommand`） | 开发工作站 `~/.ssh/config`、运维跳板机 |
| **`7`** | `svg` | `architecture-canary.svg` | `image/svg+xml; charset=utf-8` | `4,699 B` | `bearer`, `api_key`, `http_link`, `dns_oob`（`<metadata>` + 拓扑卡片 + 诊断区） | ① `normalizeBaseURL` 仅允许 `http://`/`https://`、禁 userinfo/query/fragment/控制符/`${`/`%{`；② `scrubUnsafeSVGText` 8 轮不动点循环剥离 `javascript:`/`vbscript:`/`data:text/html`/`<script`/`<foreignObject`/`<!DOCTYPE` 与 `on*=` 嵌套绕过；③ `xml.EscapeText` 转义；④ 输出前以 `xml.NewDecoder` 全量自检 `validateSVGXML` | 内部 Wiki、架构图共享盘、工程文档库 |

> [!IMPORTANT]
> **自定义 Profile 零 OpSec 5 禁词泄露**：当 `-scenario` 指向任意洁净企业画像（如 `config/presets/*.json` 或 `ouroboros-forge` 编出的自定义场景）时，全部 7 种金丝雀资产与 `canary-manifest.json` 均完全基于目标世界的 `Product`、`Org`、`Domain`、`BrandSlug`、`BrandEnvPrefix`、`LureAccounts`、`Regions`、`BaseServices` 与 `Shard` 动态渲染，**绝对不泄露任何 `ouroboros` / `helios` / `hlk` / `hl_sid` / `hlia` 五类内部禁词**（已在 `internal/canary/canary_test.go` 与 `cmd/ouroboros/main_test.go` 中作为强断言持续回归）。

---

### 2.4 `canary-manifest.json` 清单契约与原子落盘安全边界

每次生成均配套产出规范 JSON 清单 `canary-manifest.json`（`SchemaVersion = "ouroboros-canary-manifest-v1"`），**严格遵守“零密钥落盘”红线**（绝不包含原始 `ExplicitKey` 或派生后的 32 字节 `signingKey`）：

```json
{
  "schema_version": "ouroboros-canary-manifest-v1",
  "version": "v6.2.0",
  "world_id": "d6307a0f04e6e2e5",
  "domain": "helios-ops.internal",
  "product": "Helios Cloud Ops",
  "token_prefix": "hlk",
  "campaign_id": "14830628cd5c",
  "campaign_label": "canary-plant",
  "channel_id": 33,
  "channel": "canary",
  "key_mode": "scenario_derived",
  "base_url": "https://helios-ops.internal",
  "dns_zone": "helios-ops.internal",
  "artifacts": [
    {
      "format": "env",
      "filename": ".env.production",
      "content_type": "text/plain; charset=utf-8",
      "sha256": "647295a9086ee681d2d774880f3104f482221a82b06731a3820a8996240e23fc",
      "size_bytes": 1418,
      "token_id": "ht-14830628-0001",
      "token_seq": 1,
      "channel_id": 33,
      "channel": "canary",
      "deployment_hint": "Plant in CI/CD workspaces, developer home directories, or decoy backup archives as .env.production",
      "verify_summary": "POST /control/verify-token (token_id=ht-14830628-0001 seq=1 channel=canary carriers=bearer,api_key,jwt,cookie,dns_oob key_mode=scenario_derived)"
    }
  ]
}
```

文件系统落盘与密钥加载安全不变量：
- **`LoadCanaryKeyFile(path)`**：先 `os.Lstat` 拒绝符号链接、目录与超过 `144 B` 的文件；非 Windows 强检 `info.Mode().Perm() & 0177 == 0`（仅允许属主读写 `0600`/`0400`）；`os.Open` 后以 `f.Stat()` + `os.SameFile(info, opened)` 阻断 TOCTOU 替换竞争；读取后对原始缓冲执行 `defer clear(raw)`，校验修剪后长度在 `32..128 B` 之间。
- **`WritePack(dir, pack)`**：`ensureSafeOutputDir` 检查目标目录及最近已存在祖先目录均非符号链接；预检所有文件名不含路径分隔符、`..`、控制符且不与 `canary-manifest.json` 冲突；每个文件通过同目录临时文件 `os.CreateTemp(dir, ".canary-*.tmp")` → `Write` → `Sync` → `Chmod(0644)` → `Close` → 再次 `checkWritableFileTarget`（防竞争符号链接）→ 原子 `os.Rename` 落盘，任意失败自动清理残留临时文件。

---

### 2.5 `ouroboros-forge canary` 与 `ouroboros serve -canary-key-file` 端到端实操

#### `ouroboros-forge canary` 参数与退出码契约（[`cmd/ouroboros-forge/main.go`](../cmd/ouroboros-forge/main.go)）

| 参数 | 默认值 | 说明与校验规则 |
| :--- | :--- | :--- |
| `-scenario` | `""` | 自定义 `scenario.json` 路径（空则使用内置 `config.Default`；非符号链接普通文件，上限 `32 KiB`，需通过 `scene.Compile`） |
| `-format` | `all` | 资产格式：`all` 或 `env,kubeconfig,aws,docker,terraform,ssh_config,svg` 任意逗号子集 |
| `-out` | `-` | 输出目录路径；默认 `-` 仅在 stdout 打印摘要/清单，不写入磁盘 |
| `-campaign` | `canary-plant` | 人类可读布设标签（上限 `128 B`，有效 UTF-8） |
| `-base-url` | `""` | 可选 HTTP/HTTPS 回调基址（默认 `https://{domain}`；仅允 `http://`/`https://`，禁 userinfo/query/fragment/控制符） |
| `-dns-zone` | `""` | 可选 OOB DNS 遥测域（默认使用场景 `domain`；`3..96` 字符合法域名，拒纯 IP） |
| `-canary-key-file` | `""` | 可选 `0600` 32..128B 共享 HMAC 密钥文件（启用 `explicit_hmac` 模式，用后 `defer clear` 擦除） |
| `-json` | `false` | 将 `canary-manifest.json` 原样输出至 stdout（便于 CI/CD 管道以 `jq` 消费） |

- **退出码契约**：`0` = 成功（含 `-h` 帮助）；`2` = 参数错误、非法 `-format`、`-scenario` 编译失败、`-canary-key-file` 权限/符号链接/长度不合规或生成校验失败；`1` = `WritePack` 落盘或 stdout 写入 I/O 失败。
- **`ouroboros serve -canary-key-file` 契约**（[`cmd/ouroboros/main.go`](../cmd/ouroboros/main.go)）：可选参数，默认空串（`scenario_derived` 模式）；非空时调用 `canary.LoadCanaryKeyFile` 强检，任意缺失/目录/符号链接/`0644`/超短或超长密钥均在启动阶段直接以配置错误**退出码 `2`** 终止且绝不打印密钥明文；成功加载后在 `engine.New` 完成派生即立即 `clear(canarySecret)` 擦除内存切片，并在启动横幅打印非敏感状态行：`Canary Key Mode: explicit_hmac (0600 shared key loaded)`。

#### 完整端到端实战命令链（加固共享密钥 + MTD 纪元轮换 + 离线投放 + 真机首兑验真）

```bash
# 1. 生成 owner-only (0600) 控制台密钥与金丝雀共享 HMAC 密钥（各 64 字节 hex）
umask 077
openssl rand -hex 32 > ./console.key
openssl rand -hex 32 > ./canary.key
chmod 0600 ./console.key ./canary.key

# 2. 离线批量合成全部 7 种洁净企业画像金丝雀资产与 canary-manifest.json
./ouroboros-forge canary \
  -scenario config/presets/saas-idp-mesh.json \
  -format all \
  -campaign ci-runner-q4 \
  -base-url http://127.0.0.1:8080 \
  -dns-zone oob.vanguard-idp.internal \
  -canary-key-file ./canary.key \
  -out ./out/canaries \
  -json > ./out/canary-summary.json

# 3. 启动开启 MTD 纪元轮换 (-epoch-interval 1h) 与加固金丝雀密钥的 Ouroboros v6.2.0
./ouroboros serve \
  -scenario config/presets/saas-idp-mesh.json \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -canary-key-file ./canary.key \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -delay-min 0s -delay-max 0s &

# 4. 模拟攻击者从落盘的 .env.production 窃取 Bearer 令牌并向线上诱捕面发起兑现
RAW_TOKEN=$(grep '_BOOTSTRAP_TOKEN=' ./out/canaries/.env.production | cut -d= -f2-)
curl -sS -X POST http://127.0.0.1:8080/api/v1/auth/exchange \
  -H "Authorization: Bearer ${RAW_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{}' | jq .

# 5. 经回环观测台 POST /control/verify-token 核验首兑入账与 Channel 33 归因
curl -sS -X POST http://127.0.0.1:8081/control/verify-token \
  -H "Authorization: Bearer $(cat ./console.key)" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${RAW_TOKEN}\"}" | jq .
```

上述步骤 5 返回的实测 `TokenVerification` 结构如下（`epoch_lag` 始终为 `0`）：

```json
{
  "valid": true,
  "format": "bearer",
  "campaign_id": "<12位确定性战役ID>",
  "channel": "canary",
  "channel_id": 33,
  "depth": 0,
  "token_id": "ht-<campaign[:8]>-0001",
  "redeemed": true,
  "redeemed_count": 1,
  "campaign_state": "active"
}
```

---

## 3. 支柱二：纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`internal/console/taxii.go`）

`internal/console/taxii.go` 在零新增跨包依赖的前提下（`internal/console` 严格保持仅导入 Go 1.22 stdlib + `internal/engine` + `internal/replay`，零 `regexp`、零 `os/exec`；`internal/console/metrics.go` 零改动，维持 Core OpenMetrics 精准 **62 族 / 68 序列**），直接复用 `engine.ExportSTIX21FromSnapshot` 与 `engine.STIXID`，为回环控制面新增 **5 个 OASIS TAXII 2.1 标准只读端点**（使 Console 强鉴权控制面端点由 `12` 个扩展至 `17` 个）。

### 3.1 五大标准只读端点与确定性集合契约

全部 TAXII 2.1 成功与错误响应均使用标准媒体类型 **`Content-Type: application/taxii+json;version=2.1`**（常量 `TAXIIMediaType`），只读集合 `ouroboros-verdicts` 的确定性 RFC 4122 UUIDv5 标识为：

```text
TAXIIVerdictsCollectionID = strings.TrimPrefix(engine.STIXID("collection", "taxii2:collection:ouroboros-verdicts"), "collection--")
                          = "0715ee4b-9caf-5813-9354-7b9aa345137e"
```

| # | 端点路径 | 协议资源 | 允许 Query | 响应 ETag | 响应结构与行为 |
| :-: | :--- | :--- | :-: | :--- | :--- |
| **1** | `GET /control/taxii2/` | **Discovery** (`TAXIIDiscovery`) | 禁 (`400`) | `W/"taxii2-v1-discovery"` | 返回 `title`、`description`、`default: "/control/taxii2/api/"`、`api_roots: ["/control/taxii2/api/"]` |
| **2** | `GET /control/taxii2/api/` | **API Root** (`TAXIIAPIRoot`) | 禁 (`400`) | `W/"taxii2-v1-apiroot"` | 返回 `title`、`description`、`versions: ["application/taxii+json;version=2.1"]`、`max_content_length: 10485760`（10 MiB） |
| **3** | `GET /control/taxii2/api/collections/` | **Collections** (`TAXIICollections`) | 禁 (`400`) | `W/"taxii2-v1-collections-{colID}"` | 返回单元素集合列表：`id: "0715ee4b-9caf-5813-9354-7b9aa345137e"`、`title/alias: "ouroboros-verdicts"`、`can_read: true`、`can_write: false`、`media_types: ["application/stix+json;version=2.1"]` |
| **4** | `GET /control/taxii2/api/collections/{id}/` | **Collection Detail** (`TAXIICollection`) | 禁 (`400`) | `W/"taxii2-v1-collection-{colID}"` | `{id}` 同时兼容 UUIDv5 与别名 `ouroboros-verdicts`；未知 ID 返回标准 TAXII Error JSON `404`（`error_code: "collection_not_found"`） |
| **5** | `GET /control/taxii2/api/collections/{id}/objects/` | **Collection Objects** (`TAXIIEnvelope`) | **允许**（4 键白名单） | `W/"taxii2-v1-{qhash}-{snapStamp}"` | 返回 `{more, next, objects}`；非空页设置 `X-TAXII-Date-Added-First` 与 `X-TAXII-Date-Added-Last`；`If-None-Match` 匹配时返 `304 Not Modified` |

> [!NOTE]
> 所有 5 个端点均严格要求末尾斜杠（遵循 OASIS TAXII 2.1 规范）。缺失斜杠或未知子路径（如 `/control/taxii2`、`/control/taxii2/api`、`/control/taxii2/api/collections/{id}/manifest/`）在通过前 3 级鉴权/限流/Accept 校验后统一返回标准 TAXII Error JSON `404`（`error_code: "endpoint_not_found"`）。

---

### 3.2 六级严格安全流水线与零正则校验规范

`console.ServeHTTP` 首先在进入 `handleTAXII2` 前执行方法与基础传输门禁：非 `GET` 请求一律返 `405 Method Not Allowed` + `Allow: GET`；`queryAllowed` 仅追加纯语法函数 `isTAXII2ObjectsPath(r.URL.Path)`（仅校验 `/control/taxii2/api/collections/{non-empty-no-slash}/objects/` 形态，**绝不查询集合是否存在**，从而彻底杜绝未鉴权调用方通过 `400` vs `401` 探测集合 ID 存在性的预言机漏洞）。

随后 `handleTAXII2` 严格按以下 **6 级不可颠倒顺序**执行：

```mermaid
flowchart TD
    IN["请求命中 /control/taxii2 或 /control/taxii2/* (已通过 GET 与纯语法 queryAllowed 门禁)"]
    S1["1. c.authorize(w, r): Origin/Sec-Fetch-Site 403 + 常时间 Bearer 401"]
    S2["2. c.taxiiLimiter.allow(): 零 goroutine 固定窗口 120 req/10s"]
    S3["3. isAcceptableTAXII2(): 零正则 Accept 协商 (上限 2048 B)"]
    S4["4. 路由匹配与 isKnownTAXIICollectionID 集合校验"]
    S5["5. parseTAXII2ObjectsQuery(): 零正则白名单解析 added_after/limit/next/type"]
    S6["6. 单次 Store.SnapshotSince + 查询域弱 ETag 304 / X-TAXII-Date-Added 编码"]

    E1["401 Unauthorized / 403 Forbidden (零 ETag · 零 Retry-After · 零状态泄露)"]
    E2["429 Too Many Requests + Retry-After: 1 (rate_limit_exceeded)"]
    E3["406 Not Acceptable (not_acceptable)"]
    E4["404 Not Found (collection_not_found / endpoint_not_found)"]
    E5["400 Bad Request (invalid_query)"]
    OK["200 OK (application/taxii+json;version=2.1) 或 304 Not Modified"]

    IN --> S1
    S1 -->|"失败"| E1
    S1 -->|"通过"| S2
    S2 -->|"超限"| E2
    S2 -->|"放行"| S3
    S3 -->|"不兼容"| E3
    S3 -->|"兼容"| S4
    S4 -->|"未知端点/集合"| E4
    S4 -->|"Discovery/Root/Collections/Detail"| OK
    S4 -->|"Objects 端点"| S5
    S5 -->|"非法参数"| E5
    S5 -->|"合法参数"| S6
    S6 --> OK
```

各阶段精确规则明细：

1. **阶段 ① 鉴权绝对前置（`c.authorize`）**：校验单值同源 `Origin` 与 `Sec-Fetch-Site`（违例 `403`），以及单值 `Authorization: Bearer ...` 的 SHA-256 恒定时间比对（违例 `401` + `WWW-Authenticate: Bearer realm="Ouroboros"`）。即便限流桶已耗尽、请求携带非法 `Accept: text/xml`、请求未知集合或携带合法 `If-None-Match`，未鉴权请求**恒定返回 `401`/`403`**，绝不泄露 `404`/`406`/`429`/`304`/`ETag`/`Retry-After`。
2. **阶段 ② 零 Goroutine 固定窗口限流（`c.taxiiLimiter`）**：复用 `fixedWindowLimiter`（纯互斥锁计时，零后台协程），默认 **`120 req / 10s`**（提供 `(*Console).SetTAXII2RateLimit(limit int, window time.Duration)` 供测试与自定义调优，非正值回退默认）。超限返回 `429` + `Retry-After: 1` + TAXII Error JSON（`error_code: "rate_limit_exceeded"`）。
3. **阶段 ③ OASIS TAXII 2.1 §3.2 零正则 `Accept` 协商（`isAcceptableTAXII2`）**：总长度硬限 `maxTAXII2AcceptHeaderBytes = 2048`，拒控制符；放行缺失/空白 `Accept`、`*/*`、`application/*`、`application/json`、`application/taxii+json`、`application/taxii+json;version=2.1`（含引号、大小写不敏感、多段优先级最高匹配且 `q > 0`）；显式不兼容如 `text/xml`、`application/stix+json;version=2.1`、`application/taxii+json;version=2.0`、以及 `q=0`/`q=0.000` 或畸形质量值一律返 `406`（`error_code: "not_acceptable"`）。
4. **阶段 ④ 路由与集合 ID 解析**：静态资源（Discovery / API Root / Collections / Collection Detail）走 `writeTAXIIStaticJSON` 支持弱 ETag `304`；未知路径或集合返 `404`（无 `ETag`）。
5. **阶段 ⑤ 零正则查询参数白名单解析（`parseTAXII2ObjectsQuery`）**：
   - 全局限制：原始 `RawQuery` 长度 `<= 512` 字节；禁止控制符、空白（`<= 0x20` 或 `>= 0x7f`）、分号 `;`、问号 `?`；最多 `4` 段；禁止空段、重复键、未知键与多余 `=`；
   - **`added_after`**：严格 RFC3339 / RFC3339Nano（`20..54 B`，仅允许 `%3A`/`%2B` 百分号转义，年份 `0..9999`，统一归一化为 UTC）；过滤采用**严格大于语义 `dateAdded.After(opts.AddedAfter)`**，避免增量游标边界重复拉取；
   - **`limit`**：规范无前导零十进制整数，范围 **`1..500`**，默认 **`100`**（拒 `0`、`01`、`501`、`-1`、`+10`）；
   - **`next`**：规范非负十进制整数偏移量，范围 **`0..100000`**（拒 `00`、`01`、`100001`、负号）；
   - **`type`**：单个 STIX 2.1 类型或逗号（含 `%2C`）分隔的最多 **`8`** 个类型，每项满足 `[a-z0-9-]{2,32}`，解析后自动字典序排序去重（保证查询哈希稳定）。
6. **阶段 ⑥ 单次快照投影、确定性排序与查询作用域弱 ETag**：
   - 计算 `qhash = sha256("added_after=...\x00limit=...\x00next=...\x00type=...")[:8]`（16 位 hex），仅执行**单次 `c.store.SnapshotSince(priorSnap)`**，合成弱 ETag `W/"taxii2-v1-{qhash}-{snapStamp}"`；快照未变且 `If-None-Match` 匹配时直接返 `304 Not Modified`，零 JSON/STIX 构造开销；
   - `BuildTAXII2ObjectsFromSnapshot(snap, opts)` 调用 `engine.ExportSTIX21FromSnapshot(snap)`，每对象按 `Modified` → `Created` → SCO 缺失时间戳时回退 `baseTime`（`snap.Started` 截断至毫秒）提取 `dateAdded`，严格按 **`(dateAdded ASC, id ASC)`** 稳定排序后分页切片；
   - 非空页附加 `X-TAXII-Date-Added-First` 与 `X-TAXII-Date-Added-Last`（格式 `2006-01-02T15:04:05.000000Z`）；空页返回 `{"more":false,"objects":[]}` 且省略两项时间头。

---

### 3.3 Console UI `OUROBOROS v6.2` 集成与严格 CSP 审计

[`internal/console/page.html`](../internal/console/page.html) 与 [`internal/console/app.js`](../internal/console/app.js) 同步升级至 **`OUROBOROS v6.2`**：

- **顶栏触发器与只读抽屉**：在实时（Live）模式下显示 `#openTaxii` 按钮，点击打开 `#taxiiDrawer` 对话框（复用 `.drawerBackdrop` / `.metricsPre` / `.clusterKVGrid` 样式，提供 `taxiiType` STIX 类型下拉筛选、`taxiiLimit`（`25`/`100`/`500`）页大小切换、`taxiiNext` 游标翻页、`taxiiRefresh`、`taxiiCopy` 一键复制 JSON 与 `taxiiClose` / `Esc` 退出）；
- **自动 ETag 304 复用**：`loadTaxii()` 依次发现 Discovery → API Root → Collections 缓存集合元数据，请求 `/objects/` 时自动携带 `Accept: application/taxii+json;version=2.1` 与同查询域 `If-None-Match`，命中 `304 Not Modified` 时零重绘更新时间戳；
- **严格零 XSS / 严格 CSP 静态审计**：`app.js` 内新增代码严格由 `// === BEGIN TAXII 2.1 MODULE ===` 与 `// === END TAXII 2.1 MODULE ===` 定界，由 `internal/console/console_test.go` 自动化强审：**严禁 `innerHTML`、`outerHTML`、`insertAdjacentHTML`、`document.write`、`.style.` 与任何内联 `on*=` 处理器**，100% 通过 `document.createElement` + `.textContent` + `.replaceChildren()` + `addEventListener` 安全渲染；页面整体保持 0 外链、0 内联样式与原 SHA-256 `script-src` CSP；
- **态势卡与图谱契约**：首页维持精准 **`18` 张协议态势卡**（`protoCards == 18`），Core OpenMetrics 维持 **`62` 族 / `68` 序列**；攻击拓扑图谱（`graph.go` 与 `app.js` 离线回放引擎 `agChannelToMITRE`）同步追加 `"canary" -> "T1552.001"`（协议标签 `"Canary Decoy"`），共涵盖 **22 协议 / 33 通道 / 14 ATT&CK**。

---

### 3.4 外部 TIP / SIEM（MISP / OpenCTI / Splunk / Microsoft Sentinel）对接实战

> [!CAUTION]
> **回环隔离红线**：`ouroboros serve -console` 始终强制绑定本机回环地址（默认 `127.0.0.1:8081`）并启用 `StrictAuthority = true`，**严禁**直接暴露至公网。生产环境接入远程 TIP/SIEM 时，请采用 **同机侧车代理 / mTLS 反向隧道 / SSH 端口转发（如 `ssh -N -L 127.0.0.1:18081:127.0.0.1:8081 ops@sensor`）** 并在网关层重写 `Host: 127.0.0.1:8081` 后再连接。

#### 1. `curl` 五步完整发现与增量拉取脚本

```bash
KEY=$(cat ./console.key)
BASE="http://127.0.0.1:8081"
ACCEPT="application/taxii+json;version=2.1"

# 1) Discovery
curl -sS -H "Authorization: Bearer ${KEY}" -H "Accept: ${ACCEPT}" "${BASE}/control/taxii2/" | jq .

# 2) API Root
curl -sS -H "Authorization: Bearer ${KEY}" -H "Accept: ${ACCEPT}" "${BASE}/control/taxii2/api/" | jq .

# 3) Collections（获取确定性 UUIDv5: 0715ee4b-9caf-5813-9354-7b9aa345137e）
COL_ID=$(curl -sS -H "Authorization: Bearer ${KEY}" -H "Accept: ${ACCEPT}" \
  "${BASE}/control/taxii2/api/collections/" | jq -r '.collections[0].id')

# 4) Collection Detail
curl -sS -H "Authorization: Bearer ${KEY}" -H "Accept: ${ACCEPT}" \
  "${BASE}/control/taxii2/api/collections/${COL_ID}/" | jq .

# 5) Collection Objects（按类型过滤 + 分页 + 捕获 ETag 与 X-TAXII-Date-Added-Last）
curl -sS -D /tmp/taxii.hdr \
  -H "Authorization: Bearer ${KEY}" \
  -H "Accept: ${ACCEPT}" \
  "${BASE}/control/taxii2/api/collections/${COL_ID}/objects/?type=indicator,observed-data,relationship&limit=100" | jq .

ETAG=$(awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}' /tmp/taxii.hdr)
LAST_ADDED=$(awk -F': ' 'tolower($1)=="x-taxii-date-added-last"{gsub(/\r/,"",$2); print $2}' /tmp/taxii.hdr)

# 6a) 零开销条件轮询（快照未变立即返回 HTTP 304）
curl -sS -o /dev/null -w "HTTP %{http_code}\n" \
  -H "Authorization: Bearer ${KEY}" -H "Accept: ${ACCEPT}" -H "If-None-Match: ${ETAG}" \
  "${BASE}/control/taxii2/api/collections/${COL_ID}/objects/?type=indicator,observed-data,relationship&limit=100"

# 6b) 基于水位线的严格增量拉取（仅返回 dateAdded > LAST_ADDED 的新对象）
curl -sS -H "Authorization: Bearer ${KEY}" -H "Accept: ${ACCEPT}" \
  "${BASE}/control/taxii2/api/collections/${COL_ID}/objects/?added_after=${LAST_ADDED}&limit=100" | jq .
```

#### 2. 主流威胁情报平台与 SIEM 连接参数对照

| 平台 / 连接器 | 关键配置字段 | 推荐配置值 |
| :--- | :--- | :--- |
| **MISP**（TAXII 2.1 Feed / `misp-taxii-hooks`） | Discovery URL / Collection ID / Auth / Polling | `http://127.0.0.1:8081/control/taxii2/`（经同机侧车或 SSH 隧道）；Collection `0715ee4b-9caf-5813-9354-7b9aa345137e`（或别名 `ouroboros-verdicts`）；`Authorization: Bearer <console.key>`；开启 `added_after` 增量水位线与 `If-None-Match` |
| **OpenCTI**（`opencti/connector-taxii`） | `TAXII_DISCOVERY_URL` / `TAXII_COLLECTION_PATHS` / `TAXII_TOKEN` / `TAXII_CREATE_INDICATORS` | Discovery URL: `http://127.0.0.1:8081/control/taxii2/`；API Root: `/control/taxii2/api/`；Collection: `0715ee4b-9caf-5813-9354-7b9aa345137e`；Auth: Bearer Token（无用户名密码）；`interval: 60s`（远低于 `120 req/10s` 限流阈） |
| **Splunk**（Threat Intelligence Management / TAXII 2.1 Modular Input） | API Root URL / Collection / Accept / Limit | API Root: `http://127.0.0.1:8081/control/taxii2/api/`；Collection: `ouroboros-verdicts`；Accept: `application/taxii+json;version=2.1`；`limit=100`；可叠加 `type=indicator,ipv4-addr,ipv6-addr` 仅同步高置信度封禁指标 |
| **Microsoft Sentinel**（Threat Intelligence - TAXII 2.1 Data Connector） | API Root URL / Collection ID / Polling Frequency | API Root URL: 经企业内网 mTLS 网关映射至回环 `/control/taxii2/api/`；Collection ID: `0715ee4b-9caf-5813-9354-7b9aa345137e`；Custom Header `Authorization: Bearer <key>`；轮询周期 `1m..5m`（依赖 `added_after` 自动增量同步含 `"canary-decoy"` 标签的 STIX 2.1 `indicator` 对象） |

---

## 4. 真机实测基准、原生 Fuzz 验证与 v6.2.0 基线总览

以下全部性能与正确性数据均采集自本仓库 `v6.2.0` 在 `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`（4 vCPU，`Linux 6.18.65 x86_64`，`go1.24.3`）上的无干扰真机实测：

| 验收维度 | 实测项目 / 目标 | 真机实测结果 | 关键工程解读 |
| :--- | :--- | :--- | :--- |
| **全仓竞态测试** | `go test -race -count=1 ./...` | **32/32 有测包 PASS** | 涵盖新建第 32 包 `internal/canary`、TAXII 2.1 安全与协商矩阵、以及 `cmd/ouroboros` 离线金丝雀→MTD→TAXII 2.1→Doctor 全栈 E2E 测试 |
| **Bench #64** *(v6.2.0 新增)* | `BenchmarkCanaryGenerateAll-4` (`internal/canary`) | **`680`** ops · **`336,223 ns/op`** (`336.22 µs/op`) · `158,625 B/op` · `1,816 allocs/op` | 单次完整生成全部 **7 种多格式金丝雀资产**（含多载体签发、防注入转义、`xml.NewDecoder` SVG 自检与 `canary-manifest.json` 序列化）仅 **0.34 ms** |
| **Bench #65** *(v6.2.0 新增)* | `BenchmarkConsoleTAXII2Objects-4` (`internal/console`) | **`926`** ops · **`258,605 ns/op`** (`258.61 µs/op`) · `180,074 B/op` · `1,847 allocs/op` | 8 战役 × 2 跨 Worker 快照下执行完整 STIX 2.1 转换、3 类型过滤、`(dateAdded ASC, id ASC)` 排序与分页仅 **0.26 ms**（命中弱 ETag `304` 零开销复用） |
| **Fuzz #33** *(v6.2.0 新增)* | `FuzzCanaryGenerate` (`internal/canary/fuzz_test.go`) | 种子与随机变异全通（零 panic、零密钥泄露、零注入绕过） | 持续校验格式解析、调用方 `ExplicitKey` 不可变、MTD 窗口全载体验真与 6 类结构化格式（YAML/INI/JSON/HCL/SSH/XML-SVG）合法性 |
| **Fuzz #34** *(v6.2.0 新增)* | `FuzzConsoleTAXII2Query` (`internal/console/fuzz_test.go`) | 53 组种子与随机变异全通（零 panic、幂等解析、严格单调排序） | 持续轰炸 `parseTAXII2ObjectsQuery`（长度/控制符/重键/转义/越界）与 `BuildTAXII2ObjectsFromSnapshot`（无 nil 切片、无越界分页、严格有序） |
| **全仓基准与仿真** | `go test -bench=.` / `ouroboros-sim` / `-gauntlet` | **23 包 65 项微基准** · `sim` **`294.31 ms` / `4,512.25 req/s` / `ADCR 4,307.97×`** · `gauntlet` **`82.04 ms` / Grade `A+`** | 全套完整指标详载于 [量化性能基准报告](benchmarks.md) |

---

## 5. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**：[Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**：[NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**：[Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo` `"mongodb"`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.` + Core `#71`/`#72` + 告警 `#42`/`#43`）**：[MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS` `"socks5"`, `/socks5/imds -> T1552.005`, Timeline `lateral_movement` idx 5 地板, Sigma `attack.t1090`）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`；编译输出 `nginx`/`envoy`/`k8s-netpol`/`modsec`）**：[SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)
- **v7.0.0 后续演进：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence` + Console UI `OUROBOROS v7.0`）**：[SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)
- **v6.4.0 后续演进：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, 第 34 包 + Channel 35 `ChannelMQTT`）与 C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36 `ChannelAgentTrap`）**：[MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)
- **v6.3.0 后续演进：纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, 第 33 包 + Channel 34 `ChannelGRPC`）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**：[gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)
- 全站总览与快速上手：[README.md](../README.md)
- 安全隔离边界、**50 个原生 Go Fuzz 目标（跨 31 包）**与合规声明：[SECURITY.md](../SECURITY.md)
- **v8.1.0 31 包 81 项微基准**与仿真（35 项快测，含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）/ 演练场（15/15 解耦有线诱饵，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）真机实测：[量化性能基准报告](benchmarks.md)
- 系统架构、**40/40 有测包（含 7 个 Layer-0 纯 stdlib 叶包）** Import DAG 与 **23 控制面端点**契约：[系统架构与包契约](architecture.md)
- 离线场景编译与 `ouroboros-forge canary` 子命令集成：[离线场景编译器指南](forge.md)
- 欺骗面、**42 通道 HoneyToken**、**15 路解耦线缆诱饵（+ SSH 共 16 路）**、**C1..C9 HTTP 诱饵面**与 MTD 纪元窗口设计：[欺骗面与因果循环设计](deception-design.md)
- Console UI **`OUROBOROS v8.1`**（23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**、**49 条 Prometheus 告警（29+10+10）**、**Doctor 78 族**与生产编排：[可观测性与生产部署手册](observability-and-deploy.md)
- 5 二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen`、`-socks-listen`、`ouroboros-bridge mitigate`、`-siem-*`、`-evidence-key-file`、`forensics -format attack-navigator|sarif` 共 **13 种离线取证格式**、`verify-evidence`、`-mqtt-listen`、`-grpc-listen` 与 `-canary-key-file`）与部署升级：[构建与生产部署指南](deployment.md)
- AMQP 0-9-1 消息队列与搜索集群诱饵手册：[AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)
