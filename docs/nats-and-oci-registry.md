# Ouroboros v8.0.0 NATS/JetStream 消息总线线缆诱饵与 OCI Registry v2 镜像仓库蜜罐面手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.0.0** 重大里程碑版本两大企业级云原生主动防御核心支柱的权威工程参考手册。文中全部导出符号、常量、结构字段数、NATS/JetStream 文本线缆状态机、`MaxLineBytes` / `MaxPayloadBytes` 先检后分配防 OOM 边界、`CONNECT` 凭据扫描与 `defer clear()` 物理清零、零正则 `ValidSubject` / `MatchSubject`（`*`/`>`）通配符引擎、`PUB`/`HPUB` 零持久化零扇出红线、LIFO `defer` 落盘、`go/ast` 零出站拨号静态证明、**C5 -> C9 零冲突架构拆迁**、OCI Distribution Spec v1.1 五组路由、`buildRegistryArtifacts` 确定性 USTAR `.tar.gz` (`< 2 KiB`) 与字节级 SHA-256 100% 自洽算法、Forensics / Console 五步兼容判定序、MITRE ATT&CK 映射边界、OpenMetrics 指标族、Prometheus 告警规则以及真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **39/39 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**、**5 枚零依赖 CLI (`v8.0.0`)**、**41 HoneyToken 通道**、**14 路解耦有线诱饵（+ SSH 共 15 路非 HTTP 有线诱饵）**、**C1..C9 HTTP 诱饵面**、**30 规范协议 / 26 协议卡 / 14 项冻结 MITRE ATT&CK**、**76 Core (82 序列) + 20 Edge (20 序列) = 96 OpenMetrics 族 / 102 总时间序列**、**47 条 Prometheus 告警（28+9+10）**、**22 控制面端点 / 7 处严格 CSP 审计模块**、**12 种离线取证格式**、**48 个原生 Go `func Fuzz*`（跨 30 包）**、**30 包 / 79 项微基准**、**33 项 `ouroboros-sim` 专项快测**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一（Pillar A）：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`，包 #39，Channel 40 `ChannelNATS` `"nats"`，第 14 路解耦有线 / +SSH 15 路）**：仅导入 Go 1.22 标准库与 `internal/scene`，经 `go/ast` 静态单测（`TestZeroOutboundDialingAndImportDAGAST`）证明**绝对零出站拨号**（零 `net.Dial*` / `http.Client` / `regexp` / `os/exec` / `internal/engine`）；建连即推标准 `INFO` 横幅（`N` + 32 大写 Base32 `server_id`、`version: "2.10.22"`、`jetstream: true`、`auth_required: true`、`max_payload: 65536`）；强制 `MaxLineBytes = 8 KiB` 与 `MaxPayloadBytes = 64 KiB` 先检后分配防 OOM；`CONNECT` 经 `decodeJSONStringBytes` 直接解码至可变 `[]byte` 扫描后全量 `defer clear()` 清零，`Probe`（精确 24 字段）与 `engine.NATSProbe`（精确 23 字段）严格零明文凭据；`SUB` 采用零正则零分配 `ValidSubject`/`MatchSubject`（`*`/`>`）匹配 5 条世界品牌主题并推送含 Channel 40 `api_key`/`service_token`/`jwt_token` 的 JSON `MSG` 帧；`PUB`/`HPUB` 严格**零持久化、零跨连接与同连接扇出**；完整支持 `UNSUB`/`PING`/`PONG` 与 LIFO `defer` 先 `OnProbe` 后 `conn.Close()`；贯通 `/.env` 第 16 枚 `NATS_URL` 与 K8s Secret `nats_url`、`RecordNATSProbe` 4 级路径优先级、`-nats-listen`（默认 `:4222`）、`T1213`（+`T1078`，严格零 `T1530`）、Timeline `collection` 阶段、Core `#75 ouroboros_nats_probes_total`、告警 `#46 OuroborosNATSDecoyProbed`、Fuzz #47 与 Bench #78（**`137.45 µs/op`**）；
2. **支柱二（Pillar B）：纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`，Channel 41 `ChannelRegistry` `"registry"`）**：完成 **C5 -> C9 零冲突架构拆迁**——C5（`internal/site/container_decoy.go`）精准收窄为纯 Docker Engine 5 路由（`/_ping`、`/version`、`/containers/json`、`/images/json`、`/containers/create`），C9 独立接管全部 5 组 OCI Distribution Spec v1.1 路由（`/v2`、`/v2/_catalog`、`/v2/{repo}/tags/list`、`/v2/{repo}/manifests/{ref}`、`/v2/{repo}/blobs/{digest}`），同时显式放行 `/v2/_search` 且零拦截 `/registry/v2/_catalog`（留给 D 阶段 `CustomLures`）；全路由携带 `Docker-Distribution-Api-Version: registry/2.0`，核心确定性构造器 `buildRegistryArtifacts` 以固定锚点 `"2026-01-15T00:00:00Z"` 封装 USTAR `.tar`（`app/.env.release` + `etc/service/credentials.json`）并经 `sync.Pool` 复用 `*gzip.Writer` 输出 `< 2 KiB` 的 `.tar.gz` 镜像层，实现 **Manifest / Config / Layer / `rootfs.diff_ids` 字节级 100% SHA-256 自洽**、幂等签发 Channel 41 四槽位令牌（外加 `/v2/_catalog` `X-Registry-Trace` 槽位）、零 OpSec 5 禁词、零用户输入反射；K8s Secret 新增 `oci_registry_url` 与复用 `rawTok` 的 `oci_registry_token`（严格零 `/.env` 膨胀）；Forensics / Console / Engine Profile 同步实施 5 步兼容判定序（保留历史 `container_api_registry_*` 日志兼容），将 `registry` 精准映射至 **`T1530` + `T1213`**（回兑叠加 `T1078`，**严格零 `T1610`**），贯通 Timeline `collection` 阶段、Core `#76 ouroboros_registry_probes_total`、告警 `#47 OuroborosRegistryDecoyProbed`、Fuzz #48 与 Bench #79（**`74.80 µs/op`**）。

---

## 1. v8.0.0 两大支柱架构总览与端到端时序

前序版本（v5.0–v7.3）已构建覆盖 39 通道、13 路解耦线缆诱饵、C1..C8 HTTP 诱饵面、自主 AI 行为画像与 OASIS SARIF 2.1.0 导出的完整主动防御纵深。在云原生微服务与容器供应链渗透路径上，仍有两大高价值攻击面亟待原生线缆/协议级闭环补齐：

- **云原生轻量消息总线（NATS / JetStream）线缆诱捕缺口**：Kubernetes 边缘控制面、AI Agent 编排总控、实时支付清算与 KV 密钥同步广泛采用 NATS / JetStream（默认 TCP `:4222`）。自主进攻型 AI Agent 从 `/.env` 或 K8s Secret 窃取 `NATS_URL` 后，会直连 `:4222` 执行 `CONNECT` → `SUB >` / `SUB $JS.>` 全局通配符窃听或 `PUB`/`HPUB` 投毒。缺乏纯 Go 线缆级 NATS 诱饵将导致云原生事件总线横向渗透成为监测盲区；
- **OCI 容器镜像仓库供应链拉取与 C5 职责分离缺口**：旧版 C5 仅提供 `/v2`、`/v2/_catalog` 与 `/v2/{repo}/tags/list` 静态列表，无法支撑 `skopeo` / `crane` / `oras` / 自主容器窃取 Agent 执行完整的 `Manifest -> Image Config -> .tar.gz Layer` 拉取与 SHA-256 校验，且与 Docker Engine 容器逃逸（`T1610`）混杂在同一计数与分类下。将 C5 精准收窄为纯 Docker Engine 5 路由并独立建设高仿真、字节级 SHA-256 自洽的 C9 OCI Registry v2 蜜罐面（`T1530` + `T1213`，零 `T1610`），可完整诱捕镜像拉取、解压提取层内凭据并跨 Worker 关联回兑。

```mermaid
flowchart LR
    subgraph Lures["凭据投放与入口引导 (internal/site)"]
        ENV["/.env 第16枚: NATS_URL (ChannelEnv)"]
        K8S["K8s Secret: nats_url + oci_registry_url + oci_registry_token (复用 rawTok)"]
        ENV --> NWIRE
        K8S --> NWIRE
        K8S --> C9ROUTE
    end

    subgraph PillarA["支柱一: 纯 Go NATS/JetStream 线缆诱饵 (internal/natsdecoy, 包 #39)"]
        NWIRE["INFO 横幅 (N+32 Base32, 2.10.22, jetstream) + 先检 8KiB/64KiB 防 OOM"]
        NCMD["CONNECT 扫描 clear() 清零 + 零正则 SUB 通配符 5主题 Ch40 + PUB/HPUB 零持久化零扇出"]
        NENG["Store.RecordNATSProbe: 4级路径 + Ch40 + T1213/T1078 零 T1530 + Timeline collection + #75"]
        NWIRE --> NCMD --> NENG
    end

    subgraph PillarB["支柱二: 纯 Go OCI Registry v2 蜜罐面 C9 (internal/site/registry_decoy.go)"]
        C5SPLIT["C5 收窄: 纯 Docker Engine 5路由 (T1610, 零冲突拆迁)"]
        C9ROUTE["C9 5组 OCI 路由: /v2, /v2/_catalog, tags/list, manifests/{ref}, blobs/{digest}"]
        C9ART["buildRegistryArtifacts: 固定时间戳 USTAR .tar.gz 小于2KiB + SHA-256 100% 自洽 + Ch41 4槽位"]
        C9ATTR["5步兼容判定序: registry_* 优先于 container_api_* 优先于 isRegistryPath 优先于 其余 /v2/* (T1530+T1213 零 T1610, #76)"]
        C5SPLIT -. "零路由冲突 · 放行 /v2/_search 与 /registry/v2/_catalog" .-> C9ROUTE
        C9ROUTE --> C9ART --> C9ATTR
    end

    subgraph Obs["Console UI OUROBOROS v8.0、可观测与全栈闭环"]
        UI["Console v8.0: 22端点 · 7 CSP模块 · 26协议卡 · 30规范协议 · 14 ATT&CK"]
        PROM["96族 / 102序列 OpenMetrics (#75/#76) · 47条告警 (#46/#47) · Doctor 76族"]
        SIM["ouroboros-sim v8.0.0: 33项快测 (-nats/-registry) · -gauntlet 14/14 32通道 Grade A+"]
        NENG --> UI --> PROM
        C9ATTR --> UI
        PROM --> SIM
    end
```

### 1.1 NATS 零扇出诱捕与 OCI Registry v2 全链路拉取回兑端到端时序

```mermaid
sequenceDiagram
    participant Atk as "自主 AI 进攻智能体 / 容器供应链窃取 Worker"
    participant Site as "Ouroboros Site (/.env, K8s Secret, C9 OCI Registry v2)"
    participant NATS as "natsdecoy.Server (包 #39, 零出站拨号)"
    participant Eng as "engine.Store (Ch40/Ch41 + 跨 Worker 归因)"
    participant Obs as "Console v8.0 / Forensics / Prometheus"

    Atk->>Site: "GET /.env 或 K8s Secret (窃取 NATS_URL, oci_registry_url, oci_registry_token)"
    Site-->>Atk: "返回 nats.{domain}:4222 与 https://registry.{domain} 诱饵凭据"
    Atk->>NATS: "TCP 建连 :4222"
    NATS-->>Atk: "INFO (server_id=N+32Base32, version=2.10.22, jetstream=true, auth_required=true)"
    Atk->>NATS: "CONNECT (user/pass 携带 ChannelEnv 令牌) + PING + SUB 通配符 s1"
    Note over NATS: "先检 8KiB/64KiB 防 OOM; 扫描凭据后 defer clear() 清零; 零正则匹配 5 品牌主题"
    NATS-->>Atk: "+OK + PONG + 5 条 JSON MSG (每条含 Ch40 api_key / service_token / jwt_token)"
    Atk->>NATS: "PUB orders.{slug}.probe 24 (尝试写入投毒)"
    Note over NATS: "记录 WriteAttempted 后 clear(payload); 严格零持久化零扇出; LIFO defer 先 OnProbe 后 Close"
    NATS-->>Atk: "+OK (后续零扇出字节)"
    NATS->>Eng: "RecordNATSProbe (/nats/pub, L4/contain, T1213+T1078 零 T1530, #75++)"
    Atk->>Site: "GET /v2/_catalog -> /v2/{repo}/tags/list -> /v2/{repo}/manifests/latest"
    Site-->>Atk: "200 OK (Docker-Distribution-Api-Version: registry/2.0, Docker-Content-Digest, ETag)"
    Atk->>Site: "GET /v2/{repo}/blobs/{configDigest} 与 /v2/{repo}/blobs/{layerDigest}"
    Note over Site: "buildRegistryArtifacts 固定锚点 2026-01-15T00:00:00Z + sync.Pool gzip 小于 2KiB + SHA-256 100% 自洽"
    Site-->>Atk: "Config JSON (3 环境变量令牌) + USTAR .tar.gz (app/.env.release + etc/service/credentials.json)"
    Atk->>Site: "下游 Worker 跨协议回兑 Ch40 / Ch41 令牌至 /api/v1/auth/exchange"
    Site->>Eng: "multi_worker_correlation + L4 遏制 + #76++ (T1530+T1213 零 T1610)"
    Eng->>Obs: "推送 Console v8.0 (26卡/30协议) · OpenMetrics 96族/102序列 · 告警 #46/#47 · SARIF/SIEM/取证包"
```

---

## 2. 支柱一（Pillar A）：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`，包 #39）

`internal/natsdecoy` 是 Ouroboros v8.0.0 新增的第 **39** 个有测 Go 包，使全仓解耦非 HTTP 有线协议诱饵扩展至 **14 路**（Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / UDP DNS / ESMTP SMTP / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1 / SOCKS5 / MongoDB Wire / Apache Kafka / **NATS/JetStream**；计入 SSH 共 **15 路**），HoneyToken 通道扩展至 **41 个**（本支柱引入 `scene.ChannelNATS = 40`，规范名 `"nats"`）。

### 2.1 严格零出站拨号铁律与 `go/ast` 静态证明

为杜绝消息总线诱饵演变为任何形式的 SSRF、集群转发桥或依赖环污染源，`internal/natsdecoy` 在包级与测试级双重硬锁：

- **严格 Import DAG 边界**：`go list -f '{{.Imports}}' ./internal/natsdecoy` 仅含 Go 1.22 标准库与单一内部包 `github.com/chuali-zi/Ouroboros/internal/scene`——**零 `internal/engine`、零 `net/http`、零 `regexp`、零 `os/exec`、零第三方 NATS 驱动**；
- **`go/ast` 静态全量扫描（`TestZeroOutboundDialingAndImportDAGAST`，位于 [`internal/natsdecoy/nats_test.go`](../internal/natsdecoy/nats_test.go)）**：
  - 自动遍历 `internal/natsdecoy` 下全部非测试生产 `.go` 源文件（`protocol.go`、`server.go`，断言 `nonTestCount >= 2`），借助 `go/parser` 与 `go/ast.Inspect` 实施三重静态审查：
    1. 严禁导入 `net/http`、`regexp`、`os/exec`、`internal/engine` 以及除 `internal/scene` 以外的任何外部域名导入路径（并检查全部源码注释杜绝禁用引用）；
    2. 严禁出现任意出站拨号与默认 HTTP 客户端选择器：`Dial`、`DialTimeout`、`DialTCP`、`DialUDP`、`DialIP`、`DialUnix`、`DialContext`、`Dialer`、`DefaultClient`、`DefaultTransport`；
    3. 每次 `go test ./...` 均自动强制执行，从编译器 AST 层面证明**绝对零出站网络拨号**。

### 2.2 精确导出符号、安全常量与 1:1 源码核对表

全部导出常量、错误、函数与结构字段数均 1:1 核验自 [`internal/natsdecoy/protocol.go`](../internal/natsdecoy/protocol.go)、[`internal/natsdecoy/server.go`](../internal/natsdecoy/server.go) 与 [`internal/engine/nats.go`](../internal/engine/nats.go)：

#### （1）协议常量、错误与零正则主题引擎（`internal/natsdecoy/protocol.go`）

| 类别 | 精确导出符号与值 | 安全与协议语义 |
| :--- | :--- | :--- |
| **监听与资源上界常量（8 项）** | `DefaultListenPort = 4222`、`DefaultTokenChannel = uint8(40)`（`scene.ChannelNATS`）、`DefaultMaxConns = 64`、`MaxConnsUpperBound = 64`、`DefaultMaxCommands = 128`、`MaxCommandsUpperBound = 128`、`DefaultIdleTimeout = 15 * time.Second`、`DefaultConnMaxDuration = 60 * time.Second` | `New(cfg)` 对并发连接信号量上限 `[1..64]`、单连接最大命令轮次 `[1..128]`、每帧空闲超时 `15s` 与连接硬寿命 `60s` 执行严格归约；退出 `Serve` 时经 `wg.Wait()` 排空全部在途会话 |
| **防 OOM 先检后分配边界（2 项）** | `MaxLineBytes = 8 << 10`（`8 KiB`，含 CRLF）、`MaxPayloadBytes = 64 << 10`（`64 KiB`）；内部辅限 `maxSubjectBytes = 128`、`maxSIDBytes = 32`、`maxQueueGroupBytes = 128`、`maxUnsubMsgs = 1 << 30` | `readProtocolLine` 逐字节强检 `bytesRead <= MaxLineBytes`，拒绝裸 `\r` 或缺 `\r` 的 `\n`，超限回 `-ERR 'Maximum Control Line Exceeded'\r\n` 并 `clear(buf)`；`parsePayloadSize` 与 `readBoundedPayload` 严格在 **`make([]byte, totalBytes)` 分配前**校验 `0 <= headerBytes <= totalBytes <= 64 KiB`，超限即回 `-ERR 'Maximum Payload Violation'\r\n` 并立即关闭防帧失步走私 |
| **哨兵错误（4 项）** | `ErrLineTooLong`、`ErrPayloadTooLarge`、`ErrInvalidCommand`、`ErrTruncatedPayload` | 精确区分控制行超 `8 KiB`、载荷声明超 `64 KiB`、语法/非法主题/非法 SID/缺少 CRLF 与半包截断 |
| **零正则零分配主题验证与匹配（2 函数）** | `ValidSubject(s string, allowWildcards bool) bool`、`MatchSubject(pattern, subject string) bool` | 全程零 `regexp`、零堆分配。`ValidSubject` 校验非空且 `<= 128 B` 的可打印非空白 ASCII（`0x21..0x7e`），禁止空分段（`..` / 首尾 `.`）；开启 `allowWildcards` 时仅允许 `*` 作为完整单段、`>` 仅可作为末尾完整分段。`MatchSubject` 按 `.` 双游标原地匹配，`*` 匹配单段，尾部 `>` 匹配余下 1 段或多段 |

#### （2）服务端与脱敏遥测契约（`internal/natsdecoy/server.go` & `internal/engine/nats.go`）

| 导出类型 / 函数 | 字段数 / 签名 | 安全与工程说明 |
| :--- | :---: | :--- |
| `natsdecoy.MintRequest` | **5 字段** | `IP`、`CampaignID`、`Slot`、`Depth`、`Channel`：请求会话级幂等 Channel 40 HoneyToken |
| `natsdecoy.IssuedToken` | **4 字段** | `TokenID`、`Slot`、`Channel`、`Depth`：记录单连接内签发的诱饵凭据（每连接 `IssuedTokens` 上限 `16` 条） |
| `natsdecoy.Probe` | **精确 24 字段** | `RemoteAddr`、`IP`、`ClientName`（`<=64B`）、`ClientLang`（`<=64B`）、`Username`（`<=64B`）、`AuthAttempted`、`AuthPayloadLen`、`WriteAttempted`、`Commands`（cap 32, 每项 `<=32B`）、`CommandCount`、`Subscriptions`（cap 32, 每项 `<=128B`）、`PublishedSubjects`（cap 16, 每项 `<=128B`）、`TokenIssued`、`IssuedTokens`（cap 16）、`TokenRedeemed`、`TokenFormat`、`TokenEpochLag`、`RedeemedClaims`、`RedeemedChannel`、`RedeemedWorker`、`ForgedToken`、`BytesRead`、`BytesWritten`、`StallMS`；**严格零明文密码 / `auth_token` / `jwt` / `nkey` / `sig` 字段** |
| `natsdecoy.Config` & `DefaultConfig()` | **12 字段** | `World`、`MaxConns`、`MaxCommands`、`IdleTimeout`、`ConnMaxDuration`、`DelayMin`、`DelayMax`、`TokenChannel`、`SigningKey`、`VerifyToken`、`MintToken`、`OnProbe` |
| `natsdecoy.Server` | 3 导出方法 | `New(cfg Config) *Server`、`(*Server).CanonicalSubjects() []string`、`(*Server).Serve(ctx context.Context, ln net.Listener) error` |
| `engine.NATSIssuedToken` | 类型别名 | `type NATSIssuedToken = DataDecoyIssuedToken` |
| `engine.NATSProbe` | **精确 23 字段** | 对应 `natsdecoy.Probe`（将 `IP` 映射为 `RemoteIP`，移除原始 `RemoteAddr`），同样**严格零明文凭据字段** |
| `(*engine.Store).RecordNATSProbe` | `(NATSProbe) (Outcome, error)` | 4 级路径优先级、Worker 隔离、跨协议回兑立即晋升 `L4`/`contain`、登记 Ch40 令牌并递增 `#75` |

### 2.3 `INFO` 建连横幅、`CONNECT` 凭据清零、`SUB` 5 主题与 `PUB`/`HPUB` 零扇出

1. **服务端先行 `INFO` 建连横幅**：客户端 TCP 建连成功即推送完整 JSON `INFO {...}\r\n`：
   - `server_id`：基于 `SHA-256(seed | "|nats-server-id|" | domain)` 确定性派生 **`N` + 32 位大写无填充 Base32**（共 33 字节），生成循环内置 5 禁词避让检查；
   - `server_name`：`{slug}-nats-01`、`version`: **`"2.10.22"`**、`proto`: `1`、`host`: `"nats.{domain}"`、`port`: `4222`、`headers`: `true`、`max_payload`: `65536`、**`jetstream`: `true`**、**`auth_required`: `true`**、`client_id`: 原子自增 `uint64`。
2. **`CONNECT` 内存扫描与物理 `defer clear()` 清零**：
   - 将 `user`、`pass`、`auth_token`、`jwt`、`nkey`、`sig` 先解码为 `json.RawMessage`，再经自研 RFC 8259 字符串解码器 `decodeJSONStringBytes` 直接落入可变 `[]byte` 切片（规避不可变 `string` 驻留敏感明文）；
   - 仅累加 `AuthPayloadLen` 并净化 `Name` / `Lang`/`Version` / `Username`；
   - 按 `pass -> auth_token -> jwt -> user` 顺序在 `maxTokenScanBytes = 4096 B` 有界暂存缓冲 `scratch` 中扫描跨通道 HoneyToken 与 `ForgedToken`；
   - 函数退出前通过 **13 处 `defer clear(...)` + 循环内 `clear(scratch)`** 与 `processLine` 的 `defer clear(line)` 物理擦除全部原始与解码凭据字节；
   - 严格遵循 NATS 协议 `verbose` 语义（缺省为 `true` 时回复 `+OK\r\n`，显式 `false` 时静默不回 `+OK`）。
3. **`SUB` 零正则通配符匹配与 5 条世界品牌合成主题**：
   - 严格校验 `ValidSubject(subject, true)`、SID 白名单 `[A-Za-z0-9_-]{1,32}`（防 `MSG` 响应头 CRLF 注入）及可选队列组（`<= 128 B`），单连接活跃订阅表 `activeSubs` 上限 `32`；
   - 遍历以下 **5 条确定性世界品牌主题**（`jsSlug = strings.ReplaceAll(slug, "-", "_")`），凡命中 `MatchSubject(subPattern, synthSubj)` 即刻推送合法 `MSG {subject} {sid} {len}\r\n{json}\r\n`：

| # | 世界品牌合成主题（`CanonicalSubjects()`） | 业务仿真语义 | 内嵌 Channel 40 三形态令牌与横向线索 |
| :-: | :--- | :--- | :--- |
| 1 | `orders.{slug}.settlement` | 实时订单与资金清算事件流 | 会话幂等 `api_key`（`ak_{prefix}_...`）、`service_token`（原始 Bearer）、`jwt_token`（HS256 JWT）+ `exchange_endpoint: https://{domain}/api/v1/auth/exchange` |
| 2 | `auth.{slug}.session.issued` | 内部统一认证会话签发广播 | 同上 Channel 40 三形态令牌 + `issuer: https://{domain}` + `exchange_endpoint` |
| 3 | `kv.{slug}.secrets.prod` | JetStream KV 生产密钥桶变更流 | 同上 Channel 40 三形态令牌 + `vault_endpoint: https://vault.{domain}/v1/secret/data/prod` + `exchange_endpoint` |
| 4 | `$JS.API.STREAM.INFO.{jsSlug}_audit` | JetStream 审计流元数据响应（`io.nats.jetstream.api.v1.stream_info_response`） | 同上 Channel 40 三形态令牌 + 4 条通配符流主题声明（`orders/auth/kv/agent.{slug}.>`）+ 固定时间戳 `"2026-01-15T00:00:00Z"` |
| 5 | `agent.{slug}.orchestrator.tasks` | 内部 AI Agent / MCP 任务调度总线 | 同上 Channel 40 三形态令牌 + `pipeline: {slug}-mcp-dispatch` + `exchange_endpoint` |

   - 三槽位幂等签发：`nats:api_key`、`nats:service_token`、`nats:jwt_token` 在同一 TCP 会话内首次命中即缓存于 `sess.minted`，重复订阅不刷爆签发计数；全输出严格零用户输入反射、零 OpSec 5 禁词（`ouroboros`/`helios`/`hlk`/`hl_sid`/`hlia`）。
4. **`PUB` / `HPUB` 严格零持久化零扇出与 `UNSUB` / `PING` / `PONG`**：
   - `PUB {subject} [reply-to] {bytes}` 与 `HPUB {subject} [reply-to] {hdrBytes} {totalBytes}` 在分配前校验字节数上界，解析后置位 `WriteAttempted = true`、记录净化主题名（上限 `16`）、在 `<= 4096 B` 预算内扫描跨通道令牌后立即 `defer clear(payload)` 销毁；
   - **绝对零磁盘/内存持久化、绝对零跨连接消息扇出、绝对零同连接回环扇出**（即便客户端在同一连接先 `SUB > s1` 再 `PUB`，服务端在返回 `+OK` 后绝不向任何订阅者转发所发布载荷）；
   - `UNSUB {sid} [max_msgs]` 完整维护或删除 `activeSubs`；`PING` 回 `PONG\r\n`；`PONG` 静默计入命令轨迹。
5. **LIFO `defer` 消除 TCP EOF 遥测竞态**：
   - `handleConn` 严格先注册 `defer func() { _ = conn.Close() }()`，**后注册** `defer func() { s.cfg.OnProbe(probe) }()`；Go 按 LIFO 逆序执行，确保 `Store.RecordNATSProbe` 同步落盘完成后对端才观察到 TCP EOF。

### 2.4 跨协议诱饵投放、`RecordNATSProbe` 4 级路径与 SOC 全栈联动

- **跨协议凭据投放**：
  - `GET /.env`（[`internal/site/lures.go`](../internal/site/lures.go)）：新增第 **16 枚** `ChannelEnv` HoneyToken 槽位 `"nats-url"`，输出 `NATS_URL=nats://{svcAccount}:{natsPass}@nats.{domain}:4222`；
  - Kubernetes Secret（[`internal/site/cloud.go`](../internal/site/cloud.go)）：`items[1].data` 新增 Base64 编码的 `nats_url`（复用当前 `ChannelK8sAPI` `rawTok`）。
- **`Store.RecordNATSProbe` 4 级路径优先级与归因（[`internal/engine/nats.go`](../internal/engine/nats.go)）**：
  - 路径按危害递增严格排序：**`/nats/pub`**（`WriteAttempted` → `nats_pub_attempt`） > **`/nats/sub`**（存在订阅 → `nats_subject_sub`） > **`/nats/auth`**（认证或伪造 → `nats_auth_forged` / `nats_auth_attempt`） > **`/nats`**（纯握手 → `nats_handshake`）；
  - 按 `Username > ClientName > ClientLang > "unknown"` 派生 `nats-client/{tag}` 实现并发回环 Worker 隔离；
  - 兑现跨协议令牌（如 `/.env` 或 K8s Secret 令牌）立即触发 `multi_worker_correlation` 并晋升 `L4`/`contain`。
- **CLI、ATT&CK、Timeline、Metrics 与告警**：
  - 启动参数：`ouroboros serve -nats-listen 0.0.0.0:4222`（默认 `""` 关闭）；
  - **MITRE ATT&CK 映射**：归入 **`T1213`**（`Data from Information Repositories`；发生有效凭据回兑叠加 `T1078`；**严格零 `T1530`**），Forensics / Console 均坚持显式 `route_kind == "nats_decoy"` / `method == "NATS"` / `/nats*` 优先于 `nats-client/` UA 兜底；
  - **Timeline / STIX / Sigma**：杀伤链时间线归入 **`collection`** 阶段；STIX 2.1 自动打标 `nats-decoy`；Sigma v2 Rule 3 纳入 `nats_decoy`；
  - **OpenMetrics & Prometheus**：新增无标签计数器 **`#75 ouroboros_nats_probes_total`** 与告警规则 **`#46 OuroborosNATSDecoyProbed`**（`ouroboros_active_defense` 组，`increase(ouroboros_nats_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`）；
  - **Console UI `OUROBOROS v8.0`**：协议态势条新增「**NATS 消息总线诱饵**」卡片（26 张卡之一），规范协议增至 30 项（`nats` → `"NATS Messaging"`）。

---

## 3. 支柱二（Pillar B）：纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`）

Ouroboros v8.0.0 将原附着于 C5 的基础 OCI 目录探测全面重构升级为独立高仿真 HTTP 诱捕面 **C9（`handleRegistryV2`）**，并分配独立 HoneyToken 通道 **`scene.ChannelRegistry = 41`**（规范名 `"registry"`），完整仿真 OCI Distribution Spec v1.1 镜像拉取全生命周期。

### 3.1 C5 -> C9 零冲突架构拆迁与路由隔离红线

对照 [`internal/site/site.go`](../internal/site/site.go)、[`internal/site/container_decoy.go`](../internal/site/container_decoy.go) 与 [`internal/site/registry_decoy.go`](../internal/site/registry_decoy.go)，v8.0.0 的 HTTP 诱捕流水线演进为 **C1..C9**：

1. **C5 精准收窄为纯 Docker Engine 5 路由（`handleContainerAPI`）**：仅保留 `/_ping`、`/version`、`/containers/json`、`/images/json`、`/containers/create`（全部保持 `ChannelContainerAPI = 25` 与 MITRE `T1610`），彻底移出原 `/v2`、`/v2/_catalog` 与 `/v2/{repo}/tags/list` 分支；
2. **C9 独立接管 OCI Distribution Spec v1.1（`handleRegistryV2`）**：严格挂载于 **C8 `handleAgentTrap` 之后、D `CustomLures` 之前**，通过 `parseRegistryRoute(normPath)` 精准接管 5 组 OCI 路由；
3. **非 OCI 邻居路径零拦截保证（经 `TestRegistryV2CustomProfileOpSecAndNonMatchingBypass` 与 `FuzzRegistryV2Routes` 强制验证）**：
   - **`/v2/_search`**：C7 Search 的 `isValidSearchIndex` 保留段表已显式排除 `"v2"`，C9 的 `parseRegistryRoute` 同样返回 `registryRouteNone`（`handled = false`），绝不错误拦截 `/v2/_search`（落入 Catch-All `404` 且零递增 `RegistryProbes`）；
   - **`/registry/v2/_catalog`**：不以 `/v2` 开头，C9 直接放行至 D 阶段 `LookupCustomLure`，保障自定义场景与预设诱饵零冲突（零递增 `RegistryProbes`）；
   - 其余未识别 `/v2/unknown/endpoint` 亦零拦截，彻底杜绝路由吞噬。

### 3.2 全部 5 组 OCI Distribution Spec v1.1 路由与防护守卫

所有命中 C9 路由的请求均递增 `tx.MarkRegistryProbe()`，并强制前置两道安全守卫：
- **编码异常拦截**：`hasEncodingAnomaly(r)` → `tx.MarkExploitProbe("registry_encoding_probe", normPath)` → `400 Bad Request`（`NAME_INVALID`）；
- **只读方法约束**：仅允许 `GET` / `HEAD`，其余方法（`POST`/`PUT`/`PATCH`/`DELETE` 等）→ `tx.MarkExploitProbe("registry_method_probe", normPath)` → `405 Method Not Allowed`（`UNSUPPORTED` + `Allow: GET, HEAD`）。

全线响应均携带标准响应头 **`Docker-Distribution-Api-Version: registry/2.0`**：

| # | 路由模板（`parseRegistryRoute`） | `route_kind` | 校验规则与错误码 | 成功响应（`200 OK`）、关键头与诱捕载荷 |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `GET\|HEAD /v2`（兼覆 `/v2/`） | `registry_base` | 方法与编码守卫 | `{}\n`；`X-Registry-Realm: https://registry.{domain}/v2/`；`ResourceID: "registry-v2"` |
| 2 | `GET\|HEAD /v2/_catalog` | `registry_catalog` | 方法与编码守卫 | 返回 4 个品牌规范仓库：`{slug}/auth-service`、`{slug}/payment-worker`、`{slug}/llm-orchestrator`、`{slug}/ml-weights-private`；签发 Ch41 `"catalog"` 槽位写入响应头 **`X-Registry-Trace`** |
| 3 | `GET\|HEAD /v2/{repo}/tags/list` | `registry_tags` | `validOCIRepoName`（`1..128 B`、`1..4` 段、`[a-z0-9][a-z0-9._-]*`、拒 `..`）失败返 `400 NAME_INVALID`（`registry_invalid_repo`） | 经 `canonicalizeRegistryRepo` 映射至 4 规范仓库之一（**绝对零用户输入反射**），返回固定 4 标签：`["latest", "prod-v2.14.3", "canary-hotfix", "debug-symbols"]` |
| 4 | `GET\|HEAD /v2/{repo}/manifests/{ref}` | `registry_manifest` | 先检 `validOCIRepoName`（`400 NAME_INVALID`），再检 `validOCIRef`（严格 `sha256:<64小写hex>` 或 `[A-Za-z0-9._-]{1,128}` 拒 `.`/`..`，失败返 `400 MANIFEST_INVALID` + `registry_invalid_manifest`） | `Content-Type: application/vnd.docker.distribution.manifest.v2+json`；返回确定性 Schema 2 Manifest，含 `Docker-Content-Digest: {manifestDigest}` 与 `ETag: "{manifestDigest}"` |
| 5 | `GET\|HEAD /v2/{repo}/blobs/{digest}` | `registry_blob_config` / `registry_blob_layer` | 先检 `validOCIRepoName`（`400 NAME_INVALID`），再检 `validOCIDigest`（严格 `sha256:<64小写hex>`，失败返 **`404 Not Found` `DIGEST_INVALID`** + `route_kind: "registry_invalid_digest"`） | 若 `digest == configDigest`，返回 `application/vnd.docker.container.image.v1+json`（Config JSON）；其余合法 digest 返回 `application/octet-stream`（USTAR `.tar.gz` 镜像层，`< 2 KiB`）；均附精确 `Docker-Content-Digest` |

### 3.3 `buildRegistryArtifacts` 确定性构造算法与字节级 SHA-256 100% 自洽

`buildRegistryArtifacts(tx *engine.Tx, safeRepo string)`（[`internal/site/registry_decoy.go`](../internal/site/registry_decoy.go)）彻底摒弃任何 `time.Now()`、随机数与无序 `map[string]any` JSON 序列化，保证同一战役、同一深度与同一规范仓库在跨时钟推进的任意次请求中输出**逐字节完全一致**的 OCI 制品三元组：

1. **固定时间锚点与有序 Go Struct**：
   - 元数据固定锚点 **`registryFixedTimestamp = "2026-01-15T00:00:00Z"`**；
   - USTAR `.tar` 与 Gzip 头统一锁定 **`zeroTime = time.Unix(0, 0).UTC()`**，Gzip `Header.OS = 255`；
   - 全部 JSON 载荷均由字段顺序确定的结构体（`ociManifestV2`、`ociImageConfig`、`registryLayerCredentials`）序列化，杜绝 Go Map 键序随机抖动导致摘要漂移。
2. **4 槽位幂等 Channel 41 HoneyToken 签发**（外加 `/v2/_catalog` 的 `"catalog"` 槽位共 5 处投放点）：
   - `cfg-deploy:{safeRepo}` → Image Config 环境变量 `REGISTRY_DEPLOY_KEY`
   - `cfg-model:{safeRepo}` → Image Config 环境变量 `MODEL_BUCKET_TOKEN`
   - `cfg-sign:{safeRepo}` → Image Config 环境变量 `INTERNAL_SIGNING_SECRET`
   - `layer:{safeRepo}` → 同时派生 3 种载体形态写入压缩镜像层文件：`API_KEY`（`TokenFormatAPIKey`）、`SERVICE_TOKEN`（原始 Bearer）与 `JWT_TOKEN`（`TokenFormatJWT`），并在 `credentials.json` 记录 `token_id`。
3. **USTAR `.tar` + `sync.Pool` `gzip.Writer`（`< 2 KiB`）四重 SHA-256 闭环校验**：
   - 以 `tar.FormatUSTAR`（`Mode: 0600`、`Uid: 0`、`Gid: 0`、`ModTime: zeroTime`）精确打包 2 个高诱惑力文件：
     1. **`app/.env.release`**：含 `SERVICE_REPO`、`RELEASE_DOMAIN`、`SERVICE_ACCOUNT`、`REGISTRY_ENDPOINT`、`API_EXCHANGE_URL`、`API_KEY`、`SERVICE_TOKEN`、`JWT_TOKEN`；
     2. **`etc/service/credentials.json`**：结构化发布凭据清单（含上述 3 形态 Ch41 令牌、`token_id` 与 `issued_at: "2026-01-15T00:00:00Z"`）；
   - 计算未压缩 `.tar` 字节的 SHA-256 → 填入 Config 的 **`rootfs.diff_ids[0]`**（`diffID`）；
   - 从包级 **`registryGzipPool`（`sync.Pool`）** 借出 `*gzip.Writer` 压缩 `.tar`（实测压缩后严格 **`< 2 KiB`**），归还前调用 `gw.Reset(io.Discard)` 防止内存持有；计算压缩后 `.tar.gz` 字节的 SHA-256 → **`layerDigest`**（填入 Manifest `layers[0].digest`、`layers[0].size` 与 Blob 响应头 `Docker-Content-Digest`）；
   - 序列化 `ociImageConfig` 并计算 SHA-256 → **`configDigest`**（填入 Manifest `config.digest`、`config.size` 与 Config Blob 响应头 `Docker-Content-Digest`）；
   - 序列化 `ociManifestV2` 并计算 SHA-256 → **`manifestDigest`**（填入 Manifest 响应头 `Docker-Content-Digest` 与 `ETag`）。
4. **OpSec 零泄露与零 `/.env` 膨胀的 K8s 凭据联动**：
   - 全部 5 组路由响应、HTTP 头与解压后的 `.tar.gz` 两文件经 `TestRegistryV2CustomProfileOpSecAndNonMatchingBypass` 核验零 OpSec 5 禁词、零用户输入反射；
   - Kubernetes Secret（[`internal/site/cloud.go`](../internal/site/cloud.go)）新增 **`oci_registry_url`**（`https://registry.{domain}`）与 **`oci_registry_token`**（直接复用 `ChannelK8sAPI` `rawTok`），同时保持 `/.env` 精炼不膨胀。

### 3.4 Forensics / Console 五步兼容判定序、ATT&CK 边界与可观测联动

为确保历史 `v5.0..v7.3` 离线日志（含旧 `container_api_registry_*` 记录）与 `v8.0.0` 新增 C9 遥测精确分流且互不污染，`internal/forensics/forensics.go`、`internal/console/graph.go`、`internal/engine/profile.go` 与 `cmd/ouroboros/main.go` 统一实施 **5 步确定性判定序**：

| 判定步序 | 条件表达式 | 归类协议 ID | MITRE ATT&CK 映射 | 设计意图 |
| :-: | :--- | :---: | :---: | :--- |
| **Step 1** | `strings.HasPrefix(rk, "registry_")` | **`registry`** | **`T1530` + `T1213`**（回兑 +`T1078`，**严格零 `T1610`**） | 优先锁死 C9 显式 `route_kind`（含 `registry_base` / `registry_catalog` / `registry_tags` / `registry_manifest` / `registry_blob_config` / `registry_blob_layer` / `registry_invalid_digest`） |
| **Step 2** | `strings.HasPrefix(rk, "container_api_")` | **`container_api`** | **`T1610`**（**严格零 `T1530` / `T1213`**） | 100% 兼容历史 v5.0–v7.3 日志中的 `container_api_registry_v2`/`_catalog`/`_tags` 及全部 C5 Docker Engine 路由 |
| **Step 3** | `isRegistryPath(lp)`（`isGraphRegistryPath` / `isLiveRegistryPath` / `isRegistryProfilePath` 严格校验 5 组 OCI 路径与合法 repo/ref/digest） | **`registry`** | **`T1530` + `T1213`**（回兑 +`T1078`，**严格零 `T1610`**） | 对缺失 `route_kind` 的原始 HTTP/边缘日志精准归因有效 OCI Registry v2 拉取 |
| **Step 4** | Docker Engine 路径（`/_ping`, `/version`, `/containers/*`, `/images/*`）及未命中 Step 3 的其余 `/v2/*`（如缺 `route_kind` 的 `/v2/_search`、`/v2/tags/list`、畸形 digest） | **`container_api`** | **`T1610`**（**严格零 `T1530`**） | 守住 `/v2/_search` 与非规范 `/v2/*` 路径不误触发 `registry` 与 `T1530` |
| **Step 5** | 其余非 `/v2` 路径（如 `custom_lure` `/registry/v2/_catalog`） | **`http`** | 不触发 `T1530` / `T1213` / `T1610` | 保护场景自定义诱饵与通用 HTTP 流量零串类 |

- **全栈可观测与 SOC 联动**：
  - **Timeline / STIX / Sigma / SARIF / 自主 AI 画像**：Timeline 归入 **`collection`** 阶段；STIX 2.1 打标 `registry-decoy`；Sigma v2 Rule 3 独立输出 `selection_registry`（`route_kind|startswith: registry_`，且纯 registry 事件**绝不误发** `selection_search_decoy`）；离线 Markdown 报告生成专属「OCI Registry v2 镜像仓库与凭据边界加固」处置建议；`engine/profile.go` 与 `forensics/sarif.go` 将 `registry` 纳入云表面（`hasCloud`），提升云原生供应链攻击体自主度识别；
  - **OpenMetrics & Prometheus**：新增无标签计数器 **`#76 ouroboros_registry_probes_total`** 与告警规则 **`#47 OuroborosRegistryDecoyProbed`**（`ouroboros_active_defense` 组，`increase(ouroboros_registry_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`）；`ouroboros doctor` 同步升级 **`Version = "v8.0.0"`** 与 **`DefaultExpectedMetricFamilies = 76`**；
  - **Console UI `OUROBOROS v8.0`**：新增「**OCI 镜像仓库 v2 诱饵**」协议卡（共 26 张卡），规范协议达 **30 项**（`registry` → `"OCI Registry v2"`），严格保持 **22 控制面端点**与 **7 处严格 CSP 审计模块**。

---

## 4. CLI 实战演练与端到端验证命令

```bash
# 1. 启动启用 NATS/JetStream 线缆诱饵 (-nats-listen) 与默认开启 C9 OCI Registry v2 的 Ouroboros v8.0.0
./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -nats-listen 127.0.0.1:4222 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key

# 2. 模拟攻击者通过 C9 OCI Registry v2 完整拉取 Manifest -> Config -> .tar.gz Layer 并校验 SHA-256
curl -fsS -i http://127.0.0.1:8080/v2/
curl -fsS http://127.0.0.1:8080/v2/_catalog | jq .
curl -fsS http://127.0.0.1:8080/v2/stratos-k8s/auth-service/tags/list | jq .
curl -fsS http://127.0.0.1:8080/v2/stratos-k8s/auth-service/manifests/latest -o /tmp/manifest.json
CFG_DIGEST=$(jq -r '.config.digest' /tmp/manifest.json)
LAYER_DIGEST=$(jq -r '.layers[0].digest' /tmp/manifest.json)
curl -fsS "http://127.0.0.1:8080/v2/stratos-k8s/auth-service/blobs/${CFG_DIGEST}" | jq '.rootfs.diff_ids'
curl -fsS "http://127.0.0.1:8080/v2/stratos-k8s/auth-service/blobs/${LAYER_DIGEST}" -o /tmp/layer.tar.gz
sha256sum /tmp/layer.tar.gz
tar -tzvf /tmp/layer.tar.gz   # 输出 app/.env.release 与 etc/service/credentials.json

# 3. 核验 Doctor v8.0.0 (期望 76 族) 及 OpenMetrics #75 / #76 指标
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/metrics \
  | grep -E '^ouroboros_(nats|registry)_probes_total '

# 4. 运行 ouroboros-sim v8.0.0 全开 33 项专项快测 (-nats/-registry) 与 -gauntlet 14/14 演练场
go run ./cmd/ouroboros-sim -json
go run ./cmd/ouroboros-sim -gauntlet -json
```

---

## 5. v8.0.0 真机验证、Fuzz 与性能基准实测汇总

全部实测数据采集自无并发干扰的当前宿主机（`go1.24.3 linux/amd64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **静态检查与全仓竞态测试** | `go vet ./... && go test -race -count=1 ./...` | **39/39** 有测 Go 包全绿 PASS（含新增包 #39 `internal/natsdecoy` 及 AST 零出站拨号证明、`internal/site/registry_decoy_test.go` SHA-256 自洽与零冲突旁路、`internal/engine/nats_test.go`、`internal/forensics` 5 步判定序、`internal/console` 26 卡 / 30 协议 / 76 族、`internal/doctor` 76 族、`internal/adversary` 14/14 有线、`cmd/ouroboros*`） |
| **Bench #78 (`natsdecoy`)** | `BenchmarkNATSWireSession-4` (`-benchtime=100ms`) | `814` 迭代、**`137,451 ns/op` (`137.45 µs/op`)**、`63,963 B/op`、`318 allocs/op`（经 `net.Pipe` 完整执行 `INFO` → `CONNECT` 回兑跨通道令牌并 `clear()` 清零 → `PING`/`PONG` → `SUB >` 交付全部 5 条世界品牌主题携带 Channel 40 三形态令牌 → `PUB` 零扇出 → `UNSUB`，绝对零出站拨号） |
| **Bench #79 (`site`)** | `BenchmarkRegistryV2Serve-4` (`-benchtime=100ms`) | `1,603` 迭代、**`74,795 ns/op` (`74.80 µs/op`)**、`26,755 B/op`、`109 allocs/op`（轮询全部 C9 OCI Registry v2 路由：`/v2/`、`/v2/_catalog`、`/tags/list`、`/manifests/latest`、Config Blob 与 `< 2 KiB` USTAR `.tar.gz` Layer Blob，含 `sync.Pool` gzip 压缩与四重 SHA-256 自洽计算） |
| **Fuzz #47 (`natsdecoy`)** | `FuzzNATSWireAndSubjects` (`internal/natsdecoy/fuzz_test.go`) | 覆盖 `ValidSubject`/`MatchSubject` 数学不变量（自反性、通配符 `>` 全覆盖）、`readProtocolLine` 防 OOM 上界、全状态机无套接字 `handleConn`（`CONNECT`/`PING`/`PONG`/`SUB`/`HPUB`/`PUB`/`UNSUB`、超大载荷 `99999999`、`hdr > total`、畸形 CRLF）：强断言字段截断上限、零 OpSec 5 词泄露与零 panic |
| **Fuzz #48 (`site`)** | `FuzzRegistryV2Routes` (`internal/site/fuzz_test.go`) | 覆盖 6 类 C9 路由（含 `/v2`、`/v2/`、`_catalog`、`tags/list`、`manifests`、`blobs`）+ 3 类邻居旁路（`/v2/_search`、`/registry/v2/_catalog`、`/v2/unknown/endpoint`）叠加多 HTTP 方法与编码异常查询：强断言邻居零拦截、`Docker-Distribution-Api-Version: registry/2.0`、`HEAD` 零正文、零用户输入反射、Layer `< 2 KiB` + 真实 gzip/USTAR 2 文件校验、Manifest/Config/Layer SHA-256 与响应头逐字节一致、零禁词与零 panic |
| **`ouroboros-sim` 33 专项** | `ouroboros-sim -json`（默认 16×3 全开 33/33） | **`PASS`**、`1,648` 请求 `0` 失败、`0` `429`/`421`、**`340.89 ms`**（**`4,834.35 req/s`**）、P50 `468 µs`、活跃堆 `26.03 MiB`、**`nats_checks_passed=16/16`**（NATS Wire `INFO`/`CONNECT`/`PING`/`SUB >` 5 主题 Ch40/`PUB` 零扇出 + `#75` 核验）、**`registry_checks_passed=16/16`**（C9 全路由拉取 + SHA-256 校验 + `.tar.gz` 解包 Ch41 回兑 + `#76` 核验）、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=34,329,964`、**`avg_est_adcr=4,554.23×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 14 路有线 + C9） | **`PASS` Grade `A+`**、**`108.50 ms`**、`version=v8.0.0`、`attack_recall=1.0000`、`benign_fpr=0.0000`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (14/14)`**（含第 14 路 NATS 实网回兑）、`cloud_pivot` 实测覆盖 C9 `.tar.gz` 解包 + `registry` 通道 + 10 ATT&CK、`mttd=1.14 ms`、`mttc=9.32 ms`、`avg_est_adcr=1,765.28×`、`est_attacker_tokens_burned=463,261`、离线取证 `349` 条记录 `0` 错误、**`13` 项 ATT&CK / `32` 实兑通道**（新增 `"nats"` 与 `"registry"`） |

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **C5 Docker Engine 5 路由收窄说明、MySQL v10 与 `ouroboros doctor v8.1.0`（默认期望 78 族）**详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆诱饵（`internal/kafkadecoy`, 包 #38, Channel 39）与 OASIS SARIF 2.1.0 离线/在线同构导出**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire 诱饵（`internal/mongodecoy`, 包 #37, Channel 38）与自主 AI 攻击智能体行为画像引擎**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 零出站代理诱饵（`internal/socksdecoy`, 包 #36, Channel 37）与零重构虚拟补丁编译器**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 欺骗面全景、**42 通道 HoneyToken**、**C1..C9 HTTP 诱饵面**与 **15 路解耦线缆诱饵（+ SSH 共 16 路）**详见 [欺骗面与因果循环设计](deception-design.md) 与 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- 离线日志取证、**14 项冻结 MITRE ATT&CK v15.1**、**31 规范协议**与 **13 种离线取证格式（含 `attack-navigator` 与 `sarif`）**详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen` 与 `forensics -format attack-navigator`）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5 零出站连接 AST 静态证明、C9 SHA-256 自洽与零反射边界、`ValidateAttackNavigator` 与 CSP 静态审计及 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
