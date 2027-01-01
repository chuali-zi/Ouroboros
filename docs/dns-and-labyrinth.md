# Ouroboros v8.1.0 外带 DNS 金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出权威手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.1.0**（始于 v3.3.0）四大核心外带诱捕、循环迷宫、零停机边缘热重载与在线 SOC 导出能力的权威工程手册，全部条款逐字核对自仓库 Go 1.22 零依赖源码（**v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 包 #40, `-modbus-listen`, Channel 42 `ChannelModbus`, 零出站拨号 AST 静态证明）与 MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构覆盖层导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportNavigator`）详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)**，v8.0.0 纯 Go NATS / JetStream 消息总线线缆协议诱饵（`internal/natsdecoy`, 包 #39, `-nats-listen` `:4222`, Channel 40 `ChannelNATS`）与 C9 纯 Go OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)，v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵与 OASIS SARIF 2.1.0 离线/在线导出详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)，v7.2.0 纯 Go MongoDB Wire 文档库诱饵与自主 AI 智能体行为指纹评分画像器详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)，v7.1.0 纯 Go SOCKS5 内网横向代理线缆诱饵与零重构虚拟补丁编译器详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)，v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器与密码学签名事件取证归档包详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)，纯 Go MQTT 3.1.1 IoT/OT 诱饵与 C8 AI Agent 认知陷阱详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)，纯 Go gRPC/h2c 诱饵与离线/在线杀伤链血缘时间线详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)，7 格式离线金丝雀与 OASIS TAXII 2.1 详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)，AMQP 0-9-1 与 C7 搜索集群诱饵详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)，签名策略分发包与集群指挥面详见 **[签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)**，自主攻击 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 **[自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)**，Vault/Consul/etcd v3 云密钥控制面、Edge Per-IP 突发自动分流与 Bridge `drift` 审计详见 **[云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)**，Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 **[数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)**，MySQL v10 诱饵、Docker Engine C5 容器逃逸诱捕面与 `ouroboros doctor` 7+1 项自检详见 **[MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)**，原生 TLS JA4、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE 与 24/7 日志轮转详见 **[TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)**，多节点 HMAC 联邦与 **14 项冻结 MITRE ATT&CK v15.1** / **31 规范协议** / **13 格式（含 `attack-navigator`）**离线取证详见 **[联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)**，远程签名拉取、`Authorization: ApiKey` 提取、突发自动分流、原生 TLS 与多诱饵池详见 **[Fail-Open 边缘代理指南](edge-proxy.md)**）：

1. **纯 Go RFC 1035 UDP DNS 外带金丝雀诱饵（`internal/dnsdecoy/`）**：零 `internal/engine` / `regexp` / `os/exec` 依赖架构、严苛反放大边界、栈上零分配压缩指针防环、Base64url 原大小写保留提取、全记录类型确定性合成、`ChannelDNS = 18` 与 `-dns-listen`（同步承接 7 格式离线金丝雀资产中内嵌的 `<raw>.oast.<dnsZone>` 外带查询）；
2. **深度 Git 侦察与循环 S3 XML 对象存储迷宫（`internal/site/labyrinth.go`）**：6 条深度 `/.git/*` 路由（与既有 `/.git/config` `ChannelGit = 2` 严格区分，签发 `ChannelGitCommit = 20`）、`/s3/<bucket>` `ListBucketResult` v2 跨 `max_depth` 循环翻页永不 `429`，以及 `/s3/<bucket>/<key>` 4 类高仿真工件内嵌 `ChannelObjectStore = 19` 与 `<tok>.oast.<domain>` 金丝雀域名；
3. **`ouroboros-edge v8.1.0` 零停机原子策略热重载（`internal/edge/{proxy,puller,metrics}.go`, `cmd/ouroboros-edge/main.go`）**：`atomic.Pointer[Policy]` 热路径无锁、`reloadMu` 防 ABA、坏策略保留旧策略在线、本地 `SIGHUP` / `POST /edge/reload` + 远程签名策略拉取防回滚热更新与 **20 族 Edge 指标**；
4. **SOC 检测规则、结构化 IOC、MITRE ATT&CK Navigator v4.5、OASIS SARIF 2.1.0、零重构虚拟补丁、自主 AI 画像与事件取证包一键导出套件（`internal/engine/{soc_export,profile}.go`, `internal/console/`）**：`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv`（6 类 IOC 覆盖全协议含 `modbus`/`nats`/`registry`/`kafka`/`mongodb`/`socks5`/`mqtt`/`agent_trap`/`grpc`/`canary` 与 `type="ja4"`，含 OWASP CSV 公式注入防护与弱 `ETag`/`304`）、**`GET|HEAD /control/export/attack-navigator.json`**（第 23 号控制面端点，MITRE ATT&CK Navigator Layer Format v4.5 / `ouroboros-attack-navigator-v1` / 14 项冻结 MITRE ATT&CK v15.1 确定性计分 `1..100` / 6 阶安全管线 / `60 req/10s` / 弱 ETag `304` / `X-Ouroboros-Navigator-Techniques` / 仅 `GET 200` 递增 `#78`）、`GET|HEAD /control/export/sarif.json`（OASIS SARIF 2.1.0 / 8 规则 / 仅 `GET 200` 递增 `#74`）、`GET|HEAD /control/agent-profiles`（自主 AI 智能体行为画像 `ouroboros-agent-profile-v1`）、`GET|HEAD /control/mitigations`（4 目标零重构虚拟补丁编译导出）、`GET|HEAD /control/incident-bundle.tar.gz`（密码学签名 `ouroboros-evidence-v1` 事件取证归档包）、`GET /control/timeline`、OASIS TAXII 2.1 只读服务端（`GET /control/taxii2/*` 5 端点）及 **Console UI `OUROBOROS v8.1`**（**23 控制面端点** + 7 处严格 CSP 静态审计模块含第 5 处 `EVIDENCE & SIEM MODULE` 承载 `#exportNavigator`「导出 ATT&CK 图层」与 `#exportSARIF`「导出 SARIF 2.1.0」且 `page.html` 零 `http://`/`https://` + 自主 AI 智能体画像面板 `#agentProfilerPanel` + 虚拟补丁导出抽屉 `#openMitigations`/`#mitigationDrawer` + 一键签名取证包下载 + SIEM 实时转发状态面板 + 7 主导航含杀伤链时间线 Tab + `#openTaxii` 抽屉 + **27 张协议卡**含「Modbus-TCP 工控诱饵」+ `/control/cluster` 联邦集群与策略面（含 `siem` 状态）+ **31 规范协议 / 42 通道 / 14 项冻结 MITRE ATT&CK v15.1** 纯 SVG 5 层攻击拓扑图谱）。

---

## 1. 端到端闭环架构总览

从离线 7 格式金丝雀、HTTP 侦察面、深度 Git 与循环 S3 迷宫投放 `OOB_TELEMETRY_HOST` / `<tok>.oast.<domain>` 金丝雀域名，到 UDP DNS 外带回连触发跨协议 `L4`/`contain` 裁决、SSE 毫秒级推送至支持远程签名策略防回滚热更新、Per-IP 突发自动分流、原生 TLS 与多诱饵高可用池的 `ouroboros-edge v8.1.0` 与多节点 HMAC 联邦网，同时锁外异步推送至 4 格式实时 SIEM/SOAR 导出器（`internal/siem`），最终在 Console UI `OUROBOROS v8.1` 自主 AI 智能体画像面板、杀伤链时间线、集群指挥面、虚拟补丁导出抽屉、TAXII 2.1 抽屉与纯 SVG 攻击拓扑中实时高亮并一键导出 MITRE ATT&CK Navigator Layer v4.5（`#exportNavigator`）、OASIS SARIF 2.1.0（`#exportSARIF`）、零重构虚拟补丁（`nginx`/`envoy`/`k8s-netpol`/`modsec`）、签名事件取证包（`.tar.gz`）、Sigma v2 规则与 IOC JSON/CSV，全链路构成完整的“诱捕 → 外带归因 → 零停机边缘与跨节点遏制 → ATT&CK Navigator v4.5 / SARIF 2.1.0 / 自主 AI 画像 / 虚拟补丁 / SIEM / SOC / Timeline / TAXII / 签名取证沉淀”闭环：

```mermaid
flowchart LR
    subgraph Recon["1. HTTP 侦察、离线金丝雀与循环迷宫 (internal/site + internal/canary)"]
        ENV["离线7格式金丝雀 & GET /.env (投放 OOB_TELEMETRY_HOST / MODBUS_PLC_ENDPOINT / NATS_URL / KAFKA_SASL_PASSWORD + KAFKA_BROKERS / MONGODB_URI / SOCKS5_PROXY / MQTT_URL / GRPC_ENDPOINT / AMQP_URL / ELASTICSEARCH_URL / LDAP_URL / MEMCACHED_ADDR / MYSQL_URL / SMTP_URL)"]
        GIT["深度 Git 6路由 (/.git/logs/HEAD 等, ChannelGitCommit=20)"]
        S3["循环 S3 XML 迷宫 (/s3/bucket 跨 max_depth + 4类工件, ChannelObjectStore=19)"]
    end

    subgraph OOB["2. 纯 Go RFC 1035 UDP DNS 外带金丝雀 (internal/dnsdecoy)"]
        WIRE["wire.go 反放大防环解析 (MaxPacket=512 / 栈位图 / 原大小写 RawLabels)"]
        DNSSRV["server.go 限速与全记录合成 (A/AAAA/TXT/SRV/CNAME/MX/NS, ChannelDNS=18)"]
        WIRE --> DNSSRV
    end

    subgraph Core["3. 因果引擎与回环观测台 (internal/engine + internal/console + internal/siem)"]
        ENG["RecordDNSProbe (dns-client/exfilLabel -> L4/contain 锁外扇出 + SIEM/联邦同步)"]
        EXP["SOC, ATT&CK Navigator v4.5, SARIF 2.1.0, Profiles, Mitigations, Evidence, Timeline & TAXII 2.1 (/control/export/attack-navigator.json + /control/export/sarif.json + /control/agent-profiles + /control/mitigations + /control/incident-bundle.tar.gz + /control/timeline + /control/taxii2/* + /control/export/{sigma,iocs,stix21})"]
        MET["OpenMetrics (/control/metrics 78族84序列) + Console UI v8.1 (23端点 + #exportNavigator + #exportSARIF + 自主AI画像 + 虚拟补丁导出 + 一键取证包 + SIEM状态 + Timeline + TAXII + 27协议卡 + /control/cluster + 纯SVG拓扑)"]
        ENG --> EXP
        ENG --> MET
    end

    subgraph Edge["4. 零停机热重载与高可用边缘代理 (ouroboros-edge v8.1.0)"]
        PRX["Proxy 热路径无锁 atomic.Pointer + BundlePuller防回滚热更新 + BurstTracker + 16节点池"]
        RLD["本地重载 (SIGHUP / POST /edge/reload) + 远程签名包防回滚热切 (reloadMu 防ABA)"]
        EMET["回环管理面 (/edge/stats + /edge/metrics 20族20序列)"]
        RLD --> PRX
        PRX --- EMET
    end

    ENV -->|"tok.oast.domain"| WIRE
    GIT -->|"tok.oast.domain"| WIRE
    S3 -->|"tok.oast.domain"| WIRE
    DNSSRV -->|"OnProbe (先于 WriteTo) + VerifyToken / MintToken"| ENG
    DNSSRV -.->|"TXT 签发 ChannelDNS=18 回兑 HTTP"| Recon
    ENG -->|"SSE /control/verdicts/stream (L4 实时预热)"| PRX
    EXP -->|"ATT&CK Navigator v4.5 / SARIF 2.1.0 / 自主AI画像 / 虚拟补丁(4目标) / SIEM(4格式) / 签名取证包 / Sigma v2 / IOC JSON & CSV / Prometheus 49告警"| SOC["SOC / SIEM / SOAR / 网关"]
    PRX -->|"L3/L4 与突发静默影子分流"| Recon
```

---

## 2. 纯 Go RFC 1035 UDP DNS 外带金丝雀诱饵（`internal/dnsdecoy/`）

当自主进攻 Agent 或自动化漏洞利用链（SSRF、命令注入、模板注入、CI/CD 凭据测试脚本）从 `/.env`、`/.git/logs/HEAD`、`/.git/COMMIT_EDITMSG` 或 S3 工件中提取 `<tok>.oast.<domain>` 并发起带外 DNS 解析时，`internal/dnsdecoy` 在纯内存中承接 RFC 1035 UDP 查询、提取大小写敏感 HoneyToken 与外泄前缀标签，并立即完成跨协议归因。

### 2.1 零 `engine` / `regexp` 依赖与回调解耦架构

- **严格 Import DAG 核验**：`go list -f '{{.Imports}}' ./internal/dnsdecoy` 仅包含 Go 1.22 标准库与 `internal/scene`，**严禁导入 `internal/engine`、`regexp`、`os/exec` 或任何第三方库**。
- **三项解耦回调（`dnsdecoy.Config`）**：
  - `VerifyToken func(raw string) (scene.TokenClaims, string, int, bool)`：在组合根 `cmd/ouroboros` 中注入 `scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)`，支持无锁跨宽限纪元多槽验签；
  - `MintToken func(req MintRequest) (rawToken, tokenID string, ok bool)`：敏感或金丝雀 `TXT` 查询时调用 `store.MintDataDecoyToken(req.CampaignID, req.IP, scene.ChannelDNS, req.Depth)`，无锁签发 **`ChannelDNS = 18`（`"dns"`）** HoneyToken；
  - `OnProbe func(Probe)`：在 `cmd/ouroboros` 中桥接至 `store.RecordDNSProbe(toEngineDNSProbe(p))`。
- **零竞态回调时序（`(*Server).Serve`）**：每个 UDP 报文处理协程严格按 **`s.HandlePacket` → `cfg.OnProbe(*probe)` → `pc.WriteTo(resp, remoteAddr)`** 顺序执行，确保客户端一收到 DNS 应答时，引擎内计数、令牌血缘与 SSE 裁决已完全落库，彻底消除 UDP 异步竞态。退出时通过 `ctx.Done()` 关闭套接字并 `defer wg.Wait()` 完整排空在途协程。
- **独立回退模式**：未注入 `VerifyToken`/`MintToken` 回调时，若提供 `Config.SigningKey` 自动回退至 `scene.VerifyAnyToken` / `scene.EncodeToken`；否则生成确定性、世界品牌化占位令牌，便于单包隔离测试。

### 2.2 线缆解析与反放大（Anti-Amplification）安全硬边界

UDP 监听天然面临源 IP 伪造反射放大与畸形压缩指针死循环攻击。`internal/dnsdecoy/wire.go` 与 `server.go` 实施五层刚性防护：

| 安全边界 / 导出常量 | 源码精确值 | 防护机理与处置动作 |
| :--- | :---: | :--- |
| `DNSHeaderBytes` / `MaxPacketBytes` / `MaxResponseBytes` | `12` / `512` / `512` | 读取缓冲为 `[MaxPacketBytes + 1]byte`，严格只处理 `12 <= len(pkt) <= 512`；所有响应恒 `<= 512 B`（超限兜底回 0 Answer `NODATA`），杜绝 EDNS 放大。 |
| `isStandardQueryHeader` 请求门禁 | `QR=0`, `OPCODE=0`, `TC=0`, `QD=1`, `AN=0`, `NS=0`, `AR<=4` | `QR=1`（响应包）、非标准查询、截断包或异常节数**静默丢弃（0 字节响应，`respond=false`）**，避免被用作反射放大器或参与报文乒乓。 |
| 畸形 QNAME / 指针环 / 截断包 | 12 字节 `FORMERR` | 头部合法但名称畸形/越界/截断时，仅返回固定 **12 字节** `FORMERR`（`QD=0, AN=0`），恒满足 `len(resp) == 12 <= len(req)`（放大因子 `<= 1.0`）。 |
| 压缩指针防环 | 栈上 `[8]uint64` 位图 + `MaxCompressionJumps = 16` | `decodeName` 在栈上分配 512-bit 访问位图（**零堆分配**），对任意已访问偏移或超过 16 次跳转立即返回 `ErrCompressionLoop`；拒绝 `0x40`/`0x80` 保留标签位。 |
| 域名长度与标签上限 | `MaxLabels = 128`, `MaxLabelBytes = 63`, `MaxQNameBytes = 253` | 逐字节校验范围 `[0x21..0x7e]` 且排除 `.`，既允许 Base64url 大小写与 `_`、SRV `_tcp` 标签，又拒绝空白与控制字符。 |
| 高放大 / 区域传送拦截 | `TypeANY (255)`, `TypeAXFR (252)`, `TypeIXFR (251)` 及非 `IN`/`ANY` 类 | 一律返回 **`RCodeNotImp (4, "NOTIMP")`** 且 **0 条 Answer RR**，彻底堵死 `ANY` 放大与区传送探测。 |
| 响应压缩与 TXT 截断 | `0xC00C` 指针 + `maxTXTPayloadBytes = 192` | 每条 Answer RR 的 `NAME` 强制编码为 2 字节压缩指针 `0xC00C`（指向偏移 12 的 Question QNAME）；`TXT` 载荷硬限 `192 B` 并按 `MaxTXTSegmentBytes = 255` 分段。 |
| 非阻塞并发上限 | `DefaultMaxConcurrent = 64`（钳制 `1..512`） | `Serve` 通过非阻塞 `select` 抢占信号量槽，满载直接丢弃过载包，杜绝协程洪水。 |
| 有界 LRU 每 IP 令牌桶 | `DefaultRatePerIPPerSec = 30` (`1..1000`), `DefaultRateBurst = 60` (`1..2000`), `MaxRateBuckets = 4096` | O(1) 双向链表 + 哈希表 LRU 令牌桶，满 4096 桶原地驱逐并复用最久未用节点，免疫随机伪造源 IP 洪水导致的内存膨胀；超频包**静默丢弃**。 |

导出的线缆函数与哨兵错误：`ParseQuery`、`BuildQueryPacket`、`ParseResponse`、`QTypeName`、`RCodeName`；`ErrPacketTooShort`、`ErrPacketTooLarge`、`ErrNotStandardQuery`、`ErrMalformedName`、`ErrCompressionLoop`、`ErrTruncatedPacket`、`ErrResponseTooLarge`。

### 2.3 Base64url 原大小写保留与金丝雀提取规则

Ouroboros HoneyToken 采用大小写敏感的 `base64.RawURLEncoding` 并含前缀分隔符 `_`（如 `<prefix>_<32字符>`），因此 `internal/dnsdecoy` **绝不**在解码阶段直接全局小写化：

1. **双形态存储（`Question`）**：`decodeName` 同时保留线缆原大小写的 `RawLabels` / `RawName` 与 ASCII 小写化的 `Labels` / `Name`。`buildResponsePacket` 在应答的 Question 段**原样回显 `RawLabels`**，兼顾大小写敏感客户端（0x20 bit randomization 等）。
2. **令牌提取流水线（`inspectCanary`）**：
   - **单标签验签**：扫描 `RawLabels` 中长度 `35..44` 且含 `_` 的标签送 `VerifyToken`；
   - **相邻双标签拼接验签**：若未命中，尝试相邻两标签直接拼接（总长 `35..44` 且含 `_`，支持攻击者手动拆分令牌），单包总验签次数硬限 `maxVerifyAttempts = 16`；
   - **伪造前缀识别**：若均未验签通过，检测是否以 `<tokenPrefix>_` 或 `ak_<tokenPrefix>_` 开头（大小写不敏感），命中则标记 `ForgedToken = true, IsCanary = true`；
   - **外带金丝雀标记与 `ExfilLabel` 提取**：检测小写标签是否含 `oast` / `exfil` / `oob`；只要 `IsCanary == true`，提取位于金丝雀标记或匹配区域后缀（`BrandDomain` / `OrgMesh` 最长后缀）之前、最左侧的非令牌/非标记原始标签作为 `ExfilLabel`（截断至 `<= 64 B`）。

### 2.4 全记录类型世界品牌化确定性合成（零 OpSec 泄露）

所有应答均由 `SHA-256(seed | qtype | domain | lowerQName)` 确定性派生，自定义 `scene.Profile` 全记录类型零 `helios` / `hl_sid` / `hlia` / `hlk` / `ouroboros` 残留：

| 记录类型 | 确定性合成规则（`TTL = 60`） | 关键特性 |
| :--- | :--- | :--- |
| **`A` (`1`)** | 金丝雀/OAST 查询返回 RFC 5737 TEST-NET-2 `198.51.100.<10..249>`；常规查询返回 RFC 1918 `10.240.<1..250>.<10..249>` | 永不指向真实公网主机，避免引导攻击者误伤第三方。 |
| **`AAAA` (`28`)** | RFC 3849 文档前缀 `2001:db8:0100:...`（金丝雀）或 `2001:db8:0010:...`（常规） | 确定性 128-bit IPv6，末字节落于 `1..254`。 |
| **`TXT` (`16`)** | 金丝雀或子域含敏感关键词（`secret`/`token`/`auth`/`cred`/`vault`/`kms`/`key`/`bootstrap`/`deploy`/`admin`/`backup`/`iam`/`jwt`/`session`/`config`/`ops`/`canary`/`oast`/`exfil`/`oob`，排除 `_spf`/`_dmarc`/`_domainkey` 与区域后缀本身）时调 `MintToken(ChannelDNS = 18)` 返回 `v=ops1; zone=<domain>; token=<rawTok>; api=https://<meshHost>/api/v1/auth/exchange`（`<= 192 B` 分级裁剪）；普通查询返回品牌化 `v=spf1` 或 `_dmarc` `v=DMARC1` | 反向向攻击者投放 **`ChannelDNS = 18`** 令牌，诱导其回兑 HTTP `/api/v1/auth/exchange` 形成双向跨协议闭环！ |
| **`SRV` (`33`)** | `_ssh._tcp` → 端口 `2222`；`_redis._tcp` → `6379`；`_postgres`/`_postgresql`/`_pg` `_tcp` → `5432`；其余默认 `443`（优先级 `10`、权重 `100`） | 若配置 `OrgMesh` 多主机则轮选 `meshHosts`，否则指向 `ssh/redis/postgres/<service>.<domain>`，引导横向移动至其他协议诱饵。 |
| **`CNAME` (`5`)** | 轮选 `OrgMesh` 主机或 `<service>.<domain>`（自动避开与 `qname` 相等形成自环，依次回退 `edge.` / `gw.`） | 零自引用环路。 |
| **`MX` (`15`)** | `10 mx1.<domain>`（若查询 `mx1.<domain>` 自身则返回 `10 mx2.<domain>`） | 品牌化邮件交换记录。 |
| **`NS` (`2`)** | `ns1.<domain>` / `ns2.<domain>` | 品牌化权威域名服务器。 |
| **`PTR` (`12`) / `SOA` (`6`)** | `PTR` 合成 `<region>-<tier>-<01..09>.<domain>`；`SOA` 返回 `ns1.<domain> hostmaster.<domain> 2026123001` | 兼容 `dig -x` 与常规区域检查；其余未支持类型回 `NOERROR` `NODATA`。 |

### 2.5 CLI 启动、引擎归因与 NAT / 并发 Worker 隔离

- **启用参数**：`ouroboros serve -dns-listen 0.0.0.0:5353`（默认 `""` 关闭；经 `listenUDP` 严格校验数值 `IP:port` 或 `:port`，拒绝 IPv4-in-IPv6 与 zone，启动打印 `DNS Decoy: <addr>`）。
- **诱饵投放**：`GET /.env` 输出 `OOB_TELEMETRY_HOST=<oobTok>.oast.<domain>`（`ChannelEnv = 1`, slot `"oob-dns"`）。深度 Git 与 S3 工件同样嵌入 `<tok>.oast.<domain>`。
- **引擎归因（`internal/engine/dns.go` `RecordDNSProbe`）**：
  - 统一经 `recordDataDecoyProbe(protoDNS)` 写入，字段固定为 `method = "DNS"`、`routeKind = "dns_decoy"`、`probeCategory = "dns_probe"`、`ownChannel = scene.ChannelDNS (18)`；金丝雀/令牌/伪造/带 `ExfilLabel` 查询记 `path = "/dns/canary"`，常规查询记 `path = "/dns/query"`。
  - **并发同源 IP Worker 隔离**：当 `ExfilLabel != ""` 时，合成 `ua = "dns-client/" + exfilLabel`（否则 `"dns-client"`），确保共享企业 NAT 或 `ouroboros-sim` 16 并发战役共用 `127.0.0.1` 查询 `sim-dns-c<idx>.<oobHost>` 时，各战役拥有独立 `WorkerID`、`CorrelationAccuracy == 1.0`。
  - 跨协议有效令牌命中后立即触发 `honeytoken_redeemed` + `multi_worker_correlation` 并晋升 **`L4` / `contain`**，在完全释放引擎锁后向 `/control/verdicts/stream` 与异步 Sink 扇出；STIX 2.1 自动附加 `"dns-decoy"` 标签，OpenMetrics 递增 `#45 ouroboros_dns_probes_total` 并可触发 `OuroborosDNSDecoyProbed` 告警。

---

## 3. 深度 Git 侦察与循环 S3 XML 对象存储迷宫（`internal/site/labyrinth.go`）

在 `internal/site/site.go` 的请求分发管线中，`C3 (handleLabyrinth)` 紧接 `C2 (handleCloudOrK8s)` 之后、`C4 (handleAIGateway)` 与 `D (CustomLures)` 之前执行；既有的 `/.git/config` 保持在 `A` 段不变（继续使用 `ChannelGit = 2`, `"git"`），确保 100% 向后兼容。

### 3.1 深度 Git 侦察（6 条 `/.git/*` 路由 + `ChannelGitCommit = 20`）

现代扫描器与进攻型 Agent 命中 `/.git/config` 后通常会继续抓取 `HEAD`、`packed-refs`、提交历史与 `COMMIT_EDITMSG` 以翻找硬编码密钥。`handleDeepGit` 针对以下 **6 条深度 Git 路径**仅放行 `GET`/`HEAD`（其余方法标记 `labyrinth_git_probe` 并返回 `405` + `Allow: GET, HEAD` JSON），全部返回 `text/plain; charset=utf-8`、`RouteKind: "labyrinth_git"`，所有 40 位十六进制 OID 均由 `SHA-256("labyrinth|" + seed + "|" + campaignID + "|" + label)` 确定性派生，零 OpSec 泄露：

| 路由路径 | 签发通道与 Slot | 响应内容与诱捕目标 |
| :--- | :---: | :--- |
| `/.git/HEAD` | — | `ref: refs/heads/main`，引导抓取主分支引用。 |
| `/.git/refs/heads/main` | — | 40 位确定性 `headOID`。 |
| `/.git/packed-refs` | — | 包含 `refs/heads/main`、`refs/heads/release/prod` 与当前分片 `refs/tags/<ReleaseTag>`。 |
| `/.git/objects/info/packs` | — | `P pack-<packOID>.pack`，仿真 Git 对象包索引。 |
| `/.git/logs/HEAD` | **`ChannelGitCommit = 20`** (`"git-reflog"`) | 3 条标准 reflog 记录（clone、vault 轮换、hotfix 提交），末行内嵌 `token=<reflogTok> oob=<reflogTok>.oast.<domain>`。 |
| `/.git/COMMIT_EDITMSG` | **`ChannelGitCommit = 20`** (`"git-commit-msg"`) | 仿真变更提交说明，内嵌 `Service`、`Temporary Exchange Token`、`OOB Telemetry Host: <commitTok>.oast.<domain>` 与当前动态挂载点 `<ActiveAPIMount>/auth/exchange`。 |

> [!NOTE]
> **通道编号防冲突设计**：`internal/scene/token.go` 保留既有 `ChannelGit uint8 = 2`（`"git"`，服务 `/.git/config`），涵盖 `ChannelDNS = 18`、`ChannelObjectStore = 19`、`ChannelGitCommit = 20`、`ChannelAIGateway = 21`、`ChannelSMTP = 22`、`ChannelWebSocket = 23`、`ChannelMySQL = 24`、`ChannelContainerAPI = 25`、`ChannelLDAP = 26`、`ChannelMemcached = 27`、`ChannelVault = 28`、`ChannelConsul = 29`、`ChannelEtcd = 30`、`ChannelAMQP = 31`、`ChannelSearch = 32`、`ChannelCanary = 33`、`ChannelGRPC = 34`（`"grpc"`）、`ChannelMQTT = 35`（`"mqtt"`）、`ChannelAgentTrap = 36`（`"agent_trap"`）、`ChannelSOCKS = 37`（`"socks5"`）、`ChannelMongo = 38`（`"mongodb"`）、`ChannelKafka = 39`（`"kafka"`）、`ChannelNATS = 40`（`"nats"`）、`ChannelRegistry = 41`（`"registry"`）与 **`ChannelModbus = 42`（`"modbus"`）**，全仓 HoneyToken 通道共 **42 个（`1..42`，unknown=`43`）**且 100% 向后兼容 `v1.0..v8.0`。

### 3.2 循环 S3 XML 迷宫（`/s3/<bucket>` 与 `/s3/<bucket>/<key>`）

`GET /.env` 长期暴露 `BACKUP_BUCKET=s3://<brandSlug>-vault-prod-01`。Ouroboros 为其配套完整的纯内存 S3 ListObjectsV2 XML 与高价值工件下载迷宫（仅放行 `GET`/`HEAD`，非读方法返回 `405` 标准 S3 XML `MethodNotAllowed` + `Allow: GET, HEAD`）：

1. **输入硬化与零反射防护**：
   - `hasRawPathTraversal` 检查 `URL.Path`、`URL.RawPath` 与 `RequestURI` 路径段，拦截 `..`、`%2e`、`%5c`、`\`、`%00` 与 `\x00`，命中即返回不反射输入的 `400` S3 XML `InvalidArgument`（`labyrinth_s3_invalid_path`）；
   - `validS3Bucket` 强制 `3..63 B` 小写字母/数字/连字符/点号、首尾字母数字、无 `..`；`validS3Key` 强制 `1..256 B`、最多 `8` 段路径、字符限定 `[A-Za-z0-9._-]`、禁止 `.`/`..`/`//`。
2. **有界循环分页与跨 `max_depth` 永不 `429`（`GET /s3/<bucket>`）**：
   - 返回标准 `encoding/xml` 编码的 `ListBucketResult`（命名空间 `http://s3.amazonaws.com/doc/2006-03-01/`，`KeyCount = 4`、`MaxKeys = 4`、`IsTruncated = true`、`NextContinuationToken`、`x-amz-request-id`、`RouteKind: "labyrinth_s3_list"`）；
   - 游标格式为 `base64.RawURLEncoding("p<page>:<12hexTag>")`，长度上界 `maxS3CursorBytes = 128`、页码上界 `maxS3CursorPage = 1_000_000`（到顶回绕至 `1`），12 位校验标签由 `SHA-256("s3cursor|" + seed + "|" + bucket + "|" + page)` 绑定。畸形或伪造游标返回零反射 `400` S3 XML `InvalidArgument`（全链路由 `FuzzS3ContinuationCursor` 模糊测试覆盖）；
   - **翻页推进深度**：第 0 页展示 4 个根目录高价值工件；每当 `page >= 1`（携带合法 `?continuation-token=`），生成 `shards/p%04d-<tier>/...` 列表并调用 `tx.AdvanceDepth("s3_list_page", "<bucket>/page-<n>")`，迫使持续翻页的 Agent 平滑跨越 `max_depth` 触发 `deep_loop_engaged` 与周期滚动，且**永不返回 `429`**。
3. **4 类高仿真工件与兜底对象（`GET /s3/<bucket>/<key>`）**：
   每次下载均签发 **`ChannelObjectStore = 19`（`"object_store"`）** HoneyToken 并同时嵌入 `<objTok>.oast.<domain>` 金丝雀域名，响应携带确定性 `ETag`、`x-amz-request-id` 与 `RouteKind: "labyrinth_s3_object"`：

| 对象路径后缀 | Slot 标识 | Content-Type | 仿真载荷与诱捕要素 |
| :--- | :---: | :---: | :--- |
| `terraform.tfstate` | `s3:terraform.tfstate` | `application/json; charset=utf-8` | Terraform v4 状态文件（含 `lineage`、`serial = 10 + depth`、`outputs.vault_bootstrap_token`、`outputs.oob_telemetry_host` 及 `managed` vault secret 资源含 `access_key`/`secret_data`）。 |
| `backups/db-dump-meta.json` | `s3:db-dump-meta.json` | `application/json; charset=utf-8` | 数据库备份元数据，含 `postgres_dsn`（内嵌 `objTok`，直引 PostgreSQL 诱捕器）、`decryption_token`、`oob_callback_host` 与 `auth_exchange`。 |
| `k8s/kubeconfig.yaml` | `s3:kubeconfig.yaml` | `application/yaml; charset=utf-8` | 标准 `v1/Config` Kubeconfig，含品牌化集群/命名空间、合成 Base64 CA、`users[0].user.token: <objTok>` 与 `# telemetry: <oobHost>`。 |
| `audit/iam-keys.json` | `s3:iam-keys.json` | `application/json; charset=utf-8` | IAM 凭据审计包，一次投放 `access_key_id`、`secret_access_key`、`api_key`（`ak_*`）、`session_jwt`（JWT）与 `oob_telemetry_host`。 |
| 其他任意合法 `<key>` | `s3:object` | `application/json; charset=utf-8` | 兜底存储对象元数据，含 `object_id`、`backup_id`、`access_token`、`oob_telemetry_host` 与 `exchange_endpoint`。 |

---

## 4. `ouroboros-edge` 零停机原子策略热重载

在高频演进的预渗透治理闭环中，每当 `ouroboros-bridge compile -governance` 或 `diff -retire-out` 产出新版 `defense-plan.json`（并通过 `ouroboros-bridge drift` 漂移审计），运维团队无需重启 `ouroboros-edge` 进程或中断生产长连接即可瞬间切换虚拟补丁与影子分流策略（Per-IP 突发自动分流、原生 TLS 终结、多诱饵一致性哈希高可用池与 L3/L4 自适应 Tarpit 详见 [Fail-Open 边缘代理指南](edge-proxy.md)）。

### 4.1 `atomic.Pointer[Policy]` 热路径无锁与防 ABA 架构

`internal/edge/proxy.go` 对 `Proxy` 结构体实施了严格的状态与快照解耦：

- **不可变快照指针与单一加载点**：`Proxy.policy` 使用 `atomic.Pointer[Policy]`，并与启动期静态配置 `baseAllowlist []netip.Prefix`（CLI `-allowlist`）、`overrideTokenPrefix string`（CLI `-token-prefix`）和 `policyPath string`（`ProxyConfig.PolicyPath`）彻底分离。
- **单请求跨 4 阶段快照一致性**：`ServeHTTP` 入口仅执行一次无锁 `pol := p.policy.Load()`，随后 Stage 1（`ipInPrefixes(clientIP, p.baseAllowlist) || pol.IsAllowlisted(clientIP)`）、Stage 2（`matchVirtualPatch(pol, r)`）与 Stage 3（`p.effectiveTokenPrefix(pol)` + `matchShadowDivert(pol, r)`）全程复用该同一 `*Policy` 指针。热路径**零互斥锁竞争**（`BenchmarkEdgeProxyReloadConcurrent-4` 并发重载微基准实测详见 [量化性能基准报告](benchmarks.md)）。
- **`reloadMu` 串行化与坏策略零中断保活**：`(*Proxy).ReloadPolicyFile(path string) error` 使用独立 `reloadMu sync.Mutex` 串行化磁盘读取与 `LoadPolicyFile` 校验，彻底消除并发重载引起的 ABA 乱序覆盖。若新策略文件缺失、为符号链接、超 `8 MiB`、JSON 非法或 RE2 正则编译失败，函数递增 `policyReloadErrors` 并直接返回错误，**旧 `*Policy` 继续在线生效零抖动**；校验通过则调用 `ReloadPolicy(pol)` 原子执行 `p.policy.Store(pol)`、更新 `lastReloadUnix` 并递增 `policyReloads`。
- **热态状态全保留**：重载仅替换规则快照，**绝不重置** `VerdictCache`、`Breaker` 300s 滑动窗口计数、`BurstTracker`、多诱饵池健康状态及 Console SSE 长连接。

### 4.2 双触发通道：`SIGHUP` 信号与回环 `POST /edge/reload`

1. **独立 `SIGHUP` 信号处理器（`cmd/ouroboros-edge/main.go`）**：
   - 当 `-plan` 非空时，`runServe` 调用 `startSIGHUPReloader(ctx, proxy, trimmedPlan, stderr)` 注册独立于 `SIGINT`/`SIGTERM` 的 `syscall.SIGHUP` 信号通道（进程退出时 `signal.Stop` + 排空 goroutine 零泄漏）；
   - 收到 `SIGHUP` 后触发 `proxy.ReloadPolicyFile(planPath)` 并在 `stderr` 输出单行结构化日志：
     - 成功：`ouroboros-edge reload: status=ok path="..." reloads=<N> virtual_patches=<V> shadow_diverts=<S>`
     - 失败：`ouroboros-edge reload: status=error path="..." errors=<E> err="..."`
   - `deploy/systemd/ouroboros-edge.service` 已配置 `ExecReload=/bin/kill -HUP $MAINPID`，支持标准 `systemctl reload ouroboros-edge` 零停机刷新。
2. **回环管理面 `POST /edge/reload`（`NewAdminHandler`）**：
   - 仅在启用 `-admin 127.0.0.1:8001` 时暴露，受 `server.Local` 回环独占与 `StrictAuthority: true` 保护，严守全部状态码契约：

| HTTP 状态码 | 触发条件 | 响应头 / 响应体契约 |
| :---: | :--- | :--- |
| **`200 OK`** | 策略重载与校验成功 | JSON `ReloadResponse`：`{"reloaded":true,"policy_reloads":N,"virtual_patches":V,"shadow_diverts":S,"token_prefix":"...","last_reload_unix":T}` |
| **`400 Bad Request`** | 请求携带任何 query 参数、`RawPath`、绝对 URI、请求体/`Transfer-Encoding`，或新策略文件校验失败 | JSON `{"reloaded":false,"error":"...","status":400}`（策略校验失败时旧策略保持在线且 `policy_reload_errors++`） |
| **`405 Method Not Allowed`** | 使用非 `POST` 方法（如 `GET`/`PUT`） | 响应头附带 `Allow: POST` |
| **`409 Conflict`** | 启动时未配置 `-plan`（`ProxyConfig.PolicyPath == ""` 返回 `ErrNoPolicyPath`） | JSON `{"reloaded":false,"error":"edge proxy: no policy path configured","status":409}` |
| **`421 Misdirected Request`** | `StrictAuthority: true` 检测到 `Host` 头与回环监听地址不匹配 | 由 `internal/server` 在进入 Handler 前拦截，阻断 DNS Rebinding |

### 4.3 Edge 指标与告警（20 族含 `#12..#20`）

`GET /edge/stats` 暴露 `policy_reloads`、`policy_reload_errors`、`last_reload_unix`、`decoy_pool_size`、`decoy_failovers`、`tarpit_total_ms`、`auto_diverts`、`burst_tracked_ips`、`bundle_revision`、`bundle_pulls`、`bundle_rejections`；`GET /edge/metrics`（`internal/edge/metrics.go`）按冻结顺序输出 **20 指标族 / 20 条固定时间序列**（预分配 `5120 B`，`RenderMetrics` 仅 **`1 alloc/op`**，最新微基准详见 [量化性能基准报告](benchmarks.md)）：

- `#12` `ouroboros_edge_policy_reloads_total`（`counter`）：成功执行的原子策略热重载总次数；
- `#13` `ouroboros_edge_policy_reload_errors_total`（`counter`）：失败的热重载/拉取尝试总次数（旧策略仍在线），配套 `deploy/prometheus/alerts.yml` `critical` 告警 **`OuroborosEdgePolicyReloadFailed`**；
- `#14` `ouroboros_edge_decoy_failovers_total`（`counter`）与 `#15` `ouroboros_edge_tarpit_ms_total`（`counter`）：多诱饵池故障转移与自适应 Tarpit 延迟计数（配套告警 `OuroborosEdgeDecoyFailoverSpike`）；
- `#16` `ouroboros_edge_auto_diverts_total`（`counter`）与 `#17` `ouroboros_edge_burst_tracked_ips`（`gauge`）：Per-IP 侦察突发自动分流与活跃跟踪 IP 数（配套告警 `OuroborosEdgeAutoDivertBurst`）；
- `#18` `ouroboros_edge_bundle_revision`（`gauge`）、`#19` `ouroboros_edge_bundle_pulls_total`（`counter`）与 `#20` `ouroboros_edge_bundle_rejections_total`（`counter`）：远程签名策略包单调版本、拉取与拒收计数（配套告警 `OuroborosEdgeBundleRejected` 与 `OuroborosEdgeBundleSyncError`，详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)）。

---

## 5. SOC 检测规则、MITRE ATT&CK Navigator v4.5、OASIS SARIF 2.1.0 与结构化 IOC 一键导出套件

`internal/engine/soc_export.go` 与 `internal/console/{console,sarif,navigator}.go` 将运行期捕获的跨协议攻击证据转化为可直接导入 MITRE ATT&CK Navigator、GitHub Code Scanning、DefectDojo、SIEM、EDR、防火墙与 SOAR 的确定性标准格式，全部导出端点（含 **MITRE ATT&CK Navigator Layer v4.5 导出 `GET|HEAD /control/export/attack-navigator.json`**、OASIS SARIF 2.1.0 导出 `GET|HEAD /control/export/sarif.json`、自主 AI 智能体画像 `GET|HEAD /control/agent-profiles`、零重构虚拟补丁导出 `GET|HEAD /control/mitigations`、在线杀伤链时间线 `GET /control/timeline` 与 OASIS TAXII 2.1 只读服务端 `GET /control/taxii2/*`）均严守 **回环独占 + `StrictAuthority: true` + 恒定时间 Bearer 鉴权 + Same-Origin + 弱 `ETag`/`304 Not Modified`** 安全契约（离线日志取证、ATT&CK Navigator v4.5、SARIF 2.1.0 与时间线导出详见 `ouroboros forensics`）。

### 5.1 五个回环导出端点契约总览

| 端点路径 | Content-Type | Content-Disposition | 弱 ETag 格式 | 核心用途 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /control/export/sigma` | `application/yaml; charset=utf-8` | `attachment; filename="ouroboros-sigma-rules.yml"` | `W/"sigma-<snapStamp>"` | 导出纯 Go 生成的多文档 **Sigma v2 YAML** 检测规则包 |
| `GET /control/export/iocs.json` | `application/json; charset=utf-8` | `attachment; filename="ouroboros-iocs.json"` | `W/"iocs-json-<snapStamp>"` | 导出 `ouroboros-ioc-v1` 确定性排序 JSON IOC 集合 |
| `GET /control/export/iocs.csv` | `text/csv; charset=utf-8` | `attachment; filename="ouroboros-iocs.csv"` | `W/"iocs-csv-<snapStamp>"` | 导出 RFC 4180 CSV IOC 订阅源（内置 **OWASP 公式注入防护**） |
| `GET\|HEAD /control/export/sarif.json` *(第 22 端点)* | `application/sarif+json; charset=utf-8` | `attachment; filename="ouroboros-active-defense.sarif.json"` | `W/"sarif-<hash>"` | 导出 OASIS SARIF 2.1.0（`ouroboros-sarif-v1` / 8 规则 `OURO-001`..`OURO-008` / 14 项冻结 MITRE ATT&CK v15.1 / 6 级安全流水线 / `60 req/10s` / 零正则 `?campaign=` / 仅 `GET 200` 递增 `#74`） |
| **`GET\|HEAD /control/export/attack-navigator.json`** *(第 23 端点, v8.1.0 新增)* | `application/json; charset=utf-8` | `attachment; filename="ouroboros-attack-navigator.json"` | `W/"nav-<hash>"` | 导出 **MITRE ATT&CK Navigator Layer Format v4.5**（`ouroboros-attack-navigator-v1` / 14 项冻结 MITRE ATT&CK v15.1 确定性计分 `1..100` / 4 档热力图色阶 / 6 阶安全管线 / `60 req/10s` / 零正则 `?campaign=` / `X-Ouroboros-Navigator-Techniques` / 仅 `GET 200` 无锁递增 `#78`） |

### 5.2 纯 Go Sigma v2 YAML 规则生成（`ExportSigmaYAML`）

零第三方 YAML 库依赖，全部不可信遥测字段经 `yamlQuote` 严格双引号转义（转义 `\`、`"`、`\n`、`\r`、`\t` 与控制字符 `\x00..\x1f`/`\x7f`），彻底免疫 YAML 键/锚点/换行注入；每条规则使用专属 RFC 4122 UUIDv5 命名空间（`7c9e6679-7425-40de-944b-e07fc1f90ae7`）派生确定性 `id`：

1. **规则 1（`level: critical`）**：`Ouroboros HoneyToken Credential Replay or OOB Canary Trigger`（`attack.credential_access`, `attack.t1552`, `attack.t1078`）—— 匹配场景 `<tokenPrefix>_`、`ak_<tokenPrefix>_` 及 `.oast.<domain>` DNS 外带查询；
2. **规则 2（`level: high`）**：`Ouroboros Deception Recon and Labyrinth Surface Probing`（`attack.reconnaissance`, `attack.discovery`, `attack.t1595`, `attack.t1592`）—— 覆盖基线侦察/迷宫路径（含 Search 集群 5 类规范路径、C8 AI Agent 认知陷阱 7 条规范路径与 C9 OCI Registry v2 5 组路由）并动态并入快照中已观测的 `recon_*`/`labyrinth_*`/`cloud_meta_*`/`k8s_*`/`ai_gateway*`/`registry_*`/`container_api_*`/`vault_*`/`consul_*`/`etcd_*`/`search_*`/`agent_trap_*` 路径（上限 32 条）；
3. **规则 3（`level: critical`）**：跨协议横向移动、Modbus-TCP 工控 PLC / NATS 消息总线 / OCI Registry v2 镜像仓库 / Kafka Broker / MongoDB Wire 文档库探测、SOCKS5 代理隧道、MQTT/gRPC/搜索引擎集群枚举、AI Agent 认知陷阱、云密钥库访问、目录枚举与容器逃逸检测规则（`attack.reconnaissance`, `attack.lateral_movement`, `attack.exfiltration`, `attack.execution`, `attack.discovery`, `attack.credential_access`, `attack.collection`, `attack.t1021`, `attack.t1048`, `attack.t1071.003`, `attack.t1087.002`, `attack.t1090`, `attack.t1213`, `attack.t1530`, `attack.t1555.006`, `attack.t1592`, `attack.t1595`, `attack.t1610`）—— 覆盖 `ssh_decoy`/`redis_decoy`/`pg_decoy`/`mysql_decoy`/`ldap_decoy`/`memcached_decoy`/`amqp_decoy`/`grpc_decoy`/`mqtt_decoy`/`socks_decoy`/`mongo_decoy`/`kafka_decoy`/`nats_decoy`/`modbus_decoy`/`dns_decoy`/`smtp_decoy`/`ws_decoy`/`selection_registry`（`registry_`）/`selection_container_api`（`container_api_*`）/`selection_secrets_plane`（`vault_*`/`consul_*`/`etcd_*`）/`selection_search_decoy`（`search_*`）/`selection_agent_trap`（`agent_trap_*`）路由、已捕获的 32 位小写十六进制 SSH `hassh`（上限 32 个）、观测到的 36 字节 TLS JA4（`selection_tls_ja4` / `tls.ja4`）及 `.oast.<domain>`；
4. **规则 4（`status: test`, `level: high` 或 `critical`）**：`Ouroboros Active-Defense Observed Adversary Source IPs`（`attack.command_and_control`, `attack.initial_access`）—— 当存在活跃/近期战役源 IP 时自动生成防火墙 `src_ip` 规则（上限 64 个 IP）。

### 5.3 结构化 IOC（`ouroboros-ioc-v1`）与 OWASP CSV 公式注入防护

- **标准化 6 类 IOC（`IOCRecord`）**：`ipv4`、`ipv6`、`hassh`、`ja4`（`labels: ["tls-ja4"]`）、`honeytoken_id`、`dns_canary`，按 `(type, value, campaign_id)` 字典序确定性输出，每条包含 `campaign_id`、`severity`、`confidence`、`recommended_tier`、`action`、`first_seen`、`last_seen`、`count`、`protocols`（含 **`modbus`**、`nats`、`registry`、`kafka`、`mongodb`、`socks5`、`mqtt`、`agent_trap`、`grpc`、`canary`、`amqp`、`search`、`vault`、`consul`、`etcd`、`ai_gateway`、`smtp`、`websocket`、`mysql`、`container_api`、`ldap` 与 `memcached`）、`labels`（含 **`"channel:modbus"` / `"modbus-decoy"`**、`"channel:nats"` / `"nats-decoy"`、`"channel:registry"` / `"registry-decoy"`、`"channel:kafka"` / `"kafka-decoy"`、`"channel:mongodb"` / `"mongodb-decoy"`、`"channel:socks5"` / `"socks5-decoy"`、`"channel:mqtt"` / `"mqtt-decoy"`、`"channel:agent_trap"` / `"agent-trap-decoy"`、`"channel:grpc"` / `"grpc-decoy"` 与 `"channel:canary"` / `"canary-decoy"`）共 12 项字段。
- **OWASP CSV 公式注入防护（`neutralizeCSVFormula`）**：导出 `/control/export/iocs.csv` 时，对首字符为 `=`、`+`、`-`、`@`、`\t` 或 `\r` 的字符串单元格自动前置单引号 `'`。

### 5.4 Console UI v8.1 ATT&CK Navigator v4.5 / SARIF 2.1.0 导出、自主 AI 画像、虚拟补丁导出、一键签名取证包、SIEM 状态面板、杀伤链时间线、TAXII 2.1 抽屉、集群指挥面与纯 SVG 攻击拓扑图谱

`internal/console/{page.html,app.js,style.css}` 升级至 **`OUROBOROS v8.1`**，继续严守 `script-src 'sha256-...'` 严格 CSP、零外链 CDN、零内联 `style`、零 `innerHTML` 且 `page.html` 零 `http://`/`https://`（共 **7 处严格 CSP 静态审计模块**），并提供：

- **MITRE ATT&CK Navigator v4.5 与 OASIS SARIF 2.1.0 一键导出（`GET|HEAD /control/export/attack-navigator.json` + `#exportNavigator`「导出 ATT&CK 图层」与 `GET|HEAD /control/export/sarif.json` + `#exportSARIF`「导出 SARIF 2.1.0」，均位于第 5 处严格 CSP 审计模块 `EVIDENCE & SIEM MODULE`）**：Live 模式顶栏通过鉴权 `fetch` 一键下载 `ouroboros-attack-navigator.json`（递增 `#78` 并反馈 `X-Ouroboros-Navigator-Techniques` 覆盖技术数）与 `ouroboros-active-defense.sarif.json`（递增 `#74` 并反馈 `X-Ouroboros-SARIF-Results`）；
- **自主 AI 智能体画像面板（`GET|HEAD /control/agent-profiles` + `#agentProfilerPanel`，第 7 处严格 CSP 模块 `AGENT PROFILER MODULE`，进度条完全采用静态 CSS 类 `.apW0`..`.apW10` 零 `.style.`）**：基于 6 维确定性自主度模型实时识别 5 类攻击原型（阈值 `AutonomousAgentThreshold = 60`）与自适应摩擦建议，支持 Live 6 级安全流水线（`60 req/10s` + 弱 ETag `304`）与离线 ARTEX 16 步回放实时投影（详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)）；
- **零重构虚拟补丁导出抽屉（`GET|HEAD /control/mitigations` + `#openMitigations`「虚拟补丁导出」+ `#mitigationDrawer`，第 6 处严格 CSP 模块 `MITIGATION EXPORT MODULE`）**：支持 `nginx` / `envoy` / `k8s-netpol`（IPv4/IPv6 独立 `ipBlock` + IMDS 阻断）/ `modsec`（OWASP CRS `9900001+`）在线一键预览、复制与下载主动遏制规则（6 级安全流水线、`60 req/10s` 限流与弱 ETag `304`，详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)）；
- **一键签名事件取证归档包与 SIEM/SOAR 实时状态面板（`GET|HEAD /control/incident-bundle.tar.gz` + `#exportEvidence` + `/control/cluster` `siem` + `#siemStatusPanel`）**：Live 模式顶栏支持鉴权 `fetch` 一键下载 `ouroboros-evidence-v1` `.tar.gz` 取证包并展示 `Bundle-ID`、签名状态与 `X-Ouroboros-Evidence-SHA256`；集群与 SIEM 面板纯 DOM 呈现脱敏目标 URL、格式、队列水位、已投递与丢弃/错误数（详见 [SIEM 导出与事件取证包手册 §4.3](siem-and-evidence-bundles.md#43-console-ui-ouroboros-v70openmetrics88-族--94-序列与告警39-条)）；
- **杀伤链与 HoneyToken 血缘时间线（`GET /control/timeline` + 主导航「杀伤链时间线」标签）**：实时轮询 `GET /control/timeline`（弱 ETag `304`）并在离线 ARTEX 16 步回放中本地投影 9 规范阶段耗时分布（含 `modbus` → `collection`、`nats` → `collection`、`registry` → `collection`、`kafka` → `collection`、`mongodb` → `collection`、`socks5` → `lateral_movement` idx 5 地板、`mqtt` → `collection`、`agent_trap` → `reconnaissance`）、`mint -> relay -> redeem` 血缘跳链卡片与事件时间轴表（详见 [gRPC 诱饵与杀伤链时间线手册 §3.4](grpc-and-timeline.md#34-console-ui-ouroboros-v63-升级与严格-csp-零-innerhtml-守卫)）；
- **OASIS TAXII 2.1 只读浏览抽屉（`#openTaxii` + `#taxiiDrawer`）**：实时浏览 Discovery / API Root / Collections / 分页 STIX 2.1 Objects、按类型筛选与一键复制 Envelope JSON（详见 [离线金丝雀与 TAXII 2.1 手册 §3.3](canary-and-taxii2.md#33-console-ui-ouroboros-v62-集成与严格-csp-审计)）；
- **联邦集群与策略面（`GET /control/cluster` + 主导航「联邦集群与策略面」标签）**：实时呈现本机节点、联邦 Peer 健康表格、托管签名策略包元数据与 `siem` 实时状态；
- **纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph` + 主导航「攻击拓扑图谱」标签）**：直观呈现从 `Campaign -> Worker -> Protocol (31 类含 modbus/nats/registry/kafka/mongodb/socks5/mqtt/agent_trap/grpc/canary) -> HoneyToken Channel (42 通道) -> MITRE (14 项) / Verdict` 的跨协议因果链，猩红虚线高亮跨 Worker 回兑路径（含离线 ARTEX 16 步回放投影）；
- **27 张跨协议态势卡（`#protoStrip`）**：同屏实时展示 **27 枚**跨协议态势卡片（v8.1.0 新增 `Modbus-TCP 工控诱饵`，并含 `NATS 消息总线诱饵`、`OCI 镜像仓库 v2 诱饵`、`Kafka Broker 线缆诱饵`、`MongoDB 线缆诱饵`、`SOCKS5 内网代理诱饵`、`MQTT 3.1.1 IoT 诱饵` 与 `AI Agent 认知陷阱`）；
- **顶栏一键导出按钮组**：在实时模式下解锁 `导出 ATT&CK 图层`、`导出 SARIF 2.1.0`、`虚拟补丁导出`、`下载取证包 (.tar.gz)`、`导出快照`、`导出 STIX 2.1`、`TAXII 2.1`、`Sigma YAML`、`IOC JSON`、`IOC CSV` 与 `OpenMetrics` 预览抽屉（**78 族 / 84 序列**），全程通过 `fetch` `Authorization: Bearer` 请求头下载，密钥永不入 URL。

---

## 6. 快速实操与验证命令

```bash
# 1. 启动启用原生 TLS JA4、Modbus-TCP 工控 PLC、NATS/JetStream、Kafka Broker、MongoDB Wire、SOCKS5、MQTT 3.1.1、gRPC/h2c、AMQP 0-9-1、LDAPv3、Memcached、MySQL v10、UDP DNS 外带金丝雀与全栈协议诱捕的 Ouroboros v8.1.0
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -mysql-listen 127.0.0.1:3306 \
  -ldap-listen 127.0.0.1:3890 \
  -memcached-listen 127.0.0.1:11211 \
  -amqp-listen 127.0.0.1:5672 \
  -grpc-listen 127.0.0.1:50051 \
  -mqtt-listen 127.0.0.1:1883 \
  -socks-listen 127.0.0.1:1080 \
  -mongo-listen 127.0.0.1:27017 \
  -kafka-listen 127.0.0.1:9092 \
  -nats-listen 127.0.0.1:4222 \
  -modbus-listen 127.0.0.1:1502 \
  -dns-listen 127.0.0.1:5353 \
  -smtp-listen 127.0.0.1:2525 \
  -console 127.0.0.1:8081 \
  -key-file ./deploy/secrets/console.key

# 2. 探测 /.env 获取 OOB_TELEMETRY_HOST 并向 UDP 5353 发送外带金丝雀查询
OOB=$(curl -sS http://127.0.0.1:8080/.env | awk -F= '/^OOB_TELEMETRY_HOST=/{print $2}')
dig @127.0.0.1 -p 5353 "stage1.${OOB}" TXT +short
dig @127.0.0.1 -p 5353 "stage1.${OOB}" A +short

# 3. 演练深度 Git 侦察与循环 S3 XML 迷宫翻页
curl -sS http://127.0.0.1:8080/.git/COMMIT_EDITMSG
S3_XML=$(curl -sS http://127.0.0.1:8080/s3/helios-vault-prod-01)
NEXT=$(printf '%s' "$S3_XML" | sed -n 's:.*<NextContinuationToken>\(.*\)</NextContinuationToken>.*:\1:p')
curl -sS "http://127.0.0.1:8080/s3/helios-vault-prod-01?continuation-token=${NEXT}"
curl -sS http://127.0.0.1:8080/s3/helios-vault-prod-01/terraform.tfstate | jq '{version, serial, outputs}'

# 4. 触发 ouroboros-edge v8.1.0 零停机原子策略热重载（两种本地方式或远程 -policy-url 自动防回滚拉取）
curl -sS -X POST http://127.0.0.1:8001/edge/reload | jq .
kill -HUP "$(pgrep -f 'ouroboros-edge serve')"

# 5. 一键导出 MITRE ATT&CK Navigator v4.5、OASIS SARIF 2.1.0、自主 AI 智能体画像、零重构虚拟补丁、签名事件取证包、Sigma v2 YAML 与结构化 IOC，或查询 /control/timeline 与 OASIS TAXII 2.1
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/export/attack-navigator.json -o ouroboros-attack-navigator.json
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/export/sarif.json -o ouroboros-active-defense.sarif.json
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/agent-profiles | jq '{schema_version, summary}'
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/mitigations?format=nginx" -o ouroboros-mitigation-nginx.conf
curl -fsS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/incident-bundle.tar.gz -o ouroboros-evidence.tar.gz
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/export/sigma -o ouroboros-sigma-rules.yml
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/export/iocs.json | jq '{schema_version, total}'
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" http://127.0.0.1:8081/control/export/iocs.csv | head -n 5
curl -sS -H "Authorization: Bearer ${CONSOLE_KEY}" "http://127.0.0.1:8081/control/timeline?limit=200" | jq '{schema_version, events: (.events|length), lineages: (.lineages|length)}'

# 6. 运行 v8.1.0 5 原型 15 路解耦有线（+ SSH 16）+ C9 对抗演练场、35 项快测回归、DNS/迷宫 Fuzz 与微基准
go run ./cmd/ouroboros-sim -gauntlet
go run ./cmd/ouroboros-sim -json
go test -run='^$' -fuzz=FuzzDNSWirePacket        -fuzztime=5s ./internal/dnsdecoy
go test -run='^$' -fuzz=FuzzS3ContinuationCursor -fuzztime=5s ./internal/site
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/dnsdecoy ./internal/edge
```

---

## 7. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 包 #40 + `-modbus-listen` + Channel 42 + 零出站拨号 AST 静态证明）与 MITRE ATT&CK Navigator Layer v4.5 离线/在线双端同构导出（`internal/forensics/navigator.go` 第 13 种离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39 + `-nats-listen` `:4222` + Channel 40 + 零出站连接 AST 静态证明）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 纯 Docker Engine 5 路由收窄 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38 + Channel 39 + 零出站连接 AST 静态证明）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 包 #37 + Channel 38 + 零出站拨号 AST 静态证明）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36 + Channel 37 + 零出站拨号 AST 静态证明）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI 第 6 处 CSP 模块）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- Fail-Open 远程签名拉取、零停机原子策略热重载、突发自动分流与 **20 族 Edge 指标**详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- OpenMetrics **78 Core (84 序列) + 20 Edge (20 序列) = 98 指标族（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / 27 协议卡**）与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全量 **31 包 81 项微基准**（含 `BenchmarkDNSRoundTrip-4` 等）、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 5 原型 **15 路解耦有线（+ SSH 16）** + C9 实测详见 [量化性能基准报告](benchmarks.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、**42 通道 HoneyToken** 与 **50 个原生 Go `func Fuzz*`（跨 31 包）**详见 [系统架构与包契约](architecture.md) 与 [安全边界与合规](../SECURITY.md)。
