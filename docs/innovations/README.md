# Ouroboros 核心技术创新总纲与落地矩阵（v6.1.0 已交付 vs 后续演进）

> **文档定位**：Ouroboros（衔尾蛇）核心技术与工程创新的总索引，收口卷一（[核心主动防御欺骗与遥测机制](./01-deception-mechanics.md)，8 项）与卷二（[边缘编排、策略编译器与闭环治理](./02-edge-orchestration-and-bridge.md)，7 项）及 **v3.0.0–v6.1.0 全栈交付能力（纯 Go AMQP 0-9-1 / RabbitMQ 二进制协议诱饵 `internal/amqpdecoy` 包 #31 + `-amqp-listen`、C7 合成 Elasticsearch/OpenSearch 搜索集群诱饵与 Site/Edge 双端 `Authorization: ApiKey` 提取、MITRE ATT&CK 第 14 项 `T1530`、Core 62 族 / 全栈 82 族 OpenMetrics 与 34 条告警、Console UI `OUROBOROS v6.1` 18 协议卡与 21 协议 / 14 ATT&CK 纯 SVG 拓扑、纯 Go 签名策略分发包 `internal/bundle` 与联邦集群指挥面及 Edge 防回滚热更新、自主攻击智能体 5 原型 8 有线诱饵演练场、云密钥与控制面 Vault/Consul/etcd v3、Per-IP 突发自动分流、`ouroboros-bridge drift`、LDAPv3/Memcached/MySQL v10/Docker & OCI/TLS JA4/WebSocket/`GET /mcp` SSE/24/7 日志轮转与 Webhook 重试/多节点联邦/认知摩擦与 AI 网关/Redis・PG・SMTP・UDP DNS・Git & S3 迷宫/五格式 Forge 及 SOC 导出）**，明确界定 **Ouroboros v2.0.0–v6.1.0 已交付能力** 与后续深化方向。  
> **关联文档**：[产品总览](../../README.md) · [AMQP 与搜索集群诱饵手册](../amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](../signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](../adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](../secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](../data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](../mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](../tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) · [外带 DNS 与迷宫手册](../dns-and-labyrinth.md) · [可观测性与生产部署手册](../observability-and-deploy.md) · [量化性能基准报告](../benchmarks.md) · [离线五格式场景编译器（ouroboros-forge）](../forge.md) · [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) · [多协议 MTD 与 STIX 2.1 指南](../polyglot-mtd.md) · [Bridge 与 Sim 工程指南](../bridge.md) · [系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [全景技术调研百科](../landscape/README.md) · [安全边界与合规](../../SECURITY.md)

---

## 1. 创新体系总览：双卷协同与零依赖五二进制底座

面对以 ARTEX、CyberStrikeAI、ZHUYIN V4.5 为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros 围绕两条主线沉淀了核心原创机制，并在 **v6.1.0** 形成统一版本的 **5 枚纯 Go 1.22 零依赖二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）、**31/31 有测试覆盖 Go 包**与集 AMQP 0-9-1 消息队列诱饵、合成 Elasticsearch/OpenSearch 搜索集群诱饵、签名策略安全分发、集群指挥面、边缘防回滚热更新、自主对抗演练、纯 SVG 攻击拓扑图谱、云密钥控制面、边缘突发自动分流、策略漂移 CI 审计、全协议诱捕与 **14 项 ATT&CK** 离线取证于一体的主动防御平台：

- **卷一 · 诱捕物理内核、32 通道全协议矩阵、Console UI v6.1 与因果拓扑投影（[`01-deception-mechanics.md`](./01-deception-mechanics.md)，创新 #1–#8）**：在 v2.5.0–v6.0.0 交付 30 通道与集群指挥面的基础上，**v6.1.0** 交付：
  1. **纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 包 #31 + `-amqp-listen`）**：完整实现 8B 协议头与 6 类方法族 + Heartbeat 状态机、SASL `PLAIN`/`AMQPLAIN` 双端验签、64 KiB + `0xCE` + 深度 `<=4`/64 项防护、LIFO `defer` 竞态不变量、零队列驻留、零反射与 **Channel 31 (`ChannelAMQP` / `"amqp"`)** 签发（`BenchmarkAMQPHandshakeAndGet` **`89.26 µs/op`**、`FuzzAMQPReadFrame` #31）；
  2. **合成 Elasticsearch / OpenSearch 搜索集群诱饵（`internal/site/search_decoy.go`, `C7`）与双端 `Authorization: ApiKey` 提取**：5 类规范 REST 端点、`validSearchIndex` + 12 保留顶级段隔离防 `/s3/_search` 误判、**Channel 32 (`ChannelSearch` / `"search"`)** 签发、Site/Edge 双端 `Authorization: ApiKey`（直传 / `ak_` / `Base64(id:api_key)`）提取与 `/.env`/K8s Secret 诱饵投放（`BenchmarkSiteSearchDecoy` **`36.49 µs/op`**、`FuzzSearchDecoyRequest` #32）；
  3. **Console UI `OUROBOROS v6.1` 与 14 项 ATT&CK 全栈升级**：新增 **#14 `T1530`**（*Data from Cloud Storage*）与 AMQP `T1213`；态势条扩至 **18 张协议卡**，Attack Graph 覆盖 **21 协议 / 14 ATT&CK**，维持纯 DOM/SVG 零 `innerHTML` 静态审计。
- **卷二 · 签名策略分发闭环、边缘防回滚热更新、5 原型 8 有线演练场、Drift 与 Doctor 审计（[`02-edge-orchestration-and-bridge.md`](./02-edge-orchestration-and-bridge.md)，创新 #9–#15 + v3.0.0–v6.1.0 平台交付）**：**v6.1.0** 将全栈观测与验收基线同步升级至 **Core 62 族 (68 序列) + Edge 20 族 (20 序列) = 82 OpenMetrics 族 / 88 序列**、**34 条 Prometheus 告警**、`ouroboros doctor` 默认期望 **62 族**、`ouroboros-sim` **20 项专项快测**（`5,327.98 req/s`, `ADCR = 4,320.54×`）、`adversary` **8 路有线诱饵演练场**（`85.14 ms`, `Grade = A+`, `8/8` 跨协议归因, 13 ATT&CK / 24 通道）、**31/31 有测 Go 包**、**32 个原生 Go `func Fuzz*`（跨 21 包）**与 **22 包 63 项微基准**。

全部创新在主仓中严守五条不可妥协的工程不变量：
1. **Go 1.22 纯标准库零第三方依赖**（`go.mod` 零 `require`、零 CGO），免疫中间件供应链投毒。
2. **零运行时 LLM、零真实消息队列/搜索引擎/云密钥库/容器、零真实命令执行（零 `os/exec`）、零开放邮件中继、零缓存状态污染**，演练场 100% 限于本地回环 `127.0.0.1:0`。
3. **常数有界内存、严格三级锁序与严格无环 Import DAG**（`internal/bundle`/`tlsfp`/`federation`/`forensics` 为 Layer-0 纯 Go 标准库叶包；`internal/console` 零 `federation`/`bundle` 依赖；`internal/edge` 零 `federation` 依赖；`internal/bridge` 零 `edge`/`bundle`/`federation` 依赖；`internal/adversary` 仅由 `cmd/ouroboros-sim` 导入；8 个独立协议诱捕包含 `internal/amqpdecoy` 零 `engine`/`regexp`/`os/exec`）。
4. **封闭配置 Schema 兼容**（`internal/safejson` 严格限定 `[a-z_]` 键名、零 `null`、嵌套深度 $\le 12$、配置 $\le 32\text{ KiB}$，100% 向后兼容 `v1.0..v6.0 -> v6.1.0`）。
5. **非破坏性防御、反放大、防 SSRF、防广播风暴、先认证再解码、严格 CSP 与 Fail-Open/Fail-Safe 底线**（零 Hack-Back、Edge 坏包/回滚 100% 保留旧策略、Console UI v6.1 零 `innerHTML`/零 `http://`/零内联 `style`、Doctor 纯数字回环防 SSRF）。

```mermaid
flowchart LR
    subgraph Vol1["卷一: 32 通道全协议矩阵 (含 AMQP/Search)、纯 SVG 拓扑与 Console UI v6.1"]
        D1["v2.0-v5.3.0 已交付: OrgMesh + EpochWindow + C6 云密钥面 + 8路有线诱饵 + 纯SVG 5层拓扑"]
        D2["v6.0.0 已交付: GET /control/cluster (ouroboros-cluster-v1) + 纯DOM 集群策略面板"]
        D3["v6.1.0 已交付: internal/amqpdecoy (包#31, ch=31) + C7 Search集群 (ch=32, ApiKey, T1530) + Console UI v6.1 (18卡/21协议/14 ATT&CK)"]
    end

    subgraph Vol2["卷二: 签名策略分发闭环、边缘防回滚热更新、8 有线演练场与 Doctor 审计"]
        B1["v5.3.0-v6.0.0 已交付: internal/bundle (32.17us) + GET /federation/bundle + Edge BundlePuller (42.85us) + Doctor 第8项"]
        B2["v6.1.0 已交付: Edge Authorization: ApiKey 旁路提取 + 82族/88序列 OpenMetrics + 34条告警 + Doctor 期望62族"]
        B3["v6.1.0 已交付: 31/31 有测包 + sim 20项 + adversary 8有线(Grade A+) + 32 Fuzz (21包) + 22包 63项微基准"]
    end

    D1 --> D2 --> D3
    B1 --> B2 --> B3
    D3 -->|"AMQP T1213 + Search T1530"| B2
    B1 -->|"ClusterSummary + Bundle 元数据"| D2
```

---

## 2. v6.1.0 核心里程碑与全量技术创新矩阵

状态图例：
- **已交付于 v6.1.0**：在 Ouroboros v6.1.0 完整落地并通过 `go test -race ./...`（**31/31 包**）、全仓 **32 个原生 Go `func Fuzz*`（跨 21 包）**、**22 包 63 项微基准**、`ouroboros-sim v6.1.0` **20 项快测**与 **`-gauntlet` 5 原型 8 有线演练场（`Grade = A+`）**验收。
- **已交付于 v6.0.0 / v5.3.0 / v5.2.0 / v5.1.0 / v5.0.0 / v4.2.0 / v4.1.0 / v4.0.0 / v3.3.0 / v3.2.0 / v3.1.0 / v3.0.0 / v2.5.0 / v2.0**：已在对应里程碑完整落地并在 v6.1.0 持续演进。

### 2.0 v3.0.0–v6.1.0 平台级核心交付总表

| 核心能力 | 状态 | 实现包与权威指南 |
| :--- | :---: | :--- |
| **纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 包 #31, `ChannelAMQP=31`）** | **已交付于 v6.1.0** | `internal/amqpdecoy/` + `internal/engine/amqp.go` + `cmd/ouroboros` `-amqp-listen`（8B 协议头与完整状态机、SASL `PLAIN`/`AMQPLAIN` 双端验签、64 KiB + `0xCE` + 深度 `<=4`/64 项防护、LIFO `defer` 竞态不变量、零队列驻留、零反射、`FuzzAMQPReadFrame` #31、`BenchmarkAMQPHandshakeAndGet` `89.26 µs/op`），详见 [AMQP 与搜索集群诱饵手册 §2](../amqp-and-search-decoys.md#2-支柱一纯-go-amqp-0-9-1-rabbitmq-二进制协议诱饵internalamqpdecoy-第-31-包) |
| **合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7`, `ChannelSearch=32`, `T1530`）与双端 `Authorization: ApiKey` 提取** | **已交付于 v6.1.0** | `internal/site/{search_decoy,site,lures,cloud}.go` + `internal/edge/proxy.go` + `internal/forensics/`（5 类 REST 端点、`validSearchIndex` + 12 保留段隔离防 `/s3/_search` 误判、Site/Edge 双端 `Authorization: ApiKey` 四 Base64 编码提取、MITRE ATT&CK 第 14 项 `T1530`、`FuzzSearchDecoyRequest` #32、`BenchmarkSiteSearchDecoy` `36.49 µs/op`），详见 [AMQP 与搜索集群诱饵手册 §3](../amqp-and-search-decoys.md#3-支柱二合成-elasticsearch--opensearch-搜索集群诱饵internalsitesearch_decoygo-c7) |
| **全栈观测升级：Core 62 / 全栈 82 OpenMetrics（88 序列）、34 条告警、Console UI `OUROBOROS v6.1`、sim 20 项与 8 有线演练场** | **已交付于 v6.1.0** | `internal/{console,doctor,adversary}` + `cmd/ouroboros-sim` + `deploy/`（`#61 amqp`/`#62 search` 指标、34 条告警、Console UI v6.1 18 张协议卡 + 21 协议/14 ATT&CK 图谱、`doctor` 期望 62 族、`sim` 20 项 `5,327.98 req/s`、`-gauntlet` 8/8 跨协议归因 `85.14 ms` `Grade = A+`），详见 [AMQP 与搜索集群诱饵手册 §4](../amqp-and-search-decoys.md#4-支柱三全栈观测14-项-attck-取证与真机演练闭环) |
| **纯 Go 零依赖 HMAC-SHA256 签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `sign-bundle`/`verify-bundle`）** | **已交付于 v6.0.0** | `internal/bundle/`（Layer-0 纯 stdlib 叶包）+ `cmd/ouroboros-bridge`（严格 13 字段、先认证再解码 7 步验签、`0600`/TOCTOU 原子读写、退出码 `0`/`1`/`2`、`FuzzBundleVerify`、`BenchmarkBundleSignVerify` `32.17 µs/op`），详见 [签名策略分发与集群指挥面手册 §2](../signed-bundles-and-cluster-plane.md#2-支柱一纯-go-零依赖签名策略场景分发包internalbundle) |
| **联邦签名包前置鉴权托管（`GET /federation/bundle`）、集群指挥面（`GET /control/cluster`）与 Doctor 第 8 项** | **已交付于 v6.0.0** | `internal/federation/` + `internal/console/cluster.go` + `cmd/ouroboros` + `internal/doctor/`（`GET /federation/bundle` 强制前置 HMAC + 无锁 CAS `SIGHUP` 热重载 + 无锁 per-peer 健康追踪；`/control/cluster` 纯 DOM 面板；`doctor` 可选第 8 项 `signed_bundle_audit` `<24h` 预警），详见 [签名策略分发与集群指挥面手册 §3](../signed-bundles-and-cluster-plane.md#3-支柱二联邦签名包发布与集群指挥面) |
| **`ouroboros-edge` 远程签名策略拉取、防回滚原子热更新与 20 族 Edge OpenMetrics** | **已交付于 v6.0.0** | `internal/edge/{puller,proxy,metrics}.go` + `cmd/ouroboros-edge`（`-policy-url`/`-policy-key-file`/`-policy-poll` 3 种启动组合、304 + 无 ETag SHA-256 去重、`StrictGreater` Fail-Safe 保旧策略、`FuzzEdgeBundleApply`、`BenchmarkEdgeBundleVerifyAndApply` `42.85 µs/op`），详见 [签名策略分发与集群指挥面手册 §4](../signed-bundles-and-cluster-plane.md#4-支柱三ouroboros-edge-v600-远程签名策略拉取与防回滚原子热更新) |
| **自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`, `ouroboros-gauntlet-v1`）** | **已交付于 v5.3.0**（v6.1.0 扩至 8 有线诱饵） | `internal/adversary/` + `cmd/ouroboros-sim`（100% 本地回环 Edge/Site/Console/**8 有线诱饵**/Mock Origin；v6.1.0 实测 **`85.14 ms`、`Grade = A+`**、13 ATT&CK / 24 通道、`BenchmarkAdversaryScorecardRender` `77.57 µs/op`），详见 [自主攻击演练场与攻击拓扑图谱手册 §2](../adversarial-gauntlet-and-graph.md#2-支柱一自主攻击智能体-5-原型对抗演练场internaladversary) |
| **Console UI 纯 SVG 交互式 5 层攻击拓扑图谱与 `GET /control/attack-graph`（`ouroboros-graph-v1`）** | **已交付于 v5.3.0**（v6.1.0 扩至 21 协议 / 14 ATT&CK） | `internal/console/{graph.go,console.go,page.html,app.js,style.css}`（5 层泳道 / 21 类协议 / 14 项 ATT&CK / L1–L4 裁决、猩红虚线跨 Worker 回兑高亮、鉴权前置 + `120 req/10s` 限流 + 查询域 ETag `304` + 7 大 CSP 零违例；`BenchmarkConsoleAttackGraph` `322.04 µs/op`），详见 [自主攻击演练场与攻击拓扑图谱手册 §3](../adversarial-gauntlet-and-graph.md#3-支柱二console-ui-v53-纯-svg-交互式攻击拓扑图谱) |
| **云密钥与控制面合成诱饵套件（`C6`: Vault / Consul / etcd v3, `ch=28..30`, `T1555.006`）** | **已交付于 v5.2.0** | `internal/site/secrets_plane.go` + `internal/edge/proxy.go` + `internal/forensics/`（12 端点、双端 `X-Vault-Token`/`X-Consul-Token`、`T1555.006`、`BenchmarkSiteSecretsPlane` `31.23 µs/op`），详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册 §2](../secrets-plane-and-drift.md#2-支柱一云密钥与控制面合成诱饵套件c6-vault--consul--etcd-v3) |
| **`ouroboros-edge` Per-IP 自适应侦察突发自动分流（`BurstTracker`, `36.76 ns/op, 0 allocs`）** | **已交付于 v5.2.0** | `internal/edge/burst.go`（4096 侵入式 O(1) LRU + 128 位 `bits.Mul64` 精确滑窗、单扁平锁、Allowlist/`alert-only` 免疫 + Breaker Fail-Open 兜底），详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册 §3](../secrets-plane-and-drift.md#3-支柱二ouroboros-edge-per-ip-自适应侦察突发自动分流) |
| **`ouroboros-bridge drift` 策略漂移与覆盖率 CI 审计（`ouroboros-drift-v1`）** | **已交付于 v5.2.0** | `internal/bridge/drift.go` + `cmd/ouroboros-bridge` `drift`（零 `internal/edge` 导入、`Lstat`+`SameFile` 防符号链接、退出码 `0`/`1`/`2`、`BenchmarkBridgeDrift` `347.30 µs/op`），详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册 §4](../secrets-plane-and-drift.md#4-支柱三ouroboros-bridge-drift-策略漂移与覆盖率-ci-审计) |
| **纯 Go RFC 4511 LDAPv3 目录诱饵（`ChannelLDAP=26`, `T1087.002`）与 Memcached ASCII 缓存诱饵（`ChannelMemcached=27`）** | **已交付于 v5.1.0** | `internal/ldapdecoy/` + `internal/memcacheddecoy/` + `internal/engine/ldap_memcached.go`（零 `engine`/`regexp`/`os/exec`、BER 分配前拒 `0x80`、`16 KiB` 零污染黑洞与 `ClientTag` 隔离），详见 [数据面、目录/缓存与邮件凭据诱捕手册](../data-decoys.md) |
| **纯 Go MySQL Protocol v10 诱饵（`ChannelMySQL=24`）与 Docker/OCI 容器逃逸诱捕面（C5, `ChannelContainerAPI=25`, `T1610`）** | **已交付于 v5.0.0** | `internal/mysqldecoy/` + `internal/site/container_decoy.go`（MySQL 11 类写操作拒 `1142 42000`、`126.9 ns/op`；Docker/OCI 8 端点 `POST /containers/create` + `T1610`），详见 [MySQL、容器 API 与 Doctor 自检手册](../mysql-container-and-doctor.md) |
| **部署安全与 OpSec 自检审计引擎（`internal/doctor/` + `ouroboros doctor`）** | **已交付于 v5.0.0**（v6.1.0 期望 62 族） | `internal/doctor/doctor.go` + `cmd/ouroboros` `doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`、纯数字回环防 SSRF、**62 族指标核验**、`421 StrictAuthority`，`BenchmarkDoctorRun` `1.84 ms/op`），详见 [MySQL、容器 API 与 Doctor 自检手册 §4](../mysql-container-and-doctor.md#4-部署安全与-opsec-自检审计引擎internaldoctor--ouroboros-doctor) |
| **纯 Go 原生 TLS ClientHello JA4（`internal/tlsfp/`）、RFC 6455 WebSocket（`ch=23`）、`GET /mcp` SSE 与 24/7 日志轮转/Webhook 重试** | **已交付于 v4.2.0** | `internal/tlsfp/` + `internal/site/{ws,mcp}.go` + `internal/engine/sinks.go`（真实 `*tls.Conn` 免疫 Slowloris、JA4 `717.5 ns/op`、锁外 WS `Hijack` `97.99 ns/op`、`0600` 原子轮转与退避重试），详见 [TLS JA4、WebSocket 与 24/7 韧性手册](../tls-ja4-and-websocket.md) |
| **RFC 5321/4954 ESMTP/SMTP、Edge 多诱饵池、Forge 五格式 & `diff`、多节点 HMAC 联邦与 14 项 ATT&CK 离线取证** | **已交付于 v4.0.0–v4.2.0**（v6.1.0 扩至 14 项 ATT&CK） | `internal/{smtpdecoy,edge,forge,bridge,federation,forensics}`（联邦合并 `52.22 ns/op, 0 allocs`、取证吞吐 `32.36 MB/s`、**14 项 ATT&CK**），详见 [联邦裁决、AI 网关与离线取证手册](../federation-and-forensics.md) |
| **22 包 63 项微基准套件、32 个原生 Go `func Fuzz*`（跨 21 包）与 31/31 有测 Go 包** | **已交付于 v6.1.0** | 22 包 `bench_test.go`（63 项，4 项严格 `0 alloc`）+ 32 个 `func Fuzz*` 跨 21 包 + **31/31 有测 Go 包**，详见 [量化性能基准报告](../benchmarks.md) |

### 2.1 卷一：核心主动防御欺骗与遥测机制（`01-deception-mechanics.md`，8 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v6.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **1** | **有限多主机企业拓扑（`OrgMesh`）、OpSec 净化与自动审计** | [卷一 · 创新一](./01-deception-mechanics.md) · [Doctor 手册](../mysql-container-and-doctor.md) | **已交付于 v5.0.0**（v6.1.0 期望 62 族） | `internal/scene/mesh.go` + `config/presets/` + `tlsfp.GenerateEphemeralCert` + `ouroboros doctor` 7+1 项自动化审计 | 扩展 SNI 感知按域动态签发多证书映射与 ACME/Vault PKI 自动续期侧车 |
| **2** | **自适应渐进熵增、认知摩擦 L0–L3 与循环 S3 迷宫（`ProgressiveMeta` + `friction.go`）** | [卷一 · 创新二](./01-deception-mechanics.md) · [联邦与取证手册 §2](../federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面) | **已交付于 v4.0.0** | `ProgressiveMeta` + `internal/site/labyrinth.go` + `internal/engine/friction.go` 四级认知摩擦引擎 | 扩展跨响应面统一认知摩擦联动策略与可选 L3 侧车语义缓存键 |
| **3** | **多形态签名金丝雀包装器与自定义诱饵（Multi-Format HoneyTokens & `custom_lures`）** | [卷一 · 创新三](./01-deception-mechanics.md) | **已交付于 v6.1.0** | `internal/scene/token.go`：24B HMAC-SHA256 真核、全量 **32 通道**（`1..32`，含 `ChannelAMQP=31`/`ChannelSearch=32`，unknown=`33`）、4 形态编解码、双端 `Authorization: ApiKey` 与 `X-Vault-Token`/`X-Consul-Token` 提取 | 扩展掩码不透明 Cookie（`s1.<salt>.<XOR>`）、Ed25519 SSH 公钥注释包装 |
| **4** | **两阶段对数正态抖动整形与边缘 L3/L4 自适应分流 Tarpit** | [卷一 · 创新四](./01-deception-mechanics.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v4.1.0** | Core `TarpitDelayForDepth` + 9 路协议渐进延迟 + Edge Stage 3 专属 L3/L4 自适应 Tarpit（`0..5s`） | `server.limited` 无锁 `PoolMeter` Little's Law 二次凸压降调压器与深层分块慢滴 |
| **5** | **确定性多协议、AMQP/Search 集群、云密钥面、目录/缓存/数据库/容器 API、TLS JA4、WebSocket & AI 网关融合诱捕** | [卷一 · 创新五](./01-deception-mechanics.md) · [AMQP 与搜索手册](../amqp-and-search-decoys.md) | **已交付于 v6.1.0** | **纯 Go AMQP 0-9-1（包 #31, `ch=31`, `T1213`）+ C7 合成 Elasticsearch/OpenSearch 搜索集群（5 端点, `ch=32`, `T1530`）**，与 Vault/Consul/etcd C6、LDAPv3、Memcached、MySQL v10、Docker/OCI C5、TLS JA4、WebSocket、`GET /mcp` SSE、REST/MCP/GraphQL、AI Gateway/RAG、Cloud IMDS/K8s、Git/S3、SSH/Redis/PG/SMTP/UDP DNS 构成全栈零依赖诱捕矩阵 | 扩展 gRPC reflection / ClickHouse / Kafka 只读协议诱饵面 |
| **6** | **有状态虚拟诊断与演练工作流推进（`DiagWorkflow`）** | [卷一 · 创新六](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo) | **已交付于 v2.5.0** | `internal/engine/diag.go` + `internal/site/diag.go`：纯内存零 `os/exec` 4 态自动机与 4 帧确定性 SSE 日志流 | 扩展虚拟文件系统/只读行级 CoW Overlay（`vfs_file`/`db_row`） |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（`EpochWindow` MTD）** | [卷一 · 创新七](./01-deception-mechanics.md) · [多协议 MTD 指南](../polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo) | **已交付于 v2.5.0** | `internal/scene/epoch.go` + `internal/engine/epoch.go`：无锁 `atomic.Pointer[scene.EpochWindow]`（实测 `985.4 ns/op`），无缝覆盖全 32 通道 | 细化独立 `cached_epoch_replay` 规则与跨节点纪元主密钥同步 |
| **8** | **防御侧成本不对称遥测（`CampaignMeter`）、82 族 OpenMetrics 与 Console UI v6.1（18 卡 + 集群指挥面 + 21 协议/14 ATT&CK 拓扑）** | [卷一 · 创新八](./01-deception-mechanics.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v6.1.0** | **62 Core 指标族（68 序列）+ 20 Edge 指标族（20 序列）= 82 族 / 88 序列**，Console UI `OUROBOROS v6.1`（18 协议卡 + 纯 DOM 集群指挥面 + 21 协议/14 ATT&CK 纯 SVG 拓扑 `322.04 µs/op`），实测 `avg_est_adcr = 4,320.54×` | 扩展可选 `runtime/metrics` Go 运行时 GC/内存低基数指标分组 |

### 2.2 卷二：签名策略分发闭环、边缘防回滚热更新、5 原型 8 有线演练场、Drift 与 Doctor 审计（`02-edge-orchestration-and-bridge.md`，7 项）

| # | 创新名称 | 专著章节 | 当前状态 | Ouroboros v2.0–v6.1.0 已落地实现 | 后续演进深化方向 |
| :-: | :--- | :---: | :---: | :--- | :--- |
| **9** | **零依赖 `ouroboros-bridge`（编译/联邦拓扑/`drift`/`sign-bundle`/`verify-bundle`）及 `ouroboros doctor` 7+1 项审计** | [卷二 §1](./02-edge-orchestration-and-bridge.md) · [签名分发手册](../signed-bundles-and-cluster-plane.md) · [Bridge 指南](../bridge.md) | **已交付于 v6.0.0**（v6.1.0 Doctor 期望 62 族） | `internal/bridge` + `internal/bundle`（`ouroboros-bundle-v1` 签发/7 步验签 `32.17 µs/op`、退出码 `0`/`1`/`2`）+ `internal/doctor` 默认 7 项 + 可选第 8 项 `signed_bundle_audit`（`1.84 ms/op`） | 扩展非对称 Ed25519 多签门槛策略与远端 GitOps PR 自动化集成 |
| **10** | **纯 Go Edmonds-Karp 最小割咽喉点优化器（Min-Cut Optimizer）** | [卷二 §2](./02-edge-orchestration-and-bridge.md) | **核心已交付（v2.0）+ 后续深化** | `internal/bridge/mincut.go`：确定性流网络与纯 Go Edmonds-Karp BFS `SolveMinCut`（实测 `3.32 µs/op`） | 顶点分裂点咽喉建模、`pinned_non_cuttable` 业务生命线锁死与 Cilium/Tetragon 渲染 |
| **11** | **Fail-Open 远程签名拉取防回滚热更新、`ApiKey` 提取、突发自动分流、原生 TLS、多诱饵池与 Tarpit 网关（`cmd/ouroboros-edge`）** | [卷二 §3](./02-edge-orchestration-and-bridge.md) · [Edge 指南](../edge-proxy.md) | **已交付于 v6.1.0** | `internal/edge` + `cmd/ouroboros-edge`（`v6.1.0`）：**`Authorization: ApiKey` 提取**、`BundlePuller` 远程签名拉取与 `StrictGreater` Fail-Safe 热更新（`42.85 µs/op`）、Per-IP 突发自动分流（`36.76 ns/op, 0 allocs`）、`-tls-listen` 原生 HTTPS、16 节点一致性哈希池（`19.38 ns/op, 0 allocs`）、L3/L4 Tarpit、300s 零分配熔断与 **20 族** `/edge/metrics` | 扩展原生 Envoy `ext_proc` gRPC 协议与 eBPF/XDP 内核态快速丢弃协同 |
| **12** | **24/7 韧性 Sink、联邦签名包托管、14 项 ATT&CK 取证、Console UI v6.1 与 82 族 OpenMetrics 编排** | [卷二 §4](./02-edge-orchestration-and-bridge.md) · [可观测性手册](../observability-and-deploy.md) | **已交付于 v6.1.0** | 24/7 有界日志 `0600` 自动轮转 + Webhook 退避重试；多节点 HMAC 联邦网 + `GET /federation/bundle` 签名包前置鉴权托管与无锁 Peer 健康追踪；离线取证支持 **14 项 ATT&CK（含 `T1530`）** + JA4；**Console UI `OUROBOROS v6.1`**；OCSF `2004`（`v6.1.0`）；OpenMetrics **82 族 / 88 序列**与 **34 条 Prometheus 告警** | 扩展 TAXII 2.1 服务端集合与联邦节点 mTLS 证书自动轮换 |
| **13** | **闭环治理优先级重排、规则 Auto-Retire 自动退场与 Drift 滞留审计引擎** | [卷二 §5](./02-edge-orchestration-and-bridge.md) · [Bridge 指南](../bridge.md) | **已交付于 v3.1.0**（v6.0.0 联动签名包热升级） | `internal/bridge/{feedback,governance,diff,drift}.go`：`feedback` 在野提权 `P0_IMMEDIATE`；`compile -governance` + `sign-bundle` + `SIGHUP` 全集群零停机升级 | 72h 指数时间衰减加权与工单系统双向状态同步 |
| **14** | **确定性防御 CI 回归仿真器与自主攻击 5 原型 8 有线演练场（`ouroboros-sim` + `internal/adversary`）、32 Fuzz 与 22 包 63 项微基准** | [卷二 §6](./02-edge-orchestration-and-bridge.md) · [演练场与图谱手册](../adversarial-gauntlet-and-graph.md) · [基准报告](../benchmarks.md) | **已交付于 v6.1.0** | `cmd/ouroboros-sim` + `internal/adversary`（`v6.1.0`：**20 项快测** `5,327.98 req/s` / `ADCR = 4,320.54×` + `-gauntlet` **5 原型 8 有线诱饵演练场** `85.14 ms` / `Grade = A+` / 13 ATT&CK 含 `T1530` / 24 通道含 `amqp`/`search`）；**31/31 有测 Go 包**；全仓 **32 个 `func Fuzz*`（跨 21 包）**与 **22 包 63 项微基准** | 扩展多节点跨可用区联邦对抗演练模板与真实 LLM Agent 插件对接 |
| **15** | **离线五格式场景编译器与语义 Diff（`cmd/ouroboros-forge`）** | [Forge 指南](../forge.md) | **已交付于 v4.1.0**（v6.1.0 统一发版） | `internal/forge` + `cmd/ouroboros-forge`（`v6.1.0`）：5 格式输入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`diff` 子命令（退出码 `0`/`1`/`2`）、2 个 Fuzz 与 4 项微基准 | 扩展 GraphQL SDL Schema 直接导入与增量场景合并 |

---

## 3. 阅读与实操路径推荐

| 读者角色 | 推荐阅读顺序 |
| :--- | :--- |
| **快速上手 v6.1.0 AMQP 0-9-1、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测** | [产品总览](../../README.md) → [AMQP 与搜索集群诱饵手册](../amqp-and-search-decoys.md) → [可观测性与生产部署手册](../observability-and-deploy.md) |
| **深入签名策略分发闭环、联邦集群指挥面与边缘防回滚热更新** | [签名策略分发与集群指挥面手册](../signed-bundles-and-cluster-plane.md) → [Fail-Open 边缘代理（ouroboros-edge）](../edge-proxy.md) |
| **体验自主攻击 5 原型 8 有线演练场与纯 SVG 攻击拓扑图谱** | [自主攻击演练场与攻击拓扑图谱手册](../adversarial-gauntlet-and-graph.md) → [量化性能基准报告](../benchmarks.md) |
| **审阅 22 包 63 项实测基准、32 个 Fuzz、5 原型 `-gauntlet` 与 CI 回归门禁** | [量化性能基准报告](../benchmarks.md) → [主动防御评估体系](../evaluation.md) → [系统架构与包契约](../architecture.md) → [安全边界与合规](../../SECURITY.md) |
