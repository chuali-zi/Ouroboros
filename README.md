# Ouroboros（衔尾蛇）v5.0.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐：纯 Go MySQL Protocol v10 线缆诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、部署安全与 OpSec 7 项自检审计引擎（`ouroboros doctor`）、原生 TLS JA4 被动指纹与纯 Go RFC 6455 WebSocket 双向诱捕、`GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 11 项 MITRE ATT&CK（含 `T1610`）映射引擎、跨协议数据面 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕（Redis RESP + PostgreSQL Wire + MySQL v10 + RFC 5321/4954 SMTP + RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、原生 TLS 终结与多诱饵高可用 Fail-Open 边缘网关、CI/CD 基线回归闸门及 Console UI v5.0 态势平台。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v5.0.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v5.0.0`**，**26/26 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v5.0.0` | 核心主动防御循环蜜罐、原生 TLS JA4 诱捕、联邦节点、**部署安全自检（`ouroboros doctor`）**与离线取证 CLI：**纯 Go MySQL Protocol v10 线缆诱饵（`-mysql-listen`、`internal/mysqldecoy`、`ChannelMySQL=24`）**、**Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 路由 8 端点、`ChannelContainerAPI=25`、MITRE `T1610`）**、**7 项离线与实时回环审计引擎（`internal/doctor`、`ouroboros doctor`）**、纯 Go 原生 HTTPS/WSS 与被动 TLS ClientHello JA4 指纹（`-tls-listen`/`-tls-cert`/`-tls-key`、`internal/tlsfp`）、纯 Go RFC 6455 WebSocket 双向诱捕（`ChannelWebSocket=23`）、HTTP REST + MCP JSON-RPC 2.0（含 `GET /mcp` 有界 3 帧 Streamable HTTP SSE）+ 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + 深度 Git 6 路由 & 循环 S3 XML 迷宫 + 认知摩擦自适应 & 合成内部 AI 网关 / RAG（`ChannelAIGateway=21`）+ RFC 4253 SSH HASSH + Redis RESP2/RESP3（`-redis-listen`）& PostgreSQL v3.0（`-pg-listen`）+ RFC 5321/4954 ESMTP/SMTP 凭据与 32 KiB 零外发黑洞（`-smtp-listen`、`ChannelSMTP=22`）+ RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`）、多节点 HMAC 联邦网（`-fed-*`）、离线全链路取证（**11 项 MITRE ATT&CK `+T1610`** + JA4 聚合）、24/7 有界日志自动轮转与 Webhook 轻量退避重试、**25 通道** 4 形态 24B HoneyToken、`CampaignMeter`、OCSF `2004` (`v5.0.0`) / STIX 2.1（`mysql-decoy` + `container-api-decoy` + `x_ouroboros_ja4`）/ Sigma v2（`attack.t1610` + `mysql_decoy` + `container_api_*`）& IOC 导出 / SSE `/control/verdicts/stream`、**原生 OpenMetrics `GET /control/metrics`（55 指标族、61 条低基数时间序列）** 与 **Console UI v5.0 实时态势面板（13 格态势条）** |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v5.0.0` | 预渗透到动态防御策略与联邦集群拓扑编译器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 4 产物及可选第 5 产物 `federation-mesh.json`（`compile -nodes`，`ouroboros-mesh-v1` 零密钥全互联 + `edge_decoy_pool`），支持 `compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、`preflight` 8 项离线发布前闸门与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v5.0.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（原生 HTTPS 终结 `-tls-listen`/`-tls-cert`/`-tls-key`、Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、多诱饵一致性哈希池（`-decoy` 上限 16 节点、0-alloc Jump Consistent Hash `18.05 ns/op`、5s 冷却健康故障转移与全死才 Fail-Open）、L3/L4 自适应分流 Tarpit（`-tarpit-min`/`-tarpit-max` 上界 `5s`、绝不作用于正常流量、断连即刻取消）、`atomic.Pointer[Policy]` 零停机原子策略热重载、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（15 指标族 15 序列 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v5.0.0` | 离线 **五格式**场景编译器与语义 Diff 工具（`ParseAuto` `4 MiB` 上界支持 OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法零正则 HTTP Access Log / 纯文本路由清单，保留路径防冲突、纯词法 `{id}` 归一化、`scene.Compile()` `<= 32 KiB` 强检与 `ouroboros-forge diff` 语义差异对比退出码 `0`/`1`/`2`） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v5.0.0` | 纯 Go 多 Worker 并发基准与 **CI/CD 回归闸门**仿真器（全开 **15 项专项**：6 项/战役跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PG + **v5.0.0 新增 `-mysql=true`（实网 MySQL v10 + `ChannelMySQL=24`）** + UDP DNS OOB + Git/S3 迷宫 + AI 网关/RAG + 双节点 HMAC 联邦同步 + SMTP + TLS JA4 + WebSocket + **v5.0.0 新增 `-container=true`（Docker/OCI 6 端点 + `ChannelContainerAPI=25`）**，并内置 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 性能与精度回归闸门） |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐（含纯 Go MySQL v10 协议诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、`ouroboros doctor` 7 项部署安全与 OpSec 自检、原生 TLS JA4 指纹、RFC 6455 WebSocket 双向诱捕与 `GET /mcp` SSE、24/7 日志自动轮转与 Webhook 退避重试、多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、离线 11 项 ATT&CK 取证引擎、Redis/PostgreSQL/ESMTP SMTP 数据与邮件凭据诱捕、UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫）、离线五格式场景编译器与语义 Diff、支持原生 TLS 终结与多诱饵高可用池的零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编译器、Console UI v5.0 态势平台、原生 70 族 OpenMetrics 总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实容器引擎、真实邮件中继、真实推理模型或反击武器** | 纯内存确定性合成状态，零真实容器/Docker Socket、零真实 LLM 推理、零外发邮件（SMTP `DATA` 严格 `32 KiB` 内存黑洞接收，永不外发/落盘）、无真实 MySQL/PostgreSQL/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v5.0.0）

### 1. v5.0.0 核心跃迁：MySQL v10 协议诱饵、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor` 7 项审计
详见权威手册 **[MySQL、容器 API 与 Doctor 自检手册](docs/mysql-container-and-doctor.md)**：
- **纯 Go MySQL Protocol v10 线缆诱饵（`internal/mysqldecoy/` + `-mysql-listen`）**：仅导入 Go 1.22 stdlib 与 `internal/scene`（零 `internal/engine`/`regexp`/`os/exec`）；`ReadPacket` 分配前严检 `MaxPacketBytes = 32 KiB` 并拒 `0xFFFFFF` 分片哨兵（实测 **`110.4 ns/op, 196 B/op, 2 allocs`**）；发送 v10 握手（20B 确定性无 NUL salt + `mysql_clear_password`，剔除 `CLIENT_SSL` 与 `CLIENT_DEPRECATE_EOF`）；解析 `ConnectAttrs._program_name` 实现并发回环 Worker 隔离（`ua="mysql-client/<program>"`）；纯词法零正则 SQL 路由拦截 11 类写操作 + 写 CTE + `INTO OUTFILE`/`DUMPFILE` 返回 `1142 42000`，为 8 张敏感诱饵表输出真实 Text ResultSet 并签发 **`ChannelMySQL = 24`**（`"mysql"`）；`/.env`（`MYSQL_URL`）与 K8s Secret（`mysql_url`）跨协议投放；联动 `#54 ouroboros_mysql_probes_total`、`OuroborosMySQLDecoyProbed`、MITRE `T1213` 与 `FuzzMySQLWireProtocol`（Fuzz #21）。
- **Docker Engine & OCI Registry v2 容器逃逸诱捕面（`internal/site/container_decoy.go`）**：挂接于 C5 路由位（C4 `handleAIGateway` 后、D `CustomLures` 前，与 `/v1.*` 及 `/registry/v2/_catalog` 100% 零冲突），覆盖 8 条端点（`/_ping`、`/version`、`/containers/json`、`/images/json`、`POST /containers/create`、`/v2` 兼覆 `/v2/`、`/v2/_catalog`、`/v2/<repo>/tags/list`）；零真实容器、零 `os/exec`、零用户输入反射；`POST /containers/create`（`<= 32 KiB` JSON 对象）触发 **`container_escape_attempt`** + **`AdvanceDepth`**（立即晋升 `L3`/`L4`）+ **`201 Created`** + **`ChannelContainerAPI = 25`**（`"container_api"`）；新增 MITRE ATT&CK 第 11 项 **`T1610`**（`Deploy Container` / `Execution`），联动 `#55 ouroboros_container_api_probes_total`、`OuroborosContainerAPIDecoyProbed`、STIX `"container-api-decoy"`、Sigma `attack.t1610`、`FuzzContainerAPIRequest`（Fuzz #22）与 `BenchmarkSiteContainerAPI`（`58.36 µs/op`）。
- **部署安全与 OpSec 自检审计引擎（`internal/doctor/` + `ouroboros doctor`）**：固定顺序执行 **7 项审计**（`scenario_opsec`、`console_key_perms`、`federation_key_perms`、`tls_cert_audit`、`edge_policy_audit`、`bridge_bundle_preflight`、`live_console_probe`）；纯数字回环 IP（`127.0.0.0/8` 或 `::1`）防 SSRF 与 DNS Rebinding，在线核验 **55 族** `/control/metrics` 与伪造 Host 返回 **`421 StrictAuthority`**；支持文本与 `ouroboros-doctor-v1` JSON 输出、标准退出码 `0`/`1`/`2`，全 7 项实测仅 **`1.83 ms/op`**。

### 2. 原生 TLS JA4 指纹、RFC 6455 WebSocket & `GET /mcp` SSE、24/7 日志轮转与 CI/CD 回归闸门
详见权威手册 **[TLS JA4、WebSocket 与 24/7 韧性手册](docs/tls-ja4-and-websocket.md)**：
- **纯 Go TLS ClientHello JA4 被动指纹引擎（`internal/tlsfp/`）**：纯 Go 1.22 stdlib 叶包；`WrapListener` + `prefixConn` + `ConnContext` 在 `Accept()` O(1) 零 I/O 返回真实 `*tls.Conn`（兼容 `r.TLS`、`Secure` Cookie 与 HTTP/2 `h2` ALPN 且免疫 Slowloris）；首次 `Read()` 有界 peek `<= 16 KiB` 剔除 GREASE 计算 36B 确定性 JA4（`738.5 ns/op, 122 B/op, 4 allocs`）；`ouroboros` 与 `ouroboros-edge` 同步支持 `-tls-listen`/`-tls-cert`/`-tls-key`；全链路透传至 STIX/OCSF/Sigma/IOC/Forensics 与 Console UI v5.0。
- **纯 Go RFC 6455 WebSocket 双向诱捕与 `GET /mcp` Streamable HTTP SSE**：覆盖 `/ws`、`/api/v1/ws`、`/api/e<6hex>/ws`；锁外 `Hijack()`、`MaxWSFrameBytes = 8 KiB`（`101.2 ns/op, 1 alloc`）、`ChannelWebSocket = 23`、`426 Upgrade Required` 优雅降级；`GET /mcp` 携带 `Accept: text/event-stream` 输出有界 3 帧 SSE（其余非 `POST` 保持 `405 Allow: POST`）。
- **24/7 有界日志自动轮转、Webhook 退避重试与 `ouroboros-sim v5.0.0` 回归闸门**：`-log-max-bytes`/`-log-max-backups` `0600` 防符号链接原子轮转；Webhook 网络错/`5xx` 最多重试 2 次（`50ms`/`150ms`）；`ouroboros-sim` 全开 **15 项专项（含 `-mysql`、`-container`）**与 `-baseline-out`/`-compare`/`-max-regression-pct` CI/CD 闸门。

### 3. 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 11 项 ATT&CK 离线取证
详见权威手册 **[联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)**：
- **多节点 HMAC 威胁裁决联邦网（`internal/federation/`）**：纯 Go 1.22 标准库无环叶包、`ouroboros-fed-v1` 恒定时间验签、`±5m` + 4096 槽 Nonce Ring、8192/10m 零分配合并表（实测 **`53.40 ns/op, 0 allocs`**）与双重防广播风暴。
- **认知摩擦自适应引擎（`friction.go`, L0–L3）与合成内部 AI 网关 / 企业 RAG（`ai_gateway.go`, 5 路由）**：`ChannelAIGateway = 21`、`<= 32 KiB`（超限 `413`）、零真实推理、零输入反射。
- **离线全链路取证与 11 项 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：流式兼容 native JSONL 与 OCSF v1.1.0 `2004`（`v5.0.0`，实测 **`32.85 MB/s`**），覆盖全部 **11 项确定性 ATT&CK 规则**（新增 **`T1610`**、`T1213` 增认 `mysql_decoy`）、TLS JA4 聚合、MySQL/Docker OCI/WebSocket 协议识别与 4 种确定性输出格式（`markdown`/`json`/`sigma`/`iocs-csv`）。

### 4. 全栈多协议矩阵、Console UI v5.0、70 族 OpenMetrics（76 序列）、24 条告警与 16 包 50 项实测基准
- **全栈 25 通道多协议诱捕矩阵**：MySQL v10（`ChannelMySQL = 24`）、Docker Engine & OCI Registry v2（`ChannelContainerAPI = 25`）、WebSocket（`ChannelWebSocket = 23`）、`GET /mcp` SSE、ESMTP/SMTP（`ChannelSMTP = 22`）、AI 网关/RAG（`ChannelAIGateway = 21`）、UDP DNS 外带金丝雀（`ChannelDNS = 18`）、深度 Git（6 路由，`ChannelGitCommit = 20`）& 循环 S3 XML 迷宫（`ChannelObjectStore = 19`）、Redis RESP2/RESP3（`ChannelRedis = 16`）、PostgreSQL v3.0（`ChannelPostgres = 17`）、SSH HASSH、云 IMDS/K8s、MCP、有界 GraphQL、`DiagWorkflow`/SSE 与 4 套行业预设（`config/presets/`）；Edge 支持 16 节点 0-alloc 一致性哈希池（`18.05 ns/op`）、L3/L4 自适应 Tarpit 与原子热重载；Forge 支持 5 格式与语义 `diff`；Bridge 支持 `-nodes` 联邦拓扑编译与 8 项 `preflight`。
- **Console UI v5.0 实时态势面板**：严格 SHA-256 CSP、零外链零内联；升级 **13 格态势条**（新增 **`Docker / OCI 容器 API`** 与 **`MySQL v10 诱饵`** 卡片、战役 JA4 列表、事件 `[ja4=...]` 标注及日志轮转统计），实时 SSE 裁决流带联邦徽标，支持一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV 与 OpenMetrics 预览抽屉（**55 族 / 61 序列**）。
- **零依赖原生 OpenMetrics（70 族 / 76 序列）与 24 条 Prometheus 告警**：`GET /control/metrics` 升级至 **55 指标族 / 61 序列**（`930.0 ns/op, 2 allocs/op`），`GET /edge/metrics` 为 **15 指标族 / 15 序列**（`2.12 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **24 条告警规则（12+5+7）**。
- **26/26 有测 Go 包、全仓 22 个原生 Go `func Fuzz*`（跨 15 包）与 16 包 50 项微基准**：`ouroboros-sim v5.0.0` 全开 15 项专项 100% 通过，`ops_per_sec = 4,181.49 req/s`、`avg_est_adcr = 3,727.23×`（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 扫描器)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (HTTPS/WSS / Docker & OCI / Cloud IMDS & K8s / Git & S3 / AI Gateway)"]
        W2["Worker B (WebSocket / MCP SSE / GraphQL / DiagWorkflow)"]
        W3["Worker C (SSH / Redis / PG / MySQL v10 / SMTP / UDP DNS OOB)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略、拓扑、五格式编译与 Doctor 自检层 (v5.0.0)"]
        BR["ouroboros-bridge v5.0.0 (compile -nodes / -governance / preflight 8项)"]
        FG["ouroboros-forge v5.0.0 (5格式含 HAR/AccessLog + diff 退出码 0/1/2)"]
        DOC["ouroboros doctor (7项离线与回环自检, 防SSRF, 退出码 0/1/2)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v5.0.0"]
        EP["4阶段管线 + -tls-listen 原生HTTPS + 16节点一致性哈希池 + L3/L4 Tarpit + 原子热重载"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 15族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v5.0.0 核心引擎 (Go 1.22 纯标准库 · 26/26 有测包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / WebSocket / Container API C5 / MCP SSE 诱捕面 -listen"]
        D["协议诱捕面 (-ssh/-redis/-pg/-mysql/-smtp/-dns-listen 回调解耦)"]
        FED["多节点 HMAC 联邦网 (-fed-listen / -fed-peers, 8192表, 双重防风暴)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 25通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 认知摩擦 L0-L3 / JA4 & WS & Container & MySQL / 256槽环)"]
        C["回环控制与 Console UI v5.0 :8081 (13格条 / SSE / STIX / Sigma / metrics 55族)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / 离线取证 / 24/7 Sink 与 CI"]
        PROM["Prometheus + 24条告警规则 (70族/76序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (-log-max-bytes / -log-max-backups 0600, JSONL|OCSF v5.0.0)"]
        FOR["ouroboros forensics (11项 MITRE ATT&CK +T1610 + JA4 -> MD/JSON/Sigma/CSV)"]
        WH["Signed Webhook v2 (-webhook, 50ms/150ms 最多2次重试)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 + Sigma attack.t1610 + IOC JSON/CSV)"]
        SIM["ouroboros-sim v5.0.0 (15项专项 + -compare 回归闸门 + 22 Fuzz + 50 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"defense-plan.json + edge_decoy_pool (8项 preflight)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略 + 实时55族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"TCP SSH/Redis/PG/MySQL/SMTP + UDP DNS OOB"| D
    EP -->|"L3/L4 静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列 + 0600 原子轮转"| J
    J -->|"离线流式取证"| FOR
    E -->|"256 异步队列 + 退避重试"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"15项专项 + 7/7 信号 + ADCR + 基线闸门"| TLS
```

---

## 5 分钟快速上手

### 1. 构建全部 5 枚零依赖二进制（要求 Go 1.22+）

```bash
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v5.0.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v5.0.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告

```bash
./ouroboros demo -out observation.html
```

### 3. 上线前 Doctor 审计并启动服务（启用 MySQL v10、Docker/OCI 容器 API、TLS JA4、WebSocket、联邦与轮转日志）

```bash
umask 077 && openssl rand -hex 32 > ./console.key && openssl rand -hex 32 > ./fed.key
chmod 0600 ./console.key ./fed.key

# 上线前执行 7 项安全与 OpSec 自检（退出码 0=通过/仅告警，1=存在 fail，2=参数非法）
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file ./console.key -fed-key-file ./fed.key

./ouroboros check -scenario config/presets/k8s-platform-ops.json -epoch-interval 1h -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl -log-format ocsf -log-max-bytes 52428800 -log-max-backups 5

./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -ssh-listen 127.0.0.1:2222 \
  -redis-listen 127.0.0.1:6379 \
  -pg-listen 127.0.0.1:5432 \
  -mysql-listen 127.0.0.1:3306 \
  -dns-listen 127.0.0.1:5353 \
  -smtp-listen 127.0.0.1:2525 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log ./ouroboros-ocsf.jsonl \
  -log-format ocsf \
  -log-max-bytes 52428800 \
  -log-max-backups 5 \
  -delay-min 50ms \
  -delay-max 200ms
```

启动后可立即执行实时回环探测验证 **55 族** OpenMetrics 与 **`421 StrictAuthority`**：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json
```

终端同时打印仅限本机访问的 **Console UI v5.0** 链接（**13 格态势条**含 `Docker / OCI 容器 API`、`MySQL v10 诱饵`、`WebSocket 双向诱饵` 与 `TLS JA4 指纹`、联邦来源徽标、STIX/Sigma/IOC 一键导出与 **55 族 / 61 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 五格式 Forge、Bridge 拓扑、原生 TLS Edge、15 项 Sim 回归闸门、22 Fuzz 与 50 基准

```bash
# 1) 从 HAR 1.2（零密钥剥离）或 Access Log 离线编译场景并语义对比（退出码 0/1/2）
./ouroboros-forge compile -input internal/forge/testdata/sample.har -domain corp-api.internal -enable-org-mesh -out ./har-scene.json
./ouroboros-forge compile -input internal/forge/testdata/sample-access.log -domain corp-api.internal -enable-org-mesh -out ./log-scene.json
./ouroboros-forge diff -old ./har-scene.json -new ./log-scene.json -json

# 2) 从预渗透报告编译 4+1 产物（含 federation-mesh.json）并执行 8 项离线 Preflight 闸门
./ouroboros-bridge compile \
  -bundle internal/bridge/testdata/sample.bundle.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -json

# 3) 启动带原生 HTTPS 终结与多诱饵高可用池的边缘代理（15 族 OpenMetrics）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -tls-listen 127.0.0.1:8445 \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense -tarpit-min 200ms -tarpit-max 1200ms -admin 127.0.0.1:8001

# 4) 离线全链路取证与 11 项 MITRE ATT&CK 映射（含 T1610、MySQL、JA4 与 WebSocket）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md

# 5) v5.0.0 全栈 15 项专项并发回归与 CI/CD 基线闸门（含 -mysql -container -baseline-out -compare）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -mysql -container -baseline-out ./sim-baseline.json -json
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -mysql -container -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 6) 26/26 包竞态回归、16 包 50 项微基准与全仓 22 个原生 Go func Fuzz*（跨 15 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...
go test -fuzz=FuzzMySQLWireProtocol         -fuzztime=5s ./internal/mysqldecoy
go test -fuzz=FuzzContainerAPIRequest       -fuzztime=5s ./internal/site
go test -fuzz=FuzzTLSClientHelloJA4         -fuzztime=5s ./internal/tlsfp
go test -fuzz=FuzzWSFrameParser             -fuzztime=5s ./internal/site
go test -fuzz=FuzzExtractRawToken           -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken            -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario           -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser             -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor      -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest          -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope        -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest           -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket             -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH     -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser           -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol            -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzSMTPWireParser            -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzForgeParseAuto            -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad            -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle       -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview              -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、**Docker/OCI `/_ping` / `/version` / `/containers/json` / `/images/json` / `/v2` / `/v2/_catalog` / `/v2/<repo>/tags/list`**、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/*` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **25 通道** `1..25`，新增 **`24=mysql`**、**`25=container_api`**）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、**`container_escape_attempt`（`POST /containers/create`）**、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、**MySQL v10**、ESMTP/SMTP、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / WebSocket / Container API / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / **MySQL** / ESMTP/SMTP / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、**`container_escape_attempt`（`POST /containers/create`）**、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/WebSocket/Container API/AI 网关 ↔ Redis/PostgreSQL/**MySQL**/SMTP/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain` 并经 HMAC 联邦同步至全集群。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含容器逃逸深度推进与 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap` 并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v5.0.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker（含 MCP）演练 HTML | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| **`ouroboros doctor`** *(v5.0.0)* | 执行固定 7 项部署安全、OpSec、密钥权限、TLS 证书、策略、Bridge 预检与回环 Console 审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、`-live-console`、`-json` |
| `ouroboros serve` | 启动 HTTP/WebSocket/**Docker & OCI C5**/MCP SSE/AI 网关/云原生/迷宫诱捕面、可选原生 TLS JA4（`-tls-listen`）、可选 SSH/Redis/PG/**MySQL（`-mysql-listen`）**/SMTP/UDP DNS、可选多节点 HMAC 联邦、Console UI v5.0 回环台（**55 族** `/control/metrics` 及 Sigma/IOC 导出）与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-tls-listen`、`-tls-cert`、`-tls-key`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、**`-mysql-listen`**、`-smtp-listen`、`-dns-listen`、`-fed-listen`、`-fed-peers`、`-fed-key-file`、`-node-id`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v5.0.0`）日志、执行 **11 项 MITRE ATT&CK（含 `T1610`）**映射 + MySQL/Container/JA4/WebSocket 识别并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）与语义 `diff`（`v5.0.0`） | `compile -input [-format auto\|openapi\|swagger\|har\|accesslog\|routes] ...`；`inspect -input [-format] [-json]`；`diff -old -new [-json]`；`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v5.0.0`：原生 `-tls-listen` HTTPS 终结、多诱饵池 `1..16`、L3/L4 自适应 Tarpit、零停机热重载与 **15 族** `/edge/metrics`） | `-listen`、`-tls-listen`、`-tls-cert`、`-tls-key`、`-origin`、`-decoy <url[,url...]>`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-tarpit-min`、`-tarpit-max`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场与可选 `-nodes` 联邦拓扑）、差异合并退场、8 项离线 `preflight` 联检与遥测 `feedback`（`v5.0.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-nodes] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行进程内或现网 HTTP 多 Worker 并发回归、基准测试与 CI/CD 基线回归闸门（`v5.0.0`，全开 **15 项专项**） | `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`、`-graphql`、`-diag`、`-cloud`、`-redis`、`-pg`、**`-mysql`**、`-dns`、`-labyrinth`、`-ai-gateway`、`-federation`、`-smtp`、`-tls`、`-ws`、**`-container`**、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v5.0.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、MySQL v10 写拒 `1142`、Docker/OCI 零容器零 `os/exec`、Doctor 纯数字回环防 SSRF、TLS 证书 `0600`/TOCTOU、WebSocket `8 KiB` 帧边界、24/7 日志防符号链接轮转、Console UI v5.0 CSP、OpenMetrics **70 族**低基数红线与全仓 **22 个原生 Go `func Fuzz*`** 验证。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | **v5.0.0 MySQL、容器 API 与 Doctor 自检权威手册**：纯 Go MySQL Protocol v10 诱饵（`internal/mysqldecoy`, `ChannelMySQL=24`）、Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 8 端点、`ChannelContainerAPI=25`、MITRE `T1610`）与 `ouroboros doctor` 固定 7 项部署安全与 OpSec 自检审计引擎（`internal/doctor`）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、`WrapListener`/`prefixConn`/`ConnContext`、RFC 6455 WebSocket（`ChannelWebSocket=23`）、`GET /mcp` 有界 3 帧 SSE、24/7 日志自动轮转、Webhook 退避重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面与邮件凭据诱捕手册：Redis RESP2/RESP3（`internal/redisdecoy`）、PostgreSQL v3.0（`internal/pgdecoy`）、MySQL v10 协同（`internal/mysqldecoy`, `ChannelMySQL=24`）与 RFC 5321/4954 ESMTP/SMTP 凭据及零外发黑洞诱捕（`internal/smtpdecoy`, `ChannelSMTP=22`）。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v5.0.0` 权威指南：原生 `-tls-listen` HTTPS 终结、多诱饵一致性哈希高可用池（`1..16` 节点 + 5s 冷却故障转移）、L3/L4 自适应分流 Tarpit（`<= 5s`）、零停机原子策略热重载与 **15 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v5.0.0` 权威指南：5 格式离线摄入（OpenAPI / Swagger / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`ouroboros-forge diff` 语义对比（`0`/`1`/`2`）与 `FuzzForgeParseHARAndAccessLog`。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v5.0.0` 权威指南：`compile -nodes` 零密钥联邦拓扑 `federation-mesh.json`、8 项 `preflight` 与 `ouroboros-sim` 全开 **15 项专项（含 `-mysql`/`-container`/`-tls`/`-ws`）及 `-baseline-out`/`-compare` 回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、认知摩擦自适应、合成 AI 网关/RAG 与 **11 项 MITRE ATT&CK（含 `T1610` 与 `mysql_decoy`）**离线取证。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2（含 `attack.t1610`、`mysql_decoy`、`container_api_*`、`tls.ja4` & `ws_decoy`）/ IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v5.0.0 可观测性与编排手册**：`/control/metrics`（**55 族 61 序列**）、`/edge/metrics`（**15 族 15 序列**）、Console UI v5.0（**13 格态势条**）、`deploy/` 生产编排（**24 条 Prometheus 告警**）、`ouroboros doctor` 发布前自检与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v5.0.0 量化基准报告**：实测硬件元数据、可复现命令、**16 包 50 项微基准**、`ouroboros-sim v5.0.0` 全开 15 项实测（`4,181.49 req/s`、`ADCR = 3,727.23×`）与 CI/CD 回归闸门用法。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1（含 `"mysql-decoy"`、`"container-api-decoy"`、`x_ouroboros_ja4` 与 `"websocket-decoy"`）与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**26/26 有测 Go 包**与严格无环 Import DAG（+`internal/mysqldecoy`, +`internal/doctor`）、三级锁序、Console UI v5.0、**70 族 OpenMetrics** 与 OCSF `2004` (`v5.0.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**25 通道** 4 形态 HoneyToken（`+ChannelMySQL=24`, `+ChannelContainerAPI=25`）、认知摩擦自适应、全协议诱捕路由（含 MySQL v10 / Docker & OCI C5 / WebSocket / `GET /mcp` SSE / TLS JA4）与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-mysql-listen`、`ouroboros doctor`、`-tls-*`、`-log-max-bytes`/`-log-max-backups`）、4 套预设、`deploy/` 编排与 `v1.0..v4.2 -> v5.0.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v5.0.0` 全开 15 项与 CI/CD 基线闸门、**16 包 50 项微基准**与全仓 **22 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v5.0.0 全量落地矩阵**（含 MySQL v10 协议诱饵、Docker/OCI 容器 API 诱捕与 `ouroboros doctor` 自检审计交付状态）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
