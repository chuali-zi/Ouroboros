# Ouroboros（衔尾蛇）v5.3.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的多协议动态目标（Polyglot MTD）主动防御循环蜜罐：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，全真本地回环 Edge/Site/Console/7 路有线诱饵 + 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze` 核验与 `ouroboros-gauntlet-v1` 计分卡）、Console UI v5.3 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph` `ouroboros-graph-v1`，鉴权前置 + 零 goroutine 限流 + 查询域 ETag 304 + 跨 Worker 回兑猩红虚线高亮 + 离线 ARTEX 16 步回放实时投影）、云密钥与控制面合成诱饵套件（HashiCorp Vault / HashiCorp Consul / etcd v3 HTTP/JSON Gateway，12 端点、`ChannelVault=28`/`ChannelConsul=29`/`ChannelEtcd=30`、`X-Vault-Token`/`X-Consul-Token` 跨面回兑与 MITRE `T1555.006`）、`ouroboros-edge` Per-IP 自适应侦察突发自动分流（4096 侵入式 O(1) LRU + 128 位 `bits.Mul64` 精确滑窗，0 堆分配）、`ouroboros-bridge drift` 策略漂移与高价值覆盖率 CI 审计（`ouroboros-drift-v1` 退出码 `0`/`1`/`2`）、纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵、Memcached ASCII 缓存诱饵、MySQL Protocol v10 线缆诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、部署安全与 OpSec 7 项自检审计引擎（`ouroboros doctor`）、原生 TLS JA4 被动指纹与纯 Go RFC 6455 WebSocket 双向诱捕、`GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 13 项 MITRE ATT&CK 映射引擎、跨协议数据面 / 目录 / 缓存 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、原生 TLS 终结与多诱饵高可用 Fail-Open 边缘网关及 CI/CD 基线回归闸门。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v5.3.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 / v4.0 / v4.1 / v4.2 / v5.0 / v5.1 / v5.2` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v5.3.0`**，**29/29 Go 包测试全覆盖**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v5.3.0` | 核心主动防御循环蜜罐、原生 TLS JA4 诱捕、联邦节点、部署安全自检（`ouroboros doctor`）与离线取证 CLI：**v5.3.0 新增 `GET /control/attack-graph`（`ouroboros-graph-v1`，5 层因果泳道 / 19 类协议 / 13 项 ATT&CK / L1–L4 裁决，鉴权前置 + 120 req/10s 零 goroutine 限流 + 查询域 ETag/304）与 Console UI v5.3 纯 SVG 交互式攻击拓扑图谱（猩红虚线跨 Worker 回兑高亮 + 离线 ARTEX 16 步回放实时投影，零 `http://`/零内联 `style`/零 `innerHTML` 严格 CSP）**；覆盖云密钥与控制面合成诱饵套件（`C6`: Vault 6 端点 / Consul 3 端点 / etcd v3 3 端点，`ChannelVault=28`/`ChannelConsul=29`/`ChannelEtcd=30`，`X-Vault-Token`/`X-Consul-Token` 跨 Worker 回兑与 MITRE `T1555.006`）、RFC 4511 LDAPv3 ASN.1 BER 目录诱饵（`-ldap-listen`、`ChannelLDAP=26`、`T1087.002`）、Memcached ASCII 缓存诱饵（`-memcached-listen`、`ChannelMemcached=27`）、MySQL Protocol v10 线缆诱饵（`-mysql-listen`、`ChannelMySQL=24`）、Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 8 端点、`ChannelContainerAPI=25`、`T1610`）、7 项离线与实时回环审计引擎（`internal/doctor`、默认核验 **60 族** OpenMetrics）、原生 HTTPS/WSS 与被动 TLS JA4 指纹（`-tls-listen`、`internal/tlsfp`）、RFC 6455 WebSocket 双向诱捕（`ChannelWebSocket=23`）、HTTP REST + MCP JSON-RPC 2.0（含 `GET /mcp` 有界 3 帧 SSE）+ 有界 GraphQL + 4 态 `DiagWorkflow`/SSE + 云元数据 IMDS & K8s API + 深度 Git 6 路由 & 循环 S3 XML 迷宫 + 认知摩擦自适应 & 合成内部 AI 网关 / RAG（`ChannelAIGateway=21`）+ SSH HASSH + Redis/PG/SMTP/UDP DNS 协议诱捕、多节点 HMAC 联邦网（`-fed-*`）、离线全链路取证（**13 项 MITRE ATT&CK** + JA4 聚合）、24/7 有界日志自动轮转与 Webhook 退避重试、**30 通道** 4 形态 24B HoneyToken、`CampaignMeter`、OCSF `2004` (`v5.3.0`) / STIX 2.1 / Sigma v2 & IOC 导出 / SSE `/control/verdicts/stream` 与 **原生 OpenMetrics `GET /control/metrics`（60 指标族、66 条低基数时间序列）** |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v5.3.0` | 预渗透到动态防御策略、联邦集群拓扑编译与策略漂移 CI 审计器（摄入 Zhuying/通用评估报告 → 6 规则 `TruthGate` 反幻觉 → `UAFG v1.0` IR → 纯 Go Edmonds-Karp 最小割 → 输出 4 产物及可选第 5 产物 `federation-mesh.json`（`compile -nodes`，`ouroboros-mesh-v1` 零密钥全互联 + `edge_decoy_pool`）；支持 `drift` 策略漂移与覆盖率 CI 审计（`ouroboros-drift-v1`：非根 `/` 覆盖率、VP+SD 重叠冲突与治理 `fixed`/`retired`/`expired` 滞留检测，退出码 `0`/`1`/`2`）、`compile -governance` 自动退场、`diff -retire-out` 非破坏性退场合并、`preflight` 8 项离线发布前闸门与 `feedback` 治理闭环） |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v5.3.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**（支持 Per-IP 自适应侦察突发自动分流（`-auto-divert-burst` / `-auto-divert-window` / `-auto-divert-ttl`，4096 侵入式 O(1) LRU + 128 位 `bits.Mul64` 精确滑窗，实测 `32.49 ns/op, 0 allocs`，Allowlist 免疫 + Breaker Fail-Open 闸门）及 `X-Vault-Token` / `X-Consul-Token` 旁路令牌提取、原生 HTTPS 终结 `-tls-listen`/`-tls-cert`/`-tls-key`、Allowlist → Virtual-Patch → Shadow-Diversion → Origin 四阶段管线、多诱饵一致性哈希池（`-decoy` 上限 16 节点、0-alloc Jump Consistent Hash `17.83 ns/op`、5s 冷却健康故障转移与全死才 Fail-Open）、L3/L4 自适应分流 Tarpit（`-tarpit-min`/`-tarpit-max` 上界 `5s`、绝不作用于正常流量、断连即刻取消）、`atomic.Pointer[Policy]` 零停机原子策略热重载、`300s` 滑动窗口零分配熔断器、`VerdictCache` + SSE 实时预热与回环 `GET /edge/stats` + **原生 OpenMetrics `GET /edge/metrics`（17 指标族 17 序列 1:1 同源）**） |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v5.3.0` | 离线 **五格式**场景编译器与语义 Diff 工具（`ParseAuto` `4 MiB` 上界支持 OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法零正则 HTTP Access Log / 纯文本路由清单，保留路径防冲突、纯词法 `{id}` 归一化、`scene.Compile()` `<= 32 KiB` 强检与 `ouroboros-forge diff` 语义差异对比退出码 `0`/`1`/`2`） |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v5.3.0` | 纯 Go 多 Worker 并发基准、**CI/CD 回归闸门**与 **v5.3.0 自主攻击演练场**仿真器：**v5.3.0 新增 `-gauntlet`（`internal/adversary`）5 原型全真回环对抗演练场（`artex_swarm`, `cloud_pivot`, `data_exfil`, `stealth_ai_agent`, `benign_prod` 含 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze`，支持 `-gauntlet-format text\|json\|markdown` / `-gauntlet-out` / `-gauntlet-seed` 输出 `ouroboros-gauntlet-v1` 计分卡）**；默认模式保留全开 **18 项专项**并发快测及 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 性能与精度回归闸门 |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐（含自主攻击智能体 5 原型对抗演练场、Console UI v5.3 纯 SVG 交互式 5 层攻击拓扑图谱、云密钥控制面 Vault/Consul/etcd v3 合成诱饵套件、RFC 4511 LDAPv3 目录诱饵、Memcached ASCII 缓存诱饵、MySQL v10 协议诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、`ouroboros doctor` 7 项部署安全与 OpSec 自检、原生 TLS JA4 指纹、RFC 6455 WebSocket 双向诱捕与 `GET /mcp` SSE、24/7 日志自动轮转与 Webhook 退避重试、多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关/RAG、离线 13 项 ATT&CK 取证引擎、Redis/PostgreSQL/ESMTP SMTP 数据与邮件凭据诱捕、UDP DNS 外带金丝雀与深度 Git/S3 循环迷宫）、离线五格式场景编译器与语义 Diff、支持 Per-IP 突发自动分流与原生 TLS 终结/多诱饵高可用池的零停机热重载 Fail-Open 边缘代理、预渗透动态防御与策略漂移 CI 审计编译器、原生 77 族 OpenMetrics 总线与生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、真实云密钥库/控制面、真实企业目录/缓存、真实容器引擎、真实邮件中继、真实推理模型或反击武器** | 纯内存确定性合成状态，零真实 Vault/Consul/etcd 密钥或集群回连、零真实目录/AD 域控、零共享缓存状态污染（Memcached 写操作严格 `16 KiB` 内存黑洞吸收）、零真实容器/Docker Socket、零真实 LLM 推理、零外发邮件（SMTP `DATA` 严格 `32 KiB` 内存黑洞接收，永不外发/落盘）、无真实 MySQL/PostgreSQL/Redis/DNS 上游递归/S3/Git/KMS/云元数据/K8s 集群回连、无真实 SSH 认证/Shell、零 `os/exec`、演练场 100% 限于本地回环 `127.0.0.1:0`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v5.3.0）

### 1. v5.3.0 核心跃迁：自主攻击智能体 5 原型对抗演练场与 Console UI v5.3 纯 SVG 交互式攻击拓扑图谱
详见权威手册 **[自主攻击演练场与攻击拓扑图谱手册](docs/adversarial-gauntlet-and-graph.md)**：
- **自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：新建第 **29** 个 Go 包 `internal/adversary`（仅由顶层 `cmd/ouroboros-sim` 引入，保持无环 Import DAG），100% 本地回环（`127.0.0.1:0`）拉起真实 `site.New` + `console.New` + `edge.NewProxy`（Allowlist `10.240.0.0/24` + Stage 3(d) `BurstTracker(5)` + `Breaker` + `ConsoleClient` SSE）+ 全部 7 个有线协议诱饵（Redis / PG / MySQL / LDAP / Memcached / SMTP / UDP DNS）+ Mock Prod Origin，顺序跑通 **`artex_swarm`**、**`cloud_pivot`**、**`data_exfil`**、**`stealth_ai_agent`** 与 **`benign_prod`**（含死 Decoy、紧阈值 Breaker、20ms 超时 Console 3 类独立 Fail-Open 故障注入），经 `store.Close()` 完整排空异步日志后交由 `forensics.Analyze` 执行离线核验，产出确定性 **`ouroboros-gauntlet-v1`** 计分卡（Text / JSON / Markdown 三格式，NaN/Inf 钳位与 Markdown 单元格转义，`-gauntlet-out` 复用 `Lstat` 拒符号链接原子落盘）。本次真机实测：**`80.85 ms`**、**`Grade = A+`**、`AttackRecall = 1.0000`、`BenignFPR = 0.0000`、`FailOpenRecoveryRate = 1.0000`、`CrossProtocolAttributionRate = 1.0000`、`MTTD = 1.11 ms`、`MTTC = 5.96 ms`、覆及 **12 项 ATT&CK** 与 **22 通道**、`BenchmarkAdversaryScorecardRender` **`76.77 µs/op`**、`FuzzAdversaryOptionsAndScorecard`（Fuzz #27）。
- **Console UI v5.3 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph` + `internal/console/`）**：只读观测台升级至 **`OUROBOROS v5.3`**，新增 **`GET /control/attack-graph`**（`ouroboros-graph-v1`）与纯无锁函数 `BuildAttackGraphFromSnapshot`，基于单次 `Store.SnapshotSince` 将实时态势确定性投影为 **5 层泳道（`Campaign → Worker → Protocol (19 类, Vault/Consul/etcd 优先防误判) → HoneyToken Channel → MITRE (13 项) / Verdict (L1..L4)`）**，支持 `?campaign=<id>&max_nodes=<8..512>` 强校验（默认 `128` 节点 / `1024` 边硬上限，双阶段保高层截断且零悬空边）、鉴权前置（401/403 零 ETag 泄露）、零 goroutine `120 req/10s` 固定窗口限流（429 + `Retry-After: 1`）与查询域弱 ETag `304 Not Modified`。前端主导航新增「攻击拓扑图谱」标签，以纯 SVG 贝塞尔曲线 + **猩红虚线高亮跨 Worker 令牌回兑与接力**，支持 Campaign 筛选、缩放平移（仅改 `#agViewport` `transform`）、点击/键盘导航右侧节点详情抽屉及**离线 ARTEX 16 步回放实时前端投影**，严格坚守零 `http://`（`page.html`）、零内联 `style`/事件、零 `innerHTML`/零 `<foreignObject>` 7 大 CSP 安全红线；实测 `BenchmarkConsoleAttackGraph` **`320.33 µs/op`**、`FuzzConsoleAttackGraphQuery`（Fuzz #28）。
- **全栈基线平滑演进**：Core OpenMetrics 冻结保持 **60 族 / 66 序列**（+ Edge 17 族 = **77 族 / 83 序列**，30 条 Prometheus 告警与 `ouroboros doctor` 零破坏升级）；5 枚 CLI、`OCSFProductVersion` 与 `deploy/` 全部 14 份清单同步至 **`v5.3.0`**。

### 2. 云密钥控制面合成诱饵、Edge Per-IP 突发自动分流与 Bridge 策略漂移 CI 审计
详见权威手册 **[云密钥控制面、Edge 突发分流与 Bridge 漂移手册](docs/secrets-plane-and-drift.md)**：
- **云密钥与控制面合成诱饵套件（`C6`: Vault / Consul / etcd v3，`internal/site/secrets_plane.go`）**：挂接于 `Site.dispatch` 中 `C5` 后、`D CustomLures` 前，与 `C4`（`ai_gateway`）、`C5`（`container_decoy`）及 4 套行业预设 `custom_lures` 严格零碰撞；提供 12 条纯内存世界品牌化端点（Vault 6、Consul 3、etcd v3 3，零输入反射、32 KiB 请求体与子路径反穿越强检）；包含 3 个专属通道 **`ChannelVault = 28`（`"vault"`）**、**`ChannelConsul = 29`（`"consul"`）**、**`ChannelEtcd = 30`（`"etcd"`）**（全仓共 **30 通道**）；`Site` 与 `Edge` 双端支持 **`X-Vault-Token` / `X-Consul-Token`** 跨面令牌提取与回兑；离线取证覆盖 MITRE ATT&CK 第 13 项 **`T1555.006`** 并精准收窄 `T1213` / `ai_gateway` 的 `/v1/` 宽前缀防误归类；联动 `#58..#60` Core 指标、STIX/Sigma 导出、`FuzzSecretsPlaneRequest` 与 `BenchmarkSiteSecretsPlane`（`30.70 µs/op`）。
- **`ouroboros-edge` Per-IP 自适应侦察突发自动分流（`internal/edge/burst.go`）**：侵入式双向链表 O(1) LRU（上限 `MaxBurstTrackedIPs = 4096`，淘汰原地复用节点）+ **`math/bits.Mul64` 128 位精确双窗线性衰减滑窗**（零浮点误差、零溢出、稳态实测 **`32.49 ns/op, 0 B/op, 0 allocs/op`**），单扁平 `sync.Mutex` 永不嵌套持锁；Stage 1 Allowlist 绝对免疫 + `alert-only` 免疫 + `Breaker.AllowDivert` Fail-Open 熔断闸门；联动 `-auto-divert-burst`/`-auto-divert-window`/`-auto-divert-ttl`、Edge OpenMetrics `#16`/`#17`（**17 族 / 17 序列**）、`OuroborosEdgeAutoDivertBurst` 告警与 `FuzzEdgeBurstTracker`。
- **`ouroboros-bridge drift` 策略漂移与覆盖率 CI 审计（`internal/bridge/drift.go`）**：严格零 `internal/edge` 导入（保持无环 Import DAG），全路径 `os.Lstat` 拒符号链接 + `os.SameFile` + 有界读取（plan `<= 8 MiB`、scenario `<= 32 KiB`）；输出确定性 **`ouroboros-drift-v1`** JSON 与文本报告，执行非根 `/` 高价值路由覆盖率审计、同路径 `virtual_patch` + `shadow_divert` 重叠冲突检测及治理 `fixed`/`retired`/`expired` 滞留审计；标准退出码 **`0`/`1`/`2`**，实测 `BenchmarkBridgeDrift` **`340.80 µs/op`**。

### 3. RFC 4511 LDAPv3 目录诱饵、Memcached ASCII 缓存诱饵、MySQL v10、Docker/OCI 容器逃逸与 `ouroboros doctor`
详见权威手册 **[数据面、目录/缓存与邮件凭据诱捕手册](docs/data-decoys.md)** 与 **[MySQL、容器 API 与 Doctor 自检手册](docs/mysql-container-and-doctor.md)**：
- **纯 Go RFC 4511 LDAPv3 目录诱饵（`-ldap-listen`）与 Memcached ASCII 缓存诱饵（`-memcached-listen`）**：严格零 `internal/engine`/`regexp`/`os/exec`；LDAPv3 分配前拒 `0x80` 不定长、`MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`（`1.69 µs/op`），签发 `ChannelLDAP = 26` 并映射 MITRE `T1087.002`；Memcached 分配前强检 `MaxValueBytes = 16 KiB` 拒二进制 `0x80`（`333.6 ns/op, 3 allocs`），8 品牌键幂等签发 `ChannelMemcached = 27`，写操作纯内存黑洞零污染且 `ClientTag` 严禁令牌泄露。
- **纯 Go MySQL Protocol v10 诱饵（`-mysql-listen`）与 Docker Engine / OCI Registry v2（C5）**：MySQL `ReadPacket` 分配前严检 `32 KiB` 拒 `0xFFFFFF`（`105.7 ns/op, 2 allocs`），拦截 11 类写操作返 `1142 42000`，8 敏感表签发 `ChannelMySQL = 24`；Docker/OCI C5 覆盖 8 端点（零容器零 `os/exec`），`POST /containers/create` 触发 `container_escape_attempt` + `ChannelContainerAPI = 25` 并映射 MITRE `T1610`。
- **部署安全与 OpSec 自检审计引擎（`ouroboros doctor`）**：固定顺序执行 **7 项审计**，纯数字回环 IP 防 SSRF/DNS Rebinding，在线核验 **60 族** `/control/metrics` 与伪造 Host 返回 **`421 StrictAuthority`**，全 7 项实测 **`1.81 ms/op`**。

### 4. 原生 TLS JA4 指纹、RFC 6455 WebSocket & `GET /mcp` SSE、24/7 日志轮转、联邦与 13 项 ATT&CK 取证
详见权威手册 **[TLS JA4、WebSocket 与 24/7 韧性手册](docs/tls-ja4-and-websocket.md)** 与 **[联邦裁决、AI 网关与离线取证手册](docs/federation-and-forensics.md)**：
- **纯 Go TLS ClientHello JA4（`internal/tlsfp/`）与 RFC 6455 WebSocket / `GET /mcp` SSE**：`WrapListener` + `prefixConn` 零阻塞返回真实 `*tls.Conn`（JA4 `790.4 ns/op, 4 allocs`）；WebSocket 锁外 `Hijack()`、`MaxWSFrameBytes = 8 KiB`（`106.1 ns/op, 1 alloc`）、`ChannelWebSocket = 23`；`GET /mcp` 输出有界 3 帧 SSE。
- **多节点 HMAC 联邦裁决网、认知摩擦与合成 AI 网关 / RAG**：`internal/federation` 8192/10m 零分配合并表（`52.10 ns/op, 0 allocs`）+ 双重防风暴；认知摩擦 L0–L3 + 合成 AI 网关（`ChannelAIGateway = 21`）；24/7 `0600` 原子日志轮转与 Webhook 退避重试。
- **离线全链路取证与 13 项 MITRE ATT&CK 映射引擎（`internal/forensics/` + `ouroboros forensics`）**：流式兼容 native JSONL 与 OCSF v1.1.0 `2004`（`v5.3.0`，实测 **`32.65 MB/s`**），覆盖全部 **13 项确定性 ATT&CK 规则**（含 `T1555.006`、`T1087.002` 与 `T1610`）、TLS JA4 聚合与 4 种确定性输出格式（`markdown`/`json`/`sigma`/`iocs-csv`）。

### 5. 全栈 30 通道多协议矩阵、Console UI v5.3、77 族 OpenMetrics（83 序列）、30 条告警与 20 包 59 项实测基准
- **全栈 30 通道多协议诱捕矩阵**：Vault（`28`）、Consul（`29`）、etcd v3（`30`）、LDAPv3（`26`）、Memcached（`27`）、MySQL v10（`24`）、Docker Engine & OCI Registry v2（`25`）、WebSocket（`23`）、`GET /mcp` SSE、ESMTP/SMTP（`22`）、AI 网关/RAG（`21`）、UDP DNS 外带金丝雀（`18`）、深度 Git（6 路由，`20`）& 循环 S3 XML 迷宫（`19`）、Redis RESP2/RESP3（`16`）、PostgreSQL v3.0（`17`）、SSH HASSH、云 IMDS/K8s、MCP、有界 GraphQL、`DiagWorkflow`/SSE 与 4 套行业预设（`config/presets/`）；Edge 支持 Per-IP 突发自动分流（`32.49 ns/op, 0 allocs`）、16 节点 0-alloc 一致性哈希池（`17.83 ns/op`）、L3/L4 自适应 Tarpit 与原子热重载；Forge 支持 5 格式与语义 `diff`；Bridge 支持 `-nodes` 联邦拓扑编译、8 项 `preflight` 与 `drift` 漂移审计。
- **Console UI v5.3 实时态势与攻击拓扑平台**：严格 SHA-256 CSP、零外链零内联；顶部主导航涵盖「战役态势 / **攻击拓扑图谱（纯 SVG 5 层泳道 + 离线回放投影）** / 主动防御信号 / 遥测事件流 / 边界与 Sink」；16 格 4×4 协议态势条、实时 SSE 裁决流带联邦徽标、一键导出 STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV 与 OpenMetrics 预览抽屉（**60 族 / 66 序列**）。
- **零依赖原生 OpenMetrics（77 族 / 83 序列）与 30 条 Prometheus 告警**：`GET /control/metrics` 保持 **60 指标族 / 66 序列**（`860.2 ns/op, 2 allocs/op`），`GET /edge/metrics` 保持 **17 指标族 / 17 序列**（`2.18 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **30 条告警规则（17+5+8）**。
- **29/29 有测 Go 包、全仓 28 个原生 Go `func Fuzz*`（跨 19 包）与 20 包 59 项微基准**：`ouroboros-sim v5.3.0` 全开 **18 项专项** 100% 通过（`ops_per_sec = 5,434.95 req/s`、`avg_est_adcr = 4,395.44×`），`-gauntlet` 5 原型对抗演练场实测 **`80.85 ms` / `Grade = A+`**（详见 **[量化性能基准报告](docs/benchmarks.md)**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 5 原型演练智能体)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (Vault/Consul/etcd / Docker & OCI / Cloud IMDS & K8s / Git & S3 / AI Gateway)"]
        W2["Worker B (WebSocket / MCP SSE / GraphQL / DiagWorkflow)"]
        W3["Worker C (SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线策略、漂移审计、五格式编译与 Doctor 自检层 (v5.3.0)"]
        BR["ouroboros-bridge v5.3.0 (compile -nodes / preflight 8项 / drift 漂移CI门禁)"]
        FG["ouroboros-forge v5.3.0 (5格式含 HAR/AccessLog + diff 退出码 0/1/2)"]
        DOC["ouroboros doctor (7项离线与回环自检, 60族 + 防SSRF, 退出码 0/1/2)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v5.3.0"]
        EP["4阶段管线 + BurstTracker 0-alloc自动分流 + 16节点哈希池 + L3/L4 Tarpit + 热重载"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 17族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Breaker 熔断 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v5.3.0 核心引擎 (Go 1.22 纯标准库 · 29/29 有测包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / C6 云密钥面(Vault/Consul/etcd) / C5 容器 API / WebSocket / MCP SSE"]
        D["协议诱捕面 (-ssh/-redis/-pg/-mysql/-ldap/-memcached/-smtp/-dns-listen)"]
        FED["多节点 HMAC 联邦网 (-fed-listen / -fed-peers, 8192表, 双重防风暴)"]
        S["确定性世界 (OrgMesh / EpochWindow / CloudMeta / 30通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 认知摩擦 L0-L3 / 30通道全协议归因 / 256槽环)"]
        C["回环控制与 Console UI v5.3 :8081 (纯SVG 5层拓扑图谱 / SSE / STIX / Sigma / metrics 60族)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E --> C
    end

    subgraph Sinks["Prometheus / SOC / 离线取证 / 24/7 Sink 与对抗演练 CI"]
        PROM["Prometheus + 30条告警规则 (77族/83序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (-log-max-bytes / -log-max-backups 0600, JSONL|OCSF v5.3.0)"]
        FOR["ouroboros forensics (13项 MITRE ATT&CK + JA4 -> MD/JSON/Sigma/CSV)"]
        WH["Signed Webhook v2 (-webhook, 50ms/150ms 最多2次重试)"]
        TIP["SOC / SIEM / TIP (STIX 2.1 + Sigma v2 + IOC JSON/CSV)"]
        SIM["ouroboros-sim v5.3.0 (18项快测 + -gauntlet 5原型对抗演练场 + 28 Fuzz + 59 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"defense-plan.json + edge_decoy_pool (preflight + drift)"| EP
    FG -->|"scene.Compile 强检 scenario.json"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略 + 实时60族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"TCP SSH/Redis/PG/MySQL/LDAP/Memcached/SMTP + UDP DNS"| D
    EP -->|"L3/L4 与突发静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"1024 异步队列 + 0600 原子轮转"| J
    J -->|"离线流式取证"| FOR
    E -->|"256 异步队列 + 退避重试"| WH
    C -->|"STIX 2.1 / Sigma YAML / IOC JSON & CSV"| TIP
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"18项快测 + 5原型回环对抗 + 离线取证计分卡"| EP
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v5.3.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v5.3.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告（含纯 SVG 攻击拓扑实时投影）

```bash
./ouroboros demo -out observation.html
```

### 3. 上线前 Doctor 审计并启动服务（启用云密钥面 C6、LDAPv3、Memcached、MySQL v10、Docker/OCI、TLS JA4、WebSocket、联邦与轮转日志）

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
  -ldap-listen 127.0.0.1:3890 \
  -memcached-listen 127.0.0.1:11211 \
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

启动后可立即执行实时回环探测验证 **60 族** OpenMetrics 与 **`421 StrictAuthority`**：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json
```

终端同时打印仅限本机访问的 **Console UI v5.3** 链接（新增 **纯 SVG 交互式 5 层攻击拓扑图谱** 标签页与 `GET /control/attack-graph` API、16 格 4×4 协议态势条、联邦来源徽标、STIX/Sigma/IOC 一键导出与 **60 族 / 66 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 五格式 Forge、Bridge 拓扑与 Drift 漂移审计、突发自动分流 Edge、5 原型对抗演练场、28 Fuzz 与 59 基准

```bash
# 1) 从 HAR 1.2（零密钥剥离）或 Access Log 离线编译场景并语义对比（退出码 0/1/2）
./ouroboros-forge compile -input internal/forge/testdata/sample.har -domain corp-api.internal -enable-org-mesh -out ./har-scene.json
./ouroboros-forge compile -input internal/forge/testdata/sample-access.log -domain corp-api.internal -enable-org-mesh -out ./log-scene.json
./ouroboros-forge diff -old ./har-scene.json -new ./log-scene.json -json

# 2) 从预渗透报告编译 4+1 产物（含 federation-mesh.json），执行 8 项 Preflight 与 Drift 漂移审计
./ouroboros-bridge compile \
  -bundle internal/bridge/testdata/sample.bundle.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -json

# 3) 启动带 Per-IP 突发自动分流、原生 HTTPS 终结与多诱饵高可用池的边缘代理（17 族 OpenMetrics）
DECOY_POOL=$(jq -r '.edge_decoy_pool' ./out/defense/federation-mesh.json)
./ouroboros-edge serve -listen 127.0.0.1:8000 -tls-listen 127.0.0.1:8445 \
  -origin http://127.0.0.1:9000 -decoy "${DECOY_POOL}" \
  -plan ./out/defense -tarpit-min 200ms -tarpit-max 1200ms \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 4) 离线全链路取证与 13 项 MITRE ATT&CK 映射
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format markdown -out ./forensics-report.md

# 5) v5.3.0 自主攻击智能体 5 原型对抗演练场（Text / JSON / Markdown 计分卡）
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 6) v5.3.0 全栈 18 项专项快测并发回归与 CI/CD 基线闸门（-baseline-out / -compare）
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 7) 29/29 包竞态回归、20 包 59 项微基准与全仓 28 个原生 Go func Fuzz*（跨 19 包）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...
go test -fuzz=FuzzAdversaryOptionsAndScorecard -fuzztime=5s ./internal/adversary
go test -fuzz=FuzzConsoleAttackGraphQuery      -fuzztime=5s ./internal/console
go test -fuzz=FuzzEdgeBurstTracker             -fuzztime=5s ./internal/edge
go test -fuzz=FuzzSecretsPlaneRequest          -fuzztime=5s ./internal/site
go test -fuzz=FuzzLDAPBERParser                -fuzztime=5s ./internal/ldapdecoy
go test -fuzz=FuzzMemcachedParser              -fuzztime=5s ./internal/memcacheddecoy
go test -fuzz=FuzzMySQLWireProtocol            -fuzztime=5s ./internal/mysqldecoy
go test -fuzz=FuzzContainerAPIRequest          -fuzztime=5s ./internal/site
go test -fuzz=FuzzTLSClientHelloJA4            -fuzztime=5s ./internal/tlsfp
go test -fuzz=FuzzWSFrameParser                -fuzztime=5s ./internal/site
go test -fuzz=FuzzExtractRawToken              -fuzztime=5s ./internal/scene
go test -fuzz=FuzzVerifyAnyToken               -fuzztime=5s ./internal/scene
go test -fuzz=FuzzCompileScenario              -fuzztime=5s ./internal/scene
go test -fuzz=FuzzGraphQLParser                -fuzztime=5s ./internal/site
go test -fuzz=FuzzS3ContinuationCursor         -fuzztime=5s ./internal/site
go test -fuzz=FuzzAIGatewayRequest             -fuzztime=5s ./internal/site
go test -fuzz=FuzzFederationEnvelope           -fuzztime=5s ./internal/federation
go test -fuzz=FuzzForensicsIngest              -fuzztime=5s ./internal/forensics
go test -fuzz=FuzzDNSWirePacket                -fuzztime=5s ./internal/dnsdecoy
go test -fuzz=FuzzSSHReadPacketAndHASSH        -fuzztime=5s ./internal/sshdecoy
go test -fuzz=FuzzRedisRESPParser              -fuzztime=5s ./internal/redisdecoy
go test -fuzz=FuzzPGWireProtocol               -fuzztime=5s ./internal/pgdecoy
go test -fuzz=FuzzSMTPWireParser               -fuzztime=5s ./internal/smtpdecoy
go test -fuzz=FuzzForgeParseAuto               -fuzztime=5s ./internal/forge
go test -fuzz=FuzzForgeParseHARAndAccessLog    -fuzztime=5s ./internal/forge
go test -fuzz=FuzzEdgePolicyLoad               -fuzztime=5s ./internal/edge
go test -fuzz=FuzzBridgeCompileBundle          -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzDecodeReview                 -fuzztime=5s ./internal/safejson
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、Docker/OCI C5、Vault/Consul/etcd v3 云密钥控制面 C6 12 端点、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/{models,chat/completions,files}` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie，全量 **30 通道** `1..30`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、`container_escape_attempt`（`POST /containers/create`）、Vault/Consul 路径穿越或畸形 etcd 载荷（`vault_path_probe`/`consul_kv_probe`/`etcd_probe`）、超界/异常 GraphQL、深度 Git/S3、云元数据、SSH HASSH、Redis、PostgreSQL、MySQL v10、LDAPv3、Memcached、ESMTP/SMTP、UDP DNS 外带探测、异常 MCP 探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST / Vault (`X-Vault-Token`) / Consul (`X-Consul-Token`) / etcd / WebSocket / Container API / MCP / GraphQL / AI Gateway / DiagWorkflow / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / ESMTP/SMTP / UDP DNS 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag`）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、`container_escape_attempt`（`POST /containers/create`）、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/Vault/Consul/etcd/WebSocket/Container API/AI 网关 ↔ Redis/PostgreSQL/MySQL/LDAPv3/Memcached/SMTP/UDP DNS 协议兑现或新 Worker 加入战役），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain`、在 Console UI v5.3 攻击拓扑图谱中以猩红虚线高亮并经 HMAC 联邦同步至全集群。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期（含容器逃逸深度推进与 S3 迷宫翻页滚动），触发 `FrictionCognitiveTrap` 并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v5.3.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker 演练 HTML（含 Console UI v5.3 离线纯 SVG 攻击拓扑实时投影） | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| `ouroboros doctor` | 执行固定 7 项部署安全、OpSec、密钥权限、TLS 证书、策略、Bridge 预检与回环 Console（**60 族**）审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、`-live-console`、`-json` |
| `ouroboros serve` | 启动 HTTP/云密钥面 C6 (Vault/Consul/etcd)/WebSocket/Docker & OCI C5/MCP SSE/AI 网关/云原生/迷宫诱捕面、可选原生 TLS JA4（`-tls-listen`）、可选 SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP/UDP DNS、可选多节点 HMAC 联邦、**Console UI v5.3 回环台（纯 SVG 5 层攻击拓扑图谱 `/control/attack-graph` + 60 族 `/control/metrics` 及 Sigma/IOC 导出）**与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`（默认 `127.0.0.1:8080`）、`-tls-listen`、`-tls-cert`、`-tls-key`、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-mysql-listen`、`-ldap-listen`、`-memcached-listen`、`-smtp-listen`、`-dns-listen`、`-fed-listen`、`-fed-peers`、`-fed-key-file`、`-node-id`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v5.3.0`）日志、执行 **13 项 MITRE ATT&CK**映射 + 全协议/JA4 识别并导出 4 种确定性报告（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv`（默认 `markdown`）、`-out <file\|->`（默认 `-`） |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）与语义 `diff`（`v5.3.0`） | `compile -input [-format auto\|openapi\|swagger\|har\|accesslog\|routes] ...`；`inspect -input [-format] [-json]`；`diff -old -new [-json]`；`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v5.3.0`：Per-IP 突发自动分流、原生 `-tls-listen` HTTPS 终结、多诱饵池 `1..16`、L3/L4 自适应 Tarpit、零停机热重载与 **17 族** `/edge/metrics`） | `-listen`、`-tls-listen`、`-tls-cert`、`-tls-key`、`-origin`、`-decoy <url[,url...]>`、`-plan`、`-console`、`-key-file`、`-token-prefix`、`-allowlist`、`-mode`、`-vp-status`、`-max-divert-ips`、`-verdict-timeout`、`-tarpit-min`、`-tarpit-max`、`-auto-divert-burst`、`-auto-divert-window`、`-auto-divert-ttl`、`-trust-proxy`、`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（含治理退场与可选 `-nodes` 联邦拓扑）、差异合并退场、8 项离线 `preflight` 联检、`drift` 策略漂移与覆盖率 CI 审计（`0`/`1`/`2`）与遥测 `feedback`（`v5.3.0`） | `compile [-bundle] [-report] [-generic] [-governance] [-nodes] [-out] [-strict]`；`diff -old -new [-retire-out] [-json]`；`preflight -dir [-governance] [-json]`；`drift -plan -scenario [-governance] [-json]`；`feedback -log [-governance] [-plan] [-out]`；`version` |
| `ouroboros-sim` | 运行 **v5.3.0 5 原型自主攻击演练场（`-gauntlet`）**，或默认进程内/现网 HTTP **18 项专项**并发回归与 CI/CD 基线回归闸门（`v5.3.0`） | **`-gauntlet`**、**`-gauntlet-format text\|json\|markdown`**、**`-gauntlet-out`**、**`-gauntlet-seed`**；默认快测参数 `-scenario`、`-campaigns`、`-workers`、`-depth`、`-max-depth`、`-mcp`..`-secrets-plane`、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v5.3.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、5 原型演练场本地回环/零竞态边界、`/control/attack-graph` 鉴权前置/限流与 Console UI v5.3 纯 SVG CSP 红线、OpenMetrics **77 族**低基数红线与全仓 **28 个原生 Go `func Fuzz*`** 验证。 |
| [docs/adversarial-gauntlet-and-graph.md](docs/adversarial-gauntlet-and-graph.md) | **v5.3.0 权威技术手册**：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`、`ouroboros-gauntlet-v1` 计分卡与 3 类 Fail-Open 故障注入）与 Console UI v5.3 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph`、`ouroboros-graph-v1`、猩红虚线跨 Worker 高亮、7 大 CSP 红线与离线 ARTEX 16 步回放投影）。 |
| [docs/secrets-plane-and-drift.md](docs/secrets-plane-and-drift.md) | v5.2.0 权威技术手册：Vault/Consul/etcd v3 云密钥控制面合成诱饵（12 端点、通道 `28..30`、`X-Vault-Token`/`X-Consul-Token`、路由隔离证明、`T1555.006` 防误归类）、`ouroboros-edge` Per-IP 突发自动分流（4096 O(1) LRU + 128 位 `bits.Mul64`）与 `ouroboros-bridge drift` 策略漂移 CI 审计（`ouroboros-drift-v1`）。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面、目录/缓存与邮件凭据诱捕手册：Redis RESP2/RESP3（`internal/redisdecoy`）、PostgreSQL v3.0（`internal/pgdecoy`）、RFC 5321/4954 ESMTP/SMTP（`internal/smtpdecoy`, `ChannelSMTP=22`）、RFC 4511 LDAPv3 ASN.1 BER 目录诱饵（`internal/ldapdecoy`, `ChannelLDAP=26`）与 Memcached ASCII 缓存诱饵（`internal/memcacheddecoy`, `ChannelMemcached=27`）。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | MySQL、容器 API 与 Doctor 自检权威手册：纯 Go MySQL Protocol v10 诱饵（`internal/mysqldecoy`, `ChannelMySQL=24`）、Docker Engine & OCI Registry v2 容器逃逸诱捕面（C5 8 端点、`ChannelContainerAPI=25`、MITRE `T1610`）与 `ouroboros doctor` 固定 7 项部署安全与 OpSec 自检审计引擎（默认校验 **60 族**）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、`WrapListener`/`prefixConn`/`ConnContext`、RFC 6455 WebSocket（`ChannelWebSocket=23`）、`GET /mcp` 有界 3 帧 SSE、24/7 日志自动轮转、Webhook 退避重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v5.3.0` 权威指南：Per-IP 突发自动分流（`BurstTracker`）与 `X-Vault-Token`/`X-Consul-Token` 验签、原生 `-tls-listen` HTTPS 终结、多诱饵一致性哈希高可用池（`1..16` 节点 + 5s 冷却故障转移）、L3/L4 自适应分流 Tarpit（`<= 5s`）、零停机原子策略热重载与 **17 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v5.3.0` 权威指南：5 格式离线摄入（OpenAPI / Swagger / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）、`ouroboros-forge diff` 语义对比（`0`/`1`/`2`）与 `FuzzForgeParseHARAndAccessLog`。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v5.3.0` 权威指南：`compile -nodes` 零密钥联邦拓扑 `federation-mesh.json`、8 项 `preflight`、`drift` 策略漂移与覆盖率 CI 审计（`0`/`1`/`2`）与 `ouroboros-sim` 全开 **18 项专项快测 + `-gauntlet` 5 原型对抗演练场及 `-baseline-out`/`-compare` 回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、认知摩擦自适应、合成 AI 网关/RAG 与 **13 项 MITRE ATT&CK**离线取证。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2 / IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v5.3.0 可观测性与编排手册**：`/control/metrics`（**60 族 66 序列**）、`/edge/metrics`（**17 族 17 序列**）、**Console UI v5.3（纯 SVG 5 层攻击拓扑图谱 `/control/attack-graph` + 16 格态势条）**、`deploy/` 生产编排（**30 条 Prometheus 告警**）、`ouroboros doctor` 发布前自检与 `config/presets/` 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v5.3.0 量化基准报告**：实测硬件元数据、可复现命令、**20 包 59 项微基准**、`ouroboros-sim v5.3.0` 全开 **18 项快测**实测（`5,434.95 req/s`、`ADCR = 4,395.44×`）与 **`-gauntlet` 5 原型对抗计分卡真机实测（`80.85 ms`、`Grade = A+`）**。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**29/29 有测 Go 包**与严格无环 Import DAG、三级锁序、Console UI v5.3、**77 族 OpenMetrics** 与 OCSF `2004` (`v5.3.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**30 通道** 4 形态 HoneyToken、认知摩擦自适应、全协议诱捕路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-gauntlet`、Edge `-auto-divert-*`、Bridge `drift`、`ouroboros doctor`、`-tls-*`、`-log-max-bytes`/`-log-max-backups`）、4 套预设、`deploy/` 编排与 `v1.0..v5.2 -> v5.3.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v5.3.0` **18 项快测 + 5 原型 `-gauntlet` 演练场**、**20 包 59 项微基准**与全仓 **28 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v5.3.0 全量落地矩阵**（含自主攻击 5 原型演练场与纯 SVG 攻击拓扑图谱已交付于 v5.3.0 状态标定）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
