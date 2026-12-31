# Ouroboros（衔尾蛇）v7.1.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的企业级多协议动态目标（Polyglot MTD）主动防御循环蜜罐、内网横向诱捕与零重构虚拟补丁闭环平台：纯 Go SOCKS5 (RFC 1928 / RFC 1929) 内网横向代理线缆诱饵（`internal/socksdecoy`，第 36 包，Channel 37 `ChannelSOCKS` `"socks5"`：`go/ast` 静态证明绝对零出站拨号、RFC 1929 密码 `clear()` 即时清零与 `Probe` 零明文存储、RFC 1928 `CONNECT` 5 类 `TargetClass` 与 `BIND`/`UDP ASSOCIATE` `REP=0x07`、进程内合成 IMDS 云凭据 JSON / 内网服务 JSON / Raw 220 横幅、零输入反射、零 OpSec 5 禁词、LIFO `defer` 同步落盘、`/.env` `SOCKS5_PROXY` & K8s Secret `socks5_proxy` 诱饵、`-socks-listen`、`/socks5/imds -> T1552.005` 零破坏、Timeline `lateral_movement` idx 5 地板与 Sigma `attack.t1090`）、纯 Go 零重构虚拟补丁与主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` 退出码 `0`/`1`/`2` + `GET|HEAD /control/mitigations` 6 级安全流水线 & `60 req/10s` & 弱 `ETag 304` + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`：将渗透报告/策略/实时 L3/L4 裁决与 IOC 免改代码编译为 `nginx` / `envoy` / `k8s-netpol` IPv4/IPv6 独立 `ipBlock` + IMDS 阻断 / `modsec` `9900001+` 四种生产遏制规则，全链路零正则白名单防注入）、Core 70 族 (76 序列) + Edge 20 族 (20 序列) = 90 族 / 96 序列 OpenMetrics 与 41 条 Prometheus 告警、多格式实时 SIEM/SOAR 导出器（`internal/siem`）、密码学签名事件取证归档包（`ouroboros-evidence-v1`）、MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 离线金丝雀 / TAXII 2.1 / AMQP & 搜索集群 C7 / 签名策略分发、全协议诱捕矩阵（37 通道 / 11 路解耦线缆诱饵 + SSH = 12 路 / 26 规范协议 / 22 协议卡 / 14 项冻结 ATT&CK）、42 个原生 Go Fuzz（跨 26 包）、27 包 73 项微基准及 27 项专项 CI/CD 回归闸门。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v7.1.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 .. v7.0` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v7.1.0`**，**36/36 Go 包测试全覆盖**，**7 个 Layer-0 纯 stdlib 叶包**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v7.1.0` | 核心主动防御循环蜜罐、**纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, Channel 37, `-socks-listen`）**、**在线零重构虚拟补丁导出（`GET|HEAD /control/mitigations`, 6 级流水线 + `60 req/10s` + 弱 ETag `304` + `#70`）**、实时多格式 SIEM/SOAR 导出器、密码学签名事件取证归档与离线验签 CLI（`verify-evidence`）、MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 全协议诱捕面、联邦签名包发布节点、集群指挥面、OASIS TAXII 2.1 只读服务端、部署安全自检（`ouroboros doctor`）与离线取证 CLI：**Console UI `OUROBOROS v7.1`（20 个强鉴权控制面端点 + 第 6 处严格 CSP 模块 `#openMitigations`/`#mitigationDrawer` 虚拟补丁预览/复制/下载 + 22 协议卡 + 26 规范协议 / 37 通道 / 14 项冻结 ATT&CK 纯 SVG 拓扑 + 杀伤链时间线 + 取证包与 SIEM 状态面板 + `#openTaxii` + `/control/cluster`）**；完整覆盖 Core OpenMetrics **70 族 / 76 序列**、`ouroboros doctor` 默认期望 **70 族**（7+1 项自检）、**12 路非 HTTP 有线诱饵**（11 路解耦 + SSH）、多节点 HMAC 联邦网、24/7 轮转日志与 Webhook 重试、**37 通道** HoneyToken、`CampaignMeter`、OCSF `2004` (`v7.1.0`) / STIX 2.1 / Sigma v2 (`attack.t1090`) & IOC 导出与 SSE `/control/verdicts/stream` |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v7.1.0` | 预渗透到动态防御策略、**零重构虚拟补丁与主动遏制规则编译（`mitigate`：`nginx` / `envoy` / `k8s-netpol` / `modsec` 4 目标、零正则白名单防注入、退出码 `0`/`1`/`2`、原子 `0644` 落盘或 `-` stdout）**、联邦集群拓扑编译、策略漂移 CI 审计与签名分发包签发/验签器：完整涵盖 `mitigate`、`sign-bundle`、`verify-bundle`、`compile`（6 规则 `TruthGate` + `UAFG v1.0` + Edmonds-Karp 最小割 + `-nodes` `federation-mesh.json`）、`drift`、`diff -retire-out`、`preflight` 8 项闸门与 `feedback` 闭环 |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v7.1.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**：支持大小写不敏感 `Authorization: ApiKey`（直传 / `ak_` / Elasticsearch `Base64(id:api_key)` 四编码）、`X-Vault-Token`/`X-Consul-Token` 提取（结合 SSE Stage 3(a) 无缝导流 `X-Agent-Token`/`X-A2A-Token` 至 C8/Site）、远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新（`-policy-url`/`-policy-key-file`/`-policy-poll`）、Per-IP 突发自动分流（`BurstTracker`, `37.39 ns/op, 0 allocs`）、原生 HTTPS 终结 `-tls-listen`、16 节点 0-alloc 一致性哈希诱饵池（`18.93 ns/op`）、L3/L4 自适应 Tarpit（`<= 5s`）、`atomic.Pointer[Policy]` 热重载、`300s` 0-alloc 熔断器、`VerdictCache` + SSE 与回环 `/edge/{stats,metrics (20 族),reload}` |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v7.1.0` | 离线 **五格式**场景编译器、语义 Diff 工具与 **多格式离线金丝雀诱饵资产生成器**：支持 **`canary`** 子命令（调用 `internal/canary` 包 #32，确定性生成 `.env.production` / `kubeconfig.yaml` / `aws_credentials` / `docker_config.json` / `terraform.tfvars` / `ssh_config` / `architecture-canary.svg` 全 7 格式资产与 `canary-manifest.json`，支持 `-canary-key-file` 0600 共享密钥隔离与原子 `0644` 落盘），并完整保留 `compile`/`inspect`/`diff` 五格式摄入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）与 `scene.Compile()` `<= 32 KiB` 强检 |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v7.1.0` | 纯 Go 多 Worker 并发基准、**CI/CD 回归闸门**与 **5 原型 11 路解耦有线诱饵 + C8 认知陷阱自主攻击演练场**仿真器：支持 **`-gauntlet`**（`internal/adversary` 本地全真回环 5 原型 + **11 路解耦有线协议诱饵含 SOCKS5 / MQTT / gRPC / AMQP** + C8 AI Agent Trap + Search/`T1530` + 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze` 输出 `ouroboros-gauntlet-v1` `v7.1.0` Text/JSON/Markdown 计分卡）以及默认全开 **27 项专项**（新增第 26 项 `-socks=true` 与第 27 项 `-mitigations=true`）并发快测与 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 回归闸门 |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐、内网横向诱捕与企业级零重构虚拟补丁/SOC/IR 闭环平台：包含 **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, 零出站拨号 AST 证明, Channel 37 `"socks5"`）与纯 Go 零重构虚拟补丁与主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1` 第 6 处 CSP 模块 + 90 族 OpenMetrics + 41 条告警）**、实时多格式 SIEM/SOAR 导出器（`internal/siem`）、密码学签名事件取证归档包（`ouroboros-evidence-v1` + `ouroboros verify-evidence`）、MQTT 3.1.1 IoT/OT 线缆诱饵（Channel 35）、C8 AI 智能体认知陷阱（Channel 36）、gRPC/h2c 诱饵（Channel 34）、离线/在线同构攻击杀伤链与血缘时间线（`ouroboros-timeline-v1`）、7 格式离线金丝雀生成器（Channel 33）、OASIS TAXII 2.1 只读情报服务端、AMQP 0-9-1、合成搜索集群 C7、签名策略分发包与集群指挥面、5 层攻击拓扑图谱、5 原型 11 路解耦有线演练场、云密钥控制面（Vault/Consul/etcd v3）、LDAPv3/Memcached/MySQL v10/Docker & OCI、`ouroboros doctor` 7+1 项自检（70 族）、原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转与 Webhook 重试、多节点 HMAC 联邦网、认知摩擦与 AI 网关/RAG、离线 **14 项冻结 ATT&CK / 26 规范协议** 取证引擎、Redis/PostgreSQL/SMTP/UDP DNS 与 Git/S3 迷宫、离线五格式场景编译器、Fail-Open 边缘代理及生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是开放 SOCKS5 代理跳板、真实业务后端、公网 SIEM 代理中继、真实 MQTT/gRPC/AMQP/Search/Vault/目录/缓存/容器/邮件中继、真实推理模型或反击武器** | SOCKS5 诱饵经 `go/ast` 静态证明**严格零出站拨号**（绝不执行任何 `net.Dial*` / `http.Client`），所有 `CONNECT` 隧道在进程内合成终结、RFC 1929 密码 `clear()` 即时清零；虚拟补丁编译器全链路零正则严格白名单防配置/YAML/WAF 注入且自动保护 Fail-Open 根路由；SIEM 导出器严格单向 Fail-Open 且禁重定向；取证包验证器强制 4 维反压缩炸弹上限；零 `os/exec`、演练场 100% 限于 `127.0.0.1:0`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v7.1.0）

### 1. v7.1.0 核心跃迁：纯 Go SOCKS5 内网横向代理诱饵与零重构虚拟补丁编译器
详见权威手册 **[SOCKS5 代理诱饵与零重构虚拟补丁手册](docs/socks5-and-virtual-patching.md)**：
- **支柱一：纯 Go SOCKS5 (RFC 1928 / RFC 1929) 内网横向代理线缆诱饵（`internal/socksdecoy`，包 #36，Channel 37 `ChannelSOCKS` `"socks5"`）**：仅导入 Go 1.22 stdlib 与 `internal/scene`，经 `go/ast` 静态单测（`TestZeroOutboundDialingAndImportDAGAST`）证明**绝对零出站拨号**（零 `net.Dial*` / `http.Client` / `regexp` / `os/exec`）；原生实现 RFC 1928 Greeting（优先协商 RFC 1929 `0x02`）+ RFC 1929 认证（`defer clear(auth.Password)` 立即擦除密码、`Probe` 零明文密码字段）+ RFC 1928 `CONNECT` 5 类 `TargetClass`（`imds`/`loopback`/`internal_rfc1918`/`internal_domain`/`external`）与 `BIND`/`UDP ASSOCIATE` `REP=0x07`；隧道内按 HTTP/Raw 合成云元数据 IMDS JSON（含 HS256 JWT）/ 内网服务 JSON / Raw 220 欢迎横幅，签发幂等 Channel 37 令牌、零用户输入反射、零 OpSec 5 禁词、LIFO `defer` 同步落盘；原生接入 `/.env` `SOCKS5_PROXY`、K8s Secret `socks5_proxy`、`-socks-listen`、`/socks5/imds -> T1552.005`（14 项 ATT&CK 冻结零破坏）、Timeline `lateral_movement`（idx 5）阶段地板、Sigma `attack.t1090`、Core `#69 ouroboros_socks_probes_total`、`#40 OuroborosSOCKSDecoyProbed`、`ouroboros-sim` #26 `-socks`、Fuzz #41 `FuzzSOCKS5WireAndTunnel` 与 Bench #72 `BenchmarkSOCKS5PivotSession`（**`59.67 µs/op`**）。
- **支柱二：纯 Go 零重构虚拟补丁与主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1`）**：将渗透评估报告（`pentest-tools`/`zhuying`/ARTEX）、`defense-plan.json`/策略 JSON 与实时 L3/L4 裁决/IOC（`ouroboros-ioc-v1`）免改代码免重部署编译为 **4 种生产遏制规则**（`nginx` `geo`/`map`/`location` + `envoy` RBAC/Route YAML + `k8s-netpol` IPv4/IPv6 独立 `ipBlock` 拆分 & 强制 IMDS `169.254.169.254/32` 阻断 + `modsec` `9900001+` OWASP CRS `SecRule`）；全链路零正则严格白名单防注入；`ouroboros-bridge mitigate` 严格退出码 `0`/`1`/`2` 与原子 `0644` 防符号链接落盘；`GET|HEAD /control/mitigations` 独立置于全局 GET 门禁前保护 `HEAD /control/cluster`、执行 6 级安全流水线（Method `405` → 卫生 `400` → Pre-Auth `401`/`403` → `60 req/10s` `429` → 单参数 `format` `400` → 弱 `ETag` `304` 与仅 `GET 200` 递增 `#70`）；Console UI **`OUROBOROS v7.1`** 第 6 处严格 CSP 审计模块（`#openMitigations`「虚拟补丁导出」+ `#mitigationDrawer` 交互预览/复制/下载）、`#41 OuroborosMitigationExported`、`ouroboros-sim` #27 `-mitigations`、Fuzz #42 `FuzzBridgeMitigateInjectionDefense` 与 Bench #73 `BenchmarkBridgeMitigateAll4`（**`142.13 µs/op`**）。

### 2. 多格式实时 SIEM/SOAR 导出器与密码学签名事件取证归档包（v7.0.0 奠基）
详见权威手册 **[SIEM 导出与事件取证包手册](docs/siem-and-evidence-bundles.md)**：
- **纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`，包 #35，Layer-0 纯 stdlib 叶包）**：ArcSight CEF:0 / RFC 5424+6587 Syslog / Splunk HEC JSON / Elastic ECS 8.11.0 NDJSON 四格式全字段防注入转义（`BenchmarkSIEMFormatAll4` **`16.14 µs/op` / `221.65 MB/s`**）、Fail-Open 非阻塞有界队列 `1024 [16..16384]`、6 种传输协议（`udp`/`tcp`/`tls`/`http`/`https`/`file`）、`LoadTokenFile`（`0600`+`Lstat`+`SameFile`+`clear`）、`RedactTargetURL` 脱敏、LIFO `defer` 停机排空与 `SetSIEMStatsProvider` 零 DAG 耦合。
- **纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1`）**：双端确定性零时间戳 ASCII 字典序 `.tar.gz`（`console_live` 7 载荷 vs `forensics_offline` 6 载荷）、12 字段 `MANIFEST.json` + 5 行纯 LF 域分离 HMAC-SHA256 `SIGNATURE.hmac`、`GET|HEAD /control/incident-bundle.tar.gz` 6 级流水线（`30 req/10s`）、独立 4 维反炸弹验证器 `forensics.VerifyEvidenceBundle`（32M/64f/16M/64M 防 10 GiB 全零炸弹，`BenchmarkEvidenceBundleExportAndVerify` **`3.51 ms/op` / `3.57 MB/s`**）与 `ouroboros verify-evidence`（退出码 `0`/`1`/`2`）。

### 3. MQTT 3.1.1、C8 AI 认知陷阱、gRPC/h2c、时间线、金丝雀与 TAXII 2.1（v6.2.0–v6.4.0 奠基）
详见 **[MQTT 诱饵与 AI Agent 认知陷阱手册](docs/mqtt-and-agent-trap.md)**、**[gRPC 诱饵与杀伤链时间线手册](docs/grpc-and-timeline.md)** 与 **[离线金丝雀与 TAXII 2.1 手册](docs/canary-and-taxii2.md)**：
- **MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, Channel 35，`89.29 µs/op`）与 C8 AI Agent 认知陷阱（Channel 36，7 规范路由，`76.72 µs/op`）**：零明文密码存储、§4.7.2 `$SYS` 隔离、零 C2 中继；A2A 0.2.5 + OpenAPI 3.1.0 + 自适应膨胀 `/llms-full.txt` + `X-Agent-Token`/`X-A2A-Token`。
- **gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`, Channel 34，`59.80 µs/op`）与同构时间线（`ouroboros-timeline-v1`，`206.62 µs/op`）**：9 规范杀伤链阶段（含 v7.1.0 SOCKS5 `lateral_movement` idx 5 地板），贯通离线 `forensics -format timeline|timeline-json` 与在线 `GET /control/timeline`。
- **7 格式离线金丝雀生成器（`internal/canary`, Channel 33，`341.24 µs/op`）与 OASIS TAXII 2.1 只读服务端（`GET /control/taxii2/*`，`270.84 µs/op`）**。

### 4. AMQP 0-9-1、合成搜索集群 C7、签名策略分发闭环与联邦集群指挥面（v6.0.0–v6.1.0 奠基）
详见 **[AMQP 与搜索集群诱饵手册](docs/amqp-and-search-decoys.md)** 与 **[签名策略分发与集群指挥面手册](docs/signed-bundles-and-cluster-plane.md)**：
- **AMQP 0-9-1 诱饵（`internal/amqpdecoy`, Channel 31，`132.75 µs/op`）与 C7 搜索集群诱饵（Channel 32，`37.05 µs/op`）**：双端 `Authorization: ApiKey` 提取与全栈 **14 项冻结 MITRE ATT&CK**。
- **签名策略分发包（`internal/bundle`, `35.55 µs/op`）与边缘防回滚热更新（`41.05 µs/op`）**：`GET /federation/bundle` 前置 HMAC + `SIGHUP` 热重载、`GET /control/cluster`（含 `siem` 实时状态）与 `ouroboros doctor` 第 8 项 `signed_bundle_audit`。

### 5. 5 原型 11 路解耦有线演练场、Console UI v7.1、90 族 OpenMetrics 与 27 包 73 项实测基准
详见 **[自主攻击演练场与攻击拓扑图谱手册](docs/adversarial-gauntlet-and-graph.md)** 与 **[量化性能基准报告](docs/benchmarks.md)**：
- **自主攻击智能体 5 原型 11 路解耦有线诱饵 + C8 认知陷阱对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：100% 本地回环拉起全栈组件与 **全部 11 路解耦有线协议诱饵（含第 11 路 SOCKS5）** + Mock Prod Origin + 离线 `forensics.Analyze`。v7.1.0 真机实测：**`90.21 ms`**、**`Grade = A+`**、`AttackRecall = 1.0000`、`BenignFPR = 0.0000`、`FailOpenRecoveryRate = 1.0000 (3/3)`、`CrossProtocolAttributionRate = 1.0000 (11/11)`、`MTTD = 0.97 ms`、`MTTC = 6.68 ms`、覆盖 **13 项 ATT&CK** 与 **28 实兑通道（含 `socks5`）**、`BenchmarkAdversaryScorecardRender` **`194.35 µs/op`**。
- **Console UI `OUROBOROS v7.1`、90 族 OpenMetrics（96 序列）与 41 条告警**：严格 SHA-256 CSP、**6 大高敏感前端模块零 `innerHTML` 静态审计**；**20 个强鉴权控制面端点**（15 核心含 `GET|HEAD /control/mitigations` 与 `GET|HEAD /control/incident-bundle.tar.gz` + 5 TAXII 2.1）、`#openMitigations` 虚拟补丁抽屉、一键下载取证包、`#siemStatusPanel`、**7 大主导航视图**、**22 张协议态势卡**、**26 规范协议 / 37 通道 / 14 ATT&CK** 纯 SVG 攻击拓扑（`355.74 µs/op`）、Core **70 族 / 76 序列**（`StoreMetricsSnapshot` **`865.1 ns/op, 2 allocs/op`**）+ Edge **20 族 / 20 序列**（`2.30 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **41 条告警规则（23+8+10）**。
- **全仓 36/36 有测 Go 包、42 Fuzz（跨 26 包）、27 包 73 项微基准与 `ouroboros-sim` 27 项快测**：4 项核心热路径严格 `0 allocs`（`EdgeSelectDecoy` `18.93 ns/op`、`EdgeBurstObserve` `37.39 ns/op`、`FederationMerge` `51.48 ns/op`、`EdgeBreakerAllowDivert` `486.2 ns/op`）；`ouroboros-sim v7.1.0` 全开 **27 项专项（含 `-socks` 与 `-mitigations`）** 100% 通过（**`310.17 ms`、`4,745.79 req/s`、`avg_est_adcr = 4,234.51×`**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 离线金丝雀窃取 + 5 原型 11 路有线 & C8 演练智能体)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (C8 Agent Trap / Search C7 / Vault/Consul/etcd / Docker OCI / Cloud IMDS & K8s / AI)"]
        W2["Worker B (离线 7 格式金丝雀回兑 / X-Agent-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker C (SOCKS5 / MQTT / gRPC / AMQP / SSH / Redis / PG / MySQL / LDAP / Memcached / SMTP / DNS)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线场景/策略/虚拟补丁编译、金丝雀生成、签名分发与 Doctor 自检层 (v7.1.0)"]
        BR["ouroboros-bridge v7.1.0 (compile / mitigate 4格式 / preflight / drift / sign-bundle / verify-bundle)"]
        FG["ouroboros-forge v7.1.0 (5格式编译 + diff + canary 7格式离线金丝雀 internal/canary)"]
        DOC["ouroboros doctor v7.1.0 (默认7项 + 可选第8项 signed_bundle_audit, 70族 + 防SSRF)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理与零重构网关遏制: ouroboros-edge v7.1.0 / Nginx / Envoy / K8s NetPol / ModSec"]
        EP["4阶段管线 + ApiKey 提取 + BundlePuller 防回滚热更新 + BurstTracker + 16节点池 + Tarpit"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 20族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Breaker 熔断 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v7.1.0 核心引擎 (Go 1.22 纯标准库 · 36/36 有测包 · 7 个 Layer-0 叶包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / C8 Agent Trap 7路由 / C7 Search / C6 云密钥面 / C5 容器 API / WebSocket / MCP SSE"]
        D["12路非HTTP有线诱捕面 (11路解耦含 -socks-listen 零出站代理 + SSH)"]
        FED["联邦网与签名包发布 Hub (-fed-listen / -bundle-file + SIGHUP 热重载 + Peer 健康追踪)"]
        S["确定性世界 (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 37通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 锁外 Options.OnEvent 钩子 / 认知摩擦 L0-L3 / 37通道全协议归因)"]
        SIEM["实时 SIEM/SOAR 导出器 (internal/siem 包 #35, CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0, 6协议)"]
        C["回环控制与 Console UI v7.1 :8081 (20端点含 /control/mitigations & incident-bundle + 70族 + 6 CSP模块)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe (LIFO defer)"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E -->|"锁外 OnEvent → Fail-Open 1024队列"| SIEM
        SIEM -.->|"SetSIEMStatsProvider (零 DAG 耦合)"| C
        FED -->|"ClusterSummary + Bundle 元数据"| C
        E --> C
    end

    subgraph Sinks["SIEM/SOAR / 虚拟补丁网关 / 取证验签 / Prometheus / TAXII 2.1 / 24/7 Sink 与演练 CI"]
        PROM["Prometheus + 41条告警规则 (90族/96序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (0600, JSONL|OCSF v7.1.0) & Signed Webhook v2"]
        FOR["ouroboros forensics (11格式含 SIEM & bundle) & ouroboros verify-evidence (0/1/2)"]
        TIP["企业 SIEM/SOAR/TIP & 生产网关/WAF/K8s (Splunk / Elastic / Nginx / Envoy / NetPol / ModSec)"]
        SIM["ouroboros-sim v7.1.0 (27项快测含 -socks/-mitigations + -gauntlet 11路有线演练场 + 42 Fuzz + 73 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"signed-bundle.json (ouroboros-bundle-v1)"| FED
    BR -->|"mitigate 零重构遏制配置 (nginx/envoy/k8s-netpol/modsec)"| TIP
    FED -->|"GET /federation/bundle (前置HMAC鉴权 + ETag 304)"| EP
    FG -->|"scene.Compile 强检 scenario.json + 7格式离线金丝雀 (Ch 33)"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略/签名包 + 实时70族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"12路非HTTP有线协议 (含 SOCKS5 零出站代理)"| D
    EP -->|"L3/L4 与突发静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"异步日志 + 退避 Webhook"| J
    J -->|"离线流式取证 / SIEM转换 / 签名取证包"| FOR
    SIEM -->|"udp/tcp/tls/http/https/file 实时推送"| TIP
    C -->|"mitigations + incident-bundle.tar.gz + timeline + TAXII 2.1 + STIX/Sigma/IOC"| TIP
    C -->|"console_live 签名 .tar.gz → 独立验签"| FOR
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"27项快测 + 5原型11路有线 & C8 回环对抗 + 离线取证计分卡"| EP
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v7.1.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v7.1.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告（含 Console UI v7.1 纯 SVG 攻击拓扑、杀伤链时间线与集群视图）

```bash
./ouroboros demo -out observation.html
```

### 3. 启动启用 SOCKS5 零出站代理诱饵、实时 SIEM/SOAR 转发与签名取证包的全协议诱捕节点

```bash
umask 077
openssl rand -hex 32 > ./console.key
openssl rand -hex 32 > ./fed.key
openssl rand -hex 32 > ./bundle.key
openssl rand -hex 32 > ./canary.key
openssl rand -hex 32 > ./siem.token
openssl rand -hex 32 > ./evidence.key
chmod 0600 ./console.key ./fed.key ./bundle.key ./canary.key ./siem.token ./evidence.key

# 生成全部 7 种离线金丝雀诱饵资产 + canary-manifest.json（绝不落盘密钥）
./ouroboros-forge canary -scenario config/presets/k8s-platform-ops.json \
  -format all -campaign k8s-jumpbox-q4 -canary-key-file ./canary.key \
  -out ./out/canaries -json > ./out/canary-manifest-preview.json

# 编译预渗透产物、生成零重构虚拟补丁（nginx/envoy/k8s-netpol/modsec）并签发/验签策略包
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json -nodes dmz-node-a,dmz-node-b -out ./out/defense
./ouroboros-bridge mitigate -in ./out/defense -format nginx -decoy-upstream 127.0.0.1:8080 -out ./out/mitigation-nginx.conf
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json

# 上线前执行全套 8 项安全与 OpSec 自检（默认期望 70 族指标）
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file ./console.key -fed-key-file ./fed.key \
  -bundle-file ./out/signed-bundle.json -bundle-key-file ./bundle.key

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
  -amqp-listen 127.0.0.1:5672 \
  -grpc-listen 127.0.0.1:50051 \
  -mqtt-listen 127.0.0.1:1883 \
  -socks-listen 127.0.0.1:1080 \
  -fed-listen 127.0.0.1:8444 \
  -fed-key-file ./fed.key \
  -node-id dmz-node-a \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key \
  -canary-key-file ./canary.key \
  -siem-format ecs \
  -siem-url file:///tmp/ouroboros-ecs.ndjson \
  -evidence-key-file ./evidence.key \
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

启动后可立即执行实时回环探测验证 **70 族** OpenMetrics 与 **`421 StrictAuthority`**，在线导出零重构虚拟补丁或签名事件取证归档包：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json

# 在线预检与拉取零重构虚拟补丁配置 (nginx|envoy|k8s-netpol|modsec，支持 ETag 304，仅 GET 200 递增 #70)
curl -I -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/mitigations?format=nginx"
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/mitigations?format=k8s-netpol" -o ./live-netpol.yaml

# HEAD 预检与 GET 下载在线签名事件取证归档包 (仅 GET 递增 #68) & 独立离线防炸弹强验签
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  http://127.0.0.1:8081/control/incident-bundle.tar.gz -o ./incident-live.tar.gz
./ouroboros verify-evidence -bundle ./incident-live.tar.gz -key-file ./evidence.key -require-signed -json
```

终端同时打印仅限本机访问的 **Console UI `OUROBOROS v7.1`** 链接（含顶部「虚拟补丁导出」抽屉按钮 `#openMitigations`、「下载取证包 (.tar.gz)」按钮、「SIEM / SOAR 实时转发状态」面板、「杀伤链时间线」Tab、「联邦集群与策略面」面板、纯 SVG 5 层 **26 协议**攻击拓扑图谱、**22 张协议态势卡**、`#openTaxii` TAXII 2.1 只读抽屉、STIX/Sigma/IOC 一键导出与 **70 族 / 76 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 零重构虚拟补丁离线编译、27 项快测、5 原型 11 路演练场、42 Fuzz 与 73 基准

```bash
# 1) 离线零重构虚拟补丁编译（支持 DefensePlan / Policy JSON / 渗透报告 + 可选 -verdicts iocs.json）
./ouroboros-bridge mitigate -in ./out/defense -format nginx      -out ./mitig-nginx.conf
./ouroboros-bridge mitigate -in ./out/defense -format envoy      -out ./mitig-envoy.yaml
./ouroboros-bridge mitigate -in ./out/defense -format k8s-netpol -namespace prod-edge -out ./mitig-netpol.yaml
./ouroboros-bridge mitigate -in ./out/defense -format modsec     -out ./mitig-modsec.conf

# 2) 离线日志转换 4 种 SIEM 格式 & 生成签名离线事件取证包（共 11 种 forensics 格式）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format ecs    -out ./events.ecs.ndjson
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format bundle -evidence-key-file ./evidence.key -out ./incident-offline.tar.gz
./ouroboros verify-evidence -bundle ./incident-offline.tar.gz -key-file ./evidence.key -require-signed

# 3) 自主攻击智能体 5 原型 11 路解耦有线诱饵（含 SOCKS5）+ C8 认知陷阱对抗演练场（Text / JSON / Markdown 计分卡）
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 4) v7.1.0 全栈 27 项专项快测并发回归（含 -socks=true / -mitigations=true）与 CI/CD 基线闸门
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 5) 36/36 包竞态回归、27 包 73 项微基准与新增 Fuzz #41/#42（全仓共 42 个原生 Go func Fuzz* 跨 26 包）
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...
go test -fuzz=FuzzSOCKS5WireAndTunnel -fuzztime=5s ./internal/socksdecoy
go test -fuzz=FuzzBridgeMitigateInjectionDefense -fuzztime=5s ./internal/bridge
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`（含 `SOCKS5_PROXY`）、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、C8 AI Agent 认知陷阱 7 路由、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、Docker/OCI C5、Vault/Consul/etcd v3 云密钥控制面 C6 12 端点、Search 搜索集群诱饵 C7 5 类端点、`/graphql` 内省、云 IMDS/K8s（含 `socks5_proxy`）、合成 AI 网关 `/v1/{models,chat/completions,files}` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie；覆盖全部 **37 通道** `1..37`，含 Channel 37 `socks5`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、C8/SOCKS5/MQTT/gRPC/AMQP/Search/Vault/Consul/etcd/Container API/GraphQL/Git/S3/云元数据/SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP/DNS/MCP 异常探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站，并实时经 `Options.OnEvent` 推送至异步 SIEM）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST（含 `X-Agent-Token`/`X-A2A-Token`/`X-API-Key`/`Authorization: Bearer`）或 **12 路非 HTTP 有线诱饵**（含 SOCKS5 RFC 1929 / 隧道载荷）/ Search / Vault / Consul / etcd / WebSocket / Container API / MCP / GraphQL / AI Gateway 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag` 及离线金丝雀 Channel 33 首兑自动入账）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、`container_escape_attempt`、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/C8/C7/C6/C5/WS/AI ↔ **12 路非 HTTP 有线协议**跨协议兑现），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain`、在 Console UI v7.1 攻击拓扑图谱与杀伤链血缘时间线（含 SOCKS5 `lateral_movement` idx 5 地板）高亮、支持经 `/control/mitigations` 一键导出遏制规则与经 `/control/incident-bundle.tar.gz` 打包签名取证归档。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，触发 `FrictionCognitiveTrap`（同步放大 `/llms-full.txt` 摩擦膨胀）并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v7.1.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker 演练 HTML（含 Console UI v7.1 离线纯 SVG 攻击拓扑、杀伤链血缘时间线与集群视图） | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| `ouroboros doctor` | 执行默认 7 项 + 可选第 8 项 `signed_bundle_audit` 部署安全、OpSec、密钥、TLS、策略、签名包与回环 Console（**70 族**）审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、`-bundle-file`、`-bundle-key-file`、`-live-console`、`-json` |
| `ouroboros serve` | 启动全协议 HTTP（含 C8/C7/C6/C5）/TLS JA4/**12 路非 HTTP 有线诱捕面（含 `-socks-listen` 零出站 SOCKS5 代理）**、多节点 HMAC 联邦与签名包托管、离线金丝雀验签、实时多格式 SIEM/SOAR 导出（`-siem-*`）、签名事件取证包签发（`-evidence-key-file`）、**Console UI `OUROBOROS v7.1` 回环台（20 端点含 `GET\|HEAD /control/mitigations` 与 `GET\|HEAD /control/incident-bundle.tar.gz` + 70 族 `/control/metrics`）**与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`、`-tls-listen`/`-tls-cert`/`-tls-key`、**12 路有线 `-*-listen`（含 `-socks-listen`）**、`-fed-*`/`-node-id`/`-bundle-*`、`-canary-key-file`、`-siem-format`/`-siem-url`/`-siem-token-file`/`-siem-index`、`-evidence-key-file`、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v7.1.0`）日志、执行 **14 项冻结 MITRE ATT&CK / 26 规范协议**映射，并导出 **11 种确定性格式**（原 6 种 + 4 种 SIEM 格式 `cef\|syslog\|splunk-hec\|ecs` + 离线事件取证归档包 `bundle`）（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv\|timeline\|timeline-json\|cef\|syslog\|splunk-hec\|ecs\|bundle`（默认 `markdown`）、`-campaign <id>`、`-siem-index <idx>`、`-evidence-key-file <file>`、`-out <file\|->`（默认 `-`） |
| `ouroboros verify-evidence` | 独立零信任防炸弹验证 `ouroboros-evidence-v1` `.tar.gz` 事件取证归档包（32 MiB/64 文件/16 MiB/64 MiB 上限、仅 `TypeReg`、严格 JSON、恒定时间 HMAC-SHA256 与逐文件 SHA-256；严格退出码 `0`/`1`/`2`） | `-bundle <file.tar.gz>`（必填）、`-key-file <file>`（`0600`, `32..128 B`）、`-require-signed`、`-json` |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）、语义 `diff` 与 **7 格式离线金丝雀资产生成 `canary`**（`v7.1.0`） | `compile`/`inspect`/`diff`/`canary`/`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v7.1.0`：远程签名策略防回滚热更新、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 `-tls-listen`、多诱饵池 `1..16`、L3/L4 自适应 Tarpit 与 **20 族** `/edge/metrics`） | `-listen`..`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（`-nodes` 联邦拓扑）、**零重构虚拟补丁编译 `mitigate`（v7.1.0 新增：4 格式 `nginx`/`envoy`/`k8s-netpol`/`modsec`，退出码 `0`/`1`/`2`）**、`diff -retire-out`、8 项 `preflight`、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 与遥测 `feedback`（`v7.1.0`） | `compile`/**`mitigate`**/`diff`/`preflight`/`drift`/`sign-bundle`/`verify-bundle`/`feedback`/`version` |
| `ouroboros-sim` | 运行 5 原型 **11 路解耦有线诱饵（含 SOCKS5）+ C8 认知陷阱**自主攻击演练场（`-gauntlet`），或默认全开 **27 项专项（新增 `-socks=true` / `-mitigations=true`）**并发回归与 CI/CD 基线回归闸门（`v7.1.0`） | `-gauntlet`..`-gauntlet-seed`；默认快测参数 `-scenario`..`-evidence`、**`-socks`、`-mitigations`**、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航（共 44 份 `.md`）

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v7.1.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、SOCKS5 零出站拨号 AST 静态证明、虚拟补丁零正则白名单防注入、SIEM 防注入与取证包反炸弹红线、Console UI v7.1 **6 大模块 CSP 审计**、OpenMetrics **90 族**低基数红线与全仓 **42 个原生 Go `func Fuzz*`** 验证。 |
| [docs/socks5-and-virtual-patching.md](docs/socks5-and-virtual-patching.md) | **v7.1.0 权威技术手册**：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, Channel 37, 零出站拨号 AST 证明）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET\|HEAD /control/mitigations` 6 级流水线 + Console UI `OUROBOROS v7.1` 第 6 处 CSP 模块）。 |
| [docs/siem-and-evidence-bundles.md](docs/siem-and-evidence-bundles.md) | v7.0.0 权威技术手册：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, Layer-0 stdlib）与纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET\|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）。 |
| [docs/mqtt-and-agent-trap.md](docs/mqtt-and-agent-trap.md) | v6.4.0 权威技术手册：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, Channel 35 `ChannelMQTT`）与纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）。 |
| [docs/grpc-and-timeline.md](docs/grpc-and-timeline.md) | v6.3.0 权威技术手册：纯 Go gRPC / HTTP/2 Cleartext (h2c) 线缆级诱饵（`internal/grpcdecoy`, Channel 34 `ChannelGRPC`）与离线/在线同构攻击杀伤链及 HoneyToken 血缘时间线（`ouroboros-timeline-v1`）。 |
| [docs/canary-and-taxii2.md](docs/canary-and-taxii2.md) | v6.2.0 权威技术手册：纯 Go 多格式离线金丝雀诱饵资产生成器（`internal/canary`, Channel 33）与纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）。 |
| [docs/amqp-and-search-decoys.md](docs/amqp-and-search-decoys.md) | v6.1.0 权威技术手册：纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, Channel 31）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` + 双端 `Authorization: ApiKey`）与 MITRE #14 `T1530`。 |
| [docs/signed-bundles-and-cluster-plane.md](docs/signed-bundles-and-cluster-plane.md) | v6.0.0 权威技术手册：纯 Go 零依赖签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1`）、联邦签名包托管与集群指挥面（`GET /federation/bundle`、`GET /control/cluster`）及边缘防回滚热更新。 |
| [docs/adversarial-gauntlet-and-graph.md](docs/adversarial-gauntlet-and-graph.md) | v5.3.0 权威技术手册：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，现演进至 11 路解耦有线诱饵 + C8）与 Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（现演进至 26 协议 / 37 通道 / 14 ATT&CK）。 |
| [docs/secrets-plane-and-drift.md](docs/secrets-plane-and-drift.md) | v5.2.0 权威技术手册：Vault/Consul/etcd v3 云密钥控制面合成诱饵（12 端点、通道 `28..30`、`T1555.006`）、`ouroboros-edge` Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移 CI 审计。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面、目录/缓存与邮件凭据诱捕手册：Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、RFC 4511 LDAPv3 与 Memcached ASCII。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | MySQL、容器 API 与 Doctor 自检权威手册：MySQL Protocol v10 诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面与 `ouroboros doctor` 部署安全与 OpSec 自检审计引擎（默认期望 **70 族**）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v7.1.0` 权威指南：远程签名策略拉取与 `StrictGreater` 防回滚热更新、Per-IP 突发自动分流、`Authorization: ApiKey` 提取、原生 `-tls-listen`、多诱饵池、L3/L4 Tarpit 与 **20 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v7.1.0` 权威指南：5 格式离线摄入、`ouroboros-forge diff` 语义对比与 `ouroboros-forge canary` 7 格式离线金丝雀资产生成。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v7.1.0` 权威指南：**`mitigate` 零重构虚拟补丁编译**、`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 漂移审计与 `ouroboros-sim` 全开 **27 项专项快测（含 `-socks` / `-mitigations`）+ `-gauntlet` 11 路有线演练场及回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、`GET /federation/bundle` 签名包托管、认知摩擦与 AI 网关/RAG、**14 项冻结 MITRE ATT&CK / 26 规范协议（含 `socks5`）** + **11 种 `forensics` 格式（含 4 种 SIEM 与 `bundle`）**及 `verify-evidence`。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2（含 `attack.t1090`）/ IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v7.1.0 可观测性与编排手册**：`/control/metrics`（**70 族 76 序列**）、`/edge/metrics`（**20 族 20 序列**）、**Console UI `OUROBOROS v7.1`（20 控制面端点、6 处 CSP 模块含虚拟补丁导出抽屉、22 协议卡、26 协议图谱）**、`deploy/` 生产编排（**41 条 Prometheus 告警**）、`ouroboros doctor`（70 族）与 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v7.1.0 量化基准报告**：实测硬件元数据、可复现命令、**27 包 73 项微基准**（含 `BenchmarkSOCKS5PivotSession` **`59.67 µs/op`** 与 `BenchmarkBridgeMitigateAll4` **`142.13 µs/op`**）、`ouroboros-sim v7.1.0` 全开 **27 项快测**实测（`4,745.79 req/s`、`ADCR = 4,234.51×`）与 **`-gauntlet` 真机实测（`90.21 ms`、`Grade = A+`、11/11 线缆诱饵）**。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**36/36 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包与第 36 包 `internal/socksdecoy`）**与严格无环 Import DAG、三级锁序与 LIFO 停机顺序、Console UI v7.1（20 控制面端点）、**90 族 OpenMetrics** 与 OCSF `2004` (`v7.1.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**37 通道** 4 形态 HoneyToken、认知摩擦自适应、全协议诱捕路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-socks-listen`、`ouroboros-bridge mitigate`、`-siem-*`、`-evidence-key-file` 与 `verify-evidence`）、4 套预设、`deploy/` 编排与 `v1.0..v7.0 -> v7.1.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v7.1.0` **27 项快测 + 5 原型 11 路 `-gauntlet` 演练场**、**27 包 73 项微基准**与全仓 **42 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v7.1.0 全量落地矩阵**（含纯 Go SOCKS5 零出站代理诱饵与零重构虚拟补丁编译器已交付于 v7.1.0 状态标定）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
