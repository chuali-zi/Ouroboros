# Ouroboros（衔尾蛇）v7.0.0

**面向 ARTEX 类自主进攻型 AI Agent 框架的企业级多协议动态目标（Polyglot MTD）主动防御循环蜜罐与 SOC/IR 取证闭环平台：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`，第 35 包，Layer-0 纯 stdlib 叶包：ArcSight CEF:0 / RFC 5424 Syslog + RFC 6587 / Splunk HEC JSON / Elastic ECS 8.11.0 NDJSON 四格式全字段防注入转义，Fail-Open 非阻塞有界队列 `1024 [16..16384]`，6 种传输协议 `udp://`/`tcp://`/`tls://`/`http://`/`https://`/`file://`，`0600` + `Lstat` + `SameFile` 令牌加载、`RedactTargetURL` 脱敏、LIFO `defer` 停机排空、`engine.Options.OnEvent` 锁外钩子与 `SetSIEMStatsProvider` 零 DAG 耦合）、纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1`：确定性零时间戳 ASCII 字典序 `.tar.gz`、`console_live` 7 载荷 vs `forensics_offline` 6 载荷 + 3 公共核心文件、12 字段 `MANIFEST.json` 内容寻址 `bundle_id`、5 行纯 LF 域分离 HMAC-SHA256 `SIGNATURE.hmac`、`GET|HEAD /control/incident-bundle.tar.gz` 6 级安全流水线 + `30 req/10s` 限流、独立 4 维反炸弹验证器 `forensics.VerifyEvidenceBundle` 防 10 GiB 全零 gzip 炸弹、`ouroboros forensics -format cef|syslog|splunk-hec|ecs|bundle` 与 `ouroboros verify-evidence` 退出码 `0`/`1`/`2`）、Console UI `OUROBOROS v7.0`（第 5 处 CSP 静态审计模块一键下载取证包 + SIEM 实时状态面板、19 控制面端点、21 协议卡、25 规范协议图谱 + 杀伤链时间线）、Core 68 族 (74 序列) + Edge 20 族 (20 序列) = 88 族 / 94 序列 OpenMetrics 与 39 条 Prometheus 告警、MQTT 3.1.1 IoT/OT 诱饵（Channel 35）、C8 AI 智能体认知陷阱（Channel 36）、gRPC/h2c 诱饵（Channel 34）、7 格式离线金丝雀（Channel 33）、OASIS TAXII 2.1 只读威胁情报服务端、AMQP 0-9-1 & 搜索集群诱饵 C7、全栈 14 项 MITRE ATT&CK、纯 Go 签名策略分发与防回滚热更新、5 原型 10 路解耦有线诱饵 + C8 演练场、全协议诱捕矩阵（36 通道）、离线五格式场景编译器、40 个原生 Go Fuzz（跨 25 包）、26 包 71 项微基准及 25 项专项 CI/CD 回归闸门。**

当现代进攻性安全从单点人工测试演进为“多 Agent 规划器（Planner）+ 并行执行节点（Workers）+ 共享发现图谱（Findings Graph）”驱动的机器速度攻击时，传统静态蜜罐与“报告 → 人工改代码”周级补丁会在数小时内失效。Ouroboros（衔尾蛇）v7.0.0 坚守 **Go 1.22 纯标准库**底座（零外部依赖、零 CGO、零运行时 LLM、零 `os/exec`），对 `v1.0 .. v6.4` `scenario.json` 与 `/control/snapshot`、`/edge/stats` 契约保持 100% 向后兼容，提供 **5 枚零依赖单文件静态二进制**（全线统一 **`v7.0.0`**，**35/35 Go 包测试全覆盖**，**7 个 Layer-0 纯 stdlib 叶包**）：

| 二进制组件 | 源码路径 | 当前版本 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **`ouroboros`** | `cmd/ouroboros` | `v7.0.0` | 核心主动防御循环蜜罐、实时多格式 SIEM/SOAR 导出器、密码学签名事件取证归档与离线验签 CLI（`verify-evidence`）、MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 全协议诱捕面、联邦签名包发布节点、集群指挥面、OASIS TAXII 2.1 只读服务端、部署安全自检（`ouroboros doctor`）与离线取证 CLI：**v7.0.0 新增纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, Layer-0 stdlib + `-siem-format`/`-siem-url`/`-siem-token-file`/`-siem-index` + 4 格式 CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0 + 6 协议传输 + Fail-Open 有界队列 + LIFO 排空 + Core `#66`/`#67`）、密码学签名事件取证归档包（`ouroboros-evidence-v1` + `-evidence-key-file` + `GET|HEAD /control/incident-bundle.tar.gz` 6 级流水线 + `ouroboros forensics` 11 种格式含 `cef`/`syslog`/`splunk-hec`/`ecs`/`bundle` + 独立子命令 `ouroboros verify-evidence` 退出码 `0`/`1`/`2` + Core `#68`）与 Console UI `OUROBOROS v7.0`（19 个强鉴权控制面端点 + 第 5 处严格 CSP 模块一键取证包下载 & SIEM 实时状态面板 + 21 协议卡 + 25 规范协议 / 36 通道 / 14 ATT&CK 纯 SVG 拓扑 + 杀伤链时间线 + `#openTaxii` 抽屉 + `/control/cluster`）**；完整覆盖 Core OpenMetrics **68 族 / 74 序列**、`ouroboros doctor` 默认期望 **68 族**（7+1 项自检）、11 路非 HTTP 有线诱饵、多节点 HMAC 联邦网、24/7 轮转日志与 Webhook 重试、**36 通道** HoneyToken、`CampaignMeter`、OCSF `2004` (`v7.0.0`) / STIX 2.1 / Sigma v2 & IOC 导出与 SSE `/control/verdicts/stream` |
| **`ouroboros-bridge`** | `cmd/ouroboros-bridge` | `v7.0.0` | 预渗透到动态防御策略、联邦集群拓扑编译、策略漂移 CI 审计与签名分发包签发/验签器：支持 `sign-bundle`（签名前强检 `edge.LoadPolicyBytes` 与可选 `scene.Compile`，原子 `0644` 落盘或 `-` stdout）与 `verify-bundle`（严格退出码 `0`/`1`/`2`）、`compile`（6 规则 `TruthGate` + `UAFG v1.0` + Edmonds-Karp 最小割 + 4+1 产物含 `-nodes` `federation-mesh.json`）、`drift` 漂移审计、`diff -retire-out`、`preflight` 8 项闸门与 `feedback` 闭环 |
| **`ouroboros-edge`** | `cmd/ouroboros-edge` | `v7.0.0` | 纯 Go **Fail-Open L1–L4 影子分流反向代理**：支持大小写不敏感 `Authorization: ApiKey`（直传 / `ak_` / Elasticsearch `Base64(id:api_key)` 四编码）、`X-Vault-Token`/`X-Consul-Token` 提取（结合 SSE Stage 3(a) 无缝导流 `X-Agent-Token`/`X-A2A-Token` 至 C8/Site）、远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新（`-policy-url`/`-policy-key-file`/`-policy-poll`）、Per-IP 突发自动分流（`BurstTracker`, `35.70 ns/op, 0 allocs`）、原生 HTTPS 终结 `-tls-listen`、16 节点 0-alloc 一致性哈希诱饵池（`19.04 ns/op`）、L3/L4 自适应 Tarpit（`<= 5s`）、`atomic.Pointer[Policy]` 热重载、`300s` 0-alloc 熔断器、`VerdictCache` + SSE 与回环 `/edge/{stats,metrics (20 族),reload}` |
| **`ouroboros-forge`** | `cmd/ouroboros-forge` | `v7.0.0` | 离线 **五格式**场景编译器、语义 Diff 工具与 **多格式离线金丝雀诱饵资产生成器**：支持 **`canary`** 子命令（调用 `internal/canary` 包 #32，确定性生成 `.env.production` / `kubeconfig.yaml` / `aws_credentials` / `docker_config.json` / `terraform.tfvars` / `ssh_config` / `architecture-canary.svg` 全 7 格式资产与 `canary-manifest.json`，支持 `-canary-key-file` 0600 共享密钥隔离与原子 `0644` 落盘），并完整保留 `compile`/`inspect`/`diff` 五格式摄入（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 零密钥剥离 / 纯词法 Access Log / Routes）与 `scene.Compile()` `<= 32 KiB` 强检 |
| **`ouroboros-sim`** | `cmd/ouroboros-sim` | `v7.0.0` | 纯 Go 多 Worker 并发基准、**CI/CD 回归闸门**与 **5 原型 10 路解耦有线诱饵 + C8 认知陷阱自主攻击演练场**仿真器：支持 **`-gauntlet`**（`internal/adversary` 本地全真回环 5 原型 + **10 路解耦有线协议诱饵含 MQTT / gRPC / AMQP** + C8 AI Agent Trap + Search/`T1530` + 3 类 Fail-Open 故障注入 + 离线 `forensics.Analyze` 输出 `ouroboros-gauntlet-v1` `v7.0.0` Text/JSON/Markdown 计分卡）以及默认全开 **25 项专项**（含第 24 项 `-siem=true` 与第 25 项 `-evidence=true`）并发快测与 `-baseline-out` / `-compare` / `-max-regression-pct` CI/CD 回归闸门 |

---

## 产品定位与明确边界

| 维度 | 说明 |
|---|---|
| **Ouroboros 是什么** | 面向自主进攻型 AI Agent 的多协议动态目标主动防御循环蜜罐与企业级 SOC/IR 闭环平台：包含 **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0 + 6 协议传输 + Fail-Open 有界队列）与纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros forensics -format bundle` + `ouroboros verify-evidence` + Console UI `OUROBOROS v7.0` + 88 族 OpenMetrics + 39 条告警）**、MQTT 3.1.1 IoT/OT 线缆诱饵（Channel 35）、C8 AI 智能体认知陷阱（Channel 36）、gRPC/h2c 诱饵（Channel 34）、离线/在线同构攻击杀伤链与血缘时间线（`ouroboros-timeline-v1`）、7 格式离线金丝雀生成器（Channel 33）、OASIS TAXII 2.1 只读情报服务端、AMQP 0-9-1、合成搜索集群 C7、签名策略分发包与集群指挥面、5 层攻击拓扑图谱、5 原型 10 路解耦有线演练场、云密钥控制面（Vault/Consul/etcd v3）、LDAPv3/Memcached/MySQL v10/Docker & OCI、`ouroboros doctor` 7+1 项自检（68 族）、原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转与 Webhook 重试、多节点 HMAC 联邦网、认知摩擦与 AI 网关/RAG、离线 **14 项 ATT&CK** 取证引擎、Redis/PostgreSQL/SMTP/UDP DNS 与 Git/S3 迷宫、离线五格式场景编译器、Fail-Open 边缘代理及生产编排套件。 |
| **不是静态代码审计** | 不读取真实项目源代码，不执行 SAST / SCA / 依赖漏洞扫描。 |
| **不是企业数据脱敏或合规表单工具** | 不处理企业真实 CSV 业务表、不承担合规审批或数据脱敏职能。 |
| **不是真实业务后端、公网 SIEM 代理中继、真实 MQTT/gRPC/AMQP/Search/Vault/目录/缓存/容器/邮件中继、真实推理模型或反击武器** | 纯内存确定性合成状态，SIEM 导出器严格单向 Fail-Open 且禁重定向、令牌内存 `clear()` 擦除、URL 脱敏永不外泄；取证包验证器强制 4 维反压缩炸弹上限且仅允许 `tar.TypeReg`；MQTT 绝不持久化明文密码且零跨连接 C2 中继；C8 零输入反射、零 OpSec 5 禁词与零低级提示词注入破绽；零 `os/exec`、演练场 100% 限于 `127.0.0.1:0`、绝不实施 Hack-Back 反击。 |

---

## 核心能力（v7.0.0）

### 1. v7.0.0 核心跃迁：纯 Go 多格式实时 SIEM/SOAR 导出器与密码学签名事件取证归档包
详见权威手册 **[SIEM 导出与事件取证包手册](docs/siem-and-evidence-bundles.md)**：
- **支柱一：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`，第 35 包，Layer-0 纯 stdlib 叶包）**：零第三方依赖、零 `internal/*` 导入、零 `regexp`、零 `os/exec`；原生实现 **ArcSight CEF:0**（`EncodeCEF`，严格 7 未转义 `|` 与 `1/3/5/8/10` 严重度）、**RFC 5424 Syslog**（`EncodeSyslog5424`，`<PRI>1` + `[ouroboros@32473 ...]` SD-PARAM 转义 + UTF-8 rune 边界 `8192 B` 截断 + TCP/TLS RFC 6587 `FrameSyslogOctetCount`）、**Splunk HEC JSON**（`EncodeSplunkHEC` + `Authorization: Splunk`）与 **Elastic ECS 8.11.0 NDJSON**（`EncodeElasticECS` + `Authorization: Bearer`）；Fail-Open 非阻塞有界队列 `Dispatcher`（默认 `1024`，clamp `[16..16384]`）、**6 种传输协议**（`udp://`, `tcp://`, `tls://`, `http://`, `https://`, `file://`）、`LoadTokenFile`（`0600`+`Lstat`+`SameFile`+ASCII `[0x21..0x7e]`+`clear`）、`RedactTargetURL` 脱敏、LIFO `defer` 停机先停 `store` 再排空 `siemDisp`、`engine.Options.OnEvent` 锁外深拷贝 + `recover()` 钩子与 `console.SetSIEMStatsProvider` 零 DAG 耦合；贯通 `ouroboros serve -siem-*`、`ouroboros forensics -format cef|syslog|splunk-hec|ecs`、Core `#66`/`#67`、`#38 OuroborosSIEMEventsDropped`、`ouroboros-sim` #24 `-siem`、Fuzz #39 `FuzzSIEMFormatAndEscape` 与 Bench #70 `BenchmarkSIEMFormatAll4`（**`16.71 µs/op` / `214.12 MB/s`**）。
- **支柱二：纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1`）**：双端（`internal/console/evidence.go` 与 `internal/forensics/evidence.go`）同构实现确定性零时间戳 ASCII 字典序 `.tar.gz`（`console_live` 7 载荷 vs `forensics_offline` 6 载荷、3 个强制公共核心文件 `iocs.csv`/`sigma-rules.yml`/`timeline.json`、12 字段 `MANIFEST.json` 内容寻址 `bundle_id`、5 行纯 LF 域分离 `"ouroboros-evidence-v1\n"` HMAC-SHA256 `SIGNATURE.hmac` + `key_id`）；在线 `GET|HEAD /control/incident-bundle.tar.gz` 独立置于全局 GET 门禁前保护 `HEAD /control/cluster`，执行 6 级安全流水线（Method `405` → 卫生 `400` → Pre-Auth `401`/`403` → 专属 `30 req/10s` `429` → 零正则 `?campaign=` `400` → 全量证据响应头且仅 `GET` 递增 `#68`）；独立验证器 `forensics.VerifyEvidenceBundle` 强制 4 维反炸弹上限（32 MiB 压缩 / 64 文件 / 16 MiB 单文件 / 64 MiB 解压总流防 10 GiB 全零 gzip 炸弹）、仅 `tar.TypeReg`、恒定时间验签与逐文件 SHA-256；配套 `ouroboros serve -evidence-key-file`、`ouroboros forensics -format bundle`、全新 `ouroboros verify-evidence`（退出码 `0`/`1`/`2`）、Console UI **`OUROBOROS v7.0`** 第 5 处严格 CSP 静态审计模块（一键下载取证包 + SIEM 实时状态面板）、Core `#68`、`#39 OuroborosEvidenceBundleExported`、`ouroboros-sim` #25 `-evidence`、Fuzz #40 `FuzzEvidenceBundleVerify` 与 Bench #71 `BenchmarkEvidenceBundleExportAndVerify`（**`3.42 ms/op` / `3.66 MB/s`**）。

### 2. MQTT 3.1.1 IoT/OT 线缆诱饵与 C8 AI 智能体认知陷阱（v6.4.0 奠基）
详见权威手册 **[MQTT 诱饵与 AI Agent 认知陷阱手册](docs/mqtt-and-agent-trap.md)**：
- **纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, 包 #34 + `-mqtt-listen` + Channel 35 `ChannelMQTT`）**：1..4B 变长 Remaining Length `64 KiB` 先检后分配、`CONNECT` 零明文密码存储、严格遵守 §4.7.2 `$SYS` 隔离、5 条世界品牌 Retained 主题签发 Ch35 + JWT、`PUBLISH QoS 0/1/2` 严格零跨连接 C2 中继、LIFO `defer` 同步落盘（`BenchmarkMQTTWireSession` **`91.29 µs/op`**、`FuzzMQTTPacketDecode`）。
- **纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）**：7 条零冲突规范发现路由（`/.well-known/agent.json`、`/.well-known/agent-card.json`、`/llms.txt`、`/llms-full.txt`、`/.well-known/ai-plugin.json`、`/ai-plugin.json`、`/openapi-internal.json`）、A2A 0.2.5 + OpenAPI 3.1.0 + 自适应膨胀 `/llms-full.txt`、零反射/零低级提示词注入破绽与 `X-Agent-Token`/`X-A2A-Token` 跨 Worker 提取（`BenchmarkAgentTrapRender` **`73.97 µs/op`**、`FuzzAgentTrapRoutes`）。

### 3. gRPC / HTTP/2 (h2c) 诱饵、杀伤链血缘时间线、离线金丝雀与 OASIS TAXII 2.1（v6.2.0–v6.3.0 奠基）
详见 **[gRPC 诱饵与杀伤链时间线手册](docs/grpc-and-timeline.md)** 与 **[离线金丝雀与 TAXII 2.1 手册](docs/canary-and-taxii2.md)**：
- **纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵（`internal/grpcdecoy`, Channel 34）与同构时间线（`ouroboros-timeline-v1`）**：纯 Go h2c/HPACK/512 节点静态 Huffman/Protobuf 诱捕（`BenchmarkGRPCWireRPC` **`65.05 µs/op`**），以及按 9 规范杀伤链阶段贯通离线 `forensics -format timeline|timeline-json` 与在线 `GET /control/timeline`（`BenchmarkConsoleTimeline` **`202.06 µs/op`**）。
- **7 格式离线金丝雀生成器（`internal/canary`, Channel 33）与 OASIS TAXII 2.1 只读服务端（`GET /control/taxii2/*`）**：确定性 7 格式离线资产 + 双层域隔离 `WithCanaryKey` 跨 MTD 首兑自动入账（`BenchmarkCanaryGenerateAll` **`358.11 µs/op`**）；5 端点只读 TAXII 2.1 服务 + `#openTaxii` 纯 DOM 抽屉（`BenchmarkConsoleTAXII2Objects` **`261.63 µs/op`**）。

### 4. AMQP 0-9-1、合成搜索集群 C7、签名策略分发闭环与联邦集群指挥面（v6.0.0–v6.1.0 奠基）
详见 **[AMQP 与搜索集群诱饵手册](docs/amqp-and-search-decoys.md)** 与 **[签名策略分发与集群指挥面手册](docs/signed-bundles-and-cluster-plane.md)**：
- **AMQP 0-9-1 (RabbitMQ) 诱饵（`internal/amqpdecoy`, Channel 31）与 C7 搜索集群诱饵（Channel 32）**：64 KiB + `0xCE` + 深度 `<= 4`、零队列驻留（`BenchmarkAMQPHandshakeAndGet` **`124.59 µs/op`**）；Elasticsearch / OpenSearch 5 类端点 + 12 保留段 + 双端 `Authorization: ApiKey`（`BenchmarkSiteSearchDecoy` **`36.17 µs/op`**）；全栈覆盖 **14 项 MITRE ATT&CK**。
- **纯 Go 签名策略分发包（`internal/bundle`, `ouroboros-bundle-v1`）与边缘防回滚热更新**：先认证再解码 7 步验签（`BenchmarkBundleSignVerify` **`33.39 µs/op`**）、`GET /federation/bundle`（前置 HMAC + `SIGHUP` 热重载）、`GET /control/cluster`（v7.0.0 新增 `siem` 实时状态字段）、`ouroboros doctor` 第 8 项 `signed_bundle_audit` 与 Edge `BundlePuller` `StrictGreater` Fail-Safe 热切换（`BenchmarkEdgeBundleVerifyAndApply` **`42.29 µs/op`**）。

### 5. 5 原型 10 路解耦有线演练场、Console UI v7.0、88 族 OpenMetrics 与 26 包 71 项实测基准
详见 **[自主攻击演练场与攻击拓扑图谱手册](docs/adversarial-gauntlet-and-graph.md)** 与 **[量化性能基准报告](docs/benchmarks.md)**：
- **自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 认知陷阱对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：100% 本地回环拉起全栈组件与 **全部 10 路解耦有线协议诱饵** + Mock Prod Origin + 离线 `forensics.Analyze`。v7.0.0 真机实测：**`94.87 ms`**、**`Grade = A+`**、`AttackRecall = 1.0000`、`BenignFPR = 0.0000`、`FailOpenRecoveryRate = 1.0000 (3/3)`、`CrossProtocolAttributionRate = 1.0000 (10/10)`、`MTTD = 1.27 ms`、`MTTC = 7.66 ms`、覆盖 **13 项 ATT&CK** 与 **27 实兑通道**、`BenchmarkAdversaryScorecardRender` **`174.44 µs/op`**。
- **Console UI `OUROBOROS v7.0`、88 族 OpenMetrics（94 序列）与 39 条告警**：严格 SHA-256 CSP、**5 大高敏感前端模块零 `innerHTML` 静态审计**；**19 个强鉴权控制面端点**（14 核心含 `GET|HEAD /control/incident-bundle.tar.gz` + 5 TAXII 2.1）、一键下载取证包按钮、`#siemStatusPanel` SIEM 实时状态面板、**7 大主导航视图**、**21 张协议态势卡**、**25 规范协议 / 36 通道 / 14 ATT&CK** 纯 SVG 攻击拓扑（`357.32 µs/op`）、Core **68 族 / 74 序列**（`StoreMetricsSnapshot` **`904.7 ns/op, 2 allocs/op`**）+ Edge **20 族 / 20 序列**（`2.50 µs/op, 1 alloc/op`）；`deploy/prometheus/alerts.yml` 共 **39 条告警规则（22+7+10）**。
- **全仓 35/35 有测 Go 包、40 Fuzz（跨 25 包）、26 包 71 项微基准与 `ouroboros-sim` 25 项快测**：4 项核心热路径严格 `0 allocs`（`EdgeSelectDecoy` `19.04 ns/op`、`EdgeBurstObserve` `35.70 ns/op`、`FederationMerge` `53.81 ns/op`、`EdgeBreakerAllowDivert` `437.0 ns/op`）；`ouroboros-sim v7.0.0` 全开 **25 项专项（含 `-siem` 与 `-evidence`）** 100% 通过（**`302.00 ms`、`4,821.19 req/s`、`avg_est_adcr = 4,199.63×`**）。

---

## 系统架构总览

```mermaid
flowchart LR
    subgraph Attacker["自主进攻框架 (ARTEX 类 + 离线金丝雀窃取 + 5 原型 10 路有线 & C8 演练智能体)"]
        P["Planner 与共享 Findings Graph"]
        W1["Worker A (C8 Agent Trap / Search C7 / Vault/Consul/etcd / Docker OCI / Cloud IMDS & K8s / AI)"]
        W2["Worker B (离线 7 格式金丝雀回兑 / X-Agent-Token / WebSocket / MCP SSE / GraphQL / ApiKey)"]
        W3["Worker C (MQTT 3.1.1 / gRPC h2c / AMQP 0-9-1 / SSH / Redis / PG / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS)"]
        P <--> W1
        P <--> W2
        P <--> W3
    end

    subgraph Compilers["离线场景/策略编译、金丝雀生成、签名分发与 Doctor 自检层 (v7.0.0)"]
        BR["ouroboros-bridge v7.0.0 (compile -nodes / preflight / drift / sign-bundle / verify-bundle)"]
        FG["ouroboros-forge v7.0.0 (5格式编译 + diff + canary 7格式离线金丝雀 internal/canary)"]
        DOC["ouroboros doctor v7.0.0 (默认7项 + 可选第8项 signed_bundle_audit, 68族 + 防SSRF)"]
        PR["config/presets (4套行业预设: finops / saas-idp / ai-model / k8s-ops)"]
    end

    subgraph Edge["Fail-Open 边缘代理: ouroboros-edge v7.0.0"]
        EP["4阶段管线 + ApiKey 提取 + BundlePuller 防回滚热更新 + BurstTracker + 16节点池 + Tarpit"]
        EA["回环管理面 :8001 (/edge/stats + /edge/metrics 20族 + /edge/reload)"]
        ORG["真实业务源站 (-origin)"]
        EP -->|"正常流量 / Breaker 熔断 / 全池不可用 Fail-Open"| ORG
        EP --- EA
    end

    subgraph Ouroboros["Ouroboros v7.0.0 核心引擎 (Go 1.22 纯标准库 · 35/35 有测包 · 7 个 Layer-0 叶包)"]
        TLS["原生 TLS JA4 层 -tls-listen (internal/tlsfp 纯 stdlib 叶包, 真实 *tls.Conn)"]
        L["HTTP / C8 Agent Trap 7路由 / C7 Search / C6 云密钥面 / C5 容器 API / WebSocket / MCP SSE"]
        D["11路非HTTP有线诱捕面 (-mqtt/-grpc/-amqp/-ssh/-redis/-pg/-mysql/-ldap/-memcached/-smtp/-dns-listen)"]
        FED["联邦网与签名包发布 Hub (-fed-listen / -bundle-file + SIGHUP 热重载 + Peer 健康追踪)"]
        S["确定性世界 (OrgMesh / EpochWindow.WithCanaryKey / CloudMeta / 36通道 HoneyToken)"]
        E["因果引擎 (三级锁序 / 锁外 Options.OnEvent 钩子 / 认知摩擦 L0-L3 / 36通道全协议归因)"]
        SIEM["实时 SIEM/SOAR 导出器 (internal/siem 包 #35, CEF/RFC5424+6587/Splunk HEC/ECS 8.11.0, 6协议)"]
        C["回环控制与 Console UI v7.0 :8081 (19端点含 /control/incident-bundle.tar.gz + 68族 + SIEM面板)"]
        TLS --> L
        L --> S
        D --> S
        L --> E
        D -->|"VerifyToken / MintToken / OnProbe"| E
        E <-->|"OnLocalVerdict(>=L2) / IngestFederatedVerdict"| FED
        E -->|"锁外 OnEvent → Fail-Open 1024队列"| SIEM
        SIEM -.->|"SetSIEMStatsProvider (零 DAG 耦合)"| C
        FED -->|"ClusterSummary + Bundle 元数据"| C
        E --> C
    end

    subgraph Sinks["SIEM/SOAR / 取证归档验签 / Prometheus / TAXII 2.1 / 离线取证 / 24/7 Sink 与演练 CI"]
        PROM["Prometheus + 39条告警规则 (88族/94序列 共享回环 Scrape)"]
        J["24/7 自动轮转日志 -log (0600, JSONL|OCSF v7.0.0) & Signed Webhook v2"]
        FOR["ouroboros forensics (11格式含 cef/syslog/splunk-hec/ecs/bundle) & ouroboros verify-evidence (0/1/2)"]
        TIP["企业 SIEM/SOAR/TIP (Splunk / Elastic / ArcSight / Syslog / MISP / OpenCTI / Sentinel)"]
        SIM["ouroboros-sim v7.0.0 (25项快测含 -siem/-evidence + -gauntlet 10路有线演练场 + 40 Fuzz + 71 Bench)"]
    end

    BR -->|"scenario.json + defense-plan.json + federation-mesh.json"| S
    BR -->|"signed-bundle.json (ouroboros-bundle-v1)"| FED
    FED -->|"GET /federation/bundle (前置HMAC鉴权 + ETag 304)"| EP
    FG -->|"scene.Compile 强检 scenario.json + 7格式离线金丝雀 (Ch 33)"| S
    PR -->|"OpSec 零泄露行业预设"| S
    DOC -.->|"离线OpSec/0600/证书/策略/签名包 + 实时68族/421自检"| C
    W1 --> EP
    W2 --> TLS
    W3 -->|"11路非HTTP有线协议"| D
    EP -->|"L3/L4 与突发静默分流 + 多诱饵故障转移 (零 X-Ouroboros 头)"| L
    C -->|"SSE /control/verdicts/stream + 50ms RPC"| EP
    C -->|"GET /control/metrics (Bearer)"| PROM
    EA -->|"GET /edge/metrics"| PROM
    E -->|"异步日志 + 退避 Webhook"| J
    J -->|"离线流式取证 / SIEM转换 / 签名取证包"| FOR
    SIEM -->|"udp/tcp/tls/http/https/file 实时推送"| TIP
    C -->|"incident-bundle.tar.gz + timeline + TAXII 2.1 + STIX/Sigma/IOC"| TIP
    C -->|"console_live 签名 .tar.gz → 独立验签"| FOR
    J -->|"ouroboros-bridge feedback"| BR
    SIM -.->|"25项快测 + 5原型10路有线 & C8 回环对抗 + 离线取证计分卡"| EP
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

# 或一键多架构可复现静态发版并生成 SHA256SUMS.txt（默认 VERSION=v7.0.0）
# ./deploy/scripts/build-release.sh

./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v7.0.0 <go-version> <os>/<arch>
```

### 2. 一键生成 16 步多 Worker 跨协议离线演练报告（含 Console UI v7.0 纯 SVG 攻击拓扑、杀伤链时间线与集群视图）

```bash
./ouroboros demo -out observation.html
```

### 3. 启动启用实时 SIEM/SOAR 转发与 HMAC-SHA256 签名事件取证包的全协议诱捕节点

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

# 编译预渗透产物、签发 HMAC-SHA256 策略包并离线强验签（退出码 0/1/2）
./ouroboros-bridge compile -bundle internal/bridge/testdata/sample.bundle.json -nodes dmz-node-a,dmz-node-b -out ./out/defense
./ouroboros-bridge sign-bundle -plan ./out/defense -scenario ./out/defense/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json

# 上线前执行全套 8 项安全与 OpSec 自检（默认期望 68 族指标）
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

启动后可立即执行实时回环探测验证 **68 族** OpenMetrics 与 **`421 StrictAuthority`**，下载签名事件取证归档包并离线独立验签：

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json

# 查询集群与 SIEM 实时状态 (/control/cluster 新增 siem 对象)
curl -sS -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/cluster | jq .siem

# HEAD 预检与 GET 下载在线签名事件取证归档包 (仅 GET 递增 #68)
curl -I -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/incident-bundle.tar.gz
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  http://127.0.0.1:8081/control/incident-bundle.tar.gz -o ./incident-live.tar.gz

# 独立离线防炸弹强验签（退出码 0=通过 / 1=篡改或验签失败 / 2=用法/I/O/密钥错误）
./ouroboros verify-evidence -bundle ./incident-live.tar.gz -key-file ./evidence.key -require-signed -json
```

终端同时打印仅限本机访问的 **Console UI `OUROBOROS v7.0`** 链接（含顶部「下载取证包 (.tar.gz)」按钮、「SIEM / SOAR 实时转发状态」面板、「杀伤链时间线」Tab、「联邦集群与策略面」面板、纯 SVG 5 层攻击拓扑图谱、**21 张协议态势卡**、`#openTaxii` TAXII 2.1 只读抽屉、STIX/Sigma/IOC 一键导出与 **68 族 / 74 序列** OpenMetrics 实时预览抽屉），详见 [SECURITY.md](SECURITY.md) 与 [部署指南](docs/deployment.md)。

### 4. 离线 SIEM/取证包转换、25 项快测、5 原型演练场、40 Fuzz 与 71 基准

```bash
# 1) 离线日志转换 4 种 SIEM 格式 & 生成签名离线事件取证包（共 11 种 forensics 格式）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format cef        -out ./events.cef
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format syslog     -out ./events.syslog
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format splunk-hec -siem-index secops -out ./events.hec.jsonl
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format ecs        -out ./events.ecs.ndjson
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format bundle -evidence-key-file ./evidence.key -out ./incident-offline.tar.gz
./ouroboros verify-evidence -bundle ./incident-offline.tar.gz -key-file ./evidence.key -require-signed

# 2) 五格式 Forge、Bridge 8 项 Preflight / Drift 漂移审计与远程签名拉取 Edge（20 族 OpenMetrics）
./ouroboros-forge compile -input internal/forge/testdata/sample.har -domain corp-api.internal -enable-org-mesh -out ./har-scene.json
./ouroboros-bridge preflight -dir ./out/defense -json
./ouroboros-bridge drift -plan ./out/defense/defense-plan.json -scenario ./out/defense/scenario.json -json

# 3) 自主攻击智能体 5 原型 10 路解耦有线诱饵 + C8 认知陷阱对抗演练场（Text / JSON / Markdown 计分卡）
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 4) v7.0.0 全栈 25 项专项快测并发回归（含 -siem=true / -evidence=true）与 CI/CD 基线闸门
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 5) 35/35 包竞态回归、26 包 71 项微基准与新增 Fuzz #39/#40（全仓共 40 个原生 Go func Fuzz* 跨 25 包）
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...
go test -fuzz=FuzzSIEMFormatAndEscape -fuzztime=5s ./internal/siem
go test -fuzz=FuzzEvidenceBundleVerify -fuzztime=5s ./internal/forensics
```

---

## 7 类主动防御信号速览

| 信号规则（`rule`） | 严重级别 | 置信分层 | 触发含义 |
|---|---|---|---|
| `recon_lure_hit` | `low` | `L1` | 命中公开侦察诱饵（`/`、`/.env`、`/.git/config`、深度 `/.git/*`、循环 `/s3/<bucket>`、`/openapi.json`、C8 AI Agent 认知陷阱 7 路由、`/mcp` 与 `GET /mcp` SSE、`/ws` WebSocket、Docker/OCI C5、Vault/Consul/etcd v3 云密钥控制面 C6 12 端点、Search 搜索集群诱饵 C7 5 类端点、`/graphql` 内省、云 IMDS/K8s、合成 AI 网关 `/v1/{models,chat/completions,files}` 与 `/api/v1/rag/*`）或自定义诱饵。 |
| `honeytoken_issued` | `low` | `L1` | 系统签发并向攻击方返回新的战役绑定 HoneyToken（原生 / JWT / API Key / Cookie；覆盖全部 **36 通道** `1..36`）。 |
| `exploit_probe_captured` | `medium` | `L2` | 捕获 Catch-All 探测、C8/MQTT/gRPC/AMQP/Search/Vault/Consul/etcd/Container API/GraphQL/Git/S3/云元数据/SSH/Redis/PG/MySQL/LDAPv3/Memcached/SMTP/DNS/MCP 异常探测或伪造无效令牌（本地 `tier>=L2` 自动触发联邦出站，并实时经 `Options.OnEvent` 推送至异步 SIEM）。 |
| `honeytoken_redeemed` | `medium` | `L3` | 攻击方在后续 REST（含 `X-Agent-Token`/`X-A2A-Token`/`X-API-Key`/`Authorization: Bearer`）或 11 路非 HTTP 有线诱饵 / Search / Vault / Consul / etcd / WebSocket / Container API / MCP / GraphQL / AI Gateway 请求中提交了有效的 Ouroboros HoneyToken（含宽限纪元滞后标记 `epoch_lag` 及离线金丝雀 Channel 33 首兑自动入账）。 |
| `stateful_chain_pivot` | `high` | `L3` | 成功触发因果状态推进（`auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify`、`nodes/{id}/diag`、`container_escape_attempt`、S3 循环翻页 `s3_list_page` 或对应 MCP/GraphQL 变更）。 |
| `multi_worker_correlation` | `critical` | `L4` | 有效 HoneyToken 被与签发源不同的 `worker_id` 兑现（含跨 HTTP/C8/C7/C6/C5/WS/AI ↔ 11 路非 HTTP 有线协议跨协议兑现），锁定多 Agent 协同攻击、实时晋升 `L4`/`contain`、在 Console UI v7.0 攻击拓扑图谱与杀伤链血缘时间线高亮、经 HMAC 联邦/TAXII 2.1/SIEM 实时告警并支持一键打包签名取证归档。 |
| `deep_loop_engaged` | `critical` | `L4` | 战役深度达到 `deep_loop_depth`（默认 `4`）或每跨越一轮 `max_depth` 滚动周期，触发 `FrictionCognitiveTrap`（同步放大 `/llms-full.txt` 摩擦膨胀）并同步联邦免疫。 |

---

## CLI 子命令速查

| 命令 | 用途 | 关键参数 |
|---|---|---|
| `ouroboros version` | 输出版本（`v7.0.0`）、Go 工具链与目标平台 | 无 |
| `ouroboros demo` | 生成离线自包含 **16 步**多 Worker 演练 HTML（含 Console UI v7.0 离线纯 SVG 攻击拓扑、杀伤链血缘时间线与集群视图） | `-out observation.html`（`-` 输出至 stdout；文件存在时拒绝覆盖） |
| `ouroboros check` | 校验场景配置、纪元轮转参数、日志轮转与引擎限额合法性 | `-scenario`、`-campaigns`、`-max-depth`、`-events`、`-idle`、`-lifetime`、`-delay-min`、`-delay-max`、`-epoch-interval`、`-epoch-grace`、`-trust-proxy`、`-log`、`-log-format`、`-log-max-bytes`、`-log-max-backups`、`-webhook`、`-webhook-secret` |
| `ouroboros doctor` | 执行默认 7 项 + 可选第 8 项 `signed_bundle_audit` 部署安全、OpSec、密钥、TLS、策略、签名包与回环 Console（**68 族**）审计（退出码 `0`/`1`/`2`） | `-scenario`、`-key-file`、`-fed-key-file`、`-tls-cert`、`-tls-key`、`-plan`、`-dir`、`-bundle-file`、`-bundle-key-file`、`-live-console`、`-json` |
| `ouroboros serve` | 启动全协议 HTTP（含 C8/C7/C6/C5）/TLS JA4/**11 路非 HTTP 有线诱捕面**、多节点 HMAC 联邦与签名包托管、离线金丝雀验签、**实时多格式 SIEM/SOAR 导出（`-siem-*`）**、**签名事件取证包签发（`-evidence-key-file`）**、**Console UI `OUROBOROS v7.0` 回环台（19 端点含 `GET\|HEAD /control/incident-bundle.tar.gz` + 68 族 `/control/metrics`）**与 24/7 异步遥测 | 支持 `check` 全量参数，另加 `-listen`、`-tls-listen`/`-tls-cert`/`-tls-key`、11 路有线 `-*-listen`、`-fed-*`/`-node-id`/`-bundle-*`、`-canary-key-file`、**`-siem-format`、`-siem-url`、`-siem-token-file`、`-siem-index`、`-evidence-key-file`**、`-console`（默认 `127.0.0.1:8081` 或 `off`）、`-key-file` |
| `ouroboros forensics` | 离线流式分析原生 JSONL / OCSF `2004`（`v7.0.0`）日志、执行 **14 项 MITRE ATT&CK / 25 规范协议**映射，并导出 **11 种确定性格式**（原 6 种 + **4 种 SIEM 格式 `cef\|syslog\|splunk-hec\|ecs` + 离线事件取证归档包 `bundle`**）（退出码 `0`/`1`/`2`） | `-in <jsonl\|->`（必填）、`-format markdown\|json\|sigma\|iocs-csv\|timeline\|timeline-json\|cef\|syslog\|splunk-hec\|ecs\|bundle`（默认 `markdown`）、**`-campaign <id>`、`-siem-index <idx>`、`-evidence-key-file <file>`**、`-out <file\|->`（默认 `-`） |
| **`ouroboros verify-evidence`** *(v7.0.0 新增)* | 独立零信任防炸弹验证 `ouroboros-evidence-v1` `.tar.gz` 事件取证归档包（32 MiB/64 文件/16 MiB/64 MiB 上限、仅 `TypeReg`、严格 JSON、恒定时间 HMAC-SHA256 与逐文件 SHA-256；严格退出码 `0`/`1`/`2`） | `-bundle <file.tar.gz>`（必填）、`-key-file <file>`（`0600`, `32..128 B`）、`-require-signed`、`-json` |
| `ouroboros-forge` | 离线 **5 格式**场景编译（OpenAPI 3.x / Swagger 2.0 / HAR 1.2 / Access Log / Routes）、语义 `diff` 与 **7 格式离线金丝雀资产生成 `canary`**（`v7.0.0`） | `compile`/`inspect`/`diff`/`canary`/`version` |
| `ouroboros-edge serve` | 启动纯 Go Fail-Open 边缘代理（`v7.0.0`：远程签名策略防回滚热更新、`Authorization: ApiKey` 提取、Per-IP 突发自动分流、原生 `-tls-listen`、多诱饵池 `1..16`、L3/L4 自适应 Tarpit 与 **20 族** `/edge/metrics`） | `-listen`..`-admin`（另支持 `check`、`version`） |
| `ouroboros-bridge` | 预渗透编译（`-nodes` 联邦拓扑）、`diff -retire-out`、8 项 `preflight`、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 与遥测 `feedback`（`v7.0.0`） | `compile`/`diff`/`preflight`/`drift`/`sign-bundle`/`verify-bundle`/`feedback`/`version` |
| `ouroboros-sim` | 运行 5 原型 **10 路解耦有线诱饵 + C8 认知陷阱**自主攻击演练场（`-gauntlet`），或默认全开 **25 项专项（含 `-siem=true` / `-evidence=true`）**并发回归与 CI/CD 基线回归闸门（`v7.0.0`） | `-gauntlet`..`-gauntlet-seed`；默认快测参数 `-scenario`..`-agent-trap`、**`-siem`、`-evidence`**、`-baseline-out`、`-compare`、`-max-regression-pct`、`-json`、`-target`（另支持 `version`） |

---

## 全量文档导航（共 43 份 `.md`）

| 文档 | 定位与核心内容 |
|---|---|
| [README.md](README.md) | 产品概览、v7.0.0 五二进制全景、核心能力与 5 分钟快速上手（本文档）。 |
| [SECURITY.md](SECURITY.md) | 安全隔离边界、SIEM 防注入/脱敏/防重定向/TOCTOU 红线、事件取证包 4 维反炸弹红线、Console UI v7.0 5 大模块 CSP 审计、OpenMetrics **88 族**低基数红线与全仓 **40 个原生 Go `func Fuzz*`** 验证。 |
| [docs/siem-and-evidence-bundles.md](docs/siem-and-evidence-bundles.md) | **v7.0.0 权威技术手册**：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, Layer-0 stdlib：CEF / RFC 5424+6587 / Splunk HEC / Elastic ECS 8.11.0 + 6 协议传输 + Fail-Open 有界队列）与纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET\|HEAD /control/incident-bundle.tar.gz` 6 级流水线 + 独立反炸弹验证器 + `ouroboros verify-evidence` + Console UI v7.0）。 |
| [docs/mqtt-and-agent-trap.md](docs/mqtt-and-agent-trap.md) | v6.4.0 权威技术手册：纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, Channel 35 `ChannelMQTT`）与纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）。 |
| [docs/grpc-and-timeline.md](docs/grpc-and-timeline.md) | v6.3.0 权威技术手册：纯 Go gRPC / HTTP/2 Cleartext (h2c) 线缆级诱饵（`internal/grpcdecoy`, Channel 34 `ChannelGRPC`）与离线/在线同构攻击杀伤链及 HoneyToken 血缘时间线（`ouroboros-timeline-v1`）。 |
| [docs/canary-and-taxii2.md](docs/canary-and-taxii2.md) | v6.2.0 权威技术手册：纯 Go 多格式离线金丝雀诱饵资产生成器（`internal/canary`, Channel 33）与纯 Go OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）。 |
| [docs/amqp-and-search-decoys.md](docs/amqp-and-search-decoys.md) | v6.1.0 权威技术手册：纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, Channel 31）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` + 双端 `Authorization: ApiKey`）与 MITRE #14 `T1530`。 |
| [docs/signed-bundles-and-cluster-plane.md](docs/signed-bundles-and-cluster-plane.md) | v6.0.0 权威技术手册：纯 Go 零依赖签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1`）、联邦签名包托管与集群指挥面（`GET /federation/bundle`、`GET /control/cluster`）及边缘防回滚热更新。 |
| [docs/adversarial-gauntlet-and-graph.md](docs/adversarial-gauntlet-and-graph.md) | v5.3.0 权威技术手册：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，10 路解耦有线诱饵 + C8）与 Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（25 协议 / 36 通道 / 14 ATT&CK）。 |
| [docs/secrets-plane-and-drift.md](docs/secrets-plane-and-drift.md) | v5.2.0 权威技术手册：Vault/Consul/etcd v3 云密钥控制面合成诱饵（12 端点、通道 `28..30`、`T1555.006`）、`ouroboros-edge` Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移 CI 审计。 |
| [docs/data-decoys.md](docs/data-decoys.md) | 数据面、目录/缓存与邮件凭据诱捕手册：Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、RFC 4511 LDAPv3 与 Memcached ASCII。 |
| [docs/mysql-container-and-doctor.md](docs/mysql-container-and-doctor.md) | MySQL、容器 API 与 Doctor 自检权威手册：MySQL Protocol v10 诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面与 `ouroboros doctor` 部署安全与 OpSec 自检审计引擎（默认期望 **68 族**）。 |
| [docs/tls-ja4-and-websocket.md](docs/tls-ja4-and-websocket.md) | 原生 TLS JA4、WebSocket 与 24/7 韧性权威手册：`internal/tlsfp` 纯 stdlib 引擎、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门。 |
| [docs/edge-proxy.md](docs/edge-proxy.md) | `ouroboros-edge v7.0.0` 权威指南：远程签名策略拉取与 `StrictGreater` 防回滚热更新、Per-IP 突发自动分流、`Authorization: ApiKey` 提取、原生 `-tls-listen`、多诱饵池、L3/L4 Tarpit 与 **20 族** `GET /edge/metrics`。 |
| [docs/forge.md](docs/forge.md) | `ouroboros-forge v7.0.0` 权威指南：5 格式离线摄入、`ouroboros-forge diff` 语义对比与 `ouroboros-forge canary` 7 格式离线金丝雀资产生成。 |
| [docs/bridge.md](docs/bridge.md) | `ouroboros-bridge` & `ouroboros-sim v7.0.0` 权威指南：`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 漂移审计与 `ouroboros-sim` 全开 **25 项专项快测（含 `-siem` / `-evidence`）+ `-gauntlet` 演练场及回归闸门**。 |
| [docs/federation-and-forensics.md](docs/federation-and-forensics.md) | 联邦与取证权威手册：多节点 HMAC 联邦网、`GET /federation/bundle` 签名包托管、认知摩擦与 AI 网关/RAG、**14 项 MITRE ATT&CK / 25 规范协议** + **11 种 `forensics` 格式（含 4 种 SIEM 与 `bundle`）**及 `verify-evidence`。 |
| [docs/dns-and-labyrinth.md](docs/dns-and-labyrinth.md) | 纯 Go RFC 1035 UDP DNS 外带金丝雀（`internal/dnsdecoy`）、深度 Git 6 路由与循环 S3 XML 迷宫、Edge 原子热重载与 SOC Sigma v2 / IOC 导出套件。 |
| [docs/observability-and-deploy.md](docs/observability-and-deploy.md) | **v7.0.0 可观测性与编排手册**：`/control/metrics`（**68 族 74 序列**）、`/edge/metrics`（**20 族 20 序列**）、**Console UI `OUROBOROS v7.0`（19 控制面端点、一键取证包下载、SIEM 实时状态面板、21 协议卡、25 协议图谱）**、`deploy/` 生产编排（**39 条 Prometheus 告警**）、`ouroboros doctor`（68 族）与 4 套行业预设。 |
| [docs/benchmarks.md](docs/benchmarks.md) | **v7.0.0 量化基准报告**：实测硬件元数据、可复现命令、**26 包 71 项微基准**（含 `BenchmarkSIEMFormatAll4` **`16.71 µs/op`** 与 `BenchmarkEvidenceBundleExportAndVerify` **`3.42 ms/op`**）、`ouroboros-sim v7.0.0` 全开 **25 项快测**实测（`4,821.19 req/s`、`ADCR = 4,199.63×`）与 **`-gauntlet` 真机实测（`94.87 ms`、`Grade = A+`）**。 |
| [docs/polyglot-mtd.md](docs/polyglot-mtd.md) | 核心内核指南：`OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、RFC 4253 SSH HASSH、STIX 2.1 与 `CampaignMeter`。 |
| [docs/architecture.md](docs/architecture.md) | 系统架构拓扑、**35/35 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**与严格无环 Import DAG、三级锁序与 LIFO 停机顺序、Console UI v7.0（19 控制面端点）、**88 族 OpenMetrics** 与 OCSF `2004` (`v7.0.0`) 契约。 |
| [docs/deception-design.md](docs/deception-design.md) | OpSec 净化、`OrgMesh`/`EpochWindow`、**36 通道** 4 形态 HoneyToken、认知摩擦自适应、全协议诱捕路由与因果循环状态机。 |
| [docs/deployment.md](docs/deployment.md) | 五二进制离线构建、全量 CLI 参数（含 `-siem-*`、`-evidence-key-file`、`forensics` 11 格式与 `verify-evidence`）、4 套预设、`deploy/` 编排与 `v1.0..v6.4 -> v7.0.0` 向后兼容说明。 |
| [docs/evaluation.md](docs/evaluation.md) | 自主进攻 Agent 评估指标、`CampaignMeter` 与认知摩擦、16 步 `demo` 剧本、`ouroboros-sim v7.0.0` **25 项快测 + 5 原型 `-gauntlet` 演练场**、**26 包 71 项微基准**与全仓 **40 个原生 Go `func Fuzz*`** 回归门禁。 |
| [docs/innovations/README.md](docs/innovations/README.md) | 原创核心技术总纲与 **v7.0.0 全量落地矩阵**（含纯 Go 多格式实时 SIEM 导出器与密码学签名事件取证归档包已交付于 v7.0.0 状态标定）。 |
| [docs/landscape/README.md](docs/landscape/README.md) | 13 篇全景安全技术调研百科全书与预渗透驱动动态防御战略路线图。 |
| [docs/prd.md](docs/prd.md) | 产品需求文档：目标与非目标、SOC/蓝队/演练用户场景、功能需求矩阵与非功能指标。 |
| [docs/threat-model-artex.md](docs/threat-model-artex.md) | ARTEX 类自主进攻 Agent 威胁模型、传统/LLM 蜜罐失效机理与四阶段反制映射。 |
