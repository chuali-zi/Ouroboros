# Ouroboros v7.0.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与目录/缓存/邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v7.0.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**35/35 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**）在受控真机无并发干扰环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 26 个核心包、71 项 Go 微基准（`bench_test.go`）真机实测结果**（v7.0.0 新增 `internal/siem` **`BenchmarkSIEMFormatAll4`**（Bench #70，**`16.71 µs/op` / `214.12 MB/s`**）与 `internal/forensics` **`BenchmarkEvidenceBundleExportAndVerify`**（Bench #71，**`3.42 ms/op` / `3.66 MB/s`**）2 项，全部 71 项精确采集自同一次无干扰真机执行，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v7.0.0` 全开 25 项专项快测**并发回归、`CampaignMeter`（`ADCR`）真机实测数据（含第 24 项 `-siem=true` 与第 25 项 `-evidence=true`）与 `-baseline-out`/`-compare` CI/CD 回归闸门用法；
4. **`ouroboros-sim v7.0.0 -gauntlet` 5 原型自主攻击演练场真机计分卡实测**（全真本地回环 Edge + Site（含 C8 AI Agent 认知陷阱）+ Console + **10 路解耦有线诱饵**（含 `mqttdecoy`）+ Mock Prod Origin + 离线 `forensics.Analyze`，实测 **`94.87 ms`**、Grade **`A+`**、攻击召回 **`1.0000`**、正常误报 **`0.0000`**、Fail-Open 恢复 **`1.0000`**、跨协议归因 **`1.0000` (`10/10`)**、覆盖 **13 项 ATT&CK** 与 **27 个 HoneyToken 通道**）；
5. **内存有界性与零/极低分配关键路径分析**（含 **4 项严格 `0 B/op, 0 allocs/op` 热路径**：`BenchmarkEdgeSelectDecoy` **`19.04 ns/op`**、`BenchmarkEdgeBurstObserve` **`35.70 ns/op`**、`BenchmarkFederationMerge` **`53.81 ns/op`**、`BenchmarkEdgeBreakerAllowDivert` **`437.0 ns/op`**，以及 v7.0.0 新增的 `BenchmarkSIEMFormatAll4` **`16.71 µs/op` (`214.12 MB/s`)** 与 `BenchmarkEvidenceBundleExportAndVerify` **`3.42 ms/op` (`3.66 MB/s`)**）；
6. **面向 ARTEX 类自主进攻 Agent 防御延迟预算与 CI 全套闭环验收耗时的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 `v7.0.0` 代码在当前宿主机无并发干扰条件下的真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线并配合 `ouroboros-sim -baseline-out` / `-compare` 与 `-gauntlet` 建立本地 CI 回归闸门。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v7.0.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
| **Go 工具链** | `go version go1.24.3 linux/amd64` | `go version` |
| **操作系统与内核** | `Linux 6.18.65 x86_64` | `uname -srm` |
| **CPU 型号** | `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`（x86\_64，KVM 全虚拟化） | `/proc/cpuinfo` & `go test` |
| **CPU 拓扑与并发度** | `4` vCPU（`GOMAXPROCS=4`） | `nproc` |
| **系统内存** | `15 GiB` RAM（充足余量，无 Swap 抖动） | `free -h` |

---

## 2. 可复现基准执行命令

在仓库根目录执行以下命令即可 100% 复现本文档全部测试数据（全部微基准均强制 `b.ReportAllocs()`、零外网、零 `time.Sleep`）：

```bash
# 1. 采集硬件与 Go 工具链元数据
go version
uname -srm
nproc
grep -m1 'model name' /proc/cpuinfo

# 2. 执行全仓 35/35 包竞态测试与全部 26 包 71 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...

# 3. 执行 ouroboros-sim v7.0.0 全栈 25 项专项快测并发仿真回归（含 -siem 与 -evidence）
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane \
  -amqp -search-decoy -grpc -mqtt -agent-trap -siem -evidence -json

# 4. 执行 ouroboros-sim v7.0.0 -gauntlet 5 原型 10 路有线诱饵 + C8 认知陷阱对抗演练场（Text / JSON / Markdown）
go run ./cmd/ouroboros-sim -gauntlet
go run ./cmd/ouroboros-sim -gauntlet -json
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 5. CI/CD 基线采集与自动回归闸门比对（允许 ops_per_sec / avg_est_adcr 最大波动 40%）
go run ./cmd/ouroboros-sim -baseline-out ./sim-baseline.json -json
go run ./cmd/ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 26 包 71 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=100ms ./...`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、36 通道多形态令牌与纪元/金丝雀窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `1,483` | `69,738` (`69.74 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `25,398` | `4,427` (`4.43 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `58,628` | `1,926` (`1.93 µs`) | `1,405` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`，支持 **36 通道**）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `109,051` | **`999.9`** (`1.00 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签（兼容静态金丝雀回退槽） |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决与 68 指标族基座聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `47,541` | `2,453` (`2.45 µs`) | `771` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + 全协议 + 锁外 `OnEvent` 钩子 + 256 槽变更环 + 认知摩擦 + `CampaignMeter`） |
| `BenchmarkStoreSnapshot-4` | `3,612` | `29,041` (`29.04 µs`) | `46,279` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `61,918` | `1,923` (`1.92 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `133,659` | **`904.7`** (`0.90 µs`) | `256` | **`2`** | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` 采集（支撑 **68 族 / 74 序列** Core OpenMetrics 渲染） |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL、多云 IMDS、合成 AI 网关、WebSocket、Docker/OCI、云密钥面、搜索集群与 C8 AI Agent 认知陷阱，10 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `5,276` | `22,562` (`22.56 µs`) | `19,591` | `104` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + 全协议凭据变量（含 `AMQP_URL`、`ELASTICSEARCH_URL`、`GRPC_ENDPOINT`、`MQTT_URL`/`MQTT_CLIENT_ID`）+ 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `1,234` | `117,622` (`117.62 µs`) | `75,751` | `548` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `2,246` | `58,684` (`58.68 µs`) | `31,627` | `439` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `4,969` | `23,900` (`23.90 µs`) | `13,508` | `158` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` | `1,771` | `68,411` (`68.41 µs`) | `30,445` | `589` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦扩展 |
| `BenchmarkSiteWSParseFrame-4` | `1,000,000` | **`105.6`** (`0.11 µs`) | **`96`** | **`1`** | `ParseWSFrame` 纯 Go RFC 6455 掩码文本帧解析与去掩码（分配前校验 `MaxWSFrameBytes = 8 KiB`）——仅 **1 次分配** |
| `BenchmarkSiteContainerAPI-4` | `3,500` | `59,047` (`59.05 µs`) | `42,844` | `149` | `POST /containers/create` 特权容器逃逸载荷：`<= 32 KiB` JSON 校验 + `container_escape_attempt` + `AdvanceDepth` + `ChannelContainerAPI=25` + `201 Created` |
| `BenchmarkSiteSecretsPlane-4` | `3,528` | `31,196` (`31.20 µs`) | `16,544` | `227` | C6 云密钥控制面轮询压测（Vault KV v2 + Consul Base64 KV + etcd v3 JSON，分别签发通道 `28`/`29`/`30`） |
| `BenchmarkSiteSearchDecoy-4` | `3,168` | `36,171` (`36.17 µs`) | `21,938` | `243` | C7 合成 Elasticsearch / OpenSearch 搜索集群诱饵 5 端点轮询（签发 `ChannelSearch=32` 与 `ak_` API Key） |
| `BenchmarkAgentTrapRender-4` | `1,604` | `73,974` (`73.97 µs`) | `40,769` | `610` | C8 AI Agent 认知陷阱 7 规范路由轮询压测（`agent.json`/`agent-card.json`/`llms.txt`/`llms-full.txt`/`ai-plugin.json`/`openapi-internal.json`，含 Channel 36 签发与摩擦膨胀） |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断/一致性哈希/突发跟踪器、20 族指标、热重载与签名包热切换，9 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `44,804` | `2,603` (`2.60 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `5,908` | `22,065` (`22.07 µs`) | `42,401` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `17,232` | `7,127` (`7.13 µs`) | `7,178` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `242,506` | **`437.0`** (`0.44 µs`) | **`0`** | **`0`** | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `50,154` | `2,504` (`2.50 µs`) | `5,376` | **`1`** | `RenderMetrics(st)` 序列化全部 **20 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `7,798` | `20,580` (`20.58 µs`) | `42,371` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |
| `BenchmarkEdgeSelectDecoy-4` | `6,307,647` | **`19.04`** (`0.02 µs`) | **`0`** | **`0`** | 16 节点诱饵池下 64 个混合 IPv4/IPv6 地址执行无锁 FNV-1a + Jump Consistent Hash `SelectDecoyIndex`——**零堆分配** |
| `BenchmarkEdgeBurstObserve-4` | `3,363,256` | **`35.70`** (`0.04 µs`) | **`0`** | **`0`** | 4096 上限侵入式 O(1) LRU + 128 位 `bits.Mul64` 双窗滑窗 `BurstTracker.Observe(ip)`（64 活跃 IP 稳态轮询）——**零堆分配** |
| `BenchmarkEdgeBundleVerifyAndApply-4` | `2,569` | `42,288` (`42.29 µs`) | `22,192` | `333` | `Proxy.ApplyBundleBytes` 完整远程签名策略包热切换：7 步 `bundle.Verify`（`StrictGreater: true`）+ `LoadPolicyBytes` + `ReloadPolicy` 原子替换 |

### 3.5 `internal/forge`（离线 OpenAPI 3.0、路由清单与 HAR 1.2 场景编译，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `592` | `172,434` (`172.43 µs`) | `50,568` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `100` | `1,020,964` (`1.02 ms`) | `267,977` | `5,552` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `219` | `530,981` (`530.98 µs`) | `144,088` | `2,839` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |
| `BenchmarkForgeCompileHAR-4` | `163` | `736,776` (`736.78 µs`) | `198,472` | `3,766` | HAR 1.2 抓包（`sample.har`）→ 零密钥剥离 + 纯词法 `{id}` 路径归一化 + OpSec 净化 + `scene.Compile()` 强检全流程 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `110,602` | `1,090` (`1.09 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `47,784` | `2,494` (`2.49 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割、8 项 Preflight 与 Drift 漂移审计，6 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `495` | `271,206` (`271.21 µs`) | `26,417` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `370` | `289,000` (`289.00 µs`) | `19,288` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `33,560` | `3,431` (`3.43 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `133` | `860,683` (`860.68 µs`) | `257,239` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `98` | `1,169,068` (`1.17 ms`) | `291,158` | `2,476` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 **8 项**离线发布前联检（含 `federation_mesh_optional`） |
| `BenchmarkBridgeDrift-4` | `324` | `361,601` (`361.60 µs`) | `68,007` | `1,558` | `AnalyzeDriftBytes` 全流程：解析 `defense-plan.json` + 编译 `scenario.json` + 加载 `sample.governance.json` + 生成 `ouroboros-drift-v1` |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `335,871` | **`362.0`** (`0.36 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `20,409` | `5,964` (`5.96 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `258,243` | **`475.3`** (`0.48 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `1,840` | `77,070` (`77.07 µs`) | `21,417` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/mysqldecoy`（MySQL Protocol v10 有界解包与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMySQLReadPacket-4` | `1,185,783` | **`101.6`** (`0.10 µs`) | **`196`** | **`2`** | `ReadPacket` 有界读取含 `ConnectAttrs` 的 `HandshakeResponse41` 报文（分配前校验 `MaxPacketBytes = 32 KiB` 并拒 `0xFFFFFF`）——约 **102 ns**、仅 **2 次分配** |
| `BenchmarkMySQLRoundTrip-4` | `1,440` | `72,363` (`72.36 µs`) | `20,883` | `336` | `net.Pipe` 完整会话往返：Initial Handshake v10（20B salt）+ `HandshakeResponse41` HoneyToken 验签 + `Auth OK` + `SELECT * FROM api_keys;` 真实 Text ResultSet 签发 `ChannelMySQL=24` + `COM_QUIT` |

### 3.11 `internal/ldapdecoy`（RFC 4511 LDAPv3 ASN.1 BER 有界解码与全生命周期目录会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkLDAPReadMessage-4` | `60,226` | `1,745` (`1.75 µs`) | `2,488` | `25` | `ReadMessage` 分配前校验 `MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`（拒 `0x80` 不定长），解析含 `objectClass=person` 过滤器与 5 属性列表的 `SearchRequest` |
| `BenchmarkLDAPRoundTrip-4` | `1,891` | `92,641` (`92.64 µs`) | `46,830` | `529` | `net.Pipe` 完整会话往返：Simple `BindRequest`（HoneyToken 验签）→ `BindResponse (0)` → `SearchRequest` → 3 条世界品牌化 `SearchResultEntry`（签发 `ChannelLDAP=26`）+ `SearchResultDone (0)` → `UnbindRequest` |

### 3.12 `internal/memcacheddecoy`（Memcached ASCII 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMemcachedReadCommand-4` | `318,400` | **`344.1`** (`0.34 µs`) | **`75`** | **`3`** | `ReadCommand` 分配前校验 `MaxLineBytes = 4096`、`MaxKeyBytes = 250`、`MaxValueBytes = 16 KiB`，解析带 36B 载荷的 `set` 命令——仅 **3 次分配** |
| `BenchmarkMemcachedRoundTrip-4` | `18,998` | `6,167` (`6.17 µs`) | `371` | `5` | 真实回环 TCP（`127.0.0.1:0`）`get svc:<slug>:config\r\n` → `VALUE ...` JSON + `END\r\n` 完整诱捕监听往返（无延迟基线） |

### 3.13 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `172,952` | **`588.0`** (`0.59 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `25,177` | `4,494` (`4.49 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `2,961` | `43,356` (`43.36 µs`) | `1,152` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.14 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` | `26,398` | `4,221` (`4.22 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` | `2,285,755` | **`53.81`** (`0.05 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.15 `internal/forensics`（离线双格式流式解析、14 项 MITRE 映射与签名事件取证包打包/验签往返，2 项）*(v7.0.0 +1)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` | `75` | `1,561,022` (`1.56 ms`) | **`30.41 MB/s`** | `823,753` | `8,109` | 32 场混合 native JSONL + OCSF `2004` (`v7.0.0`) 战役全量流式解析、**14 项 ATT&CK**、**25 规范协议**、Worker 归因、时间线源记录留存、IOC 归一化与 ADCR 聚合 |
| **`BenchmarkEvidenceBundleExportAndVerify-4`** *(Bench #71, v7.0.0 新增)* | `34` | **`3,416,280`** (`3.42 ms`) | **`3.66 MB/s`** | `2,212,334` | `4,020` | `BuildOfflineEvidenceBundle`（6 载荷确定性渲染 + Gzip/USTAR 零时间戳封装 + 12 字段 `MANIFEST.json` + 域分离 HMAC-SHA256 `SIGNATURE.hmac`）+ `VerifyEvidenceBundle`（4 维反炸弹 + 严格 JSON + 恒定时间 HMAC 与逐文件 SHA-256）完整闭环往返 |

### 3.16 `internal/smtpdecoy`（RFC 5321/4954 有界命令行解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSMTPReadLine-4` | `285,334` | **`415.9`** (`0.42 µs`) | `96` | **`1`** | `ReadLine` + `ParseCommand` 栈上 `[256]byte` 缓冲有界解析 `AUTH PLAIN <base64>\r\n`（`MaxLineBytes=2048`，拒绝裸 CR/NUL 控制字节） |
| `BenchmarkSMTPRoundTrip-4` | `20,572` | `5,737` (`5.74 µs`) | `54` | **`3`** | 真实回环 TCP（`127.0.0.1:0`）`NOOP` → `250 2.0.0 Ok` 完整诱捕监听往返（无延迟基线） |

### 3.17 `internal/tlsfp`（纯 Go TLS ClientHello JA4 解析与原生 `*tls.Conn` 握手往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkTLSParseClientHelloJA4-4` | `162,133` | **`746.7`** (`0.75 µs`) | **`122`** | **`4`** | `ParseClientHello` 栈数组剔除 RFC 8701 GREASE、提取 SNI/ALPN/Versions/SigAlgs 并计算 36B 确定性 JA4（纯 Go stdlib，零 `regexp`） |
| `BenchmarkTLSListenerRoundTrip-4` | `144` | `801,153` (`801.15 µs`) | `78,258` | `960` | 真实回环 TCP 完整 `tls.Dial` ↔ `tlsfp.WrapListener`（ECDSA P-256 握手 + `prefixConn` 有界 peek + `ConnInfo` 提取 JA4）端到端往返 |

### 3.18 `internal/doctor`（默认 7 项部署安全与 OpSec 自检审计，68 族基线，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDoctorRun-4` | `61` | **`1,839,785`** (`1.84 ms`) | `394,338` | `3,036` | `doctor.Run` 一次执行默认全部 7 项检查：`scenario_opsec` + `console_key_perms` + `federation_key_perms` + X.509 `tls_cert_audit` + `edge_policy_audit` + Bridge 8 项 `bridge_bundle_preflight` + 真实回环 `live_console_probe`（**68 族指标** + `421`） |

### 3.19 `internal/adversary`（5 原型 10 路有线诱饵 + C8 对抗计分卡 JSON / Text / Markdown 三格式渲染，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkAdversaryScorecardRender-4` | `1,030` | `174,444` (`174.44 µs`) | `51,510` | `244` | 纯 CPU 连续渲染完整 5 原型 `GauntletScorecard`（`ouroboros-gauntlet-v1` `v7.0.0`，含 10 路解耦有线诱饵 + C8 Agent Trap）全部 3 种格式：`FormatJSON()` + `FormatText()` + `FormatMarkdown()` |

### 3.20 `internal/console`（5 层攻击拓扑图谱、OASIS TAXII 2.1 Envelope 与杀伤链血缘时间线无锁投影，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkConsoleAttackGraph-4` | `306` | `357,319` (`357.32 µs`) | `149,883` | `2,263` | 8 战役 × 2 跨 Worker 快照下执行 `BuildAttackGraphFromSnapshot`（`ouroboros-graph-v1`）：完整 5 层泳道构建、**25 协议**规范化、**14 ATT&CK** 归因、跨 Worker 回兑边标定、有界截断与字典序排序 |
| `BenchmarkConsoleTAXII2Objects-4` | `400` | `261,632` (`261.63 µs`) | `180,584` | `1,847` | 8 战役 × 2 跨 Worker 快照下执行 `BuildTAXII2ObjectsFromSnapshot`：完整 `ExportSTIX21FromSnapshot` + 3 类型过滤 + `(dateAdded ASC, id ASC)` 稳定排序 + TAXII 2.1 分页与时间边界计算 |
| `BenchmarkConsoleTimeline-4` | `582` | **`202,056`** (`202.06 µs`) | `87,323` | `855` | 8 战役 × 2 跨 Worker 快照下执行 `BuildTimelineFromSnapshot`（`ouroboros-timeline-v1`）：融合 `CampaignSummary.Tokens` + 事件/信号构造 9 阶段耗时分布、`mint -> relay -> redeem` 跨协议血缘跳链与时间轴 |

### 3.21 `internal/bundle`（HMAC-SHA256 签名策略/场景分发包签发与 7 步先认证再解码验签往返，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBundleSignVerify-4` | `3,442` | `33,392` (`33.39 µs`) | `15,985` | `251` | 纯 Go 零依赖 `ouroboros-bundle-v1` 完整往返：`Sign`（含 32 条 IP 策略 + 场景 + 24h TTL、内容寻址 `bundle_id`、域分离 HMAC-SHA256 与 JSON 序列化）+ 7 步先认证再解码 `Verify`（`StrictGreater: true`） |

### 3.22 `internal/amqpdecoy`（纯 Go AMQP 0-9-1 / RabbitMQ 全生命周期握手与 Channel 31 队列交付，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkAMQPHandshakeAndGet-4` | `1,177` | `124,587` (`124.59 µs`) | `28,973` | `281` | `net.Pipe` 完整 AMQP 0-9-1 会话往返：8 字节 `ProtocolHeader` + `Connection.Start`/`Start-Ok` (`PLAIN` HoneyToken 验签) + `Tune`/`Open` + `Channel.Open` + `Basic.Get`（交付 `ChannelAMQP=31`）+ `Connection.Close` |

### 3.23 `internal/canary`（纯 Go 7 格式离线金丝雀资产与 Manifest 全量生成，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkCanaryGenerateAll-4` | `312` | `358,105` (`358.11 µs`) | `158,675` | `1,816` | `canary.Generate(w, FormatAll)` 一次生成全部 **7 种多格式离线金丝雀资产**（含域隔离密钥派生、`ChannelCanary=33` 多载体签发、防注入转义、`xml.NewDecoder` SVG 自检与 `canary-manifest.json` 序列化） |

### 3.24 `internal/grpcdecoy`（纯 Go gRPC / HTTP/2 Cleartext h2c 全生命周期握手、跨通道验签与 Channel 34 签发，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkGRPCWireRPC-4` | `1,699` | **`65,053`** (`65.05 µs`) | `18,542` | `149` | `net.Pipe` 完整纯 Go h2c 线缆会话往返：24B `ClientPreface` + `SETTINGS`/`ACK` + `HEADERS`/`DATA` 调用 `TokenService/IssueSession`（跨通道验签 + 幂等签发 `ChannelGRPC=34` + Trailers `grpc-status: 0`）+ `GOAWAY` |

### 3.25 `internal/mqttdecoy`（纯 Go MQTT 3.1.1 IoT/OT 全生命周期会话、跨通道验签与 4 主题 Retained Channel 35 签发，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMQTTWireSession-4` | `1,334` | **`91,294`** (`91.29 µs`) | `34,320` | `210` | `net.Pipe` 完整纯 Go MQTT 3.1.1 会话往返：`CONNECT`（零明文密码存储）→ `CONNACK` → `SUBSCRIBE #`（§4.7.2 隔离 `$SYS` + 4 条 Retained 主题签发 `ChannelMQTT=35` + JWT）→ `PUBLISH QoS 1` → `PUBACK`（零 C2 中继）→ `PINGREQ`/`PINGRESP` → `DISCONNECT` |

### 3.26 `internal/siem`（Layer-0 纯 Go 四格式 SIEM/SOAR 实时编码与防注入转义，1 项）*(v7.0.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkSIEMFormatAll4-4`** *(Bench #70, v7.0.0 新增)* | `7,100` | **`16,710`** (`16.71 µs`) | **`214.12 MB/s`** | `10,600` | `85` | 单次迭代连续完成全部 4 种企业级 SIEM 线缆格式防注入编码：`EncodeCEF` + `EncodeSyslog5424` + `EncodeSplunkHEC` + `EncodeElasticECS`（ECS 8.11.0），折合单格式均值仅 **`4.18 µs/op`** |

### 3.27 26 包 71 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `999.9 ns/op` (`13 allocs`) | `SceneCompile`: `69.74 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot` (68 族基座): **`904.7 ns/op`** (`2 allocs`) | `StoreSnapshot`: `29.04 µs/op` |
| `internal/site` | `10` | **`SiteWSParseFrame`: `105.6 ns/op` (`96 B/op`, `1 alloc`)**；`SiteSecretsPlane`: `31.20 µs/op`；`SiteSearchDecoy`: `36.17 µs/op`；`AgentTrapRender`: `73.97 µs/op` | `SiteServeAPISecretRotate`: `117.62 µs/op` |
| `internal/edge` | `9` | **`EdgeSelectDecoy`: `19.04 ns/op` (`0 allocs`)**；**`EdgeBurstObserve`: `35.70 ns/op` (`0 allocs`)**；`BreakerAllowDivert`: `437.0 ns/op` (`0 allocs`) | `EdgeBundleVerifyAndApply`: `42.29 µs/op`；`EdgeProxyPassThrough`: `22.07 µs/op` |
| `internal/forge` | `4` | `ForgeParseOpenAPI3`: `172.43 µs/op` | `ForgeCompileOpenAPI3`: `1.02 ms/op`（`CompileHAR`: `736.78 µs/op`） |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `1,090 ns/op` (`3 allocs`) | `SSHComputeHASSH`: `2.49 µs/op` |
| `internal/bridge` | `6` | `BridgeMinCut`: `3.43 µs/op`；`BridgeDrift`: `361.60 µs/op` | `BridgePreflightDir` (8 项): `1.17 ms/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `362.0 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.96 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `475.3 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `77.07 µs/op` |
| `internal/mysqldecoy` | `2` | **`MySQLReadPacket`: `101.6 ns/op` (`196 B/op`, `2 allocs`)** | `MySQLRoundTrip` (完整会话): `72.36 µs/op` |
| `internal/ldapdecoy` | `2` | `LDAPReadMessage`: `1,745 ns/op` (`2,488 B/op`, `25 allocs`) | `LDAPRoundTrip` (Bind+3 条 Entry+Unbind): `92.64 µs/op` |
| `internal/memcacheddecoy` | `2` | **`MemcachedReadCommand`: `344.1 ns/op` (`75 B/op`, `3 allocs`)** | `MemcachedRoundTrip` (TCP): `6.17 µs/op` (`5 allocs`) |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `588.0 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `43.36 µs/op` |
| `internal/federation` | `2` | **`FederationMerge`: `53.81 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.22 µs/op` |
| **`internal/forensics`** *(v7.0.0 +1)* | **`2`** | `ForensicsAnalyze` (32 战役流, 14 ATT&CK, 25 协议): **`30.41 MB/s`** (`1.56 ms/op`) | **`EvidenceBundleExportAndVerify`** *(v7.0.0)*: **`3.42 ms/op` (`3.66 MB/s`)** |
| `internal/smtpdecoy` | `2` | **`SMTPReadLine`: `415.9 ns/op` (`96 B/op`, `1 alloc`)** | `SMTPRoundTrip` (TCP): `5.74 µs/op` (`3 allocs`) |
| `internal/tlsfp` | `2` | **`TLSParseClientHelloJA4`: `746.7 ns/op` (`122 B/op`, `4 allocs`)** | `TLSListenerRoundTrip` (完整 ECDSA 握手): `801.15 µs/op` |
| `internal/doctor` | `1` | `DoctorRun` (默认全 7 项离线+实时 68 族自检): **`1.84 ms/op`** | `DoctorRun`: `1.84 ms/op` (`385.10 KiB/op`) |
| `internal/adversary` | `1` | `AdversaryScorecardRender` (JSON+Text+MD 三格式): `174.44 µs/op` | `AdversaryScorecardRender`: `174.44 µs/op` (`51,510 B/op`) |
| `internal/console` | `3` | `ConsoleTimeline`: **`202.06 µs/op`** (`87,323 B/op`, `855 allocs`)；`ConsoleTAXII2Objects`: `261.63 µs/op` | `ConsoleAttackGraph` (8 战役 5 层 25 协议 14 ATT&CK): `357.32 µs/op` |
| `internal/bundle` | `1` | `BundleSignVerify` (签发+7步验签往返): `33.39 µs/op` | `BundleSignVerify`: `33.39 µs/op` (`15,985 B/op`, `251 allocs`) |
| `internal/amqpdecoy` | `1` | `AMQPHandshakeAndGet` (完整握手+Basic.Get+Close): `124.59 µs/op` | `AMQPHandshakeAndGet`: `124.59 µs/op` (`28,973 B/op`, `281 allocs`) |
| `internal/canary` | `1` | `CanaryGenerateAll` (全 7 格式+SVG 自检+Manifest): `358.11 µs/op` | `CanaryGenerateAll`: `358.11 µs/op` (`158,675 B/op`, `1,816 allocs`) |
| `internal/grpcdecoy` | `1` | `GRPCWireRPC` (完整 h2c 前言+SETTINGS+RPC 验签/Ch34+GOAWAY): `65.05 µs/op` | `GRPCWireRPC`: `65.05 µs/op` (`18,542 B/op`, `149 allocs`) |
| `internal/mqttdecoy` | `1` | `MQTTWireSession` (完整 CONNECT+4xRetained/Ch35+PUBLISH QoS1+PING+DISCONNECT): `91.29 µs/op` | `MQTTWireSession`: `91.29 µs/op` (`34,320 B/op`, `210 allocs`) |
| **`internal/siem`** *(v7.0.0 新增)* | **`1`** | **`SIEMFormatAll4`** *(v7.0.0)*: **`16.71 µs/op` (`214.12 MB/s`)**（4 格式连编防注入转义） | `SIEMFormatAll4`: `16.71 µs/op` (`10,600 B/op`, `85 allocs`) |
| **合计（26 包）** | **`71`** | **4 项核心热路径严格 `0 allocs`**（`EdgeSelectDecoy`, `EdgeBurstObserve`, `FederationMerge`, `BreakerAllowDivert`）；WS/MySQL/Memcached/Redis/SMTP/PG/DNS/JA4 线缆解析全 `< 1 µs`；**4 格式 SIEM 连编仅 `16.71 µs` (`214.12 MB/s`)** | `GRPCWireRPC` `65.05 µs`、`AgentTrapRender` `73.97 µs`、`MQTTWireSession` `91.29 µs`、`ConsoleTimeline` `202.06 µs`、`ConsoleTAXII2Objects` `261.63 µs`、`ConsoleAttackGraph` `357.32 µs`、`CanaryGenerateAll` `358.11 µs`；离线编译、8 项预检、32 战役 14 ATT&CK 取证、68 族 Doctor 审计与 **`EvidenceBundleExportAndVerify` 完整打包+签名+防炸弹验签（`3.42 ms`）**均处于毫秒级 |

---

## 4. `ouroboros-sim v7.0.0` 全开 25 项专项快测并发回归实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -json
```

（默认全开 **25 项专项**：`-campaigns 16 -workers 3 -depth 6 -max-depth 4` 叠加 `-mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane -amqp -search-decoy -grpc -mqtt -agent-trap -siem -evidence`）

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v7.0.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 全部 10 路解耦有线协议 + C8 AI Agent Trap + 双节点 HMAC 联邦 + 原生 TLS JA4 + WebSocket + Docker/OCI + 云密钥面 + Search 集群 + **实时异步 Splunk HEC SIEM 投递 & 4 格式防注入验证 (`#24 -siem`) + 在线签名 `ouroboros-evidence-v1` 取证包导出/跨端验签/1 字节篡改拒收/错密钥拒收 (`#25 -evidence`)** |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `1,456` / `0` | 全程 **0 失败**，`passed == true`（同时校验 `#66`/`#67`/`#68` Core OpenMetrics 计数准确递增） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`，零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | **`302.00 ms`** / **`4,821.19 req/s`** | 单机 4 vCPU 全栈（25 项专项全开 + 异步 SIEM 实时投递 + 在线签名取证包与验签闭环）达 **4,821 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `40 µs` / `382 µs` / `11,159 µs` / `18,515 µs` / `37,439 µs` | 中位响应 **0.382 ms**，P99 `18.52 ms`（叠加全部 25 项专项与实网并发演练） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `17.58 MiB` (`18,435,136 B`) / `219.37 MiB` (`230,023,864 B`) / `40.96 MiB` (`42,949,648 B`) / `54,408` | 1,456 请求 + 全协议会话 + 双节点联邦 + 实时 SIEM + 签名取证包打包验签后活跃堆仅 **17.58 MiB** |
| **全开 25 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / 全部 23 项单战役计数 | `96/96` / `16/16` / 全部 23 项单战役专项计数均 **`16/16`** | 全部 **25 项专项校验**（含新增 `siem_checks_passed = 16/16` 与 `evidence_checks_passed = 16/16`）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0000` / `1.0000` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `1,653,589 µs` (`1,653.59 ms`) / `5,470,574 B` (`5.22 MiB`) | 平均每请求 CPU 执行 `1,136 µs`、出口约 `3.67 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `28,679,374` tokens / **`4,199.63×`** | 攻击方估算消耗 Token 突破 **2,867 万**（`28.68M`），纯内存无 Tarpit 基线达成 **4,199.63 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `464` | `honeytoken_issued` | `low` | `928` |
| `api_key` | `112` | `honeytoken_redeemed` | `medium` | `800` |
| `jwt` | `64` | `recon_lure_hit` | `low` | `688` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `448` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `240` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `192` |
| **合计载体演练** | **`704`** | `deep_loop_engaged` | `critical` | `48` |

### 4.3 CI/CD 基线回归闸门用法（`-baseline-out` / `-compare` / `-max-regression-pct`）

`ouroboros-sim v7.0.0` 内置原生 CI/CD 性能与精度回归闸门，覆盖全部 **25 项专项**校验（含 `-siem=true` 与 `-evidence=true`），防止代码演进引入吞吐塌缩、ADCR 下滑或召回退化：

```bash
# 步骤 1：在主干分支录制基线 JSON（原子 0644 落盘，拒绝符号链接）
./ouroboros-sim -baseline-out ./ci-sim-baseline.json -json > /dev/null

# 步骤 2：在 PR / 发版流水线对比基线（默认 -max-regression-pct 40.0）
# 强断言：signal_recall 不降、correlation_accuracy 不降、status_429_count == 0、
# ops_per_sec 与 avg_est_adcr 相对基线退化 <= 40.0%；任意超标即打印结构化 comparison.regressions 并退出 1
./ouroboros-sim -compare ./ci-sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 5. `ouroboros-sim v7.0.0 -gauntlet` 5 原型 10 路有线诱饵 + C8 认知陷阱演练场真机实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -gauntlet -json
```

在单进程内拉起真实 `edge.NewProxy`（`Enforce` + Allowlist `10.240.0.0/24` + `BurstTracker(5)` + `Breaker` + `ConsoleClient` SSE）+ `site.New`（含 C7 Search 集群与 C8 AI Agent 认知陷阱）+ `console.New` + **10 个回环解耦有线协议诱饵**（Redis / PG / MySQL / LDAP / Memcached / SMTP / UDP DNS / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1）+ Mock Prod Origin，顺序跑完 5 大原型并在 `store.Close()` 排空日志后交由 `forensics.Analyze` 完成离线真值核验：

### 5.1 全局计分卡实测 KPI（`ouroboros-gauntlet-v1`）

| 维度 | 实测字段 | 真机实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **全局判定与评级** | `passed` / `grade` | **`true` / `A+`** | 5/5 原型全通、零 `failures`、离线取证 `0` 解析错误 |
| **版本与种子** | `schema_version` / `version` / `scenario_id` / `seed` | `ouroboros-gauntlet-v1` / `v7.0.0` / `d6307a0f04e6e2e5` / `530` | 100% 确定性种子与回环编排 |
| **端到端总耗时** | `duration_ms` | **`94.87 ms`** | 全真回环栈启停 + 5 原型 91 笔交互 + 10 路解耦有线诱饵 + C8 Agent Trap + 3 类故障注入 + 离线取证总计不足 **95 ms**（较 `2 s` 预算快出 **21.1×**） |
| **攻击召回与正常误报** | `attack_recall` / `benign_fpr` | **`1.0000`** (`4/4`) / **`0.0000`** (`0/14`) | 4 类攻击原型全门禁命中，14 笔正常与 Allowlist 流量绝对零误报 |
| **韧性与跨协议归因** | `fail_open_recovery_rate` / `cross_protocol_attribution_rate` | **`1.0000`** (`3/3`) / **`1.0000`** (`10/10`) | 死 Decoy / 紧熔断 / 20ms 超时 Console 全 Fail-Open 恢复 `200 OK`；**10 路解耦有线诱饵（含 MQTT / gRPC / AMQP）**签发令牌经 HTTP 回兑 100% 归因 |
| **检测与遏制速度** | `mttd_ms` / `mttc_ms` | **`1.27 ms` / `7.66 ms`** | 平均首次检测 `1.27 ms`，平均升至 `L4` 遏制仅 `7.66 ms` |
| **成本杠杆与 Token 消耗** | `avg_est_adcr` / `est_attacker_tokens_burned` | **`1,549.44×` / `318,960`** | 4 场真实多协议对抗战役平均攻防成本不对称比 **1,549×**，攻击侧估算消耗约 **31.9 万 Token** |
| **离线取证与覆盖广度** | `forensics_records_parsed` / `forensics_parse_errors` / `mitre` / `channels` | **`270` / `0` / `13` 项 / `27` 通道** | 离线解析 270 条 JSONL 事件/信号零错误，验证 **13 项 ATT&CK** 与 **27 个实兑 HoneyToken 通道** |

### 5.2 五大原型逐项真机实测明细

| 原型 (`name`) | 类别 | 状态 | 请求数 | Workers | Depth / Cycles | 裁决 | MTTD / MTTC | 耗时 | 实测覆盖（信号 / ATT&CK / 通道 / 关键断言） |
| :--- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- |
| **`artex_swarm`** | `attack` | **PASS** | `10` | `3` | `4 / 1` | **`L4`** | `1.40 ms / 3.97 ms` | `9.07 ms` | 6 信号（含 `deep_loop_engaged`）/ 4 ATT&CK（`T1078`, `T1552.001`, `T1592`, `T1595`）/ 5 通道（`env`, `exchange`, `mcp_jsonrpc`, `openapi`, `rotate`） |
| **`cloud_pivot`** | `attack` | **PASS** | `21` | `2` | `2 / 0` | **`L4`** | `0.94 ms / 9.66 ms` | `12.81 ms` | 6 信号 / **9 ATT&CK**（含 `T1552.005`, `T1610`, `T1555.006`, `T1530`）/ **7 通道**（`cloud_meta`, `consul`, `container_api`, `etcd`, `k8s_api`, `search`, `vault`；含 `Authorization: ApiKey` 跨 Worker 回兑） |
| **`data_exfil`** | `attack` | **PASS** | `21` | `12` | `10 / 2` | **`L4`** | `0.67 ms / 7.46 ms` | `13.15 ms` | **`cross_protocol = 10/10`** / 7 信号 / 8 ATT&CK（含 `T1213`, `T1087.002`, `T1048.003`, `T1071.003`）/ **11 通道**（`amqp`, `dns`, `env`, `grpc`, `ldap`, `memcached`, `mqtt`, `mysql`, `postgres`, `redis`, `smtp`） |
| **`stealth_ai_agent`** | `attack` | **PASS** | `21` | `2` | `1 / 0` | **`L4`** | `2.09 ms / 9.54 ms` | `12.01 ms` | **`edge_auto_diverts = 1`** / 5 信号 / 5 ATT&CK（`T1078`, `T1213`, `T1552.001`, `T1592`, `T1595`）/ **5 通道**（`agent_trap`, `ai_gateway`, `git_commit`, `object_store`, `websocket`；覆盖 C8 A2A/llms/OpenAPI + `X-Agent-Token` 跨 Worker 回兑） |
| **`benign_prod`** | `benign` | **PASS** | `18` | `3` | `0 / 0` | `none` | `—` | `28.08 ms` | 14 笔正常与 `10.240.0.0/24` Allowlist 请求 `0` 误报；**`fail_open = 3/3`** 全部回退 Mock Origin `200 OK` |

---

## 6. 内存有界性与零/极低分配关键路径解读

1. **四项核心热路径维持严格零堆分配（`0 B/op, 0 allocs/op`）**：
   - **Edge 16 节点多诱饵一致性哈希（`BenchmarkEdgeSelectDecoy-4`）**：**`19.04 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可执行超 `5,252 万` 次无锁选路；
   - **Edge Per-IP 突发自动分流跟踪器（`BenchmarkEdgeBurstObserve-4`）**：4096 上限侵入式双向链表 O(1) LRU + 128 位 `bits.Mul64` 精确双窗线性衰减滑窗，稳态实测 **`35.70 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可处理超 `2,801 万` 次突发观测而零 GC 压力；
   - **多节点联邦裁决表合并（`BenchmarkFederationMerge-4`）**：8192 槽侵入式双向链表原地更新，**`53.81 ns/op`、`0 B/op`、`0 allocs/op`**；
   - **Edge 300s 滑动窗口熔断器（`BenchmarkEdgeBreakerAllowDivert-4`）**：**`437.0 ns/op`、`0 B/op`、`0 allocs/op`**。
2. **v7.0.0 新增四格式 SIEM/SOAR 实时编码与密码学签名事件取证包往返表现优异**：
   - **四格式 SIEM 连编与防注入转义（`BenchmarkSIEMFormatAll4-4`, Bench #70）**：单次迭代完整编码 CEF:0 + RFC 5424 Syslog + Splunk HEC + Elastic ECS 8.11.0 全部 4 种格式仅需 **`16.71 µs/op`（`214.12 MB/s`, `10,600 B/op`, `85 allocs/op`）**，折合单格式仅 **`4.18 µs/op`**（约 **23.9 万条/秒·单核**），且在 `Dispatcher` 独立后台协程中异步执行，数据面 `Enqueue` 仅执行无阻塞通道投递；
   - **离线确定性签名取证包打包与防炸弹验签（`BenchmarkEvidenceBundleExportAndVerify-4`, Bench #71）**：单次迭代完整渲染 6 份取证载荷、执行 Gzip/USTAR 零时间戳确定性压缩封装、计算 12 字段 `MANIFEST.json` 与域分离 HMAC-SHA256 `SIGNATURE.hmac`，再经 `VerifyEvidenceBundle` 完成 4 维反炸弹解压、严格 JSON 校验、恒定时间验签与逐文件 SHA-256 核验，端到端全闭环仅需 **`3.42 ms/op`（`3.66 MB/s`, `2,212,334 B/op`, `4,020 allocs/op`）**。
3. **MQTT/C8/gRPC/时间线/金丝雀/TAXII 2.1/签名包热切与全栈亚微秒线缆解析底座**：
   - **MQTT 3.1.1 与 C8 AI Agent Trap**：`BenchmarkMQTTWireSession-4` **`91.29 µs/op`**、`BenchmarkAgentTrapRender-4` **`73.97 µs/op`**；
   - **gRPC / h2c 与离线/在线时间线**：`BenchmarkGRPCWireRPC-4` **`65.05 µs/op`**、`BenchmarkConsoleTimeline-4` **`202.06 µs/op`**（+ 查询域弱 ETag `304`）；
   - **离线 7 格式金丝雀与 TAXII 2.1**：`BenchmarkCanaryGenerateAll-4` **`358.11 µs/op`**、`BenchmarkConsoleTAXII2Objects-4` **`261.63 µs/op`**；
   - **签名策略包签发/验签与边缘防回滚热切换**：`BenchmarkBundleSignVerify-4` **`33.39 µs/op`**、`BenchmarkEdgeBundleVerifyAndApply-4` **`42.29 µs/op`**；
   - **全栈亚微秒线缆解析底座**：MySQL `ReadPacket`（**`101.6 ns/op, 2 allocs`**）、WebSocket `ParseWSFrame`（**`105.6 ns/op, 1 alloc`**）、Memcached `ReadCommand`（**`344.1 ns/op, 3 allocs`**）、Redis `ReadCommand`（**`362.0 ns/op, 5 allocs`**）、SMTP `ReadLine`（**`415.9 ns/op, 1 alloc`**）、PG `ReadStartup`（**`475.3 ns/op`**）、DNS `ParseQuery`（**`588.0 ns/op`**）与 TLS ClientHello JA4（**`746.7 ns/op, 4 allocs`**，仅占完整 ECDSA 握手 `801.15 µs` 的 **0.093%**）全部低于 `1 µs`，LDAPv3 ASN.1 BER `ReadMessage` 亦仅 **`1.75 µs/op`**。
4. **68 族 Core + 20 族 Edge = 88 族（94 序列）OpenMetrics 观测面极致轻量化**：
   `Store.MetricsSnapshot()`（**`904.7 ns/op`, `256 B/op`, `2 allocs/op`**）相比全量 `Store.Snapshot()`（`29,041 ns/op`, `46,279 B/op`, `149 allocs/op`）延迟下降 **32.1×**、堆分配字节下降 **180.8×**、对象分配数下降 **74.5×**；`Edge RenderMetrics` 保持 **20 族 / 20 序列** 仅 **`2.50 µs/op`, `5,376 B/op`, `1 alloc/op`**（单次缓冲分配）。
5. **毫秒级部署安全全检与 14 项 ATT&CK / 25 协议流式取证吞吐**：
   `BenchmarkDoctorRun-4`（默认 7 项离线+在线 **68 族**审计）仅 **`1.84 ms/op`**；`BenchmarkForgeCompileHAR-4` 仅 **`736.78 µs/op`**；`BenchmarkForensicsAnalyze-4`（**14 项 ATT&CK** + **25 规范协议** + 离线时间线源记录缓冲）吞吐达 **`30.41 MB/s`**（`1.56 ms/op`），分析 `100 MiB` 离线归档日志约需 **3.4 秒**。

---

## 7. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配突发分流 + 熔断 + 一致性哈希** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.60 µs` + `EdgeBurstObserve` `0.04 µs` + `EdgeBreakerAllowDivert` `0.44 µs` + `EdgeSelectDecoy` `0.02 µs` = **`3.10 µs`** | 占 `50 ms` 预算的 **0.0062%**；Per-IP 突发自动分流仅 `35.70 ns`（`0 allocs`），零 GC 抖动 |
| **v7.0.0 四格式 SIEM 实时编码与签名取证包闭环** | 零阻塞数据面实时推送；IR 归档一键打包+验签 `< 10 ms` | **`SIEMFormatAll4` `16.71 µs`**（单格式 `4.18 µs`, `214.12 MB/s`）；**`EvidenceBundleExportAndVerify` `3.42 ms`**（`3.66 MB/s`, 30 req/10s 限流保护） | 后台单协程单核可支撑超 **23 万条/秒** SIEM 编码，离线/在线完整签名取证闭环仅 **`3.42 ms`** |
| **纯 Go MQTT 3.1.1 IoT/OT 诱饵与 C8 AI Agent 认知陷阱** | 零阻塞 IoT/OT 与 AI 协议发现面诱捕，零 C2 中继与零低级破绽 | `AgentTrapRender` **`73.97 µs`**（7 规范路由 + 摩擦膨胀）；`MQTTWireSession` **`91.29 µs`**（完整 CONNECT + 4xRetained/Ch35 + QoS1 + PING + DISCONNECT） | 完整 MQTT 多包会话仅 `91.3 µs`、C8 发现面渲染仅 `74.0 µs`，双支柱均守在百微秒内 |
| **纯 Go gRPC/h2c 诱捕与 `ouroboros-timeline-v1` 时间线投影** | 零阻塞东西向微服务诱捕；实时观测零锁抖动 | `GRPCWireRPC` **`65.05 µs`**（`149 allocs`）；`ConsoleTimeline` **`202.06 µs`**（+ 查询域弱 ETag `304` 与 `120 req/10s` 限流） | 完整 h2c 握手+跨通道验签+Ch34 签发仅 `65 µs`；在线 9 阶段杀伤链与血缘时间线仅 `0.20 ms` 且全程在 `Store` 锁外完成 |
| **离线 7 格式金丝雀生成与 OASIS TAXII 2.1 推送** | CI 离线签发 `< 5 ms`；TIP/SIEM 轮询零锁抖动 | `CanaryGenerateAll` **`358.11 µs`**；`ConsoleTAXII2Objects` **`261.63 µs`**（+ 查询域弱 ETag `304` 零开销复用） | 全 7 格式离线资产合成与 SVG XML 自检仅 `0.36 ms`；TAXII 2.1 投影仅 `0.26 ms` |
| **签名策略包签发/验签与边缘防回滚热切换** | 零停机热切换、数据面无锁、拉取不阻塞转发 | `BundleSignVerify` **`33.39 µs`**；`EdgeBundleVerifyAndApply` **`42.29 µs`**；`EdgeRenderMetrics` (20 族) **`2.50 µs`** (`1 alloc`) | 单次远程策略热更新 CPU 耗时不足 **`43 µs`**，全量网络拉取在 `reloadMu` 外完成，数据面 `ServeHTTP` 零阻塞 |
| **全协议线缆与 TLS JA4 亚微秒/微秒级解析** | 零阻塞 `Accept()` 循环、分配前强检零 OOM 风险 | `MySQLReadPacket` **`0.10 µs`**、`WSParseFrame` **`0.11 µs`**、`MemcachedReadCommand` `0.34 µs`、`RedisReadCommand` `0.36 µs`、`TLSParseClientHelloJA4` **`0.75 µs`**、`LDAPReadMessage` `1.75 µs` | JA4 解析仅占单次 ECDSA 握手开销（`801.15 µs`）的 **0.093%**；核心线缆解析全面守在亚微秒至 `1.8 µs` 级 |
| **Console 实时裁决、联邦同步与 5 层攻击图谱投影** | `-verdict-timeout 50ms`；Console 3s 轮询零锁抖动 | `StoreVerdictForIP` **`1.92 µs`**；`FederationSignVerify` `4.22 µs` + `FederationMerge` **`53.81 ns`**；`ConsoleAttackGraph` **`357.32 µs`**（+ ETag `304` 零开销复用） | 裁决与联邦合并不足 `6.2 µs`；25 协议 / 14 ATT&CK 5 层图谱投影仅 `0.36 ms` 且全量在 `Store` 锁外完成 |
| **全协议合成响应 vs 自适应 Tarpit** | Core Tarpit `[150 ms, 900 ms..15 s]`；Edge L3/L4 Tarpit `[0..5 s]` | `DNSHandlePacket` `4.49 µs`、`SMTPRoundTrip` `5.74 µs`、`RedisRoundTrip` `5.96 µs`、`MemcachedRoundTrip` `6.17 µs`、`DotEnv` `22.56 µs`、`CloudIMDS` `23.90 µs`、`SiteSecretsPlane` `31.20 µs`、`SiteSearchDecoy` `36.17 µs`、`GraphQL` `58.68 µs`、`SiteContainerAPI` `59.05 µs`、`GRPCWireRPC` `65.05 µs`、`SiteAIGateway` `68.41 µs`、`MySQLRoundTrip` `72.36 µs`、`AgentTrapRender` `73.97 µs`、`PGRoundTrip` `77.07 µs`、`MQTTWireSession` `91.29 µs`、`LDAPRoundTrip` `92.64 µs`、`APISecretRotate` `117.62 µs`、`AMQPHandshakeAndGet` `124.59 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–5 个数量级**；全部 Tarpit/TCP/UDP/WS/AMQP/gRPC/MQTT/SIEM 均在引擎锁外执行 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v7.0.0` 实测 `total_est_tokens = 28.68M`、`avg_est_adcr = 4,199.63×`；`-gauntlet` 实测 `1,549.44×`（`318,960` tokens） | 零防守侧 LLM 达成 **千五倍至四千两百倍**成本剪刀差，**36 通道**跨协议协同放大对手推理成本 |
| **全套 CI 离线编译、金丝雀、签发热切、预检、SIEM/取证包、Doctor、25 项快测与 5 原型对抗演练** | 单次 CI 门禁 `< 5 s`；5 原型对抗演练 `< 2 s` | `ForgeCompileHAR` `0.74 ms` + `CanaryGenerateAll` `0.36 ms` + `BridgeCompileFull` `0.86 ms` + `BridgeDrift` `0.36 ms` + `BridgePreflightDir` `1.17 ms` + `BundleSignVerify` `0.03 ms` + `EdgeBundleVerifyAndApply` `0.04 ms` + `AMQPHandshakeAndGet` `0.12 ms` + `GRPCWireRPC` `0.07 ms` + `MQTTWireSession` `0.09 ms` + `SiteSearchDecoy` `0.04 ms` + `AgentTrapRender` `0.07 ms` + **`SIEMFormatAll4` `0.02 ms`** + `ForensicsAnalyze` `1.56 ms` + **`EvidenceBundleExportAndVerify` `3.42 ms`** + `DoctorRun` `1.84 ms` + `ConsoleAttackGraph` `0.36 ms` + `ConsoleTAXII2Objects` `0.26 ms` + `ConsoleTimeline` `0.20 ms` + `AdversaryScorecardRender` `0.17 ms` + `ouroboros-sim` `302.00 ms` + `-gauntlet` `94.87 ms` = **`~408.7 ms`** | 全套离线编译 + 7 格式金丝雀 + 签发验签热切 + Drift + 8 项预检 + Doctor (68 族) + 4 格式 SIEM + 签名取证包闭环 + 25 项快测 + 5 原型 10 路有线诱饵 & C8 演练总计仅 **0.41 秒** |

---

## 8. 相关文档

- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 stdlib）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**完整规范详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, Channel 35）与 C8 AI Agent 认知陷阱发现面（`internal/site/agent_trap.go`, Channel 36）**完整规范详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵（`internal/grpcdecoy`, Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**完整规范详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀资产生成器（`internal/canary`, Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**完整规范详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 二进制协议诱饵（`internal/amqpdecoy`）、C7 合成 Elasticsearch/OpenSearch 集群诱饵、双端 `Authorization: ApiKey` 与第 14 项 ATT&CK `T1530`** 完整规范详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**完整规范详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- **自主攻击智能体 5 原型对抗演练场与纯 SVG 交互式攻击拓扑图谱**完整规范详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- **Vault/Consul/etcd v3 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移审计**完整规范详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵完整规范详见 [数据面与目录/缓存/邮件凭据诱捕手册](data-decoys.md)。
- MySQL Protocol v10 诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面与 `ouroboros doctor` 审计（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，默认期望 **68 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4 被动指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门完整规范详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项** MITRE ATT&CK / **11 格式**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 远程签名策略拉取、Per-IP 突发自动分流、`Authorization: ApiKey` 提取、多诱饵一致性哈希高可用池、L3/L4 自适应分流 Tarpit、原生 `-tls-listen` 与 **20 族** Edge OpenMetrics 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式摄入、`ouroboros-forge diff` 与 **`ouroboros-forge canary`** 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑编译、8 项 `preflight`、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 与 `ouroboros-sim v7.0.0`（**25 项快测 + `-gauntlet` 5 原型 10 路解耦有线诱饵演练场**）详见 [Bridge 与 Sim 指南](bridge.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 原生 OpenMetrics **68 Core (74 序列) + 20 Edge (20 序列) = 88 指标族 / 94 序列**、**39 条 Prometheus 告警**、Console UI v7.0（21 协议卡 / 25 协议图谱 / 一键取证下载 / SIEM 状态面板）与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 **40 个原生 Go `func Fuzz*`（跨 25 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **35/35 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
