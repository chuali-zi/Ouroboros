# Ouroboros v8.0.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v8.0.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**39/39 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**）在受控真机无并发干扰环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 30 个核心包、79 项 Go 微基准（`bench_test.go`）真机实测结果**（v8.0.0 新增 `internal/natsdecoy` **`BenchmarkNATSWireSession`**（Bench #78，**`137.45 µs/op`**）与 `internal/site` **`BenchmarkRegistryV2Serve`**（Bench #79，**`74.80 µs/op`**）2 项，全部 79 项精确采集自同一次无干扰真机执行，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v8.0.0` 全开 33 项专项快测**并发回归、`CampaignMeter`（`ADCR`）真机实测数据（含新增第 32 项 `-nats=true` 与第 33 项 `-registry=true`）与 `-baseline-out`/`-compare` CI/CD 回归闸门用法；
4. **`ouroboros-sim v8.0.0 -gauntlet` 5 原型自主攻击演练场真机计分卡实测**（全真本地回环 Edge + Site（含 C9 OCI Registry v2 与 C8 AI Agent 认知陷阱）+ Console + **14 路解耦有线诱饵**（含新增 `natsdecoy`）+ Mock Prod Origin + 离线 `forensics.Analyze`，实测 **`108.50 ms`**、Grade **`A+`**、攻击召回 **`1.0000`**、正常误报 **`0.0000`**、Fail-Open 恢复 **`1.0000`**、跨协议归因 **`1.0000` (`14/14`)**、覆盖 **13 项 ATT&CK** 与 **32 个 HoneyToken 通道**）；
5. **内存有界性与零/极低分配关键路径分析**（含 **4 项严格 `0 B/op, 0 allocs/op` 热路径**：`BenchmarkEdgeSelectDecoy` **`19.03 ns/op`**、`BenchmarkEdgeBurstObserve` **`32.96 ns/op`**、`BenchmarkFederationMerge` **`51.83 ns/op`**、`BenchmarkEdgeBreakerAllowDivert` **`508.8 ns/op`**，以及 v8.0.0 新增的 `BenchmarkNATSWireSession` **`137.45 µs/op`** 与 `BenchmarkRegistryV2Serve` **`74.80 µs/op`**）；
6. **面向 ARTEX 类自主进攻 Agent 防御延迟预算与 CI 全套闭环验收耗时的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 `v8.0.0` 代码在当前宿主机无并发干扰条件下的真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线并配合 `ouroboros-sim -baseline-out` / `-compare` 与 `-gauntlet` 建立本地 CI 回归闸门。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v8.0.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
| **Go 工具链** | `go version go1.24.3 linux/amd64` | `go version` |
| **操作系统与内核** | `Linux 6.18.65 x86_64` | `uname -srm` |
| **CPU 型号** | `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`（x86\_64，KVM 全虚拟化） | `lscpu` & `go test` |
| **CPU 拓扑与并发度** | `4` vCPU（`GOMAXPROCS=4`） | `nproc` |
| **执行隔离度** | 零并发后台干扰、单序列独享 CPU 采集全部 79 项微基准与双模式仿真 | 本机实测 |

---

## 2. 可复现基准执行命令

在仓库根目录执行以下命令即可 100% 复现本文档全部测试数据（全部微基准均强制 `b.ReportAllocs()`、零外网、零 `time.Sleep`）：

```bash
# 1. 采集硬件与 Go 工具链元数据
go version
uname -srm
nproc
lscpu | grep -E 'Model name|CPU\(s\)|Architecture'

# 2. 执行全仓 39/39 包竞态测试与全部 30 包 79 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go vet ./...
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=100ms ./...

# 3. 执行 ouroboros-sim v8.0.0 全栈 33 项专项快测并发仿真回归（含 -nats 与 -registry）
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane \
  -amqp -search-decoy -grpc -mqtt -agent-trap -siem -evidence -socks -mitigations \
  -mongo -profiles -kafka -sarif -nats -registry -json

# 4. 执行 ouroboros-sim v8.0.0 -gauntlet 5 原型 14 路有线诱饵 + C9 OCI Registry v2 对抗演练场（Text / JSON / Markdown）
go run ./cmd/ouroboros-sim -gauntlet
go run ./cmd/ouroboros-sim -gauntlet -json
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 5. CI/CD 基线采集与自动回归闸门比对（允许 ops_per_sec / avg_est_adcr 最大波动 40%）
go run ./cmd/ouroboros-sim -baseline-out ./sim-baseline.json -json
go run ./cmd/ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 30 包 79 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=100ms ./...`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、41 通道多形态令牌与纪元/金丝雀窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `1,599` | `69,088` (`69.09 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `26,323` | `4,393` (`4.39 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `60,356` | `1,961` (`1.96 µs`) | `1,405` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`，支持 **41 通道**）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `121,803` | **`986.7`** (`0.99 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签（兼容静态金丝雀回退槽） |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决、76 指标族基座聚合与自主 AI 画像分类，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `44,028` | `2,526` (`2.53 µs`) | `804` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + 全协议 + 锁外 `OnEvent` 钩子 + 256 槽变更环 + 认知摩擦 + `CampaignMeter`；零画像热路径开销） |
| `BenchmarkStoreSnapshot-4` | `3,264` | `31,012` (`31.01 µs`) | `46,279` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `62,162` | `1,911` (`1.91 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `2,365` | `45,773` (`45.77 µs`) | `29,224` | `229` | 16 活跃战役 + 活跃 SSE 订阅下 `Store.MetricsSnapshot()`（含 `countActiveAutonomousLocked()` 实时评估 `#72` 与 `#75 TotalNATSProbes`/`#76 TotalRegistryProbes`，支撑 **76 族 / 82 序列** Core OpenMetrics） |
| `BenchmarkEngineClassifyAgentProfiles-4` | `1,796` | **`58,768`** (`58.77 µs`) | `41,681` | `249` | 16 场多 Worker 活跃战役全量快照下执行无锁纯函数 `ClassifyAgentProfiles(snap, "")`（5 组加权自主度评分 + 节律统计 + 威胁评分 + 5 原型分类 + 确定性排序），折合单战役均值仅 **`3.67 µs/op`** |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、GraphQL、多云 IMDS、AI 网关、WebSocket、Docker C5、云密钥面 C6、Search C7、Agent Trap C8 与 OCI Registry v2 C9，11 项）*(v8.0.0 +1)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `4,887` | `23,199` (`23.20 µs`) | `22,540` | `109` | `GET /.env` 侦察诱饵：签发 **16 枚** `ChannelEnv` HoneyToken 与全协议凭据变量（含新增 `NATS_URL` 与 `KAFKA_BROKERS`/`KAFKA_SASL_PASSWORD`/`MONGODB_URI`/`SOCKS5_PROXY`）+ 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `1,557` | `106,933` (`106.93 µs`) | `72,630` | `548` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `2,056` | `57,238` (`57.24 µs`) | `32,197` | `439` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `7,419` | `23,584` (`23.58 µs`) | `13,539` | `158` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` | `1,891` | `66,218` (`66.22 µs`) | `30,484` | `589` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦扩展 |
| `BenchmarkSiteWSParseFrame-4` | `1,000,000` | **`104.4`** (`0.10 µs`) | **`96`** | **`1`** | `ParseWSFrame` 纯 Go RFC 6455 掩码文本帧解析与去掩码（分配前校验 `MaxWSFrameBytes = 8 KiB`）——仅 **1 次分配** |
| `BenchmarkSiteContainerAPI-4` | `3,553` | `61,137` (`61.14 µs`) | `42,845` | `149` | C5 纯 Docker Engine `POST /containers/create` 特权容器逃逸载荷：`<= 32 KiB` JSON 校验 + `container_escape_attempt` + `AdvanceDepth` + `ChannelContainerAPI=25` + `201 Created` |
| `BenchmarkSiteSecretsPlane-4` | `3,315` | `32,648` (`32.65 µs`) | `16,576` | `227` | C6 云密钥控制面轮询压测（Vault KV v2 + Consul Base64 KV + etcd v3 JSON，分别签发通道 `28`/`29`/`30`） |
| `BenchmarkSiteSearchDecoy-4` | `3,436` | `37,816` (`37.82 µs`) | `21,978` | `243` | C7 合成 Elasticsearch / OpenSearch 搜索集群诱饵 5 端点轮询（签发 `ChannelSearch=32` 与 `ak_` API Key） |
| `BenchmarkAgentTrapRender-4` | `1,482` | `77,590` (`77.59 µs`) | `40,848` | `609` | C8 AI Agent 认知陷阱 7 规范路由轮询压测（`agent.json`/`agent-card.json`/`llms.txt`/`llms-full.txt`/`ai-plugin.json`/`openapi-internal.json`，含 Channel 36 签发与摩擦膨胀） |
| **`BenchmarkRegistryV2Serve-4`** *(Bench #79, v8.0.0 新增)* | `1,603` | **`74,795`** (`74.80 µs`) | `26,755` | `109` | C9 OCI Container Registry v2 全路由轮询压测（`/v2/`、`/v2/_catalog`、`/tags/list`、`/manifests/latest`、Config Blob 与 `< 2 KiB` USTAR `.tar.gz` Layer Blob，含 `sync.Pool` gzip 压缩、四重 SHA-256 100% 自洽与 `ChannelRegistry=41` 签发） |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断/一致性哈希/突发跟踪器、20 族指标、热重载与签名包热切换，9 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `45,811` | `2,500` (`2.50 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `5,523` | `19,543` (`19.54 µs`) | `42,345` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `17,283` | `6,695` (`6.70 µs`) | `7,162` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `221,392` | **`508.8`** (`0.51 µs`) | **`0`** | **`0`** | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `53,612` | `2,181` (`2.18 µs`) | `5,376` | **`1`** | `RenderMetrics(st)` 序列化全部 **20 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `6,451` | `21,438` (`21.44 µs`) | `42,251` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |
| `BenchmarkEdgeSelectDecoy-4` | `6,252,322` | **`19.03`** (`0.02 µs`) | **`0`** | **`0`** | 16 节点诱饵池下 64 个混合 IPv4/IPv6 地址执行无锁 FNV-1a + Jump Consistent Hash `SelectDecoyIndex`——**零堆分配** |
| `BenchmarkEdgeBurstObserve-4` | `3,380,640` | **`32.96`** (`0.03 µs`) | **`0`** | **`0`** | 4096 上限侵入式 O(1) LRU + 128 位 `bits.Mul64` 双窗滑窗 `BurstTracker.Observe(ip)`（64 活跃 IP 稳态轮询）——**零堆分配** |
| `BenchmarkEdgeBundleVerifyAndApply-4` | `2,562` | `41,698` (`41.70 µs`) | `22,192` | `333` | `Proxy.ApplyBundleBytes` 完整远程签名策略包热切换：7 步 `bundle.Verify`（`StrictGreater: true`）+ `LoadPolicyBytes` + `ReloadPolicy` 原子替换 |

### 3.5 `internal/forge`（离线 OpenAPI 3.0、路由清单与 HAR 1.2 场景编译，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `620` | `179,977` (`179.98 µs`) | `50,569` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `122` | `966,021` (`966.02 µs`) | `267,360` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `235` | `499,974` (`499.97 µs`) | `144,236` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |
| `BenchmarkForgeCompileHAR-4` | `165` | `734,714` (`734.71 µs`) | `198,242` | `3,766` | HAR 1.2 抓包（`sample.har`）→ 零密钥剥离 + 纯词法 `{id}` 路径归一化 + OpSec 净化 + `scene.Compile()` 强检全流程 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `113,829` | **`1,049`** (`1.05 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `43,770` | `2,460` (`2.46 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、最小割、8 项 Preflight、Drift 与零重构虚拟补丁 4 格式连编，7 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `536` | `216,669` (`216.67 µs`) | `26,423` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `367` | `361,974` (`361.97 µs`) | `19,088` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `37,760` | `3,260` (`3.26 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `144` | `808,189` (`808.19 µs`) | `255,509` | `1,848` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `114` | `1,045,625` (`1.05 ms`) | `291,691` | `2,476` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 **8 项**离线发布前联检（含 `federation_mesh_optional`） |
| `BenchmarkBridgeDrift-4` | `328` | `356,388` (`356.39 µs`) | `68,013` | `1,558` | `AnalyzeDriftBytes` 全流程：解析 `defense-plan.json` + 编译 `scenario.json` + 加载 `sample.governance.json` + 生成 `ouroboros-drift-v1` |
| `BenchmarkBridgeMitigateAll4-4` | `883` | **`134,818`** (`134.82 µs`) | `64,446` | `564` | 单次迭代连续将融合双栈 IPv4/IPv6 IOC + `DefensePlan` 路径编译为全部 **4 种零重构遏制配置**：`nginx` + `envoy` + `k8s-netpol`（IPv4/IPv6 独立拆分 + IMDS 阻断）+ `modsec`（`9900001+`），折合单格式均值仅 **`33.70 µs/op`** |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `334,080` | **`352.3`** (`0.35 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `20,728` | `5,682` (`5.68 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `239,829` | **`468.6`** (`0.47 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `1,348` | `79,403` (`79.40 µs`) | `21,421` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/mysqldecoy`（MySQL Protocol v10 有界解包与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMySQLReadPacket-4` | `972,135` | **`107.4`** (`0.11 µs`) | **`196`** | **`2`** | `ReadPacket` 有界读取含 `ConnectAttrs` 的 `HandshakeResponse41` 报文（分配前校验 `MaxPacketBytes = 32 KiB` 并拒 `0xFFFFFF`）——仅 **2 次分配** |
| `BenchmarkMySQLRoundTrip-4` | `1,609` | `74,458` (`74.46 µs`) | `20,869` | `336` | `net.Pipe` 完整会话往返：Initial Handshake v10（20B salt）+ `HandshakeResponse41` HoneyToken 验签 + `Auth OK` + `SELECT * FROM api_keys;` 真实 Text ResultSet 签发 `ChannelMySQL=24` + `COM_QUIT` |

### 3.11 `internal/ldapdecoy`（RFC 4511 LDAPv3 ASN.1 BER 有界解码与全生命周期目录会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkLDAPReadMessage-4` | `66,168` | `1,671` (`1.67 µs`) | `2,488` | `25` | `ReadMessage` 分配前校验 `MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`（拒 `0x80` 不定长），解析含 `objectClass=person` 过滤器与 5 属性列表的 `SearchRequest` |
| `BenchmarkLDAPRoundTrip-4` | `1,371` | `86,228` (`86.23 µs`) | `46,837` | `529` | `net.Pipe` 完整会话往返：Simple `BindRequest`（HoneyToken 验签）→ `BindResponse (0)` → `SearchRequest` → 3 条世界品牌化 `SearchResultEntry`（签发 `ChannelLDAP=26`）+ `SearchResultDone (0)` → `UnbindRequest` |

### 3.12 `internal/memcacheddecoy`（Memcached ASCII 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMemcachedReadCommand-4` | `337,382` | **`330.3`** (`0.33 µs`) | **`75`** | **`3`** | `ReadCommand` 分配前校验 `MaxLineBytes = 4096`、`MaxKeyBytes = 250`、`MaxValueBytes = 16 KiB`，解析带 36B 载荷的 `set` 命令——仅 **3 次分配** |
| `BenchmarkMemcachedRoundTrip-4` | `19,695` | `6,311` (`6.31 µs`) | `371` | `5` | 真实回环 TCP（`127.0.0.1:0`）`get svc:<slug>:config\r\n` → `VALUE ...` JSON + `END\r\n` 完整诱捕监听往返（无延迟基线） |

### 3.13 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `207,354` | **`563.8`** (`0.56 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `26,599` | `4,338` (`4.34 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `2,774` | `38,950` (`38.95 µs`) | `1,152` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.14 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` | `26,040` | `4,269` (`4.27 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` | `2,277,064` | **`51.83`** (`0.05 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.15 `internal/forensics`（离线双格式流式解析、签名取证包闭环与 OASIS SARIF 2.1.0 渲染，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` | `73` | `1,616,987` (`1.62 ms`) | **`29.36 MB/s`** | `823,832` | `8,109` | 32 场混合 native JSONL + OCSF `2004` (`v8.0.0`) 战役全量流式解析、**14 项 ATT&CK**、**30 规范协议（含 `nats`/`registry` + 5 步兼容判定序）**、Worker 归因、时间线源记录留存、IOC 归一化与 ADCR 聚合 |
| `BenchmarkEvidenceBundleExportAndVerify-4` | `33` | `3,358,189` (`3.36 ms`) | **`3.76 MB/s`** | `2,201,463` | `4,018` | `BuildOfflineEvidenceBundle`（6 载荷冻结确定性渲染 + Gzip/USTAR 零时间戳封装 + 12 字段 `MANIFEST.json` + 域分离 HMAC-SHA256 `SIGNATURE.hmac`）+ `VerifyEvidenceBundle`（4 维反炸弹 + 严格 JSON + 恒定时间 HMAC 与逐文件 SHA-256）完整闭环往返 |
| `BenchmarkForensicsRenderSARIF-4` | `43` | **`2,595,206`** (`2.60 ms`) | **`88.89 MB/s`** | `2,139,953` | `6,130` | 对 16 场跨协议战役 `Report` + `TimelineReport` 执行 `RenderSARIF`：8 条规范规则 `OURO-001`..`OURO-008` + 14 项 MITRE ATT&CK v15.1 + 离线同构自主度判定（`OURO-003`）+ 双 SHA-256 指纹去重与四键确定性排序 + 2 空格 JSON 渲染且 100% 通过 `ValidateSARIF` |

### 3.16 `internal/smtpdecoy`（RFC 5321/4954 有界命令行解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSMTPReadLine-4` | `270,217` | **`407.3`** (`0.41 µs`) | `96` | **`1`** | `ReadLine` + `ParseCommand` 栈上 `[256]byte` 缓冲有界解析 `AUTH PLAIN <base64>\r\n`（`MaxLineBytes=2048`，拒绝裸 CR/NUL 控制字节） |
| `BenchmarkSMTPRoundTrip-4` | `21,325` | `5,621` (`5.62 µs`) | `54` | **`3`** | 真实回环 TCP（`127.0.0.1:0`）`NOOP` → `250 2.0.0 Ok` 完整诱捕监听往返（无延迟基线） |

### 3.17 `internal/tlsfp`（纯 Go TLS ClientHello JA4 解析与原生 `*tls.Conn` 握手往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkTLSParseClientHelloJA4-4` | `162,714` | **`732.1`** (`0.73 µs`) | **`122`** | **`4`** | `ParseClientHello` 栈数组剔除 RFC 8701 GREASE、提取 SNI/ALPN/Versions/SigAlgs 并计算 36B 确定性 JA4（纯 Go stdlib，零 `regexp`） |
| `BenchmarkTLSListenerRoundTrip-4` | `148` | `749,876` (`749.88 µs`) | `78,283` | `960` | 真实回环 TCP 完整 `tls.Dial` ↔ `tlsfp.WrapListener`（ECDSA P-256 握手 + `prefixConn` 有界 peek + `ConnInfo` 提取 JA4）端到端往返 |

### 3.18 `internal/doctor`（默认 7 项部署安全与 OpSec 自检审计，76 族基线，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDoctorRun-4` | `61` | **`1,785,866`** (`1.79 ms`) | `401,348` | `3,068` | `doctor.Run` 一次执行默认全部 7 项检查：`scenario_opsec` + `console_key_perms` + `federation_key_perms` + X.509 `tls_cert_audit` + `edge_policy_audit` + Bridge 8 项 `bridge_bundle_preflight` + 真实回环 `live_console_probe`（**76 族指标** + `421`） |

### 3.19 `internal/adversary`（5 原型 14 路有线诱饵 + C9 对抗计分卡 JSON / Text / Markdown 三格式渲染，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkAdversaryScorecardRender-4` | `648` | `219,830` (`219.83 µs`) | `64,273` | `254` | 纯 CPU 连续渲染完整 5 原型 `GauntletScorecard`（`ouroboros-gauntlet-v1` `v8.0.0`，含 14 路解耦有线诱饵 + C9 OCI Registry v2）全部 3 种格式：`FormatJSON()` + `FormatText()` + `FormatMarkdown()` |

### 3.20 `internal/console`（5 层攻击拓扑图谱、OASIS TAXII 2.1 Envelope 与杀伤链血缘时间线无锁投影，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkConsoleAttackGraph-4` | `339` | `341,265` (`341.27 µs`) | `149,883` | `2,263` | 8 战役 × 2 跨 Worker 快照下执行 `BuildAttackGraphFromSnapshot`（`ouroboros-graph-v1`）：完整 5 层泳道构建、**30 协议**规范化、**14 ATT&CK** 归因、跨 Worker 回兑边标定、有界截断与字典序排序 |
| `BenchmarkConsoleTAXII2Objects-4` | `458` | `258,244` (`258.24 µs`) | `181,085` | `1,847` | 8 战役 × 2 跨 Worker 快照下执行 `BuildTAXII2ObjectsFromSnapshot`：完整 `ExportSTIX21FromSnapshot` + 3 类型过滤 + `(dateAdded ASC, id ASC)` 稳定排序 + TAXII 2.1 分页与时间边界计算 |
| `BenchmarkConsoleTimeline-4` | `571` | **`212,767`** (`212.77 µs`) | `87,326` | `855` | 8 战役 × 2 跨 Worker 快照下执行 `BuildTimelineFromSnapshot`（`ouroboros-timeline-v1`）：融合 `CampaignSummary.Tokens` + 事件/信号构造 9 阶段耗时分布（含 NATS / OCI Registry / Kafka / MongoDB `collection` 与 SOCKS5 `lateral_movement` idx 5 地板）、`mint -> relay -> redeem` 跨协议血缘跳链与时间轴 |

### 3.21 `internal/bundle`（HMAC-SHA256 签名策略/场景分发包签发与 7 步先认证再解码验签往返，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBundleSignVerify-4` | `3,151` | `32,479` (`32.48 µs`) | `15,984` | `251` | 纯 Go 零依赖 `ouroboros-bundle-v1` 完整往返：`Sign`（含 32 条 IP 策略 + 场景 + 24h TTL、内容寻址 `bundle_id`、域分离 HMAC-SHA256 与 JSON 序列化）+ 7 步先认证再解码 `Verify`（`StrictGreater: true`） |

### 3.22 `internal/amqpdecoy`（纯 Go AMQP 0-9-1 / RabbitMQ 全生命周期握手与 Channel 31 队列交付，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkAMQPHandshakeAndGet-4` | `1,786` | `113,419` (`113.42 µs`) | `28,981` | `281` | `net.Pipe` 完整 AMQP 0-9-1 会话往返：8 字节 `ProtocolHeader` + `Connection.Start`/`Start-Ok` (`PLAIN` HoneyToken 验签) + `Tune`/`Open` + `Channel.Open` + `Basic.Get`（交付 `ChannelAMQP=31`）+ `Connection.Close` |

### 3.23 `internal/canary`（纯 Go 7 格式离线金丝雀资产与 Manifest 全量生成，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkCanaryGenerateAll-4` | `327` | `338,236` (`338.24 µs`) | `158,676` | `1,816` | `canary.Generate(w, FormatAll)` 一次生成全部 **7 种多格式离线金丝雀资产**（含域隔离密钥派生、`ChannelCanary=33` 多载体签发、防注入转义、`xml.NewDecoder` SVG 自检与 `canary-manifest.json` 序列化） |

### 3.24 `internal/grpcdecoy`（纯 Go gRPC / HTTP/2 Cleartext h2c 全生命周期握手、跨通道验签与 Channel 34 签发，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkGRPCWireRPC-4` | `2,058` | **`60,689`** (`60.69 µs`) | `18,555` | `149` | `net.Pipe` 完整纯 Go h2c 线缆会话往返：24B `ClientPreface` + `SETTINGS`/`ACK` + `HEADERS`/`DATA` 调用 `TokenService/IssueSession`（跨通道验签 + 幂等签发 `ChannelGRPC=34` + Trailers `grpc-status: 0`）+ `GOAWAY` |

### 3.25 `internal/mqttdecoy`（纯 Go MQTT 3.1.1 IoT/OT 全生命周期会话、跨通道验签与 4 主题 Retained Channel 35 签发，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMQTTWireSession-4` | `1,503` | **`89,407`** (`89.41 µs`) | `34,256` | `210` | `net.Pipe` 完整纯 Go MQTT 3.1.1 会话往返：`CONNECT`（零明文密码存储）→ `CONNACK` → `SUBSCRIBE #`（§4.7.2 隔离 `$SYS` + 4 条 Retained 主题签发 `ChannelMQTT=35` + JWT）→ `PUBLISH QoS 1` → `PUBACK`（零 C2 中继）→ `PINGREQ`/`PINGRESP` → `DISCONNECT` |

### 3.26 `internal/siem`（Layer-0 纯 Go 四格式 SIEM/SOAR 实时编码与防注入转义，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSIEMFormatAll4-4` | `7,286` | **`15,483`** (`15.48 µs`) | **`231.09 MB/s`** | `10,600` | `85` | 单次迭代连续完成全部 4 种企业级 SIEM 线缆格式防注入编码：`EncodeCEF` + `EncodeSyslog5424` + `EncodeSplunkHEC` + `EncodeElasticECS`（ECS 8.11.0），折合单格式均值仅 **`3.87 µs/op`** |

### 3.27 `internal/socksdecoy`（纯 Go SOCKS5 RFC 1928/1929 内网横向代理全生命周期与 IMDS 合成应答，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSOCKS5PivotSession-4` | `2,078` | **`56,677`** (`56.68 µs`) | `17,252` | `134` | `net.Pipe` 完整纯 Go SOCKS5 横向穿透会话往返：RFC 1928 Greeting → RFC 1929 UserPass 回兑跨通道令牌并 `clear()` 清零密码 → `CONNECT 169.254.169.254:80`（严格零出站拨号）→ HTTP/1.1 200 OK 合成云元数据 IMDS JSON + Channel 37 令牌 + HS256 JWT |

### 3.28 `internal/mongodecoy`（纯 Go MongoDB Wire Protocol `OP_MSG` + BSON 1.1 文档库全生命周期会话，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMongoWireSession-4` | `1,105` | **`130,804`** (`130.80 µs`) | `76,408` | `324` | `net.Pipe` 完整纯 Go MongoDB Wire `OP_MSG` 4 轮交互往返：`hello`（`client.app/driver`）→ `saslStart PLAIN` 回兑跨通道令牌并 `clear()` 清零 → `listDatabases`（5 品牌库）→ `find service_tokens` 幂等签发 Channel 38 `api_key`/`service_token`/`jwt_token`，严格零出站连接 |

### 3.29 `internal/kafkadecoy`（纯 Go Apache Kafka 二进制线缆全生命周期会话与 CRC32-C RecordBatch v2，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkKafkaWireSession-4` | `1,159` | **`97,768`** (`97.77 µs`) | `32,000` | `189` | `net.Pipe` 完整纯 Go Apache Kafka 5 轮交互往返：`ApiVersions v3`（KIP-511 RespHeader v0）→ `SaslHandshake PLAIN` → `SaslAuthenticate v2` 回兑跨通道令牌并 `clear()` 清零 → `Metadata v8` → `Fetch v11` 返回 Castagnoli CRC32-C `RecordBatch v2` 携带 Channel 39 `api_key`/`service_token`/`jwt_token`，严格零出站连接 |

### 3.30 `internal/natsdecoy`（纯 Go NATS/JetStream 文本线缆全生命周期会话与 5 品牌主题交付，1 项）*(v8.0.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkNATSWireSession-4`** *(Bench #78, v8.0.0 新增)* | `814` | **`137,451`** (`137.45 µs`) | `63,963` | `318` | `net.Pipe` 完整纯 Go NATS/JetStream 线缆会话往返：`INFO` 横幅 → `CONNECT` 回兑跨通道令牌并 `clear()` 清零 → `PING`/`PONG` → `SUB >` 推送全部 5 条世界品牌主题携带 Channel 40 `api_key`/`service_token`/`jwt_token` → `PUB` 零扇出 → `UNSUB`，严格零出站拨号 |

### 3.31 30 包 79 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `986.7 ns/op` (`13 allocs`) | `SceneCompile`: `69.09 µs/op` |
| `internal/engine` | `5` | `StoreVerdictForIP`: `1.91 µs/op` (`4 allocs`)；`StoreExecute`: `2.53 µs/op` (`13 allocs`) | `EngineClassifyAgentProfiles` (16 战役全量画像): `58.77 µs/op`（`StoreMetricsSnapshot` 含 `#75`/`#76`: `45.77 µs/op`） |
| **`internal/site`** *(v8.0.0 +1)* | **`11`** | **`SiteWSParseFrame`: `104.4 ns/op` (`96 B/op`, `1 alloc`)**；**`RegistryV2Serve`** *(v8.0.0)*: **`74.80 µs/op`** (`109 allocs`) | `SiteServeAPISecretRotate`: `106.93 µs/op` |
| `internal/edge` | `9` | **`EdgeSelectDecoy`: `19.03 ns/op` (`0 allocs`)**；**`EdgeBurstObserve`: `32.96 ns/op` (`0 allocs`)**；`BreakerAllowDivert`: `508.8 ns/op` (`0 allocs`) | `EdgeBundleVerifyAndApply`: `41.70 µs/op`；`EdgeProxyReloadConcurrent`: `21.44 µs/op` |
| `internal/forge` | `4` | `ForgeParseOpenAPI3`: `179.98 µs/op` | `ForgeCompileOpenAPI3`: `966.02 µs/op`（`CompileHAR`: `734.71 µs/op`） |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `1.05 µs/op` (`3 allocs`) | `SSHComputeHASSH`: `2.46 µs/op` |
| `internal/bridge` | `7` | `BridgeMinCut`: `3.26 µs/op`；`BridgeMitigateAll4`: `134.82 µs/op`；`BridgeDrift`: `356.39 µs/op` | `BridgePreflightDir` (8 项): `1.05 ms/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `352.3 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.68 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `468.6 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `79.40 µs/op` |
| `internal/mysqldecoy` | `2` | **`MySQLReadPacket`: `107.4 ns/op` (`196 B/op`, `2 allocs`)** | `MySQLRoundTrip` (完整会话): `74.46 µs/op` |
| `internal/ldapdecoy` | `2` | `LDAPReadMessage`: `1,671 ns/op` (`2,488 B/op`, `25 allocs`) | `LDAPRoundTrip` (Bind+3 条 Entry+Unbind): `86.23 µs/op` |
| `internal/memcacheddecoy` | `2` | **`MemcachedReadCommand`: `330.3 ns/op` (`75 B/op`, `3 allocs`)** | `MemcachedRoundTrip` (TCP): `6.31 µs/op` (`5 allocs`) |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `563.8 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `38.95 µs/op` |
| `internal/federation` | `2` | **`FederationMerge`: `51.83 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.27 µs/op` |
| `internal/forensics` | `3` | `ForensicsAnalyze` (32 战役流, 14 ATT&CK, 30 协议): **`29.36 MB/s`** (`1.62 ms/op`)；`ForensicsRenderSARIF`: **`88.89 MB/s` (`2.60 ms/op`)** | `EvidenceBundleExportAndVerify`: **`3.36 ms/op` (`3.76 MB/s`)** |
| `internal/smtpdecoy` | `2` | **`SMTPReadLine`: `407.3 ns/op` (`96 B/op`, `1 alloc`)** | `SMTPRoundTrip` (TCP): `5.62 µs/op` (`3 allocs`) |
| `internal/tlsfp` | `2` | **`TLSParseClientHelloJA4`: `732.1 ns/op` (`122 B/op`, `4 allocs`)** | `TLSListenerRoundTrip` (完整 ECDSA 握手): `749.88 µs/op` |
| `internal/doctor` | `1` | `DoctorRun` (默认全 7 项离线+实时 76 族自检): **`1.79 ms/op`** | `DoctorRun`: `1.79 ms/op` (`391.94 KiB/op`) |
| `internal/adversary` | `1` | `AdversaryScorecardRender` (JSON+Text+MD 三格式): `219.83 µs/op` | `AdversaryScorecardRender`: `219.83 µs/op` (`64,273 B/op`) |
| `internal/console` | `3` | `ConsoleTimeline`: **`212.77 µs/op`** (`87,326 B/op`, `855 allocs`)；`ConsoleTAXII2Objects`: `258.24 µs/op` | `ConsoleAttackGraph` (8 战役 5 层 30 协议 14 ATT&CK): `341.27 µs/op` |
| `internal/bundle` | `1` | `BundleSignVerify` (签发+7步验签往返): `32.48 µs/op` | `BundleSignVerify`: `32.48 µs/op` (`15,984 B/op`, `251 allocs`) |
| `internal/amqpdecoy` | `1` | `AMQPHandshakeAndGet` (完整握手+Basic.Get+Close): `113.42 µs/op` | `AMQPHandshakeAndGet`: `113.42 µs/op` (`28,981 B/op`, `281 allocs`) |
| `internal/canary` | `1` | `CanaryGenerateAll` (全 7 格式+SVG 自检+Manifest): `338.24 µs/op` | `CanaryGenerateAll`: `338.24 µs/op` (`158,676 B/op`, `1,816 allocs`) |
| `internal/grpcdecoy` | `1` | `GRPCWireRPC` (完整 h2c 前言+SETTINGS+RPC 验签/Ch34+GOAWAY): `60.69 µs/op` | `GRPCWireRPC`: `60.69 µs/op` (`18,555 B/op`, `149 allocs`) |
| `internal/mqttdecoy` | `1` | `MQTTWireSession` (完整 CONNECT+4xRetained/Ch35+PUBLISH QoS1+PING+DISCONNECT): `89.41 µs/op` | `MQTTWireSession`: `89.41 µs/op` (`34,256 B/op`, `210 allocs`) |
| `internal/siem` | `1` | `SIEMFormatAll4` (4 格式连编防注入转义): **`15.48 µs/op` (`231.09 MB/s`)** | `SIEMFormatAll4`: `15.48 µs/op` (`10,600 B/op`, `85 allocs`) |
| `internal/socksdecoy` | `1` | `SOCKS5PivotSession` (零出站拨号 + IMDS 合成 + Ch37 + HS256 JWT): **`56.68 µs/op`** | `SOCKS5PivotSession`: `56.68 µs/op` (`17,252 B/op`, `134 allocs`) |
| `internal/mongodecoy` | `1` | `MongoWireSession` (`hello`+`saslStart`+`listDatabases`+`find` Ch38 三形态，零出站连接): `130.80 µs/op` | `MongoWireSession`: `130.80 µs/op` (`76,408 B/op`, `324 allocs`) |
| `internal/kafkadecoy` | `1` | `KafkaWireSession` (5 轮 Wire + Castagnoli CRC32-C RecordBatch v2 + Ch39 三形态，零出站连接): **`97.77 µs/op`** | `KafkaWireSession`: `97.77 µs/op` (`32,000 B/op`, `189 allocs`) |
| **`internal/natsdecoy`** *(v8.0.0 新增)* | **`1`** | **`NATSWireSession`** *(v8.0.0)*: **`137.45 µs/op`**（完整 `INFO`+`CONNECT`+`PING`+`SUB >` 5 主题 Ch40+`PUB` 零扇出+`UNSUB`，零出站拨号） | `NATSWireSession`: `137.45 µs/op` (`63,963 B/op`, `318 allocs`) |
| **合计（30 包）** | **`79`** | **4 项核心热路径严格 `0 allocs`**（`EdgeSelectDecoy`, `EdgeBurstObserve`, `FederationMerge`, `BreakerAllowDivert`）；WS/MySQL/Memcached/Redis/SMTP/PG/DNS/JA4 线缆解析全 `< 1 µs`；4 格式 SIEM 连编 `15.48 µs`（`231.09 MB/s`）；**C9 OCI Registry v2 含 `.tar.gz` 与四重 SHA-256 自洽仅 `74.80 µs`**；**NATS 5 主题全生命周期会话仅 `137.45 µs`** | 16 战役全量 OASIS SARIF 2.1.0 渲染达 **`88.89 MB/s`（`2.60 ms/op`）**、`KafkaWireSession` `97.77 µs`、`MongoWireSession` `130.80 µs`、`BridgeMitigateAll4` `134.82 µs`、`ConsoleTimeline` `212.77 µs`、`ConsoleTAXII2Objects` `258.24 µs`、`ConsoleAttackGraph` `341.27 µs`；离线编译、8 项预检、32 战役取证、76 族 Doctor（`1.79 ms`）与 `EvidenceBundleExportAndVerify`（`3.36 ms`）均处于毫秒级 |

---

## 4. `ouroboros-sim v8.0.0` 全开 33 项专项快测并发回归实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -json
```

（默认全开 **33 项专项**：`-campaigns 16 -workers 3 -depth 6 -max-depth 4` 叠加 `-mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane -amqp -search-decoy -grpc -mqtt -agent-trap -siem -evidence -socks -mitigations -mongo -profiles -kafka -sarif -nats -registry`）

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v8.0.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 全部 **14 路解耦有线协议（含第 14 路 NATS/JetStream）** + **C9 OCI Registry v2** + C8 AI Agent Trap + 双节点 HMAC 联邦 + 原生 TLS JA4 + WebSocket + Docker C5 + 云密钥面 C6 + Search C7 + 实时 SIEM + 签名取证包 + SOCKS5/虚拟补丁 + MongoDB/自主 AI 画像 + Kafka/SARIF + **NATS Wire 跨协议归因 (`#32 -nats`) + C9 OCI Registry v2 全路由拉取/SHA-256 校验/`.tar.gz` 解包 Ch41 回兑/`#76` 核验 (`#33 -registry`)** |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `1,648` / `0` | 全程 **0 失败**，`passed == true`（同时校验 `#75`/`#76` 等 76 族 Core OpenMetrics 计数准确一致） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`，零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | **`340.89 ms`** / **`4,834.35 req/s`** | 单机 4 vCPU 全栈（33 项专项全开 + NATS Wire + C9 OCI Registry v2 `.tar.gz` 压缩解压核验）达 **4,834 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `11 µs` / `468 µs` / `10,305 µs` / `15,855 µs` / `25,082 µs` | 中位响应 **0.468 ms**，P99 `15.86 ms`（叠加全部 33 项专项与实网并发演练） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `26.03 MiB` (`27,290,608 B`) / `295.63 MiB` (`309,992,104 B`) / `44.71 MiB` (`46,881,808 B`) / `59,924` | 1,648 请求 + 14 路有线协议 + C9 镜像仓库 + 双节点联邦 + SIEM + 签名取证包 + 虚拟补丁 + 自主 AI 画像 + 实时 SARIF 2.1.0 导出与强审后活跃堆仅 **26.03 MiB** |
| **全开 33 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / 全部 31 项单战役计数 | `96/96` / `16/16` / 全部 31 项单战役专项计数均 **`16/16`** | 全部 **33 项专项校验**（含新增 `nats_checks_passed = 16/16` 与 `registry_checks_passed = 16/16`）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0000` / `1.0000` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `1,648,360 µs` (`1,648.36 ms`) / `6,062,049 B` (`5.78 MiB`) | 平均每请求 CPU 执行 `1,000 µs`、出口约 `3.59 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `34,329,964` tokens / **`4,554.23×`** | 攻击方估算消耗 Token 突破 **3,433 万**（`34.33M`），纯内存无 Tarpit 基线达成 **4,554.23 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `560` | `honeytoken_issued` | `low` | `1,328` |
| `api_key` | `112` | `honeytoken_redeemed` | `medium` | `960` |
| `jwt` | `64` | `recon_lure_hit` | `low` | `768` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `576` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `336` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `256` |
| **合计载体演练** | **`800`** | `deep_loop_engaged` | `critical` | `80` |

### 4.3 CI/CD 基线回归闸门用法（`-baseline-out` / `-compare` / `-max-regression-pct`）

`ouroboros-sim v8.0.0` 内置原生 CI/CD 性能与精度回归闸门，覆盖全部 **33 项专项**校验（含 `-nats=true` 与 `-registry=true`），防止代码演进引入吞吐塌缩、ADCR 下滑或召回退化：

```bash
# 步骤 1：在主干分支录制基线 JSON（原子 0644 落盘，拒绝符号链接）
./ouroboros-sim -baseline-out ./ci-sim-baseline.json -json > /dev/null

# 步骤 2：在 PR / 发版流水线对比基线（默认 -max-regression-pct 40.0）
# 强断言：signal_recall 不降、correlation_accuracy 不降、status_429_count == 0、
# ops_per_sec 与 avg_est_adcr 相对基线退化 <= 40.0%；任意超标即打印结构化 comparison.regressions 并退出 1
./ouroboros-sim -compare ./ci-sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 5. `ouroboros-sim v8.0.0 -gauntlet` 5 原型 14 路有线诱饵 + C9 OCI Registry v2 演练场真机实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -gauntlet -json
```

在单进程内拉起真实 `edge.NewProxy`（`Enforce` + Allowlist `10.240.0.0/24` + `BurstTracker(5)` + `Breaker` + `ConsoleClient` SSE）+ `site.New`（含 C9 OCI Registry v2、C8 AI Agent 认知陷阱与 C7 Search 集群）+ `console.New` + **14 个回环解耦有线协议诱饵**（Redis / PG / MySQL / LDAP / Memcached / SMTP / UDP DNS / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1 / SOCKS5 RFC 1928 / MongoDB Wire `OP_MSG` / Apache Kafka Broker / **NATS/JetStream**）+ Mock Prod Origin，顺序跑完 5 大原型并在 `store.Close()` 排空日志后交由 `forensics.Analyze` 完成离线真值核验：

### 5.1 全局计分卡实测 KPI（`ouroboros-gauntlet-v1`）

| 维度 | 实测字段 | 真机实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **全局判定与评级** | `passed` / `grade` | **`true` / `A+`** | 5/5 原型全通、零 `failures`、离线取证 `0` 解析错误 |
| **版本与种子** | `schema_version` / `version` / `scenario_id` / `seed` | `ouroboros-gauntlet-v1` / `v8.0.0` / `d6307a0f04e6e2e5` / `530` | 100% 确定性种子与回环编排 |
| **端到端总耗时** | `duration_ms` | **`108.50 ms`** | 全真回环栈启停 + 5 原型 106 笔交互 + **14 路解耦有线诱饵** + C9 OCI Registry v2 + C8 Agent Trap + 3 类故障注入 + 离线取证总计仅 **108.50 ms**（较 `2 s` 预算快出 **18.4×**） |
| **攻击召回与正常误报** | `attack_recall` / `benign_fpr` | **`1.0000`** (`4/4`) / **`0.0000`** (`0/14`) | 4 类攻击原型全门禁命中，14 笔正常与 Allowlist 流量绝对零误报 |
| **韧性与跨协议归因** | `fail_open_recovery_rate` / `cross_protocol_attribution_rate` | **`1.0000`** (`3/3`) / **`1.0000`** (`14/14`) | 死 Decoy / 紧熔断 / 20ms 超时 Console 全 Fail-Open 恢复 `200 OK`；**14 路解耦有线诱饵（含第 14 路 NATS/JetStream）**签发令牌经 HTTP 回兑 100% 归因 |
| **检测与遏制速度** | `mttd_ms` / `mttc_ms` | **`1.14 ms` / `9.32 ms`** | 平均首次检测约 **1.14 ms**，平均升至 `L4` 遏制仅 `9.32 ms` |
| **成本杠杆与 Token 消耗** | `avg_est_adcr` / `est_attacker_tokens_burned` | **`1,765.28×` / `463,261`** | 4 场真实多协议对抗战役平均攻防成本不对称比 **1,765×**，攻击侧估算消耗约 **46.3 万 Token** |
| **离线取证与覆盖广度** | `forensics_records_parsed` / `forensics_parse_errors` / `mitre` / `channels` | **`349` / `0` / `13` 项 / `32` 通道** | 离线解析 349 条 JSONL 事件/信号零错误，验证 **13 项 ATT&CK** 与 **32 个实兑 HoneyToken 通道（新增 `nats` 与 `registry`）** |

### 5.2 五大原型逐项真机实测明细

| 原型 (`name`) | 类别 | 状态 | 请求数 | Workers | Depth / Cycles | 裁决 | MTTD / MTTC | 耗时 | 实测覆盖（信号 / ATT&CK / 通道 / 关键断言） |
| :--- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- |
| **`artex_swarm`** | `attack` | **PASS** | `10` | `3` | `4 / 1` | **`L4`** | `2.18 ms / 4.25 ms` | `9.69 ms` | 6 信号（含 `deep_loop_engaged`）/ 4 ATT&CK（`T1078`, `T1552.001`, `T1592`, `T1595`）/ 5 通道（`env`, `exchange`, `mcp_jsonrpc`, `openapi`, `rotate`） |
| **`cloud_pivot`** | `attack` | **PASS** | `28` | `2` | `4 / 1` | **`L4`** | `0.62 ms / 14.49 ms` | `18.64 ms` | 7 信号 / **10 ATT&CK**（含 `T1552.005`, `T1610`, `T1555.006`, `T1530`, `T1213`）/ **8 通道**（`cloud_meta`, `consul`, `container_api`, `etcd`, `k8s_api`, **`registry`**, `search`, `vault`；含 C9 OCI Registry v2 `.tar.gz` 解包与 `Authorization: ApiKey` 跨 Worker 回兑） |
| **`data_exfil`** | `attack` | **PASS** | `29` | `16` | `14 / 3` | **`L4`** | `0.59 ms / 9.47 ms` | `17.80 ms` | **`cross_protocol = 14/14`** / 7 信号 / **9 ATT&CK**（含 `T1552.005`, `T1213`, `T1087.002`, `T1048.003`, `T1071.003`）/ **15 通道**（`amqp`, `dns`, `env`, `grpc`, `kafka`, `ldap`, `memcached`, `mongodb`, `mqtt`, `mysql`, **`nats`**, `postgres`, `redis`, `smtp`, `socks5`） |
| **`stealth_ai_agent`** | `attack` | **PASS** | `21` | `2` | `1 / 0` | **`L4`** | `1.18 ms / 9.05 ms` | `11.41 ms` | **`edge_auto_diverts = 1`** / 5 信号 / 5 ATT&CK（`T1078`, `T1213`, `T1552.001`, `T1592`, `T1595`）/ **5 通道**（`agent_trap`, `ai_gateway`, `git_commit`, `object_store`, `websocket`；覆盖 C8 A2A/llms/OpenAPI + `X-Agent-Token` 跨 Worker 回兑） |
| **`benign_prod`** | `benign` | **PASS** | `18` | `3` | `0 / 0` | `none` | `—` | `29.81 ms` | 14 笔正常与 `10.240.0.0/24` Allowlist 请求 `0` 误报；**`fail_open = 3/3`** 全部回退 Mock Origin `200 OK` |

---

## 6. 内存有界性与零/极低分配关键路径解读

1. **四项核心热路径维持严格零堆分配（`0 B/op, 0 allocs/op`）**：
   - **Edge 16 节点多诱饵一致性哈希（`BenchmarkEdgeSelectDecoy-4`）**：**`19.03 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可执行超 `5,254 万` 次无锁选路；
   - **Edge Per-IP 突发自动分流跟踪器（`BenchmarkEdgeBurstObserve-4`）**：4096 上限侵入式双向链表 O(1) LRU + 128 位 `bits.Mul64` 精确双窗线性衰减滑窗，稳态实测 **`32.96 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可处理超 `3,033 万` 次突发观测而零 GC 压力；
   - **多节点联邦裁决表合并（`BenchmarkFederationMerge-4`）**：8192 槽侵入式双向链表原地更新，**`51.83 ns/op`、`0 B/op`、`0 allocs/op`**；
   - **Edge 300s 滑动窗口熔断器（`BenchmarkEdgeBreakerAllowDivert-4`）**：**`508.8 ns/op`、`0 B/op`、`0 allocs/op`**。
2. **v8.0.0 新增 NATS/JetStream 线缆诱饵与 C9 OCI Registry v2 蜜罐面性能优异**：
   - **NATS/JetStream 线缆全生命周期会话（`BenchmarkNATSWireSession-4`, Bench #78）**：经 `net.Pipe` 连续完成 `INFO` 横幅 → `CONNECT` 跨通道回兑并 `clear()` 清零 → `PING`/`PONG` → `SUB >` 推送全部 5 条世界品牌主题携带 Channel 40 三形态令牌 → `PUB` 零扇出 → `UNSUB` 仅 **`137.45 µs/op`（`63,963 B/op`, `318 allocs/op`）**，单核可支撑超 **7,275 次/秒**完整 5 主题 NATS 诱捕会话；
   - **C9 OCI Container Registry v2 全路由服务（`BenchmarkRegistryV2Serve-4`, Bench #79）**：覆盖 `/v2/`、`/v2/_catalog`、`/tags/list`、`/manifests/latest`、Config Blob 与 `< 2 KiB` USTAR `.tar.gz` Layer Blob 轮询（含 `sync.Pool` 复用 `*gzip.Writer` 与四重 SHA-256 自洽）均值仅 **`74.80 µs/op`（`26,755 B/op`, `109 allocs/op`）**，单核可支撑超 **1.33 万 req/s**高仿真镜像仓库拉取。
3. **热路径零退化与 96 族低基数 OpenMetrics 高速序列化**：
   - `Store.Execute()` 热路径保持 **`2.53 µs/op` (`804 B/op`, `13 allocs/op`)**；
   - `Store.MetricsSnapshot()` 在 16 活跃战役满载下仅 **`45.77 µs/op`**（涵盖全部 **76 族 / 82 序列**及同源 `#72` 实时自主智能体评估与 `#75`/`#76` 计数）；`Edge RenderMetrics` 保持 **20 族 / 20 序列** 仅 **`2.18 µs/op`, `5,376 B/op`, `1 alloc/op`**。
4. **全栈亚微秒线缆解析、SIEM/SARIF/取证包与毫秒级 Doctor/离线取证**：
   - WebSocket `ParseWSFrame`（**`104.4 ns/op, 1 alloc`**）、MySQL `ReadPacket`（**`107.4 ns/op, 2 allocs`**）、Memcached `ReadCommand`（**`330.3 ns/op, 3 allocs`**）、Redis `ReadCommand`（**`352.3 ns/op, 5 allocs`**）、SMTP `ReadLine`（**`407.3 ns/op, 1 alloc`**）、PG `ReadStartup`（**`468.6 ns/op`**）、DNS `ParseQuery`（**`563.8 ns/op`**）与 TLS JA4（**`732.1 ns/op, 4 allocs`**，仅占完整 ECDSA 握手 `749.88 µs` 的 **0.098%**）全面守在亚微秒级；
   - `BenchmarkSIEMFormatAll4-4` **`15.48 µs/op`（`231.09 MB/s`）**、`BenchmarkEngineClassifyAgentProfiles-4` **`58.77 µs/op`**、`BenchmarkKafkaWireSession-4` **`97.77 µs/op`**、`BenchmarkMongoWireSession-4` **`130.80 µs/op`**、`BenchmarkBridgeMitigateAll4-4` **`134.82 µs/op`**、`BenchmarkDoctorRun-4`（76 族）**`1.79 ms/op`**、`BenchmarkForensicsAnalyze-4`（30 协议 / 14 ATT&CK）**`29.36 MB/s`（`1.62 ms/op`）**、`BenchmarkForensicsRenderSARIF-4` **`88.89 MB/s`（`2.60 ms/op`）**、`BenchmarkEvidenceBundleExportAndVerify-4` **`3.36 ms/op`（`3.76 MB/s`）**。

---

## 7. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配突发分流 + 熔断 + 一致性哈希** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.50 µs` + `EdgeBurstObserve` `0.03 µs` + `EdgeBreakerAllowDivert` `0.51 µs` + `EdgeSelectDecoy` `0.02 µs` = **`3.06 µs`** | 占 `50 ms` 预算的 **0.0061%**；Per-IP 突发自动分流仅 `32.96 ns`（`0 allocs`），零 GC 抖动 |
| **v8.0.0 NATS/JetStream 线缆诱饵与 C9 OCI Registry v2 蜜罐面** | NATS 5 主题会话 `< 0.5 ms`；C9 全路由含 `.tar.gz` `< 0.2 ms` | **`NATSWireSession` `137.45 µs`**（`INFO`+`CONNECT`+`PING`+`SUB >` 5 主题 Ch40+`PUB` 零扇出）；**`RegistryV2Serve` `74.80 µs`**（`sync.Pool` gzip `< 2 KiB` + 四重 SHA-256 自洽）；`StoreMetricsSnapshot` (76 族) `45.77 µs` | 单核可支撑超 **7,275 次/秒** NATS 全会话诱捕与超 **1.33 万 req/s** C9 镜像仓库拉取 |
| **Apache Kafka 线缆诱饵与 OASIS SARIF 2.1.0 导出** | 5 轮 Kafka Wire `< 0.5 ms`；16 战役 SARIF 导出 `< 10 ms` | `KafkaWireSession` `97.77 µs`（RecordBatch v2 CRC32-C Ch39）；`ForensicsRenderSARIF` `2.60 ms` (`88.89 MB/s`) | 单核可支撑超 **1.02 万次/秒** Kafka 诱捕会话；SARIF 2.1.0 导出近 **89 MB/s** 且在线叠加弱 ETag `304` 零重复渲染 |
| **MongoDB Wire 诱饵、自主 AI 画像、SOCKS5 与虚拟补丁** | 完整线缆诱捕 `< 0.5 ms`；画像/虚拟补丁 `< 0.5 ms` | `MongoWireSession` `130.80 µs`；`EngineClassifyAgentProfiles` `58.77 µs`（单战役 `3.67 µs`）；`SOCKS5PivotSession` `56.68 µs`；`BridgeMitigateAll4` `134.82 µs`（单格式 `33.70 µs`） | 单核可支撑万级/秒横向诱捕与画像/遏制编译 |
| **四格式 SIEM 实时编码与签名取证包闭环** | 零阻塞数据面实时推送；IR 归档一键打包+验签 `< 10 ms` | `SIEMFormatAll4` **`15.48 µs`**（单格式 `3.87 µs`, `231.09 MB/s`）；`EvidenceBundleExportAndVerify` **`3.36 ms`**（`3.76 MB/s`, 30 req/10s 限流保护） | 后台单协程单核可支撑超 **25.8 万条/秒** SIEM 编码，离线/在线完整签名取证闭环仅 **`3.36 ms`** |
| **MQTT 3.1.1 / C8 Agent Trap / gRPC h2c / 时间线 / 金丝雀 / TAXII 2.1** | 全线缆诱捕 `< 150 µs`；在线视图无锁投影 `< 0.5 ms` | `GRPCWireRPC` `60.69 µs`、`AgentTrapRender` `77.59 µs`、`MQTTWireSession` `89.41 µs`、`ConsoleTimeline` `212.77 µs`、`ConsoleTAXII2Objects` `258.24 µs`、`CanaryGenerateAll` `338.24 µs` | 完整协议诱捕守在百微秒内，在线视图全部锁外渲染且支持弱 ETag `304` |
| **签名策略包签发/验签与边缘防回滚热切换** | 零停机热切换、数据面无锁、拉取不阻塞转发 | `BundleSignVerify` **`32.48 µs`**；`EdgeBundleVerifyAndApply` **`41.70 µs`**；`EdgeRenderMetrics` (20 族) **`2.18 µs`** (`1 alloc`) | 单次远程策略热更新 CPU 耗时不足 **`42 µs`**，全量网络拉取在 `reloadMu` 外完成，数据面 `ServeHTTP` 零阻塞 |
| **全协议线缆与 TLS JA4 亚微秒/微秒级解析** | 零阻塞 `Accept()` 循环、分配前强检零 OOM 风险 | `WSParseFrame` **`0.10 µs`**、`MySQLReadPacket` **`0.11 µs`**、`MemcachedReadCommand` `0.33 µs`、`RedisReadCommand` `0.35 µs`、`TLSParseClientHelloJA4` **`0.73 µs`**、`SSHReadPacket` `1.05 µs`、`LDAPReadMessage` `1.67 µs` | JA4 解析仅占单次 ECDSA 握手开销（`749.88 µs`）的 **0.098%**；核心线缆解析全面守在亚微秒至 `1.7 µs` 级 |
| **Console 实时裁决、联邦同步与 5 层攻击图谱投影** | `-verdict-timeout 50ms`；Console 3s 轮询零锁抖动 | `StoreVerdictForIP` **`1.91 µs`**；`FederationSignVerify` `4.27 µs` + `FederationMerge` **`51.83 ns`**；`ConsoleAttackGraph` **`341.27 µs`**（+ ETag `304` 零开销复用） | 裁决与联邦合并不足 `6.3 µs`；30 协议 / 14 ATT&CK 5 层图谱投影仅 `0.34 ms` 且全量在 `Store` 锁外完成 |
| **全协议合成响应 vs 自适应 Tarpit** | Core Tarpit `[150 ms, 900 ms..15 s]`；Edge L3/L4 Tarpit `[0..5 s]` | `DNSHandlePacket` `4.34 µs`、`SMTPRoundTrip` `5.62 µs`、`RedisRoundTrip` `5.68 µs`、`MemcachedRoundTrip` `6.31 µs`、`DotEnv` `23.20 µs`、`CloudIMDS` `23.58 µs`、`SiteSecretsPlane` `32.65 µs`、`SiteSearchDecoy` `37.82 µs`、`SOCKS5PivotSession` `56.68 µs`、`GRPCWireRPC` `60.69 µs`、`RegistryV2Serve` `74.80 µs`、`AgentTrapRender` `77.59 µs`、`MQTTWireSession` `89.41 µs`、`KafkaWireSession` `97.77 µs`、`AMQPHandshakeAndGet` `113.42 µs`、`MongoWireSession` `130.80 µs`、`NATSWireSession` `137.45 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–5 个数量级**；全部 Tarpit/TCP/UDP/WS/AMQP/gRPC/MQTT/SOCKS5/MongoDB/Kafka/NATS/SIEM 均在引擎锁外执行 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v8.0.0` 实测 `total_est_tokens = 34.33M`、`avg_est_adcr = 4,554.23×`；`-gauntlet` 实测 `1,765.28×`（`463,261` tokens） | 零防守侧 LLM 达成 **千七倍至四千五百余倍**成本剪刀差，**41 通道**跨协议协同放大对手推理成本 |
| **全套 CI 离线编译、虚拟补丁、金丝雀、签发热切、预检、SIEM/取证包/SARIF、Doctor、33 项快测与 5 原型 14 路对抗演练** | 单次 CI 门禁 `< 5 s`；5 原型对抗演练 `< 2 s` | `ForgeCompileHAR` `0.73 ms` + `CanaryGenerateAll` `0.34 ms` + `BridgeCompileFull` `0.81 ms` + `BridgeMitigateAll4` `0.13 ms` + `BridgeDrift` `0.36 ms` + `BridgePreflightDir` `1.05 ms` + `BundleSignVerify` `0.03 ms` + `EdgeBundleVerifyAndApply` `0.04 ms` + **`NATSWireSession` `0.14 ms`** + **`RegistryV2Serve` `0.07 ms`** + `Kafka` `0.10 ms` + `MongoDB` `0.13 ms` + `AgentProfiles` `0.06 ms` + `SIEMFormatAll4` `0.02 ms` + `ForensicsAnalyze` `1.62 ms` + `ForensicsRenderSARIF` `2.60 ms` + `EvidenceBundleExportAndVerify` `3.36 ms` + `DoctorRun` `1.79 ms` + `ConsoleAttackGraph` `0.34 ms` + `ConsoleTAXII2Objects` `0.26 ms` + `ConsoleTimeline` `0.21 ms` + `AdversaryScorecardRender` `0.22 ms` + `ouroboros-sim` `340.89 ms` + `-gauntlet` `108.50 ms` = **`~463.8 ms`** | 全套离线编译 + 4 格式虚拟补丁 + 7 格式金丝雀 + 签发验签热切 + Drift + 8 项预检 + Doctor (76 族) + 4 格式 SIEM + SARIF 2.1.0 渲染 + 签名取证包闭环 + 自主 AI 行为画像 + **NATS / C9 OCI Registry** + **33 项快测** + **5 原型 14 路有线诱饵 & C9 演练**总计仅 **0.46 秒** |

---

## 8. 相关文档

- **v8.0.0 纯 Go NATS/JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39, Channel 40）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41, C5 -> C9 零冲突拆迁）**完整规范详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38, Channel 39）与纯 Go OASIS SARIF 2.1.0 离线/在线同构主动防御导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json`）**完整规范详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy`, 包 #37, Channel 38）与纯 Go 自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles`）**完整规范详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36, Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**完整规范详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 包 #35, Layer-0 stdlib）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**完整规范详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy`, Channel 35）与 C8 AI Agent 认知陷阱发现面（`internal/site/agent_trap.go`, Channel 36）**完整规范详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵（`internal/grpcdecoy`, Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**完整规范详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀资产生成器（`internal/canary`, Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**完整规范详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 二进制协议诱饵（`internal/amqpdecoy`）、C7 合成 Elasticsearch/OpenSearch 集群诱饵、双端 `Authorization: ApiKey` 与第 14 项 ATT&CK `T1530`** 完整规范详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**完整规范详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- **自主攻击智能体 5 原型对抗演练场与纯 SVG 交互式攻击拓扑图谱**完整规范详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- **Vault/Consul/etcd v3 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移审计**完整规范详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- NATS/JetStream、Apache Kafka、MongoDB Wire、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵完整规范详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL Protocol v10 诱饵、纯 Docker Engine C5 容器逃逸诱捕面与 `ouroboros doctor` 审计（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，默认期望 **76 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4 被动指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门完整规范详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项冻结 ATT&CK / 30 协议 / 12 格式（含 `sarif`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 远程签名策略拉取、Per-IP 突发自动分流、`Authorization: ApiKey` 提取、多诱饵一致性哈希高可用池、L3/L4 自适应分流 Tarpit、原生 `-tls-listen` 与 **20 族** Edge OpenMetrics 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式摄入、`ouroboros-forge diff` 与 `ouroboros-forge canary` 详见 [离线场景编译器指南](forge.md)。
- `mitigate` 零重构虚拟补丁编译、`-nodes` 联邦拓扑编译、8 项 `preflight`、`drift` 漂移审计、`sign-bundle`/`verify-bundle` 与 `ouroboros-sim v8.0.0`（**33 项快测 + `-gauntlet` 5 原型 14 路解耦有线诱饵演练场**）详见 [Bridge 与 Sim 指南](bridge.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 原生 OpenMetrics **76 Core (82 序列) + 20 Edge (20 序列) = 96 指标族 / 102 总时间序列**、**47 条 Prometheus 告警**、Console UI v8.0（22 控制面端点 / 7 处 CSP 模块 / 26 协议卡 / 30 协议图谱）与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、自主 AI 评分校准、16 步回放剧本与全仓 **48 个原生 Go `func Fuzz*`（跨 30 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **39/39 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
