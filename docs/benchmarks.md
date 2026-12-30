# Ouroboros v4.0.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v4.0.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**22/22 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 12 个核心包、39 项 Go 微基准（`bench_test.go`）实测结果**（v4.0.0 新增 `internal/federation` 2 项、`internal/forensics` 1 项与 `internal/site/BenchmarkSiteAIGateway`，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v4.0.0` 全开 10 项专项（跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PostgreSQL + UDP DNS OOB + 深度 Git/S3 循环迷宫 + 合成 AI 网关/RAG + 双节点 HMAC 联邦裁决同步）并发回归与 `CampaignMeter`（`ADCR`）实测数据**；
4. **内存有界性与零/极低分配关键路径分析**（含 `BenchmarkFederationMerge` `58.50 ns/op, 0 allocs` 与 `BenchmarkEdgeBreakerAllowDivert` `480.4 ns/op, 0 allocs`）；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge Fail-Open `<50ms`、HMAC 联邦微秒级验签合并、离线取证流吞吐与两阶段 Tarpit 阶梯）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 v4.0.0 代码真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v4.0.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
| **Go 工具链** | `go version go1.24.3 linux/amd64` | `go version` |
| **操作系统与内核** | `Linux 6.18.65 x86_64` | `uname -srm` |
| **CPU 型号** | `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`（x86\_64，KVM 全虚拟化） | `lscpu` |
| **CPU 拓扑与并发度** | `4` vCPU（1 Socket × 4 Cores × 1 Thread/Core，`GOMAXPROCS=4`） | `lscpu` |
| **CPU 缓存层次** | L1d `96 KiB` (×2)、L1i `64 KiB` (×2)、L2 `4 MiB` (×2)、L3 `260 MiB` (×1) | `lscpu` |
| **系统内存** | `15 GiB` RAM（可用约 `15 GiB`，Swap `8.0 GiB` 未使用） | `free -h` |

---

## 2. 可复现基准执行命令

在仓库根目录执行以下命令即可 100% 复现本文档全部测试数据（全部微基准均强制 `b.ReportAllocs()`、零外网、零 `time.Sleep`）：

```bash
# 1. 采集硬件与 Go 工具链元数据
go version
uname -srm
lscpu | head -n 24
free -h

# 2. 执行全部 12 包 39 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene \
  ./internal/engine \
  ./internal/site \
  ./internal/edge \
  ./internal/forge \
  ./internal/sshdecoy \
  ./internal/bridge \
  ./internal/redisdecoy \
  ./internal/pgdecoy \
  ./internal/dnsdecoy \
  ./internal/federation \
  ./internal/forensics

# 3. 执行 ouroboros-sim v4.0.0 全栈 10 项专项（含合成 AI 网关/RAG 与双节点 HMAC 联邦）并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true \
  -redis=true -pg=true -dns=true -labyrinth=true \
  -ai-gateway=true -federation=true -json
```

---

## 3. 12 包 39 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、21 通道多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `2,930` | `93,376` (`93.38 µs`) | `22,602` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `47,490` | `4,605` (`4.61 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `107,557` | `2,002` (`2.00 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `220,969` | `991.1` (`0.99 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决与 49 指标族聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `97,680` | `2,360` (`2.36 µs`) | `673` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + 256 槽变更环 + 认知摩擦计量 + `CampaignMeter` 记账） |
| `BenchmarkStoreSnapshot-4` | `7,748` | `30,609` (`30.61 µs`) | `45,638` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `123,058` | `1,993` (`1.99 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `252,678` | `882.9` (`0.88 µs`) | `256` | `2` | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` **49 指标族（55 序列）**采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL、多云 IMDS 与合成 AI 网关，5 项）*(v4.0.0 新增 1 项)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `13,140` | `17,103` (`17.10 µs`) | `14,721` | `90` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + `REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST` + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `3,159` | `105,722` (`105.72 µs`) | `66,036` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,791` | `58,708` (`58.71 µs`) | `30,881` | `442` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `23,466` (`23.47 µs`) | `13,390` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` *(v4.0.0)* | `3,771` | `67,379` (`67.38 µs`) | `30,326` | `590` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦 Runbook/`OrgMesh`/DNS 线索扩展 |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断器、指标渲染与并发原子热重载，6 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `103,904` | `2,507` (`2.51 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `10,795` | `21,034` (`21.03 µs`) | `42,356` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `36,453` | `6,759` (`6.76 µs`) | `7,167` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `428,499` | `480.4` (`0.48 µs`) | `0` | `0` | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `167,758` | `1,404` (`1.40 µs`) | `3,072` | `1` | `RenderMetrics(st)` 序列化全部 **13 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `8,680` | `25,035` (`25.04 µs`) | `42,311` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |

### 3.5 `internal/forge`（离线 OpenAPI 3.0 与路由清单场景编译，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,203` | `182,774` (`182.77 µs`) | `50,537` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `241` | `1,066,735` (`1.07 ms`) | `267,573` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `454` | `556,243` (`556.24 µs`) | `144,160` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `210,308` | `1,161` (`1.16 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `81,356` | `2,537` (`2.54 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,536` | `150,813` (`150.81 µs`) | `26,413` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `795` | `321,334` (`321.33 µs`) | `19,171` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `69,180` | `3,480` (`3.48 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `283` | `834,230` (`834.23 µs`) | `257,048` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 4 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `229` | `1,075,508` (`1.08 ms`) | `291,872` | `2,472` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 7 项离线发布前联检 |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `627,891` | `371.1` (`0.37 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `42,681` | `5,935` (`5.94 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `525,100` | `462.0` (`0.46 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `3,338` | `79,857` (`79.86 µs`) | `21,404` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `373,872` | `560.1` (`0.56 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `51,270` | `4,411` (`4.41 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `4,988` | `42,508` (`42.51 µs`) | `1,152` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.11 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）*(v4.0.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` *(v4.0.0)* | `54,332` | `4,254` (`4.25 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` *(v4.0.0)* | `4,795,872` | **`58.50`** (`0.06 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.12 `internal/forensics`（离线双格式 JSONL/OCSF 流式解析与 MITRE 映射，1 项）*(v4.0.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` *(v4.0.0)* | `159` | `1,461,524` (`1.46 ms`) | **`32.48 MB/s`** | `703,432` | `7,989` | 32 场混合 native JSONL + OCSF `2004` 战役（128 条含 HTTP/AI 网关/SSH HASSH/DNS 金丝雀记录）全量流式解析、9 项 ATT&CK 映射、Worker 归因、IOC 归一化与 ADCR 聚合 |

### 3.13 12 包 39 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `991.1 ns/op` (`13 allocs`) | `SceneCompile`: `93.38 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot`: `882.9 ns/op` (`2 allocs`) | `StoreSnapshot`: `30.61 µs/op` |
| `internal/site` *(v4.0.0 +1)* | `5` | `SiteServeDotEnv`: `17.10 µs/op` | `SiteServeAPISecretRotate`: `105.72 µs/op`（`SiteAIGateway`: `67.38 µs/op`） |
| `internal/edge` | `6` | `EdgeBreakerAllowDivert`: **`480.4 ns/op` (`0 B/op`, `0 allocs`)** | `EdgeProxyReloadConcurrent`: `25.04 µs/op` |
| `internal/forge` | `3` | `ForgeParseOpenAPI3`: `182.77 µs/op` | `ForgeCompileOpenAPI3`: `1.07 ms/op` |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `1.16 µs/op` (`3 allocs`) | `SSHComputeHASSH`: `2.54 µs/op` |
| `internal/bridge` | `5` | `BridgeMinCut`: `3.48 µs/op` | `BridgePreflightDir`: `1.08 ms/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `371.1 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.94 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `462.0 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `79.86 µs/op` |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `560.1 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `42.51 µs/op` |
| `internal/federation` *(v4.0.0 新增)* | `2` | **`FederationMerge`: `58.50 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.25 µs/op` |
| `internal/forensics` *(v4.0.0 新增)* | `1` | `ForensicsAnalyze` (32 战役流): **`32.48 MB/s`** | `ForensicsAnalyze`: `1.46 ms/op` |
| **合计（12 包）** | **`39`** | 联邦合并与熔断核心热路径 `0 allocs`、线缆解析 `< 1 µs` | 离线编译、预检与 32 战役离线取证均 `~1–1.5 ms` |

---

## 4. `ouroboros-sim v4.0.0` 全开 10 项专项并发回归实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v4.0.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 本地 TCP Redis/PG + UDP DNS + 深度 Git/S3 + 合成 AI 网关/RAG + 双节点 HMAC 联邦，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `784` / `0` | 全程 **0 失败**，`passed == true`（含全 21 通道含 `ChannelAIGateway=21` 回兑与双节点联邦同步） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`（含 S3 跨 `max_depth` 循环翻页与 AI 网关）、零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `156.10 ms` / **`5,022.44 req/s`** | 单机 4 vCPU 全栈（10 项专项全开 + 真实回环 TCP/UDP/双节点 HMAC 联邦 HTTP 同步）超 **5,000 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `18 µs` / `693 µs` / `8,690 µs` / `13,597 µs` / `23,119 µs` | 中位响应 **0.693 ms**，P99 `13.60 ms`（叠加本地 TCP/UDP/双节点联邦实网同步） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `3.75 MiB` (`3,936,968 B`) / `68.72 MiB` / `20.21 MiB` / `18,267` | 784 请求 + 48 场 TCP/UDP 会话 + 双节点联邦同步后活跃堆仅 **3.75 MiB** |
| **全开 10 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / `diag_flows_passed` / `cloud_checks_passed` / `redis_checks_passed` / `pg_checks_passed` / `dns_checks_passed` / `labyrinth_checks_passed` / **`ai_gateway_checks_passed`** / **`federation_checks_passed`** | `96/96` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / **`16/16`** / **`16/16`** | 全部 10 项专项校验（含 5 条合成 AI 网关/RAG 路由 + `ChannelAIGateway=21` 跨 Worker 兑现 + 双节点 HMAC 推送 Node A L4 → Node B `federated:true` 即时生效）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `770,406 µs` (`770.41 ms`) / `2,673,880 B` (`2.55 MiB`) | 平均每请求 CPU 执行 `983 µs`、出口约 `3.33 KiB`（含认知摩擦逐级扩展 Runbook 响应） |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `11,177,427` tokens / **`3,354.96×`** | 攻击方估算 Token 突破 **1,117 万**，纯内存无 Tarpit 基线达成 **3,354.96 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `288` | `honeytoken_issued` | `low` | `400` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `400` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `288` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `176` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `176` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `64` |
| **合计载体演练** | **`448`** | `deep_loop_engaged` | `critical` | `32` |

> 相比 v3.3.0，v4.0.0 全开 `-ai-gateway=true -federation=true` 后每场战役新增 5 条合成 AI 网关/RAG 交互（`GET /v1/models`、`POST /v1/chat/completions`、`GET /v1/files`、`GET /api/v1/rag/collections`、`POST /api/v1/rag/search` + `ChannelAIGateway = 21` 跨 Worker 兑现）以及真实 loopback 双节点 HMAC 联邦 L4 同步验证：`total_requests` 从 `672` 增至 `784`、`carriers_exercised` 从 `416` 增至 `448`、`honeytoken_issued`/`redeemed` 从 `368` 增至 `400`、`recon_lure_hit` 从 `208` 增至 `288`、`total_est_tokens` 从 `8.87M` 跃升至 **`11.18M`**（提升 `+26.0%`），同时活跃堆仅 `3.75 MiB`、吞吐仍超 `5,000 req/s`。

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **多节点联邦裁决合并真正零堆分配（`58.50 ns/op, 0 B/op, 0 allocs/op`）与微秒级 HMAC 验签（`4.25 µs/op`）**：
   `internal/federation` 的 `PeerVerdictTable` 采用 8192 槽侵入式双向链表 + 哈希表原地更新，实测 **`BenchmarkFederationMerge-4` 仅 `58.50 ns/op`、`0 B/op`、`0 allocs/op`**；8 条裁决批量信封的 `SignBody` + 恒定时间 `VerifySignature` 仅需 **`4.25 µs/op`**（`1,104 B/op`），单核每秒可处理超过 `23 万` 批签名验签或 `1,700 万` 次表合并。
2. **离线全链路取证流式吞吐达 `32.48 MB/s`**：
   `BenchmarkForensicsAnalyze-4` 对 32 场混合 native JSONL + OCSF `2004` 战役（128 条跨协议记录）完成全量解析、9 项 MITRE ATT&CK 映射、Worker 关联矩阵、IOC 提取与 ADCR 计算仅需 **`1.46 ms/op`（`32.48 MB/s`）**；按此吞吐估算，分析 `100 MiB` 离线归档日志仅需约 **3 秒**，且流式有界内存严格受 `MaxCampaigns = 4096` / `MaxIOCs = 8192` / `MaxTimelinePerCampaign = 256` 约束。
3. **合成内部 AI 网关 / RAG 零真实推理微秒级响应（`67.38 µs/op`）**：
   `BenchmarkSiteAIGateway-4`（`POST /v1/chat/completions` 含 32 KiB 请求体解析、`ChannelAIGateway=21` 令牌签发、按 `FrictionLevel` 扩展 Runbook/`OrgMesh`/DNS 金丝雀与 `RecordFrictionInflation` 记账）实测仅 **`67.38 µs/op`**，比调用真实 70B LLM 推理（数百毫秒至数秒）快 **4–5 个数量级**，且 100% 免疫防御侧 DoW 算力消耗与 Prompt Injection 反控。
4. **49 族 OpenMetrics 观测面轻量化 34.7× 加速（`882.9 ns/op, 2 allocs/op`）**：
   即使在 v4.0.0 扩展至 **49 指标族 / 55 条固定序列**（新增 AI 网关探测、认知摩擦膨胀 Token、联邦裁决同步与活跃计数），`Store.MetricsSnapshot()` 相比全量 `Store.Snapshot()`（`30,609 ns/op`, `45,638 B/op`, `149 allocs/op`）依然实现延迟下降 **34.7×**、堆分配字节下降 **178.3×**、分配对象数下降 **74.5×**；配合 Edge `BenchmarkEdgeRenderMetrics`（`1,404 ns/op, 1 alloc/op`）与 `BenchmarkEdgeBreakerAllowDivert`（`480.4 ns/op, 0 B/op, 0 allocs/op`），观测与熔断路径几乎零开销。
5. **亚微秒线缆解析与常数内存上界**：
   Redis `ReadCommand`（`371.1 ns/op`）、PostgreSQL `ReadStartup`（`462.0 ns/op`）、DNS `ParseQuery`（`560.1 ns/op`）与跨宽限纪元 `EpochWindowVerify`（`991.1 ns/op`）全部维持亚微秒级；`ouroboros-sim v4.0.0` 784 请求全开 10 项专项后活跃堆稳定在 **`3.75 MiB`**。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配熔断** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.51 µs` + `EdgeBreakerAllowDivert` `0.48 µs` = **`2.99 µs`** | 占 `50 ms` 预算的 **0.006%**；线性时间 RE2 与零分配熔断绝不构成瓶颈 |
| **Console 实时裁决（含本地 + 联邦合并）** | `-verdict-timeout 50ms` 硬超时 Fail-Open | `StoreVerdictForIP` **`1.99 µs`**（叠加联邦合并仅增 ~`0.18 µs`；SSE 预热命中缓存后零 RPC） | 引擎侧纯计算仅占 `50 ms` 超时预算的 **0.004%**，跨节点联邦免疫零延迟拖累 |
| **跨节点 HMAC 联邦同步** | 亚秒级跨集群免疫（`DefaultPushInterval = 250ms`） | `FederationSignVerify` `4.25 µs`（8 条批量）+ `FederationMerge` **`58.50 ns`**（0 分配） | 密码学验签与有界合并开销不足 `5 µs`，单节点轻松承接高并发全互联联邦批次 |
| **全协议与 AI 网关合成 vs 两阶段 Tarpit** | 浅层 `depth < 2`：`[lo, lo + span/4]`；深层 `depth >= 2`：`[150 ms, 900 ms..15 s]` | `DNSHandlePacket` `4.41 µs`、`RedisRoundTrip` `5.94 µs`、`DotEnv` `17.10 µs`、`CloudIMDS` `23.47 µs`、`GraphQL` `58.71 µs`、**`SiteAIGateway` `67.38 µs`**、`PGRoundTrip` `79.86 µs`、`APISecretRotate` `105.72 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–4 个数量级**；超 **99.9%** 挂钟拖延在锁外 `time.Timer` 完成 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v4.0.0` 实测 `total_est_tokens = 11.18M`、`avg_est_adcr = 3,354.96×`（CPU `770.41 ms` + 出口 `2.55 MiB`） | 零防守侧 LLM 达成三千三百倍以上成本剪刀差，认知摩擦 L0–L3 与 AI 网关/S3 迷宫协同放大对手预算消耗 |
| **离线取证与 CI 发布前闸门** | 单次 CI 门禁 `< 5 s`；离线日志复盘秒级完成 | `BridgeCompileFull` `0.83 ms` + `BridgePreflightDir` `1.08 ms` + `ForensicsAnalyze` `1.46 ms`（`32.48 MB/s`）+ `ouroboros-sim` `156.10 ms` = **`~159.5 ms`** | 全套离线编译 + 7 项预检 + 离线取证 + 784 请求全开 10 项并发回归总计不足 **0.16 秒** |

---

## 7. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦自适应引擎、合成 AI 网关/RAG 与离线 ATT&CK 取证引擎完整规范详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议诱捕完整规范详见 [数据面协议诱捕手册](data-decoys.md)。
- 原生 OpenMetrics **49 Core (55 序列) + 13 Edge (13 序列) = 62 指标族 / 68 序列**、**18 条 Prometheus 告警**与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 **16 个原生 Go `func Fuzz*`（跨 12 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **22/22 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
- `ouroboros-bridge` 治理退场、Preflight 离线联检与 `ouroboros-sim v4.0.0` 详解详见 [Bridge 与 Sim 指南](bridge.md)。
