# Ouroboros v4.1.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v4.1.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**23/23 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 13 个核心包、43 项 Go 微基准（`bench_test.go`）实测结果**（v4.1.0 新增 `internal/smtpdecoy` 2 项、`internal/edge/BenchmarkEdgeSelectDecoy` 与 `internal/forge/BenchmarkForgeCompileHAR`，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v4.1.0` 全开 11 项专项（跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PostgreSQL + UDP DNS OOB + 深度 Git/S3 循环迷宫 + 合成 AI 网关/RAG + 双节点 HMAC 联邦裁决同步 + ESMTP/SMTP 凭据与邮件黑洞诱捕）并发回归与 `CampaignMeter`（`ADCR`）实测数据**；
4. **内存有界性与零/极低分配关键路径分析**（含 `BenchmarkEdgeSelectDecoy` `18.03 ns/op, 0 allocs`、`BenchmarkFederationMerge` `52.46 ns/op, 0 allocs`、`BenchmarkSMTPReadLine` `399.6 ns/op, 1 alloc` 与 `BenchmarkEdgeBreakerAllowDivert` `447.7 ns/op, 0 allocs`）；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge 多诱饵池与 Fail-Open `<50ms`、HMAC 联邦微秒级验签合并、离线取证流吞吐与全协议/Tarpit 阶梯）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 `v4.1.0` 代码真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v4.1.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
| **Go 工具链** | `go version go1.24.3 linux/amd64` | `go version` |
| **操作系统与内核** | `Linux 6.18.65 x86_64` | `uname -srm` |
| **CPU 型号** | `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`（x86\_64，KVM 全虚拟化） | `lscpu` |
| **CPU 拓扑与并发度** | `4` vCPU（1 Socket × 4 Cores × 1 Thread/Core，`GOMAXPROCS=4`） | `lscpu` |
| **CPU 缓存层次** | L1d `96 KiB` (×2)、L1i `64 KiB` (×2)、L2 `4 MiB` (×2)、L3 `260 MiB` (×1) | `lscpu` |
| **系统内存** | `15 GiB` RAM（可用约 `14 GiB`，Swap `8.0 GiB` 未使用） | `free -h` |

---

## 2. 可复现基准执行命令

在仓库根目录执行以下命令即可 100% 复现本文档全部测试数据（全部微基准均强制 `b.ReportAllocs()`、零外网、零 `time.Sleep`）：

```bash
# 1. 采集硬件与 Go 工具链元数据
go version
uname -srm
lscpu | head -n 24
free -h

# 2. 执行全部 13 包 43 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...

# 3. 执行 ouroboros-sim v4.1.0 全栈 11 项专项（含 ESMTP/SMTP 凭据与邮件黑洞）并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true \
  -redis=true -pg=true -dns=true -labyrinth=true \
  -ai-gateway=true -federation=true -smtp=true -json
```

---

## 3. 13 包 43 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms ./...`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、22 通道多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `3,337` | `69,762` (`69.76 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `47,895` | `4,816` (`4.82 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `111,180` | `2,018` (`2.02 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `226,402` | `1,005` (`1.01 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决与 50 指标族聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `88,582` | `2,423` (`2.42 µs`) | `674` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + 256 槽变更环 + 认知摩擦计量 + `CampaignMeter` 记账） |
| `BenchmarkStoreSnapshot-4` | `9,285` | `31,638` (`31.64 µs`) | `45,639` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `125,166` | `1,867` (`1.87 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `310,198` | `880.9` (`0.88 µs`) | `256` | `2` | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` **50 指标族（56 序列）**采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL、多云 IMDS 与合成 AI 网关，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `13,270` | `17,680` (`17.68 µs`) | `15,266` | `91` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + `REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST`/`SMTP_URL` + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,425` | `112,725` (`112.73 µs`) | `67,896` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,449` | `63,046` (`63.05 µs`) | `30,992` | `442` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `22,335` (`22.34 µs`) | `13,388` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` | `3,154` | `67,046` (`67.05 µs`) | `30,335` | `590` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦 Runbook/`OrgMesh`/DNS 线索扩展 |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断与一致性哈希、15 族指标与并发热重载，7 项）*(v4.1.0 新增 1 项)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `95,325` | `2,524` (`2.52 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `11,839` | `20,893` (`20.89 µs`) | `42,350` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `35,035` | `6,930` (`6.93 µs`) | `7,165` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `454,746` | **`447.7`** (`0.45 µs`) | **`0`** | **`0`** | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `111,709` | `2,135` (`2.14 µs`) | `4,096` | **`1`** | `RenderMetrics(st)` 序列化全部 **15 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `9,042` | `22,577` (`22.58 µs`) | `42,315` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |
| `BenchmarkEdgeSelectDecoy-4` *(v4.1.0)* | `13,363,587` | **`18.03`** (`0.02 µs`) | **`0`** | **`0`** | 16 节点诱饵池下 64 个混合 IPv4/IPv6 地址执行无锁 FNV-1a + Jump Consistent Hash `SelectDecoyIndex`——**零堆分配** |

### 3.5 `internal/forge`（离线 OpenAPI 3.0、路由清单与 HAR 1.2 场景编译，4 项）*(v4.1.0 新增 1 项)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,346` | `176,197` (`176.20 µs`) | `50,568` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `241` | `954,711` (`954.71 µs`) | `267,427` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `460` | `513,558` (`513.56 µs`) | `144,666` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |
| `BenchmarkForgeCompileHAR-4` *(v4.1.0)* | `321` | `732,142` (`732.14 µs`) | `198,269` | `3,766` | HAR 1.2 抓包（`sample.har`）→ 零密钥剥离 + 纯词法 `{id}` 路径归一化 + OpSec 净化 + `scene.Compile()` 强检全流程 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `251,341` | `1,105` (`1.11 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `83,112` | `2,547` (`2.55 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 8 项 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,483` | `160,745` (`160.75 µs`) | `26,413` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `784` | `284,768` (`284.77 µs`) | `19,030` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `69,841` | `3,314` (`3.31 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `292` | `835,582` (`835.58 µs`) | `256,982` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `218` | `998,855` (`998.86 µs`) | `292,799` | `2,476` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 **8 项**离线发布前联检（含 `federation_mesh_optional`） |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `647,991` | **`357.0`** (`0.36 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `39,778` | `5,943` (`5.94 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `504,432` | **`440.6`** (`0.44 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `3,169` | `81,943` (`81.94 µs`) | `21,426` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `441,418` | **`549.8`** (`0.55 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `51,445` | `4,277` (`4.28 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `5,206` | `40,837` (`40.84 µs`) | `1,152` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.11 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` | `54,854` | `4,353` (`4.35 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` | `4,953,906` | **`52.46`** (`0.05 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.12 `internal/forensics`（离线双格式 JSONL/OCSF 流式解析与 10 项 MITRE 映射，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` | `164` | `1,399,310` (`1.40 ms`) | **`33.93 MB/s`** | `703,462` | `7,989` | 32 场混合 native JSONL + OCSF `2004` 战役（含 HTTP/AI 网关/SSH HASSH/DNS 金丝雀/SMTP 记录）全量流式解析、10 项 ATT&CK 映射、Worker 归因、IOC 归一化与 ADCR 聚合 |

### 3.13 `internal/smtpdecoy`（RFC 5321/4954 有界命令行解析与回环 TCP 往返，2 项）*(v4.1.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSMTPReadLine-4` *(v4.1.0)* | `558,568` | **`399.6`** (`0.40 µs`) | `96` | **`1`** | `ReadLine` + `ParseCommand` 栈上 `[256]byte` 缓冲有界解析 `AUTH PLAIN <base64>\r\n`（`MaxLineBytes=2048`，拒绝裸 CR/NUL 控制字节） |
| `BenchmarkSMTPRoundTrip-4` *(v4.1.0)* | `40,965` | **`5,694`** (`5.69 µs`) | `54` | **`3`** | 真实回环 TCP（`127.0.0.1:0`）`NOOP` → `250 2.0.0 Ok` 完整诱捕监听往返（无延迟基线） |

### 3.14 13 包 43 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `1,005 ns/op` (`13 allocs`) | `SceneCompile`: `69.76 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot`: `880.9 ns/op` (`2 allocs`) | `StoreSnapshot`: `31.64 µs/op` |
| `internal/site` | `5` | `SiteServeDotEnv`: `17.68 µs/op` | `SiteServeAPISecretRotate`: `112.73 µs/op`（`SiteAIGateway`: `67.05 µs/op`） |
| `internal/edge` *(v4.1.0 +1)* | `7` | **`EdgeSelectDecoy`: `18.03 ns/op` (`0 B/op`, `0 allocs`)**；`BreakerAllowDivert`: `447.7 ns/op` (`0 allocs`) | `EdgeProxyReloadConcurrent`: `22.58 µs/op` |
| `internal/forge` *(v4.1.0 +1)* | `4` | `ForgeParseOpenAPI3`: `176.20 µs/op` | `ForgeCompileOpenAPI3`: `954.71 µs/op`（**`CompileHAR`**: `732.14 µs/op`） |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `1.11 µs/op` (`3 allocs`) | `SSHComputeHASSH`: `2.55 µs/op` |
| `internal/bridge` | `5` | `BridgeMinCut`: `3.31 µs/op` | `BridgePreflightDir` (8 项): `998.86 µs/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `357.0 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.94 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `440.6 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `81.94 µs/op` |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `549.8 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `40.84 µs/op` |
| `internal/federation` | `2` | **`FederationMerge`: `52.46 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.35 µs/op` |
| `internal/forensics` | `1` | `ForensicsAnalyze` (32 战役流): **`33.93 MB/s`** | `ForensicsAnalyze`: `1.40 ms/op` |
| `internal/smtpdecoy` *(v4.1.0 新增)* | `2` | **`SMTPReadLine`: `399.6 ns/op` (`96 B/op`, `1 alloc`)** | `SMTPRoundTrip` (TCP): `5.69 µs/op` (`3 allocs`) |
| **合计（13 包）** | **`43`** | 一致性哈希、联邦合并与熔断核心热路径 `0 allocs`、线缆解析 `< 1 µs` | 离线编译、8 项预检与 32 战役离线取证均 `~0.7–1.4 ms` |

---

## 4. `ouroboros-sim v4.1.0` 全开 11 项专项并发回归实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -smtp=true -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v4.1.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 本地 TCP Redis/PG/SMTP + UDP DNS + 深度 Git/S3 + 合成 AI 网关/RAG + 双节点 HMAC 联邦，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `800` / `0` | 全程 **0 失败**，`passed == true`（含全 22 通道含 `ChannelSMTP=22` 回兑与双节点联邦同步） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`（含 S3 跨 `max_depth` 循环翻页与 AI 网关）、零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `155.69 ms` / **`5,138.51 req/s`** | 单机 4 vCPU 全栈（11 项专项全开 + 真实回环 TCP/UDP/双节点 HMAC 联邦 HTTP 同步）超 **5,100 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `17 µs` / `663 µs` / `8,363 µs` / `12,372 µs` / `15,760 µs` | 中位响应 **0.663 ms**，P99 `12.37 ms`（叠加本地 TCP Redis/PG/SMTP、UDP DNS 与双节点联邦实网同步） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `4.96 MiB` (`5,203,360 B`) / `72.78 MiB` / `24.21 MiB` / `27,841` | 800 请求 + 64 场本地 TCP/UDP 会话 + 双节点联邦同步后活跃堆仅 **4.96 MiB** |
| **全开 11 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / `diag_flows_passed` / `cloud_checks_passed` / `redis_checks_passed` / `pg_checks_passed` / `dns_checks_passed` / `labyrinth_checks_passed` / `ai_gateway_checks_passed` / `federation_checks_passed` / **`smtp_checks_passed`** | `96/96` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / `16/16` / **`16/16`** | 全部 11 项专项校验（新增 `/.env` `SMTP_URL` → TCP `EHLO`/`AUTH PLAIN`/`VRFY`/`MAIL`/`RCPT`/`DATA`/`QUIT` → `ChannelSMTP=22` HTTP `GET /api/v1/services` 回兑 `200 OK`）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `818,904 µs` (`818.90 ms`) / `2,890,583 B` (`2.76 MiB`) | 平均每请求 CPU 执行 `1,024 µs`、出口约 `3.53 KiB`（含认知摩擦逐级扩展 Runbook 响应） |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `12,027,291` tokens / **`3,341.34×`** | 攻击方估算 Token 突破 **1,202 万**，纯内存无 Tarpit 基线达成 **3,341.34 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `304` | `honeytoken_issued` | `low` | `432` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `432` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `288` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `208` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `176` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `80` |
| **合计载体演练** | **`464`** | `deep_loop_engaged` | `critical` | `32` |

> 相比 v4.0.0，v4.1.0 全开 `-smtp=true` 后每场战役新增完整本地 TCP ESMTP/SMTP 凭据诱捕与黑洞接收闭环（`/.env` `SMTP_URL` → `EHLO` / `AUTH PLAIN` / `VRFY` 签发 `ChannelSMTP=22` / `MAIL` / `RCPT` / `DATA` / `QUIT` → HTTP 异源 Worker 回兑 `200 OK`）：`total_requests` 从 `784` 增至 `800`、`carriers_exercised` 从 `448` 增至 `464`、`honeytoken_issued`/`redeemed` 从 `400` 增至 `432`、`multi_worker_correlation` 从 `176` 增至 `208`、`exploit_probe_captured` 从 `64` 增至 `80`、`total_est_tokens` 从 `11.18M` 跃升至 **`12.03M`**（提升 `+7.6%`），同时活跃堆仅 `4.96 MiB`、吞吐仍超 **`5,138 req/s`**。

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **三项核心热路径实现真正零堆分配（`0 B/op, 0 allocs/op`）**：
   - **Edge 16 节点多诱饵一致性哈希（`BenchmarkEdgeSelectDecoy-4`）**：基于 FNV-1a 64-bit + Jump Consistent Hash 维持战役粘性，实测 **`18.03 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可执行超 `5,500 万` 次选路；
   - **多节点联邦裁决表合并（`BenchmarkFederationMerge-4`）**：8192 槽侵入式双向链表原地更新，实测 **`52.46 ns/op`、`0 B/op`、`0 allocs/op`**；8 条批量信封 `SignBody` + 恒定时间 `VerifySignature` 仅需 **`4.35 µs/op`**；
   - **Edge 300s 滑动窗口熔断器（`BenchmarkEdgeBreakerAllowDivert-4`）**：实测 **`447.7 ns/op`、`0 B/op`、`0 allocs/op`**。
2. **全协议亚微秒线缆解析与 1-alloc SMTP 帧读入**：
   `internal/smtpdecoy` 采用栈上 `[256]byte` 缓冲与状态机零存储 `DATA` 黑洞，实测 **`BenchmarkSMTPReadLine-4` 仅 `399.6 ns/op`、`96 B/op`、`1 alloc/op`**，真实回环 TCP `BenchmarkSMTPRoundTrip-4` 仅 **`5.69 µs/op`、`54 B/op`、`3 allocs/op`**；与 Redis `ReadCommand`（`357.0 ns/op`）、PostgreSQL `ReadStartup`（`440.6 ns/op`）、DNS `ParseQuery`（`549.8 ns/op`）共同维持亚微秒线缆解析基线。
3. **50 族 Core + 15 族 Edge = 65 族 OpenMetrics 观测面极致轻量化**：
   在 v4.1.0 扩展至 **50 Core 族 / 56 条序列**后，`Store.MetricsSnapshot()`（**`880.9 ns/op`, `256 B/op`, `2 allocs/op`**）相比全量 `Store.Snapshot()`（`31,638 ns/op`, `45,639 B/op`, `149 allocs/op`）实现延迟下降 **35.9×**、堆分配字节下降 **178.3×**、分配对象数下降 **74.5×**；`Edge RenderMetrics` 覆盖全部 **15 族 / 15 序列**仅 **`2.14 µs/op`, `4,096 B/op`, `1 alloc/op`**。
4. **离线 HAR 1.2 编译与 10 项 ATT&CK 流式取证吞吐**：
   `BenchmarkForgeCompileHAR-4` 完成 HAR 1.2 零密钥剥离、纯词法 `{id}` 路径归一化、OpSec 净化与 `scene.Compile()` 强检仅需 **`732.14 µs/op`**；`BenchmarkForensicsAnalyze-4` 覆盖全部 **10 项 MITRE ATT&CK**（含新增 `T1071.003`）吞吐达 **`33.93 MB/s`**（`1.40 ms/op`），分析 `100 MiB` 离线归档日志仅需约 **3 秒**。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配熔断 + 一致性哈希** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.52 µs` + `EdgeBreakerAllowDivert` `0.45 µs` + **`EdgeSelectDecoy` `0.02 µs`** = **`2.99 µs`** | 占 `50 ms` 预算的 **0.006%**；16 节点多诱饵高可用池选路几乎零成本 |
| **Console 实时裁决（含本地 + 联邦合并）** | `-verdict-timeout 50ms` 硬超时 Fail-Open | `StoreVerdictForIP` **`1.87 µs`**（SSE 预热命中缓存后零 RPC） | 引擎侧纯计算仅占 `50 ms` 超时预算的 **0.004%**，跨节点联邦免疫零延迟拖累 |
| **跨节点 HMAC 联邦同步** | 亚秒级跨集群免疫（`DefaultPushInterval = 250ms`） | `FederationSignVerify` `4.35 µs`（8 条批量）+ `FederationMerge` **`52.46 ns`**（0 分配） | 密码学验签与有界合并开销不足 `4.5 µs`，单节点轻松承接高并发全互联联邦批次 |
| **全协议与 AI 网关合成 vs 自适应 Tarpit** | Core 两阶段 Tarpit `[150 ms, 900 ms..15 s]`；Edge L3/L4 分流 Tarpit `[0..5 s]` | `DNSHandlePacket` `4.28 µs`、**`SMTPRoundTrip` `5.69 µs`**、`RedisRoundTrip` `5.94 µs`、`DotEnv` `17.68 µs`、`CloudIMDS` `22.34 µs`、`GraphQL` `63.05 µs`、`SiteAIGateway` `67.05 µs`、`PGRoundTrip` `81.94 µs`、`APISecretRotate` `112.73 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–4 个数量级**；超 **99.9%** 挂钟拖延在锁外 `time.Timer` 完成且客户端断连即刻取消 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v4.1.0` 实测 `total_est_tokens = 12.03M`、`avg_est_adcr = 3,341.34×`（CPU `818.90 ms` + 出口 `2.76 MiB`） | 零防守侧 LLM 达成三千三百倍以上成本剪刀差，认知摩擦 L0–L3 与全协议诱捕协同放大对手预算消耗 |
| **离线编译、8 项预检、取证与 CI 回归门禁** | 单次 CI 门禁 `< 5 s`；离线日志复盘秒级完成 | `ForgeCompileHAR` `0.73 ms` + `BridgeCompileFull` `0.84 ms` + `BridgePreflightDir` `1.00 ms` + `ForensicsAnalyze` `1.40 ms`（`33.93 MB/s`）+ `ouroboros-sim` `155.69 ms` = **`~159.7 ms`** | 全套离线编译 + 8 项预检 + 10 项 ATT&CK 离线取证 + 800 请求全开 11 项并发回归总计不足 **0.16 秒** |

---

## 7. 相关文档

- Redis RESP2/RESP3、PostgreSQL v3.0 与 **RFC 5321/4954 ESMTP/SMTP 凭据与邮件黑洞诱捕**完整规范详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应引擎、合成 AI 网关/RAG 与 **10 项 MITRE ATT&CK 离线取证**完整规范详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 多诱饵一致性哈希高可用池、L3/L4 自适应分流 Tarpit 与 **15 族 Edge OpenMetrics** 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式摄入（含 HAR 1.2 / Access Log）与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑编译、**8 项 `preflight`** 与 `ouroboros-sim v4.1.0` 详见 [Bridge 与 Sim 指南](bridge.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 原生 OpenMetrics **50 Core (56 序列) + 15 Edge (15 序列) = 65 指标族 / 71 序列**、**20 条 Prometheus 告警**与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 **18 个原生 Go `func Fuzz*`（跨 13 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **23/23 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
