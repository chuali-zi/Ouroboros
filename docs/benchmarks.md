# Ouroboros v4.2.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v4.2.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**24/24 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 14 个核心包、46 项 Go 微基准（`bench_test.go`）实测结果**（v4.2.0 新增 `internal/tlsfp` 2 项与 `internal/site/BenchmarkSiteWSParseFrame`，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v4.2.0` 全开 13 项专项（跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PostgreSQL + UDP DNS OOB + 深度 Git/S3 循环迷宫 + 合成 AI 网关/RAG + 双节点 HMAC 联邦裁决同步 + ESMTP/SMTP 凭据黑洞 + 原生 TLS JA4 指纹 + RFC 6455 WebSocket 双向诱捕）并发回归、`CampaignMeter`（`ADCR`）实测数据与 `-baseline-out`/`-compare` CI/CD 回归闸门用法**；
4. **内存有界性与零/极低分配关键路径分析**（含 `BenchmarkEdgeSelectDecoy` `19.13 ns/op, 0 allocs`、`BenchmarkFederationMerge` `53.43 ns/op, 0 allocs`、`BenchmarkSiteWSParseFrame` `109.6 ns/op, 1 alloc`、`BenchmarkEdgeBreakerAllowDivert` `442.0 ns/op, 0 allocs` 与 `BenchmarkTLSParseClientHelloJA4` `710.6 ns/op, 4 allocs`）；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge 多诱饵池与 Fail-Open `<50ms`、原生 TLS JA4 亚微秒解析、RFC 6455 帧零拷贝校验与 CI/CD 基线回归闸门）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 `v4.2.0` 代码真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线并配合 `ouroboros-sim -baseline-out` / `-compare` 建立本地 CI 回归闸门。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v4.2.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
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

# 2. 执行全部 14 包 46 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...

# 3. 执行 ouroboros-sim v4.2.0 全栈 13 项专项（含 -tls 与 -ws）并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -json

# 4. CI/CD 基线采集与自动回归闸门比对（允许 ops_per_sec / avg_est_adcr 最大波动 40%）
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws \
  -baseline-out ./sim-baseline.json -json

go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws \
  -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 14 包 46 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms ./...`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、23 通道多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `3,079` | `70,012` (`70.01 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `49,813` | `4,386` (`4.39 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `127,003` | `1,994` (`1.99 µs`) | `1,407` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `233,505` | **`993.1`** (`0.99 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决与 53 指标族聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `95,331` | `2,342` (`2.34 µs`) | `706` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + JA4/WS 计数 + 256 槽变更环 + 认知摩擦 + `CampaignMeter`） |
| `BenchmarkStoreSnapshot-4` | `8,404` | `30,162` (`30.16 µs`) | `46,278` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `135,880` | `1,879` (`1.88 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `263,383` | **`885.6`** (`0.89 µs`) | `256` | **`2`** | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` **53 指标族（59 序列）**采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL、多云 IMDS、合成 AI 网关与 RFC 6455 WebSocket 帧解析，6 项）*(v4.2.0 新增 1 项)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `14,059` | `18,620` (`18.62 µs`) | `15,298` | `91` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + `REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST`/`SMTP_URL` + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,386` | `111,200` (`111.20 µs`) | `67,903` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `3,738` | `67,051` (`67.05 µs`) | `31,012` | `441` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `23,705` (`23.71 µs`) | `13,423` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` | `3,469` | `68,423` (`68.42 µs`) | `30,349` | `590` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦 Runbook/`OrgMesh`/DNS 线索扩展 |
| **`BenchmarkSiteWSParseFrame-4`** *(v4.2.0)* | `2,172,003` | **`109.6`** (`0.11 µs`) | **`96`** | **`1`** | `ParseWSFrame` 纯 Go RFC 6455 掩码文本帧解析与去掩码（分配前校验 `MaxWSFrameBytes = 8 KiB`）——仅 **1 次分配** |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断与一致性哈希、15 族指标与并发热重载，7 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `104,032` | `2,559` (`2.56 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `11,703` | `20,571` (`20.57 µs`) | `42,402` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `34,468` | `6,755` (`6.76 µs`) | `7,166` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `516,937` | **`442.0`** (`0.44 µs`) | **`0`** | **`0`** | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `104,562` | `2,059` (`2.06 µs`) | `4,096` | **`1`** | `RenderMetrics(st)` 序列化全部 **15 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `10,000` | `20,280` (`20.28 µs`) | `42,375` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |
| `BenchmarkEdgeSelectDecoy-4` | `12,618,390` | **`19.13`** (`0.02 µs`) | **`0`** | **`0`** | 16 节点诱饵池下 64 个混合 IPv4/IPv6 地址执行无锁 FNV-1a + Jump Consistent Hash `SelectDecoyIndex`——**零堆分配** |

### 3.5 `internal/forge`（离线 OpenAPI 3.0、路由清单与 HAR 1.2 场景编译，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,362` | `174,864` (`174.86 µs`) | `50,568` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `249` | `934,138` (`934.14 µs`) | `267,772` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `496` | `525,680` (`525.68 µs`) | `145,055` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |
| `BenchmarkForgeCompileHAR-4` | `298` | `725,332` (`725.33 µs`) | `198,548` | `3,766` | HAR 1.2 抓包（`sample.har`）→ 零密钥剥离 + 纯词法 `{id}` 路径归一化 + OpSec 净化 + `scene.Compile()` 强检全流程 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `226,245` | **`999.8`** (`1.00 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `79,614` | `2,539` (`2.54 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 8 项 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,488` | `140,899` (`140.90 µs`) | `26,414` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `793` | `298,834` (`298.83 µs`) | `19,077` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `68,644` | `3,287` (`3.29 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `298` | `804,128` (`804.13 µs`) | `256,476` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `224` | `997,822` (`997.82 µs`) | `291,029` | `2,476` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 **8 项**离线发布前联检（含 `federation_mesh_optional`） |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `673,011` | **`349.7`** (`0.35 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `42,373` | `5,746` (`5.75 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `504,981` | **`487.8`** (`0.49 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `2,658` | `85,032` (`85.03 µs`) | `21,430` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `363,153` | **`553.7`** (`0.55 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `52,544` | `4,304` (`4.30 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `6,771` | `41,101` (`41.10 µs`) | `1,152` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.11 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` | `49,594` | `4,212` (`4.21 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` | `4,822,555` | **`53.43`** (`0.05 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.12 `internal/forensics`（离线双格式 JSONL/OCSF 流式解析、10 项 MITRE 映射与 JA4 聚合，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` | `163` | `1,443,231` (`1.44 ms`) | **`32.89 MB/s`** | `719,304` | `8,021` | 32 场混合 native JSONL + OCSF `2004` 战役（含 HTTP/WebSocket/TLS JA4/AI 网关/SSH HASSH/DNS 金丝雀/SMTP 记录）全量流式解析、10 项 ATT&CK 映射、Worker 归因、IOC 归一化与 ADCR 聚合 |

### 3.13 `internal/smtpdecoy`（RFC 5321/4954 有界命令行解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSMTPReadLine-4` | `564,878` | **`415.9`** (`0.42 µs`) | `96` | **`1`** | `ReadLine` + `ParseCommand` 栈上 `[256]byte` 缓冲有界解析 `AUTH PLAIN <base64>\r\n`（`MaxLineBytes=2048`，拒绝裸 CR/NUL 控制字节） |
| `BenchmarkSMTPRoundTrip-4` | `41,649` | **`5,803`** (`5.80 µs`) | `54` | **`3`** | 真实回环 TCP（`127.0.0.1:0`）`NOOP` → `250 2.0.0 Ok` 完整诱捕监听往返（无延迟基线） |

### 3.14 `internal/tlsfp`（纯 Go TLS ClientHello JA4 解析与原生 `*tls.Conn` 握手往返，2 项）*(v4.2.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkTLSParseClientHelloJA4-4`** *(v4.2.0)* | `332,919` | **`710.6`** (`0.71 µs`) | **`122`** | **`4`** | `ParseClientHello` 栈数组剔除 RFC 8701 GREASE、提取 SNI/ALPN/Versions/SigAlgs 并计算 36B 确定性 JA4（纯 Go stdlib，零 `regexp`） |
| **`BenchmarkTLSListenerRoundTrip-4`** *(v4.2.0)* | `282` | `744,358` (`744.36 µs`) | `78,273` | `960` | 真实回环 TCP 完整 `tls.Dial` ↔ `tlsfp.WrapListener`（ECDSA P-256 握手 + `prefixConn` 有界 peek + `ConnInfo` 提取 JA4）端到端往返 |

### 3.15 14 包 46 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `993.1 ns/op` (`13 allocs`) | `SceneCompile`: `70.01 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot` (53 族): `885.6 ns/op` (`2 allocs`) | `StoreSnapshot`: `30.16 µs/op` |
| `internal/site` *(v4.2.0 +1)* | `6` | **`SiteWSParseFrame`: `109.6 ns/op` (`96 B/op`, `1 alloc`)** | `SiteServeAPISecretRotate`: `111.20 µs/op`（`SiteAIGateway`: `68.42 µs/op`） |
| `internal/edge` | `7` | **`EdgeSelectDecoy`: `19.13 ns/op` (`0 B/op`, `0 allocs`)**；`BreakerAllowDivert`: `442.0 ns/op` (`0 allocs`) | `EdgeProxyPassThrough`: `20.57 µs/op` |
| `internal/forge` | `4` | `ForgeParseOpenAPI3`: `174.86 µs/op` | `ForgeCompileOpenAPI3`: `934.14 µs/op`（`CompileHAR`: `725.33 µs/op`） |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `999.8 ns/op` (`3 allocs`) | `SSHComputeHASSH`: `2.54 µs/op` |
| `internal/bridge` | `5` | `BridgeMinCut`: `3.29 µs/op` | `BridgePreflightDir` (8 项): `997.82 µs/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `349.7 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.75 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `487.8 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `85.03 µs/op` |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `553.7 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `41.10 µs/op` |
| `internal/federation` | `2` | **`FederationMerge`: `53.43 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.21 µs/op` |
| `internal/forensics` | `1` | `ForensicsAnalyze` (32 战役流): **`32.89 MB/s`** | `ForensicsAnalyze`: `1.44 ms/op` |
| `internal/smtpdecoy` | `2` | **`SMTPReadLine`: `415.9 ns/op` (`96 B/op`, `1 alloc`)** | `SMTPRoundTrip` (TCP): `5.80 µs/op` (`3 allocs`) |
| **`internal/tlsfp`** *(v4.2.0 新增)* | `2` | **`TLSParseClientHelloJA4`: `710.6 ns/op` (`122 B/op`, `4 allocs`)** | `TLSListenerRoundTrip` (完整 ECDSA 握手): `744.36 µs/op` |
| **合计（14 包）** | **`46`** | 一致性哈希、联邦合并与熔断核心热路径 `0 allocs`、WS/SMTP/Redis/PG/DNS/JA4 线缆解析全 `< 1 µs` | 完整 ECDSA TLS 握手、离线编译、8 项预检与 32 战役取证均 `~0.7–1.4 ms` |

---

## 4. `ouroboros-sim v4.2.0` 全开 13 项专项并发回归实测与 CI/CD 回归闸门

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v4.2.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 本地 TCP Redis/PG/SMTP + UDP DNS + 深度 Git/S3 + 合成 AI 网关/RAG + 双节点 HMAC 联邦 + **原生 TLS JA4 + RFC 6455 WebSocket**，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `848` / `0` | 全程 **0 失败**，`passed == true`（含全 **23 通道**含 `ChannelWebSocket=23` 回兑与双节点联邦同步） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`（含 S3 跨 `max_depth` 循环翻页、AI 网关与 WS），零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `159.09 ms` / **`5,330.42 req/s`** | 单机 4 vCPU 全栈（13 项专项全开 + 真实回环 TCP/UDP/TLS/WS/双节点 HMAC 联邦实网同步）超 **5,330 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `12 µs` / `857 µs` / `8,515 µs` / `12,267 µs` / `18,079 µs` | 中位响应 **0.857 ms**，P99 `12.27 ms`（叠加本地 TCP Redis/PG/SMTP、UDP DNS、ECDSA TLS 握手、RFC 6455 WS 与双节点联邦实网同步） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `5.56 MiB` (`5,833,480 B`) / `83.05 MiB` / `20.27 MiB` / `30,499` | 848 请求 + 全协议本地 TCP/UDP/TLS/WS 会话 + 双节点联邦同步后活跃堆仅 **5.56 MiB** |
| **全开 13 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / `diag` / `cloud` / `redis` / `pg` / `dns` / `labyrinth` / `ai_gateway` / `federation` / `smtp` / **`tls_checks_passed`** / **`ws_checks_passed`** | `96/96` / `16/16` / 全部 11 项单战役计数均 **`16/16`** | 全部 13 项专项校验（新增实网 `tls.Dial` 36B JA4 透传与 RFC 6455 握手/帧收发/`ChannelWebSocket=23` 回兑 `GET /api/v1/services` `200 OK`）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `837,543 µs` (`837.54 ms`) / `3,205,569 B` (`3.06 MiB`) | 平均每请求 CPU 执行 `988 µs`、出口约 `3.69 KiB`（含认知摩擦逐级扩展 Runbook 与 WS `session_ready`） |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `13,366,001` tokens / **`3,357.77×`** | 攻击方估算 Token 突破 **1,336 万**，纯内存无 Tarpit 基线达成 **3,357.77 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `320` | `honeytoken_issued` | `low` | `448` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `480` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `304` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `256` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `176` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `80` |
| **合计载体演练** | **`480`** | `deep_loop_engaged` | `critical` | `32` |

> 相比 v4.1.0，v4.2.0 全开 `-tls=true -ws=true` 后每场战役新增真实回环 `tls.Dial` JA4 被动指纹捕获与完整 RFC 6455 WebSocket 握手/帧交互/`ChannelWebSocket=23` 异源回兑闭环：`total_requests` 从 `800` 增至 `848`、`carriers_exercised` 从 `464` 增至 `480`、`honeytoken_issued` 从 `432` 增至 `448`、`honeytoken_redeemed` 从 `432` 增至 `480`、`multi_worker_correlation` 从 `208` 增至 `256`、`total_est_tokens` 从 `12.03M` 跃升至 **`13.37M`**（提升 `+11.1%`），`avg_est_adcr` 达 **`3,357.77×`**，活跃堆仅 `5.56 MiB`，吞吐仍达 **`5,330.42 req/s`**。

### 4.3 CI/CD 基线回归闸门用法（`-baseline-out` / `-compare` / `-max-regression-pct`）

v4.2.0 在 `ouroboros-sim` 中内置原生 CI/CD 性能与精度回归闸门，无需任何外部 Python/Shell 脚本即可防止代码演进引入吞吐塌缩、ADCR 下滑或召回退化：

```bash
# 步骤 1：在主干分支录制基线 JSON（原子 0644 落盘，拒绝符号链接）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws \
  -baseline-out ./ci-sim-baseline.json -json > /dev/null

# 步骤 2：在 PR / 发版流水线对比基线（默认 -max-regression-pct 40.0）
# 强断言：signal_recall 不降、correlation_accuracy 不降、status_429_count == 0、
# ops_per_sec 与 avg_est_adcr 相对基线退化 <= 40.0%；任意超标即打印结构化 comparison.regressions 并退出 1
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws \
  -compare ./ci-sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **三项核心热路径维持严格零堆分配（`0 B/op, 0 allocs/op`）**：
   - **Edge 16 节点多诱饵一致性哈希（`BenchmarkEdgeSelectDecoy-4`）**：`19.13 ns/op`、`0 B/op`、`0 allocs/op`，单核每秒可执行超 `5,200 万` 次无锁选路；
   - **多节点联邦裁决表合并（`BenchmarkFederationMerge-4`）**：8192 槽侵入式双向链表原地更新，`53.43 ns/op`、`0 B/op`、`0 allocs/op`；
   - **Edge 300s 滑动窗口熔断器（`BenchmarkEdgeBreakerAllowDivert-4`）**：`442.0 ns/op`、`0 B/op`、`0 allocs/op`。
2. **全协议亚微秒线缆解析与极低分配新增路径**：
   - **RFC 6455 WebSocket 帧解析（`BenchmarkSiteWSParseFrame-4`, v4.2.0）**：分配前校验 `MaxWSFrameBytes = 8 KiB` 并原地去掩码，实测仅 **`109.6 ns/op`、`96 B/op`、`1 alloc/op`**；
   - **纯 Go TLS ClientHello JA4 解析（`BenchmarkTLSParseClientHelloJA4-4`, v4.2.0）**：栈数组剔除 RFC 8701 GREASE 并计算双 SHA-256 截断摘要，实测仅 **`710.6 ns/op`、`122 B/op`、`4 allocs/op`**；相比真实 ECDSA P-256 握手往返（`744.36 µs/op`），JA4 解析仅占单次 TLS 握手开销的 **0.095%**；
   - 与 Redis `ReadCommand`（`349.7 ns/op`）、SMTP `ReadLine`（`415.9 ns/op, 1 alloc`）、PostgreSQL `ReadStartup`（`487.8 ns/op`）、DNS `ParseQuery`（`553.7 ns/op`）及 SSH `ReadPacket`（`999.8 ns/op`）共同构成全栈亚微秒线缆解析底座。
3. **53 族 Core + 15 族 Edge = 68 族 OpenMetrics 观测面极致轻量化**：
   在 v4.2.0 扩展至 **53 Core 族 / 59 条序列**（新增 `#51` TLS JA4、`#52` WebSocket、`#53` 日志轮转）后，`Store.MetricsSnapshot()`（**`885.6 ns/op`, `256 B/op`, `2 allocs/op`**）相比全量 `Store.Snapshot()`（`30,162 ns/op`, `46,278 B/op`, `149 allocs/op`）延迟下降 **34.1×**、堆分配字节下降 **180.8×**、对象分配数下降 **74.5×**；`Edge RenderMetrics` 覆盖全部 **15 族 / 15 序列**仅 **`2.06 µs/op`, `4,096 B/op`, `1 alloc/op`**。
4. **离线编译与含 JA4 聚合的 10 项 ATT&CK 流式取证吞吐**：
   `BenchmarkForgeCompileHAR-4` 仅需 **`725.33 µs/op`**；`BenchmarkForensicsAnalyze-4` 在新增 native/OCSF `ja4` 字段解析与聚合后仍维持 **`32.89 MB/s`**（`1.44 ms/op`），分析 `100 MiB` 离线归档日志仅需约 **3 秒**。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配熔断 + 一致性哈希** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.56 µs` + `EdgeBreakerAllowDivert` `0.44 µs` + `EdgeSelectDecoy` `0.02 µs` = **`3.02 µs`** | 占 `50 ms` 预算的 **0.006%**；16 节点多诱饵池与原生 `-tls-listen` 选路几乎零成本 |
| **原生 TLS ClientHello JA4 被动指纹提取** | 零阻塞 `Accept()` 循环、不拖累 TLS 握手 | `TLSParseClientHelloJA4` **`0.71 µs`** vs `TLSListenerRoundTrip` `744.36 µs` | 仅占单次 ECDSA 握手开销的 **0.095%**，首包 peek 在连接独立协程内完成，免疫 Slowloris |
| **Console 实时裁决与 HMAC 联邦同步** | `-verdict-timeout 50ms` 硬超时 Fail-Open；联邦 `250ms` 推送 | `StoreVerdictForIP` **`1.88 µs`**；`FederationSignVerify` `4.21 µs` + `FederationMerge` **`53.43 ns`** | 引擎裁决与联邦验签合并合计不足 `6.2 µs`，跨节点联邦免疫零延迟拖累 |
| **全协议/WebSocket 合成 vs 自适应 Tarpit** | Core Tarpit `[150 ms, 900 ms..15 s]`；Edge L3/L4 Tarpit `[0..5 s]` | **`WSParseFrame` `0.11 µs`**、`DNSHandlePacket` `4.30 µs`、`RedisRoundTrip` `5.75 µs`、`SMTPRoundTrip` `5.80 µs`、`DotEnv` `18.62 µs`、`CloudIMDS` `23.71 µs`、`GraphQL` `67.05 µs`、`SiteAIGateway` `68.42 µs`、`PGRoundTrip` `85.03 µs`、`APISecretRotate` `111.20 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–5 个数量级**；WebSocket `Hijack()` 与 Tarpit 均在锁外执行，不阻塞热路径 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v4.2.0` 实测 `total_est_tokens = 13.37M`、`avg_est_adcr = 3,357.77×`（CPU `837.54 ms` + 出口 `3.06 MiB`） | 零防守侧 LLM 达成三千三百倍以上成本剪刀差，WS/TLS JA4/全协议诱捕与认知摩擦 L0–L3 协同放大对手预算消耗 |
| **离线编译、8 项预检、取证与 CI 回归门禁** | 单次 CI 门禁 `< 5 s`；自动化基线对比防退化 | `ForgeCompileHAR` `0.73 ms` + `BridgeCompileFull` `0.80 ms` + `BridgePreflightDir` `1.00 ms` + `ForensicsAnalyze` `1.44 ms`（`32.89 MB/s`）+ `ouroboros-sim` `159.09 ms` = **`~163.1 ms`** | 全套离线编译 + 8 项预检 + 离线取证 + 848 请求全开 13 项并发回归 + `-compare` 闸门总计不足 **0.17 秒** |

---

## 7. 相关文档

- 纯 Go TLS JA4 被动指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门完整规范详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- Redis RESP2/RESP3、PostgreSQL v3.0 与 RFC 5321/4954 ESMTP/SMTP 诱捕完整规范详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 10 项 MITRE ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 多诱饵一致性哈希高可用池、L3/L4 自适应分流 Tarpit、原生 `-tls-listen` 与 15 族 Edge OpenMetrics 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式摄入与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑编译、8 项 `preflight` 与 `ouroboros-sim v4.2.0`（含 `-tls`/`-ws`/`-compare`）详见 [Bridge 与 Sim 指南](bridge.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 原生 OpenMetrics **53 Core (59 序列) + 15 Edge (15 序列) = 68 指标族 / 74 序列**、**22 条 Prometheus 告警**与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 **20 个原生 Go `func Fuzz*`（跨 14 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **24/24 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
