# Ouroboros v3.3.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v3.3.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**20/20 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 10 个核心包、35 项 Go 微基准（`bench_test.go`）实测结果**（纳入 `internal/dnsdecoy` 新增 3 项 RFC 1035 UDP DNS 基准与 `internal/edge` 新增 `BenchmarkEdgeProxyReloadConcurrent`，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v3.3.0` 全栈多 Worker 跨协议 + 多云 + Redis/PostgreSQL + UDP DNS 外带金丝雀 + 深度 Git/S3 循环迷宫并发回归与 `CampaignMeter`（`ADCR`）实测数据**；
4. **内存有界性与零/极低分配关键路径分析**；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge Fail-Open `<50ms`、原子热重载零额外开销、DNS/数据面线缆解析与两阶段 Tarpit 阶梯）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 v3.3.0 代码真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v3.3.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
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

# 2. 执行全部 10 包 35 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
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
  ./internal/dnsdecoy

# 3. 执行 ouroboros-sim v3.3.0 全栈多 Worker 跨协议 + 多云 + Redis/PG + UDP DNS + Git/S3 迷宫并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true \
  -redis=true -pg=true -dns=true -labyrinth=true -json
```

---

## 3. 10 包 35 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `3,328` | `70,016` (`70.02 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `56,859` | `4,347` (`4.35 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `117,253` | `1,921` (`1.92 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `237,679` | `986.9` (`0.99 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘裁决与 OpenMetrics 聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `99,430` | `2,422` (`2.42 µs`) | `673` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + 256 槽变更环 + 签发令牌 + `CampaignMeter` 记账） |
| `BenchmarkStoreSnapshot-4` | `9,945` | `31,516` (`31.52 µs`) | `44,871` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `118,218` | `1,809` (`1.81 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 实时置信度裁决与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `251,566` | `854.4` (`0.85 µs`) | `256` | `2` | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` 45 指标族采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL 与多云 IMDS 端到端，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `13,465` | `17,223` (`17.22 µs`) | `14,720` | `90` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + `REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST` + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,559` | `112,517` (`112.52 µs`) | `67,241` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,508` | `61,824` (`61.82 µs`) | `30,867` | `442` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `24,027` (`24.03 µs`) | `13,389` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断器、指标渲染与并发原子热重载，6 项）*(v3.3.0 新增 1 项)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `107,173` | `2,219` (`2.22 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `11,799` | `21,212` (`21.21 µs`) | `42,367` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `36,145` | `6,679` (`6.68 µs`) | `7,158` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `459,525` | `498.9` (`0.50 µs`) | `0` | `0` | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `160,435` | `1,386` (`1.39 µs`) | `3,072` | `1` | `RenderMetrics(st)` 序列化全部 **13 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` *(v3.3.0)* | `10,000` | `21,210` (`21.21 µs`) | `42,252` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传（与静态透传零开销持平） |

### 3.5 `internal/forge`（离线 OpenAPI 3.0 与路由清单场景编译，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,208` | `179,030` (`179.03 µs`) | `50,536` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `258` | `927,473` (`927.47 µs`) | `268,034` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `463` | `532,507` (`532.51 µs`) | `144,140` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `223,954` | `987.1` (`0.99 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `89,352` | `2,470` (`2.47 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,544` | `154,615` (`154.62 µs`) | `26,413` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `724` | `293,986` (`293.99 µs`) | `19,034` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `65,898` | `3,369` (`3.37 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `276` | `873,573` (`873.57 µs`) | `258,335` | `1,850` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 4 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `224` | `1,079,150` (`1.08 ms`) | `290,263` | `2,472` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 7 项离线发布前联检 |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `657,931` | `367.1` (`0.37 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `41,113` | `5,905` (`5.91 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `505,668` | `524.0` (`0.52 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `3,584` | `80,645` (`80.65 µs`) | `21,419` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）*(v3.3.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `346,323` | `593.2` (`0.59 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `55,738` | `4,495` (`4.50 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `5,052` | `42,108` (`42.11 µs`) | `1,153` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.11 10 包 35 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `986.9 ns/op` (`13 allocs`) | `SceneCompile`: `70.02 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot`: `854.4 ns/op` (`2 allocs`) | `StoreSnapshot`: `31.52 µs/op` |
| `internal/site` | `4` | `SiteServeDotEnv`: `17.22 µs/op` | `SiteServeAPISecretRotate`: `112.52 µs/op` |
| `internal/edge` *(v3.3.0 +1)* | `6` | `EdgeBreakerAllowDivert`: **`498.9 ns/op` (`0 B/op`, `0 allocs`)** | `EdgeProxyPassThrough` / `ReloadConcurrent`: `21.21 µs/op` |
| `internal/forge` | `3` | `ForgeParseOpenAPI3`: `179.03 µs/op` | `ForgeCompileOpenAPI3`: `927.47 µs/op` |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `987.1 ns/op` (`3 allocs`) | `SSHComputeHASSH`: `2.47 µs/op` |
| `internal/bridge` | `5` | `BridgeMinCut`: `3.37 µs/op` | `BridgePreflightDir`: `1.08 ms/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `367.1 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.91 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `524.0 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `80.65 µs/op` |
| `internal/dnsdecoy` *(v3.3.0 新增)* | `3` | **`DNSParseQuery`: `593.2 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `42.11 µs/op` |
| **合计（10 包）** | **`35`** | 全部核心解析/熔断/观测热路径 `< 1 µs` | 全部离线编译与上线预检 `~1 ms` |

---

## 4. `ouroboros-sim v3.3.0` 全栈跨协议、DNS 外带金丝雀与 Git/S3 循环迷宫实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v3.3.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 独立 Redis/PG/UDP DNS 跨协议客户端 + Git/S3 循环迷宫，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `672` / `0` | 全程 **0 失败**，`passed == true`（含每战役 Redis/PG/DNS/GitCommit/ObjectStore 令牌全回兑） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`（含 S3 跨 `max_depth` 循环翻页）、零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `117.41 ms` / `5,723.73 req/s` | 单机 4 vCPU 全栈（REST + MCP + GraphQL + Diag/SSE + IMDS/K8s + 本地真实 TCP Redis/PG + 真实 UDP DNS + Git/S3 循环迷宫）超 **5,700 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `19 µs` / `504 µs` / `9,111 µs` / `13,099 µs` / `19,306 µs` | 中位响应 **0.504 ms**，P99 `13.10 ms`（叠加 48 场真实本地 TCP/UDP 跨协议会话） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `2.91 MiB` (`3,048,728 B`) / `38.59 MiB` / `15.96 MiB` / `23,709` | 672 请求 + 48 场 TCP/UDP 跨协议交互与循环迷宫后活跃堆仅 **2.91 MiB** |
| **全协议与迷宫回归** | `read_after_write_passed` / `diag_flows_passed` / `cloud_checks_passed` / `redis_checks_passed` / `pg_checks_passed` / **`dns_checks_passed`** / **`labyrinth_checks_passed`** / `rollover_campaigns` | `96/96` / `16/16` / `16/16` / `16/16` / `16/16` / **`16/16`** / **`16/16`** / `16/16` | 6 项/战役跨协议 RAW、4 态 `DiagWorkflow`/SSE、IMDS+K8s 多云、Redis/PG 数据面、**UDP DNS OOB 金丝雀双向归因**、**深度 Git + S3 XML 跨 `max_depth` 翻页**与周期滚动 **100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并（16 并发同 `127.0.0.1` UDP DNS 查询靠 `dns-client/sim-dns-c<idx>` 精准隔离） |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `671,248 µs` (`671.25 ms`) / `1,953,676 B` (`1.86 MiB`) | 平均每请求 CPU 账面执行 `999 µs`、出口约 `2.84 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `8,869,726` tokens / **`3,618.06×`** | 纯内存无 Tarpit 基线即达成 **3,618.06 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `256` | `honeytoken_issued` | `low` | `368` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `368` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `208` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `176` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `176` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `64` |
| **合计载体演练** | **`416`** | `deep_loop_engaged` | `critical` | `32` |

> 相比 v3.2.0，开启 `-dns=true -labyrinth=true` 后每场战役新增 1 组 UDP DNS 外带双向闭环（`/.env` `OOB_TELEMETRY_HOST` → `TXT`+`A` 查询 `sim-dns-c<idx>.<oobHost>` → `ChannelDNS=18` 回兑 HTTP）与 1 组深度 Git/S3 循环迷宫闭环（`/.git/logs/HEAD` `ChannelGitCommit=20` 回兑 + `/s3/<bucket>` 跨 `max_depth` 循环翻页 + `terraform.tfstate` `ChannelObjectStore=19` 回兑）：`total_requests` 从 `512` 增至 `672`、`multi_worker_correlation` 从 `144` 增至 `176`、`exploit_probe_captured` 从 `48` 增至 `64`、`deep_loop_engaged` 从 `16` 增至 `32`（每战役在主循环与 S3 迷宫各触发 1 轮跨 `max_depth` 滚动），`avg_est_adcr` 提升至 **`3,618.06×`**。

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **亚微秒 RFC 1035 DNS 与数据面线缆解析（`593.2 ns/op` DNS、`367.1 ns/op` Redis、`524.0 ns/op` PostgreSQL）**：
   `BenchmarkDNSParseQuery` 凭借栈上 `[8]uint64` 512-bit 压缩指针防环位图（零堆分配），解码含原大小写 HoneyToken 的 `TXT` 外带查询仅需 **`593.2 ns/op`**（`608 B/op`, `11 allocs/op`）；包含每 IP 令牌桶限速、HoneyToken 验签、`ChannelDNS=18` 签发与 `0xC00C` 压缩响应编码的完整 `HandlePacket` 仅 **`4.50 µs/op`**；真实本地 UDP 往返 `BenchmarkDNSRoundTrip` 仅 **`42.11 µs/op`**。同期 Redis `ReadCommand` (`367.1 ns/op`) 与 PostgreSQL `ReadStartup` (`524.0 ns/op`) 同样维持亚微秒级解析。
2. **Edge 原子热重载零额外热路径开销（`21,210 ns/op` vs `21,212 ns/op`）**：
   `Proxy.policy` 升级为 `atomic.Pointer[Policy]`，请求入口单次 `Load()` 复用全 4 阶段，彻底避开读写锁争用。在后台无限循环交替调用 `ReloadPolicy(polA/polB)` 的高并发压测中，`BenchmarkEdgeProxyReloadConcurrent-4` 实测 **`21,210 ns/op`、`42,252 B/op`、`52 allocs/op`**，与无重载基线 `BenchmarkEdgeProxyPassThrough-4`（`21,212 ns/op`、`42,367 B/op`、`52 allocs/op`）几乎零差异！
3. **熔断热路径真正零堆分配（`0 B/op, 0 allocs/op`）与 Edge 指标 1 次分配**：
   `BenchmarkEdgeBreakerAllowDivert` 实测 **`498.9 ns/op`、`0 B/op`、`0 allocs/op`**；`BenchmarkEdgeRenderMetrics` 在扩展至 **13 指标族 / 13 序列**后，借助预分配 `3072 B` 缓冲降至仅 **`1,386 ns/op`、`3,072 B/op`、`1 alloc/op`**。
4. **OpenMetrics 观测面轻量化 36.9× 加速（`854.4 ns/op, 2 allocs/op`）**：
   `Store.MetricsSnapshot()` 严格遵守三级锁序（锁外读取无锁 `atomic.Pointer[EpochWindow]`、`verdictHub.mu` 及原子计数，再单次 `Store.mu` 拷贝标量并累加活跃 Worker 与 `AvgEstADCR`）。即使在 v3.3.0 扩展至 **45 指标族 / 51 条序列**后，相比全量 `Store.Snapshot()`（`31,516 ns/op`, `44,871 B/op`, `149 allocs/op`）依然实现：
   - 延迟下降 **36.9×**（`31.52 µs` → `0.85 µs`）；
   - 堆分配字节下降 **175.3×**（`44,871 B` → `256 B`）；
   - 分配对象数下降 **74.5×**（`149` → `2`）。
   配合 `BenchmarkEdgeRenderMetrics`（`1.39 µs/op`, `1 alloc/op`），15 秒周期的 Prometheus 抓取对诱捕引擎与边缘代理的 CPU 占比低于 `0.001%`。
5. **无锁纪元轮转与严格常数内存上界**：
   `BenchmarkEpochWindowVerify` 跨宽限槽（`lag=1`）仅需 **`986.9 ns/op`**；配合 `dnsdecoy` 4096 桶 LRU 限速表、S3 游标 128B/100万页上界、256 槽变更环与 `ouroboros-sim` 672 请求 + 48 场 TCP/UDP 会话后仅 **`2.91 MiB`** 的活跃堆，系统内存严格收敛于常数上界。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 熔断判定** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.22 µs` + `EdgeBreakerAllowDivert` `0.50 µs` = **`2.72 µs`** | 占 `50 ms` 预算的 **0.005%**；线性时间 RE2 与零分配熔断绝不构成瓶颈 |
| **Edge 正常回源、虚拟补丁与原子热重载** | 生产业务低开销透传、零停机策略切换 | `EdgeProxyPassThrough` `21.21 µs`；`EdgeProxyReloadConcurrent` **`21.21 µs`**；`EdgeProxyVirtualPatch` `6.68 µs` | `atomic.Pointer[Policy]` 热重载对业务延迟贡献 **`0 µs`**，未命中威胁时总开销 `< 0.03 ms` |
| **Console 实时裁决查询（缓存未命中）** | `-verdict-timeout 50ms` 硬超时 Fail-Open | `StoreVerdictForIP` **`1.81 µs`**（SSE 预热命中 `VerdictCache` 后零 RPC） | 引擎侧纯计算仅占 `50 ms` 超时预算的 **0.0036%**；叠加同 Pod 回环 HTTP 往返仍保有 `> 98%` 裕量 |
| **全协议诱捕合成 vs 两阶段 Tarpit 阶梯** | 浅层 `depth < 2`：`[lo, lo + span/4]`；深层 `depth >= 2`：对数正态 `[150 ms, 900 ms..15 s]` | `DNSHandlePacket` `4.50 µs`、`RedisRoundTrip` `5.91 µs`、`DotEnv` `17.22 µs`、`CloudIMDS` `24.03 µs`、`DNSRoundTrip` `42.11 µs`、`GraphQL` `61.82 µs`、`PGRoundTrip` `80.65 µs`、`APISecretRotate` `112.52 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–4 个数量级**；超过 **99.9%** 的挂钟拖延发生于锁外轻量 `time.Timer`，极少占用防守侧 CPU |
| **攻防经济不对称比（ARTEX 预算消耗）** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v3.3.0` 实测 `avg_est_adcr` = **`3,618.06×`**（`8.87M` 估算攻击 Token vs `671.25 ms` CPU + `1.86 MiB` 出口） | 无需运行任何防守侧 LLM 即达成三千六百倍以上成本剪刀差，叠加 S3 无限循环迷宫持续放大预算消耗 |
| **CI 发布前离线闸门** | 单次流水线门禁 `< 5 s` | `BridgeCompileFull` `0.87 ms` + `BridgePreflightDir` `1.08 ms` + `ouroboros-sim` `117.41 ms` = **`~119.4 ms`** | 端到端离线编译 + 7 项预检 + 672 请求全栈（多云/Redis/PG/UDP DNS/Git+S3 迷宫）并发回归总计不足 **0.12 秒** |

---

## 7. 相关文档

- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出完整规范详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议诱捕完整规范详见 [数据面协议诱捕手册](data-decoys.md)。
- 原生 OpenMetrics 45 + 13 指标清单、16 条 Prometheus 告警规则与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 13 个原生 Go `func Fuzz*` 目标详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 20/20 有测 Go 包全景详见 [系统架构与包契约](architecture.md)。
- `ouroboros-bridge` 治理退场、Preflight 离线联检与 `ouroboros-sim` 详解详见 [Bridge 与 Sim 指南](bridge.md)。
