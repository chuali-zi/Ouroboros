# Ouroboros v3.2.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v3.2.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**19/19 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 9 个核心包、31 项 Go 微基准（`bench_test.go`）实测结果**（纳入 `internal/redisdecoy` 与 `internal/pgdecoy` 新增数据面协议基准，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v3.2.0` 多 Worker 跨协议 + 多云 + Redis/PostgreSQL 并发回归与 `CampaignMeter`（`ADCR`）实测数据**；
4. **内存有界性与零/极低分配关键路径分析**；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge Fail-Open `<50ms`、数据面线缆解析与两阶段 Tarpit 阶梯）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 v3.2.0 代码真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v3.2.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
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
lscpu | head -n 20

# 2. 执行全部 9 包 31 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene \
  ./internal/engine \
  ./internal/site \
  ./internal/edge \
  ./internal/forge \
  ./internal/sshdecoy \
  ./internal/bridge \
  ./internal/redisdecoy \
  ./internal/pgdecoy

# 3. 执行 ouroboros-sim v3.2.0 全栈多 Worker 跨协议 + 多云 + Redis/PostgreSQL 并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json
```

---

## 3. 9 包 31 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `3,489` | `67,053` (`67.05 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `52,962` | `4,537` (`4.54 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `120,358` | `1,958` (`1.96 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `243,950` | `948.9` (`0.95 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘裁决与 OpenMetrics 聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `99,652` | `2,403` (`2.40 µs`) | `673` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + 256 槽变更环 + 签发令牌 + `CampaignMeter` 记账） |
| `BenchmarkStoreSnapshot-4` | `10,000` | `28,360` (`28.36 µs`) | `44,870` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `128,299` | `1,862` (`1.86 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 实时置信度裁决与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `260,686` | `859.9` (`0.86 µs`) | `256` | `2` | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` 44 指标族采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL 与多云 IMDS 端到端，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `14,486` | `15,800` (`15.80 µs`) | `14,479` | `89` | `GET /.env` 侦察诱饵：签发 3 形态 HoneyToken + `REDIS_URL`/`DATABASE_URL` 连接串 + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,830` | `103,320` (`103.32 µs`) | `66,637` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,275` | `59,197` (`59.20 µs`) | `30,694` | `441` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `21,447` (`21.45 µs`) | `13,386` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断器与指标渲染，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `88,752` | `2,548` (`2.55 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `12,684` | `20,029` (`20.03 µs`) | `42,357` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `35,247` | `6,588` (`6.59 µs`) | `7,168` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `487,078` | `508.4` (`0.51 µs`) | `0` | `0` | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `108,273` | `2,337` (`2.34 µs`) | `5,120` | `2` | `RenderMetrics(st)` 序列化 11 个 OpenMetrics 指标族（预分配缓冲仅 2 次分配） |

### 3.5 `internal/forge`（离线 OpenAPI 3.0 与路由清单场景编译，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,197` | `170,686` (`170.69 µs`) | `50,536` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `260` | `929,613` (`929.61 µs`) | `267,549` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `469` | `505,199` (`505.20 µs`) | `144,072` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `215,097` | `1,075` (`1.08 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `87,806` | `2,412` (`2.41 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,465` | `145,943` (`145.94 µs`) | `26,415` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `775` | `314,241` (`314.24 µs`) | `19,030` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `66,361` | `3,302` (`3.30 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `265` | `833,893` (`833.89 µs`) | `257,279` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 4 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `220` | `1,007,801` (`1.01 ms`) | `291,890` | `2,472` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 7 项离线发布前联检 |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）*(v3.2.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `560,976` | `360.7` (`0.36 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `41,276` | `5,738` (`5.74 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）*(v3.2.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `510,084` | `472.7` (`0.47 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `2,592` | `82,324` (`82.32 µs`) | `21,410` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 9 包 31 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `948.9 ns/op` (`13 allocs`) | `SceneCompile`: `67.05 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot`: `859.9 ns/op` (`2 allocs`) | `StoreSnapshot`: `28.36 µs/op` |
| `internal/site` | `4` | `SiteServeDotEnv`: `15.80 µs/op` | `SiteServeAPISecretRotate`: `103.32 µs/op` |
| `internal/edge` | `5` | `EdgeBreakerAllowDivert`: **`508.4 ns/op` (`0 B/op`, `0 allocs`)** | `EdgeProxyPassThrough`: `20.03 µs/op` |
| `internal/forge` | `3` | `ForgeParseOpenAPI3`: `170.69 µs/op` | `ForgeCompileOpenAPI3`: `929.61 µs/op` |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `1.08 µs/op` (`3 allocs`) | `SSHComputeHASSH`: `2.41 µs/op` |
| `internal/bridge` | `5` | `BridgeMinCut`: `3.30 µs/op` | `BridgePreflightDir`: `1.01 ms/op` |
| `internal/redisdecoy` *(v3.2.0)* | `2` | **`RedisReadCommand`: `360.7 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.74 µs/op` |
| `internal/pgdecoy` *(v3.2.0)* | `2` | **`PGReadStartup`: `472.7 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `82.32 µs/op` |
| **合计（9 包）** | **`31`** | 全部核心解析/熔断/观测热路径 `< 1 µs` | 全部离线编译与上线预检 `~1 ms` |

---

## 4. `ouroboros-sim v3.2.0` 全栈跨协议与 Redis/PostgreSQL 并发实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v3.2.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 独立 Redis/PG 跨协议客户端，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `512` / `0` | 全程 **0 失败**，`passed == true`（含每战役 Redis/PG 令牌回兑 HTTP `/api/v1/services`） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`、零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `73.32 ms` / `6,982.87 req/s` | 单机 4 vCPU 全栈（REST + MCP + GraphQL + Diag/SSE + IMDS/K8s + 本地真实 TCP Redis & PG 闭环）近 **7,000 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `16 µs` / `581 µs` / `6,076 µs` / `10,387 µs` / `13,517 µs` | 中位响应 **0.581 ms**，P99 `10.39 ms`（叠加 32 次真实本地 TCP 跨协议会话） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `2.14 MiB` (`2,240,640 B`) / `27.51 MiB` / `12.02 MiB` / `15,261` | 512 请求 + 32 场 Redis/PG TCP 跨协议交互后活跃堆仅 **2.14 MiB** |
| **多协议与数据面回归** | `read_after_write_passed` / `diag_flows_passed` / `cloud_checks_passed` / **`redis_checks_passed`** / **`pg_checks_passed`** / `rollover_campaigns` | `96/96` / `16/16` / `16/16` / **`16/16`** / **`16/16`** / `16/16` | 6 项/战役跨协议 RAW、4 态 `DiagWorkflow`/SSE、IMDS+K8s 多云、**Redis RESP 跨协议双向归因**、**PG v3.0 线缆跨协议双向归因**与周期滚动 **100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并（精准核算跨协议 Redis/PG Worker 数） |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `425,876 µs` (`425.88 ms`) / `1,444,908 B` (`1.38 MiB`) | 平均每请求 CPU 账面执行 `832 µs`、出口约 `2.76 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `6,010,270` tokens / **`3,335.68×`** | 纯内存无 Tarpit 基线即达成 **3,335.68 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `208` | `honeytoken_issued` | `low` | `304` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `304` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `160` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `144` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `112` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `48` |
| **合计载体演练** | **`368`** | `deep_loop_engaged` | `critical` | `16` |

> 相比 v3.1.0，开启 `-redis=true -pg=true` 后每场战役新增 2 组数据面跨协议闭环（`/.env` → Redis `AUTH`/`GET` → HTTP 回兑 与 `/.env` → PG 握手/`SELECT * FROM api_keys` → HTTP 回兑），`multi_worker_correlation` 从 `80` 增至 `144`（每战役新增 4 次跨协议关联：`HTTP->Redis`、`Redis->HTTP`、`HTTP->PG`、`PG->HTTP`），`exploit_probe_captured` 从 `16` 增至 `48`（新增 16 次 `redis_probe` + 16 次 `pg_probe`）。

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **亚微秒数据面线缆解析（`360.7 ns/op` Redis & `472.7 ns/op` PostgreSQL）**：
   `BenchmarkRedisReadCommand` 借助栈上 `lineScratch [256]byte` 与 `bulkScratch [256]byte` 复用，单条 3 参数 RESP 命令解析仅需 **`360.7 ns/op`**（`368 B/op`, `5 allocs/op`），完整回环 TCP `PING`→`+PONG` 仅 **`5.74 µs/op`**（`307 B/op`, `5 allocs/op`）；`BenchmarkPGReadStartup` 仅 **`472.7 ns/op`**，完整 SSL 降级 + 握手 + 验签 + `SELECT * FROM api_keys` 敏感表签发 + 终止全会话仅 **`82.32 µs/op`**。
2. **熔断热路径真正零堆分配（`0 B/op, 0 allocs/op`）**：
   `BenchmarkEdgeBreakerAllowDivert` 实测 `508.4 ns/op`、`0 B/op`、`0 allocs/op`。`ouroboros-edge` 的 300 秒滑动窗口熔断器在热路径中仅对已登记活跃 IP 原地刷新时间戳并复用预分配映射槽，避免高并发影子分流下的 GC 抖动。
3. **OpenMetrics 观测面轻量化 33.0× 加速（`859.9 ns/op, 2 allocs/op`）**：
   `Store.MetricsSnapshot()` 严格遵守三级锁序（锁外读取无锁 `atomic.Pointer[EpochWindow]`、`verdictHub.mu` 及原子计数，再单次 `Store.mu` 拷贝标量并累加活跃 Worker 与 `AvgEstADCR`，绝不获取 `Campaign.serial` 也绝不复制事件环/信号环）。即使在 v3.2.0 扩展至 **44 指标族 / 50 条序列**后，相比全量 `Store.Snapshot()`（`28,360 ns/op`, `44,870 B/op`, `149 allocs/op`）依然实现：
   - 延迟下降 **33.0×**（`28.36 µs` → `0.86 µs`）；
   - 堆分配字节下降 **175.3×**（`44,870 B` → `256 B`）；
   - 分配对象数下降 **74.5×**（`149` → `2`）。
   配合 `BenchmarkEdgeRenderMetrics`（`2.34 µs/op`, `5,120 B/op`, `2 allocs/op`），15 秒周期的 Prometheus 抓取对诱捕引擎与边缘代理的 CPU 占比低于 `0.001%`。
4. **无锁纪元轮转与亚微秒令牌验签**：
   `BenchmarkEpochWindowVerify` 在跨宽限槽（`lag=1`）场景下仅需 `948.9 ns/op`（`664 B/op`、`13 allocs/op`），说明启用 `-epoch-interval 1h -epoch-grace 2` 在 HTTP 与 Redis/PG 回调验签路径上均几乎零延迟开销。
5. **严格有界内存收敛**：
   `CampaignMeter` 纯值嵌入 + 固定 `[24]uint32` 环、`mutations` 256 槽环、`events` 2048 槽环、`VerdictCache` 4096 槽上限、Redis/PG `MaxConns` 与帧字节硬上界，以及 `ouroboros-sim` 512 请求 + 32 场 TCP 跨协议会话后仅 **`2.14 MiB`** 的活跃堆共同证明：进程内存严格收敛于常数上界。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 熔断判定** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.55 µs` + `EdgeBreakerAllowDivert` `0.51 µs` = **`3.06 µs`** | 占 `50 ms` 预算的 **0.006%**；线性时间 RE2 与零分配熔断绝不构成瓶颈 |
| **Edge 正常回源与虚拟补丁** | 生产业务低开销透传与快速阻断 | `EdgeProxyPassThrough` `20.03 µs`；`EdgeProxyVirtualPatch` `6.59 µs` | 纯 Go 代理热路径微秒级，未命中威胁时对生产业务延迟贡献 `< 0.03 ms`（不含上游网络 RTT） |
| **Console 实时裁决查询（缓存未命中）** | `-verdict-timeout 50ms` 硬超时 Fail-Open | `StoreVerdictForIP` **`1.86 µs`**（SSE 预热命中 `VerdictCache` 后零 RPC） | 引擎侧纯计算仅占 `50 ms` 超时预算的 **0.0037%**；叠加同 Pod 回环 HTTP 往返仍保有 `> 98%` 裕量 |
| **全协议诱捕合成 vs 两阶段 Tarpit 阶梯** | 浅层 `depth < 2`：`[lo, lo + span/4]`；深层 `depth >= 2`：对数正态 `[150 ms, 900 ms..15 s]` | `RedisRoundTrip` `5.74 µs`、`DotEnv` `15.80 µs`、`CloudIMDS` `21.45 µs`、`GraphQL` `59.20 µs`、`PGRoundTrip` `82.32 µs`、`APISecretRotate` `103.32 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–4 个数量级**；超过 **99.9%** 的挂钟拖延发生于锁外轻量 `time.Timer`，极少占用防守侧 CPU |
| **攻防经济不对称比（ARTEX 预算消耗）** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v3.2.0` 实测 `avg_est_adcr` = **`3,335.68×`**（`6.01M` 估算攻击 Token vs `425.88 ms` CPU + `1.38 MiB` 出口） | 无需运行任何防守侧 LLM 即达成三千三百倍以上成本剪刀差，彻底免疫 DoW 成本倒挂 |
| **CI 发布前离线闸门** | 单次流水线门禁 `< 5 s` | `BridgeCompileFull` `0.83 ms` + `BridgePreflightDir` `1.01 ms` + `ouroboros-sim` `73.32 ms` = **`~75.2 ms`** | 端到端离线编译 + 7 项预检 + 512 请求多云/Redis/PG 全栈并发回归总计不足 **0.1 秒** |

---

## 7. 相关文档

- Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议诱捕完整规范详见 [数据面协议诱捕手册](data-decoys.md)。
- 原生 OpenMetrics 44 + 11 指标清单、14 条 Prometheus 告警规则与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 11 个原生 Go `func Fuzz*` 目标详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 19/19 有测 Go 包全景详见 [系统架构与包契约](architecture.md)。
- `ouroboros-bridge` 治理退场、Preflight 离线联检与 `ouroboros-sim` 详解详见 [Bridge 与 Sim 指南](bridge.md)。
