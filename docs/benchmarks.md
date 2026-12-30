# Ouroboros v3.1.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v3.1.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**17/17 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 7 个核心包、27 项 Go 微基准（`bench_test.go`）实测结果**（精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v3.1.0` 多 Worker 跨协议 + 多云并发回归与 `CampaignMeter`（`ADCR`）实测数据**；
4. **内存有界性与零/极低分配关键路径分析**；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge Fail-Open `<50ms`、两阶段 Tarpit 阶梯）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 v3.1.0 代码真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v3.1.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
| **Go 工具链** | `go version go1.24.3 linux/amd64` | `go version` |
| **操作系统与内核** | `Linux 6.18.65 x86_64` | `uname -srm` |
| **CPU 型号** | `INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`（x86\_64，KVM 全虚拟化） | `lscpu` |
| **CPU 拓扑与并发度** | `4` vCPU（1 Socket × 4 Cores × 1 Thread/Core，`GOMAXPROCS=4`） | `lscpu` |
| **CPU 缓存层次** | L1d `96 KiB` (×2)、L1i `64 KiB` (×2)、L2 `4 MiB` (×2)、L3 `260 MiB` (×1) | `lscpu` |
| **系统内存** | `15 GiB` RAM（空闲可用约 `15 GiB`，Swap `8.0 GiB` 未使用） | `free -h` |

---

## 2. 可复现基准执行命令

在仓库根目录执行以下命令即可 100% 复现本文档全部测试数据（全部微基准均强制 `b.ReportAllocs()`、零外网、零套接字、零 `time.Sleep`）：

```bash
# 1. 采集硬件与 Go 工具链元数据
go version
uname -srm
lscpu | head -n 20

# 2. 执行全部 7 包 27 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -run='^$' -bench=. -benchmem -benchtime=200ms \
  ./internal/scene \
  ./internal/engine \
  ./internal/site \
  ./internal/edge \
  ./internal/forge \
  ./internal/sshdecoy \
  ./internal/bridge

# 3. 执行 ouroboros-sim v3.1.0 零套接字多 Worker 跨协议 + 多云并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -json
```

---

## 3. 7 包 27 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `3,165` | `74,399` (`74.40 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `50,919` | `4,250` (`4.25 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `122,442` | `1,954` (`1.95 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `243,016` | `972.6` (`0.97 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘裁决与 OpenMetrics 聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `98,125` | `2,281` (`2.28 µs`) | `673` | `13` | 两级锁 `Store.Execute` 完整热路径（归因 + 256 槽变更环 + 签发令牌 + `CampaignMeter` 记账） |
| `BenchmarkStoreSnapshot-4` | `8,767` | `26,816` (`26.82 µs`) | `44,871` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `157,101` | `1,745` (`1.75 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 实时置信度裁决与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `252,279` | `840.2` (`0.84 µs`) | `256` | `2` | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` 42 指标族采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL 与多云 IMDS 端到端，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `15,687` | `14,804` (`14.80 µs`) | `13,229` | `85` | `GET /.env` 侦察诱饵：签发 3 形态 HoneyToken + `httptest` 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,680` | `103,476` (`103.48 µs`) | `66,997` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,437` | `57,221` (`57.22 µs`) | `30,475` | `442` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `22,204` (`22.20 µs`) | `13,390` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断器与指标渲染，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `101,697` | `2,154` (`2.15 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `12,680` | `20,404` (`20.40 µs`) | `42,375` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `33,448` | `6,767` (`6.77 µs`) | `7,167` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `624,669` | `386.3` (`0.39 µs`) | `0` | `0` | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `99,387` | `2,352` (`2.35 µs`) | `5,120` | `2` | `RenderMetrics(st)` 序列化 11 个 OpenMetrics 指标族（预分配缓冲仅 2 次分配） |

### 3.5 `internal/forge`（离线 OpenAPI 3.0 与路由清单场景编译，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,242` | `166,088` (`166.09 µs`) | `50,537` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `274` | `887,129` (`887.13 µs`) | `267,742` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `487` | `494,507` (`494.51 µs`) | `144,297` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `231,634` | `1,026` (`1.03 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `92,737` | `2,346` (`2.35 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,514` | `149,533` (`149.53 µs`) | `26,413` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `782` | `285,281` (`285.28 µs`) | `19,126` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `71,992` | `3,218` (`3.22 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `288` | `823,239` (`823.24 µs`) | `257,130` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 4 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `230` | `1,009,701` (`1.01 ms`) | `290,075` | `2,472` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 7 项离线发布前联检 |

---

## 4. `ouroboros-sim v3.1.0` 多 Worker 跨协议与多云并发实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -cloud=true -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v3.1.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 无 Cookie 异源 Worker，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `480` / `0` | 全程 **0 失败**，`passed == true` |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`、零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `66.61 ms` / `7,205.93 req/s` | 单机 4 vCPU 进程内全栈（REST+MCP+GraphQL+Diag/SSE+IMDS/K8s）超 7,200 req/s |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `17 µs` / `188 µs` / `8,690 µs` / `14,524 µs` / `16,664 µs` | 中位响应 **0.188 ms**，长尾 P99 `14.52 ms`（16 并发 Goroutine 争用 4 vCPU 调度） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `4.14 MiB` (`4,339,208 B`) / `23.27 MiB` / `15.96 MiB` / `45,946` | 480 次跨协议多云交互后活跃堆仅 **4.14 MiB** |
| **写后即读与多云回归** | `read_after_write_passed` / `diag_flows_passed` / `cloud_checks_passed` / `rollover_campaigns` | `96/96` / `16/16` / `16/16` / `16/16` | 6 项/战役跨协议 RAW、4 态 `DiagWorkflow`/SSE、IMDS+K8s 多云跨 Worker 与周期滚动 **100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `384,640 µs` (`384.64 ms`) / `1,179,638 B` (`1.13 MiB`) | 平均每请求 CPU 账面执行 `801 µs`、出口约 `2.46 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `4,891,415` tokens / **`3,311.97×`** | 纯内存无 Tarpit 基线即达成 **3,311.97 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `176` | `honeytoken_issued` | `low` | `240` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `240` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `160` |
| `query` | `32` | `stateful_chain_pivot` | `high` | `112` |
| `body` | `16` | `multi_worker_correlation` | `critical` | `80` |
| `cookie` | `16` | `deep_loop_engaged` | `critical` | `16` |
| **合计载体演练** | **`336`** | `exploit_probe_captured` | `medium` | `16` |

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **熔断热路径真正零堆分配（`0 B/op, 0 allocs/op`）**：
   `BenchmarkEdgeBreakerAllowDivert` 实测 `386.3 ns/op`、`0 B/op`、`0 allocs/op`。`ouroboros-edge` 的 300 秒滑动窗口熔断器在热路径中仅对已登记活跃 IP 原地刷新时间戳并复用预分配映射槽，避免高并发影子分流下的 GC 抖动。
2. **OpenMetrics 观测面轻量化 31.9× 加速（`840.2 ns/op, 2 allocs/op`）**：
   `Store.MetricsSnapshot()` 严格遵守三级锁序（锁外读取无锁 `atomic.Pointer[EpochWindow]`、`verdictHub.mu` 及 6 项原子计数，再单次 `Store.mu` 拷贝标量并累加活跃 Worker 与 `AvgEstADCR`，绝不获取 `Campaign.serial` 也绝不复制事件环/信号环）。相比全量 `Store.Snapshot()`（`26,816 ns/op`, `44,871 B/op`, `149 allocs/op`）：
   - 延迟下降 **31.9×**（`26.82 µs` → `0.84 µs`）；
   - 堆分配字节下降 **175.3×**（`44,871 B` → `256 B`）；
   - 分配对象数下降 **74.5×**（`149` → `2`）。
   配合 `BenchmarkEdgeRenderMetrics`（`2.35 µs/op`, `5,120 B/op`, `2 allocs/op`），15 秒周期的 Prometheus 抓取对诱捕引擎与边缘代理的 CPU 占比低于 `0.001%`。
3. **无锁纪元轮转与亚微秒令牌验签**：
   `BenchmarkEpochWindowVerify` 在跨宽限槽（`lag=1`）场景下仅需 `972.6 ns/op`（`664 B/op`、`13 allocs/op`），说明启用 `-epoch-interval 1h -epoch-grace 2` 几乎不增加数据面延迟。
4. **严格有界内存收敛**：
   `CampaignMeter` 纯值嵌入 + 固定 `[24]uint32` 环、`mutations` 256 槽环、`events` 2048 槽环、`VerdictCache` 4096 槽上限与 `ouroboros-sim` 480 请求后仅 `4.14 MiB` 的活跃堆共同证明：无论遭遇多深循环还是高频扫描，进程内存均严格收敛于常数上界。
5. **离线编译与上线闸门毫秒级反馈**：
   `BridgeCompileFull`（`823.2 µs`）、`BridgePreflightDir`（`1.01 ms`）与 `ForgeCompileOpenAPI3`（`887.1 µs`）全部在 `~1 ms` 量级完成，可无痛嵌入任意高频 CI/CD 流水线。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 熔断判定** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.15 µs` + `EdgeBreakerAllowDivert` `0.39 µs` = **`2.54 µs`** | 占 `50 ms` 预算的 **0.005%**；线性时间 RE2 与零分配熔断绝不构成瓶颈 |
| **Edge 正常回源与虚拟补丁** | 生产业务低开销透传与快速阻断 | `EdgeProxyPassThrough` `20.40 µs`；`EdgeProxyVirtualPatch` `6.77 µs` | 纯 Go 代理热路径微秒级，未命中威胁时对生产业务延迟贡献 `< 0.03 ms`（不含上游网络 RTT） |
| **Console 实时裁决查询（缓存未命中）** | `-verdict-timeout 50ms` 硬超时 Fail-Open | `StoreVerdictForIP` **`1.75 µs`**（SSE 预热命中 `VerdictCache` 后甚至零 RPC） | 引擎侧纯计算仅占 `50 ms` 超时预算的 **0.0035%**；叠加同 Pod 回环 HTTP 往返仍保有 `> 98%` 裕量 |
| **诱捕面业务合成 vs 两阶段 Tarpit 阶梯** | 浅层 `depth < 2`：`[lo, lo + span/4]`（例 `150–312 ms`）；深层 `depth >= 2`：对数正态 `[150 ms, 900 ms..15 s]` | `DotEnv` `14.80 µs`、`CloudIMDS` `22.20 µs`、`GraphQL` `57.22 µs`、`APISecretRotate` `103.48 µs`、`sim` P50 `188 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–4 个数量级**；超过 **99.9%** 的挂钟拖延发生于锁外轻量 `time.Timer`，极少占用防守侧 CPU |
| **攻防经济不对称比（ARTEX 预算消耗）** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim` 实测 `avg_est_adcr` = **`3,311.97×`**（`4.89M` 估算攻击 Token vs `384.64 ms` CPU + `1.13 MiB` 出口） | 无需运行任何防守侧 LLM 即达成三千倍以上成本剪刀差，彻底免疫 DoW 成本倒挂 |
| **CI 发布前离线闸门** | 单次流水线门禁 `< 5 s` | `BridgeCompileFull` `0.82 ms` + `BridgePreflightDir` `1.01 ms` + `ouroboros-sim` `66.61 ms` = **`~68.4 ms`** | 端到端离线编译 + 7 项预检 + 480 请求多云并发回归总计不足 **0.1 秒** |

---

## 7. 相关文档

- 原生 OpenMetrics 42 + 11 指标清单、Prometheus 告警规则与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与 9 个原生 Go Fuzz 回归目标详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 17/17 有测 Go 包全景详见 [系统架构与包契约](architecture.md)。
- `ouroboros-bridge` 治理退场、Preflight 离线联检与 `ouroboros-sim` 详解详见 [Bridge 与 Sim 指南](bridge.md)。
