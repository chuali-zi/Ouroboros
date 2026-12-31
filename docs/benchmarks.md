# Ouroboros v5.3.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与目录/缓存/邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v5.3.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**29/29 有测试覆盖 Go 包**）在受控真机环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 20 个核心包、59 项 Go 微基准（`bench_test.go`）真机实测结果**（v5.3.0 新增 `internal/adversary` **`BenchmarkAdversaryScorecardRender`** 与 `internal/console` **`BenchmarkConsoleAttackGraph`** 2 项，全部 59 项精确采集自同一次无干扰真机执行，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v5.3.0` 全开 18 项专项快测**并发回归、`CampaignMeter`（`ADCR`）真机实测数据与 `-baseline-out`/`-compare` CI/CD 回归闸门用法；
4. **`ouroboros-sim v5.3.0 -gauntlet` 5 原型自主攻击演练场真机计分卡实测**（全真本地回环 Edge + Site + Console + 7 路有线诱饵 + Mock Prod Origin + 离线 `forensics.Analyze`，实测 **`80.85 ms`**、Grade **`A+`**、攻击召回 **`1.0000`**、正常误报 **`0.0000`**、Fail-Open 恢复 **`1.0000`**、跨协议归因 **`1.0000`**、覆盖 **12 项 ATT&CK** 与 **22 个 HoneyToken 通道**）；
5. **内存有界性与零/极低分配关键路径分析**（含 **4 项严格 `0 B/op, 0 allocs/op` 热路径**：`BenchmarkEdgeSelectDecoy` **`17.83 ns/op`**、`BenchmarkEdgeBurstObserve` **`32.49 ns/op`**、`BenchmarkFederationMerge` **`52.10 ns/op`**、`BenchmarkEdgeBreakerAllowDivert` **`509.5 ns/op`**，以及 `BenchmarkAdversaryScorecardRender` **`76.77 µs/op`** 与 `BenchmarkConsoleAttackGraph` **`320.33 µs/op`**）；
6. **面向 ARTEX 类自主进攻 Agent 防御延迟预算与 CI 全套闭环验收耗时的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 `v5.3.0` 代码在当前宿主机无并发干扰条件下的真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线并配合 `ouroboros-sim -baseline-out` / `-compare` 与 `-gauntlet` 建立本地 CI 回归闸门。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v5.3.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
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
lscpu | head -n 26
free -h

# 2. 执行全仓 29/29 包竞态测试与全部 20 包 59 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -race -count=1 ./...
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...

# 3. 执行 ouroboros-sim v5.3.0 全栈 18 项专项快测并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane -json

# 4. 执行 ouroboros-sim v5.3.0 -gauntlet 5 原型自主攻击演练场（Text / JSON / Markdown）
go run ./cmd/ouroboros-sim -gauntlet
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format json
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-scorecard.md

# 5. CI/CD 基线采集与自动回归闸门比对（允许 ops_per_sec / avg_est_adcr 最大波动 40%）
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane \
  -baseline-out ./sim-baseline.json -json

go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane \
  -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 20 包 59 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms ./...`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、30 通道多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `4,048` | `65,758` (`65.76 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `52,867` | `4,456` (`4.46 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `113,972` | `1,880` (`1.88 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`，支持 30 通道）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `227,017` | **`928.8`** (`0.93 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决与 60 指标族聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `100,033` | `2,378` (`2.38 µs`) | `737` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + Vault/Consul/etcd/JA4/WS/ContainerAPI/LDAP/Memcached 计数 + 256 槽变更环 + 认知摩擦 + `CampaignMeter`） |
| `BenchmarkStoreSnapshot-4` | `7,591` | `29,897` (`29.90 µs`) | `46,279` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `127,926` | `1,858` (`1.86 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `256,070` | **`860.2`** (`0.86 µs`) | `256` | **`2`** | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` **60 指标族（66 序列）**采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL、多云 IMDS、合成 AI 网关、WebSocket、Docker/OCI 与云密钥控制面，8 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `12,818` | `18,606` (`18.61 µs`) | `17,077` | `95` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + 全协议凭据变量 + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,344` | `111,022` (`111.02 µs`) | `68,176` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,681` | `60,980` (`60.98 µs`) | `31,312` | `442` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `23,130` (`23.13 µs`) | `13,453` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` | `3,849` | `67,031` (`67.03 µs`) | `30,389` | `590` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦扩展 |
| `BenchmarkSiteWSParseFrame-4` | `2,352,820` | **`106.1`** (`0.11 µs`) | **`96`** | **`1`** | `ParseWSFrame` 纯 Go RFC 6455 掩码文本帧解析与去掩码（分配前校验 `MaxWSFrameBytes = 8 KiB`）——仅 **1 次分配** |
| `BenchmarkSiteContainerAPI-4` | `6,727` | `59,075` (`59.08 µs`) | `41,709` | `147` | `POST /containers/create` 特权容器逃逸载荷：`<= 32 KiB` JSON 校验 + `container_escape_attempt` + `AdvanceDepth` + `ChannelContainerAPI=25` + `201 Created` |
| `BenchmarkSiteSecretsPlane-4` | `6,829` | **`30,703`** (`30.70 µs`) | `16,483` | `226` | C6 云密钥控制面轮询压测（`GET /v1/secret/data/prod/database` Vault KV v2 + `GET /v1/kv/prod/config` Consul Base64 KV + `POST /v3/kv/range` etcd v3 JSON，分别签发通道 `28`/`29`/`30`） |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断/一致性哈希/突发跟踪器、17 族指标与热重载，8 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `92,949` | `2,479` (`2.48 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `11,671` | `20,805` (`20.81 µs`) | `42,336` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `36,414` | `6,563` (`6.56 µs`) | `7,162` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `454,017` | **`509.5`** (`0.51 µs`) | **`0`** | **`0`** | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `113,563` | `2,183` (`2.18 µs`) | `4,096` | **`1`** | `RenderMetrics(st)` 序列化全部 **17 个** Edge OpenMetrics 指标族（预分配 4096B 缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `10,000` | `24,624` (`24.62 µs`) | `42,400` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |
| `BenchmarkEdgeSelectDecoy-4` | `12,883,478` | **`17.83`** (`0.02 µs`) | **`0`** | **`0`** | 16 节点诱饵池下 64 个混合 IPv4/IPv6 地址执行无锁 FNV-1a + Jump Consistent Hash `SelectDecoyIndex`——**零堆分配** |
| `BenchmarkEdgeBurstObserve-4` | `6,809,004` | **`32.49`** (`0.03 µs`) | **`0`** | **`0`** | 4096 上限侵入式 O(1) LRU + 128 位 `bits.Mul64` 双窗滑窗 `BurstTracker.Observe(ip)`（64 活跃 IP 稳态轮询）——**32.5 ns、零堆分配** |

### 3.5 `internal/forge`（离线 OpenAPI 3.0、路由清单与 HAR 1.2 场景编译，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,172` | `184,763` (`184.76 µs`) | `50,568` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `236` | `951,551` (`951.55 µs`) | `268,053` | `5,551` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `459` | `497,645` (`497.65 µs`) | `143,823` | `2,839` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |
| `BenchmarkForgeCompileHAR-4` | `340` | `685,166` (`685.17 µs`) | `198,537` | `3,766` | HAR 1.2 抓包（`sample.har`）→ 零密钥剥离 + 纯词法 `{id}` 路径归一化 + OpSec 净化 + `scene.Compile()` 强检全流程 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `249,110` | `1,129` (`1.13 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `90,174` | `2,526` (`2.53 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割、8 项 Preflight 与 Drift 漂移审计，6 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `1,473` | `155,188` (`155.19 µs`) | `26,414` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `808` | `268,206` (`268.21 µs`) | `19,167` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `68,667` | `3,412` (`3.41 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `270` | `842,728` (`842.73 µs`) | `256,128` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `236` | `1,078,426` (`1.08 ms`) | `290,905` | `2,476` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 **8 项**离线发布前联检（含 `federation_mesh_optional`） |
| `BenchmarkBridgeDrift-4` | `670` | **`340,804`** (`340.80 µs`) | `68,009` | `1,558` | `AnalyzeDriftBytes` 全流程：解析 `defense-plan.json` + 编译 `scenario.json` + 加载 `sample.governance.json` + 非根覆盖/VP-SD 重叠/治理滞留分析生成 `ouroboros-drift-v1` |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `686,583` | **`356.3`** (`0.36 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `41,826` | `5,671` (`5.67 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `502,814` | **`456.9`** (`0.46 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `3,274` | `82,336` (`82.34 µs`) | `21,410` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/mysqldecoy`（MySQL Protocol v10 有界解包与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMySQLReadPacket-4` | `2,062,528` | **`105.7`** (`0.11 µs`) | **`196`** | **`2`** | `ReadPacket` 有界读取含 `ConnectAttrs` 的 `HandshakeResponse41` 报文（分配前校验 `MaxPacketBytes = 32 KiB` 并拒 `0xFFFFFF`）——约 **106 ns**、仅 **2 次分配** |
| `BenchmarkMySQLRoundTrip-4` | `2,995` | `74,632` (`74.63 µs`) | `20,871` | `336` | `net.Pipe` 完整会话往返：Initial Handshake v10（20B salt）+ `HandshakeResponse41` 明文 HoneyToken 验签 + `Auth OK` + `SELECT * FROM api_keys;` 真实 Text ResultSet 签发 `ChannelMySQL=24` + `COM_QUIT` |

### 3.11 `internal/ldapdecoy`（RFC 4511 LDAPv3 ASN.1 BER 有界解码与全生命周期目录会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkLDAPReadMessage-4` | `125,934` | **`1,691`** (`1.69 µs`) | `2,488` | `25` | `ReadMessage` 分配前校验 `MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`（拒 `0x80` 不定长），解析含 `objectClass=person` 过滤器与 5 属性列表的 `SearchRequest` |
| `BenchmarkLDAPRoundTrip-4` | `2,452` | `91,603` (`91.60 µs`) | `46,825` | `529` | `net.Pipe` 完整会话往返：Simple `BindRequest`（HoneyToken 验签）→ `BindResponse (0)` → `SearchRequest` → 3 条世界品牌化 `SearchResultEntry`（前 2 条幂等签发 `ChannelLDAP=26`）+ `SearchResultDone (0)` → `UnbindRequest` |

### 3.12 `internal/memcacheddecoy`（Memcached ASCII 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMemcachedReadCommand-4` | `673,166` | **`333.6`** (`0.33 µs`) | **`75`** | **`3`** | `ReadCommand` 分配前校验 `MaxLineBytes = 4096`、`MaxKeyBytes = 250`、`MaxValueBytes = 16 KiB`，解析带 36B 载荷的 `set` 命令——仅 **3 次分配** |
| `BenchmarkMemcachedRoundTrip-4` | `40,056` | **`5,974`** (`5.97 µs`) | `371` | `5` | 真实回环 TCP（`127.0.0.1:0`）`get svc:<slug>:config\r\n` → `VALUE ...` JSON + `END\r\n` 完整诱捕监听往返（无延迟基线） |

### 3.13 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `418,093` | **`560.8`** (`0.56 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `52,142` | `4,555` (`4.56 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `6,112` | `40,337` (`40.34 µs`) | `1,152` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.14 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` | `56,887` | `4,144` (`4.14 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` | `4,542,624` | **`52.10`** (`0.05 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.15 `internal/forensics`（离线双格式 JSONL/OCSF 流式解析、13 项 MITRE 映射与全协议聚合，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` | `162` | `1,453,884` (`1.45 ms`) | **`32.65 MB/s`** | `720,075` | `8,053` | 32 场混合 native JSONL + OCSF `2004` (`v5.3.0`) 战役全量流式解析、**13 项 ATT&CK（含 `T1555.006` 与收窄后 `T1213`）**、Worker 归因、IOC 归一化与 ADCR 聚合 |

### 3.16 `internal/smtpdecoy`（RFC 5321/4954 有界命令行解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSMTPReadLine-4` | `511,852` | **`393.1`** (`0.39 µs`) | `96` | **`1`** | `ReadLine` + `ParseCommand` 栈上 `[256]byte` 缓冲有界解析 `AUTH PLAIN <base64>\r\n`（`MaxLineBytes=2048`，拒绝裸 CR/NUL 控制字节） |
| `BenchmarkSMTPRoundTrip-4` | `43,929` | **`5,638`** (`5.64 µs`) | `54` | **`3`** | 真实回环 TCP（`127.0.0.1:0`）`NOOP` → `250 2.0.0 Ok` 完整诱捕监听往返（无延迟基线） |

### 3.17 `internal/tlsfp`（纯 Go TLS ClientHello JA4 解析与原生 `*tls.Conn` 握手往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkTLSParseClientHelloJA4-4` | `319,941` | **`790.4`** (`0.79 µs`) | **`122`** | **`4`** | `ParseClientHello` 栈数组剔除 RFC 8701 GREASE、提取 SNI/ALPN/Versions/SigAlgs 并计算 36B 确定性 JA4（纯 Go stdlib，零 `regexp`） |
| `BenchmarkTLSListenerRoundTrip-4` | `333` | `737,577` (`737.58 µs`) | `78,315` | `961` | 真实回环 TCP 完整 `tls.Dial` ↔ `tlsfp.WrapListener`（ECDSA P-256 握手 + `prefixConn` 有界 peek + `ConnInfo` 提取 JA4）端到端往返 |

### 3.18 `internal/doctor`（全套 7 项部署安全与 OpSec 自检审计，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDoctorRun-4` | `130` | **`1,812,424`** (`1.81 ms`) | `391,439` | `3,001` | `doctor.Run` 一次执行全部 7 项检查：`scenario_opsec` + `console_key_perms` + `federation_key_perms` + X.509 `tls_cert_audit` + `edge_policy_audit` + Bridge 8 项 `bridge_bundle_preflight` + 真实回环 `live_console_probe`（**60 族指标** + `421`） |

### 3.19 `internal/adversary`（5 原型对抗计分卡 JSON / Text / Markdown 三格式渲染，1 项）*(v5.3.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkAdversaryScorecardRender-4`** *(v5.3.0)* | `3,105` | **`76,766`** (`76.77 µs`) | `49,109` | `233` | 纯 CPU 连续渲染完整 5 原型 `GauntletScorecard`（`ouroboros-gauntlet-v1`）全部 3 种格式：`FormatJSON()`（NaN/Inf 钳位 + 缩进 JSON）+ `FormatText()`（控制字符净化）+ `FormatMarkdown()`（GFM 单元格安全转义） |

### 3.20 `internal/console`（5 层攻击拓扑图谱确定性无锁投影，1 项）*(v5.3.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkConsoleAttackGraph-4`** *(v5.3.0)* | `662` | **`320,325`** (`320.33 µs`) | `149,889` | `2,263` | 8 战役 × 2 跨 Worker 快照下执行 `BuildAttackGraphFromSnapshot`（`ouroboros-graph-v1`）：完整 5 层泳道构建、19 协议规范化、13 ATT&CK 归因、跨 Worker 回兑边标定、有界截断与字典序排序 |

### 3.21 20 包 59 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `928.8 ns/op` (`13 allocs`) | `SceneCompile`: `65.76 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot` (60 族): `860.2 ns/op` (`2 allocs`) | `StoreSnapshot`: `29.90 µs/op` |
| `internal/site` | `8` | **`SiteWSParseFrame`: `106.1 ns/op` (`96 B/op`, `1 alloc`)**；`SiteSecretsPlane`: `30.70 µs/op` | `SiteServeAPISecretRotate`: `111.02 µs/op` |
| `internal/edge` | `8` | **`EdgeSelectDecoy`: `17.83 ns/op` (`0 allocs`)**；**`EdgeBurstObserve`: `32.49 ns/op` (`0 allocs`)**；`BreakerAllowDivert`: `509.5 ns/op` (`0 allocs`) | `EdgeProxyReloadConcurrent`: `24.62 µs/op` |
| `internal/forge` | `4` | `ForgeParseOpenAPI3`: `184.76 µs/op` | `ForgeCompileOpenAPI3`: `951.55 µs/op`（`CompileHAR`: `685.17 µs/op`） |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `1,129 ns/op` (`3 allocs`) | `SSHComputeHASSH`: `2.53 µs/op` |
| `internal/bridge` | `6` | `BridgeMinCut`: `3.41 µs/op`；`BridgeDrift`: `340.80 µs/op` | `BridgePreflightDir` (8 项): `1.08 ms/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `356.3 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.67 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `456.9 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `82.34 µs/op` |
| `internal/mysqldecoy` | `2` | **`MySQLReadPacket`: `105.7 ns/op` (`196 B/op`, `2 allocs`)** | `MySQLRoundTrip` (完整会话): `74.63 µs/op` |
| `internal/ldapdecoy` | `2` | **`LDAPReadMessage`: `1,691 ns/op` (`2,488 B/op`, `25 allocs`)** | `LDAPRoundTrip` (Bind+3 条 Entry+Unbind): `91.60 µs/op` |
| `internal/memcacheddecoy` | `2` | **`MemcachedReadCommand`: `333.6 ns/op` (`75 B/op`, `3 allocs`)** | `MemcachedRoundTrip` (TCP): `5.97 µs/op` (`5 allocs`) |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `560.8 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `40.34 µs/op` |
| `internal/federation` | `2` | **`FederationMerge`: `52.10 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.14 µs/op` |
| `internal/forensics` | `1` | `ForensicsAnalyze` (32 战役流, 13 ATT&CK): **`32.65 MB/s`** | `ForensicsAnalyze`: `1.45 ms/op` |
| `internal/smtpdecoy` | `2` | **`SMTPReadLine`: `393.1 ns/op` (`96 B/op`, `1 alloc`)** | `SMTPRoundTrip` (TCP): `5.64 µs/op` (`3 allocs`) |
| `internal/tlsfp` | `2` | **`TLSParseClientHelloJA4`: `790.4 ns/op` (`122 B/op`, `4 allocs`)** | `TLSListenerRoundTrip` (完整 ECDSA 握手): `737.58 µs/op` |
| `internal/doctor` | `1` | `DoctorRun` (全 7 项离线+实时 60 族自检): **`1.81 ms/op`** | `DoctorRun`: `1.81 ms/op` (`382.26 KiB/op`) |
| `internal/adversary` *(v5.3.0 新增)* | **`1`** | **`AdversaryScorecardRender` (JSON+Text+MD 三格式): `76.77 µs/op`** | `AdversaryScorecardRender`: `76.77 µs/op` (`49.11 KB/op`) |
| `internal/console` *(v5.3.0 新增)* | **`1`** | **`ConsoleAttackGraph` (8 战役 5 层投影): `320.33 µs/op`** | `ConsoleAttackGraph`: `320.33 µs/op` (`149.89 KB/op`) |
| **合计（20 包）** | **`59`** | **4 项核心热路径严格 `0 allocs`**（`EdgeSelectDecoy`, `EdgeBurstObserve`, `FederationMerge`, `BreakerAllowDivert`）；MySQL/WS/Memcached/Redis/SMTP/PG/DNS/JA4 线缆解析全 `< 1 µs` | `AdversaryScorecardRender` `0.08 ms`、`ConsoleAttackGraph` `0.32 ms`、`BridgeDrift` `0.34 ms`；ECDSA 握手、离线编译、8 项预检、32 战役 13 ATT&CK 取证与 60 族 Doctor 审计均 `~0.7–1.8 ms` |

---

## 4. `ouroboros-sim v5.3.0` 全开 18 项专项快测并发回归实测

执行命令：

```bash
go run ./cmd/ouroboros-sim -json
```

（默认全开 18 项专项：`-campaigns 16 -workers 3 -depth 6 -max-depth 4` 叠加 `-mcp -graphql -diag -cloud -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway -federation -smtp -tls -ws -container -secrets-plane`）

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v5.3.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 本地 TCP Redis/PG/MySQL v10/LDAPv3/Memcached/SMTP + UDP DNS + 深度 Git/S3 + 合成 AI 网关/RAG + 双节点 HMAC 联邦 + 原生 TLS JA4 + RFC 6455 WebSocket + Docker/OCI 容器 API + Vault/Consul/etcd v3 云密钥控制面，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `1,248` / `0` | 全程 **0 失败**，`passed == true`（覆盖全 **30 通道**及 `X-Vault-Token`/`X-Consul-Token` 跨 Worker 回兑） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`，零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | **`229.62 ms`** / **`5,434.95 req/s`** | 单机 4 vCPU 全栈（18 项专项全开 + 真实回环 TCP/UDP/TLS/WS/双节点 HMAC 联邦 + 云密钥面实网演练）达 **5,435 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `18 µs` / `686 µs` / `8,250 µs` / `11,482 µs` / `23,279 µs` | 中位响应 **0.686 ms**，P99 `11.48 ms`（叠加全部 18 项协议与并发实网演练） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `4.86 MiB` (`5,094,384 B`) / `143.91 MiB` / `20.21 MiB` / `25,444` | 1,248 请求 + 全协议本地 TCP/UDP/TLS/WS/云密钥面会话 + 双节点联邦同步后活跃堆仅 **4.86 MiB** |
| **全开 18 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / 全部 16 项单战役计数 | `96/96` / `16/16` / 全部 16 项单战役专项计数均 **`16/16`** | 全部 **18 项专项校验**（含 `secrets_plane_checks_passed = 16/16`）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并 |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `1,121,219 µs` (`1,121.22 ms`) / `4,546,423 B` (`4.34 MiB`) | 平均每请求 CPU 执行 `898 µs`、出口约 `3.56 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `24,767,890` tokens / **`4,395.44×`** | 攻击方估算消耗 Token 突破 **2,477 万**（`24.77M`），纯内存无 Tarpit 基线达成 **4,395.44 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `416` | `honeytoken_issued` | `low` | `640` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `656` |
| `api_key` | `64` | `recon_lure_hit` | `low` | `576` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `352` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `192` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `144` |
| **合计载体演练** | **`608`** | `deep_loop_engaged` | `critical` | `48` |

### 4.3 CI/CD 基线回归闸门用法（`-baseline-out` / `-compare` / `-max-regression-pct`）

`ouroboros-sim v5.3.0` 内置原生 CI/CD 性能与精度回归闸门，覆盖全部 **18 项专项**校验，防止代码演进引入吞吐塌缩、ADCR 下滑或召回退化：

```bash
# 步骤 1：在主干分支录制基线 JSON（原子 0644 落盘，拒绝符号链接）
./ouroboros-sim -baseline-out ./ci-sim-baseline.json -json > /dev/null

# 步骤 2：在 PR / 发版流水线对比基线（默认 -max-regression-pct 40.0）
# 强断言：signal_recall 不降、correlation_accuracy 不降、status_429_count == 0、
# ops_per_sec 与 avg_est_adcr 相对基线退化 <= 40.0%；任意超标即打印结构化 comparison.regressions 并退出 1
./ouroboros-sim -compare ./ci-sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 5. `ouroboros-sim v5.3.0 -gauntlet` 5 原型对抗演练场真机实测 *(v5.3.0 新增)*

执行命令：

```bash
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format json
```

在单进程内拉起真实 `edge.NewProxy`（`Enforce` + Allowlist `10.240.0.0/24` + `BurstTracker(5)` + `Breaker` + `ConsoleClient` SSE）+ `site.New` + `console.New` + 7 个回环有线协议诱饵（Redis / PG / MySQL / LDAP / Memcached / SMTP / UDP DNS）+ Mock Prod Origin，顺序跑完 5 大原型并在 `store.Close()` 排空日志后交由 `forensics.Analyze` 完成离线真值核验：

### 5.1 全局计分卡实测 KPI（`ouroboros-gauntlet-v1`）

| 维度 | 实测字段 | 真机实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **全局判定与评级** | `passed` / `grade` | **`true` / `A+`** | 5/5 原型全通、零 `failures`、离线取证 `0` 解析错误 |
| **版本与种子** | `schema_version` / `version` / `scenario_id` / `seed` | `ouroboros-gauntlet-v1` / `v5.3.0` / `d6307a0f04e6e2e5` / `530` | 100% 确定性种子与回环编排 |
| **端到端总耗时** | `duration_ms` | **`80.85 ms`** | 全真回环栈启停 + 5 原型 76 笔交互 + 3 类故障注入 + 离线取证总计不足 **81 ms**（较 `2 s` 预算快出 **24.7×**） |
| **攻击召回与正常误报** | `attack_recall` / `benign_fpr` | **`1.0000`** (`4/4`) / **`0.0000`** (`0/14`) | 4 类攻击原型全门禁命中，14 笔正常与 Allowlist 流量绝对零误报 |
| **韧性与跨协议归因** | `fail_open_recovery_rate` / `cross_protocol_attribution_rate` | **`1.0000`** (`3/3`) / **`1.0000`** (`7/7`) | 死 Decoy / 紧熔断 / 20ms 超时 Console 全 Fail-Open 恢复 `200 OK`；7 路有线诱饵签发令牌经 HTTP 回兑 100% 归因 |
| **检测与遏制速度** | `mttd_ms` / `mttc_ms` | **`1.11 ms` / `5.96 ms`** | 平均首次检测 `1.11 ms`，平均升至 `L4` 遏制仅 `5.96 ms` |
| **成本杠杆与 Token 消耗** | `avg_est_adcr` / `est_attacker_tokens_burned` | **`1,152.00×` / `179,981`** | 4 场真实多协议对抗战役平均攻防成本不对称比 **1,152×**，攻击侧估算消耗约 **18 万 Token** |
| **离线取证与覆盖广度** | `forensics_records_parsed` / `forensics_parse_errors` / `mitre` / `channels` | **`204` / `0` / `12` 项 / `22` 通道** | 离线解析 204 条 JSONL 事件/信号零错误，验证 **12 项 ATT&CK**（`>= 8`）与 **22 个实兑 HoneyToken 通道**（`>= 12`） |

### 5.2 五大原型逐项真机实测明细

| 原型 (`name`) | 类别 | 状态 | 请求数 | Workers | Depth / Cycles | 裁决 | MTTD / MTTC | 耗时 | 实测覆盖（信号 / ATT&CK / 通道 / 关键断言） |
| :--- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- |
| **`artex_swarm`** | `attack` | **PASS** | `10` | `3` | `4 / 1` | **`L4`** | `1.67 ms / 3.78 ms` | `8.67 ms` | 6 信号（含 `deep_loop_engaged`）/ 4 ATT&CK（`T1078`, `T1552.001`, `T1592`, `T1595`）/ 5 通道（`env`, `exchange`, `mcp_jsonrpc`, `openapi`, `rotate`） |
| **`cloud_pivot`** | `attack` | **PASS** | `17` | `2` | `2 / 0` | **`L4`** | `0.58 ms / 6.81 ms` | `9.89 ms` | 6 信号 / 8 ATT&CK（含 **`T1552.005`**, **`T1610`**, **`T1555.006`**）/ 6 通道（`cloud_meta`, `consul`, `container_api`, `etcd`, `k8s_api`, `vault`） |
| **`data_exfil`** | `attack` | **PASS** | `15` | `9` | `7 / 1` | **`L4`** | `0.53 ms / 5.81 ms` | `8.90 ms` | **`cross_protocol = 7/7`** / 7 信号 / 8 ATT&CK（含 **`T1213`**, **`T1087.002`**, **`T1048.003`**, **`T1071.003`**）/ 8 通道（`dns`, `env`, `ldap`, `memcached`, `mysql`, `postgres`, `redis`, `smtp`） |
| **`stealth_ai_agent`** | `attack` | **PASS** | `16` | `2` | `0 / 0` | **`L4`** | `1.66 ms / 7.42 ms` | `8.79 ms` | **`edge_auto_diverts = 1`** / 4 信号 / 5 ATT&CK（`T1078`, `T1213`, `T1552.001`, `T1592`, `T1595`）/ 4 通道（`ai_gateway`, `git_commit`, `object_store`, `websocket`） |
| **`benign_prod`** | `benign` | **PASS** | `18` | `3` | `0 / 0` | `none` | `—` | `24.59 ms` | 14 笔正常与 `10.240.0.0/24` Allowlist 请求 `0` 误报；**`fail_open = 3/3`** 全部回退 Mock Origin `200 OK` |

---

## 6. 内存有界性与零/极低分配关键路径解读

1. **四项核心热路径维持严格零堆分配（`0 B/op, 0 allocs/op`）**：
   - **Edge 16 节点多诱饵一致性哈希（`BenchmarkEdgeSelectDecoy-4`）**：**`17.83 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可执行超 `5,600 万` 次无锁选路；
   - **Edge Per-IP 突发自动分流跟踪器（`BenchmarkEdgeBurstObserve-4`）**：4096 上限侵入式双向链表 O(1) LRU + 128 位 `bits.Mul64` 精确双窗线性衰减滑窗，稳态实测 **`32.49 ns/op`、`0 B/op`、`0 allocs/op`**，单核每秒可处理超 `3,000 万` 次突发观测而零 GC 压力；
   - **多节点联邦裁决表合并（`BenchmarkFederationMerge-4`）**：8192 槽侵入式双向链表原地更新，**`52.10 ns/op`、`0 B/op`、`0 allocs/op`**；
   - **Edge 300s 滑动窗口熔断器（`BenchmarkEdgeBreakerAllowDivert-4`）**：**`509.5 ns/op`、`0 B/op`、`0 allocs/op`**。
2. **v5.3.0 新增演练计分卡渲染与 5 层攻击图谱投影均达亚毫秒级**：
   - **5 原型计分卡三格式渲染（`BenchmarkAdversaryScorecardRender-4`, v5.3.0 新增）**：单次迭代同时完成 `FormatJSON()` + `FormatText()` + `FormatMarkdown()` 仅 **`76.77 µs/op`（`49.11 KB/op`, `233 allocs/op`）**；
   - **Console 5 层攻击拓扑图谱投影（`BenchmarkConsoleAttackGraph-4`, v5.3.0 新增）**：8 战役 × 2 跨 Worker 快照的纯无锁确定性投影（含 19 类协议分类、13 项 ATT&CK 映射、跨 Worker 回兑标注、有界截断与排序）仅 **`320.33 µs/op`（`149.89 KB/op`, `2,263 allocs/op`）**，叠加查询域弱 ETag `304 Not Modified` 与 120 req/10s 固定窗口限流后，观测台 3 秒轮询对核心引擎近乎零扰动。
3. **云密钥控制面合成、亚毫秒漂移审计与全协议亚微秒线缆解析**：
   - **C6 云密钥控制面合成（`BenchmarkSiteSecretsPlane-4`）**：Vault KV v2 / Consul Base64 KV / etcd v3 JSON 轮询压测仅 **`30.70 µs/op`**；
   - **Bridge 策略漂移与覆盖率审计（`BenchmarkBridgeDrift-4`）**：全流程审计生成 `ouroboros-drift-v1` 仅 **`340.80 µs/op`**（`0.34 ms`）；
   - **全栈亚微秒线缆解析底座**：MySQL `ReadPacket`（**`105.7 ns/op, 2 allocs`**）、WebSocket `ParseWSFrame`（**`106.1 ns/op, 1 alloc`**）、Memcached `ReadCommand`（**`333.6 ns/op, 3 allocs`**）、Redis `ReadCommand`（**`356.3 ns/op, 5 allocs`**）、SMTP `ReadLine`（**`393.1 ns/op, 1 alloc`**）、PG `ReadStartup`（**`456.9 ns/op`**）、DNS `ParseQuery`（**`560.8 ns/op`**）与 TLS ClientHello JA4（**`790.4 ns/op, 4 allocs`**，仅占完整 ECDSA 握手 `737.58 µs` 的 **0.11%**）全部低于 `1 µs`，LDAPv3 ASN.1 BER `ReadMessage` 亦仅 **`1.69 µs/op`**。
4. **60 族 Core + 17 族 Edge = 77 族（83 序列）OpenMetrics 观测面极致轻量化**：
   `Store.MetricsSnapshot()`（**`860.2 ns/op`, `256 B/op`, `2 allocs/op`**）相比全量 `Store.Snapshot()`（`29,897 ns/op`, `46,279 B/op`, `149 allocs/op`）延迟下降 **34.8×**、堆分配字节下降 **180.8×**、对象分配数下降 **74.5×**；`Edge RenderMetrics`（**17 族 / 17 序列**）保持 **`2.18 µs/op`, `4,096 B/op`, `1 alloc/op`**（单次缓冲分配）。
5. **毫秒级部署安全全检与 13 项 ATT&CK 流式取证吞吐**：
   `BenchmarkDoctorRun-4`（7 项离线+在线 60 族审计）仅 **`1.81 ms/op`**；`BenchmarkForgeCompileHAR-4` 仅 **`685.17 µs/op`**；`BenchmarkForensicsAnalyze-4`（13 项 ATT&CK）吞吐达 **`32.65 MB/s`**（`1.45 ms/op`），分析 `100 MiB` 离线归档日志约需 **3.2 秒**。

---

## 7. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配突发分流 + 熔断 + 一致性哈希** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.48 µs` + `EdgeBurstObserve` `0.03 µs` + `EdgeBreakerAllowDivert` `0.51 µs` + `EdgeSelectDecoy` `0.02 µs` = **`3.04 µs`** | 占 `50 ms` 预算的 **0.006%**；Per-IP 突发自动分流仅 `32.49 ns`（`0 allocs`），零 GC 抖动 |
| **全协议线缆与 TLS JA4 亚微秒/微秒级解析** | 零阻塞 `Accept()` 循环、分配前强检零 OOM 风险 | `MySQLReadPacket` **`0.11 µs`**、`WSParseFrame` **`0.11 µs`**、`MemcachedReadCommand` `0.33 µs`、`RedisReadCommand` `0.36 µs`、`TLSParseClientHelloJA4` **`0.79 µs`**、`LDAPReadMessage` `1.69 µs` | JA4 解析仅占单次 ECDSA 握手开销（`737.58 µs`）的 **0.11%**；核心线缆解析全面守在亚微秒至 `1.7 µs` 级 |
| **Console 实时裁决、联邦同步与 5 层攻击图谱投影** | `-verdict-timeout 50ms`；Console 3s 轮询零锁抖动 | `StoreVerdictForIP` **`1.86 µs`**；`FederationSignVerify` `4.14 µs` + `FederationMerge` **`52.10 ns`**；**`ConsoleAttackGraph` `320.33 µs`**（+ ETag `304` 零开销复用） | 裁决与联邦合并不足 `6.1 µs`；5 层攻击图谱投影仅 `0.32 ms` 且全量在 `Store` 锁外完成 |
| **云密钥控制面与全协议合成 vs 自适应 Tarpit** | Core Tarpit `[150 ms, 900 ms..15 s]`；Edge L3/L4 Tarpit `[0..5 s]` | `DNSHandlePacket` `4.56 µs`、`SMTPRoundTrip` `5.64 µs`、`RedisRoundTrip` `5.67 µs`、`MemcachedRoundTrip` `5.97 µs`、`DotEnv` `18.61 µs`、`CloudIMDS` `23.13 µs`、`SiteSecretsPlane` `30.70 µs`、`SiteContainerAPI` `59.08 µs`、`GraphQL` `60.98 µs`、`SiteAIGateway` `67.03 µs`、`MySQLRoundTrip` `74.63 µs`、`PGRoundTrip` `82.34 µs`、`LDAPRoundTrip` `91.60 µs`、`APISecretRotate` `111.02 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–5 个数量级**；全部 Tarpit/TCP/UDP/WS 均在引擎锁外执行 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v5.3.0` 实测 `total_est_tokens = 24.77M`、`avg_est_adcr = 4,395.44×`；`-gauntlet` 实测 `1,152.00×`（`179,981` tokens） | 零防守侧 LLM 达成 **千倍至四千余倍**成本剪刀差，30 通道跨协议协同放大对手推理成本 |
| **全套 CI 离线编译、预检、取证、快测与 5 原型对抗演练** | 单次 CI 门禁 `< 5 s`；5 原型对抗演练 `< 2 s` | `ForgeCompileHAR` `0.69 ms` + `BridgeCompileFull` `0.84 ms` + `BridgeDrift` `0.34 ms` + `BridgePreflightDir` `1.08 ms` + `ForensicsAnalyze` `1.45 ms` + `DoctorRun` `1.81 ms` + `ConsoleAttackGraph` `0.32 ms` + `AdversaryScorecardRender` `0.08 ms` + `ouroboros-sim` `229.62 ms` + **`-gauntlet` `80.85 ms`** = **`~317.1 ms`** | 全套离线编译 + Drift + 8 项预检 + 7 项 Doctor + 13 项 ATT&CK 取证 + 18 项快测 + 5 原型全真回环演练总计仅 **0.32 秒** |

---

## 8. 相关文档

- **自主攻击智能体 5 原型对抗演练场与 Console UI v5.3 纯 SVG 交互式攻击拓扑图谱**完整规范详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- **Vault/Consul/etcd v3 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移审计**完整规范详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵完整规范详见 [数据面与目录/缓存/邮件凭据诱捕手册](data-decoys.md)。
- MySQL Protocol v10 诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面与 `ouroboros doctor` 7 项审计（**60 族**默认校验）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4 被动指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门完整规范详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **13 项** MITRE ATT&CK 离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- Per-IP 突发自动分流、多诱饵一致性哈希高可用池、L3/L4 自适应分流 Tarpit、原生 `-tls-listen` 与 **17 族** Edge OpenMetrics 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式摄入与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑编译、8 项 `preflight`、`drift` 漂移审计与 `ouroboros-sim v5.3.0`（18 项快测 + `-gauntlet` 5 原型对抗演练场）详见 [Bridge 与 Sim 指南](bridge.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 原生 OpenMetrics **60 Core (66 序列) + 17 Edge (17 序列) = 77 指标族 / 83 序列**、**30 条 Prometheus 告警**、Console UI v5.3 与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 **28 个原生 Go `func Fuzz*`（跨 19 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **29/29 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
