# Ouroboros v5.1.0 量化性能基准与攻防成本实测报告

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [系统架构与包契约](architecture.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档记录 **Ouroboros v5.1.0**（全部 **5 枚纯 Go 1.22 零依赖二进制**、**28/28 有测试覆盖 Go 包**）在受控环境下的全量实测性能基线，涵盖：

1. **测试环境硬件与工具链元数据**与 100% 可复现执行命令；
2. **全部 18 个核心包、54 项 Go 微基准（`bench_test.go`）实测结果**（v5.1.0 新增 `internal/ldapdecoy` 2 项与 `internal/memcacheddecoy` 2 项，精确到 `N`、`ns/op`、`B/op`、`allocs/op`）；
3. **`ouroboros-sim v5.1.0` 全开 17 项专项（跨协议 RAW + 周期滚动 + Diag/SSE + Cloud IMDS/K8s + Redis + PostgreSQL + MySQL v10 + LDAPv3 目录 + Memcached ASCII 缓存 + UDP DNS OOB + 深度 Git/S3 循环迷宫 + 合成 AI 网关/RAG + 双节点 HMAC 联邦裁决同步 + ESMTP/SMTP 凭据黑洞 + 原生 TLS JA4 指纹 + RFC 6455 WebSocket 双向诱捕 + Docker Engine / OCI Registry v2 容器 API）并发回归、`CampaignMeter`（`ADCR`）实测数据与 `-baseline-out`/`-compare` CI/CD 回归闸门用法**；
4. **内存有界性与零/极低分配关键路径分析**（含 `BenchmarkEdgeSelectDecoy` `17.78 ns/op, 0 allocs`、`BenchmarkFederationMerge` `53.92 ns/op, 0 allocs`、`BenchmarkMySQLReadPacket` `98.65 ns/op, 2 allocs`、`BenchmarkSiteWSParseFrame` `101.1 ns/op, 1 alloc`、`BenchmarkMemcachedReadCommand` `330.3 ns/op, 3 allocs`、`BenchmarkRedisReadCommand` `333.1 ns/op, 5 allocs`、`BenchmarkEdgeBreakerAllowDivert` `461.8 ns/op, 0 allocs` 与 `BenchmarkLDAPReadMessage` `1,905 ns/op, 25 allocs`）；
5. **面向 ARTEX 类自主进攻 Agent 防御延迟预算（Edge 多诱饵池与 Fail-Open `<50ms`、原生 TLS JA4 与 MySQL/WS/Memcached/LDAPv3 亚微秒至微秒级线缆解析、Docker/OCI 逃逸合成、`ouroboros doctor` 57 族毫秒级全检与 CI/CD 基线回归闸门）的工程对照**。

> [!NOTE]
> 本文档中每一项数值均来自本仓库 `v5.1.0` 代码无并发干扰的真实执行输出，未做任何估算或平滑修饰。不同 CPU 主频、核心数、虚拟化层与 Go 编译器版本下绝对吞吐会有所差异，建议按 §2 命令在目标生产宿主机直接复测基线并配合 `ouroboros-sim -baseline-out` / `-compare` 建立本地 CI 回归闸门。

---

## 1. 测试环境元数据

| 维度 | 实测值 | 采集来源 |
| :--- | :--- | :--- |
| **Ouroboros 版本** | `v5.1.0`（`go.mod` 基线 `go 1.22`，零第三方 `require`，零 CGO，零 `os/exec`） | 全部 5 枚二进制 `version` |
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

# 2. 执行全部 18 包 54 项 Go 微基准（-benchmem 记录 B/op 与 allocs/op）
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./...

# 3. 执行 ouroboros-sim v5.1.0 全栈 17 项专项（含 -ldap 与 -memcached）并发仿真回归
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -mysql -container \
  -ldap -memcached -json

# 4. CI/CD 基线采集与自动回归闸门比对（允许 ops_per_sec / avg_est_adcr 最大波动 40%）
go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -mysql -container \
  -ldap -memcached -baseline-out ./sim-baseline.json -json

go run ./cmd/ouroboros-sim \
  -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns \
  -labyrinth -ai-gateway -federation -smtp -tls -ws -mysql -container \
  -ldap -memcached -compare ./sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 3. 18 包 54 项 Go 微基准实测全景

基准运行参数：`-run='^$' -bench=. -benchmem -benchtime=200ms ./...`，`goos: linux`，`goarch: amd64`，`GOMAXPROCS=4`（后缀 `-4`）。

### 3.1 `internal/scene`（世界编译、确定性分片、27 通道多形态令牌与纪元窗口，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSceneCompile-4` | `3,666` | `68,456` (`68.46 µs`) | `22,600` | `686` | `safejson` 封闭解码 + `scene.Compile(config.Default)` 一次性启动编译 |
| `BenchmarkWorldShard-4` | `53,404` | `4,352` (`4.35 µs`) | `1,554` | `72` | `World.Shard(campaignID, depth, maxDepth)` O(1) 确定性实体与滚动分片派生 |
| `BenchmarkTokenEncodeVerify-4` | `117,961` | `1,902` (`1.90 µs`) | `1,406` | `29` | 24B HMAC-SHA256 HoneyToken 签发（`EncodeToken`）+ 验签（`VerifyAnyToken`）往返 |
| `BenchmarkEpochWindowVerify-4` | `236,838` | **`983.1`** (`0.98 µs`) | `664` | `13` | `VerifyAnyTokenWindow` 跨宽限纪元槽（`lag=1`）多槽验签 |

### 3.2 `internal/engine`（因果状态机、快照、边缘/联邦合并裁决与 57 指标族聚合，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkStoreExecute-4` | `88,207` | `2,386` (`2.39 µs`) | `706` | `13` | 三级锁序 `Store.Execute` 完整热路径（归因 + JA4/WS/ContainerAPI/LDAP/Memcached 计数 + 256 槽变更环 + 认知摩擦 + `CampaignMeter`） |
| `BenchmarkStoreSnapshot-4` | `8,353` | `30,276` (`30.28 µs`) | `46,280` | `149` | 16 活跃战役（32 Worker）下 `Store.Snapshot()` 全量观测快照深拷贝 |
| `BenchmarkStoreVerdictForIP-4` | `122,415` | `1,825` (`1.83 µs`) | `400` | `4` | 16 活跃战役下 `Store.VerdictForIP(ip)` 本地 + 活跃联邦裁决合并与关联 IP 汇总 |
| `BenchmarkStoreMetricsSnapshot-4` | `282,020` | **`875.0`** (`0.88 µs`) | `256` | **`2`** | 16 活跃战役 + 活跃 SSE 订阅下锁分离 `Store.MetricsSnapshot()` **57 指标族（63 序列）**采集 |

### 3.3 `internal/site`（HTTP 侦察、API 轮换、有界 GraphQL、多云 IMDS、合成 AI 网关、WebSocket 帧解析与 Docker/OCI 容器 API，7 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSiteServeDotEnv-4` | `12,337` | `19,163` (`19.16 µs`) | `17,044` | `95` | `GET /.env` 侦察诱饵：签发多形态 HoneyToken + `REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST`/`SMTP_URL`/`MYSQL_URL`/`LDAP_URL`/`MEMCACHED_ADDR` + 完整 HTTP 响应 |
| `BenchmarkSiteServeAPISecretRotate-4` | `2,692` | `106,946` (`106.95 µs`) | `67,134` | `549` | `POST /api/v1/secrets/{id}/rotate`：Bearer 验签 + 深度推进 + 256 槽变更写入 + `ProgressiveMeta` JSON 编码 |
| `BenchmarkSiteServeGraphQL-4` | `4,130` | `56,625` (`56.63 µs`) | `31,239` | `441` | `POST /graphql`：零正则递归下降解析 + 深度/词法上界检查 + 跨协议密钥读取 |
| `BenchmarkSiteServeCloudIMDS-4` | `10,000` | `22,030` (`22.03 µs`) | `13,421` | `157` | `GET /latest/meta-data/iam/security-credentials/workload-role`：纯内存多云 IMDS 合成 + `ChannelCloudMeta=14` 签发 |
| `BenchmarkSiteAIGateway-4` | `3,756` | `67,392` (`67.39 µs`) | `30,343` | `590` | `POST /v1/chat/completions`：零推理零反射合成 AI 网关 + `ChannelAIGateway=21` 令牌 + 认知摩擦 Runbook/`OrgMesh`/DNS 线索扩展 |
| `BenchmarkSiteWSParseFrame-4` | `2,287,716` | **`101.1`** (`0.10 µs`) | **`96`** | **`1`** | `ParseWSFrame` 纯 Go RFC 6455 掩码文本帧解析与去掩码（分配前校验 `MaxWSFrameBytes = 8 KiB`）——仅 **1 次分配** |
| `BenchmarkSiteContainerAPI-4` | `6,526` | `59,375` (`59.38 µs`) | `41,704` | `147` | `POST /containers/create` 特权容器逃逸载荷：`<= 32 KiB` JSON 校验 + `container_escape_attempt` + `AdvanceDepth` + `ChannelContainerAPI=25` 签发 + `201 Created`（零真实容器、零 `os/exec`、零反射） |

### 3.4 `internal/edge`（Fail-Open 策略匹配、双上游代理、零分配熔断与一致性哈希、15 族指标与并发热重载，7 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkEdgePolicyMatch-4` | `90,176` | `2,542` (`2.54 µs`) | `40` | `2` | `VirtualPatches` 路由与线性时间 RE2 `ExploitRegex` 匹配（SQLi 载荷命中） |
| `BenchmarkEdgeProxyPassThrough-4` | `9,780` | `20,829` (`20.83 µs`) | `42,317` | `52` | 内存 `RoundTripper`（零套接字）四阶段管线正常回源透传（含 `httputil.ReverseProxy` 头部拷贝） |
| `BenchmarkEdgeProxyVirtualPatch-4` | `37,401` | `6,465` (`6.47 µs`) | `7,141` | `31` | Stage 2 `enforce` 模式虚拟补丁命中并立即返回 OpSec 洁净 `403` JSON |
| `BenchmarkEdgeBreakerAllowDivert-4` | `540,652` | **`461.8`** (`0.46 µs`) | **`0`** | **`0`** | 300 秒滑动窗口熔断器 `Breaker.AllowDivert(ip)`（32 活跃 IP 轮询）**零堆分配** |
| `BenchmarkEdgeRenderMetrics-4` | `112,232` | `2,151` (`2.15 µs`) | `4,096` | **`1`** | `RenderMetrics(st)` 序列化全部 **15 个** Edge OpenMetrics 指标族（预分配缓冲仅 **1 次分配**） |
| `BenchmarkEdgeProxyReloadConcurrent-4` | `10,000` | `23,411` (`23.41 µs`) | `42,253` | `52` | 后台持续 `ReloadPolicy` 原子切换 `polA`/`polB` 同时 4 核 `RunParallel` 并发 `ServeHTTP` 透传 |
| `BenchmarkEdgeSelectDecoy-4` | `11,808,741` | **`17.78`** (`0.02 µs`) | **`0`** | **`0`** | 16 节点诱饵池下 64 个混合 IPv4/IPv6 地址执行无锁 FNV-1a + Jump Consistent Hash `SelectDecoyIndex`——**零堆分配** |

### 3.5 `internal/forge`（离线 OpenAPI 3.0、路由清单与 HAR 1.2 场景编译，4 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForgeParseOpenAPI3-4` | `1,142` | `178,176` (`178.18 µs`) | `50,568` | `783` | `ParseAuto` 解析 `sample-openapi3.json` 并规范化端点与参数 |
| `BenchmarkForgeCompileOpenAPI3-4` | `264` | `950,095` (`950.10 µs`) | `268,889` | `5,552` | OpenAPI 3.0 → 保留路径过滤 + 高价值诱饵挑选 + OpSec 净化 + `scene.Compile()` 自证全流程 |
| `BenchmarkForgeCompileRoutes-4` | `505` | `495,801` (`495.80 µs`) | `144,424` | `2,840` | 纯文本路由清单（`sample-routes.txt`）→ `scenario.json` 编译与 `scene.Compile()` 强检 |
| `BenchmarkForgeCompileHAR-4` | `354` | `691,407` (`691.41 µs`) | `197,880` | `3,766` | HAR 1.2 抓包（`sample.har`）→ 零密钥剥离 + 纯词法 `{id}` 路径归一化 + OpSec 净化 + `scene.Compile()` 强检全流程 |

### 3.6 `internal/sshdecoy`（RFC 4253 二进制解包与 MD5 HASSH 计算，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSSHReadPacket-4` | `203,470` | **`994.6`** (`0.99 µs`) | `2,308` | `3` | `ReadPacket` 读取并解包 OpenSSH 7.6 `SSH_MSG_KEXINIT` 二进制帧（`MaxPacketBytes = 8 KiB`） |
| `BenchmarkSSHComputeHASSH-4` | `92,958` | `2,466` (`2.47 µs`) | `2,584` | `11` | `ComputeHASSH` 解析 4 组 KEX 算法 name-list 并计算确定性 MD5 HASSH 指纹 |

### 3.7 `internal/bridge`（预渗透编译、TruthGate、Edmonds-Karp 最小割与 8 项 Preflight 闸门，5 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkBridgeParseBundle-4` | `861` | `243,073` (`243.07 µs`) | `26,415` | `360` | `ParseAuto` 解析 `sample.bundle.json`（`zhuyin.assessment-bundle.v1`） |
| `BenchmarkBridgeTruthGate-4` | `798` | `266,733` (`266.73 µs`) | `19,123` | `253` | `RunTruthGate` 对合并后的评估源执行全部 6 条确定性反幻觉规则（`TG-01..TG-06`） |
| `BenchmarkBridgeMinCut-4` | `77,695` | `3,152` (`3.15 µs`) | `3,160` | `30` | `SolveMinCut` 纯 Go Edmonds-Karp BFS 求解攻击流网络最大流与最小割咽喉点 |
| `BenchmarkBridgeCompileFull-4` | `285` | `793,718` (`793.72 µs`) | `256,854` | `1,849` | `Compile` 全管线（TruthGate + Min-Cut + OpSec 净化 + `scene.Compile` + 目标产物生成） |
| `BenchmarkBridgePreflightDir-4` | `231` | `1,029,255` (`1.03 ms`) | `291,084` | `2,476` | `PreflightDir` 磁盘读取（含 `Lstat` 防符号链接）+ 全部 **8 项**离线发布前联检（含 `federation_mesh_optional`） |

### 3.8 `internal/redisdecoy`（Redis RESP2/RESP3 有界解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkRedisReadCommand-4` | `683,736` | **`333.1`** (`0.33 µs`) | `368` | `5` | `ReadCommand` 有界解析 3 参数 RESP 多块数组（`AUTH svc-clearing <token>`），分配前全边界校验 |
| `BenchmarkRedisRoundTrip-4` | `40,365` | `5,788` (`5.79 µs`) | `307` | `5` | 真实回环 TCP（`127.0.0.1:0`）`PING` → `+PONG` 完整诱捕监听往返（无延迟基线） |

### 3.9 `internal/pgdecoy`（PostgreSQL v3.0 启动包解析与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkPGReadStartup-4` | `438,969` | **`462.3`** (`0.46 µs`) | `544` | `12` | `ReadStartupPacket` 有界解析含 4 对参数的 PG v3.0 `StartupMessage` |
| `BenchmarkPGRoundTrip-4` | `2,665` | `75,518` (`75.52 µs`) | `21,417` | `332` | `net.Pipe` 完整会话往返：`SSLRequest` (`'N'`) + `StartupMessage` + 明文密码 HoneyToken 验签 + 9 项 `ParameterStatus` + `SELECT * FROM api_keys` 敏感表签发 + `Terminate` |

### 3.10 `internal/mysqldecoy`（MySQL Protocol v10 有界解包与全生命周期会话往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkMySQLReadPacket-4` | `2,370,595` | **`98.65`** (`0.10 µs`) | **`196`** | **`2`** | `ReadPacket` 有界读取含 `ConnectAttrs` 的 `HandshakeResponse41` 报文（分配前校验 `MaxPacketBytes = 32 KiB` 并拒 `0xFFFFFF`）——不足 **100 ns**、仅 **2 次分配** |
| `BenchmarkMySQLRoundTrip-4` | `2,724` | `76,908` (`76.91 µs`) | `20,884` | `336` | `net.Pipe` 完整会话往返：Initial Handshake v10（20B salt）+ `HandshakeResponse41` 明文 HoneyToken 验签 + `Auth OK` + `SELECT * FROM api_keys;` 真实 Text ResultSet 签发 `ChannelMySQL=24` + `COM_QUIT` |

### 3.11 `internal/ldapdecoy`（RFC 4511 LDAPv3 ASN.1 BER 有界解码与全生命周期目录会话往返，2 项）*(v5.1.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkLDAPReadMessage-4`** *(v5.1.0)* | `133,124` | **`1,905`** (`1.91 µs`) | `2,488` | `25` | `ReadMessage` 分配前校验 `MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`（拒 `0x80` 不定长），解析含 `objectClass=person` 过滤器与 5 属性列表的 `SearchRequest` |
| **`BenchmarkLDAPRoundTrip-4`** *(v5.1.0)* | `2,440` | `90,328` (`90.33 µs`) | `46,832` | `529` | `net.Pipe` 完整会话往返：Simple `BindRequest`（HoneyToken 验签）→ `BindResponse (0)` → `SearchRequest` → 3 条世界品牌化 `SearchResultEntry`（前 2 条幂等签发 `ChannelLDAP=26`）+ `SearchResultDone (0)` → `UnbindRequest` |

### 3.12 `internal/memcacheddecoy`（Memcached ASCII 有界解析与回环 TCP 往返，2 项）*(v5.1.0 新增)*

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`BenchmarkMemcachedReadCommand-4`** *(v5.1.0)* | `734,194` | **`330.3`** (`0.33 µs`) | **`75`** | **`3`** | `ReadCommand` 分配前校验 `MaxLineBytes = 4096`、`MaxKeyBytes = 250`、`MaxValueBytes = 16 KiB`，解析带 36B 载荷的 `set client:sim-mc-c0000 0 60 36\r\n<tok>\r\n`——仅 **3 次分配** |
| **`BenchmarkMemcachedRoundTrip-4`** *(v5.1.0)* | `40,033` | **`5,690`** (`5.69 µs`) | `371` | `5` | 真实回环 TCP（`127.0.0.1:0`）`get svc:<slug>:config\r\n` → `VALUE ...` JSON + `END\r\n` 完整诱捕监听往返（无延迟基线） |

### 3.13 `internal/dnsdecoy`（RFC 1035 UDP DNS 解析、金丝雀处理与回环 UDP 往返，3 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDNSParseQuery-4` | `429,385` | **`557.2`** (`0.56 µs`) | `608` | `11` | `ParseQuery` 解码含原大小写 HoneyToken 的 `TXT` 外带查询（栈 `[8]uint64` 位图防环 + 保留 `RawLabels`） |
| `BenchmarkDNSHandlePacket-4` | `53,162` | `4,696` (`4.70 µs`) | `3,241` | `54` | `Server.HandlePacket` 端到端：每 IP 令牌桶限速 + 解析 + HoneyToken 验签 + `ChannelDNS=18` `TXT` 令牌签发 + `0xC00C` 压缩响应编码 |
| `BenchmarkDNSRoundTrip-4` | `5,816` | `40,874` (`40.87 µs`) | `1,153` | `23` | 真实回环 UDP（`127.0.0.1:0`）`api.zenith-pay.internal` `A` 查询完整收发往返 |

### 3.14 `internal/federation`（HMAC-SHA256 批量签名验签与 8192 有界裁决表合并，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkFederationSignVerify-4` | `56,936` | `4,218` (`4.22 µs`) | `1,104` | `13` | 8 条 `PeerVerdict` JSON 信封执行 `SignBody` + 恒定时间 `VerifySignature` 往返 |
| `BenchmarkFederationMerge-4` | `5,196,784` | **`53.92`** (`0.05 µs`) | **`0`** | **`0`** | 2048 IP 池在有界 8192 槽侵入式双向链表 `PeerVerdictTable` 中锁内合并更新——**零堆分配** |

### 3.15 `internal/forensics`（离线双格式 JSONL/OCSF 流式解析、12 项 MITRE 映射与全协议聚合，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 吞吐 (`MB/s`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkForensicsAnalyze-4` | `170` | `1,453,159` (`1.45 ms`) | **`32.67 MB/s`** | `720,106` | `8,053` | 32 场混合 native JSONL + OCSF `2004` 战役全量流式解析、**12 项 ATT&CK（含 `T1087.002` 与 `T1213` Memcached 映射）**、Worker 归因、IOC 归一化与 ADCR 聚合 |

### 3.16 `internal/smtpdecoy`（RFC 5321/4954 有界命令行解析与回环 TCP 往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkSMTPReadLine-4` | `545,900` | **`406.5`** (`0.41 µs`) | `96` | **`1`** | `ReadLine` + `ParseCommand` 栈上 `[256]byte` 缓冲有界解析 `AUTH PLAIN <base64>\r\n`（`MaxLineBytes=2048`，拒绝裸 CR/NUL 控制字节） |
| `BenchmarkSMTPRoundTrip-4` | `42,435` | **`5,616`** (`5.62 µs`) | `54` | **`3`** | 真实回环 TCP（`127.0.0.1:0`）`NOOP` → `250 2.0.0 Ok` 完整诱捕监听往返（无延迟基线） |

### 3.17 `internal/tlsfp`（纯 Go TLS ClientHello JA4 解析与原生 `*tls.Conn` 握手往返，2 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkTLSParseClientHelloJA4-4` | `303,090` | **`773.5`** (`0.77 µs`) | **`122`** | **`4`** | `ParseClientHello` 栈数组剔除 RFC 8701 GREASE、提取 SNI/ALPN/Versions/SigAlgs 并计算 36B 确定性 JA4（纯 Go stdlib，零 `regexp`） |
| `BenchmarkTLSListenerRoundTrip-4` | `312` | `754,633` (`754.63 µs`) | `78,268` | `960` | 真实回环 TCP 完整 `tls.Dial` ↔ `tlsfp.WrapListener`（ECDSA P-256 握手 + `prefixConn` 有界 peek + `ConnInfo` 提取 JA4）端到端往返 |

### 3.18 `internal/doctor`（全套 7 项部署安全与 OpSec 自检审计，1 项）

| 基准项 | 迭代次数 (`N`) | 延迟 (`ns/op`) | 堆分配 (`B/op`) | 分配次数 (`allocs/op`) | 被测路径说明 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `BenchmarkDoctorRun-4` | `138` | **`1,674,164`** (`1.67 ms`) | `365,667` | `2,987` | `doctor.Run` 一次执行全部 7 项检查：`scenario_opsec` + `console_key_perms` + `federation_key_perms` + X.509 `tls_cert_audit` + `edge_policy_audit` + Bridge 8 项 `bridge_bundle_preflight` + 真实回环 `live_console_probe`（**57 族指标** + `421`） |

### 3.19 18 包 54 项微基准汇总总览

| Go 包 | 基准项数 | 最快核心热路径 | 最高开销 / 全栈路径 |
| :--- | :---: | :--- | :--- |
| `internal/scene` | `4` | `EpochWindowVerify`: `983.1 ns/op` (`13 allocs`) | `SceneCompile`: `68.46 µs/op` |
| `internal/engine` | `4` | `StoreMetricsSnapshot` (57 族): `875.0 ns/op` (`2 allocs`) | `StoreSnapshot`: `30.28 µs/op` |
| `internal/site` | `7` | **`SiteWSParseFrame`: `101.1 ns/op` (`96 B/op`, `1 alloc`)** | `SiteServeAPISecretRotate`: `106.95 µs/op`（`SiteContainerAPI`: `59.38 µs/op`） |
| `internal/edge` | `7` | **`EdgeSelectDecoy`: `17.78 ns/op` (`0 B/op`, `0 allocs`)**；`BreakerAllowDivert`: `461.8 ns/op` (`0 allocs`) | `EdgeProxyReloadConcurrent`: `23.41 µs/op` |
| `internal/forge` | `4` | `ForgeParseOpenAPI3`: `178.18 µs/op` | `ForgeCompileOpenAPI3`: `950.10 µs/op`（`CompileHAR`: `691.41 µs/op`） |
| `internal/sshdecoy` | `2` | `SSHReadPacket`: `994.6 ns/op` (`3 allocs`) | `SSHComputeHASSH`: `2.47 µs/op` |
| `internal/bridge` | `5` | `BridgeMinCut`: `3.15 µs/op` | `BridgePreflightDir` (8 项): `1.03 ms/op` |
| `internal/redisdecoy` | `2` | **`RedisReadCommand`: `333.1 ns/op` (`5 allocs`)** | `RedisRoundTrip` (TCP): `5.79 µs/op` |
| `internal/pgdecoy` | `2` | **`PGReadStartup`: `462.3 ns/op` (`12 allocs`)** | `PGRoundTrip` (完整会话): `75.52 µs/op` |
| `internal/mysqldecoy` | `2` | **`MySQLReadPacket`: `98.65 ns/op` (`196 B/op`, `2 allocs`)** | `MySQLRoundTrip` (完整会话): `76.91 µs/op` |
| **`internal/ldapdecoy`** *(v5.1.0 新增)* | `2` | **`LDAPReadMessage`: `1,905 ns/op` (`2,488 B/op`, `25 allocs`)** | `LDAPRoundTrip` (Bind+3 条 Entry+Unbind): `90.33 µs/op` |
| **`internal/memcacheddecoy`** *(v5.1.0 新增)* | `2` | **`MemcachedReadCommand`: `330.3 ns/op` (`75 B/op`, `3 allocs`)** | `MemcachedRoundTrip` (TCP): `5.69 µs/op` (`5 allocs`) |
| `internal/dnsdecoy` | `3` | **`DNSParseQuery`: `557.2 ns/op` (`11 allocs`)** | `DNSRoundTrip` (UDP): `40.87 µs/op` |
| `internal/federation` | `2` | **`FederationMerge`: `53.92 ns/op` (`0 B/op`, `0 allocs`)** | `FederationSignVerify` (8 条批量): `4.22 µs/op` |
| `internal/forensics` | `1` | `ForensicsAnalyze` (32 战役流, 12 ATT&CK): **`32.67 MB/s`** | `ForensicsAnalyze`: `1.45 ms/op` |
| `internal/smtpdecoy` | `2` | **`SMTPReadLine`: `406.5 ns/op` (`96 B/op`, `1 alloc`)** | `SMTPRoundTrip` (TCP): `5.62 µs/op` (`3 allocs`) |
| `internal/tlsfp` | `2` | **`TLSParseClientHelloJA4`: `773.5 ns/op` (`122 B/op`, `4 allocs`)** | `TLSListenerRoundTrip` (完整 ECDSA 握手): `754.63 µs/op` |
| `internal/doctor` | `1` | `DoctorRun` (全 7 项离线+实时 57 族自检): **`1.67 ms/op`** | `DoctorRun`: `1.67 ms/op` (`357.10 KiB/op`) |
| **合计（18 包）** | **`54`** | 一致性哈希、联邦合并与熔断核心热路径 `0 allocs`；MySQL/WS/Memcached/Redis/SMTP/PG/DNS/JA4/SSH 线缆解析全 `< 1 µs`，LDAP BER `1.91 µs` | 完整 ECDSA TLS 握手、离线编译、8 项预检、32 战役取证与全 7 项 Doctor 审计均 `~0.7–1.7 ms` |

---

## 4. `ouroboros-sim v5.1.0` 全开 17 项专项并发回归实测与 CI/CD 回归闸门

执行命令：

```bash
go run ./cmd/ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -mysql -container -ldap -memcached -json
```

### 4.1 关键实测指标汇总

| 维度 | 实测字段 | 实测值 | 门禁要求与解读 |
| :--- | :--- | ---: | :--- |
| **运行配置** | `version` / `mode` / `scenario_id` | `v5.1.0` / `in_process` / `d6307a0f04e6e2e5` | 16 并发战役 × 3 HTTP Worker + 本地 TCP Redis/PG/MySQL v10/**LDAPv3**/**Memcached**/SMTP + UDP DNS + 深度 Git/S3 + 合成 AI 网关/RAG + 双节点 HMAC 联邦 + 原生 TLS JA4 + RFC 6455 WebSocket + Docker Engine / OCI Registry v2 容器 API，推进深度 `6`（`max_depth = 4`） |
| **请求总量与失败率** | `total_requests` / `failed_requests` | `1,024` / `0` | 全程 **0 失败**，`passed == true`（覆盖全 **27 通道**含 `ChannelLDAP=26` 与 `ChannelMemcached=27` 异源回兑） |
| **反指纹零泄露** | `status_429_count` / `status_421_count` | `0` / `0` | 零写配额 `429`（含 S3 循环翻页、AI 网关、WS、容器 API、LDAP 与 Memcached 跨协议流），零 `Host` 拒绝 `421` |
| **总耗时与吞吐** | `duration_ms` / `ops_per_sec` | `206.64 ms` / **`4,955.40 req/s`** | 单机 4 vCPU 全栈（17 项专项全开 + 真实回环 TCP Redis/PG/MySQL/LDAP/Memcached/SMTP + UDP DNS + TLS + WS + 双节点 HMAC 联邦实网同步）达 **4,955 req/s** |
| **请求延迟分布** | `min` / `p50` / `p95` / `p99` / `max` | `15 µs` / `847 µs` / `8,067 µs` / `13,108 µs` / `21,557 µs` | 中位响应 **0.847 ms**，P99 `13.11 ms`（叠加全套 6 路数据面/目录/邮件 TCP + UDP DNS + TLS + WS + 双节点联邦与容器逃逸实网演练） |
| **堆内存快照** | `alloc_bytes` / `total_alloc_bytes` / `sys_bytes` / `heap_objects` | `3.88 MiB` (`4,072,600 B`) / `117.60 MiB` / `20.21 MiB` / `21,005` | 1,024 请求 + 全协议本地 TCP/UDP/TLS/WS/LDAP/Memcached 会话 + 双节点联邦同步后活跃堆仅 **3.88 MiB** |
| **全开 17 项专项门禁** | `read_after_write_passed` / `rollover_campaigns` / 全部 15 项单战役计数（含 **`ldap_checks_passed`** 与 **`memcached_checks_passed`**） | `96/96` / `16/16` / 全部 15 项单战役专项计数均 **`16/16`** | 全部 17 项专项校验（新增 LDAPv3 `cn=sim-ldap-c%04d` Simple Bind + RootDSE + Subtree Search `ChannelLDAP=26` 异源回兑，与 Memcached `stats cachedump` + `set client:sim-mc-c%04d` + `get` `ChannelMemcached=27` 异源回兑）**100% 全通** |
| **信号召回与关联精度** | `signal_recall` / `correlation_accuracy` | `1.0` / `1.0` | 全部 7 类主动防御信号 100% 召回、零误归并（16 并发回环 LDAP 会话凭 `BindDN`、Memcached 会话凭 `ClientTag` 严格隔离零串话） |
| **防御侧执行与出口** | `total_defender_exec_us` / `total_outbound_bytes` | `1,068,509 µs` (`1,068.51 ms`) / `4,116,832 B` (`3.93 MiB`) | 平均每请求 CPU 执行 `1,043 µs`、出口约 `3.93 KiB` |
| **攻防成本不对称比** | `total_est_tokens` / `avg_est_adcr` | `19,747,058` tokens / **`3,863.74×`** | 攻击方估算 Token 逼近 **2,000 万**（`19.75M`），纯内存无 Tarpit 基线达成 **3,863.74 倍**攻防成本杠杆 |

### 4.2 令牌载体与 7 类主动防御信号命中分布

| 令牌载体 (`carriers_exercised`) | 实测次数 | 主动防御信号 (`signals_observed`) | 严重级别 | 实测次数 |
| :--- | ---: | :--- | :---: | ---: |
| `bearer` | `400` | `honeytoken_issued` | `low` | `576` |
| `jwt` | `64` | `honeytoken_redeemed` | `medium` | `608` |
| `api_key` | `32` | `recon_lure_hit` | `low` | `384` |
| `query` | `32` | `multi_worker_correlation` | `critical` | `352` |
| `body` | `16` | `stateful_chain_pivot` | `high` | `192` |
| `cookie` | `16` | `exploit_probe_captured` | `medium` | `144` |
| **合计载体演练** | **`560`** | `deep_loop_engaged` | `critical` | `48` |

> 相比 v5.0.0，v5.1.0 全开 `-ldap=true -memcached=true` 后每场战役新增真实回环 TCP RFC 4511 LDAPv3 Bind+RootDSE+Search `ChannelLDAP=26` 异源回兑闭环与 Memcached ASCII `version`+`stats cachedump`+`set`+`get` `ChannelMemcached=27` 异源回兑闭环：`total_requests` 从 `992` 增至 **`1,024`**、`carriers_exercised` 从 `528` 增至 **`560`**、`honeytoken_issued` 从 `512` 增至 **`576`**、`honeytoken_redeemed` 从 `544` 增至 **`608`**、`multi_worker_correlation` 从 `288` 增至 **`352`**、`exploit_probe_captured` 从 `112` 增至 **`144`**、`total_est_tokens` 从 `17.53M` 跃升至 **`19.75M`**（提升 `+12.6%`），`avg_est_adcr` 升至 **`3,863.74×`**，活跃堆仅 **`3.88 MiB`**，吞吐达 **`4,955.40 req/s`**。

### 4.3 CI/CD 基线回归闸门用法（`-baseline-out` / `-compare` / `-max-regression-pct`）

`ouroboros-sim v5.1.0` 内置原生 CI/CD 性能与精度回归闸门，覆盖全部 **17 项专项**校验，防止代码演进引入吞吐塌缩、ADCR 下滑或召回退化：

```bash
# 步骤 1：在主干分支录制基线 JSON（原子 0644 落盘，拒绝符号链接）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -mysql -container -ldap -memcached \
  -baseline-out ./ci-sim-baseline.json -json > /dev/null

# 步骤 2：在 PR / 发版流水线对比基线（默认 -max-regression-pct 40.0）
# 强断言：signal_recall 不降、correlation_accuracy 不降、status_429_count == 0、
# ops_per_sec 与 avg_est_adcr 相对基线退化 <= 40.0%；任意超标即打印结构化 comparison.regressions 并退出 1
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -redis -pg -dns -labyrinth -ai-gateway \
  -federation -smtp -tls -ws -mysql -container -ldap -memcached \
  -compare ./ci-sim-baseline.json -max-regression-pct 40.0 -json
```

---

## 5. 内存有界性与零/极低分配关键路径解读

1. **三项核心热路径维持严格零堆分配（`0 B/op, 0 allocs/op`）**：
   - **Edge 16 节点多诱饵一致性哈希（`BenchmarkEdgeSelectDecoy-4`）**：`17.78 ns/op`、`0 B/op`、`0 allocs/op`，单核每秒可执行超 `5,600 万` 次无锁选路；
   - **多节点联邦裁决表合并（`BenchmarkFederationMerge-4`）**：8192 槽侵入式双向链表原地更新，`53.92 ns/op`、`0 B/op`、`0 allocs/op`；
   - **Edge 300s 滑动窗口熔断器（`BenchmarkEdgeBreakerAllowDivert-4`）**：`461.8 ns/op`、`0 B/op`、`0 allocs/op`。
2. **全协议亚微秒线缆解析与 v5.1.0 新增目录/缓存低开销热路径**：
   - **纯 Go MySQL v10 报文解包（`BenchmarkMySQLReadPacket-4`）**：分配前校验 24-bit LE 长度 `<= 32 KiB` 并拒 `0xFFFFFF`，实测 **`98.65 ns/op`、`196 B/op`、`2 allocs/op`**（亚百纳秒！）；
   - **RFC 6455 WebSocket 帧解析（`BenchmarkSiteWSParseFrame-4`）**：分配前校验 `MaxWSFrameBytes = 8 KiB` 并原地去掩码，实测 **`101.1 ns/op`、`96 B/op`、`1 alloc/op`**；
   - **纯 Go Memcached ASCII 线缆解析与往返（`internal/memcacheddecoy`, v5.1.0）**：`BenchmarkMemcachedReadCommand-4` 栈上 `[256]byte` 起步并在分配前强检 `MaxValueBytes = 16 KiB` / `MaxLineBytes = 4096`，实测 **`330.3 ns/op`、`75 B/op`、`3 allocs/op`**；真实回环 TCP `get` JSON 往返（`BenchmarkMemcachedRoundTrip-4`）仅 **`5.69 µs/op`、`371 B/op`、`5 allocs/op`**，与 Redis TCP 往返（`5.79 µs/op`）和 SMTP TCP 往返（`5.62 µs/op`）同处 `5.6–5.8 µs` 区间；
   - **纯 Go RFC 4511 LDAPv3 ASN.1 BER 解码与目录会话往返（`internal/ldapdecoy`, v5.1.0）**：`BenchmarkLDAPReadMessage-4` 分配前拒 `0x80` 不定长、`numOctets > 4` 与超 `32 KiB` 帧并递归解析 `SearchRequest` 过滤器，实测 **`1,905 ns/op`（`1.91 µs`）、`2,488 B/op`、`25 allocs/op`**；`BenchmarkLDAPRoundTrip-4` 完成 Simple Bind 验签 + Subtree Search 输出 3 条世界品牌化 Entry（幂等签发 2 枚 `ChannelLDAP=26`）+ Unbind 全会话仅 **`90.33 µs/op`**，与 PG 完整会话（`75.52 µs/op`）和 MySQL 完整会话（`76.91 µs/op`）处于同一量级；
   - **纯 Go TLS ClientHello JA4 解析（`BenchmarkTLSParseClientHelloJA4-4`）**：`773.5 ns/op`、`122 B/op`、`4 allocs/op`，仅占单次 ECDSA P-256 握手往返（`754.63 µs/op`）的 **0.10%**；与 Redis `ReadCommand`（`333.1 ns/op`）、SMTP `ReadLine`（`406.5 ns/op, 1 alloc`）、PostgreSQL `ReadStartup`（`462.3 ns/op`）、DNS `ParseQuery`（`557.2 ns/op`）、SSH `ReadPacket`（`994.6 ns/op`）共同构成全栈亚微秒线缆解析底座。
3. **57 族 Core + 15 族 Edge = 72 族 OpenMetrics 观测面极致轻量化**：
   在 v5.1.0 扩展至 **57 Core 族 / 63 条序列**（末尾追加 `#56 ouroboros_ldap_probes_total` 与 `#57 ouroboros_memcached_probes_total`）后，`Store.MetricsSnapshot()`（**`875.0 ns/op`, `256 B/op`, `2 allocs/op`**）相比全量 `Store.Snapshot()`（`30,276 ns/op`, `46,280 B/op`, `149 allocs/op`）延迟下降 **34.6×**、堆分配字节下降 **180.8×**、对象分配数下降 **74.5×**；`Edge RenderMetrics` 覆盖全部 **15 族 / 15 序列**仅 **`2.15 µs/op`, `4,096 B/op`, `1 alloc/op`**。
4. **毫秒级部署安全全检与 12 项 ATT&CK 流式取证吞吐**：
   `BenchmarkDoctorRun-4` 升级校验 **57 族**实时回环控制台指标后一次跑完全部 7 项离线与在线审计仅需 **`1.67 ms/op`**；`BenchmarkForgeCompileHAR-4` 仅需 **`691.41 µs/op`**；`BenchmarkForensicsAnalyze-4` 升级 **12 项 ATT&CK**（新增 `T1087.002` 与 `T1213` Memcached 识别）后仍维持 **`32.67 MB/s`**（`1.45 ms/op`），分析 `100 MiB` 离线归档日志仅需约 **3 秒**。

---

## 6. 与 ARTEX 防御延迟预算的工程对照

| 防御环节 | 架构延迟预算 / 设计目标 | 实测微基准 / 仿真数据 | 预算占用与工程结论 |
| :--- | :--- | :--- | :--- |
| **Edge 规则匹配 + 零分配熔断 + 一致性哈希** | Fail-Open 总预算 `< 50 ms`（`-verdict-timeout 50ms`） | `EdgePolicyMatch` `2.54 µs` + `EdgeBreakerAllowDivert` `0.46 µs` + `EdgeSelectDecoy` `0.02 µs` = **`3.02 µs`** | 占 `50 ms` 预算的 **0.006%**；16 节点多诱饵池与原生 `-tls-listen` 选路几乎零成本 |
| **全协议线缆与 TLS JA4 亚微秒/微秒级解析** | 零阻塞 `Accept()` 循环、分配前强检零 OOM 风险 | `MySQLReadPacket` **`0.10 µs`**、`WSParseFrame` **`0.10 µs`**、**`MemcachedReadCommand` `0.33 µs`**、`RedisReadCommand` `0.33 µs`、`TLSParseClientHelloJA4` **`0.77 µs`**、**`LDAPReadMessage` `1.91 µs`** | JA4 解析仅占单次 ECDSA 握手开销（`754.63 µs`）的 **0.10%**；MySQL/WS 约 `100 ns` 级，Memcached/Redis 约 `330 ns` 级，LDAP BER 仅 `1.9 µs` |
| **Console 实时裁决与 HMAC 联邦同步** | `-verdict-timeout 50ms` 硬超时 Fail-Open；联邦 `250ms` 推送 | `StoreVerdictForIP` **`1.83 µs`**；`FederationSignVerify` `4.22 µs` + `FederationMerge` **`53.92 ns`** | 引擎裁决与联邦验签合并合计不足 `6.2 µs`，跨节点联邦免疫零延迟拖累 |
| **全协议/目录/缓存/容器 API 合成 vs 自适应 Tarpit** | Core Tarpit `[150 ms, 900 ms..15 s]`；Edge L3/L4 Tarpit `[0..5 s]` | `DNSHandlePacket` `4.70 µs`、`SMTPRoundTrip` `5.62 µs`、**`MemcachedRoundTrip` `5.69 µs`**、`RedisRoundTrip` `5.79 µs`、`DotEnv` `19.16 µs`、`CloudIMDS` `22.03 µs`、`GraphQL` `56.63 µs`、`SiteContainerAPI` `59.38 µs`、`SiteAIGateway` `67.39 µs`、`PGRoundTrip` `75.52 µs`、`MySQLRoundTrip` `76.91 µs`、**`LDAPRoundTrip` `90.33 µs`**、`APISecretRotate` `106.95 µs` | 引擎执行耗时与 Tarpit 拖延相差 **3–5 个数量级**；全部 TCP/UDP 协议诱捕、WebSocket `Hijack()` 与 Tarpit 均在引擎锁外执行，不阻塞热路径 |
| **认知摩擦与攻防经济不对称比** | 迫使多 Worker LLM Agent 消耗远高于防守算力的推理成本 | `ouroboros-sim v5.1.0` 实测 `total_est_tokens = 19.75M`、`avg_est_adcr = 3,863.74×`（CPU `1,068.51 ms` + 出口 `3.93 MiB`） | 零防守侧 LLM 达成三千八百倍以上成本剪刀差，LDAPv3/Memcached/MySQL/Docker OCI/WS/TLS JA4 全协议诱捕与认知摩擦 L0–L3 协同放大对手预算消耗 |
| **离线编译、8 项预检、Doctor 7 项自检、取证与 CI 回归门禁** | 单次 CI 门禁 `< 5 s`；自动化部署审计与基线对比防退化 | `ForgeCompileHAR` `0.69 ms` + `BridgeCompileFull` `0.79 ms` + `BridgePreflightDir` `1.03 ms` + `ForensicsAnalyze` `1.45 ms`（`32.67 MB/s`）+ `DoctorRun` `1.67 ms` + `ouroboros-sim` `206.64 ms` = **`~212.3 ms`** | 全套离线编译 + 8 项预检 + 7 项 Doctor 审计（57 族）+ 12 项 ATT&CK 离线取证 + 1,024 请求全开 17 项并发回归 + `-compare` 闸门总计不足 **0.22 秒** |

---

## 7. 相关文档

- Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 ESMTP/SMTP、**RFC 4511 LDAPv3 目录诱饵（`internal/ldapdecoy`）与 Memcached ASCII 缓存诱饵（`internal/memcacheddecoy`）**完整规范详见 [数据面与目录/缓存/邮件凭据诱捕手册](data-decoys.md)。
- MySQL Protocol v10 诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面与 `ouroboros doctor` 7 项审计（57 族默认校验）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 纯 Go TLS JA4 被动指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 `ouroboros-sim` CI/CD 回归闸门完整规范详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **12 项** MITRE ATT&CK（含 `T1087.002` 与 `T1610`）离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 多诱饵一致性哈希高可用池、L3/L4 自适应分流 Tarpit、原生 `-tls-listen` 与 15 族 Edge OpenMetrics 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- 5 格式摄入与 `ouroboros-forge diff` 详见 [离线场景编译器指南](forge.md)。
- `-nodes` 联邦拓扑编译、8 项 `preflight` 与 `ouroboros-sim v5.1.0`（含 `-ldap`/`-memcached`/`-compare`）详见 [Bridge 与 Sim 指南](bridge.md)。
- RFC 1035 UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 原生 OpenMetrics **57 Core (63 序列) + 15 Edge (15 序列) = 72 指标族 / 78 序列**、**26 条 Prometheus 告警**与生产编排套件详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步回放剧本与全仓 **24 个原生 Go `func Fuzz*`（跨 17 包）**详见 [主动防御评估体系](evaluation.md)。
- 系统锁序、有界内存常量与 **28/28 有测 Go 包**全景详见 [系统架构与包契约](architecture.md)。
