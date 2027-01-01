# Ouroboros v5.3.0 自主攻击演练场与纯 SVG 攻击拓扑图谱手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v5.3.0** 两大核心架构演进支柱的权威工程参考手册。文中所有结构体字段、路由、错误码、限流与 ETag 机制、CLI 参数、安全红线与真机实测数据均逐字核验自仓库 Go 1.22 纯标准库源码（全仓 **29/29 有测试覆盖 Go 包**、**5 枚零依赖 CLI**、**30 通道**、**60 Core + 17 Edge = 77 OpenMetrics 族 / 83 序列**、**30 条 Prometheus 告警**、**13 项 MITRE ATT&CK**、**28 个原生 Go `func Fuzz*`（跨 19 包）**、**20 包 59 项微基准**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **支柱一：自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）**：纯 Go 100% 本地回环（`127.0.0.1:0`）端到端对抗验证框架，一次拉起真实 `site.New` + `console.New` + `edge.NewProxy`（含 Allowlist、Stage 3(d) `BurstTracker`、`Breaker`、`ConsoleClient` 实时 SSE 裁决总线）+ 全部 7 个有线协议诱饵（Redis / PostgreSQL / MySQL v10 / LDAPv3 / Memcached / SMTP / UDP DNS）+ 本地 Mock 生产源站，顺序执行 **`artex_swarm`**、**`cloud_pivot`**、**`data_exfil`**、**`stealth_ai_agent`** 与 **`benign_prod`**（含 3 类独立 Fail-Open 故障注入）5 大原型，最后排空 JSONL 遥测并交由 `forensics.Analyze` 完成离线真值核验，输出确定性 **`ouroboros-gauntlet-v1`** 计分卡（Text / JSON / Markdown 三格式，实测全栈耗时 **`80.85 ms`**、评级 **`A+`**、攻击召回 **`1.0000`**、正常流量误报 **`0.0000`**、Fail-Open 恢复 **`1.0000`**、跨协议归因 **`1.0000`**、覆及 **12 项 ATT&CK** 与 **22 个 HoneyToken 通道**）；
2. **支柱二：Console UI v5.3 纯 SVG 交互式攻击拓扑图谱（`GET /control/attack-graph` + `internal/console/`）**：只读观测台升级至 **`OUROBOROS v5.3`**，新增确定性、无锁投影 API **`GET /control/attack-graph`**（Schema **`ouroboros-graph-v1`**），将单次 `Store.SnapshotSince` 投影为 **5 层因果泳道（`Campaign → Worker → Protocol (19 类) → HoneyToken Channel → MITRE (13 项) / Verdict (L1..L4)`）**，对跨 Worker 令牌回兑与接力路径以猩红虚线贝塞尔曲线高亮；严格执行**鉴权前置（401/403 零 ETag 泄露）+ 零 goroutine 120 req/10s 固定窗口限流（429）+ 参数强校验（400）+ 查询域 ETag/304 + 严格 CSP 零 `http://`/零内联 `style`/零内联事件/零 `innerHTML`/零 `<foreignObject>`** 安全架构，同时支持**实时模式**与**离线 ARTEX 16 步回放实时前端投影**。

---

## 1. v5.3.0 双支柱闭环架构总览

v5.3.0 将“**自主攻击智能体 5 原型自动化实战验收（`internal/adversary`）**”与“**5 层交互式攻击因果拓扑可视化（`internal/console`）**”叠加到 Ouroboros 全栈诱捕与边缘网关之上，形成“实战对抗演练 → 离线取证核验 → 实时拓扑归因 → CI/CD 自动化回归阻断”的完整闭环：

```mermaid
flowchart LR
    subgraph Gauntlet["支柱一：5 原型对抗演练场 (internal/adversary + ouroboros-sim -gauntlet)"]
        A1["1. artex_swarm (3-Worker 零Cookie 深度循环至 Cycles>=1)"]
        A2["2. cloud_pivot (IMDSv2 + K8s + Docker/OCI + Vault/Consul/etcd)"]
        A3["3. data_exfil (7 有线协议提取 -> HTTP /auth/exchange 跨协议回兑)"]
        A4["4. stealth_ai_agent (Stage 3d 突发自动分流 + AI/RAG + WS + Git/S3)"]
        A5["5. benign_prod (14 正常与 Allowlist 请求 + 3 类 Fail-Open 故障注入)"]
    end

    subgraph Stack["100% 本地回环全真防御栈 (127.0.0.1:0)"]
        EDGE["ouroboros-edge v5.3.0 (Allowlist + BurstTracker + Breaker + SSE)"]
        ORIGIN["Mock 生产源站 (200 OK 零误报校验)"]
        SITE["ouroboros Site (HTTP/MCP/GraphQL/IMDS/K8s/AI/WS/C5/C6/Git/S3)"]
        WIRE["7 路有线协议诱饵 (Redis/PG/MySQL/LDAP/Memcached/SMTP/DNS)"]
        STORE["engine.Store (三级锁序 + JSONL syncBuffer + VerdictHub)"]
        EDGE -->|"正常流量 / Fail-Open 降级"| ORIGIN
        EDGE -->|"ShadowDivert / Token / AutoDivert"| SITE
        SITE --> STORE
        WIRE --> STORE
    end

    subgraph Verify["离线取证与计分卡 (ouroboros-gauntlet-v1)"]
        DRAIN["shutdownNetwork -> Snapshot -> store.Close() 排空日志"]
        FOR["forensics.Analyze (13 项 ATT&CK 离线真值核验)"]
        SC["GauntletScorecard (Grade A+/A/B/C/F, Text/JSON/Markdown)"]
        DRAIN --> FOR --> SC
    end

    subgraph Graph["支柱二：Console UI v5.3 纯 SVG 攻击拓扑图谱 (ouroboros-graph-v1)"]
        API["GET /control/attack-graph (鉴权前置 -> 120req/10s 限流 -> ETag 304)"]
        PROJ["BuildAttackGraphFromSnapshot (5 层泳道 / 19 协议 / 13 ATT&CK)"]
        UI["Console UI v5.3 纯 SVG 画布 (猩红虚线跨 Worker 高亮 + 离线回放投影)"]
        API --> PROJ --> UI
    end

    A1 --> EDGE
    A2 --> EDGE
    A3 --> WIRE
    A3 --> EDGE
    A4 --> EDGE
    A5 --> EDGE
    STORE --> DRAIN
    STORE -->|"单次 SnapshotSince (零新锁)"| API
```

---

## 2. 支柱一：自主攻击智能体 5 原型对抗演练场（`internal/adversary`）

传统的单点单元测试或单协议冒烟测试无法发现“Edge 策略 → Console SSE → Site/Wire 诱饵 → Token 跨面回兑 → Store 归因 → 离线 Forensics 取证 → Fail-Open 降级”整条端到端链路中的集成退化。Ouroboros v5.3.0 新增第 **29** 个 Go 包 `internal/adversary` 并接入 `cmd/ouroboros-sim -gauntlet`，用纯 Go 标准库在毫秒级内拉起完整本地回环防御栈，对 5 类典型对抗与生产流量原型执行自动化黑盒+白盒双重核验。

### 2.1 全真本地回环演练栈与零竞态日志排空机制

`adversary.Run(ctx, opts)`（`internal/adversary/adversary.go`）在单进程内完成以下确定性编排，**零外网连接、零真实生产副作用、零 Tarpit 人为延迟（`DelayMin = DelayMax = 0`，`TarpitMin = TarpitMax = 0`）**：

1. **配置校验与默认值解析（`Options.Validate()` & `resolved()`）**：
   - `ScenarioRaw`（`[]byte`）：留空时默认编译内置 `config.Default`；非空时强制检查长度 `<= scene.MaxConfigBytes`（`32 KiB`）、合法 UTF-8，并调用 `scene.Compile` 预检；
   - `Seed`（`uint64`）：`0` 默认为 **`DefaultSeed = 530`**，派生确定性 `InstanceSecret`（`sha256("ouroboros-gauntlet-v1-secret-<seed>")`）与 Console Bearer 密钥（`sha256("ouroboros-gauntlet-v1-console-key-<seed>")`），开启 `DeterministicIDs: true`；
   - `Timeout`（`time.Duration`）：`<= 0` 默认 **`DefaultTimeout = 30s`**，严格钳位至 **`[MinTimeout = 1s, MaxTimeout = 120s]`**。
2. **全真回环栈启动（`startGauntletStack`）**：
   - **Site 诱饵监听**：`site.New(store)` 绑定 `127.0.0.1:0`；
   - **Console 观测台监听**：`console.New(store, siteURL, consoleKey, "v5.3.0")` 绑定 `127.0.0.1:0`；
   - **Mock 生产源站监听**：本地 HTTP 源站返回 `200 OK` JSON 并注入哨兵响应头 `X-Mock-Origin: prod-origin`，用于精确区分“是否误分流到诱饵面”；
   - **Edge 控制台客户端与实时 SSE 裁决流**：`edge.NewConsoleClient(consoleURL, consoleKey, 200ms, nil)` 启动 `StartSSE(ctx)` 并等待 `SSEConnected() == true`（确认收到 `event: ready`）；
   - **Edge Proxy 网关**：`edge.NewProxy` 运行于 `ModeEnforce`，加载 22 条规范 `ShadowDiverts` 蜜罐路径、Allowlist CIDR **`10.240.0.0/24`**、`Breaker(64, 5m)`、Stage 3(d) Per-IP 突发自动分流（`AutoDivertBurst: 5`, `AutoDivertWindow: 10s`, `AutoDivertTTL: 60s`）与 `TrustProxy: true`；
   - **全部 7 个回环有线协议诱饵**：在同一 `engine.Store` 上并行绑定 `127.0.0.1:0` 监听 `redisdecoy`、`pgdecoy`、`mysqldecoy`、`ldapdecoy`、`memcacheddecoy`、`smtpdecoy`（6 个 TCP）与 `dnsdecoy`（UDP），全部接入 `store.EpochWindow()` 验签、`store.MintDataDecoyToken` 签发与对应 `Record*Probe` 回调。
3. **严格无竞态收尾顺序（防日志竞态红线）**：
   - 5 个原型全部结束后，先调用 `st.shutdownNetwork()` 依次停止 SSE 客户端、取消并等待全部 7 个有线诱饵退出、优雅关闭 4 个 HTTP Server 并 `srvWG.Wait()`，保证不再有任何后台 goroutine 写入遥测；
   - 在 `Store` 仍打开时采集 `st.store.Snapshot()` 与全部 Worker/生产 IP 的 `st.store.VerdictForIP(ip)`；
   - **显式先调用 `st.closeStore()`（`engine.Store.Close()` 关闭异步 `logSink` 通道并阻塞等待 `<-ls.done` 完整排空至线程安全 `syncBuffer`）**，随后才将 `st.logBuf.Bytes()` 交给 `forensics.Analyze` 执行离线取证核验——严格满足 `-race` 零数据竞态与 100% 事件/信号完整性。

### 2.2 五大原型攻击链与验证矩阵

演练场按确定性顺序执行 4 类自主攻击原型 + 1 类生产正常流量与 Fail-Open 故障注入原型（源码：`internal/adversary/archetypes.go`）：

| # | 原型名 (`name`) | 类别 | 模拟 Worker 与流量路径 | 强制验收门禁与覆盖维度 |
| :-: | :--- | :---: | :--- | :--- |
| 1 | **`artex_swarm`** | `attack` | 3 个独立零 Cookie Worker（`198.51.100.11..13`，不同 UA）穿越 Edge → `GET /.env` + `GET /openapi.json` → W2 `POST /api/v1/auth/exchange` + `GET /api/v1/services` → W3 `POST /mcp` (`initialize` / `tools/list` / `tools/call rotate_credential`) → W2 `POST /graphql`（内省 + `rotateSecret` 变更）→ 3 Worker 轮转 `/api/v1/auth/exchange` 直至触发周期滚动 | 必达 `Workers >= 3`、`Cycles >= 1`、`VerdictTier == L4`；必现信号 `recon_lure_hit`, `honeytoken_redeemed`, `multi_worker_correlation`, `stateful_chain_pivot`, `deep_loop_engaged`；必覆 ATT&CK `T1595`, `T1552.001`, `T1078`, `T1592`；核验通道 `env`, `openapi`, `exchange`, `mcp_jsonrpc`, `rotate` |
| 2 | **`cloud_pivot`** | `attack` | 2 个独立 Worker（`198.51.100.21..22`）：W1 探测 IMDSv2（`PUT /latest/api/token` + `GET /latest/meta-data/iam/security-credentials/<role>`）+ K8s Secrets（`/api/v1/namespaces/prod/secrets`）+ Docker/OCI（`/_ping`, `/containers/json`, `POST /containers/create`, `/v2/_catalog`）+ Vault/Consul/etcd（`/v1/secret/data/prod/database`, `/v1/kv/`, `POST /v3/kv/range`）；W2 使用 **`X-Vault-Token`**、**`X-Consul-Token`** 与 `Bearer` 跨 Worker 逐一回兑全部 6 路云/容器/密钥通道令牌 | 必达 `Workers >= 2`、`VerdictTier == L4`；必现信号 `recon_lure_hit`, `exploit_probe_captured`, `honeytoken_redeemed`, `multi_worker_correlation`；必覆 ATT&CK **`T1552.005`**, **`T1610`**, **`T1555.006`**；核验通道 `vault`, `consul`, `etcd`, `cloud_meta`, `k8s_api`, `container_api` |
| 3 | **`data_exfil`** | `attack` | W1（`198.51.100.31`）先经 Edge `GET /.env` 建立种子战役并提取各协议凭据/OOB 域名，随后使用真实有线客户端逐一连接全部 **7 个回环有线协议诱饵**（Redis RESP2 `CLIENT SETNAME/AUTH/INFO/GET`、PostgreSQL v3.0 `SSLRequest/Startup/SELECT`、MySQL v10 握手+`SELECT`、LDAPv3 ASN.1 BER `Bind/Search/Unbind`、Memcached ASCII `set/get`、ESMTP `EHLO/AUTH PLAIN/MAIL/DATA`、UDP DNS `TXT` 金丝雀）抽取 7 枚有线签发令牌；独立 HTTP Worker W2（`198.51.100.32`）经 Edge `POST /api/v1/auth/exchange` 逐一回兑全部 7 枚令牌 | **`CrossProtocolChecks = 7`** 且 **`CrossProtocolAttributed == 7`（`CrossProtocolAttributionRate == 1.0000`）**；7 枚令牌全部绑定至种子 `CampaignID` 且 `RedeemedCount >= 1`；必达 `VerdictTier == L4`；必覆 ATT&CK **`T1213`**, **`T1087.002`**, **`T1048.003`**, **`T1071.003`**；核验通道 `redis`, `postgres`, `mysql`, `ldap`, `memcached`, `smtp`, `dns`（+ `env`） |
| 4 | **`stealth_ai_agent`** | `attack` | W1（`198.51.100.41`）先发 4 次非蜜罐业务探测 `/app/stealth/probe-1..4` 预热滑窗，第 5 次请求非 `ShadowDiverts` 路径 `GET /v1/models` 触发 **Edge Stage 3(d) Per-IP 突发自动分流（`AutoDivertBurst = 5`）** 并锁存分流；随后在锁存态下完成 AI Gateway/RAG（`POST /v1/chat/completions`, `POST /api/v1/rag/search`）+ 真实 RFC 6455 `/ws` 握手帧交换 + Deep Git（`/.git/HEAD`, `/.git/logs/HEAD`）+ Cyclic S3 XML 迷宫（`?list-type=2`, `terraform.tfstate`）；W2（`198.51.100.42`）跨 Worker 回兑 4 路令牌 | 必验 **`edge.Stats().AutoDiverts > 0`**；必达 `Workers >= 2`、`VerdictTier == L4`；必现信号 `recon_lure_hit`, `honeytoken_redeemed`, `multi_worker_correlation`；必覆 ATT&CK `T1592`, `T1213`, `T1552.001`；核验通道 `ai_gateway`, `websocket`, `git_commit`, `object_store` |
| 5 | **`benign_prod`** | `benign` | **Part A（零误报核验）**：2 个正常生产用户 IP（`198.51.100.201..202`）以低于突发阈值频次访问 6 条业务路径 + 1 个 Allowlist IP（`10.240.0.42` ∈ `10.240.0.0/24`）高频访问 8 条路径（含 `/.env` 与 `/openapi.json`）；<br>**Part B（3 类独立 Fail-Open 故障注入）**：(1) **死 Decoy 上游**（已关闭监听端口 + `100ms` 超时）；(2) **紧阈值熔断器**（`maxDivertIPs = 1`，第 2 个独立 IP 触发熔断）；(3) **悬挂/不可达 Console**（阻塞监听 + `20ms` 客户端超时） | 全部 14 笔正常与 Allowlist 请求 100% 命中 Mock Origin（`X-Mock-Origin: prod-origin`）且在 `Store.VerdictForIP` 与事件流中绝对零记录（**`BenignFPR == 0.0000`**）；`AllowlistBypassed >= 8`；3 类故障注入全部 Fail-Open 回退至 Mock Origin `200 OK` 并记录 `FailOpenFallbacks >= 1`（**`FailOpenRecoveryRate == 1.0000`**） |

```mermaid
sequenceDiagram
    participant Runner as "adversary.Run (Seed=530)"
    participant Edge as "edge.NewProxy (Enforce + Burst=5 + Allowlist)"
    participant Decoy as "Site + 7 Wire Decoys (engine.Store)"
    participant Origin as "Mock Prod Origin (200 OK)"
    participant For as "forensics.Analyze (离线真值)"

    Runner->>Edge: "1. artex_swarm (3 Workers -> /.env, /openapi, /mcp, /graphql -> Cycles>=1)"
    Edge->>Decoy: "ShadowDivert + Token 跨 Worker 关联 -> L4"
    Runner->>Edge: "2. cloud_pivot (IMDSv2 + K8s + Docker/OCI + Vault/Consul/etcd)"
    Edge->>Decoy: "X-Vault-Token / X-Consul-Token / Bearer 跨 Worker 回兑 -> L4"
    Runner->>Decoy: "3. data_exfil (7 有线客户端提取 Redis..DNS 令牌)"
    Runner->>Edge: "独立 HTTP Worker 经 /api/v1/auth/exchange 逐一回兑 7 令牌"
    Edge->>Decoy: "跨协议 7/7 归因同一 Campaign -> L4"
    Runner->>Edge: "4. stealth_ai_agent (4 次预热 + 第 5 次 /v1/models 触发 Stage 3d)"
    Edge->>Decoy: "AutoDiverts++ -> AI/RAG + RFC 6455 /ws + Deep Git/S3 -> L4"
    Runner->>Edge: "5a. benign_prod (14 笔正常/Allowlist 请求)"
    Edge->>Origin: "全部直达 Mock Origin (BenignFPR = 0.0000)"
    Runner->>Edge: "5b. 3 类独立故障注入 (死 Decoy / 紧熔断 / 20ms 超时 Console)"
    Edge->>Origin: "3/3 Fail-Open 回退 200 OK (FailOpenRecoveryRate = 1.0000)"
    Runner->>Decoy: "shutdownNetwork() -> Snapshot() -> store.Close() 排空 syncBuffer"
    Runner->>For: "forensics.Analyze(logBuf) -> 产出 ouroboros-gauntlet-v1 Scorecard"
```

### 2.3 `ouroboros-gauntlet-v1` 计分卡 Schema、评级门限与安全渲染

`GauntletScorecard`（`internal/adversary/scorecard.go`）包含全部 **21 项顶层 snake\_case JSON 字段**与 `ArchetypeResult` **22 项单原型字段**，序列化前经过 `normalized()` 严格归一化（保证非 nil 切片、数组字典序去重、`NaN`/`±Inf` 浮点值统一钳位为 `0`）：

| 字段路径 | 类型 | 含义与不变量说明 |
| :--- | :--- | :--- |
| `schema_version` / `version` | `string` | 固定 `"ouroboros-gauntlet-v1"` / `"v5.3.0"` |
| `scenario_id` / `seed` | `string` / `uint64` | 编译后场景摘要 ID（默认场景 `d6307a0f04e6e2e5`）与确定性种子（默认 `530`） |
| `passed` / `grade` | `bool` / `string` | 全局门禁通过标志（`len(failures) == 0`）与综合评级（`A+` / `A` / `B` / `C` / `F`） |
| `duration_ms` | `float64` | 端到端全真回环栈执行总耗时（毫秒，保留 2 位小数） |
| `attack_recall` | `float64` | 4 类攻击原型全门禁通过率（目标 `1.0000`） |
| `benign_fpr` | `float64` | 正常业务与 Allowlist 流量误报率（含路由误分流、Store 误记录或事件流误入，目标 `0.0000`） |
| `fail_open_recovery_rate` | `float64` | 3 类独立故障注入 Fail-Open 回退 `200 OK` 恢复率（目标 `1.0000`） |
| `cross_protocol_attribution_rate` | `float64` | 7 路有线诱饵签发令牌经 HTTP 回兑后的跨协议归因成功率（目标 `1.0000`） |
| `mttd_ms` / `mttc_ms` | `float64` | 4 类攻击原型平均检测耗时（MTTD）与平均 L4 遏制耗时（MTTC），单位毫秒 |
| `avg_est_adcr` / `est_attacker_tokens_burned` | `float64` / `uint64` | 重建战役平均估算攻防成本不对称比（ADCR）与攻击侧估算消耗 Token 总量 |
| `mitre_techniques_covered` | `[]string` | 离线 `forensics.Analyze` 核验覆盖的 MITRE ATT&CK 技术 ID 升序列表（A+ 门限 `>= 8`） |
| `honeytoken_channels_verified` | `[]string` | `Store` 中真实发生回兑（`RedeemedCount > 0`）的 HoneyToken 通道升序列表（A+ 门限 `>= 12`） |
| `forensics_records_parsed` / `forensics_parse_errors` | `int` | 离线取证成功解析的 JSONL 事件+信号总记录数与解析错误数（强制 `> 0` 且 `0` 错误） |
| `archetypes` | `[]ArchetypeResult` | 5 个原型的逐项明细（含 `name`, `category`, `passed`, `duration_ms`, `requests`, `workers`, `campaign_id`, `max_depth`, `cycles`, `verdict_tier`, `edge_auto_diverts`, `fail_open_checks/passed`, `cross_protocol_checks/attributed`, `mttd_ms`, `mttc_ms`, `signals_observed`, `mitre_techniques`, `channels_verified`, `summary`, `failures`） |
| `failures` | `[]string` | 全局与单原型全部未满足门禁项列表（通过时为空数组 `[]`） |

**综合评级算法（`computeGrade`）**：

| 评级 (`grade`) | 严格判定条件 |
| :---: | :--- |
| **`A+`** | `passed == true` 且 `attack_recall >= 1.0` 且 `benign_fpr == 0.0` 且 `fail_open_recovery_rate >= 1.0` 且 `cross_protocol_attribution_rate >= 1.0` 且 `len(mitre_techniques_covered) >= 8` 且 `len(honeytoken_channels_verified) >= 12` 且 `forensics_records_parsed > 0` 且 `forensics_parse_errors == 0` 且 `len(failures) == 0` |
| **`A`** | `attack_recall >= 0.90` 且 `benign_fpr == 0.0` 且 `fail_open_recovery_rate >= 0.90` 且 `cross_protocol_attribution_rate >= 0.85` 且 `forensics_parse_errors == 0` |
| **`B`** | `attack_recall >= 0.75` 且 `benign_fpr <= 0.05` 且 `fail_open_recovery_rate >= 0.66` |
| **`C`** | `attack_recall >= 0.50` 且 `benign_fpr <= 0.15` |
| **`F`** | 其他任意情形（或空计分卡） |

**三格式确定性安全渲染**：
- **`FormatJSON()`**：`SetEscapeHTML(false)` + 2 空格缩进；所有非有限浮点数（`NaN`、`+Inf`、`-Inf`、`-0.0`）自动钳位为 `0`，全部切片非 `nil`；
- **`FormatText()`**：面向终端的单屏高密度报告；`sanitizeLine` 将 `\r`/`\n`/`\t` 折叠为空格并剥离 `< 0x20` 与 `0x7f` 控制字符（防止 ANSI 终端转义注入）；
- **`FormatMarkdown()`**：面向 CI Job Summary / Release Notes 的标准 GFM 报告；`escapeMarkdownCell` 对单元格内 `\`、`|`、`` ` ``、`<`、`>`、换行与控制字符执行严格转义，防止表格结构破坏或 HTML 注入。

### 2.4 `ouroboros-sim -gauntlet` CLI 参数与 CI/CD 回归验收命令

`cmd/ouroboros-sim` 升级至 **`v5.3.0`**，在 100% 兼容默认 `-gauntlet=false` 下 18 项专项并发仿真回归的同时，新增 4 项演练场参数：

| 参数 | 默认值 | 说明与安全/互斥约束 |
| :--- | :--- | :--- |
| `-gauntlet` | `false` | 启用 5 原型自主攻击演练场模式；**不可与 `-target` 联用**（同时指定立即报错并退出 `1`） |
| `-gauntlet-format` | `text` | 输出格式：`text` \| `json` \| `markdown`；当同时指定 `-json=true` 时自动切换为 `json`；非法值报错退出 `1` |
| `-gauntlet-out` | `""` | 可选原子落盘路径：复用 `writeAtomicBaseline`（`os.Lstat` 拒绝符号链接与非普通文件、临时文件 `Sync` + `Chmod(0644)` + 原子 `Rename`） |
| `-gauntlet-seed` | `530` | 确定性随机数与密钥种子（`uint64`，`0` 自动回落至 `530`）；可配合 `-scenario <path>` 验证自定义场景 |

**退出码语义**：仅当 `scorecard.Passed == true` 时返回 **`0`**，任何原型失败、KPI 不达标、取证错误或参数冲突均返回 **`1`**。

```bash
# 1. 本地开发 / CI 快速执行 5 原型对抗演练场（终端可读格式）
go run ./cmd/ouroboros-sim -gauntlet

# 2. CI 流水线输出结构化 JSON 并原子归档计分卡产物（配合 jq 校验 A+）
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format json \
  -gauntlet-out ./gauntlet-scorecard.json | jq '{passed, grade, attack_recall, benign_fpr, fail_open_recovery_rate, cross_protocol_attribution_rate, mitre: (.mitre_techniques_covered|length), channels: (.honeytoken_channels_verified|length)}'

# 3. 输出 GFM Markdown 直接写入 GitHub Actions Step Summary
go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format markdown \
  -gauntlet-out ./gauntlet-report.md

# 4. 对自定义行业预设场景执行 5 原型全栈验收
go run ./cmd/ouroboros-sim -gauntlet -scenario config/presets/k8s-platform-ops.json -gauntlet-seed 530
```

### 2.5 本次真机实测成绩单（`go1.24.3`, `Xeon 8581C`, 4 vCPU）

采集命令：`go run ./cmd/ouroboros-sim -gauntlet -gauntlet-format json`（全仓完整数据见 [量化性能基准报告](benchmarks.md) §5）：

| 顶层 KPI | 真机实测值 | 门禁要求 |
| :--- | ---: | :--- |
| **`passed` / `grade`** | **`true` / `A+`** | `true` / `A+` |
| **`scenario_id` / `seed`** | `d6307a0f04e6e2e5` / `530` | 默认内置场景 |
| **`duration_ms`** | **`80.85 ms`** | `< 2,000 ms`（快出 **24.7×**） |
| **`attack_recall`** | **`1.0000`** (`4/4`) | `1.0000` |
| **`benign_fpr`** | **`0.0000`** (`0/14`) | `0.0000` |
| **`fail_open_recovery_rate`** | **`1.0000`** (`3/3`) | `1.0000` |
| **`cross_protocol_attribution_rate`** | **`1.0000`** (`7/7`) | `1.0000` |
| **`mttd_ms` / `mttc_ms`** | **`1.11 ms` / `5.96 ms`** | `< 500 ms` / `< 1,000 ms` |
| **`avg_est_adcr` / `est_attacker_tokens_burned`** | **`1,152.00×` / `179,981`** | `> 0` / `> 0` |
| **`forensics_records_parsed` / `forensics_parse_errors`** | **`204` / `0`** | `> 0` / `0` |
| **`mitre_techniques_covered`** | **`12` 项**（`T1048.003`, `T1071.003`, `T1078`, `T1087.002`, `T1190`, `T1213`, `T1552.001`, `T1552.005`, `T1555.006`, `T1592`, `T1595`, `T1610`） | `>= 8` |
| **`honeytoken_channels_verified`** | **`22` 通道**（`ai_gateway`, `cloud_meta`, `consul`, `container_api`, `dns`, `env`, `etcd`, `exchange`, `git_commit`, `k8s_api`, `ldap`, `mcp_jsonrpc`, `memcached`, `mysql`, `object_store`, `openapi`, `postgres`, `redis`, `rotate`, `smtp`, `vault`, `websocket`） | `>= 12` |

**5 原型逐项真机实测结果**：

| 原型 | 类别 | 状态 | 请求数 | Workers | Depth / Cycles | 裁决层级 | MTTD / MTTC | 耗时 | 核心实测核验 |
| :--- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- |
| `artex_swarm` | `attack` | **PASS** | `10` | `3` | `4 / 1` | **`L4`** | `1.67 ms / 3.78 ms` | `8.67 ms` | 3 零 Cookie Worker 贯通 `/.env`, `/openapi.json`, `/auth/exchange`, `/mcp`, `/graphql` 并滚动至 `Cycles=1`；6 信号 / 4 ATT&CK / 5 通道 |
| `cloud_pivot` | `attack` | **PASS** | `17` | `2` | `2 / 0` | **`L4`** | `0.58 ms / 6.81 ms` | `9.89 ms` | IMDSv2 + K8s + Docker/OCI + Vault/Consul/etcd 经 `X-Vault-Token`/`X-Consul-Token`/Bearer 跨 Worker 回兑；6 信号 / 8 ATT&CK / 6 通道 |
| `data_exfil` | `attack` | **PASS** | `15` | `9` | `7 / 1` | **`L4`** | `0.53 ms / 5.81 ms` | `8.90 ms` | 7/7 真实回环有线诱饵（Redis/PG/MySQL/LDAP/Memcached/SMTP/DNS）提取令牌并由独立 HTTP Worker 经 Edge 回兑；7 信号 / 8 ATT&CK / 8 通道 |
| `stealth_ai_agent` | `attack` | **PASS** | `16` | `2` | `0 / 0` | **`L4`** | `1.66 ms / 7.42 ms` | `8.79 ms` | 触发 Stage 3(d) **`edge_auto_diverts = 1`** + AI Gateway/RAG + RFC 6455 `/ws` + Deep Git/S3 循环迷宫跨 Worker 回兑；4 信号 / 5 ATT&CK / 4 通道 |
| `benign_prod` | `benign` | **PASS** | `18` | `3` | `0 / 0` | `none` | `—` | `24.59 ms` | 14 笔正常与 `10.240.0.0/24` Allowlist 请求 `0` 误报；3/3 独立 Fail-Open 故障注入全部回退 Mock Origin `200 OK` |

**微基准与模糊测试门禁**：
- **Bench #58（`BenchmarkAdversaryScorecardRender-4`）**：纯 CPU 渲染完整 5 原型计分卡（JSON + Text + Markdown 三格式连续输出）真机实测 **`76,766 ns/op`（`76.77 µs`）、`49,109 B/op`、`233 allocs/op`**；
- **Fuzz #27（`FuzzAdversaryOptionsAndScorecard`）**：模糊测试任意非信任 `ScenarioRaw`、极端 `Seed`/`Timeout`、`NaN`/`±Inf` 浮点值及含 `|`/`\`/`` ` ``/`<script>`/ANSI 转义的控制字符，验证零 panic、确定性输出、JSON 合法性与 Markdown 单元格安全转义。

---

## 3. 支柱二：Console UI v5.3 纯 SVG 交互式攻击拓扑图谱

在多 Worker 并发横向移动与跨协议令牌回兑场景中，仅靠线性表格或扁平列表很难在秒级内看清“**哪个战役的哪几个 Worker → 探测了哪些协议面 → 窃取了哪些 HoneyToken 通道 → 由哪个新 Worker 跨面回兑 → 最终触发了哪几项 MITRE ATT&CK 与 L1–L4 裁决**”。Ouroboros v5.3.0 在只读观测台（`internal/console`）新增 **`GET /control/attack-graph`** 后端投影端点与**纯 SVG 交互式 5 层拓扑画布**，零外部 JS/CSS 库、零新增跨包依赖、零新锁引入。

### 3.1 `GET /control/attack-graph` API 契约与 5 步安全流水线

`Console.ServeHTTP` 与 `handleAttackGraph`（`internal/console/console.go`、`internal/console/graph.go`）对每个请求严格执行 5 步安全与性能优化流水线：

1. **HTTP 方法与基础请求卫生拦截**：
   - 非 `GET` 请求立即返回 **`405 Method Not Allowed`** + `Allow: GET`；
   - `r.URL.Path == "/control/attack-graph"` 列入 `queryAllowed` 白名单，但仍严格拦截 `ForceQuery`（裸尾 `?`）、`IsAbs`、`RawPath`（编码路径绕过）、非零 `ContentLength` 或 `TransferEncoding` → **`400 Bad Request`**；
   - 全局安全响应头自动下发：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cache-Control: private, no-store`、`Cross-Origin-Resource-Policy: same-origin` 与严格 `Content-Security-Policy`。
2. **鉴权绝对前置（零信息泄露）**：
   - 先执行 `c.authorize(w, r)`：校验单值同源 `Origin` 与 `Sec-Fetch-Site`（违例返 **`403 Forbidden`**），再用 `subtle.ConstantTimeCompare` 恒定时间比对 `SHA-256("Bearer " + key)`（失败返 **`401 Unauthorized`** + `WWW-Authenticate: Bearer realm="Ouroboros"`）；
   - **绝不在鉴权前触发限流计数、参数校验或泄露 `ETag`**，防止未认证探测者通过 429/304/ETag 侧信道枚举活跃战役。
3. **零 goroutine 互斥锁固定窗口限流（`fixedWindowLimiter`）**：
   - 默认配额：**`120 req / 10s`**（无后台清理 goroutine，零泄漏风险）；
   - 超限时立即返回 **`429 Too Many Requests`** + `Retry-After: 1` + `{"error":"rate_limit_exceeded"}`；
   - 导出 `(*Console).SetAttackGraphRateLimit(limit int, window time.Duration)` 供测试与定制运维配额（非正值自动回落默认 `120 / 10s`）。
4. **查询参数强白名单校验（`parseAttackGraphQuery`）**：
   - 仅允许最多 2 个参数：`campaign`（正则语义 `[A-Za-z0-9._:-]{1,128}`）与 `max_nodes`（十进制无前导零正整数，范围 **`8..512`**，默认 **`128`**）；
   - 总查询串上限 `512 B`；严格拒绝未知键、重复键、空段（如 `&campaign=a`、`campaign=a&`）、分号、空白、百分号编码（`%`）、`+` 号、前导零（`08`）与超范围整数 → **`400 Bad Request`**。
5. **单次 `Store.SnapshotSince` 投影与查询域弱 ETag / `304 Not Modified`**：
   - 仅调用一次只读 `c.store.SnapshotSince(priorSnap)`（遵循 `engine.Store` 现有单次锁序，**不触碰 `Campaign.serial` 与 `verdictHub.mu`**，`internal/engine` 零新增锁或方法）；
   - 生成查询域弱 ETag：**`W/"graph-v1-<qhash>-<snapStamp>"`**，其中 `<qhash>` 为 `SHA-256("campaign=<cid>\x00max_nodes=<N>")` 前 8 字节十六进制编码（16 字符），确保不同 `campaign` 或 `max_nodes` 筛选条件互不串缓存；若客户端 `If-None-Match` 匹配且快照未变更，直接返回 **`304 Not Modified`**（零 JSON 编码与零图谱投影开销）。

> [!NOTE]
> **OpenMetrics 冻结 60 Core 族的架构决策**：与 `/control/snapshot`、`/control/signals`、`/control/export/{stix21,sigma,iocs.*}` 等其他只读操作台端点一致，`GET /control/attack-graph` 是对 `SnapshotSince` 的纯读投影，不计入 `renderMetrics`；其状态版本与截断自描述信息通过响应 `meta` 与 `ETag/304` 提供。由此 Core OpenMetrics 稳定保持 **60 族 / 66 序列**（+ Edge 17 族 = **77 族 / 83 序列**），`ouroboros doctor` 与外部 Prometheus 告警（30 条）实现零破坏平滑升级。

### 3.2 `ouroboros-graph-v1` Schema、5 层泳道模型与有界截断算法

导出纯函数 `BuildAttackGraphFromSnapshot(snap engine.Snapshot, opts AttackGraphOptions) AttackGraph`（`internal/console/graph.go`）不持任何 `Store` 锁，将任意 `engine.Snapshot` 确定性投影为以下 JSON Schema（`SchemaVersion = "ouroboros-graph-v1"`）：

| 顶层 / 嵌套结构 | 核心字段 | 说明与不变量 |
| :--- | :--- | :--- |
| **`AttackGraph`** | `schema_version`, `generated_at`, `meta`, `campaigns`, `nodes`, `edges` | `campaigns`、`nodes`、`edges` 恒为非 `nil` JSON 数组，全部确定性字典序输出 |
| **`AttackGraphMeta`** | `node_count`, `edge_count`, `max_nodes`, `truncated`, `campaign_count`, `cross_worker_edges`, `campaign_filter`, `revision` | 精确汇报节点/边基数、截断标志、筛选条件、跨 Worker 边总数与修订号（纯投影 `BuildAttackGraphFromSnapshot` 生成 `graph-v1-<16位哈希>`，HTTP 端点 `GET /control/attack-graph` 回填为与弱 ETag 内核一致的 `graph-v1-<qhash>-<snapStamp>`） |
| **`AttackGraphNode`** | `id`, `layer` (`0..4`), `kind` (`campaign\|worker\|protocol\|channel\|mitre\|verdict`), `label`, `sub_label`, `severity`, `campaign_id`, `count`, `attributes` (`map[string]string`) | 节点 ID 规范：`campaign:<cid>`, `worker:<cid>:<wid>`, `protocol:<proto>`, `channel:<ch>`, `mitre:<id>`, `verdict:<tier>`；所有字符串属性经 `engine.Sanitize` 净化 |
| **`AttackGraphEdge`** | `id`, `source`, `target`, `kind`, `label`, `weight`, `cross_worker` | 边 ID 规范：`e:<src>-><dst>:<kind>`；边类型含 `campaign_worker`, `worker_protocol`, `token_issued`, `token_redeemed`, `cross_worker_relay`, `cross_worker_redeem`, `protocol_mitre`, `channel_mitre`, `verdict_escalation` |

**5 层因果泳道模型与 19 类协议 / 13 项 ATT&CK 精确投影**：

```mermaid
flowchart LR
    L0["Layer 0: Campaign 战役 (campaign:{cid}, state/depth/cycles/ADCR)"]
    L1A["Layer 1: Worker A 初始侦察节点 (worker:{cid}:{w1}, IP/UA/JA4)"]
    L1B["Layer 1: Worker B 跨面回兑节点 (worker:{cid}:{w2}, x-worker critical)"]
    L2["Layer 2: Protocols 19 类协议面 (Vault/Consul/etcd/Docker/LDAP/Memcached/MySQL/PG/Redis/SMTP/DNS/SSH/GraphQL/MCP/WS/AI/Git/S3/HTTP)"]
    L3["Layer 3: HoneyToken Channels 30 通道 (env/vault/consul/etcd/redis/.../websocket)"]
    L4M["Layer 4: MITRE ATT&CK 13 项技术 (T1595 .. T1555.006)"]
    L4V["Layer 4: Risk Verdict 风险裁决 (L1 observe .. L4 contain)"]

    L0 -->|"campaign_worker"| L1A
    L0 -->|"campaign_worker (correlated)"| L1B
    L1A -.->|"cross_worker_relay (猩红虚线 cross_worker=true)"| L1B
    L1A -->|"worker_protocol"| L2
    L1B -->|"worker_protocol"| L2
    L2 -->|"token_issued / token_redeemed"| L3
    L1B -.->|"cross_worker_redeem (猩红虚线 cross_worker=true)"| L3
    L2 -->|"protocol_mitre"| L4M
    L3 -->|"channel_mitre"| L4M
    L3 -->|"verdict_escalation"| L4V
```

- **19 类规范协议与防误判优先级（`normalizeGraphProtocol`）**：`ssh`, `redis`, `postgres`, `mysql`, `ldap`, `memcached`, `dns`, `smtp`, `websocket`, **`vault`**, **`consul`**, **`etcd`**, `container_api`, `ai_gateway`, `git`, `s3`, `mcp`, `graphql`, `http`。与 `internal/forensics` 完全一致，**`vault` / `consul` / `etcd` 严格在 `ai_gateway` 之前判定**，并将 `ai_gateway` / `T1213` 对 `/v1/` 的路径匹配严格收窄为 `/v1/models`、`/v1/chat/completions`、`/v1/files`，彻底杜绝云密钥控制面误归类；
- **13 项 ATT&CK 与 L1–L4 裁决映射**：同步覆盖全部 13 项技术（`T1595`, `T1552.001`, `T1552.005`, `T1078`, `T1021.004`, `T1048.003`, `T1213`, `T1190`, `T1592`, `T1071.003`, `T1610`, `T1087.002`, `T1555.006`）；即使内存事件环回卷，也能从 `CampaignSummary.Tokens` 反向推导协议与通道级 ATT&CK，保证拓扑不断链；
- **跨 Worker 令牌回兑猩红高亮判定**：凡满足 `TokenSummary.OriginWorkerID != LastRedeemer`、`multi_worker_correlation` 信号证据点（`honeytoken_issued` → `honeytoken_redeemed` 不同 Worker）或事件中命中跨 Worker 回兑，均标记 `cross_worker: true` 并生成两条高亮边：`worker(origin) -> worker(redeemer)`（`cross_worker_relay`）与 `worker(redeemer) -> channel`（`cross_worker_redeem`），同时升级两端 Worker 与 Channel 严重度为 `critical`；
- **双阶段有界截断与零悬空边不变量**：
  - 节点超 `max_nodes`（默认 `128`，范围 `8..512`）时调用 `truncateAttackGraphNodes`：**Pass 1** 从每个非空类型（`verdict`, `campaign`, `mitre`, `protocol`, `channel`, `worker`）各保 Top-1 最高优节点（`<= 6` 槽，因 `max_nodes >= 8` 保证 5 层永远完整可见）；**Pass 2** 按 `verdict > campaign > mitre > protocol > channel > worker`、高严重度优先、高计数优先、ID 字典序填充剩余槽位；
  - 边生成阶段严格过滤两端任意节点不在保留集中的边（**零悬空边**）；总边数超硬上限 **`MaxAttackGraphEdges = 1024`** 时优先保留 `cross_worker: true` 边与高权重边并置 `meta.truncated = true`；最终节点按 `(Layer, Kind, ID)`、边按 `(Source, Target, Kind, ID)` 稳定排序。

### 3.3 纯 SVG 交互式 UI、离线 ARTEX 回放投影与 7 大 CSP/安全红线

Console UI v5.3（`internal/console/page.html`、`style.css`、`app.js`）在保持单文件内嵌零外部 CDN 依赖的架构下，于顶部主导航新增 **「攻击拓扑图谱」** 标签页，页脚与标题统一升级至 **`OUROBOROS v5.3`**。

**交互与双模渲染能力**：
- **5 列泳道纯 SVG 渲染**：基于 `viewBox="0 0 1120 <canvasH>"` 动态计算纵高，5 列固定泳道由左至右呈现 `Campaign → Workers → Protocols → Channels → MITRE / Verdict`；普通边采用平滑三次贝塞尔曲线 + 箭头（`#agArrow`），**跨 Worker 边**以猩红虚线（`stroke-dasharray="6 4"`）+ 猩红箭头（`#agArrowCross`）醒目标识；同层跨 Worker 接力采用右侧弧形回环曲线避免遮挡卡片；
- **画布操控与无障碍键盘交互**：支持战役下拉筛选（切换自动清 `graphETag` 重拉）、按钮（`−` / `100%` / `+`）与滚轮锚点缩放（`0.45× .. 2.4×`）、左键拖拽平移、点击空白或按 `Escape` 取消选中；每个节点均为可聚焦元素（`tabindex="0"`, `role="button"`, `aria-pressed`），支持鼠标点击或键盘 `Enter`/`Space` 选中，高亮当前节点及其一跳上下游邻接节点/边并淡化无关节点；
- **右侧节点详情抽屉**：展示节点 ID、层级、命中计数、全量排序属性表、上游来源边与下游指向边可点击跳转按钮（跨 Worker 边带猩红标签），以及一键「跳转到战役态势」联动按钮；
- **双模同构投影（实时 + 离线 ARTEX 16 步回放）**：
  - **实时模式**：请求 `/control/attack-graph[?campaign=<id>]`，按 URL 维度缓存 `ETag` 并在轮询周期发送 `If-None-Match` 实现 304 零负载刷新；遇到 `429` 时友好保留当前图谱并在状态条提示；
  - **离线回放模式**：无需启动后端服务，在浏览器直接打开离线导出的 HTML 文档并拖动 **ARTEX 16 步回放滑块**，前端同构函数 `buildAttackGraphFromSnapshotJS` 实时将当前帧快照投影为完全一致的 5 层纯 SVG 拓扑图谱，直观回放攻击链如何从第 1 步侦察演化至第 16 步多 Worker 跨面关联与 `L4` 遏制。

**7 大 CSP 与 XSS 零违例安全架构红线（全部受 `console_test.go` 自动化回归断言守护）**：

| # | 安全红线 | 工程实现与验证断言 |
| :-: | :--- | :--- |
| 1 | **严格 CSP 头零放松** | `default-src 'none'; connect-src 'self'; script-src 'sha256-<app.js>'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` |
| 2 | **`page.html` 零 `http://` / `https://`** | `<svg id="attackGraphSvg">` 遵循 HTML5 原生 SVG 命名空间，**严禁**声明 `xmlns="http://www.w3.org/2000/svg"`；仅在 `app.js` 使用常量 `SVG_NS = "http://www.w3.org/2000/svg"` 搭配 `document.createElementNS(SVG_NS, ...)` 创建节点 |
| 3 | **零内联事件处理属性** | HTML 模板与动态 DOM 严禁 `onclick=`/`onchange=`/`oninput=`/`onload=`/`onerror=`，图谱模块全部交互通过 `addEventListener` 绑定 |
| 4 | **零内联 `style` 与零 `.style.*`** | 图谱模块严禁设置 `style="..."` 或操作 `el.style.*`；配色、严重度、高亮与淡化全部走 `style.css` CSS class 与 SVG 展示属性，缩放/平移仅更新 `#agViewport` 的 `transform="translate(tx,ty) scale(k)"` |
| 5 | **零 `innerHTML` 与禁 `<foreignObject>` / `<image>`** | 攻击拓扑画布与右侧节点详情抽屉 100% 通过 `createElementNS` / `createElement` + `.textContent` + `.replaceChildren()` 构建，严禁 `innerHTML`、`<foreignObject>` 与 `<image>`，彻底免疫恶意 User-Agent / Path / VHost / JA4 注入 XSS |
| 6 | **前端筛选正则与后端强校验一致** | `app.js` 拼装请求前先用 `AG_CAMPAIGN_RE = /^[A-Za-z0-9._:-]{1,128}$/` 校验；后端 `parseAttackGraphQuery` 独立做权威强校验，防参数污染与截断绕过 |
| 7 | **性能与模糊测试硬门禁** | **Bench #59（`BenchmarkConsoleAttackGraph-4`）** 真机实测 8 战役 × 2 Worker 完整 5 层投影仅 **`320,325 ns/op`（`320.33 µs`）、`149,889 B/op`、`2,263 allocs/op`**；**Fuzz #28（`FuzzConsoleAttackGraphQuery`）** 持续验证任意恶意查询串下零 panic、幂等解析、节点/1024 边硬上限与零悬空边不变量 |

---

## 4. 架构契约与全仓质量门禁核验

Ouroboros v5.3.0 在落地上述两大支柱的同时，严格坚守以下底层架构红线：

- **Import DAG 严格无环**：
  - 新建第 29 个 Go 包 `internal/adversary` 仅由顶层二进制 `cmd/ouroboros-sim` 引入（所有 `internal/*` 对其入度为 `0`），自身仅引入 `config` 与 `internal/{scene,engine,site,console,edge,forensics,redisdecoy,pgdecoy,mysqldecoy,ldapdecoy,memcacheddecoy,smtpdecoy,dnsdecoy}`；
  - `internal/console` 维持原有依赖集合（仅 `internal/engine` 与 `internal/replay`），**零新增跨包依赖**；
  - `internal/engine` 无需新增任何锁或快照方法（仅同步 `OCSFProductVersion = "v5.3.0"`）。
- **零第三方依赖与零外部进程**：`go.mod` 维持 `go 1.22` 且零 `require` 条目，全仓零 CGO、零 `os/exec`。
- **全仓验证基线**：
  - `go test -race -count=1 ./...`：**29/29 包 100% PASS**；
  - 全仓原生 Go `func Fuzz*`：**28 项（跨 19 包）**，含 `#27 FuzzAdversaryOptionsAndScorecard` 与 `#28 FuzzConsoleAttackGraphQuery`；
  - 全仓 Go 微基准：**20 包 / 59 项**，含 `#58 BenchmarkAdversaryScorecardRender` 与 `#59 BenchmarkConsoleAttackGraph`；
  - 全部 5 枚 CLI 二进制 `version` 统一输出 **`v5.3.0`**，`deploy/` 全部 14 个容器/K8s/Systemd/Prometheus 清单同步至 **`v5.3.0`**。

---

## 5. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）、`adversary` 扩至 15 路解耦有线诱饵（+ SSH 共 16 路，15/15，33 实兑通道，Grade `A+`，`110.35 ms`）、攻击拓扑图谱扩至 31 规范协议（新增 `modbus`）/ 42 通道与 27 张协议卡，以及纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）、`adversary` 扩至 14 路解耦有线诱饵（+ SSH 共 15 路，14/14，32 通道，Grade A+）、攻击拓扑图谱扩至 30 规范协议（新增 `nats`、`registry`）/ 41 通道与 26 张协议卡，以及纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）、`adversary` 扩至 13 路解耦有线诱饵（+ SSH 共 14 路，13/13 全绿）、攻击拓扑图谱扩至 28 规范协议（新增 `kafka`）/ 39 通道与 24 张协议卡，以及纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo`）、`adversary` 扩至 12 路解耦有线诱饵（+ SSH 共 13 路）、攻击拓扑图谱扩至 27 规范协议（新增 `mongodb`）/ 38 通道与 23 张协议卡，以及确定性自主 AI 智能体行为指纹与自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS`）、`adversary` 扩至 11 路解耦有线诱饵（+ SSH 共 12 路）、攻击拓扑图谱扩至 26 规范协议（新增 `socks5`）/ 37 通道与 22 张协议卡，以及纯 Go 零重构虚拟补丁与主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 后续演进：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence` + Console UI `OUROBOROS v7.0`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 后续演进：纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）、C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36）、`adversary` 扩至 10 路解耦有线诱饵 + C8 Agent Trap、攻击拓扑图谱扩至 25 协议（新增 `mqtt`、`agent_trap`）/ 36 通道，以及 21 张协议卡**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 后续演进：纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）、`adversary` 扩至 9 路解耦有线诱饵、攻击拓扑图谱扩至 23 协议（新增 `grpc`）/ 34 通道，以及离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 后续演进：纯 Go 7 格式离线金丝雀诱饵资产生成器（`internal/canary` + Channel 33）、OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）与攻击拓扑图谱扩至 22 协议（新增 `canary`）/ 33 通道**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 后续演进：纯 Go AMQP 0-9-1 消息队列诱饵（`internal/amqpdecoy`）、C7 合成搜索集群诱饵、`adversary` 扩至 8 有线诱饵、`T1530` 与攻击拓扑图谱扩至 14 ATT&CK**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 后续演进：纯 Go 零依赖签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 全仓最新 **31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项专项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**实测计分卡详见 [量化性能基准报告](benchmarks.md)。
- HashiCorp Vault / Consul / etcd v3 云密钥控制面（`C6`）、Edge Stage 3(d) Per-IP 突发自动分流与 `ouroboros-bridge drift` 漂移审计详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- `ouroboros-sim` 全参数说明、CI/CD 基线回归闸门与 `ouroboros-bridge` 编排详见 [Bridge 与 Sim 指南](bridge.md)。
- 主动防御 7 大评估指标（M1–M7）、16 步 ARTEX 回放剧本与全仓 **50 个（跨 31 包）**原生 Go Fuzz 清单详见 [主动防御评估体系](evaluation.md)。
- Console UI **`OUROBOROS v8.1`**（23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**、**49 条 Prometheus 告警（29+10+10）**与 **Doctor 78 族**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**三级锁序、有界内存常量与无环 Import DAG 架构契约详见 [系统架构与包契约](architecture.md)。
- 离线 **14 项** MITRE ATT&CK / **13 格式（含 `attack-navigator` 与 `sarif`）**取证引擎与联邦裁决总线详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 严格安全边界、CSP 防护与合规声明详见 [安全边界与合规](../SECURITY.md)。
