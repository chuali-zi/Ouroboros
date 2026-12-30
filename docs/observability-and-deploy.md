# Ouroboros v4.0.0 可观测性、Console UI v4.0、行业预设与生产编排手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [量化性能基准报告](benchmarks.md) · [构建与生产部署](deployment.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v4.0.0** 生产可观测性、实时态势控制台与云原生编排的权威参考手册，覆盖四大生产化交付成果：

1. **原生 OpenMetrics / Prometheus 指标总线（总计 62 个指标族 / 68 条固定时间序列）**：`ouroboros` `GET /control/metrics`（**49 个指标族、55 条固定低基数时间序列**，v4.0.0 末尾追加 `#46 ouroboros_ai_gateway_probes_total`、`#47 ouroboros_friction_tokens_inflated_total`、`#48 ouroboros_federation_verdicts_ingested_total`、`#49 ouroboros_federation_verdicts_active`）与 `ouroboros-edge` `GET /edge/metrics`（**13 个指标族、13 条固定时间序列**，与 `/edge/stats` 严格 1:1 字段同源），零第三方依赖；
2. **Console UI v4.0 实时态势与 SOC 导出面板（`internal/console/{page.html,app.js,style.css}`）**：零外链 CDN、零内联事件、严格 CSP，支持 `fetch` 流式订阅 `/control/verdicts/stream` 实时裁决流（密钥不入 URL，带**联邦来源节点徽标**）、**8 格跨协议 / AI 网关 / 联邦 / ADCR 态势条**（HTTP/Labyrinth、**AI Gateway / RAG + 认知摩擦膨胀**、SSH、Redis、PostgreSQL、DNS OOB Canary、**联邦裁决同步**、活跃平均 ADCR）、战役解剖认知摩擦等级（`L0 基线`–`L3 认知陷阱`）、一键导出 **STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV** 与 OpenMetrics `.textContent` 实时预览抽屉；
3. **`deploy/` 生产编排与可复现发版套件**：多阶段 Distroless `Dockerfile`（`v4.0.0`）、共享回环 `docker-compose.yml`（预留可选 `6379`/`5432`/`5353/udp` 及联邦 `8444` 配置示例）、Prometheus 采集与 **18 条告警规则**（v4.0.0 新增 `OuroborosAIGatewayDecoyProbed` 与 `OuroborosFederationVerdictsActive`）、硬化 `systemd` 单元（含 `ouroboros-edge` `ExecReload=/bin/kill -HUP $MAINPID` 与可选联邦注释示例）、7 份 Kubernetes Kustomize 清单（Pod Security `restricted` + `NetworkPolicy` + 可选联邦示例）以及多架构可复现发版脚本 `build-release.sh`（默认 `VERSION=v4.0.0`）；
4. **`config/presets/` 4 套行业预设场景**：金融清算、SaaS 身份网格、AI 模型中心与 K8s 平台运维开箱即用预设，经 `config/presets_test.go`（连同全仓 **22/22 有测试覆盖 Go 包**）实网级 OpSec 与跨 Worker 关联回归验证。

---

## 1. 原生 OpenMetrics / Prometheus 指标总线与 Console UI v4.0

### 1.1 `ouroboros` 控制面 `GET /control/metrics`

实现位置：`internal/engine/metrics.go`（`Store.MetricsSnapshot()`）与 `internal/console/metrics.go`（`handleMetrics` / `renderMetrics`）。

#### 鉴权与 HTTP 安全边界

`GET /control/metrics` 复用 `internal/console` 与 `/control/snapshot` 同级的回环隔离与强鉴权策略：

- **网络与 Host 绑定**：仅经 `server.Local` 监听数字回环地址（默认 `127.0.0.1:8081`）且开启 `StrictAuthority: true`——请求头 `Host` 与监听地址不匹配时直接返回 **`421 Misdirected Request`**。
- **方法与请求形态约束**：仅允许 `GET`（其他方法返回 `405 Method Not Allowed` + `Allow: GET`）；严禁任何查询参数或请求体（`ForceQuery`、`RawQuery != ""`、`IsAbs()`、`RawPath != ""`、`ContentLength != 0` 或携带 `Transfer-Encoding` 均返回 `400 Bad Request`）。
- **同源与恒定时间 Bearer 鉴权（`c.authorize`）**：校验 `Origin`（若存在须为单一 `http://<Host>`）与 `Sec-Fetch-Site`（若存在须为单一 `same-origin` 或 `none`），不符返回 `403 Forbidden`；校验单一 `Authorization: Bearer <key>` 头并进行恒定时间 SHA-256 摘要比对，不符返回 `401 Unauthorized` + `WWW-Authenticate: Bearer realm="Ouroboros"`。
- **响应头与缓存语义**：
  - `Content-Type: text/plain; version=0.0.4; charset=utf-8`
  - `Cache-Control: private, no-store`
  - `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cross-Origin-Resource-Policy: same-origin`、`Content-Security-Policy`
  - **刻意不设置 `ETag` 且不返回 `304 Not Modified`**，确保 Prometheus 每次 Scrape 均稳定获取 `200 OK` 新鲜文本。
- **三级锁序与锁分离保证**：`Store.MetricsSnapshot()` 先在**锁外**读取无锁 `atomic.Pointer[scene.EpochWindow]`、锁外调用 `VerdictSubscriberCount()`（仅短暂持有 `verdictHub.mu`）并读取原子计数，最后仅获取一次 `Store.mu` 执行过期清理并聚合计数与活跃指标——**绝不获取 `Campaign.serial`，也绝不在持有 `Store.mu` 时嵌套获取 `verdictHub.mu`**（v4.0.0 实测 `882.9 ns/op, 2 allocs/op`）。

#### 低基数与防泄露红线

- 标签值严格按照 Prometheus 0.0.4 规范转义：`\` → `\\`、`"` → `\"`、`\n` → `\n`，并剔除 `\r`（`appendEscapedLabel`）。
- **严禁**导出任何高基数或敏感标签：禁止 `ip`、`worker_id`、`campaign_id`、`token_id`、`origin_node_id`、`path`、`user_agent`、AI Prompt/RAG 查询、DNS `qname`、S3 key、Redis 键名、SQL 文本、Bearer 密钥、联邦共享密钥、Webhook 密钥、动态纪元前缀与动态路由挂载点。全端点时间序列数严格锁定为 **55 条**，彻底杜绝 Prometheus TSDB 基数爆炸。

#### 全部 49 个指标族清单（55 条固定时间序列，按冻结输出顺序，#1..#45 顺序与 v3.3.0 完全兼容）

| # | 指标名 | 类型 | 标签（严格低基数） | Engine 内部数据源 | 监控与运维说明 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | `ouroboros_info` | `gauge` | `version`, `profile`, `scenario_version` | 常量 `1`（`build`, `w.ID()`, `w.Version()`） | 静态构建版本（`v4.0.0`）与已加载场景画像元数据 |
| 2 | `ouroboros_start_time_seconds` | `gauge` | — | `s.started.Unix()` | 引擎启动 Unix 秒级时间戳（检测进程重启） |
| 3 | `ouroboros_requests_total` | `counter` | — | `Total.Requests` | HTTP、AI 网关/RAG、SSH、Redis、PostgreSQL 与 UDP DNS 诱捕面累计处理请求总数 |
| 4 | `ouroboros_outbound_bytes_total` | `counter` | — | `Total.Bytes` | 发往攻击方的合成响应总字节数 |
| 5 | `ouroboros_events_total` | `counter` | — | `s.seq` | 引擎累计记录的遥测事件总数 |
| 6 | `ouroboros_events_retained` | `gauge` | — | `min(s.seq, len(s.events))` | 内存事件环当前保留事件数 |
| 7 | `ouroboros_events_overwritten_total` | `counter` | — | `s.seq - events_retained` | 有界内存事件环累计覆写淘汰事件数 |
| 8 | `ouroboros_campaigns_total` | `counter` | — | `Total.Campaigns` | 自启动以来累计创建的攻击战役总数 |
| 9 | `ouroboros_campaigns_active` | `gauge` | — | `len(s.live)`（清理过期后） | 当前内存活跃战役数 |
| 10 | `ouroboros_campaigns_expired_total` | `counter` | — | `Total.Expired` | 因空闲或绝对生命周期到期淘汰的战役数 |
| 11 | `ouroboros_campaigns_evicted_total` | `counter` | — | `Total.Evicted` | 因触达 `-campaigns` 容量上限被 LRU 淘汰的战役数 |
| 12 | `ouroboros_workers_total` | `counter` | — | `Total.Workers` | 累计观测到的去重攻击 Worker 指纹总数 |
| 13 | `ouroboros_workers_active` | `gauge` | — | 遍历 `s.live` 累加 `c.summary.WorkerCount` | 当前所有活跃战役追踪的 Worker 总数 |
| 14 | `ouroboros_honeytokens_issued_total` | `counter` | — | `Total.TokensIssued` | 全 **21 通道**累计签发的签名 HoneyToken 总数 |
| 15 | `ouroboros_honeytokens_redeemed_total` | `counter` | — | `Total.TokensRedeemed` | 累计被攻击方兑现的合法 HoneyToken 总数 |
| 16 | `ouroboros_correlations_total` | `counter` | — | `Total.Correlations` | 累计检出的跨 Worker / 跨协议 HoneyToken 关联次数 |
| 17 | `ouroboros_pivots_total` | `counter` | — | `Total.Pivots` | 累计达成的状态化因果链推进次数（含 S3 迷宫翻页） |
| 18 | `ouroboros_deep_loops_total` | `counter` | — | `Total.DeepLoops` | 累计触发深层循环与跨周期滚动里程碑次数 |
| 19 | `ouroboros_cycles_total` | `counter` | — | `Total.Cycles` | 累计完成的完整 `max_depth` 循环滚动轮次 |
| 20 | `ouroboros_probes_total` | `counter` | — | `Total.Probes` | 累计捕获的漏洞、编码、凭据、SSH、Redis、PostgreSQL 与 DNS 探测总数 |
| 21 | `ouroboros_lure_hits_total` | `counter` | — | `Total.LureHits` | 累计命中的公开、AI 网关/RAG、深度 Git/S3 迷宫与自定义侦察诱饵总数 |
| 22 | `ouroboros_mutations_total` | `counter` | — | `Total.Mutations` | 累计写入 256 槽变更环的状态变更数（密钥轮换、部署核验、诊断作业） |
| 23 | `ouroboros_ssh_probes_total` | `counter` | — | `s.totalSSHProbes` | 累计记录的 RFC 4253 SSH Banner / HASSH 探测次数 |
| 24 | `ouroboros_signals_total` | `counter` | `rule`（固定 7 枚举，含 0 值） | `s.signalsByRule[rule]` | 按 7 条规范规则分区的主动防御信号总数（共 7 条序列） |
| 25 | `ouroboros_signals_retained` | `gauge` | — | `min(s.marks.seq, SignalLimit)` | 内存信号窗口当前保留信号数（上限 `512`） |
| 26 | `ouroboros_campaign_max_depth` | `gauge` | — | `Total.MaxDepthSeen` | 自启动以来任意战役触达的最大因果推进深度 |
| 27 | `ouroboros_meter_tokens_burned_total` | `counter` | — | `s.totalEstClientTokens` | 估算累计消耗的攻击方 LLM 上下文复合 Token 总量 |
| 28 | `ouroboros_meter_tarpit_ms_total` | `counter` | — | `Total.StallMS` | 锁外两阶段 Tarpit 与协议诱捕累计拖延毫秒数 |
| 29 | `ouroboros_meter_defender_exec_us_total` | `counter` | — | `Total.DefenderExecUS` | 防御引擎累计处理器执行微秒数 |
| 30 | `ouroboros_meter_client_aborts_total` | `counter` | — | `Total.ClientAborts` | Tarpit 拖延期间攻击客户端提前断连/超时总次数 |
| 31 | `ouroboros_meter_avg_adcr` | `gauge` | — | 活跃战役 `EstADCR` 算术均值（`%.2f`，有限非负） | 当前活跃战役的平均攻防成本不对称比（无活跃战役时为 `0.00`） |
| 32 | `ouroboros_verdict_stream_subscribers` | `gauge` | — | `s.VerdictSubscriberCount()` | 当前在线的 SSE `/control/verdicts/stream` 订阅者数量 |
| 33 | `ouroboros_verdict_stream_capacity` | `gauge` | — | `engine.MaxVerdictSubscribers`（固定 `16`） | 允许的最大并发 SSE 裁决流订阅者上限 |
| 34 | `ouroboros_verdict_stream_dropped_total` | `counter` | — | `s.verdictDropped.Load()` | 因慢消费者 64 槽缓冲满载而丢弃的 SSE 裁决事件数 |
| 35 | `ouroboros_sink_log_written_total` | `counter` | — | `s.logWritten.Load()` | 异步 JSONL / OCSF 日志下沉累计成功写入条数 |
| 36 | `ouroboros_sink_log_dropped_total` | `counter` | — | `s.logDropped.Load()` | 异步日志队列（1024 槽）满载累计丢弃条数 |
| 37 | `ouroboros_sink_webhook_sent_total` | `counter` | — | `s.webhookSent.Load()` | 异步 Signed Webhook v2 累计成功投递条数 |
| 38 | `ouroboros_sink_webhook_errors_total` | `counter` | — | `s.webhookErrors.Load()` | Webhook 投递失败（网络/超时/非 2xx）累计次数 |
| 39 | `ouroboros_sink_webhook_dropped_total` | `counter` | — | `s.webhookDropped.Load()` | 异步 Webhook 队列（256 槽）满载累计丢弃条数 |
| 40 | `ouroboros_epoch_enabled` | `gauge` | — | `1`（启用）或 `0`（关闭） | `EpochWindow` 动态目标轮转是否启用 |
| 41 | `ouroboros_epoch_current_index` | `gauge` | — | `ew.Current.Index`（关闭时为 `0`） | 当前动态目标纪元索引号 |
| 42 | `ouroboros_epoch_grace_slots` | `gauge` | — | `ew.GraceLen`（关闭时为 `0`） | 零中断轮转保留的历史宽限纪元槽数量 |
| 43 | `ouroboros_redis_probes_total` | `counter` | — | `s.totalRedisProbes` | 累计记录的 Redis RESP2/RESP3 诱捕探测会话总数 |
| 44 | `ouroboros_pg_probes_total` | `counter` | — | `s.totalPGProbes` | 累计记录的 PostgreSQL v3.0 线缆诱捕探测会话总数 |
| 45 | `ouroboros_dns_probes_total` | `counter` | — | `s.totalDNSProbes` | 累计记录的 RFC 1035 UDP DNS 外带金丝雀诱捕探测总数 |
| 46 | **`ouroboros_ai_gateway_probes_total`** *(v4.0.0)* | `counter` | — | `s.totalAIGatewayProbes` | 累计记录的合成内部 AI 网关与企业 RAG 诱捕探测总数 |
| 47 | **`ouroboros_friction_tokens_inflated_total`** *(v4.0.0)* | `counter` | — | `s.totalFrictionTokensInflated` | 认知摩擦自适应引擎（L0–L3）累计膨胀的合成上下文 Token 总量 |
| 48 | **`ouroboros_federation_verdicts_ingested_total`** *(v4.0.0)* | `counter` | — | `s.totalFedVerdictsIngested` | 经多节点 HMAC 联邦累计摄入的对等节点威胁裁决总数 |
| 49 | **`ouroboros_federation_verdicts_active`** *(v4.0.0)* | `gauge` | — | `len(s.fedVerdicts)`（清理过期后） | 当前内存活跃（未过期）的跨节点联邦威胁裁决数量 |

> `ouroboros_signals_total` 严格按 `engine.CanonicalSignalRules()` 冻结顺序输出全部 7 条时间序列（即使当前计数为 `0` 亦保持输出，确保 PromQL `increase(...)` 永不因序列缺席失效）：`recon_lure_hit`、`honeytoken_issued`、`honeytoken_redeemed`、`multi_worker_correlation`、`stateful_chain_pivot`、`deep_loop_engaged`、`exploit_probe_captured`。总计 `48 + 7 = 55` 条固定时间序列。

---

### 1.2 `ouroboros-edge` 管理面 `GET /edge/metrics`

实现位置：`internal/edge/metrics.go`（`RenderMetrics(st Stats)`）、`internal/edge/policy.go`（`const Version = "v4.0.0"`）与 `internal/edge/proxy.go`（`NewAdminHandler`）。

#### 安全边界与 1:1 字段同源保证

- **同源快照**：`NewAdminHandler(p *Proxy)` 路由同时服务 `GET /edge/stats`、`GET /edge/metrics` 与 `POST /edge/reload`（其他路径返回 `404`），`/edge/stats` 与 `/edge/metrics` 均调用单次 `st := p.Stats()` 快照，保证全部 **13 项指标**与 JSON 统计字段严格 1:1 一致（预分配 `3072 B`，`RenderMetrics` 仅 **`1 alloc/op`**）。与 Core 49 族 / 55 序列合计 **62 个指标族 / 68 条固定时间序列**。
- **HTTP 边界**：经 `server.Local` 强制仅绑定回环地址并开启 `StrictAuthority: true`（`Host` 不匹配返回 `421`）；`/edge/metrics` 仅允许 `GET`（否则 `405` + `Allow: GET`）、拒绝任何查询参数或请求体（返回 `400`），响应 `Content-Type: text/plain; version=0.0.4; charset=utf-8`。

#### 全部 13 个 Edge 指标族清单（13 条固定时间序列，冻结顺序）

| # | 指标名 | 类型 | 标签 | 同源 `edge.Stats` 字段 | 运维含义 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | `ouroboros_edge_info` | `gauge` | `version`, `mode` | `Version` (`"v4.0.0"`), `st.Mode` (`enforce`\|`alert-only`) | 边缘代理静态版本与当前执行模式（恒为 `1`） |
| 2 | `ouroboros_edge_requests_total` | `counter` | — | `st.TotalRequests` | 边缘反代累计处理的入站 HTTP 请求总数 |
| 3 | `ouroboros_edge_origin_forwarded_total` | `counter` | — | `st.OriginForwarded` | 转发至真实生产源站 `origin` 的请求总数 |
| 4 | `ouroboros_edge_shadow_diverted_total` | `counter` | — | `st.ShadowDiverted` | 静默影子分流至 Ouroboros 诱捕面的请求总数 |
| 5 | `ouroboros_edge_virtual_patched_total` | `counter` | — | `st.VirtualPatched` | 命中虚拟补丁规则的请求总数 |
| 6 | `ouroboros_edge_allowlist_bypassed_total` | `counter` | — | `st.AllowlistBypassed` | 命中 Stage 1 白名单直通 `origin` 的请求总数 |
| 7 | `ouroboros_edge_fail_open_fallbacks_total` | `counter` | — | `st.FailOpenFallbacks` | 触发 Fail-Open 降级回源的总次数（熔断、Console 超时、Decoy 错误） |
| 8 | `ouroboros_edge_decoy_errors_total` | `counter` | — | `st.DecoyErrors` | 转发至诱捕面上游发生的传输错误总数 |
| 9 | `ouroboros_edge_breaker_open` | `gauge` | — | `st.BreakerOpen`（`1`/`0`） | 300s 滑动窗口 Fail-Open 熔断器是否处于打开状态 |
| 10 | `ouroboros_edge_diverted_unique_ips` | `gauge` | — | `st.DivertedUniqueIPs` | 当前 300s 熔断滑动窗口内的唯一分流来源 IP 数 |
| 11 | `ouroboros_edge_sse_connected` | `gauge` | — | `st.SSEConnected`（`1`/`0`） | 与 Console `GET /control/verdicts/stream` 的 SSE 实时预热连接状态 |
| 12 | `ouroboros_edge_policy_reloads_total` | `counter` | — | `st.PolicyReloads` | 成功执行的零停机原子策略热重载总次数 |
| 13 | `ouroboros_edge_policy_reload_errors_total` | `counter` | — | `st.PolicyReloadErrors` | 失败的策略热重载尝试总次数（旧策略仍在线） |

---

### 1.3 Console UI v4.0 实时态势与 SOC 导出面板（`internal/console/{page.html,app.js,style.css}`）

Ouroboros v4.0.0 在严守**零外链 CDN、零内联事件处理器、严格 SHA-256 CSP**的前提下升级了内置观测台（页脚标示 `OUROBOROS v4.0`）：

- **Live SSE 实时裁决态势流与联邦来源徽标（`#verdictStreamPanel`）**：使用 `fetch('/control/verdicts/stream', {headers: {Authorization: 'Bearer ' + key}})` 读取 `ReadableStream` 解析 `event: ready` 与 `event: verdict`（绝不将 Bearer 密钥放入 URL），按 `L4 > L3 > L2 > L1` 实时排序渲染风险源 IP 卡片；当裁决来自对等集群节点（`v.federated == true`）时自动渲染 **`联邦 · <origin_node_id>`** 徽标。
- **8 格跨协议 / AI 网关 / 联邦 / ADCR 态势条（`#protoStrip`）**：同屏实时展示 `HTTP / Labyrinth`、**`AI Gateway / RAG`**（含 `friction_tokens_inflated` 膨胀计数）、`SSH / HASSH 诱饵`、`Redis RESP2/RESP3`、`PostgreSQL v3.0`、`DNS OOB Canary`、**`联邦裁决同步`**（活跃与累计同步条数）及 **`活跃战役平均 ADCR`** 8 枚态势卡片。
- **战役解剖认知摩擦与一键导出工具栏**：单战役详情实时展示认知摩擦等级（`L0 基线` / `L1 面包屑` / `L2 语境扩展` / `L3 认知陷阱`）与膨胀 Token；Live 模式顶部工具栏提供 **导出快照**、**导出 STIX 2.1**、**Sigma YAML**、**IOC JSON**、**IOC CSV** 及 **OpenMetrics** 预览抽屉（**49 族 / 55 序列**，`.textContent` 安全渲染 + 复制/刷新）。

---

## 2. `deploy/` 生产编排套件与共享回环拓扑

`deploy/` 目录提供开箱即用的容器化、Prometheus 告警、Linux `systemd`、Kubernetes Kustomize 与多架构可复现构建全套资产，所有配置均严格遵循 Ouroboros 源码的回环隔离与文件权限硬约束：

- `ouroboros -console`（`127.0.0.1:8081`）与 `ouroboros-edge -admin`（`127.0.0.1:8001`）均由 `server.Local` + `StrictAuthority: true` 保护，**严禁直接绑定非回环地址或用非 `127.0.0.1:<port>` 的 `Host` 头抓取**；
- `-scenario`、`-key-file` 与 `-fed-key-file` 均执行 `os.Lstat` + `os.SameFile` 校验，**严禁符号链接**，且密钥文件在 Unix 上强制属主独占（`0600` / `0400`）。

### 2.1 共享回环网络命名空间生产拓扑

```mermaid
flowchart LR
    subgraph External["外部与私有联邦入站流量"]
        CLIENT["业务客户端 / 自主进攻 Agent"]
        PEER["对等集群节点 (私有 VPC/VPN HMAC 联邦 :8444)"]
        OPS["运维终端 (仅访问回环 127.0.0.1:9090)"]
    end

    subgraph PodNet["共享网络命名空间 (Compose service:ouroboros / K8s Pod)"]
        EDGE["ouroboros-edge :8000 (Fail-Open + 零停机热重载)"]
        EDGEADM["Edge Admin 127.0.0.1:8001 (/stats, /metrics 13族, POST /reload)"]
        CORE["ouroboros :8080 HTTP/AI网关/迷宫 + :2222 SSH + 可选 :6379/:5432/:5353/:8444"]
        CONSOLE["Console UI v4.0 127.0.0.1:8081 (/metrics 49族, /export/sigma & iocs)"]
        PROM["Prometheus 127.0.0.1:9090 (Bearer Scrape 62族 + 18条告警规则)"]

        EDGE -->|"静默影子分流 127.0.0.1:8080"| CORE
        CONSOLE -->|"SSE 本地与联邦预热 + 50ms RPC (Host: 127.0.0.1:8081)"| EDGE
        EDGE --- EDGEADM
        CORE --- CONSOLE
        PROM -->|"GET /control/metrics (Bearer)"| CONSOLE
        PROM -->|"GET /edge/metrics (Host: 127.0.0.1:8001)"| EDGEADM
    end

    subgraph InternalNet["隔离内网桥 ouroboros_internal (零宿主机端口)"]
        ORIGIN["真实生产源站 origin:9000"]
    end

    CLIENT -->|"HTTP :8000"| EDGE
    CLIENT -->|"SSH :2222 / 可选 Redis :6379, PG :5432, DNS :5353/udp"| CORE
    PEER <-->|"POST /federation/ingest (HMAC-SHA256)"| CORE
    EDGE -->|"正常流量 / Fail-Open 降级"| ORIGIN
    OPS -->|"127.0.0.1:9090"| PROM
```

### 2.2 多阶段 Distroless 镜像（`deploy/Dockerfile`）

- **构建阶段**：基于 `golang:1.22`，通过 `ARG TARGETOS` / `ARG TARGETARCH` 与 `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags="-s -w"` 一次性构建全部 **5 枚纯标准库静态二进制**（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）。
- **运行阶段**：基于 `gcr.io/distroless/static-debian12:nonroot`（`org.opencontainers.image.version="v4.0.0"`，无 Shell、无包管理器），将 5 枚二进制拷入 `/usr/local/bin/`、将 `config/presets/` 全部 4 套行业预设打包至 `/etc/ouroboros/presets/`，固定以 `USER 65532:65532` 非特权运行并声明 `EXPOSE 8080 8000 2222`（绝不声明 `8081`/`8001` 控制端口）。

```bash
# 从仓库根目录构建多用途 v4.0.0 静态镜像
docker build -f deploy/Dockerfile -t ouroboros:v4.0.0 .
```

### 2.3 共享回环 Docker Compose 编排（`deploy/docker-compose.yml`）

`deploy/docker-compose.yml` 将 `ouroboros`（镜像 `ouroboros:v4.0.0`）作为网络命名空间锚点，`ouroboros-edge` 与 `prometheus` 均配置 **`network_mode: "service:ouroboros"`**，从而带来三项关键安全收益：

1. **完美配合 `StrictAuthority: true`**：`ouroboros-edge` 直接以 `http://127.0.0.1:8081` 访问 Console SSE/RPC，`prometheus` 直接以 `127.0.0.1:8081` 与 `127.0.0.1:8001` 抓取 OpenMetrics，请求头 `Host` 天然精确匹配监听器地址，绝不触发 `421`；
2. **控制面零外部暴露 & 多协议/联邦按需启用**：端口 `8081` 与 `8001` **从未**映射至宿主机或跨容器网桥；宿主机仅发布 `8000:8000`、`2222:2222`、可选调试回环 `127.0.0.1:8080:8080` 及回环 Prometheus UI `127.0.0.1:9090:9090`；文件中预留了注释化的 `6379`/`5432`/`5353/udp` 以及 **v4.0.0 可选跨节点联邦端口 `127.0.0.1:8444:8444` 与 `-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id` 示例**，按需取消注释即可在隔离私网启用；
3. **全容器最小权限硬化**：4 个服务（含内网示例 `origin:9000`）全部配置 `user: "65532:65532"`、`read_only: true`、`cap_drop: [ALL]` 与 `security_opt: [no-new-privileges:true]`。

```bash
# 1. 准备属主 65532:65532、权限 0600 的普通（非符号链接）Bearer 密钥文件
mkdir -p ./deploy/secrets
(umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > ./deploy/secrets/console.key)
sudo chown 65532:65532 ./deploy/secrets/console.key && sudo chmod 0600 ./deploy/secrets/console.key

# 2. 启动全栈（可通过 OUROBOROS_PRESET 切换 4 套预设，默认 finops-gateway；通过 OUROBOROS_EDGE_MODE 切换 alert-only/enforce）
OUROBOROS_PRESET=finops-gateway OUROBOROS_EDGE_MODE=enforce \
  docker compose -f deploy/docker-compose.yml up --build -d

# 3. 本机验证 Prometheus 抓取状态与 18 条告警规则
curl -sS http://127.0.0.1:9090/api/v1/targets | jq '.data.activeTargets[] | {job: .labels.job, health}'
```

### 2.4 Prometheus 采集配置与 18 条内置告警规则（`deploy/prometheus/`）

`deploy/prometheus/prometheus.yml` 默认以 `15s` 间隔、`5s` 超时抓取 2 个 Job：
- `ouroboros_core`：`http://127.0.0.1:8081/control/metrics`（使用 `authorization: {type: Bearer, credentials_file: /etc/ouroboros/console.key}`）；
- `ouroboros_edge`：`http://127.0.0.1:8001/edge/metrics`。

`deploy/prometheus/alerts.yml` 内置 **3 组共 18 条告警规则（`8 + 4 + 6`）**（100% 仅引用 v4.0.0 冻结指标与规范规则名，v4.0.0 在 `ouroboros_active_defense` 末尾追加 `OuroborosAIGatewayDecoyProbed` 与 `OuroborosFederationVerdictsActive`）：

| 分组 | 告警名 | PromQL 表达式 | `for` | 级别 | 响应建议 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ouroboros_active_defense` | `OuroborosMultiWorkerCorrelationDetected` | `increase(ouroboros_signals_total{rule="multi_worker_correlation"}[5m]) > 0` | `0m` | `critical` | 多 Worker / 跨协议无 Cookie 兑现共享 HoneyToken；核查 `/control/snapshot` 或 OCSF `correlated_ips` 并启动隔离 |
| `ouroboros_active_defense` | `OuroborosDeepLoopEngaged` | `increase(ouroboros_signals_total{rule="deep_loop_engaged"}[5m]) > 0` | `0m` | `critical` | 自主进攻 Agent 陷入深层因果循环或 S3 迷宫翻页；核查战役状态与边缘分流覆盖 |
| `ouroboros_active_defense` | `OuroborosHoneyTokenRedeemed` | `increase(ouroboros_signals_total{rule="honeytoken_redeemed"}[5m]) > 0` | `0m` | `warning` | 诱饵令牌被兑现；经 `/control/verify-token` 排查是否跨界重放至生产业务 |
| `ouroboros_active_defense` | `OuroborosRedisDecoyProbed` | `increase(ouroboros_redis_probes_total[5m]) > 0` | `0m` | `warning` | Redis RESP 诱捕器捕获横向连接；核查 `/control/snapshot` 或 STIX 2.1 `"redis-decoy"` 标签 |
| `ouroboros_active_defense` | `OuroborosPGDecoyProbed` | `increase(ouroboros_pg_probes_total[5m]) > 0` | `0m` | `warning` | PostgreSQL 线缆诱捕器捕获横向连接；核查 `/control/snapshot` 或 STIX 2.1 `"pg-decoy"` 标签 |
| `ouroboros_active_defense` | `OuroborosDNSDecoyProbed` | `increase(ouroboros_dns_probes_total[5m]) > 0` | `0m` | `warning` | UDP DNS 外带金丝雀捕获查询或外泄；导出 `/control/export/sigma` 与 IOC 排查带外通路 |
| `ouroboros_active_defense` | **`OuroborosAIGatewayDecoyProbed`** *(v4.0.0)* | `increase(ouroboros_ai_gateway_probes_total[5m]) > 0` | `0m` | `warning` | 合成 AI 网关或企业 RAG 诱捕面捕获探测；核查 `/control/snapshot`、STIX `"ai-gateway-decoy"` 标签及认知摩擦膨胀指标 |
| `ouroboros_active_defense` | **`OuroborosFederationVerdictsActive`** *(v4.0.0)* | `ouroboros_federation_verdicts_active > 0` | `0m` | `warning` | 集群节点间存在活跃联邦威胁裁决，正通过本机 SSE 与 `ouroboros-edge` 跨节点协同遏制 |
| `ouroboros_telemetry_health` | `OuroborosSinkLogDropped` | `increase(ouroboros_sink_log_dropped_total[5m]) > 0` | `1m` | `warning` | 异步日志通道（1024 槽）丢弃；排查磁盘 I/O 或容器日志驱动背压 |
| `ouroboros_telemetry_health` | `OuroborosSinkWebhookDropped` | `increase(ouroboros_sink_webhook_dropped_total[5m]) > 0` | `1m` | `warning` | 异步 Webhook 队列（256 槽）丢弃；排查 SOAR 接收端耗时与队列饱和度 |
| `ouroboros_telemetry_health` | `OuroborosSinkWebhookErrors` | `increase(ouroboros_sink_webhook_errors_total[5m]) > 0` | `1m` | `warning` | Webhook 投递失败；检查网络可达性、TLS 证书与 HMAC 签名校验 |
| `ouroboros_telemetry_health` | `OuroborosVerdictStreamDropped` | `increase(ouroboros_verdict_stream_dropped_total[5m]) > 0` | `1m` | `warning` | SSE 裁决流（64 槽）出现慢消费者丢弃；检查 `ouroboros-edge` 或 Console 消费健康度 |
| `ouroboros_edge_health` | `OuroborosEdgeBreakerOpen` | `ouroboros_edge_breaker_open == 1` | `30s` | `critical` | 300s 滑动熔断器开启并已降级 Fail-Open；排查规则误配或大规模 NAT 波动 |
| `ouroboros_edge_health` | `OuroborosEdgeSSEDisconnected` | `ouroboros_edge_sse_connected == 0` | `1m` | `warning` | Edge 与 Console SSE 断连（静态策略仍有效，实时 L3/L4 预热降级）；检查本机 Console 与密钥 |
| `ouroboros_edge_health` | `OuroborosEdgeFailOpenFallbacks` | `increase(ouroboros_edge_fail_open_fallbacks_total[5m]) > 0` | `1m` | `warning` | 发生 Fail-Open 回源降级；排查 Console `50ms` RPC 延迟与诱捕上游健康度 |
| `ouroboros_edge_health` | `OuroborosEdgeDecoyErrors` | `increase(ouroboros_edge_decoy_errors_total[5m]) > 0` | `1m` | `warning` | 诱捕面上游转发错误；检查 `ouroboros` 进程状态与超时配置 |
| `ouroboros_edge_health` | `OuroborosEdgePolicyReloadFailed` | `increase(ouroboros_edge_policy_reload_errors_total[5m]) > 0` | `0m` | `critical` | Edge 零停机策略热重载失败（旧策略仍在线生效）；立即使用 `ouroboros-edge check` 核验 `defense-plan.json` |
| `ouroboros_edge_health` | `OuroborosScrapeTargetDown` | `up{job=~"ouroboros_core\|ouroboros_edge"} == 0` | `1m` | `critical` | Prometheus 抓取目标失联；核查回环监听、`StrictAuthority` Host 与 `0600` 密钥权限 |

### 2.5 硬化 `systemd` 服务单元（`deploy/systemd/`）

提供 `deploy/systemd/ouroboros.service` 与 `deploy/systemd/ouroboros-edge.service` 两份生产级单元文件（`v4.0.0`）：

- **统一属主共享 `0600` 密钥**：两服务均以非特权用户 `User=ouroboros`、`Group=ouroboros` 与 `UMask=0077` 运行，合法共读 `/etc/ouroboros/console.key`（以及多节点集群可选 `/etc/ouroboros/fed.key`，`ouroboros.service` 注释已提供完整 `-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id` 附加示例）；
- **启动前静态预检与零停机热重载**：`ouroboros.service` 通过 `ExecStartPre=/usr/local/bin/ouroboros check ...` 预检场景与 OCSF 参数；`ouroboros-edge.service` 通过 `ExecStartPre=/usr/local/bin/ouroboros-edge check -plan ... -allowlist ...` 预检策略与 RE2 正则，并配置 `ExecReload=/bin/kill -HUP $MAINPID` 支持 `systemctl reload ouroboros-edge` 零停机切换策略；
- **全套内核与文件系统硬化**：均启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、`PrivateDevices=yes`、`ProtectKernelTunables=yes`、`ProtectKernelModules=yes`、`ProtectControlGroups=yes`、`MemoryDenyWriteExecute=yes`、`CapabilityBoundingSet=`、`AmbientCapabilities=`、`SystemCallArchitectures=native`、`RestrictNamespaces=yes`、`LockPersonality=yes`、`RestrictSUIDSGID=yes`、`RestrictRealtime=yes`，仅将 `/etc/ouroboros` 设为 `ReadOnlyPaths`（主引擎额外将 `/var/log/ouroboros` 设为 `ReadWritePaths`）。

### 2.6 Kubernetes Kustomize 清单（`deploy/k8s/`，7 份）

| 清单文件 | 核心资源与安全设计要点 |
| :--- | :--- |
| `namespace.yaml` | 创建 `ouroboros` 命名空间并强制启用 Pod Security Standards `enforce/audit/warn: restricted` |
| `configmap-scenario.yaml` | 内置 `finops-gateway.json` 场景数据；Deployment 通过 **`subPath: scenario.json`** 挂载以绕过 K8s 目录挂载生成的 `..data` 符号链接，确保通过 `os.Lstat` 校验 |
| `deployment-ouroboros.yaml` | `ouroboros-decoy` Deployment（`v4.0.0`，`automountServiceAccountToken: false`、`runAsNonRoot: true`、`65532:65532`、`readOnlyRootFilesystem: true`、`drop: ["ALL"]`、`RuntimeDefault` seccomp）；探针调用 `/favicon.ico`（零遥测污染）；通过 `prepare-console-key` initContainer 将 `0440` Secret 复制到 RAM `emptyDir` 并设 `65532:65532` + `0600` 普通文件，注释内附可选跨节点 HMAC 联邦参数示例 |
| `deployment-edge.yaml` | `ouroboros-edge` 2 副本独立 Deployment（同样满足 Pod Security `restricted`，`tcpSocket` 探针避免向源站注入合成健康请求）；若需启用实时 SSE Console 预热，可按文件注释将 `ouroboros-edge` 以 Sidecar 模式合入 `ouroboros-decoy` Pod 共享回环 `127.0.0.1:8081` 与 RAM `emptyDir` `0600` 密钥 |
| `service.yaml` | 仅暴露 `ClusterIP` 端口 `ouroboros-edge:8000` 与 `ouroboros-decoy:8080/2222`，**绝不暴露 `8081` Console 或 `8001` Edge Admin** |
| `networkpolicy.yaml` | 3 条零信任策略：`default-deny-all`、`allow-ouroboros-edge`（入站仅 TCP `8000`，出站仅 DNS `53`、Decoy `8080` 与业务源站 `9000`）、`allow-ouroboros-decoy`（入站仅接受来自 Edge Pod 的 `8080` 与可选 SSH `2222`，出站仅 DNS `53` 与可选 Webhook HTTPS `443`，零横向访问生产命名空间） |
| `kustomization.yaml` | 聚合全部 6 份资源清单并将镜像标签锁定为 `ouroboros:v4.0.0` |

```bash
# 1. 创建命名空间与 Console Bearer Secret（43 字符 URL 安全高熵密钥）
kubectl apply -f deploy/k8s/namespace.yaml
KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
kubectl -n ouroboros create secret generic ouroboros-console-key --from-literal=console.key="${KEY}"

# 2. 通过 Kustomize 渲染审核或一键部署
kubectl kustomize deploy/k8s
kubectl apply -k deploy/k8s
```

### 2.7 多架构可复现静态发版脚本（`deploy/scripts/build-release.sh`）

`deploy/scripts/build-release.sh`（权限 `0755`，`set -euo pipefail`）自动为每个目标平台静态编译全部 5 枚二进制并产出按 `LC_ALL=C sort` 排序的确定性 **`SHA256SUMS.txt`**（自动适配 `sha256sum` 与 macOS `shasum -a 256`）：

- **默认变量**（均可通过环境变量覆盖）：
  - `VERSION="${VERSION:-v4.0.0}"`
  - `TARGETS="${TARGETS:-linux/amd64 linux/arm64 darwin/arm64}"`（默认产出 `3 × 5 = 15` 枚静态二进制）
  - `OUT_DIR="${OUT_DIR:-dist/${VERSION}}"`
- **确定性编译参数**：`CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" go build -trimpath -buildvcs=false -ldflags="-s -w"`

```bash
# 全量默认 3 架构（15 枚二进制 + SHA256SUMS.txt）
./deploy/scripts/build-release.sh

# 仅构建 Linux amd64 并校验哈希清单
TARGETS="linux/amd64" OUT_DIR="dist/v4.0.0-linux" ./deploy/scripts/build-release.sh
(cd dist/v4.0.0-linux && sha256sum -c SHA256SUMS.txt)
```

---

## 3. `config/presets/` 四套行业预设场景

`config/presets/` 内置 4 套贴近真实企业生产栈的行业诱捕场景预设。全部预设均严格遵守 `safejson` 闭集规范（键名 `[a-z_]`、零 `null`、体积 `< 4 KiB` 远低于 `32 KiB` 上限）、默认开启 **`enable_org_mesh: true`**（每套 4 个拟真内网主机）、内置 **3 条 `issue_token: true` 靶向 `custom_lures`**，且经 `config/presets_test.go`（与全仓 **22/22 有测 Go 包** 一道）逐一验证原始文件、全路由响应体（含 AI 网关/RAG、`REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST` 与 Git/S3 迷宫）与响应头 **100% 零 `helios` / `hl_sid` / `hlia` / `ouroboros` / `hlk` 指纹泄露**。

### 3.1 四套预设参数全景对照表

| 预设文件（体积） | 伪装产品 (`product`) & 内部域名 (`domain`) | `token_prefix` / `cookie_name` / `server_header` | `OrgMesh` 4 节点拓扑 (`hosts`) | 3 条靶向 `custom_lures` 路径（均 `issue_token: true`） |
| :--- | :--- | :--- | :--- | :--- |
| **`finops-gateway.json`** (`3,606 B`, `meridian-v1`, `seed: 41021`) | **Meridian Clearing Fabric** (`meridian-pay.internal`) | `mpay` / `mpay_sess` / `nginx/1.26.1` | `ledger-gw`, `vault-hsm`, `swift-relay`, `recon-ops` `.meridian-pay.internal` | `/api/v2/settlements/export`, `/internal/hsm/key-status`, `/ops/wire-batch/preview` |
| **`saas-idp-mesh.json`** (`3,665 B`, `vanguard-v1`, `seed: 52037`) | **Vanguard Auth Mesh** (`vanguard-idp.internal`) | `vgid` / `vg_sso_sid` / `envoy` | `sso-edge`, `scim-sync`, `oidc-issuer`, `directory-core` `.vanguard-idp.internal` | `/.well-known/internal-jwks.json`, `/scim/v2/ServiceProviderConfig`, `/oauth2/debug/introspect` |
| **`ai-model-hub.json`** (`3,690 B`, `aether-v1`, `seed: 63059`) | **Aether Model Fabric** (`aether-ml.internal`) | `amlx` / `aml_console_sid` / `nginx/1.25.4` | `inference-gw`, `weights-store`, `vector-index`, `gpu-scheduler` `.aether-ml.internal` | `/v1/models/internal-registry`, `/v1/fine-tuning/checkpoints`, `/internal/eval/api-keys` |
| **`k8s-platform-ops.json`** (`3,790 B`, `stratos-v1`, `seed: 74071`) | **Stratos Cluster Ops** (`stratos-k8s.internal`) | `sk8s` / `stratos_ops_sid` / `Caddy` | `gitops-ctrl`, `registry-mirror`, `helm-catalog`, `cluster-fed` `.stratos-k8s.internal` | `/gitops/v1/applications/sync-tokens`, `/registry/v2/_catalog`, `/ops/kubeconfig/bootstrap` |

### 3.2 预设启用与回归验证命令

```bash
# 1. 静态预检并本地启动任意预设（以 AI 模型中心为例）
./ouroboros check -scenario config/presets/ai-model-hub.json -epoch-interval 1h -epoch-grace 2 -log-format ocsf
./ouroboros serve -scenario config/presets/ai-model-hub.json -listen 127.0.0.1:8080 -console 127.0.0.1:8081

# 2. 在 Docker Compose 中通过环境变量热切换预设（可选 finops-gateway | saas-idp-mesh | ai-model-hub | k8s-platform-ops）
OUROBOROS_PRESET=saas-idp-mesh docker compose -f deploy/docker-compose.yml up -d

# 3. 使用 ouroboros-sim 对指定预设运行全栈 10 项专项并发回归（含 AI 网关/RAG 与双节点联邦）
./ouroboros-sim -scenario config/presets/k8s-platform-ops.json -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -redis=true -pg=true -dns=true -labyrinth=true -ai-gateway=true -federation=true -json

# 4. 运行 config 包完整端到端预设回归测试
go test -race -v ./config/...
```

`config/presets_test.go`（使用独立外部测试包 `package config_test`，避免循环依赖）自动断言全部 4 套预设及 `config.Default` 满足 `<= 32 KiB`、OpSec 零泄露、`scene.Compile()` 通过、`OrgMesh` 与 `cookie_name` 生效，并在进程内经 `site.New(store)` 实测 `/`、`/.env`、`/.git/config`、`/openapi.json`、`/api/v1/auth/login` 与全部 `custom_lures`，最后验证无 Cookie 跨 Worker 兑现必触发 `multi_worker_correlation`（`critical`）。

---

## 4. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与离线 ATT&CK 取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- 全部 **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 量化实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五二进制构建、全量 CLI 参数与 Nginx/OCSF/Webhook/联邦集成详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-edge` 四阶段管线、热重载与 `/edge/stats` / `/edge/reload` 详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- `ouroboros-bridge` 治理退场与 `preflight` 离线联检详见 [Bridge 与 Sim 指南](bridge.md)。
- 回环隔离、`-key-file` / `-fed-key-file` `0600` 校验、Pod Security `restricted` 与 **16 个原生 Go `func Fuzz*`** 目标详见 [安全边界与合规](../SECURITY.md)。
