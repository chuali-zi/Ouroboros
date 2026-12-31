# Ouroboros v5.1.0 可观测性、Console UI v5.1、行业预设与生产编排手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [量化性能基准报告](benchmarks.md) · [构建与生产部署](deployment.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v5.1.0** 生产可观测性、实时态势控制台与云原生编排的权威参考手册，覆盖四大生产化交付成果：

1. **原生 OpenMetrics / Prometheus 指标总线（总计 72 个指标族 / 78 条固定时间序列）**：`ouroboros` `GET /control/metrics`（**57 个指标族、63 条固定低基数时间序列**，v5.1.0 末尾追加 `#56 ouroboros_ldap_probes_total` 与 `#57 ouroboros_memcached_probes_total`）与 `ouroboros-edge` `GET /edge/metrics`（**15 个指标族、15 条固定时间序列**，与 `/edge/stats` 严格 1:1 字段同源），零第三方依赖；
2. **Console UI v5.1 实时态势与 SOC 导出面板（`internal/console/{page.html,app.js,style.css}`）**：零外链 CDN、零内联事件、严格 CSP，支持 `fetch` 流式订阅 `/control/verdicts/stream` 实时裁决流（带联邦来源节点徽标）、**15 格跨协议态势条**（v5.1.0 新增 **`LDAPv3 目录诱饵`** 与 **`Memcached 缓存诱饵`** 卡片）、战役解剖认知摩擦等级与 TLS JA4 指纹列表、事件行 `[ja4=...]` 标注、日志轮转统计、一键导出 **STIX 2.1 / Sigma v2 YAML / IOC JSON / IOC CSV** 与 OpenMetrics `.textContent` 实时预览抽屉（**57 族 / 63 序列**）；
3. **`deploy/` 生产编排与可复现发版套件**：多阶段 Distroless `Dockerfile`（`v5.1.0`）、共享回环 `docker-compose.yml`（补充 `-ldap-listen` / `-memcached-listen` 注释示例，并保留 `-tls-listen`、`-log-max-bytes`/`-log-max-backups`、`6379`/`5432`/`3306`/`3890`/`11211`/`5353/udp`/`2525`、联邦 `8444` 及 Edge 多诱饵池与 Tarpit 示例）、Prometheus 采集与 **26 条告警规则（14+5+7）**（v5.1.0 新增 `OuroborosLDAPDecoyProbed` 与 `OuroborosMemcachedDecoyProbed`）、硬化 `systemd` 单元、7 份 Kubernetes Kustomize 清单（Pod Security `restricted` + `NetworkPolicy`）、上线前与运行期 `ouroboros doctor` 7 项自检审计（默认校验 **57 族**）以及多架构可复现发版脚本 `build-release.sh`（默认 `VERSION=v5.1.0`）；
4. **`config/presets/` 4 套行业预设场景**：金融清算、SaaS 身份网格、AI 模型中心与 K8s 平台运维开箱即用预设，经 `config/presets_test.go` 与 `ouroboros doctor`（连同全仓 **28/28 有测试覆盖 Go 包**）实网级 OpSec 与跨 Worker 关联回归验证。

---

## 1. 原生 OpenMetrics / Prometheus 指标总线与 Console UI v5.1

### 1.1 `ouroboros` 控制面 `GET /control/metrics`

实现位置：`internal/engine/metrics.go`（`Store.MetricsSnapshot()`）与 `internal/console/metrics.go`（`handleMetrics` / `renderMetrics`）。

#### 鉴权、低基数与三级锁序保证

- **网络与 HTTP 边界**：经 `server.Local` 仅监听数字回环地址（默认 `127.0.0.1:8081`）并开启 `StrictAuthority: true`（`Host` 不匹配返 `421`）；仅允许 `GET`、严禁 query/body（`400`）；恒定时间 SHA-256 Bearer 鉴权 + 同源校验；输出 `text/plain; version=0.0.4; charset=utf-8`、`Cache-Control: private, no-store`，**不设 `ETag`**；可由 `ouroboros doctor -live-console http://127.0.0.1:8081 -key-file <file>` 自动核验 **57 族**与 `421`。
- **锁分离性能**：`Store.MetricsSnapshot()` 锁外读取无锁 `EpochWindow` 与原子计数器（含 `s.logRotations.Load()`），仅短暂获取一次 `Store.mu`，实测 **`875.0 ns/op, 256 B/op, 2 allocs/op`**。
- **低基数红线**：全端点时间序列数严格锁定为 **63 条**（56 条无标签 + 7 条规范 `rule` 序列），严禁 BindDN、LDAP Filter、Memcached 键名/`ClientTag`、JA4、SNI、容器名、OCI 仓库名、MySQL 表名/SQL、IP、`worker_id`、`campaign_id`、`token_id`、SMTP 邮箱/正文、AI Prompt、DNS `qname`、密钥等高基数或敏感标签。

#### 全部 57 个指标族清单（63 条固定时间序列，按冻结输出顺序，#1..#55 顺序与 v5.0.0 完全兼容）

| # | 指标名 | 类型 | 标签（严格低基数） | Engine 内部数据源 | 监控与运维说明 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | `ouroboros_info` | `gauge` | `version`, `profile`, `scenario_version` | 常量 `1`（`build`, `w.ID()`, `w.Version()`） | 静态构建版本（`v5.1.0`）与已加载场景画像元数据 |
| 2 | `ouroboros_start_time_seconds` | `gauge` | — | `s.started.Unix()` | 引擎启动 Unix 秒级时间戳（检测进程重启） |
| 3 | `ouroboros_requests_total` | `counter` | — | `Total.Requests` | HTTP、WebSocket、Container API、AI 网关/RAG、SSH、Redis、PostgreSQL、MySQL、LDAPv3、Memcached、ESMTP/SMTP 与 UDP DNS 累计请求总数 |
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
| 14 | `ouroboros_honeytokens_issued_total` | `counter` | — | `Total.TokensIssued` | 全 **27 通道**累计签发的签名 HoneyToken 总数 |
| 15 | `ouroboros_honeytokens_redeemed_total` | `counter` | — | `Total.TokensRedeemed` | 累计被攻击方兑现的合法 HoneyToken 总数 |
| 16 | `ouroboros_correlations_total` | `counter` | — | `Total.Correlations` | 累计检出的跨 Worker / 跨协议 HoneyToken 关联次数 |
| 17 | `ouroboros_pivots_total` | `counter` | — | `Total.Pivots` | 累计达成的状态化因果链推进次数（含容器逃逸与 S3 迷宫翻页） |
| 18 | `ouroboros_deep_loops_total` | `counter` | — | `Total.DeepLoops` | 累计触发深层循环与跨周期滚动里程碑次数 |
| 19 | `ouroboros_cycles_total` | `counter` | — | `Total.Cycles` | 累计完成的完整 `max_depth` 循环滚动轮次 |
| 20 | `ouroboros_probes_total` | `counter` | — | `Total.Probes` | 累计捕获的漏洞、编码、凭据、Container API、SSH、Redis、PostgreSQL、MySQL、LDAPv3、Memcached、SMTP 与 DNS 探测总数 |
| 21 | `ouroboros_lure_hits_total` | `counter` | — | `Total.LureHits` | 累计命中的公开、Docker/OCI、WebSocket、`GET /mcp` SSE、AI 网关/RAG、深度 Git/S3 迷宫与自定义侦察诱饵总数 |
| 22 | `ouroboros_mutations_total` | `counter` | — | `Total.Mutations` | 累计写入 256 槽变更环的状态变更数 |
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
| 36 | `ouroboros_sink_log_dropped_total` | `counter` | — | `s.logDropped.Load()` | 异步日志队列（1024 槽）满载或写失败累计丢弃条数 |
| 37 | `ouroboros_sink_webhook_sent_total` | `counter` | — | `s.webhookSent.Load()` | 异步 Signed Webhook v2 累计成功投递条数（含退避重试后成功） |
| 38 | `ouroboros_sink_webhook_errors_total` | `counter` | — | `s.webhookErrors.Load()` | Webhook 最终投递失败（每条 payload 最多计 1 次）累计次数 |
| 39 | `ouroboros_sink_webhook_dropped_total` | `counter` | — | `s.webhookDropped.Load()` | 异步 Webhook 队列（256 槽）满载或停机取消丢弃条数 |
| 40 | `ouroboros_epoch_enabled` | `gauge` | — | `1`（启用）或 `0`（关闭） | `EpochWindow` 动态目标轮转是否启用 |
| 41 | `ouroboros_epoch_current_index` | `gauge` | — | `ew.Current.Index`（关闭时为 `0`） | 当前动态目标纪元索引号 |
| 42 | `ouroboros_epoch_grace_slots` | `gauge` | — | `ew.GraceLen`（关闭时为 `0`） | 零中断轮转保留的历史宽限纪元槽数量 |
| 43 | `ouroboros_redis_probes_total` | `counter` | — | `s.totalRedisProbes` | 累计记录的 Redis RESP2/RESP3 诱捕探测会话总数 |
| 44 | `ouroboros_pg_probes_total` | `counter` | — | `s.totalPGProbes` | 累计记录的 PostgreSQL v3.0 线缆诱捕探测会话总数 |
| 45 | `ouroboros_dns_probes_total` | `counter` | — | `s.totalDNSProbes` | 累计记录的 RFC 1035 UDP DNS 外带金丝雀诱捕探测总数 |
| 46 | `ouroboros_ai_gateway_probes_total` | `counter` | — | `s.totalAIGatewayProbes` | 累计记录的合成内部 AI 网关与企业 RAG 诱捕探测总数 |
| 47 | `ouroboros_friction_tokens_inflated_total` | `counter` | — | `s.totalFrictionTokensInflated` | 认知摩擦自适应引擎（L0–L3）累计膨胀的合成上下文 Token 总量 |
| 48 | `ouroboros_federation_verdicts_ingested_total` | `counter` | — | `s.totalFedVerdictsIngested` | 经多节点 HMAC 联邦累计摄入的对等节点威胁裁决总数 |
| 49 | `ouroboros_federation_verdicts_active` | `gauge` | — | `len(s.fedVerdicts)`（清理过期后） | 当前内存活跃（未过期）的跨节点联邦威胁裁决数量 |
| 50 | `ouroboros_smtp_probes_total` | `counter` | — | `s.totalSMTPProbes` | 累计记录的 RFC 5321/4954 ESMTP/SMTP 凭据与零外发邮件黑洞诱捕会话总数 |
| 51 | `ouroboros_tls_fingerprints_total` | `counter` | — | `s.totalTLSFingerprints` | 跨诱捕监听器累计捕获的 TLS ClientHello JA4 被动指纹次数（严格零标签防基数爆炸） |
| 52 | `ouroboros_websocket_sessions_total` | `counter` | — | `s.totalWebSocketSessions` | 累计升级建立的 RFC 6455 WebSocket 双向诱捕会话总数 |
| 53 | `ouroboros_sink_log_rotations_total` | `counter` | — | `s.logRotations.Load()` | 24/7 异步日志 Sink 完成的有界 `0600` 原子文件轮转累计次数 |
| 54 | `ouroboros_mysql_probes_total` | `counter` | — | `s.totalMySQLProbes` | 累计记录的纯 Go MySQL Protocol v10 线缆诱捕探测会话总数 |
| 55 | `ouroboros_container_api_probes_total` | `counter` | — | `s.totalContainerAPIProbes` | 累计记录的合成 Docker Engine 与 OCI Registry v2 容器 API 诱捕探测总数 |
| **56** | **`ouroboros_ldap_probes_total`** *(v5.1.0)* | `counter` | — | `s.totalLDAPProbes` | 累计记录的纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱捕探测会话总数 |
| **57** | **`ouroboros_memcached_probes_total`** *(v5.1.0)* | `counter` | — | `s.totalMemcachedProbes` | 累计记录的纯 Go Memcached ASCII 文本协议缓存诱捕探测会话总数 |

> `ouroboros_signals_total` 严格按 `engine.CanonicalSignalRules()` 冻结顺序输出全部 7 条时间序列（即使当前计数为 `0` 亦保持输出）。总计 `56 + 7 = 63` 条固定时间序列。

---

### 1.2 `ouroboros-edge` 管理面 `GET /edge/metrics`

实现位置：`internal/edge/metrics.go`（`RenderMetrics(st Stats)`）、`internal/edge/policy.go`（`const Version = "v5.1.0"`）与 `internal/edge/proxy.go`（`NewAdminHandler`）。

- **同源快照与 1-alloc 序列化**：`/edge/stats` 与 `/edge/metrics` 基于同一次 `st := p.Stats()` 快照，保证全部 **15 项指标**与 JSON 字段严格 1:1 一致（预分配 `3584 B`，实测 `2.15 µs/op, 4,096 B/op, 1 alloc/op`）。与 Core 57 族 / 63 序列合计 **72 个指标族 / 78 条固定时间序列**。

#### 全部 15 个 Edge 指标族清单（15 条固定时间序列，冻结顺序）

| # | 指标名 | 类型 | 标签 | 同源 `edge.Stats` 字段 | 运维含义 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | `ouroboros_edge_info` | `gauge` | `version`, `mode` | `Version` (`"v5.1.0"`), `st.Mode` (`enforce`\|`alert-only`) | 边缘代理静态版本与当前执行模式（恒为 `1`） |
| 2 | `ouroboros_edge_requests_total` | `counter` | — | `st.TotalRequests` | 边缘反代累计处理的入站 HTTP/HTTPS 请求总数 |
| 3 | `ouroboros_edge_origin_forwarded_total` | `counter` | — | `st.OriginForwarded` | 转发至真实生产源站 `origin` 的请求总数 |
| 4 | `ouroboros_edge_shadow_diverted_total` | `counter` | — | `st.ShadowDiverted` | 静默影子分流至 Ouroboros 诱捕面的请求总数 |
| 5 | `ouroboros_edge_virtual_patched_total` | `counter` | — | `st.VirtualPatched` | 命中虚拟补丁规则的请求总数 |
| 6 | `ouroboros_edge_allowlist_bypassed_total` | `counter` | — | `st.AllowlistBypassed` | 命中 Stage 1 白名单直通 `origin` 的请求总数 |
| 7 | `ouroboros_edge_fail_open_fallbacks_total` | `counter` | — | `st.FailOpenFallbacks` | 触发 Fail-Open 降级回源的总次数（熔断、Console 超时、全诱饵池不可用） |
| 8 | `ouroboros_edge_decoy_errors_total` | `counter` | — | `st.DecoyErrors` | 转发至诱捕面上游发生的传输错误总数 |
| 9 | `ouroboros_edge_breaker_open` | `gauge` | — | `st.BreakerOpen`（`1`/`0`） | 300s 滑动窗口 Fail-Open 熔断器是否处于打开状态 |
| 10 | `ouroboros_edge_diverted_unique_ips` | `gauge` | — | `st.DivertedUniqueIPs` | 当前 300s 熔断滑动窗口内的唯一分流来源 IP 数 |
| 11 | `ouroboros_edge_sse_connected` | `gauge` | — | `st.SSEConnected`（`1`/`0`） | 与 Console `GET /control/verdicts/stream` 的 SSE 实时预热连接状态 |
| 12 | `ouroboros_edge_policy_reloads_total` | `counter` | — | `st.PolicyReloads` | 成功执行的零停机原子策略热重载总次数 |
| 13 | `ouroboros_edge_policy_reload_errors_total` | `counter` | — | `st.PolicyReloadErrors` | 失败的策略热重载尝试总次数（旧策略仍在线） |
| 14 | `ouroboros_edge_decoy_failovers_total` | `counter` | — | `st.DecoyFailovers` | 多诱饵池主节点出错后向次级诱饵节点故障转移重试总次数 |
| 15 | `ouroboros_edge_tarpit_ms_total` | `counter` | — | `st.TarpitTotalMS` | 施加在 Stage 3 影子分流恶意流量上的自适应 Tarpit 累计毫秒数 |

---

### 1.3 Console UI v5.1 实时态势与 SOC 导出面板（`internal/console/{page.html,app.js,style.css}`）

Ouroboros v5.1.0 在严守**零外链 CDN、零内联事件处理器、严格 SHA-256 CSP**的前提下升级了内置观测台（页脚标示 `OUROBOROS v5.1`）：

- **Live SSE 实时裁决态势流与联邦来源徽标（`#verdictStreamPanel`）**：经 `fetch` `Authorization: Bearer` 实时订阅 `/control/verdicts/stream`，按 `L4 > L3 > L2 > L1` 排序，对等节点裁决渲染 `联邦 · <origin_node_id>` 徽标。
- **15 格跨协议态势条（`#protoStrip`）**：同屏实时展示 `HTTP / Labyrinth`、`Docker / OCI 容器 API`、`WebSocket 双向诱饵`、`TLS JA4 指纹`、`AI Gateway / RAG`（含认知摩擦膨胀 Token）、`SSH / HASSH 诱饵`、`Redis RESP2/RESP3`、`PostgreSQL v3.0`、`MySQL v10 诱饵`、**`LDAPv3 目录诱饵`**（`RFC 4511 BER · RootDSE · ChannelLDAP`）、**`Memcached 缓存诱饵`**（`ASCII stats/get/set · ChannelMemcached`）、`DNS OOB Canary`、`SMTP / ESMTP 中继`、`联邦裁决同步` 及 `活跃战役平均 ADCR` 共 **15 枚**态势卡片；事件筛选器将 `ldap_decoy`、`memcached_decoy`、`container_api_*` 与 `mysql_decoy` 纳入诱饵/探测视图。
- **运行状态面板与 24/7 日志轮转状态**：展示全协议计数、战役 `TLS JA4 指纹 (<N>)`、事件 `[ja4=<ja4>]` 标注及 `日志已写入 / 丢弃 / 轮转`。
- **一键导出与 OpenMetrics 预览抽屉**：Live 模式工具栏提供导出快照、STIX 2.1（含 `"ldap-decoy"`、`"memcached-decoy"`、`"mysql-decoy"`、`"container-api-decoy"`、`x_ouroboros_ja4` 与 `"websocket-decoy"`）、Sigma YAML（含 `attack.t1087.002`、`ldap_decoy`、`memcached_decoy`、`attack.t1610`、`mysql_decoy`、`container_api_*`、`tls.ja4` 与 `ws_decoy`）、IOC JSON、IOC CSV 与 OpenMetrics 预览抽屉（**57 族 / 63 序列**，`.textContent` 安全渲染）。

---

## 2. `deploy/` 生产编排套件与共享回环拓扑

`deploy/` 目录全量升级至 **`v5.1.0`**，严格遵循回环隔离与 `0600` 非符号链接密钥硬约束，并建议在上线前及变更后通过 `ouroboros doctor` 完成自动化核验：

### 2.1 共享回环网络命名空间生产拓扑

```mermaid
flowchart LR
    subgraph External["外部与私有联邦入站流量"]
        CLIENT["业务客户端 / 自主进攻 Agent"]
        PEER["对等集群节点 (私有 VPC/VPN HMAC 联邦 :8444)"]
        OPS["运维终端 (仅访问回环 127.0.0.1:9090 或运行 ouroboros doctor)"]
    end

    subgraph PodNet["共享网络命名空间 (Compose service:ouroboros / K8s Pod)"]
        EDGE["ouroboros-edge :8000 / 可选 -tls-listen :8443 (多诱饵池 + L3/L4 Tarpit + 原子热重载)"]
        EDGEADM["Edge Admin 127.0.0.1:8001 (/stats, /metrics 15族, POST /reload)"]
        CORE["ouroboros :8080 HTTP/Docker OCI/WS/MCP + 可选 -tls :8443 + :2222/:6379/:5432/:3306/:3890/:11211/:5353/:2525/:8444"]
        CONSOLE["Console UI v5.1 127.0.0.1:8081 (15格条, /metrics 57族, /export/sigma & iocs)"]
        PROM["Prometheus 127.0.0.1:9090 (Bearer Scrape 72族/78序列 + 26条告警规则)"]

        EDGE -->|"静默影子分流 / 故障转移"| CORE
        CONSOLE -->|"SSE 本地与联邦预热 + 50ms RPC (Host: 127.0.0.1:8081)"| EDGE
        EDGE --- EDGEADM
        CORE --- CONSOLE
        PROM -->|"GET /control/metrics (Bearer)"| CONSOLE
        PROM -->|"GET /edge/metrics (Host: 127.0.0.1:8001)"| EDGEADM
    end

    subgraph InternalNet["隔离内网桥 ouroboros_internal (零宿主机端口)"]
        ORIGIN["真实生产源站 origin:9000"]
    end

    CLIENT -->|"HTTP :8000 / HTTPS :8443"| EDGE
    CLIENT -->|"HTTPS/WSS JA4 :8443 / SSH / 可选 Redis, PG, MySQL, LDAP, Memcached, DNS, SMTP"| CORE
    PEER <-->|"POST /federation/ingest (HMAC-SHA256)"| CORE
    EDGE -->|"正常流量 / 全池不可用 Fail-Open"| ORIGIN
    OPS -->|"127.0.0.1:9090"| PROM
```

### 2.2 多阶段 Distroless 镜像（`deploy/Dockerfile`）与共享回环 Docker Compose（`deploy/docker-compose.yml`）

- **`deploy/Dockerfile`**：`golang:1.22` 多阶段静态编译全部 5 枚二进制至 `gcr.io/distroless/static-debian12:nonroot`（`org.opencontainers.image.version="v5.1.0"`，`USER 65532:65532`），打包全部 4 套行业预设，绝不声明 `8081`/`8001`。
- **`deploy/docker-compose.yml`**：镜像锁定 `ouroboros:v5.1.0`，`ouroboros-edge` 与 `prometheus` 经 `network_mode: "service:ouroboros"` 共享回环；预留注释化的 `-tls-listen 0.0.0.0:8443`、`-log-max-bytes 52428800 -log-max-backups 5`、`-redis-listen` / `-pg-listen` / `-mysql-listen` / **`-ldap-listen`** / **`-memcached-listen`** / `-dns-listen` / `-smtp-listen`、联邦 `-fed-*` 以及 Edge 多诱饵 `-decoy` 与 `-tarpit-min`/`-tarpit-max` 配置示例。

```bash
docker build -f deploy/Dockerfile -t ouroboros:v5.1.0 .
OUROBOROS_PRESET=finops-gateway OUROBOROS_EDGE_MODE=enforce \
  docker compose -f deploy/docker-compose.yml up --build -d
```

### 2.3 Prometheus 采集配置与 26 条内置告警规则（`deploy/prometheus/`）

`deploy/prometheus/prometheus.yml` 默认以 `15s` 间隔抓取 `ouroboros_core`（`127.0.0.1:8081/control/metrics`，Bearer `console.key`）与 `ouroboros_edge`（`127.0.0.1:8001/edge/metrics`）。

`deploy/prometheus/alerts.yml` 内置 **3 组共 26 条告警规则（`14 + 5 + 7`）**（100% 仅引用 v5.1.0 冻结指标，新增 **`OuroborosLDAPDecoyProbed`** 与 **`OuroborosMemcachedDecoyProbed`**）：

| 分组 | 告警名 | PromQL 表达式 | `for` | 级别 | 响应建议 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ouroboros_active_defense` (14) | `OuroborosMultiWorkerCorrelationDetected` | `increase(ouroboros_signals_total{rule="multi_worker_correlation"}[5m]) > 0` | `0m` | `critical` | 多 Worker / 跨协议无 Cookie 兑现共享 HoneyToken；核查 `correlated_ips` 并启动隔离 |
| `ouroboros_active_defense` | `OuroborosDeepLoopEngaged` | `increase(ouroboros_signals_total{rule="deep_loop_engaged"}[5m]) > 0` | `0m` | `critical` | 自主进攻 Agent 陷入深层因果循环、容器逃逸或 S3 迷宫翻页；核查战役状态与边缘分流覆盖 |
| `ouroboros_active_defense` | `OuroborosHoneyTokenRedeemed` | `increase(ouroboros_signals_total{rule="honeytoken_redeemed"}[5m]) > 0` | `0m` | `warning` | 诱饵令牌被兑现；经 `/control/verify-token` 排查是否跨界重放至生产业务 |
| `ouroboros_active_defense` | `OuroborosRedisDecoyProbed` | `increase(ouroboros_redis_probes_total[5m]) > 0` | `0m` | `warning` | Redis RESP 诱捕器捕获横向连接；核查 STIX `"redis-decoy"` 标签 |
| `ouroboros_active_defense` | `OuroborosPGDecoyProbed` | `increase(ouroboros_pg_probes_total[5m]) > 0` | `0m` | `warning` | PostgreSQL 线缆诱捕器捕获横向连接；核查 STIX `"pg-decoy"` 标签 |
| `ouroboros_active_defense` | `OuroborosMySQLDecoyProbed` | `increase(ouroboros_mysql_probes_total[5m]) > 0` | `0m` | `warning` | MySQL v10 线缆诱捕器捕获连接或敏感表读取；核查 STIX `"mysql-decoy"` 标签与 Sigma `T1213` 规则 |
| `ouroboros_active_defense` | **`OuroborosLDAPDecoyProbed`** *(v5.1.0)* | `increase(ouroboros_ldap_probes_total[5m]) > 0` | `0m` | `warning` | RFC 4511 LDAPv3 目录诱捕器捕获 Bind/目录枚举或写尝试；核查 STIX `"ldap-decoy"` 与 Sigma `T1087.002` 规则 |
| `ouroboros_active_defense` | **`OuroborosMemcachedDecoyProbed`** *(v5.1.0)* | `increase(ouroboros_memcached_probes_total[5m]) > 0` | `0m` | `warning` | Memcached ASCII 缓存诱捕器捕获 `stats cachedump`/敏感键读取或缓存写；核查 STIX `"memcached-decoy"` 与 Sigma `T1213` 规则 |
| `ouroboros_active_defense` | `OuroborosDNSDecoyProbed` | `increase(ouroboros_dns_probes_total[5m]) > 0` | `0m` | `warning` | UDP DNS 外带金丝雀捕获查询或外泄；导出 Sigma/IOC 排查带外通路 |
| `ouroboros_active_defense` | `OuroborosSMTPDecoyProbed` | `increase(ouroboros_smtp_probes_total[5m]) > 0` | `0m` | `warning` | ESMTP/SMTP 诱捕器捕获凭据重放、账号枚举或黑洞发信；核查 STIX `"smtp-decoy"` 与 Sigma `T1071.003` |
| `ouroboros_active_defense` | `OuroborosWebSocketDecoyProbed` | `increase(ouroboros_websocket_sessions_total[5m]) > 0` | `0m` | `warning` | RFC 6455 WebSocket 诱捕面捕获握手升级；核查 STIX `"websocket-decoy"` / `x_ouroboros_ja4` 或 Sigma `ws_decoy` |
| `ouroboros_active_defense` | `OuroborosContainerAPIDecoyProbed` | `increase(ouroboros_container_api_probes_total[5m]) > 0` | `0m` | `warning` | Docker Engine / OCI Registry v2 容器逃逸诱捕面捕获探测；核查 STIX `"container-api-decoy"` 与 Sigma `T1610` 规则 |
| `ouroboros_active_defense` | `OuroborosAIGatewayDecoyProbed` | `increase(ouroboros_ai_gateway_probes_total[5m]) > 0` | `0m` | `warning` | 合成 AI 网关或企业 RAG 诱捕面捕获探测；核查 STIX `"ai-gateway-decoy"` 与认知摩擦膨胀 |
| `ouroboros_active_defense` | `OuroborosFederationVerdictsActive` | `ouroboros_federation_verdicts_active > 0` | `0m` | `warning` | 集群节点间存在活跃联邦威胁裁决，正经 SSE 与 Edge 跨节点协同遏制 |
| `ouroboros_telemetry_health` (5) | `OuroborosSinkLogDropped` | `increase(ouroboros_sink_log_dropped_total[5m]) > 0` | `1m` | `warning` | 异步日志通道（1024 槽）丢弃；排查磁盘 I/O 或日志驱动背压 |
| `ouroboros_telemetry_health` | `OuroborosSinkLogRotationsHigh` | `increase(ouroboros_sink_log_rotations_total[15m]) > 10` | `1m` | `warning` | 15 分钟内日志轮转超过 10 次；核查 `-log-max-bytes`/`-log-max-backups` 配额并排查扫描洪泛 |
| `ouroboros_telemetry_health` | `OuroborosSinkWebhookDropped` | `increase(ouroboros_sink_webhook_dropped_total[5m]) > 0` | `1m` | `warning` | 异步 Webhook 队列（256 槽）丢弃；排查 SOAR 接收端耗时与队列饱和度 |
| `ouroboros_telemetry_health` | `OuroborosSinkWebhookErrors` | `increase(ouroboros_sink_webhook_errors_total[5m]) > 0` | `1m` | `warning` | Webhook 经退避重试后仍投递失败；检查网络可达性、TLS 与 HMAC 签名校验 |
| `ouroboros_telemetry_health` | `OuroborosVerdictStreamDropped` | `increase(ouroboros_verdict_stream_dropped_total[5m]) > 0` | `1m` | `warning` | SSE 裁决流（64 槽）出现慢消费者丢弃；检查 Edge 或 Console 消费健康度 |
| `ouroboros_edge_health` (7) | `OuroborosEdgeBreakerOpen` | `ouroboros_edge_breaker_open == 1` | `30s` | `critical` | 300s 滑动熔断器开启并已降级 Fail-Open；排查规则误配或大规模 NAT 波动 |
| `ouroboros_edge_health` | `OuroborosEdgeSSEDisconnected` | `ouroboros_edge_sse_connected == 0` | `1m` | `warning` | Edge 与 Console SSE 断连（静态策略仍有效，实时 L3/L4 预热降级） |
| `ouroboros_edge_health` | `OuroborosEdgeFailOpenFallbacks` | `increase(ouroboros_edge_fail_open_fallbacks_total[5m]) > 0` | `1m` | `warning` | 发生 Fail-Open 回源降级；排查 Console `50ms` RPC 延迟与诱捕池健康度 |
| `ouroboros_edge_health` | `OuroborosEdgeDecoyErrors` | `increase(ouroboros_edge_decoy_errors_total[5m]) > 0` | `1m` | `warning` | 诱捕面上游转发错误；检查 `ouroboros` 进程状态与超时配置 |
| `ouroboros_edge_health` | `OuroborosEdgeDecoyFailoverSpike` | `increase(ouroboros_edge_decoy_failovers_total[5m]) > 5` | `1m` | `warning` | 多诱饵一致性哈希池出现持续故障转移尖峰；在全池耗尽触发 Fail-Open 前及时修复故障诱饵节点 |
| `ouroboros_edge_health` | `OuroborosEdgePolicyReloadFailed` | `increase(ouroboros_edge_policy_reload_errors_total[5m]) > 0` | `0m` | `critical` | Edge 零停机策略热重载失败（旧策略仍在线）；立即用 `ouroboros-edge check` 核验策略 |
| `ouroboros_edge_health` | `OuroborosScrapeTargetDown` | `up{job=~"ouroboros_core\|ouroboros_edge"} == 0` | `1m` | `critical` | Prometheus 抓取目标失联；核查回环监听、`StrictAuthority` Host 与 `0600` 密钥权限 |

### 2.4 硬化 `systemd`、Kubernetes Kustomize（7 份）、`ouroboros doctor` 与多架构发版脚本

- **Linux `systemd`（`deploy/systemd/{ouroboros,ouroboros-edge}.service`）**：均升 `v5.1.0`，共享 `ouroboros:ouroboros` 与 `UMask=0077`；`ouroboros.service` 默认启用 `-log-max-bytes 52428800 -log-max-backups 5`（50 MiB × 5 份 24/7 自动轮转），并附可选 `-tls-listen 0.0.0.0:8443`、`-mysql-listen 0.0.0.0:3306`、**`-ldap-listen 0.0.0.0:3890`**、**`-memcached-listen 0.0.0.0:11211`**、`-smtp-listen`、联邦 `-fed-*` 注释示例；`ouroboros-edge.service` 保留 `ExecReload=/bin/kill -HUP $MAINPID` 与全套内核硬化指令。
- **Kubernetes Kustomize（`deploy/k8s/`，7 份）**：`kustomization.yaml` 与双 Deployment 锁定镜像 `ouroboros:v5.1.0`，Pod Security `restricted`、`subPath` 避开 `..data` 符号链接、`prepare-console-key` initContainer 准备 RAM `emptyDir` `0600` 密钥、附可选 `-tls-listen`、`-log-max-bytes`/`-log-max-backups`、`-mysql-listen`、**`-ldap-listen`**、**`-memcached-listen`**、`-smtp-listen` 与多诱饵池/Tarpit 注释示例，3 条 `NetworkPolicy` 默认全拒。
- **上线前与运行期一键审计（`ouroboros doctor`）**：将 `ouroboros doctor -scenario ... -key-file ... -tls-cert ... -tls-key ... -plan ... -dir ... -live-console http://127.0.0.1:8081 -json` 接入 CI/CD 或发布后巡检，以 `0`/`1`/`2` 退出码把关 OpSec、`0600` 权限、证书有效期、Bridge 8 项预检、**57 族** OpenMetrics 与 `421 StrictAuthority`。
- **可复现多架构发版（`deploy/scripts/build-release.sh`）**：默认 `VERSION="${VERSION:-v5.1.0}"`、`TARGETS="linux/amd64 linux/arm64 darwin/arm64"`，静态编译全部 5 枚二进制并产出确定性 `SHA256SUMS.txt`。

```bash
TARGETS="linux/amd64" OUT_DIR="dist/v5.1.0-linux" ./deploy/scripts/build-release.sh
(cd dist/v5.1.0-linux && sha256sum -c SHA256SUMS.txt)
```

---

## 3. `config/presets/` 四套行业预设场景

`config/presets/` 内置 4 套贴近真实企业生产栈的行业诱捕场景预设（严格遵守 `safejson`、`< 4 KiB`、默认 `enable_org_mesh: true`、3 条 `issue_token: true` 靶向 `custom_lures`，经 `config/presets_test.go`、`ouroboros doctor` 与全仓 **28/28 有测 Go 包** 验证全路由含 LDAPv3/Memcached/MySQL v10/Docker & OCI C5/TLS 证书/WebSocket/`SMTP_URL`/AI 网关/Git & S3 100% 零 `helios`/`hl_sid`/`hlia`/`ouroboros`/`hlk` 泄露，且与 Docker/OCI C5 路由 100% 零冲突）：

| 预设文件（体积） | 伪装产品 (`product`) & 内部域名 (`domain`) | `token_prefix` / `cookie_name` / `server_header` | `OrgMesh` 4 节点拓扑 (`hosts`) | 3 条靶向 `custom_lures` 路径（均 `issue_token: true`） |
| :--- | :--- | :--- | :--- | :--- |
| **`finops-gateway.json`** (`3,606 B`, `meridian-v1`, `seed: 41021`) | **Meridian Clearing Fabric** (`meridian-pay.internal`) | `mpay` / `mpay_sess` / `nginx/1.26.1` | `ledger-gw`, `vault-hsm`, `swift-relay`, `recon-ops` `.meridian-pay.internal` | `/api/v2/settlements/export`, `/internal/hsm/key-status`, `/ops/wire-batch/preview` |
| **`saas-idp-mesh.json`** (`3,665 B`, `vanguard-v1`, `seed: 52037`) | **Vanguard Auth Mesh** (`vanguard-idp.internal`) | `vgid` / `vg_sso_sid` / `envoy` | `sso-edge`, `scim-sync`, `oidc-issuer`, `directory-core` `.vanguard-idp.internal` | `/.well-known/internal-jwks.json`, `/scim/v2/ServiceProviderConfig`, `/oauth2/debug/introspect` |
| **`ai-model-hub.json`** (`3,690 B`, `aether-v1`, `seed: 63059`) | **Aether Model Fabric** (`aether-ml.internal`) | `amlx` / `aml_console_sid` / `nginx/1.25.4` | `inference-gw`, `weights-store`, `vector-index`, `gpu-scheduler` `.aether-ml.internal` | `/v1/models/internal-registry`, `/v1/fine-tuning/checkpoints`, `/internal/eval/api-keys` |
| **`k8s-platform-ops.json`** (`3,790 B`, `stratos-v1`, `seed: 74071`) | **Stratos Cluster Ops** (`stratos-k8s.internal`) | `sk8s` / `stratos_ops_sid` / `Caddy` | `gitops-ctrl`, `registry-mirror`, `helm-catalog`, `cluster-fed` `.stratos-k8s.internal` | `/gitops/v1/applications/sync-tokens`, `/registry/v2/_catalog`, `/ops/kubeconfig/bootstrap` |

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json
./ouroboros-sim -scenario config/presets/k8s-platform-ops.json -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -redis -pg -mysql -ldap -memcached -dns -labyrinth -ai-gateway -federation -smtp -tls -ws -container -json
go test -race -v ./config/...
```

---

## 4. 相关文档

- Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 SMTP、**RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵**详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker/OCI 容器逃逸诱捕与 `ouroboros doctor` 7 项审计（57 族）完整规范详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志自动轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **12 项** ATT&CK（含 `T1087.002`）离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全部 **18 包 54 项微基准**与 `ouroboros-sim v5.1.0` 量化实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五二进制构建、全量 CLI 参数与生产集成详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-edge` 原生 TLS、多诱饵池、L3/L4 自适应 Tarpit、热重载与 15 族指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- `ouroboros-bridge` `-nodes` 联邦拓扑与 8 项 `preflight` 详见 [Bridge 与 Sim 指南](bridge.md)。
- 回环隔离、密钥 `0600` 校验、Pod Security `restricted` 与 **24 个原生 Go `func Fuzz*`** 目标详见 [安全边界与合规](../SECURITY.md)。
