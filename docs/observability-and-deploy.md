# Ouroboros v8.1.0 可观测性、Console UI v8.1、行业预设与生产编排手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [量化性能基准报告](benchmarks.md) · [构建与生产部署](deployment.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [Bridge 与 Sim 指南](bridge.md) · [系统架构与包契约](architecture.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.1.0** 生产可观测性、实时态势与 MITRE ATT&CK Navigator v4.5 / SARIF 2.1.0 标准互操作控制台、以及云原生编排的权威参考手册，覆盖四大生产化交付成果：

1. **原生 OpenMetrics / Prometheus 指标总线（98 个指标族 / 104 条固定时间序列）**：`ouroboros` `GET /control/metrics` 冻结 **78 个指标族、84 条固定低基数时间序列**（v8.1.0 新增 **`#77 ouroboros_modbus_probes_total`** `counter` 与 **`#78 ouroboros_navigator_exports_total`** `counter`，`doctor.DefaultExpectedMetricFamilies = 78`，`ouroboros_info{version="v8.1.0",...}`），`ouroboros-edge` `GET /edge/metrics` 保持 **20 个指标族、20 条固定时间序列**（`ouroboros_edge_info{version="v8.1.0",...}`，最新实测见 [量化性能基准报告](benchmarks.md)），零第三方依赖；
2. **Console UI `OUROBOROS v8.1` 23 控制面端点、7 处严格 CSP 审计模块、27 协议卡、31 协议攻击图谱、ATT&CK Navigator v4.5 覆盖层导出、自主 AI 行为画像面板、杀伤链时间线、虚拟补丁抽屉、TAXII 2.1 只读抽屉、取证包与 SIEM 状态面板（`internal/console/{page.html,app.js,style.css,graph.go,cluster.go,taxii.go,timeline.go,evidence.go,mitigations.go,profiles.go,sarif.go,navigator.go}`）**：零外链 CDN、零内联事件、零内联 `style`、`page.html` 与 `app.js` 严格零 `http://`/`https://` 红线、严格 SHA-256 CSP；**v8.1.0 新增第 23 号端点 `GET|HEAD /control/export/attack-navigator.json`、顶部 `#exportNavigator` 按钮（归属第 5 处严格 CSP 模块）与第 27 张协议态势卡「Modbus-TCP 工控诱饵」**，纯 SVG 5 层攻击拓扑扩展至 **31 类规范协议（新增 `modbus` `"Modbus-TCP ICS/OT"`）/ 42 通道 / 14 项冻结 MITRE ATT&CK**，杀伤链时间线将 Modbus-TCP、NATS、OCI Registry v2、Kafka 与 MongoDB 映射至 `collection` 阶段，并完整保留第 22 端点 `GET|HEAD /control/export/sarif.json` + `#exportSARIF`、`#agentProfilerPanel` 自主 AI 画像面板、`#openMitigations` 虚拟补丁抽屉、`#exportEvidence` 一键取证包下载、`#siemStatusPanel`、主导航 7 视图、`#openTaxii`、Live SSE 裁决流与 OpenMetrics `.textContent` 实时预览抽屉（**78 族 / 84 序列**）；
3. **`deploy/` 生产编排与可复现发版套件**：多阶段 Distroless `Dockerfile`（`v8.1.0`）、共享回环 `docker-compose.yml`、Prometheus 采集与 **49 条告警规则（`29+10+10`，v8.1.0 新增 `#48 OuroborosModbusDecoyProbed` warning 于 `ouroboros_active_defense` 与 `#49 OuroborosNavigatorExported` info 于 `ouroboros_telemetry_health`）**、硬化 `systemd` 单元、7 份 Kubernetes Kustomize 清单（Pod Security `restricted` + `NetworkPolicy`，含 `-modbus-listen 0.0.0.0:1502` 非 root `65532:65532` 端口映射示例、`-nats-listen 0.0.0.0:4222`、`-kafka-listen 0.0.0.0:9092`、`-mongo-listen 0.0.0.0:27017`、`-socks-listen 0.0.0.0:1080`、`-siem-*`、`-evidence-key-file`、`-mqtt-listen`、`-grpc-listen`、`-canary-key-file`、`-amqp-listen` 与签名策略包注释示例）、上线前与运行期 `ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，默认期望 **78 族**）+ `ouroboros verify-evidence` + `ouroboros-sim -gauntlet` 5 原型 **15 路解耦有线（+ SSH 共 16 路）+ C9 OCI Registry v2** 演练验收以及多架构可复现发版脚本 `build-release.sh`（默认 `VERSION=v8.1.0`）；
4. **`config/presets/` 4 套行业预设场景**：金融清算、SaaS 身份网格、AI 模型中心与 K8s 平台运维开箱即用预设，经 `config/presets_test.go`、`internal/modbusdecoy`、`internal/natsdecoy`、`internal/kafkadecoy`、`internal/mongodecoy`、`internal/socksdecoy`、`internal/canary`、`internal/grpcdecoy`、`internal/mqttdecoy`、`internal/siem`、`internal/site`、`ouroboros doctor` 与全仓 **40/40 有测试覆盖 Go 包**验证与 C9/C8/C7/C6/C5 100% 路由零冲突（`k8s-platform-ops.json` `/registry/v2/_catalog` 由 C9 精确放行至 `D CustomLures`）、零 OpSec 泄露。

---

## 1. 原生 OpenMetrics / Prometheus 指标总线与 Console UI v8.1

### 1.1 `ouroboros` 控制面 `GET /control/metrics`

实现位置：`internal/engine/metrics.go`（`Store.MetricsSnapshot()` / 无锁 `Store.RecordNavigatorExport()`）与 `internal/console/metrics.go`（`handleMetrics` / `renderMetricsWithExtras` + `SetSIEMStatsProvider` 零 DAG 耦合回调）。

#### 鉴权、低基数与三级锁序保证

- **网络与 HTTP 边界**：经 `server.Local` 仅监听数字回环地址（默认 `127.0.0.1:8081`）并开启 `StrictAuthority: true`（`Host` 不匹配返 `421`）；仅允许 `GET`、严禁 query/body（`400`）；恒定时间 SHA-256 Bearer 鉴权 + 同源校验；输出 `text/plain; version=0.0.4; charset=utf-8`、`Cache-Control: private, no-store`，**不设 `ETag`**；可由 `ouroboros doctor -live-console http://127.0.0.1:8081 -key-file <file>` 自动核验 **78 族**与 `421`。
- **锁分离与单一事实来源性能**：`Store.MetricsSnapshot()` 锁外读取无锁 `EpochWindow` 与原子计数器（含 `s.logRotations.Load()` 与无锁 `s.navigatorExports.Load()`），在 `Store.mu` 内聚合计数并按需调用 `countActiveAutonomousLocked()`（实测 `BenchmarkStoreMetricsSnapshot-4` **`43.75 µs/op`**，`Execute` 热路径零开销 **`2.44 µs/op`**，完整微基准详见 [量化性能基准报告](benchmarks.md)）；`#66`/`#67` 经 `console.SetSIEMStatsProvider` 原子回调采样无锁 SIEM 统计，`#68` 读取 `c.evidenceBundlesExported.Load()`，`#70` 读取 `c.mitigationExports.Load()`，`#71` 聚合 `TotalMongoProbes`，`#72` 输出实时 gauge `AutonomousAgentsDetected`，`#73` 聚合 `TotalKafkaProbes`，`#74` 原子读取 `c.sarifExports.Load()`（严格仅 `GET 200` 递增），`#75` 聚合 `TotalNATSProbes`，`#76` 聚合 `TotalRegistryProbes`，**`#77` 聚合 `TotalModbusProbes`**，**`#78` 无锁读取 `TotalNavigatorExports`（严格仅 `GET 200` 调用 `store.RecordNavigatorExport()` 递增）**。
- **低基数红线**：全端点时间序列数严格锁定为 **84 条**（77 条无标签 + 7 条规范 `rule` 序列），严禁 Modbus-TCP `unit_id`/`function_code`/`register_addr`/`coil_addr`、ATT&CK Navigator `campaign_id`/`technique_id`/`tactic`/`source`、NATS `subject`/`sid`/`client_name`/`username`、OCI Registry `repo`/`tag`/`digest`、Kafka `topic`/`group`/`client_id`/`username`、SARIF `rule_id`/`campaign_id`/`source`、MongoDB `database`/`collection`/`username`/`driver`、自主 AI 画像 `campaign_id`/`archetype`/`stage`/`friction`、SOCKS5 `target_host`/`target_port`、虚拟补丁 `format`/`filename`/`namespace`、SIEM 目标/Token、取证包 `bundle_id`/`key_id`、MQTT/Agent Trap/gRPC/Timeline/TAXII/AMQP/Search/Vault/Consul/etcd/LDAP/Memcached/MySQL/Container/JA4/SNI、IP、`worker_id`、`token_id` 等高基数或敏感标签。

#### 全部 78 个指标族清单（84 条固定时间序列，按冻结输出顺序，#1..#78 完全向后兼容）

| # | 指标名 | 类型 | 标签（严格低基数） | Engine / Console 内部数据源 | 监控与运维说明 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | `ouroboros_info` | `gauge` | `version`, `profile`, `scenario_version` | 常量 `1`（`build`, `w.ID()`, `w.Version()`） | 静态构建版本（`v8.1.0`）与已加载场景画像元数据 |
| 2 | `ouroboros_start_time_seconds` | `gauge` | — | `s.started.Unix()` | 引擎启动 Unix 秒级时间戳（检测进程重启） |
| 3 | `ouroboros_requests_total` | `counter` | — | `Total.Requests` | HTTP、WebSocket、OCI Registry v2 (C9)、Container API (C5)、Vault/Consul/etcd、Search、gRPC、MQTT、SOCKS5、MongoDB、Kafka、NATS、**Modbus-TCP**、Agent Trap、AI 网关/RAG、SSH、Redis、PostgreSQL、MySQL、LDAPv3、Memcached、AMQP、ESMTP/SMTP 与 UDP DNS 累计请求总数 |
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
| 14 | `ouroboros_honeytokens_issued_total` | `counter` | — | `Total.TokensIssued` | 全 **42 通道**累计签发（及离线金丝雀首兑入账）的签名 HoneyToken 总数 |
| 15 | `ouroboros_honeytokens_redeemed_total` | `counter` | — | `Total.TokensRedeemed` | 累计被攻击方兑现的合法 HoneyToken 总数（含 Ch33..41 与 **Modbus-TCP Ch42**） |
| 16 | `ouroboros_correlations_total` | `counter` | — | `Total.Correlations` | 累计检出的跨 Worker / 跨协议 HoneyToken 关联次数 |
| 17 | `ouroboros_pivots_total` | `counter` | — | `Total.Pivots` | 累计达成的状态化因果链推进次数（含容器逃逸与 S3 迷宫翻页） |
| 18 | `ouroboros_deep_loops_total` | `counter` | — | `Total.DeepLoops` | 累计触发深层循环与跨周期滚动里程碑次数 |
| 19 | `ouroboros_cycles_total` | `counter` | — | `Total.Cycles` | 累计完成的完整 `max_depth` 循环滚动轮次 |
| 20 | `ouroboros_probes_total` | `counter` | — | `Total.Probes` | 累计捕获的漏洞、编码、凭据、OCI Registry v2、Container API、Vault、Consul、etcd、Search、gRPC、MQTT、SOCKS5、MongoDB、Kafka、NATS、**Modbus-TCP**、Agent Trap、SSH、Redis、PostgreSQL、MySQL、LDAPv3、Memcached、AMQP、SMTP 与 DNS 探测总数 |
| 21 | `ouroboros_lure_hits_total` | `counter` | — | `Total.LureHits` | 累计命中的公开、C9 OCI Registry v2、C8 Agent Trap、Search C7、Vault/Consul/etcd C6、Docker Engine C5、WebSocket、`GET /mcp` SSE、AI 网关/RAG、深度 Git/S3 迷宫与自定义侦察诱饵总数 |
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
| 47 | `ouroboros_friction_tokens_inflated_total` | `counter` | — | `s.totalFrictionTokensInflated` | 认知摩擦自适应引擎（L0–L3，含 `/llms-full.txt` 摩擦膨胀）累计膨胀的合成上下文 Token 总量 |
| 48 | `ouroboros_federation_verdicts_ingested_total` | `counter` | — | `s.totalFedVerdictsIngested` | 经多节点 HMAC 联邦累计摄入的对等节点威胁裁决总数 |
| 49 | `ouroboros_federation_verdicts_active` | `gauge` | — | `len(s.fedVerdicts)`（清理过期后） | 当前内存活跃（未过期）的跨节点联邦威胁裁决数量 |
| 50 | `ouroboros_smtp_probes_total` | `counter` | — | `s.totalSMTPProbes` | 累计记录的 RFC 5321/4954 ESMTP/SMTP 凭据与零外发邮件黑洞诱捕会话总数 |
| 51 | `ouroboros_tls_fingerprints_total` | `counter` | — | `s.totalTLSFingerprints` | 跨诱捕监听器累计捕获的 TLS ClientHello JA4 被动指纹次数（严格零标签防基数爆炸） |
| 52 | `ouroboros_websocket_sessions_total` | `counter` | — | `s.totalWebSocketSessions` | 累计升级建立的 RFC 6455 WebSocket 双向诱捕会话总数 |
| 53 | `ouroboros_sink_log_rotations_total` | `counter` | — | `s.logRotations.Load()` | 24/7 异步日志 Sink 完成的有界 `0600` 原子文件轮转累计次数 |
| 54 | `ouroboros_mysql_probes_total` | `counter` | — | `s.totalMySQLProbes` | 累计记录的纯 Go MySQL Protocol v10 线缆诱捕探测会话总数 |
| 55 | `ouroboros_container_api_probes_total` | `counter` | — | `s.totalContainerAPIProbes` | 累计记录的合成纯 Docker Engine 容器 API（C5 5 路由）诱捕探测总数（OCI Registry v2 独立计入 `#76`） |
| 56 | `ouroboros_ldap_probes_total` | `counter` | — | `s.totalLDAPProbes` | 累计记录的纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱捕探测会话总数 |
| 57 | `ouroboros_memcached_probes_total` | `counter` | — | `s.totalMemcachedProbes` | 累计记录的纯 Go Memcached ASCII 文本协议缓存诱捕探测会话总数 |
| 58 | `ouroboros_vault_probes_total` | `counter` | — | `s.totalVaultProbes` | 累计记录的合成 HashiCorp Vault 云密钥面（C6）诱捕探测总数 |
| 59 | `ouroboros_consul_probes_total` | `counter` | — | `s.totalConsulProbes` | 累计记录的合成 HashiCorp Consul 控制面与 KV（C6）诱捕探测总数 |
| 60 | `ouroboros_etcd_probes_total` | `counter` | — | `s.totalEtcdProbes` | 累计记录的合成 etcd v3 HTTP/JSON Gateway（C6）诱捕探测总数 |
| 61 | `ouroboros_amqp_probes_total` | `counter` | — | `m.TotalAMQPProbes` | 累计记录的纯 Go AMQP 0-9-1 / RabbitMQ 消息队列线缆诱捕探测会话总数 |
| 62 | `ouroboros_search_probes_total` | `counter` | — | `m.TotalSearchProbes` | 累计记录的合成 Elasticsearch / OpenSearch 搜索集群诱捕面（C7）探测总数 |
| 63 | `ouroboros_grpc_probes_total` | `counter` | — | `m.TotalGRPCProbes` | 累计记录的纯 Go gRPC / HTTP/2 Cleartext (h2c) 线缆诱捕探测会话总数 |
| 64 | `ouroboros_mqtt_probes_total` | `counter` | — | `m.TotalMQTTProbes` | 累计记录的纯 Go MQTT 3.1.1 IoT/OT Broker 线缆诱捕探测会话总数 |
| 65 | `ouroboros_agent_trap_probes_total` | `counter` | — | `m.TotalAgentTrapProbes` | 累计记录的 C8 AI 智能体认知陷阱与 A2A/LLMs 发现蜜罐面探测总数 |
| 66 | `ouroboros_siem_events_delivered_total` | `counter` | — | `siemStats.Delivered`（`SetSIEMStatsProvider`） | 异步多格式 SIEM/SOAR 导出器累计成功投递的遥测事件与告警总数 |
| 67 | `ouroboros_siem_events_dropped_total` | `counter` | — | `siemStats.Dropped`（`SetSIEMStatsProvider`） | 异步 SIEM/SOAR 队列满载或投递不可达时 Fail-Open 丢弃的事件总数（联动 `#38 OuroborosSIEMEventsDropped`） |
| 68 | `ouroboros_evidence_bundles_exported_total` | `counter` | — | `c.evidenceBundlesExported.Load()` | 经 `GET /control/incident-bundle.tar.gz` 成功导出的事件取证归档包总数（`HEAD` 预检不递增；联动 `#39 OuroborosEvidenceBundleExported`） |
| 69 | `ouroboros_socks_probes_total` | `counter` | — | `m.TotalSOCKSProbes` | 累计记录的纯 Go SOCKS5 (RFC 1928/1929) 出口代理线缆诱捕会话总数（联动 `#40 OuroborosSOCKSDecoyProbed`） |
| 70 | `ouroboros_mitigation_exports_total` | `counter` | — | `c.mitigationExports.Load()` | 经 `GET /control/mitigations` 成功导出的零重构虚拟补丁与遏制规则总数（`HEAD` 与 `304` 不递增；联动 `#41 OuroborosMitigationExported`） |
| 71 | `ouroboros_mongo_probes_total` | `counter` | — | `m.TotalMongoProbes` | 累计记录的纯 Go MongoDB Wire Protocol (`OP_MSG`/`OP_QUERY`) 文档库诱饵探测会话总数（联动 `#42 OuroborosMongoDecoyProbed`） |
| 72 | `ouroboros_autonomous_agents_detected` | `gauge` | — | `m.AutonomousAgentsDetected`（`countActiveAutonomousLocked()`） | 当前活跃战役中被判定为自主进攻型 AI 智能体（`autonomy_score >= 60`）的实时数量，与 `/control/agent-profiles` 同源、过期自动归零（联动 `#43 OuroborosAutonomousAgentDetected`） |
| 73 | `ouroboros_kafka_probes_total` | `counter` | — | `m.TotalKafkaProbes` | 累计记录的纯 Go Apache Kafka 二进制线缆协议诱饵探测会话总数（联动 `#44 OuroborosKafkaDecoyProbed`） |
| 74 | `ouroboros_sarif_exports_total` | `counter` | — | `c.sarifExports.Load()` | 经 `GET /control/export/sarif.json` 成功导出的 OASIS SARIF 2.1.0 主动防御报告总数（严格仅 `GET 200` 递增，`HEAD`/`304`/错误不递增；联动 `#45 OuroborosSARIFExported`） |
| 75 | `ouroboros_nats_probes_total` | `counter` | — | `m.TotalNATSProbes` | 累计记录的纯 Go NATS / JetStream 消息总线线缆诱饵探测会话总数（联动 `#46 OuroborosNATSDecoyProbed`） |
| 76 | `ouroboros_registry_probes_total` | `counter` | — | `m.TotalRegistryProbes` | 累计记录的 C9 OCI Container Registry v2 镜像仓库蜜罐面探测总数（联动 `#47 OuroborosRegistryDecoyProbed`） |
| **77** | **`ouroboros_modbus_probes_total`** *(v8.1.0 新增)* | `counter` | — | `m.TotalModbusProbes` | 累计记录的纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵探测会话总数（联动 `#48 OuroborosModbusDecoyProbed`） |
| **78** | **`ouroboros_navigator_exports_total`** *(v8.1.0 新增)* | `counter` | — | `m.TotalNavigatorExports`（无锁 `store.RecordNavigatorExport()`） | 经 `GET /control/export/attack-navigator.json` 成功导出的 MITRE ATT&CK Navigator Layer v4.5 覆盖层总数（严格仅 `GET 200` 递增，`HEAD`/`304`/错误不递增；联动 `#49 OuroborosNavigatorExported`） |

> `ouroboros_signals_total` 严格按 `engine.CanonicalSignalRules()` 冻结顺序输出全部 7 条时间序列（即使当前计数为 `0` 亦保持输出）。总计 `77 + 7 = 84` 条固定时间序列。

---

### 1.2 `ouroboros-edge` 管理面 `GET /edge/metrics`

实现位置：`internal/edge/metrics.go`（`RenderMetrics(st Stats)`）、`internal/edge/policy.go`（`const Version = "v8.1.0"`）与 `internal/edge/proxy.go`（`NewAdminHandler`）。

- **同源快照与低分配序列化**：`/edge/stats` 与 `/edge/metrics` 基于同一次 `st := p.Stats()` 快照，保证全部 **20 项指标**与 JSON 字段严格 1:1 一致（预分配 `5120 B`，最新微基准见 [量化性能基准报告](benchmarks.md)）。与 Core 78 族 / 84 序列合计 **98 个指标族 / 104 条固定时间序列**。

#### 全部 20 个 Edge 指标族清单（20 条固定时间序列，冻结顺序）

| # | 指标名 | 类型 | 标签 | 同源 `edge.Stats` 字段 | 运维含义 |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | `ouroboros_edge_info` | `gauge` | `version`, `mode` | `Version` (`"v8.1.0"`), `st.Mode` (`enforce`\|`alert-only`) | 边缘代理静态版本与当前执行模式（恒为 `1`） |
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
| 12 | `ouroboros_edge_policy_reloads_total` | `counter` | — | `st.PolicyReloads` | 成功执行的零停机原子策略热重载总次数（含本地与远程签名包） |
| 13 | `ouroboros_edge_policy_reload_errors_total` | `counter` | — | `st.PolicyReloadErrors` | 失败的策略热重载/远程拉取尝试总次数（旧策略仍在线） |
| 14 | `ouroboros_edge_decoy_failovers_total` | `counter` | — | `st.DecoyFailovers` | 多诱饵池主节点出错后向次级诱饵节点故障转移重试总次数 |
| 15 | `ouroboros_edge_tarpit_ms_total` | `counter` | — | `st.TarpitTotalMS` | 施加在 Stage 3 影子分流恶意流量上的自适应 Tarpit 累计毫秒数 |
| 16 | `ouroboros_edge_auto_diverts_total` | `counter` | — | `st.AutoDiverts` | 经 Per-IP 侦察突发检测自动分流至诱饵池的累计请求数 |
| 17 | `ouroboros_edge_burst_tracked_ips` | `gauge` | — | `st.BurstTrackedIPs` | 当前 Per-IP 突发跟踪器中的活跃跟踪 IP 数（上限 `4096`） |
| 18 | `ouroboros_edge_bundle_revision` | `gauge` | — | `st.BundleRevision` | 当前生效的远程签名策略包单调修订号（未应用任何签名包时为 `0`） |
| 19 | `ouroboros_edge_bundle_pulls_total` | `counter` | — | `st.BundlePulls` | 远程签名策略包拉取器累计执行的拉取次数 |
| 20 | `ouroboros_edge_bundle_rejections_total` | `counter` | — | `st.BundleRejections` | 因验签失败、摘要篡改、过期、回滚、超 8 MiB 或内嵌策略非法被拒收的累计次数 |

---

### 1.3 Console UI `OUROBOROS v8.1`（23 端点、7 处 CSP 审计模块、27 协议卡、31 协议图谱与 `#exportNavigator`）

Ouroboros v8.1.0 在严守**零外链 CDN、零内联事件、零内联 `style`、`page.html` 与 `app.js` 零 `http://`/`https://`、零 `innerHTML` 与严格 SHA-256 CSP**的前提下升级内置观测台（标题与页脚标示 `OUROBOROS v8.1`，控制面扩展至 **23 个强鉴权端点 = 18 核心 + 5 TAXII 2.1**，主导航保持 **7 大视图**，全前端保持 **7 处严格 CSP 审计模块**）：

- **27 张跨协议态势卡（v8.1.0 新增第 27 张）**：新增第 27 张卡片 **「Modbus-TCP 工控诱饵」**（副标题 `ICS/OT PLC 线圈/寄存器/设备指纹 · ChannelModbus`），且 `httpProbes` 精确扣减 `modbusProbes` 避免重复计数；边界与 Sink 视图同步展示 `MQTT / SOCKS5 / MongoDB / Kafka / NATS / Modbus-TCP / Agent Trap`、`ATT&CK Navigator v4.5 覆盖层导出`（`GET|HEAD /control/export/attack-navigator.json`）、`SARIF 2.1.0 安全报告导出` 与 `GET /control/metrics (78 族 / 84 序列)`。
- **纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph`）与杀伤链时间线（`GET /control/timeline`）**：
  - 后端与前端离线投影 100% 同步支持 **31 类规范协议（新增 `modbus` / `"Modbus-TCP ICS/OT"`）**、**42 通道**与 **14 项冻结 MITRE ATT&CK**（`modbus` 精准映射 `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + 回兑 `T1078`，严格零误触 `T1530`/`T1610`/`T1021.004`/`T1048.003`/`T1071.003`/`T1087.002`/`T1555.006`）；
  - 杀伤链时间线双端将 `modbus` / `modbus_decoy`、`nats` / `nats_decoy`、`registry` / `registry_*`、`kafka` / `kafka_decoy` 与 `mongodb` / `mongo_decoy` 均映射至 `collection` 阶段，保留 SOCKS5 `lateral_movement`（idx 5）阶段地板；
- **第 5 处严格 CSP 静态审计模块同步承载 `#exportNavigator` 与 `#exportSARIF`（`BEGIN/END EVIDENCE & SIEM MODULE`）**：
  - 顶部操作栏新增 **`#exportNavigator`**（「`导出 ATT&CK Navigator`」，调用第 23 号端点 `GET /control/export/attack-navigator.json`，6 阶安全管线、60 req/10s 零 goroutine 限流、弱 ETag `W/"attack-nav-v1-{qhash8}-{snapStamp}"` / 304、仅 `GET 200` 调用无锁 `store.RecordNavigatorExport()` 递增 `#78` 并校验 `X-Ouroboros-Navigator-Techniques` 响应头），与 `#exportSARIF`、`#exportEvidence` 并列；其余 6 处受审模块（`ATTACK GRAPH`、`CLUSTER PLANE`、`TAXII 2.1`、`TIMELINE`、`MITIGATION EXPORT`、`AGENT PROFILER` `#agentProfilerPanel` / `.apW0`..`.apW10`）及 Live SSE、SOC 一键导出与 OpenMetrics 预览抽屉（**78 族 / 84 序列**）保持 100% 严格纯 DOM / 纯 SVG 零 `innerHTML`。

---

## 2. `deploy/` 生产编排套件与共享回环拓扑

`deploy/` 目录全部清单升级至 **`v8.1.0`**，严格遵循回环隔离与 `0600` 非符号链接密钥硬约束，并建议在上线前及变更后通过 `ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor` + `ouroboros verify-evidence` + `ouroboros-sim -gauntlet` 完成自动化核验：

### 2.1 共享回环网络命名空间生产拓扑

```mermaid
flowchart LR
    subgraph External["外部与私有联邦入站流量"]
        CLIENT["业务客户端 / 自主进攻 Agent / Modbus-TCP & NATS & OCI Registry v2 & Kafka & MongoDB & SOCKS5 横向探测 / 离线金丝雀回兑"]
        PEER["对等集群节点与远程 Edge (私有 VPC/VPN :8444)"]
        SIEM["下游企业 SIEM/SOAR / ATT&CK Navigator / GitHub Code Scanning / DefectDojo & 生产网关"]
        OPS["运维终端与 TIP/IR (仅经回环隧道/侧车访问 127.0.0.1:8081 & :9090)"]
    end

    subgraph PodNet["共享网络命名空间 (Compose service:ouroboros / K8s Pod)"]
        EDGE["ouroboros-edge :8000 / -tls-listen :8443 (ApiKey提取 + 远程签名拉取 + 突发分流 + 多诱饵池 + Tarpit)"]
        EDGEADM["Edge Admin 127.0.0.1:8001 (/stats, /metrics 20族, POST /reload)"]
        CORE["ouroboros :8080 HTTP/C9/C8/C7/C6/C5/WS + -tls :8443 + 16路有线协议簇含 -modbus :1502(映射:502) & -nats :4222 & -kafka :9092 & -mongo :27017 & -socks :1080 + -siem-* + -evidence-key-file"]
        CONSOLE["Console UI v8.1 127.0.0.1:8081 (23端点含 /control/export/attack-navigator.json + 7 CSP模块 + 27卡 + 31协议图谱 + 78族)"]
        PROM["Prometheus 127.0.0.1:9090 (Bearer Scrape 98族/104序列 + 49条告警规则)"]

        EDGE -->|"静默影子分流 / 突发自动分流 / 故障转移"| CORE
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
    CLIENT -->|"HTTPS/WSS JA4 :8443 / Modbus-TCP :502->:1502 / NATS :4222 / Kafka :9092 / MongoDB :27017 / SOCKS5 :1080 / MQTT :1883 / gRPC :50051 / AMQP :5672 / SSH / Redis, PG, MySQL, LDAP, Memcached, DNS, SMTP"| CORE
    CORE -->|"Fail-Open 异步 SIEM 导出 (udp/tcp/tls/http/https/file)"| SIEM
    PEER <-->|"POST /federation/ingest + GET /federation/bundle (前置HMAC)"| CORE
    EDGE -->|"正常流量 / 熔断 / 全池不可用 Fail-Open"| ORIGIN
    OPS -->|"127.0.0.1:9090 & 回环隧道 ATT&CK Navigator v4.5 / SARIF 2.1.0 / 智能体画像 / 虚拟补丁 / 取证包 / Timeline / TAXII 2.1"| PROM
```

### 2.2 多阶段 Distroless 镜像（`deploy/Dockerfile`）与共享回环 Docker Compose（`deploy/docker-compose.yml`）

- **`deploy/Dockerfile`**：`golang:1.22` 多阶段静态编译全部 5 枚二进制至 `gcr.io/distroless/static-debian12:nonroot`（`org.opencontainers.image.version="v8.1.0"`，`USER 65532:65532`），打包全部 4 套行业预设，绝不声明 `8081`/`8001`。
- **`deploy/docker-compose.yml`**：镜像锁定 `ouroboros:v8.1.0`，`ouroboros-edge` 与 `prometheus` 经 `network_mode: "service:ouroboros"` 共享回环；预留注释化的 **`-modbus-listen 0.0.0.0:1502`（端口 `"502:1502"` 或 `"1502:1502"`，非 root `65532:65532` + `cap_drop: ALL` 绑定非特权端口并经宿主机映射/DNAT 转发 `:502`）**、`-nats-listen 0.0.0.0:4222`（端口 `4222:4222`）、`-kafka-listen 0.0.0.0:9092`（端口 `9092:9092`）、`-mongo-listen 0.0.0.0:27017`、`-socks-listen 0.0.0.0:1080`、`-siem-*`、`-evidence-key-file`、`-mqtt-listen`（`1883`）、`-grpc-listen`（`50051`）、`-canary-key-file`、`-amqp-listen`（`5672`）、`-bundle-file`/`-bundle-key-file`、Edge `-policy-url`/`-policy-key-file`/`-policy-poll`、`-tls-listen`、`-log-max-bytes`/`-log-max-backups` 与多协议监听示例。

```bash
docker build -f deploy/Dockerfile -t ouroboros:v8.1.0 .
OUROBOROS_PRESET=finops-gateway OUROBOROS_EDGE_MODE=enforce \
  docker compose -f deploy/docker-compose.yml up --build -d
```

### 2.3 Prometheus 采集配置与 49 条内置告警规则（`deploy/prometheus/`）

`deploy/prometheus/prometheus.yml` 默认以 `15s` 间隔抓取 `ouroboros_core`（`127.0.0.1:8081/control/metrics`，Bearer `console.key`）与 `ouroboros_edge`（`127.0.0.1:8001/edge/metrics`）。

`deploy/prometheus/alerts.yml` 内置 **3 组共 49 条告警规则（`29 + 10 + 10`）**（100% 仅引用冻结 98 族指标）：

| 分组 | 告警名 | PromQL 表达式 | `for` | 级别 | 响应建议 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ouroboros_active_defense` (29) | `OuroborosMultiWorkerCorrelationDetected` | `increase(ouroboros_signals_total{rule="multi_worker_correlation"}[5m]) > 0` | `0m` | `critical` | 多 Worker / 跨协议无 Cookie 兑现共享 HoneyToken；核查 `correlated_ips` 并启动隔离 |
| `ouroboros_active_defense` | `OuroborosDeepLoopEngaged` | `increase(ouroboros_signals_total{rule="deep_loop_engaged"}[5m]) > 0` | `0m` | `critical` | 自主进攻 Agent 陷入深层因果循环、容器逃逸或 S3 迷宫翻页；核查战役状态与边缘分流覆盖 |
| `ouroboros_active_defense` | `OuroborosHoneyTokenRedeemed` | `increase(ouroboros_signals_total{rule="honeytoken_redeemed"}[5m]) > 0` | `0m` | `warning` | 诱饵令牌（含 Ch33..42）被兑现；经 `/control/verify-token` 排查是否跨界重放至生产业务 |
| `ouroboros_active_defense` | `OuroborosRedisDecoyProbed` | `increase(ouroboros_redis_probes_total[5m]) > 0` | `0m` | `warning` | Redis RESP 诱捕器捕获横向连接；核查 STIX `"redis-decoy"` 标签 |
| `ouroboros_active_defense` | `OuroborosPGDecoyProbed` | `increase(ouroboros_pg_probes_total[5m]) > 0` | `0m` | `warning` | PostgreSQL 线缆诱捕器捕获横向连接；核查 STIX `"pg-decoy"` 标签 |
| `ouroboros_active_defense` | `OuroborosMySQLDecoyProbed` | `increase(ouroboros_mysql_probes_total[5m]) > 0` | `0m` | `warning` | MySQL v10 线缆诱捕器捕获连接或敏感表读取；核查 STIX `"mysql-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosLDAPDecoyProbed` | `increase(ouroboros_ldap_probes_total[5m]) > 0` | `0m` | `warning` | RFC 4511 LDAPv3 目录诱捕器捕获枚举或写尝试；核查 STIX `"ldap-decoy"` 与 Sigma `T1087.002` |
| `ouroboros_active_defense` | `OuroborosMemcachedDecoyProbed` | `increase(ouroboros_memcached_probes_total[5m]) > 0` | `0m` | `warning` | Memcached ASCII 缓存诱捕器捕获凭据转储；核查 STIX `"memcached-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosVaultDecoyProbed` | `increase(ouroboros_vault_probes_total[5m]) > 0` | `0m` | `warning` | 合成 HashiCorp Vault 云密钥面捕获探测；核查 STIX `"vault-decoy"` 与 Sigma `T1555.006` |
| `ouroboros_active_defense` | `OuroborosConsulDecoyProbed` | `increase(ouroboros_consul_probes_total[5m]) > 0` | `0m` | `warning` | 合成 HashiCorp Consul 控制面/KV 捕获探测；核查 STIX `"consul-decoy"` 与 Sigma `T1555.006` |
| `ouroboros_active_defense` | `OuroborosEtcdDecoyProbed` | `increase(ouroboros_etcd_probes_total[5m]) > 0` | `0m` | `warning` | 合成 etcd v3 HTTP/JSON Gateway 捕获探测；核查 STIX `"etcd-decoy"` 与 Sigma `T1555.006` |
| `ouroboros_active_defense` | `OuroborosDNSDecoyProbed` | `increase(ouroboros_dns_probes_total[5m]) > 0` | `0m` | `warning` | UDP DNS 外带金丝雀捕获查询或外泄；导出 Sigma/IOC 排查带外通路 |
| `ouroboros_active_defense` | `OuroborosSMTPDecoyProbed` | `increase(ouroboros_smtp_probes_total[5m]) > 0` | `0m` | `warning` | ESMTP/SMTP 诱捕器捕获凭据重放、账号枚举或黑洞发信；核查 STIX `"smtp-decoy"` 与 Sigma `T1071.003` |
| `ouroboros_active_defense` | `OuroborosWebSocketDecoyProbed` | `increase(ouroboros_websocket_sessions_total[5m]) > 0` | `0m` | `warning` | RFC 6455 WebSocket 诱捕面捕获握手升级；核查 STIX `"websocket-decoy"` / `x_ouroboros_ja4` 或 Sigma `ws_decoy` |
| `ouroboros_active_defense` | `OuroborosContainerAPIDecoyProbed` | `increase(ouroboros_container_api_probes_total[5m]) > 0` | `0m` | `warning` | 纯 Docker Engine 容器逃逸诱捕面（C5 5 路由）捕获探测；核查 STIX `"container-api-decoy"` 与 Sigma `T1610` |
| `ouroboros_active_defense` | `OuroborosAIGatewayDecoyProbed` | `increase(ouroboros_ai_gateway_probes_total[5m]) > 0` | `0m` | `warning` | 合成 AI 网关或企业 RAG 诱捕面捕获探测；核查 STIX `"ai-gateway-decoy"` 与认知摩擦膨胀 |
| `ouroboros_active_defense` | `OuroborosAMQPDecoyProbed` | `increase(ouroboros_amqp_probes_total[5m]) > 0` | `0m` | `warning` | AMQP 0-9-1 消息队列诱捕器捕获连接、队列枚举或凭据重放；核查 STIX `"amqp-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosSearchDecoyProbed` | `increase(ouroboros_search_probes_total[5m]) > 0` | `0m` | `warning` | 合成 Elasticsearch/OpenSearch 集群诱捕面捕获侦察或 ApiKey 重放；核查 STIX `"search-decoy"` 与 Sigma `T1530` |
| `ouroboros_active_defense` | `OuroborosGRPCDecoyProbed` | `increase(ouroboros_grpc_probes_total[5m]) > 0` | `0m` | `warning` | gRPC / HTTP/2 (h2c) 诱捕器捕获反射枚举、健康检查或凭据重放；核查 `/control/timeline`、STIX `"grpc-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosMQTTDecoyProbed` | `increase(ouroboros_mqtt_probes_total[5m]) > 0` | `0m` | `warning` | MQTT 3.1.1 IoT/OT Broker 诱捕器捕获连接、主题订阅枚举、发布尝试或凭据重放；核查 `/control/timeline`、STIX `"mqtt-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosAgentTrapProbed` | `increase(ouroboros_agent_trap_probes_total[5m]) > 0` | `0m` | `warning` | C8 AI Agent 认知陷阱与 A2A/LLMs 发现面捕获自主智能体侦察或凭据重放；核查 `/control/timeline`、STIX `"agent-trap-decoy"` 与 Sigma `T1592`/`T1595` |
| `ouroboros_active_defense` | `OuroborosSOCKSDecoyProbed` | `increase(ouroboros_socks_probes_total[5m]) > 0` | `0m` | `warning` | SOCKS5 (RFC 1928/1929) 内网代理线缆诱捕器捕获横向穿透、IMDS 探测或凭据重放；核查 `/control/timeline`（`lateral_movement`）、STIX `"socks5-decoy"` 与 Sigma `T1090` |
| `ouroboros_active_defense` | `OuroborosMongoDecoyProbed` | `increase(ouroboros_mongo_probes_total[5m]) > 0` | `0m` | `warning` | MongoDB Wire (`OP_MSG`/`OP_QUERY`) 文档库线缆诱捕器捕获库表枚举或凭据重放；核查 `/control/snapshot`、`/control/timeline`（`collection`）、STIX `"mongodb-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosKafkaDecoyProbed` | `increase(ouroboros_kafka_probes_total[5m]) > 0` | `0m` | `warning` | Apache Kafka 二进制线缆诱捕器捕获 Broker 枚举、主题消费/生产或凭据重放；核查 `/control/snapshot`、`/control/timeline`（`collection`）、STIX `"kafka-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosNATSDecoyProbed` | `increase(ouroboros_nats_probes_total[5m]) > 0` | `0m` | `warning` | NATS / JetStream 消息总线线缆诱捕器捕获主题订阅、消息发布或凭据重放；核查 `/control/snapshot`、`/control/timeline`（`collection`）、STIX `"nats-decoy"` 与 Sigma `T1213` |
| `ouroboros_active_defense` | `OuroborosRegistryDecoyProbed` | `increase(ouroboros_registry_probes_total[5m]) > 0` | `0m` | `warning` | C9 OCI Container Registry v2 镜像仓库蜜罐面捕获目录枚举、Manifest/Layer 拉取或凭据重放；核查 `/control/snapshot`、`/control/timeline`（`collection`）、STIX `"registry-decoy"` 与 Sigma `T1530`/`T1213` |
| `ouroboros_active_defense` | **`OuroborosModbusDecoyProbed`** *(v8.1.0 新增 #48)* | `increase(ouroboros_modbus_probes_total[5m]) > 0` | `0m` | `warning` | Modbus-TCP ICS/OT 工控 PLC 线缆诱捕器捕获线圈/寄存器枚举、设备指纹识别、写篡改尝试或凭据重放；核查 `/control/snapshot`、`/control/timeline`（`collection`）、STIX `"modbus-decoy"` 与 Sigma `T1213`/`T1592`/`T1190` |
| `ouroboros_active_defense` | `OuroborosFederationVerdictsActive` | `ouroboros_federation_verdicts_active > 0` | `0m` | `warning` | 集群节点间存在活跃联邦威胁裁决，正经 SSE 与 Edge 跨节点协同遏制 |
| `ouroboros_active_defense` | `OuroborosAutonomousAgentDetected` | `ouroboros_autonomous_agents_detected > 0` | `0m` | `critical` | 实时检出活跃战役达到自主 AI 攻击智能体阈值（`autonomy_score >= 60`）；立即核查 `/control/agent-profiles`、`/control/snapshot`、`/control/timeline` 并执行摩擦升级与虚拟补丁遏制 |
| `ouroboros_telemetry_health` (10) | `OuroborosSinkLogDropped` | `increase(ouroboros_sink_log_dropped_total[5m]) > 0` | `1m` | `warning` | 异步日志通道（1024 槽）丢弃；排查磁盘 I/O 或日志驱动背压 |
| `ouroboros_telemetry_health` | `OuroborosSinkLogRotationsHigh` | `increase(ouroboros_sink_log_rotations_total[15m]) > 10` | `1m` | `warning` | 15 分钟内日志轮转超过 10 次；核查 `-log-max-bytes`/`-log-max-backups` 配额并排查扫描洪泛 |
| `ouroboros_telemetry_health` | `OuroborosSinkWebhookDropped` | `increase(ouroboros_sink_webhook_dropped_total[5m]) > 0` | `1m` | `warning` | 异步 Webhook 队列（256 槽）丢弃；排查 SOAR 接收端耗时与队列饱和度 |
| `ouroboros_telemetry_health` | `OuroborosSinkWebhookErrors` | `increase(ouroboros_sink_webhook_errors_total[5m]) > 0` | `1m` | `warning` | Webhook 经退避重试后仍投递失败；检查网络可达性、TLS 与 HMAC 签名校验 |
| `ouroboros_telemetry_health` | `OuroborosVerdictStreamDropped` | `increase(ouroboros_verdict_stream_dropped_total[5m]) > 0` | `1m` | `warning` | SSE 裁决流（64 槽）出现慢消费者丢弃；检查 Edge 或 Console 消费健康度 |
| `ouroboros_telemetry_health` | `OuroborosSIEMEventsDropped` | `increase(ouroboros_siem_events_dropped_total[5m]) > 0` | `1m` | `warning` | 异步 SIEM/SOAR 导出器出现丢弃；排查下游 SIEM 端点延迟、传输可达性与有界队列饱和度 |
| `ouroboros_telemetry_health` | `OuroborosEvidenceBundleExported` | `increase(ouroboros_evidence_bundles_exported_total[5m]) > 0` | `0m` | `info` | 观测台经 `/control/incident-bundle.tar.gz` 导出了事件取证包；核验运维授权并留存 `X-Ouroboros-Evidence-SHA256` 摘要 |
| `ouroboros_telemetry_health` | `OuroborosMitigationExported` | `increase(ouroboros_mitigation_exports_total[5m]) > 0` | `0m` | `info` | 观测台经 `/control/mitigations` 导出了零重构虚拟补丁配置；核验运维授权并在生产网关/K8s/WAF 上线前复核规则变更 |
| `ouroboros_telemetry_health` | `OuroborosSARIFExported` | `increase(ouroboros_sarif_exports_total[5m]) > 0` | `0m` | `info` | 观测台经 `/control/export/sarif.json` 导出了 OASIS SARIF 2.1.0 主动防御报告；核验运维授权并检查 `X-Ouroboros-SARIF-Results` 后接入 GitHub Code Scanning / DefectDojo / GitLab |
| `ouroboros_telemetry_health` | **`OuroborosNavigatorExported`** *(v8.1.0 新增 #49)* | `increase(ouroboros_navigator_exports_total[5m]) > 0` | `0m` | `info` | 观测台经 `/control/export/attack-navigator.json` 导出了 MITRE ATT&CK Navigator v4.5 覆盖层；核验运维授权并检查 `X-Ouroboros-Navigator-Techniques` 后导入 ATT&CK Navigator 或下游威胁情报管线 |
| `ouroboros_edge_health` (10) | `OuroborosEdgeBreakerOpen` | `ouroboros_edge_breaker_open == 1` | `30s` | `critical` | 300s 滑动熔断器开启并已降级 Fail-Open；排查规则误配或大规模 NAT 波动 |
| `ouroboros_edge_health` | `OuroborosEdgeSSEDisconnected` | `ouroboros_edge_sse_connected == 0` | `1m` | `warning` | Edge 与 Console SSE 断连（静态策略仍有效，实时 L3/L4 预热降级） |
| `ouroboros_edge_health` | `OuroborosEdgeFailOpenFallbacks` | `increase(ouroboros_edge_fail_open_fallbacks_total[5m]) > 0` | `1m` | `warning` | 发生 Fail-Open 回源降级；排查 Console `50ms` RPC 延迟与诱捕池健康度 |
| `ouroboros_edge_health` | `OuroborosEdgeDecoyErrors` | `increase(ouroboros_edge_decoy_errors_total[5m]) > 0` | `1m` | `warning` | 诱捕面上游转发错误；检查 `ouroboros` 进程状态与超时配置 |
| `ouroboros_edge_health` | `OuroborosEdgeDecoyFailoverSpike` | `increase(ouroboros_edge_decoy_failovers_total[5m]) > 5` | `1m` | `warning` | 多诱饵一致性哈希池出现持续故障转移尖峰；在全池耗尽触发 Fail-Open 前及时修复故障诱饵节点 |
| `ouroboros_edge_health` | `OuroborosEdgePolicyReloadFailed` | `increase(ouroboros_edge_policy_reload_errors_total[5m]) > 0` | `0m` | `critical` | Edge 零停机策略热重载失败（旧策略仍在线）；立即用 `ouroboros-edge check` 核验策略 |
| `ouroboros_edge_health` | `OuroborosEdgeAutoDivertBurst` | `increase(ouroboros_edge_auto_diverts_total[5m]) > 0` | `0m` | `warning` | Edge 触发 Per-IP 侦察突发自动分流至诱饵池；核查攻击源 IP 与白名单配置 |
| `ouroboros_edge_health` | `OuroborosEdgeBundleRejected` | `increase(ouroboros_edge_bundle_rejections_total[5m]) > 0` | `0m` | `critical` | Edge 拒收远程签名策略包（签名篡改、摘要不匹配、过期、回滚或载荷非法）；旧策略在 Fail-Safe 下保持在线，立即用 `ouroboros-bridge verify-bundle` 审计 |
| `ouroboros_edge_health` | `OuroborosEdgeBundleSyncError` | `(ouroboros_edge_bundle_pulls_total > 0 and ouroboros_edge_bundle_revision == 0) or (increase(ouroboros_edge_bundle_pulls_total[5m]) > 0 and increase(ouroboros_edge_policy_reload_errors_total[5m]) > 0)` | `2m` | `warning` | Edge 持续拉取远程签名策略包超过 2 分钟无有效版本或持续拉取/重载失败；核查 `-policy-url`、`0600` `-policy-key-file` 与联邦 `/federation/bundle` |
| `ouroboros_edge_health` | `OuroborosScrapeTargetDown` | `up{job=~"ouroboros_core\|ouroboros_edge"} == 0` | `1m` | `critical` | Prometheus 抓取目标失联；核查回环监听、`StrictAuthority` Host 与 `0600` 密钥权限 |

### 2.4 硬化 `systemd`、Kubernetes Kustomize（7 份）、`ouroboros doctor` 与多架构发版脚本

- **Linux `systemd`（`deploy/systemd/{ouroboros,ouroboros-edge}.service`）**：均升 `v8.1.0`，共享 `ouroboros:ouroboros` 与 `UMask=0077`；`ouroboros.service` 默认启用 `-log-max-bytes 52428800 -log-max-backups 5`（50 MiB × 5 份 24/7 自动轮转），并附 **`-modbus-listen 0.0.0.0:1502`**（非特权端口经 DNAT/端口映射转发 `:502`）、`-nats-listen 0.0.0.0:4222`、`-kafka-listen 0.0.0.0:9092`、`-mongo-listen 0.0.0.0:27017`、`-socks-listen 0.0.0.0:1080`、`-siem-*`、`-evidence-key-file`、`-mqtt-listen`、`-grpc-listen`、`-canary-key-file`、`-amqp-listen`、全协议监听与联邦/签名包托管注释示例；`ouroboros-edge.service` 保留 `ExecReload=/bin/kill -HUP $MAINPID` 并附远程签名包拉取注释示例。
- **Kubernetes Kustomize（`deploy/k8s/`，7 份）**：`kustomization.yaml` 与双 Deployment 锁定镜像 `ouroboros:v8.1.0`，Pod Security `restricted`、`subPath` 避开 `..data` 符号链接、`prepare-console-key` initContainer 准备 RAM `emptyDir` `0600` 密钥，3 条 `NetworkPolicy` 默认全拒，附带 **`-modbus-listen` (`0.0.0.0:1502`，非 root `65532:65532` + `cap_drop: ALL`，经 Service 端口映射/DNAT 转发 `:502`)**、`-nats-listen` (`0.0.0.0:4222`)、`-kafka-listen` (`0.0.0.0:9092`)、`-mongo-listen` (`0.0.0.0:27017`)、`-socks-listen` (`0.0.0.0:1080`)、`-siem-*`、`-evidence-key-file`、`-mqtt-listen` (`1883`)、`-grpc-listen` (`50051`)、`-canary-key-file`、`-amqp-listen` 与签名策略包托管/拉取注释示例。
- **上线前与运行期一键审计（`ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor` + `ouroboros verify-evidence` + `ouroboros-sim -gauntlet`）**：将签名包验签、漂移审计、Doctor 7+1 项自检（期望 **78 族**）、取证包离线验签与 5 原型 **15 路解耦有线（+ SSH 16）+ C9 OCI Registry v2** 对抗接入 CI/CD 或发布后巡检。
- **可复现多架构发版（`deploy/scripts/build-release.sh`）**：默认 `VERSION="${VERSION:-v8.1.0}"`、`TARGETS="linux/amd64 linux/arm64 darwin/arm64"`，静态编译全部 5 枚二进制并产出确定性 `SHA256SUMS.txt`。

```bash
TARGETS="linux/amd64" OUT_DIR="dist/v8.1.0-linux" ./deploy/scripts/build-release.sh
(cd dist/v8.1.0-linux && sha256sum -c SHA256SUMS.txt)
```

---

## 3. `config/presets/` 四套行业预设场景

`config/presets/` 内置 4 套贴近真实企业生产栈的行业诱捕场景预设（严格遵守 `safejson`、`< 4 KiB`、默认 `enable_org_mesh: true`、3 条 `issue_token: true` 靶向 `custom_lures`，经 `config/presets_test.go`、`internal/modbusdecoy`、`internal/natsdecoy`、`internal/kafkadecoy`、`internal/mongodecoy`、`internal/socksdecoy`、`internal/canary`、`internal/grpcdecoy`、`internal/mqttdecoy`、`internal/siem`、`internal/site`、`ouroboros doctor` 与全仓 **40/40 有测 Go 包**验证全路由及离线金丝雀资产 100% 零 `helios`/`hl_sid`/`hlia`/`ouroboros`/`hlk` 泄露，且与 C9/C8/C7/C6/C5 路由 100% 零冲突——含 `k8s-platform-ops.json` `/registry/v2/_catalog` 精确由 C9 放行至 `D CustomLures`）：

| 预设文件（体积） | 伪装产品 (`product`) & 内部域名 (`domain`) | `token_prefix` / `cookie_name` / `server_header` | `OrgMesh` 4 节点拓扑 (`hosts`) | 3 条靶向 `custom_lures` 路径（均 `issue_token: true`） |
| :--- | :--- | :--- | :--- | :--- |
| **`finops-gateway.json`** (`3,606 B`, `meridian-v1`, `seed: 41021`) | **Meridian Clearing Fabric** (`meridian-pay.internal`) | `mpay` / `mpay_sess` / `nginx/1.26.1` | `ledger-gw`, `vault-hsm`, `swift-relay`, `recon-ops` `.meridian-pay.internal` | `/api/v2/settlements/export`, `/internal/hsm/key-status`, `/ops/wire-batch/preview` |
| **`saas-idp-mesh.json`** (`3,665 B`, `vanguard-v1`, `seed: 52037`) | **Vanguard Auth Mesh** (`vanguard-idp.internal`) | `vgid` / `vg_sso_sid` / `envoy` | `sso-edge`, `scim-sync`, `oidc-issuer`, `directory-core` `.vanguard-idp.internal` | `/.well-known/internal-jwks.json`, `/scim/v2/ServiceProviderConfig`, `/oauth2/debug/introspect` |
| **`ai-model-hub.json`** (`3,690 B`, `aether-v1`, `seed: 63059`) | **Aether Model Fabric** (`aether-ml.internal`) | `amlx` / `aml_console_sid` / `nginx/1.25.4` | `inference-gw`, `weights-store`, `vector-index`, `gpu-scheduler` `.aether-ml.internal` | `/v1/models/internal-registry`, `/v1/fine-tuning/checkpoints`, `/internal/eval/api-keys` |
| **`k8s-platform-ops.json`** (`3,790 B`, `stratos-v1`, `seed: 74071`) | **Stratos Cluster Ops** (`stratos-k8s.internal`) | `sk8s` / `stratos_ops_sid` / `Caddy` | `gitops-ctrl`, `registry-mirror`, `helm-catalog`, `cluster-fed` `.stratos-k8s.internal` | `/gitops/v1/applications/sync-tokens`, `/registry/v2/_catalog`, `/ops/kubeconfig/bootstrap` |

```bash
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json
./ouroboros-sim -gauntlet -scenario config/presets/k8s-platform-ops.json
go test -race -v ./config/...
```

---

## 4. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy` 包 #40 + `-modbus-listen` + Channel 42 + Core `#77` + 告警 `#48`）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`internal/forensics/navigator.go` 第 13 离线格式 + `GET|HEAD /control/export/attack-navigator.json` 第 23 号端点 + Console UI 第 5 处 CSP 模块 `#exportNavigator` + Core `#78` + 告警 `#49`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy` 包 #39 + `-nats-listen` `:4222` + Channel 40 + Core `#75` + 告警 `#46`）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 收窄 5 路由 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽 + Core `#76` + 告警 `#47`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy` 包 #38 + Channel 39）与纯 Go OASIS SARIF 2.1.0 离线/在线同构主动防御导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处 CSP 模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY` + BSON 1.1) 文档库线缆诱饵（`internal/mongodecoy` 包 #37 + Channel 38）与纯 Go 自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + 第 7 处 CSP 模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy` 包 #36 + Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器与 OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 二进制协议诱饵、C7 合成搜索集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 策略漂移审计详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Apache Kafka、MongoDB Wire、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）完整规范详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4 指纹、RFC 6455 WebSocket 诱捕、`GET /mcp` SSE、24/7 日志自动轮转、Webhook 重试与 Sim CI/CD 回归闸门详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 **14 项冻结 ATT&CK / 31 规范协议 / 13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全部 **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 量化实测详见 [量化性能基准报告](benchmarks.md)。
- 离线五二进制构建、全量 CLI 参数与生产集成详见 [构建与生产部署指南](deployment.md)。
- `ouroboros-edge` 远程签名拉取、`Authorization: ApiKey` 提取、突发自动分流、原生 TLS、多诱饵池、L3/L4 自适应 Tarpit、热重载与 **20 族**指标详见 [Fail-Open 边缘代理指南](edge-proxy.md)。
- `ouroboros-bridge` `mitigate`/`sign-bundle`/`verify-bundle`、`-nodes` 联邦拓扑、8 项 `preflight`、`drift` 审计与 `-gauntlet` 详见 [Bridge 与 Sim 指南](bridge.md)。
- 回环隔离、密钥 `0600` 校验、Pod Security `restricted` 与 **50 个原生 Go `func Fuzz*`（跨 31 包）** 目标详见 [安全边界与合规](../SECURITY.md)。
