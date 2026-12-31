# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v6.1.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐：集成纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵（`internal/amqpdecoy`, 第 31 包 + `-amqp-listen`，64 KiB 帧上限 + `0xCE` 帧尾 + 深度 `<=4`/64 项安全边界、LIFO `defer` 竞态不变量、零队列驻留、零反射与 Channel 31 `amqp` 签发回兑）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`internal/site/search_decoy.go`, `C7` 5 类端点、`validSearchIndex` + 12 保留顶级段防 `/s3/_search` 误判、Channel 32 `search` 签发与 Site/Edge 双端 `Authorization: ApiKey` 提取）、纯 Go 零依赖 HMAC-SHA256 签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `ouroboros-bridge sign-bundle`/`verify-bundle`，先认证再解码 7 步验签与 `0600`/TOCTOU 硬化）、联邦签名包强制前置鉴权托管与集群指挥面（`GET /federation/bundle` 无锁 `atomic.Pointer` + `SIGHUP` 防回滚热重载、`GET /control/cluster` `ouroboros-cluster-v1`、Console UI `OUROBOROS v6.1` 纯 DOM 安全集群策略面板与 `ouroboros doctor` 7+1 项自检默认期望 62 族）、`ouroboros-edge v6.1.0` 远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新、自主攻击智能体 5 原型 **8 有线诱饵**对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，100% 本地回环与离线取证核验）、Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph`，21 协议 / 14 ATT&CK）、云密钥与控制面合成诱饵套件（Vault / Consul / etcd v3，12 端点、通道 `28..30`、MITRE `T1555.006`）、`ouroboros-edge` Per-IP 自适应侦察突发自动分流、`ouroboros-bridge drift` 策略漂移 CI 审计、纯 Go RFC 4511 LDAPv3 / Memcached / MySQL v10 / Docker & OCI 容器逃逸诱捕面、原生 TLS JA4 被动指纹与纯 Go RFC 6455 WebSocket 双向诱捕、`GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 **14 项 MITRE ATT&CK（含 `#14 T1530`）**映射引擎、跨协议数据面 / 目录 / 缓存 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、原生 **82 族 OpenMetrics** 可观测性与 CI/CD 基线回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v6.1.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **31/31 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：确保蜜罐、联邦节点、策略分发面、演练场与边缘代理本身绝不会演变为新的生产攻击跳板、策略投毒入口、消息队列/搜索集群滥用中转、容器逃逸宿主、开放邮件中继（Open Relay）、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. AMQP/Search、签名策略分发、集群指挥面、欺骗面、演练场、攻击图谱、云密钥面、Edge、Doctor、TLS JA4 与联邦网安全不变量

- **纯 Go AMQP 0-9-1 (RabbitMQ) 二进制协议诱饵安全边界（`internal/amqpdecoy/`, 包 #31, v6.1.0 新增）**：仅依赖 Go 1.22 stdlib 与 `internal/scene`（零 `internal/engine`、零 `regexp`、零 `os/exec`）；`ReadFrame` 在分配缓冲前强制校验 `MaxFramePayloadBytes = 64 KiB`、合法帧类型（`1`/`2`/`3`/`8`）与强制帧尾 `0xCE`（Heartbeat 强制 `channel == 0 && size == 0`）；`ParseFieldTable` 强制最大递归深度 `MaxFieldTableDepth = 4`、单表上限 `MaxFieldTableEntries = 64`、单数组上限 `MaxFieldArrayItems = 64` 与全局值预算 `maxTotalFieldValues = 512`，免疫深层嵌套与放大 DoS；单连接硬限 `MaxConns = 64`（`1..512`）、`MaxFrames = 128`（`1..512`）、`MaxChannels = 16`（`1..64`）、`IdleTimeout = 15s`、`ConnMaxDuration = 60s`；**零队列内存驻留**（`Basic.Publish` `BodySize <= 1 MiB`，仅流式维护 `256 B` 跨帧滚动窗口扫描 HoneyToken 后立即丢弃）；**零用户输入反射与 OpSec 零 5 禁词泄露**（客户端队列名确定性映射至 4 条品牌化规范队列，消费者标签一律由服务端生成 `ctag-<slug>-<seq>`）；**LIFO `defer` 竞态不变量**（先注册 `conn.Close()`，后注册 `OnProbe`）确保对端观测 EOF 时遥测已 100% 落盘；绝不存储原始密码（`AuthInfo`/`Probe` 仅记 `PasswordLen`）。
- **合成 Elasticsearch / OpenSearch 搜索集群诱饵与双端 `Authorization: ApiKey` 安全边界（`internal/site/search_decoy.go` `C7` + `internal/edge/proxy.go`, v6.1.0 新增）**：挂接于 `C6` 后、`D CustomLures` 前，与 A/B/B2/C/C2..C6 及 4 套预设 12 条 `custom_lures` 零路由冲突；覆盖 5 类规范端点（`/_cluster/health`、`/_cat/indices`、`/_cat/nodes`、`/_mapping`、`/_search` 与 `/<safe-index>/_search`），**零用户输入反射、零真实搜索集群调用、零 OpSec 5 禁词泄露、零 `os/exec`**；`validSearchIndex` 强检 `1..64 B`、`[a-z0-9][a-z0-9._-]*`（禁 `_`/`.`/`-` 开头、`..` 与多段 `/`）并**严格排除全部 12 个保留顶级段**（`s3`/`v1`/`v2`/`v3`/`api`/`apis`/`latest`/`containers`/`images`/`mcp`/`graphql`/`ws`），确保 `/s3/_search` 等既有路径零误拦截、零误归类 `T1530`；POST 查询体严限 `<= 32 KiB` 且必须为合法 JSON 对象（`413`/`400`/`405`）；Site 与 Edge 双端 `Authorization: ApiKey` 提取受 `maxTokenCandidateBytes = 4096` 限界，优先匹配原生令牌避免误 Base64 解码，并兼容世界 `TokenPrefix == "ak"` 防过度截断。
- **纯 Go 零依赖签名策略/场景分发包安全边界（`internal/bundle/`）**：Layer-0 纯 Go 1.22 stdlib 叶包（零 `internal/*`、零 `regexp`、零 `os/exec`）；`ouroboros-bundle-v1` 严格限定 13 个 JSON 字段（`DisallowUnknownFields` + 13 位去重掩码 + 拒尾部字节 + `MaxBundleBytes = 8 MiB`）；**强制先认证再解码 7 步验签序**（在解码 `policy_b64`/`scenario_b64` 之前即执行恒定时间 `hmac.Equal` + `subtle.ConstantTimeCompare(key_id)`）；域分离摘要且元数据禁 `\r`/`\n`/`\x00`；`LoadKeyFile` 与 `ReadFile` 强制 `os.Lstat` 拒符号链接/非普通文件 + `mode&0177 == 0` + `os.SameFile` 防 TOCTOU；`WriteFileAtomic` 落盘前后双重校验目标路径；全路径 `defer clear(key)` 擦除内存密钥且永不回显明文。
- **联邦签名包强制前置鉴权与集群指挥面边界（`internal/federation` + `internal/console` + `cmd/ouroboros`）**：
  - `GET /federation/bundle` 严格遵循 **405 → 400（禁 query/body）→ 强制前置 HMAC-SHA256 鉴权（单值 `X-Ouroboros-Fed-Timestamp` `±5m` + 单值 `X-Ouroboros-Fed-Sig` over `"GET\n/federation/bundle\n" + ts`）**，未通过鉴权恒返 `401`（零 ETag/存在性泄露）；支持独立分发密钥 `SetBundleAuthKey` 与无锁 CAS 防回滚 `SetBundleBytes`（拒绝 `rev < cur.rev`，支持 `SIGHUP` 幂等与 Fail-Safe 保旧包）；
  - `GET /control/cluster`（`ouroboros-cluster-v1`）严格执行 **405 → 400 → `authorize` 401/403（鉴权绝对前置）**，`internal/console` 零 `federation`/`bundle` 导入；Console UI `OUROBOROS v6.1` 集群面板与攻击图谱均受 `console_test.go` 自动化静态审计守护：**严格零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零内联事件属性**。
- **`ouroboros-edge v6.1.0` 远程签名策略拉取与防回滚原子热更新边界（`internal/edge/puller.go` + `proxy.go`）**：仅依赖 `internal/bundle`（零 `internal/federation` 导入），`ValidateBundleURL` 仅允许 `http`/`https` 拒 userinfo/opaque/fragment/控制字符；HTTP 客户端禁重定向（`ErrUseLastResponse`）与 `FetchTimeout = 10s`；全部网络 I/O 在 `Proxy.reloadMu` 锁外执行，`reloadMu` 内永不触碰 `breaker`/`burst`/`cache` 锁，数据面 `ServeHTTP` 完全无锁读 `p.policy.Load()`；**Fail-Safe 与抗回滚不变量**：篡改、过期或 `rev <= curRev`（`StrictGreater: true`）强制拒收并绝对保持现役策略；纯 `-policy-url` 模式在远端不可达时 Fail-Open 启动。
- **零真实业务后端、零真实消息队列/搜索集群/云密钥库/目录/缓存/容器/LLM 与零生产凭据**：默认画像 **Helios Cloud Ops**、4 套行业预设及所有自定义场景（含 `ouroboros-forge` 与 `ouroboros-bridge` 编译产物，全路由及临时 TLS 证书、AMQP 0-9-1、Search 集群 C7、Vault/Consul/etcd 云密钥面 C6、LDAPv3 目录、Memcached 缓存、MySQL v10、Docker/OCI 容器 API、WebSocket、`GET /mcp` SSE、AI 网关/RAG、SMTP、Redis/PostgreSQL/UDP DNS/Git/S3 输出零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 泄露）中的实体均由内存确定性合成，零 `os/exec`。
- **自主攻击智能体 5 原型 8 有线诱饵对抗演练场边界（`internal/adversary/`）**：仅被顶层 `cmd/ouroboros-sim` 引用（无环 Import DAG，零第三方依赖、零 `os/exec`）；全部监听与回放严格限定于本地回环 **`127.0.0.1:0`**，永不对外发包、不可与 `-target` 混用；`Options.Validate()` 强检自定义场景 `<= 32 KiB` 且为合法 UTF-8、`Timeout` 钳位 `1s..120s`；日志取证前严格先停全部监听与 8 路诱饵并执行 `store.Close()` 阻塞排空 `logSink`（零数据竞态）；`-gauntlet-out` `os.Lstat` 拒符号链接并原子 `0644` 落盘；三格式输出强制 `NaN`/`±Inf` 钳位 0、剥离终端控制字符并转义 Markdown 单元格。
- **`GET /control/attack-graph` 与 Console UI 纯 SVG 图谱边界（`internal/console/`）**：零新增跨包依赖、`internal/engine` 零新增锁；请求严格遵循 **405 → 400 → `authorize` 401/403（鉴权前置）→ 零 goroutine 固定窗口限流（`120 req/10s`）→ `parseAttackGraphQuery` 强白名单校验（`max_nodes` `8..512`，默认 `128`，硬边上限 `1024`）→ 单次 `SnapshotSince` + 查询域弱 ETag `304`**；覆盖 21 类协议与 14 项 ATT&CK（含 `T1530` 与 12 保留段护栏），前端零 `http://`/`https://`、零内联事件、零内联 `style`/`.style.*`、零 `innerHTML` 与禁 `<foreignObject>`/`<image>`。
- **云密钥控制面（C6）、Edge 突发分流、`bridge drift` 与全协议有线/容器 API 边界**：8 路解耦有线诱饵（AMQP/Redis/PG/MySQL/LDAPv3/Memcached/SMTP/DNS）零 `internal/engine` 导入，全部 9 路有线诱饵（含 `internal/sshdecoy`）零 `regexp`/`os/exec`；LDAPv3 分配前拒 `0x80` 不定长（`32 KiB`, `MaxBERDepth=8`）；Memcached 分配前强检 `16 KiB` 拒 `0x80`、零共享污染；MySQL 分配前强检 `32 KiB` 拒 `0xFFFFFF` 且 11 类写返 `1142 42000`；Docker/OCI 零真实容器零 Socket 零反射；TLS `WrapListener` 零阻塞 `Accept()`；WebSocket 锁外 `Hijack()`；SMTP `32 KiB` 零外发黑洞；DNS `512B` 反放大 + 4096 桶 LRU；全部 **32 通道** 4 形态令牌锚定 32B 随机 `instanceSecret`。
- **部署安全与 OpSec 自检审计引擎防 SSRF / 零密钥回显边界（`internal/doctor/`）**：全路径 `os.Lstat` + `os.SameFile` 拒符号链接；密钥全程 `defer clear(...)` + `redactSecret` 双重脱敏；`live_console_probe` 严限纯数字回环 IP（`127.0.0.0/8` 或 `::1` 防 SSRF/DNS Rebinding）、禁重定向/代理（`tr.Proxy = nil`）、核验 **62 族**（v6.1.0 默认期望）与 `421`；默认返回原 7 项，配置 `-bundle-file`/`-bundle-key-file` 时追加第 8 项 `signed_bundle_audit`。
- **24/7 有界日志轮转、Webhook 退避、Forge HAR 零密钥剥离与离线取证**：`logSink` `Lstat` 拒符号链接 + `0600` `O_EXCL`；Webhook 仅对网络错/`5xx` 最多重试 2 次；`forge` `harHeader` 省略 `value` 零密钥入库；`forensics` 纯 stdlib 叶包（`256 KiB/行`、`256 MiB` 上限、OWASP CSV 中和、**14 项 ATT&CK 含 `T1530`**，且 `isSearchPath` 排除 12 保留段、防 `amqp-client/` 伪造 UA 劫持）。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v6.1.0 在代码层将对外 HTTP/TLS 诱捕面、各协议监听面、联邦入站与签名包分发面、回环控制面及 Edge 管理面强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP / Search 集群 C7 / 云密钥面 C6 / Docker OCI C5 / WebSocket / AI 网关 / 云原生与迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | `StrictAuthority = false` 容忍任意 `Host`；HTTP/Search/Container API/Vault/Consul/etcd 请求体上限 `32 KiB`；WebSocket 帧 `<= 8 KiB`、`<= 16` 帧、`30s` 硬寿命。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`。 |
| **原生 HTTPS/WSS + 被动 TLS JA4 诱捕面** | `ouroboros serve -tls-listen`（默认 `""` 关闭） | 先过 `server.limited`（128 槽）再过 `tlsfp.WrapListener` 返回真实 `*tls.Conn`（`MinVersion: TLS 1.2`, `h2`/`http/1.1`）；`MaxClientHelloBytes = 16 KiB`、`5s` peek 超时；PEM 私钥严格 `0600` 拒符号链接。 | 隔离 DMZ/蜜网直连或透传 TLS；生产可挂载经 `ouroboros doctor -tls-cert ... -tls-key ...` 审计通过的 `0600` PEM 证书。 |
| **AMQP 0-9-1 / SSH / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / SMTP 诱捕面** | `ouroboros serve -{amqp,ssh,redis,pg,mysql,ldap,memcached,smtp}-listen`（默认 `""` 关闭） | 纯 Go 零正则 TCP；均 `DefaultMaxConns = 64`（`1..512`）、分配前验长（`8 KiB`..`64 KiB`）；AMQP 零队列驻留且 `field-table` 深度 `<=4`/64 项；写操作全拒或纯内存黑洞吸收，零 `os/exec`、零外发中继、零反射。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产消息队列/SSH/数据库/目录/缓存/MTA 混用。 |
| **UDP DNS 外带金丝雀诱捕面** | `ouroboros serve -dns-listen`（默认 `""` 关闭） | 纯 Go RFC 1035 UDP；`512B` 反放大、栈位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速。 | 仅用于专用委派金丝雀子域（`*.oast.<domain>`），勿暴露为公网开放递归解析器。 |
| **多节点 HMAC 联邦入站与签名包分发面** | `ouroboros serve -fed-listen`（默认 `""` 关闭）+ 可选 `-bundle-file`/`-bundle-key-file` | 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest` 与 `GET /federation/bundle`；强制 `0600` 密钥、前置恒定时间 HMAC 鉴权（`±5m`，`401` 零 ETag 泄露）、`4096` Nonce Ring、无锁 `atomic.Pointer` 防回滚 `SIGHUP` 热重载。 | **严禁暴露至公网**；仅在私有 VPC/VPN 内网段互联并配白名单防火墙；可配独立 `-bundle-key-file` 隔离裁决与策略密钥。 |
| **回环观测、集群指挥面、攻击图谱、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081` 或 `off`） | `server.Local` 回环独占；`StrictAuthority = true`；连接槽 **`32`**；**Console UI `OUROBOROS v6.1` + 12 个强鉴权端点**（`/control/cluster` 鉴权前置 + 弱 ETag `304`；`/control/attack-graph` 21 协议/14 ATT&CK 鉴权前置 + `120 req/10s` 限流；可由 `ouroboros doctor -live-console` 自动化验证 **62 族**）。 | **严禁**通过端口映射、K8s Service 或公网代理暴露；远程访问须经 SSH 隧道或共享回环侧车。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`、`-tls-listen`、`-policy-url` 与 `-admin`（默认 `off`） | **远程签名策略防回滚热更新** + **`Authorization: ApiKey` 提取** + Per-IP 突发自动分流（4096 LRU 0-alloc）+ 原生 TLS 终结 + 多诱饵池 `1..16` + L3/L4 Tarpit `<= 5s` + 原子热重载（零 `X-Ouroboros-*` 头）；`-admin` 回环独占暴露 `/edge/stats`、`/edge/metrics`（**20 族**）与 `/edge/reload`。 | `-console` 指向本机回环并配 `0600` `-key-file`；绝不对外暴露 `-admin`；首发建议 `-mode alert-only` 灰度。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 全部 14 份清单统一升级至 **`v6.1.0`**，维持无 Shell Distroless `nonroot`（`65532:65532`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`）、共享回环 Compose（`8081`/`8001` 永不对外映射）、硬化 `systemd`（`UMask=0077` + 轮转日志 + `ExecReload=/bin/kill -HUP $MAINPID`）与 K8s Pod Security `restricted`（`subPath` 避开 `..data` 符号链接 + RAM `emptyDir` `0600` 密钥 + 默认全拒 `NetworkPolicy`），并补充注释化的 `-amqp-listen`（`5672`）与签名策略包参数示例；上线前与变更后均可串联运行 `ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor` + `ouroboros-sim -gauntlet` 完成端到端安全闸门验证，详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)。

---

## 3. 观测、集群指挥面、攻击图谱、核验、SSE、SOC 导出、OpenMetrics 鉴权、Console UI v6.1 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 12 个回环控制面接口）**：`GET /control/snapshot`、`GET /control/cluster`（鉴权绝对前置零 ETag/状态泄露、禁 query/body `400`、弱 ETag `304`）、`GET /control/attack-graph`（鉴权前置 + `120 req/10s` 限流 `429` + 查询域弱 ETag `304`）、`GET /control/signals?after=<uint64>`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`（全 **32 通道**）、`GET /control/export/stix21`、`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv`（OWASP 公式防护）、`GET /control/verdicts/stream`（`16 × 64` 槽，满载 `503`）、`GET /control/metrics`（原生 OpenMetrics，无 `ETag`）。
- **OpenMetrics 低基数安全红线（总计 82 族 / 88 序列）**：
  - `GET /control/metrics` 严格冻结 **62 个指标族、68 条固定时间序列**（v6.1.0 末尾追加 `#61 ouroboros_amqp_probes_total` 与 `#62 ouroboros_search_probes_total`，仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 枚举带标签）；
  - `GET /edge/metrics` 严格限定 **20 个指标族、20 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 带标签）；
  - **严禁**任何高基数或敏感标签（禁止 AMQP `vhost`/队列名/`connection_name`/`username`、Search 索引名/查询体、`bundle_id`、`key_id`、`issuer`、`policy_url`、`peer_url`、Vault/Consul/etcd 键路径、BindDN、LDAP Filter、Memcached 键名/`ClientTag`、JA4、SNI、容器名、OCI 仓库名、MySQL 表名/SQL 文本、IP、`worker_id`、`campaign_id`、`token_id`、`origin_node_id`、`path`、`user_agent`、SMTP 邮箱/正文、AI Prompt、DNS `qname`、S3 key、Redis 键、密钥与动态纪元前缀）。
- **Console UI `OUROBOROS v6.1` 严格 CSP 与纯 DOM / 纯 SVG XSS 免疫**：保持 `default-src 'none'; connect-src 'self'; script-src 'sha256-...'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` 零放松；`page.html` 绝对零 `http://`/`https://`、零内联事件、零内联 `style`；`BEGIN/END ATTACK GRAPH MODULE` 与 `BEGIN/END CLUSTER PLANE MODULE` 均受 `internal/console/console_test.go` 自动化静态审计，100% 通过 `createElementNS`/`createElement` + `.textContent` + `.replaceChildren()` + `addEventListener` 构建，严禁 `innerHTML`、`.style.*`、`<foreignObject>`、`<image>` 与内联事件处理器。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认严格取 TCP `RemoteAddr`，完全忽略 `X-Forwarded-For` / `X-Real-IP`。
- **受控反代模式（`-trust-proxy=true`）**：仅当流量经受信任的 `ouroboros-edge` / Nginx / Envoy 转发且无法绕过反代直连诱捕端口时开启。
- **TLS JA4 终止位置注意**：若希望 `ouroboros` 记录攻击者真实客户端的 TLS JA4 指纹，需让攻击流量直达 `ouroboros -tls-listen`（或四层 TCP 透传），若经 L7 反向代理终结 TLS，则 `ouroboros` 将只观察到反代客户端的 JA4（或使用明文 `-listen`）。
- **AMQP / SSH / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS 监听面**：均直接取对端网络套接字 IP（自动解包 IPv4-in-IPv6），绝不信任 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **AMQP 0-9-1 消息队列诱饵（`internal/amqpdecoy`, v6.1.0）** | `MaxConns = 64`（`1..512`）；`MaxFrames = 128`（`1..512`）；`MaxChannels = 16`（`1..64`）；`MaxFramePayloadBytes = 64 KiB`（分配前验长 + `0xCE` 帧尾）；`MaxFieldTableDepth = 4`、`MaxFieldTableEntries = 64`、`MaxFieldArrayItems = 64`、`maxTotalFieldValues = 512`；`Basic.Publish` `<= 1 MiB` 流式扫描零队列驻留；LIFO `defer` 防竞态；零输入反射。 | 免疫帧长炸弹 OOM、嵌套 field-table 栈溢出/放大攻击、消息发布内存耗尽、反射注入与遥测竞态。 |
| **Search 集群诱饵 C7 与双端 `ApiKey`（v6.1.0）** | 5 类端点纯内存合成（零真实集群、零 `os/exec`、零输入反射）；`validSearchIndex` 强限 `1..64 B` `[a-z0-9][a-z0-9._-]*` 并排除全部 12 保留顶级段；POST 请求体 `<= 32 KiB`（`413`/`400`/`405`）；双端 `Authorization: ApiKey` 提取受 `maxTokenCandidateBytes = 4096` 限界。 | 免疫路径穿越、保留路由劫持（`/s3/_search` 零误判）、超大 JSON OOM 与畸形 Base64 探测。 |
| **签名策略分发包（`internal/bundle`）** | `MaxBundleBytes = 8 MiB`；密钥 `32..128 B`（磁盘 `<= 144 B`、`0600`、`Lstat`+`SameFile`）；严格 13 字段禁未知/重复/尾数据；先恒定时间 HMAC 再解严格无空白 Base64；`DefaultClockSkew = 30s` / `MaxClockSkew = 5m`；`StrictGreater` 防回滚；原子落盘拒覆写符号链接/目录。 | 免疫伪造包投毒、超大 Base64 OOM、回滚降级、重放过期策略、符号链接劫持与密钥明文泄露。 |
| **联邦签名包分发与集群指挥面** | `/federation/bundle` 强制前置 HMAC（`±5m`、`401` 零 ETag 泄露）、`<= 8 MiB`、无锁 CAS 防 `rev < cur.rev` 回滚、无锁 `peerStates`；`/control/cluster` 强制前置 `authorize`、禁 query/body、弱 ETag `304`、零密钥/零原包体、纯 DOM 安全渲染。 | 免疫 `defense-plan.json` 泄露、状态探测侧信道、锁竞争雪崩与集群界面 XSS。 |
| **Edge 远程签名策略拉取（`BundlePuller`）** | `-policy-poll` `1s..24h`（默认 `30s`）、`FetchTimeout = 10s`、禁重定向 `ErrUseLastResponse`、有界读取 `<= 8 MiB`、无 ETag 静态源 SHA-256 静默去重、`StrictGreater` 拒收保旧策略；锁外网络 I/O、数据面 `ServeHTTP` 零锁读。 | 免疫分发源劫持/重定向 SSRF、超大响应 OOM、无 ETag 误报风暴与热更新中断在线流量。 |
| **HTTP 连接与 SSE 控制面限流** | 诱捕面连接槽 `128`（HTTP 与 TLS 各自独立）；Console 连接槽 `32`；SSE `16` 并发订阅 × `64` 缓冲槽（满载 `503`）。 | 限制文件描述符耗尽与慢消费者阻塞热路径。 |
| **Console 攻击拓扑图谱** | 鉴权前置；零 goroutine 固定窗口限流 `120 req/10s`（`429` + `Retry-After: 1`）；查询 `<= 512 B`、`campaign <= 128 B`、`max_nodes` `8..512`（默认 `128`）、硬边上限 `1024`、零悬空边；纯 SVG 零 `innerHTML`/`<foreignObject>`。 | 免疫未授权枚举、查询 DoS、图爆炸 OOM 与前端 XSS 注入。 |
| **自主攻击演练场（`internal/adversary`）** | 100% `127.0.0.1:0` 本地回环，禁与 `-target` 联用；场景 `<= 32 KiB`、超时钳位 `1s..120s`；`-gauntlet-out` `Lstat` 拒符号链接；先停网络与 8 路诱饵再 `store.Close()` 排空日志；NaN/Inf 与 Markdown 转义。 | 零外网风险、零数据竞态、零符号链接覆写与零 CI 报告注入。 |
| **云密钥控制面（C6）& Docker/OCI（C5）** | 12+8 条端点纯内存合成（零真实后端/容器、零 `os/exec`、零输入反射）；子路径强检拒 `..` 穿越；POST 请求体 `<= 32 KiB`（`413`/`400`/`405`）。 | 免疫路径穿越、超大 JSON OOM、载荷反射与越权命令执行。 |
| **`ouroboros-edge` 突发分流、多诱饵池与 Tarpit** | 侵入式 LRU 硬限 `MaxBurstTrackedIPs = 4096`（0 alloc）+ 128 位 `bits.Mul64`；Allowlist 与 `alert-only` 免疫；多诱饵 `1..16` 节点 + 5s 冷却故障转移；Tarpit `0..5s` 仅作用于 Stage 3 分流；`Breaker` 300s 0-alloc；`50ms` RPC 超时；`<= 64 KiB` body 重放。 | 免疫大流量 IP 扫库 OOM、共享 NAT 误伤业务、单诱饵宕机与锁嵌套死锁。 |
| **其他有线协议诱饵（LDAPv3/Memcached/MySQL/PG/Redis/SMTP/SSH/DNS）** | TCP 协议均 `MaxConns = 64` 分配前验长（`8 KiB`..`32 KiB`）；LDAPv3 拒 `0x80` 不定长（`MaxBERDepth = 8`）；Memcached `MaxValueBytes = 16 KiB` 拒 `0x80`；MySQL 拒 `0xFFFFFF`；SMTP `MaxDataBytes = 32 KiB` 零外发黑洞；DNS `512B` 反放大 + 4096 桶 LRU。 | 免疫帧长炸弹 OOM、深度递归、开放中继、反射放大与共享缓存投毒。 |
| **Doctor 审计引擎（`ouroboros doctor`）** | `Lstat` + `SameFile` 拒符号链接；密钥 `<= 132 B`（bundle 密钥 `<= 144 B`）+ `clear` 擦除；`live_console_probe` 仅纯数字回环 IP、禁重定向/代理、`5s` 超时、`<= 512 KiB` 响应（核验 **62 族** + `421`）；可选第 8 项 `signed_bundle_audit` `<24h` 轮换预警。 | 免疫 SSRF、DNS Rebinding、符号链接替换与密钥日志泄露。 |
| **原生 TLS JA4、WebSocket、24/7 日志轮转与联邦** | TLS `MaxClientHelloBytes = 16 KiB`、`5s` peek、`0600` 私钥；WS `8 KiB` / `16` 帧 / `30s`；日志轮转 `0..16` 备份 + `Lstat` + `0600` `O_EXCL`；Webhook 最多 2 次重试；联邦 `<= 256 KiB`、`±5m` + `4096` Nonce Ring、`8192/10m` 表、双重防风暴。 | 免疫 Slowloris、超大帧 OOM、磁盘爆满、符号链接覆写与联邦广播风暴。 |
| **离线编译器、取证与 OpenMetrics** | `bridge` 单源 `<= 16 MiB`、`drift` 零 `edge` 导入、`preflight` 8 项；`forge` `<= 4 MiB`、HAR 零密钥；`forensics` `256 KiB/行`、`256 MiB` 上限；OpenMetrics 严格锁死 `68`（Core）+ `20`（Edge）= **`88`** 条固定序列。 | 抵御超大输入 OOM、TOCTOU 符号链接劫持与 TSDB 基数爆炸。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 32 个 `func Fuzz*` 跨 21 个包）

v6.1.0 在所有解析不可信外部输入的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 **31/31 有测包**常规执行）：

- **纯 Go AMQP 0-9-1 帧解析、字段表递归防护与连接状态机（`internal/amqpdecoy/fuzz_test.go`，1 个目标，v6.1.0 新增）**：**`FuzzAMQPReadFrame`（Fuzz #31）**
- **有界 GraphQL、S3 游标、AI 网关、WebSocket 帧、Docker/OCI、云密钥控制面与 Search 搜索集群诱饵（`internal/site/fuzz_test.go`，7 个目标，v6.1.0 新增 #32）**：`FuzzGraphQLParser`、`FuzzS3ContinuationCursor`、`FuzzAIGatewayRequest`、`FuzzWSFrameParser`、`FuzzContainerAPIRequest`、`FuzzSecretsPlaneRequest`、**`FuzzSearchDecoyRequest`（Fuzz #32）**
- **签名策略/场景分发包 7 步验签与防篡改（`internal/bundle/fuzz_test.go`，1 个目标）**：`FuzzBundleVerify`
- **边缘代理策略加载、RE2 编译、Per-IP 突发 LRU 跟踪器与远程签名包 Fail-Safe 热切换（`internal/edge/fuzz_test.go`，3 个目标）**：`FuzzEdgePolicyLoad`、`FuzzEdgeBurstTracker`、`FuzzEdgeBundleApply`
- **自主攻击演练场配置与计分卡三格式渲染（`internal/adversary/fuzz_test.go`，1 个目标）**：`FuzzAdversaryOptionsAndScorecard`
- **Console 攻击拓扑图谱查询强校验与有界投影（`internal/console/fuzz_test.go`，1 个目标）**：`FuzzConsoleAttackGraphQuery`
- **RFC 4511 LDAPv3 ASN.1 BER 解码与目录会话状态机（`internal/ldapdecoy/fuzz_test.go`，1 个目标）**：`FuzzLDAPBERParser`
- **Memcached ASCII 线缆协议与分配前长度防爆解析（`internal/memcacheddecoy/fuzz_test.go`，1 个目标）**：`FuzzMemcachedParser`
- **MySQL Protocol v10 线缆与词法 SQL 状态机（`internal/mysqldecoy/fuzz_test.go`，1 个目标）**：`FuzzMySQLWireProtocol`
- **纯 Go TLS ClientHello JA4 解析（`internal/tlsfp/fuzz_test.go`，1 个目标）**：`FuzzTLSClientHelloJA4`
- **令牌与封闭配置解析（`internal/scene/fuzz_test.go`，3 个目标）**：`FuzzExtractRawToken`、`FuzzVerifyAnyToken`、`FuzzCompileScenario`
- **多节点 HMAC 联邦信封解析与防重放（`internal/federation/fuzz_test.go`，1 个目标）**：`FuzzFederationEnvelope`
- **离线取证双格式 JSONL/OCSF 流式解析（`internal/forensics/fuzz_test.go`，1 个目标）**：`FuzzForensicsIngest`
- **RFC 1035 UDP DNS 线缆与防环解析（`internal/dnsdecoy/fuzz_test.go`，1 个目标）**：`FuzzDNSWirePacket`
- **RFC 4253 二进制 SSH 解包与 HASSH（`internal/sshdecoy/fuzz_test.go`，1 个目标）**：`FuzzSSHReadPacketAndHASSH`
- **Redis RESP2/RESP3 有界解析器（`internal/redisdecoy/fuzz_test.go`，1 个目标）**：`FuzzRedisRESPParser`
- **PostgreSQL v3.0 线缆解析与词法 SQL 状态机（`internal/pgdecoy/fuzz_test.go`，1 个目标）**：`FuzzPGWireProtocol`
- **RFC 5321/4954 ESMTP/SMTP 线缆与零存储黑洞解析（`internal/smtpdecoy/fuzz_test.go`，1 个目标）**：`FuzzSMTPWireParser`
- **五格式场景离线解析与零密钥编译（`internal/forge/fuzz_test.go`，2 个目标）**：`FuzzForgeParseAuto`、`FuzzForgeParseHARAndAccessLog`
- **预渗透报告编译、OpSec 净化与 Nginx 配平（`internal/bridge/fuzz_test.go`，1 个目标）**：`FuzzBridgeCompileBundle`
- **封闭 Schema JSON 解码器（`internal/safejson/decode_test.go`，1 个目标）**：`FuzzDecodeReview`

> [!NOTE]
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `deploy/systemd/`（`MemoryMax` / `CPUQuota` + 全套硬化指令）或 `deploy/k8s/`（Pod Security `restricted` + `NetworkPolicy` + 资源配额）限制进程总内存、CPU 与网络带宽，并在上线前运行 `ouroboros-bridge verify-bundle`、`ouroboros-bridge drift`、`ouroboros doctor` 与 `ouroboros-sim -gauntlet` 完成自动化核验。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联、离线取证、多节点联防、签名策略分发审计与边缘实时分流，Ouroboros 会记录攻击来源 IP、`User-Agent`、规范化 `vhost`、36 字节被动 TLS JA4 指纹（`ja4`）、请求方法/路径/查询串、截断清理后的载荷样本（`<= 512 B`）、**AMQP 0-9-1 连接属性（`connection_name`/`product`/`platform`、`vhost`、`mechanism`、`username`、`queues`、`ops`、`frames`，绝不记录明文密码与发布载荷明文）**、**Search 集群路由类型（绝不反射索引名或查询体）**、Vault/Consul/etcd 路由类型、LDAPv3 `BindDN`/认证机制/检索过滤器（绝不记录明文密码）、Memcached `ClientTag`/敏感键/写键名（绝不将原始令牌写入 `ClientTag` 或落盘缓存值）、Docker/OCI 逃逸探测路径、WebSocket 会话升级事件、SSH HASSH、Redis 敏感键、PostgreSQL/MySQL SQL 摘要与敏感表、SMTP `HELO`/发件人与收件人/`VRFY`/`DataBytes`（绝不落盘邮件正文）、DNS `qname`/`exfil_label`、AI 网关/RAG 路由、签名包非敏感元数据（`bundle_id`/`revision`/`key_id`/`issuer`，绝不记录密钥或包体明文）、`epoch_lag` 及 **32 通道** HoneyToken 血缘。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 及其全部轮转备份默认以 `0600` 权限创建；请妥善保管日志、TLS 私钥、签名包 HMAC 密钥、联邦密钥、离线取证报告、Webhook 告警与 STIX/Sigma/IOC 导出。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、自主攻击演练验证、签名策略分发与漂移审计、部署安全自检、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现任何高风险安全问题（AMQP 帧长/表深炸弹/队列内存驻留/LIFO 竞态/反射泄露、Search C7 保留段误判/路径穿越/载荷反射/ApiKey 截断越界、签名策略包验签绕过/回滚绕过/TOCTOU 符号链接竞争/密钥明文泄露、`/federation/bundle` 或 `/control/cluster` 鉴权前信息泄露、Console UI v6.1 集群面板或攻击图谱 DOM/SVG XSS、Edge `BundlePuller` 重定向 SSRF/Fail-Safe 破坏/锁倒置、回环/Bearer/CSP 绕过、`internal/adversary` 越界外联、Vault/Consul/etcd 路径穿越/载荷反射、Edge `BurstTracker` 锁嵌套/Allowlist 误伤、Bridge `drift` 符号链接绕过、LDAPv3 BER 长度炸弹/Memcached 超大载荷/MySQL 写拦截绕过、Container API 反射、Doctor SSRF/DNS Rebinding/密钥回显、TLS `prefixConn` Slowloris、WebSocket 帧 OOM、日志轮转符号链接竞争、联邦验签/重放/风暴缺陷、SMTP 开放中继、Forge HAR 密钥泄露、OpenMetrics 高基数标签注入、DNS 放大、解析 panic 或有界 DoS 绕过），请**勿**在公开 Issue 披露细节或附上真实密钥/日志，请通过仓库 GitHub Security Advisories 私密提交版本、脱敏配置与最小复现步骤。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [AMQP 0-9-1 消息队列诱饵、合成搜索集群诱饵与全栈观测升级手册（v6.1.0）](docs/amqp-and-search-decoys.md)
- [签名策略分发包、集群指挥面与边缘防回滚热更新手册（v6.0.0）](docs/signed-bundles-and-cluster-plane.md)
- [自主攻击演练场与纯 SVG 攻击拓扑图谱手册（v5.3.0）](docs/adversarial-gauntlet-and-graph.md)
- [云密钥控制面、Edge 突发分流与 Bridge 漂移手册（v5.2.0）](docs/secrets-plane-and-drift.md)
- [数据面、目录/缓存与邮件凭据诱捕手册（Redis、PG、SMTP、LDAPv3 & Memcached）](docs/data-decoys.md)
- [MySQL v10、Docker/OCI 容器逃逸诱捕与 Doctor 部署自检手册](docs/mysql-container-and-doctor.md)
- [原生 TLS JA4、WebSocket 与 24/7 韧性运维手册](docs/tls-ja4-and-websocket.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及 14 项 ATT&CK 离线取证手册](docs/federation-and-forensics.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge v6.1.0）](docs/edge-proxy.md)
- [离线五格式场景编译器与语义 Diff 指南（ouroboros-forge v6.1.0）](docs/forge.md)
- [Bridge 策略编译器、签名分发、Drift 漂移审计与 Sim 演练场指南（v6.1.0）](docs/bridge.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [可观测性、Console UI v6.1、行业预设与生产编排手册（v6.1.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v6.1.0）](docs/benchmarks.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
