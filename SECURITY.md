# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v6.0.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐：集成纯 Go 零依赖 HMAC-SHA256 签名策略/场景分发包（`internal/bundle`, `ouroboros-bundle-v1` + `ouroboros-bridge sign-bundle`/`verify-bundle`，先认证再解码 7 步验签与 `0600`/TOCTOU 硬化）、联邦签名包强制前置鉴权托管与集群指挥面（`GET /federation/bundle` 无锁 `atomic.Pointer` + `SIGHUP` 防回滚热重载、`GET /control/cluster` `ouroboros-cluster-v1`、Console UI v6.0 纯 DOM 安全集群策略面板与 `ouroboros doctor` 可选第 8 项 `signed_bundle_audit`）、`ouroboros-edge v6.0.0` 远程签名策略拉取与 `StrictGreater` 防回滚 Fail-Safe 原子热更新、自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，100% 本地回环与离线取证核验）、Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph` `ouroboros-graph-v1`）、云密钥与控制面合成诱饵套件（Vault / Consul / etcd v3，12 端点、通道 `28..30`、MITRE `T1555.006`）、`ouroboros-edge` Per-IP 自适应侦察突发自动分流、`ouroboros-bridge drift` 策略漂移 CI 审计、纯 Go RFC 4511 LDAPv3 / Memcached / MySQL v10 / Docker & OCI 容器逃逸诱捕面、部署安全与 OpSec 自检审计引擎（`ouroboros doctor`）、原生 TLS JA4 被动指纹与纯 Go RFC 6455 WebSocket 双向诱捕、`GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 13 项 MITRE ATT&CK 映射引擎、跨协议数据面 / 目录 / 缓存 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、原生 **80 族 OpenMetrics** 可观测性与 CI/CD 基线回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v6.0.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **30/30 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：确保蜜罐、联邦节点、策略分发面、演练场与边缘代理本身绝不会演变为新的生产攻击跳板、策略投毒入口、容器逃逸宿主、开放邮件中继（Open Relay）、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. 签名策略分发、集群指挥面、欺骗面、演练场、攻击图谱、云密钥面、Edge、Doctor、TLS JA4 与联邦网安全不变量

- **纯 Go 零依赖签名策略/场景分发包安全边界（`internal/bundle/`, v6.0.0 新增）**：Layer-0 纯 Go 1.22 stdlib 叶包（零 `internal/*`、零 `regexp`、零 `os/exec`）；`ouroboros-bundle-v1` 严格限定 13 个 JSON 字段（`DisallowUnknownFields` + 13 位去重掩码 + 拒尾部字节 + `MaxBundleBytes = 8 MiB`）；**强制先认证再解码 7 步验签序**（在解码 `policy_b64`/`scenario_b64` 之前即执行恒定时间 `hmac.Equal` + `subtle.ConstantTimeCompare(key_id)`，防御超大篡改载荷 DoS 与算法降级）；所有摘要均采用域分离前缀（`ouroboros-bundle-id-v1\x00` / `ouroboros-bundle-key-id-v1\x00` / `ouroboros-bundle-sig-v1`）且元数据禁 `\r`/`\n`/`\x00`；`LoadKeyFile` 与 `ReadFile` 强制 `os.Lstat` 拒符号链接/非普通文件 + `mode&0177 == 0`（非 Windows 强制 `0600`/`0400`）+ `os.SameFile` 防 TOCTOU 竞态替换；`WriteFileAtomic` 落盘前后双重校验目标路径拒覆写符号链接/目录；全路径 `defer clear(key)` 擦除内存密钥且永不在日志、`key_id` 或错误字符串中回显明文。
- **联邦签名包强制前置鉴权与集群指挥面边界（`internal/federation` + `internal/console` + `cmd/ouroboros`, v6.0.0 新增）**：
  - `GET /federation/bundle` 严格遵循 **405（非 GET）→ 400（禁 query/body）→ 强制前置 HMAC-SHA256 鉴权（单值 `X-Ouroboros-Fed-Timestamp` `±5m` + 单值 `X-Ouroboros-Fed-Sig` over `"GET\n/federation/bundle\n" + ts`）**，未通过鉴权恒返 `401` 并递增 `authFailures`，**在检查是否发布包或计算 ETag 之前即阻断，杜绝 `defense-plan.json` 存在性或 ETag/revision 侧信道泄露**；支持独立分发密钥 `SetBundleAuthKey` 与无锁 CAS 防回滚 `SetBundleBytes`（拒绝 `rev < cur.rev`，支持 `SIGHUP` 幂等与 Fail-Safe 保旧包）；
  - `GET /control/cluster`（`ouroboros-cluster-v1`）严格执行 **405 → 400 → `authorize` 401/403（鉴权绝对前置，绝不泄露 ETag 或集群状态）**，且 `internal/console` 零 `federation`/`bundle` 导入；`ClusterBundle` 仅暴露 11 项非敏感元数据（零密钥、零原始包体）；Console UI v6.0 集群面板包裹于 `BEGIN/END CLUSTER PLANE MODULE`，受 `console_test.go` 自动化静态审计守护：**严格零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零内联事件属性**。
- **`ouroboros-edge v6.0.0` 远程签名策略拉取与防回滚原子热更新边界（`internal/edge/puller.go` + `proxy.go`, v6.0.0 新增）**：`internal/edge` 仅新增依赖 `internal/bundle`（**零 `internal/federation` 导入**），以 6 行纯 stdlib HMAC 对接联邦端点并透明兼容静态 HTTP 源；`ValidateBundleURL` 仅允许 `http`/`https` 拒 userinfo/opaque/fragment/控制字符；HTTP 客户端禁重定向（`ErrUseLastResponse`）与 `FetchTimeout = 10s`；全部网络 I/O 在 `Proxy.reloadMu` 锁外执行，`reloadMu` 内永不触碰 `breaker`/`burst`/`cache` 锁，数据面 `ServeHTTP` 完全无锁读 `p.policy.Load()`；**Fail-Safe 与抗回滚不变量**：除无 ETag 静态源完全同 SHA-256 静默去重外，任何签名错误、摘要篡改、过期、`rev <= curRev`（`StrictGreater: true`）、超 `8 MiB` 或非法策略载荷均强制拒收（`bundle_rejections++` + `policy_reload_errors++`）并**绝对保持当前在线 `p.policy` 与 `p.bundleRevision` 丝毫不变**；纯 `-policy-url` 模式在远端不可达时以 Fail-Open 启动绝不阻断生产流量。
- **零真实业务后端、零真实云密钥库/控制面、零真实目录/缓存状态污染、零真实容器、零真实 LLM 推理与零生产凭据**：默认画像 **Helios Cloud Ops**、4 套行业预设及所有自定义场景（含 `ouroboros-forge` 与 `ouroboros-bridge` 编译产物，全路由及临时 TLS 证书、Vault/Consul/etcd 云密钥面、LDAPv3 目录、Memcached 缓存、MySQL v10、Docker/OCI 容器 API、WebSocket、`GET /mcp` SSE、AI 网关/RAG、SMTP、Redis/PostgreSQL/UDP DNS/Git/S3 输出零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 泄露）中的服务、节点、密钥、目录 Entry、缓存键、容器/镜像、邮件主机与账号、AI 模型/RAG 文档、Redis 键空间、PostgreSQL/MySQL 表行、DNS 记录、Git OID 与 S3 工件均由内存确定性合成。进程不连接任何真实 Vault/Consul/etcd 集群、目录/域控、缓存、数据库、容器 Daemon、MTA/邮件上游、上游递归 DNS、对象存储、Git 仓库、KMS、云厂商 API 或真实大模型推理服务。
- **自主攻击智能体 5 原型对抗演练场边界（`internal/adversary/`）**：仅被顶层 `cmd/ouroboros-sim` 引用（无环 Import DAG，零第三方依赖、零 `os/exec`）；全部监听与回放严格限定于本地回环 **`127.0.0.1:0`**，永不对外发包、不可与 `-target` 混用；`Options.Validate()` 强检自定义场景 `<= 32 KiB` 且为合法 UTF-8、`Timeout` 钳位 `1s..120s`；日志取证前严格先停全部监听与 7 诱饵并执行 `store.Close()` 阻塞排空 `logSink`（零数据竞态）；`-gauntlet-out` 复用 `os.Lstat` 拒绝符号链接与非普通文件并原子 `0644` 落盘；三格式输出强制 `NaN`/`±Inf` 钳位 0、剥离终端控制字符并转义 Markdown 单元格防注入。
- **`GET /control/attack-graph` 与 Console UI 纯 SVG 图谱边界（`internal/console/`）**：零新增跨包依赖、`internal/engine` 零新增锁；请求严格遵循 **405 → 400（`ForceQuery`/`IsAbs`/`RawPath`/`ContentLength`）→ `authorize` 401/403（鉴权前置，绝不泄露 ETag）→ 零 goroutine 固定窗口限流（默认 `120 req/10s`，超限 `429` + `Retry-After: 1`）→ `parseAttackGraphQuery` 强白名单校验（仅 `campaign` `[A-Za-z0-9._:-]{1,128}` 与无前导零 `max_nodes` `8..512`，默认 `128`，硬边上限 `1024`，零悬空边）→ 单次 `SnapshotSince` + 查询域弱 ETag `304`**；前端图谱严格遵守 `page.html` 零 `http://`/`https://`、零内联事件、零内联 `style`/`.style.*`、零 `innerHTML` 与禁 `<foreignObject>`/`<image>` 红线，100% 免疫恶意 UA/Path/VHost/JA4 XSS。
- **云密钥与控制面合成诱饵套件边界（`C6`: `internal/site/secrets_plane.go`）**：挂接于 `C5` 后、`D CustomLures` 前，与 `C4`、`C5` 及 4 套预设 12 条 `custom_lures` 零路由冲突；覆盖 12 条合成端点（Vault 6、Consul 3、etcd v3 3），**零用户输入反射、零真实后端调用、零 `os/exec`**；子路径强检 `1..128 B` / `1..6` 段并拒绝 `..`/`%2e`/`%2f`/`%5c`/`%00`/`%25`/`\` 穿越；etcd POST 严检 `<= 32 KiB` JSON 对象（`413`/`400`/`405`）与 `<= 256 B` Base64。
- **`ouroboros-edge` Per-IP 突发自动分流与 `ouroboros-bridge drift` 安全边界**：`BurstTracker` 零 `regexp`/零 `os/exec`/单扁平互斥锁/4096 O(1) LRU + 128 位 `bits.Mul64`、Allowlist 与 `alert-only` 免疫 + `Breaker` 熔断闸门；`bridge drift` 零 `internal/edge` 导入、`Lstat`/`SameFile` 拒符号链接、根 `/` 路径不计入覆盖率。
- **有线诱饵与容器 API 边界（LDAPv3 / Memcached / MySQL v10 / Docker & OCI / TLS JA4 / WebSocket / SMTP / Redis / PG / DNS / SSH）**：全部有线诱饵零 `internal/engine`/`regexp`/`os/exec`；LDAPv3 分配前拒 `0x80` 不定长（`32 KiB`, `MaxBERDepth=8`, `MaxBERElements=256`, 写返 `50`, StartTLS 返 `52`）；Memcached 分配前强检 `16 KiB` 拒二进制 `0x80`、纯内存黑洞零共享污染且 `ClientTag` 屏蔽令牌；MySQL 分配前强检 `32 KiB` 拒 `0xFFFFFF` 且 11 类写操作返 `1142 42000`；Docker/OCI 零真实容器零 Socket 零反射；TLS `WrapListener` 零阻塞 `Accept()`（`16 KiB`/`5s` peek、`0600` 私钥 + `clear`）；WebSocket 锁外 `Hijack()`（`8 KiB`/`16` 帧/`30s`）；SMTP `32 KiB` 零外发黑洞；DNS `512B` 反放大 + 栈位图防环 + 4096 桶 LRU；全部 **30 通道** 4 形态令牌锚定 32B 随机 `instanceSecret`。
- **部署安全与 OpSec 自检审计引擎防 SSRF / 零密钥回显边界（`internal/doctor/`）**：仅依赖 stdlib 与 `internal/{bridge,bundle,edge,federation,scene,tlsfp}`（零 `cmd/`、`engine`、`console`、`os/exec`）；全路径 `os.Lstat` + `os.SameFile` 拒符号链接；密钥全程 `defer clear(...)` + `redactSecret` 双重脱敏；`live_console_probe` 严限纯数字回环 IP（`127.0.0.0/8` 或 `::1` 防 SSRF/DNS Rebinding）、禁重定向/代理（`tr.Proxy = nil`）、核验 **60 族**与 `421`；未配置 `-bundle-file`/`-bundle-key-file` 时严格返回原 7 项，配置任一项时追加第 8 项 **`signed_bundle_audit`**（验证签名包 + 策略 + 可选场景 + `<24h` 轮换预警）。
- **24/7 有界日志轮转、Webhook 退避、Forge HAR 零密钥剥离与离线取证**：`logSink` `Lstat` 拒符号链接 + `0600` `O_EXCL`；Webhook 仅对网络错/`5xx` 最多重试 2 次；`forge` `harHeader` 省略 `value` 零密钥入库；`forensics` 纯 stdlib 叶包（`256 KiB/行`、`256 MiB` 上限、OWASP CSV 中和、**13 项 ATT&CK**）。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v6.0.0 在代码层将对外 HTTP/TLS 诱捕面、各协议监听面、联邦入站与签名包分发面、回环控制面及 Edge 管理面强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP / 云密钥面 C6 / Docker OCI C5 / WebSocket / AI 网关 / 云原生与迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | `StrictAuthority = false` 容忍任意 `Host`；HTTP/Container API/Vault/Consul/etcd 请求体上限 `32 KiB`；WebSocket 帧 `<= 8 KiB`、`<= 16` 帧、`30s` 硬寿命。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`。 |
| **原生 HTTPS/WSS + 被动 TLS JA4 诱捕面** | `ouroboros serve -tls-listen`（默认 `""` 关闭） | 先过 `server.limited`（128 槽）再过 `tlsfp.WrapListener` 返回真实 `*tls.Conn`（`MinVersion: TLS 1.2`, `h2`/`http/1.1`）；`MaxClientHelloBytes = 16 KiB`、`5s` peek 超时；PEM 私钥严格 `0600` 拒符号链接。 | 隔离 DMZ/蜜网直连或透传 TLS；生产可挂载经 `ouroboros doctor -tls-cert ... -tls-key ...` 审计通过的 `0600` PEM 证书。 |
| **SSH / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / SMTP 诱捕面** | `ouroboros serve -{ssh,redis,pg,mysql,ldap,memcached,smtp}-listen`（默认 `""` 关闭） | 纯 Go 零正则 TCP；均 `DefaultMaxConns = 64`（`1..512`）、分配前验长（`8 KiB`..`32 KiB`）；写操作全拒或纯内存黑洞吸收，零 `os/exec`、零外发中继、零反射。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产 SSH/数据库/目录/缓存/MTA 混用。 |
| **UDP DNS 外带金丝雀诱捕面** | `ouroboros serve -dns-listen`（默认 `""` 关闭） | 纯 Go RFC 1035 UDP；`512B` 反放大、栈位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速。 | 仅用于专用委派金丝雀子域（`*.oast.<domain>`），勿暴露为公网开放递归解析器。 |
| **多节点 HMAC 联邦入站与签名包分发面** | `ouroboros serve -fed-listen`（默认 `""` 关闭）+ 可选 `-bundle-file`/`-bundle-key-file` | 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest` 与 **`GET /federation/bundle`**；强制 `0600` 密钥、前置恒定时间 HMAC 鉴权（`±5m`，`401` 零 ETag 泄露）、`4096` Nonce Ring、无锁 `atomic.Pointer` 防回滚 `SIGHUP` 热重载。 | **严禁暴露至公网**；仅在私有 VPC/VPN 内网段互联并配白名单防火墙；可配独立 `-bundle-key-file` 隔离裁决与策略密钥。 |
| **回环观测、集群指挥面、攻击图谱、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081` 或 `off`） | `server.Local` 回环独占；`StrictAuthority = true`；连接槽 **`32`**；**Console UI v6.0 + 12 个强鉴权端点**（新增 `GET /control/cluster` 鉴权前置 + 弱 ETag `304`；保留 `GET /control/attack-graph` 鉴权前置 + `120 req/10s` 限流；可由 `ouroboros doctor -live-console` 自动化验证 **60 族**）。 | **严禁**通过端口映射、K8s Service 或公网代理暴露；远程访问须经 SSH 隧道或共享回环侧车。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`、`-tls-listen`、`-policy-url` 与 `-admin`（默认 `off`） | **远程签名策略防回滚热更新（`-policy-url`/`-policy-key-file`/`-policy-poll`，禁重定向、锁外拉取、Fail-Safe 保旧策略）** + Per-IP 突发自动分流（4096 LRU 0-alloc）+ 原生 TLS 终结 + 多诱饵池 `1..16` + L3/L4 Tarpit `<= 5s` + 原子热重载（零 `X-Ouroboros-*` 头）；`-admin` 回环独占暴露 `/edge/stats`、`/edge/metrics`（**20 族**）与 `/edge/reload`。 | `-console` 指向本机回环并配 `0600` `-key-file`；绝不对外暴露 `-admin`；首发建议 `-mode alert-only` 灰度。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 全部 14 份清单统一升级至 **`v6.0.0`**，维持无 Shell Distroless `nonroot`（`65532:65532`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`）、共享回环 Compose（`8081`/`8001` 永不对外映射）、硬化 `systemd`（`UMask=0077` + 轮转日志 + `ExecReload=/bin/kill -HUP $MAINPID`）与 K8s Pod Security `restricted`（`subPath` 避开 `..data` 符号链接 + RAM `emptyDir` `0600` 密钥 + 默认全拒 `NetworkPolicy`），并补充注释化的 v6.0.0 签名策略包发布与拉取参数示例；上线前与变更后均可串联运行 `ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor` + `ouroboros-sim -gauntlet` 完成端到端安全闸门验证，详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)。

---

## 3. 观测、集群指挥面、攻击图谱、核验、SSE、SOC 导出、OpenMetrics 鉴权、Console UI v6.0 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 12 个回环控制面接口）**：`GET /control/snapshot`、**`GET /control/cluster`（v6.0.0 新增：鉴权绝对前置零 ETag/状态泄露、禁 query/body `400`、弱 ETag `W/"cluster-v1-<16hex>"` `304`、零密钥/零原始包体泄露）**、`GET /control/attack-graph`（鉴权前置 + `120 req/10s` 限流 `429` + 查询域弱 ETag `304`）、`GET /control/signals?after=<uint64>`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`（全 **30 通道**）、`GET /control/export/stix21`、`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv`（OWASP 公式防护）、`GET /control/verdicts/stream`（`16 × 64` 槽，满载 `503`）、`GET /control/metrics`（原生 OpenMetrics，无 `ETag`）。
- **OpenMetrics 低基数安全红线（总计 80 族 / 86 序列）**：
  - `GET /control/metrics` 严格冻结 **60 个指标族、66 条固定时间序列**（仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 枚举带标签；只读投影端点 `/control/cluster` 与 `/control/attack-graph` 不增高基数指标族）；
  - `GET /edge/metrics` 严格限定 **20 个指标族、20 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 带标签；v6.0.0 新增 `ouroboros_edge_bundle_revision`、`ouroboros_edge_bundle_pulls_total`、`ouroboros_edge_bundle_rejections_total` 均无高基数标签）；
  - **严禁**任何高基数或敏感标签（禁止 `bundle_id`、`key_id`、`issuer`、`policy_url`、`peer_url`、Vault/Consul/etcd 键路径、BindDN、LDAP Filter、Memcached 键名/`ClientTag`、JA4、SNI、容器名、OCI 仓库名、MySQL 表名/SQL 文本、IP、`worker_id`、`campaign_id`、`token_id`、`origin_node_id`、`path`、`user_agent`、SMTP 邮箱/正文、AI Prompt、DNS `qname`、S3 key、Redis 键、密钥与动态纪元前缀）。
- **Console UI v6.0 严格 CSP 与纯 DOM / 纯 SVG XSS 免疫**：保持 `default-src 'none'; connect-src 'self'; script-src 'sha256-...'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` 零放松；`page.html` 绝对零 `http://`/`https://`、零内联事件、零内联 `style`；**`BEGIN/END ATTACK GRAPH MODULE`** 与 **`BEGIN/END CLUSTER PLANE MODULE`** 均受 `internal/console/console_test.go` 自动化静态审计，100% 通过 `createElementNS`/`createElement` + `.textContent` + `.replaceChildren()` + `addEventListener` 构建，严禁 `innerHTML`、`.style.*`、`<foreignObject>`、`<image>` 与内联事件处理器，彻底免疫恶意 Peer URL / Bundle Issuer / UA / Path / VHost / JA4 注入。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认严格取 TCP `RemoteAddr`，完全忽略 `X-Forwarded-For` / `X-Real-IP`。
- **受控反代模式（`-trust-proxy=true`）**：仅当流量经受信任的 `ouroboros-edge` / Nginx / Envoy 转发且无法绕过反代直连诱捕端口时开启。
- **TLS JA4 终止位置注意**：若希望 `ouroboros` 记录攻击者真实客户端的 TLS JA4 指纹，需让攻击流量直达 `ouroboros -tls-listen`（或四层 TCP 透传），若经 L7 反向代理终结 TLS，则 `ouroboros` 将只观察到反代客户端的 JA4（或使用明文 `-listen`）。
- **SSH / Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / SMTP / UDP DNS 监听面**：均直接取对端网络套接字 IP（自动解包 IPv4-in-IPv6），绝不信任 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **签名策略分发包（`internal/bundle`, v6.0.0）** | `MaxBundleBytes = 8 MiB`；密钥 `32..128 B`（磁盘 `<= 144 B`、`0600`、`Lstat`+`SameFile`）；严格 13 字段禁未知/重复/尾数据；先恒定时间 HMAC 再解严格无空白 Base64；`DefaultClockSkew = 30s` / `MaxClockSkew = 5m`；`StrictGreater` 防回滚；原子落盘拒覆写符号链接/目录。 | 免疫伪造包投毒、超大 Base64 OOM、回滚降级、重放过期策略、符号链接劫持与密钥明文泄露。 |
| **联邦签名包分发与集群指挥面（v6.0.0）** | `/federation/bundle` 强制前置 HMAC（`±5m`、`401` 零 ETag 泄露）、`<= 8 MiB`、无锁 CAS 防 `rev < cur.rev` 回滚、无锁 `peerStates`；`/control/cluster` 强制前置 `authorize`、禁 query/body、弱 ETag `304`、零密钥/零原包体、纯 DOM 安全渲染。 | 免疫 `defense-plan.json` 泄露、状态探测侧信道、锁竞争雪崩与集群界面 XSS。 |
| **Edge 远程签名策略拉取（`BundlePuller`, v6.0.0）** | `-policy-poll` `1s..24h`（默认 `30s`）、`FetchTimeout = 10s`、禁重定向 `ErrUseLastResponse`、有界读取 `<= 8 MiB`、无 ETag 静态源 SHA-256 静默去重、`StrictGreater` 拒收保旧策略；锁外网络 I/O、数据面 `ServeHTTP` 零锁读。 | 免疫分发源劫持/重定向 SSRF、超大响应 OOM、无 ETag 误报风暴与热更新中断在线流量。 |
| **HTTP 连接与 SSE 控制面限流** | 诱捕面连接槽 `128`（HTTP 与 TLS 各自独立）；Console 连接槽 `32`；SSE `16` 并发订阅 × `64` 缓冲槽（满载 `503`）。 | 限制文件描述符耗尽与慢消费者阻塞热路径。 |
| **Console 攻击拓扑图谱** | 鉴权前置；零 goroutine 固定窗口限流 `120 req/10s`（`429` + `Retry-After: 1`）；查询 `<= 512 B`、`campaign <= 128 B`、`max_nodes` `8..512`（默认 `128`）、硬边上限 `1024`、零悬空边；纯 SVG 零 `innerHTML`/`<foreignObject>`。 | 免疫未授权枚举、查询 DoS、图爆炸 OOM 与前端 XSS 注入。 |
| **自主攻击演练场（`internal/adversary`）** | 100% `127.0.0.1:0` 本地回环，禁与 `-target` 联用；场景 `<= 32 KiB`、超时钳位 `1s..120s`；`-gauntlet-out` `Lstat` 拒符号链接；先停网络与 `store.Close()` 排空日志再离线取证；NaN/Inf 与 Markdown 转义。 | 零外网风险、零数据竞态、零符号链接覆写与零 CI 报告注入。 |
| **云密钥控制面（C6）& Docker/OCI（C5）** | 12+8 条端点纯内存合成（零真实后端/容器、零 `os/exec`、零输入反射）；子路径强检拒 `..` 穿越；POST 请求体 `<= 32 KiB`（`413`/`400`/`405`）。 | 免疫路径穿越、超大 JSON OOM、载荷反射与越权命令执行。 |
| **`ouroboros-edge` 突发分流、多诱饵池与 Tarpit** | 侵入式 LRU 硬限 `MaxBurstTrackedIPs = 4096`（0 alloc）+ 128 位 `bits.Mul64`；Allowlist 与 `alert-only` 免疫；多诱饵 `1..16` 节点 + 5s 冷却故障转移；Tarpit `0..5s` 仅作用于 Stage 3 分流；`Breaker` 300s 0-alloc；`50ms` RPC 超时；`<= 64 KiB` body 重放。 | 免疫大流量 IP 扫库 OOM、共享 NAT 误伤业务、单诱饵宕机与锁嵌套死锁。 |
| **有线协议诱饵（LDAPv3/Memcached/MySQL/PG/Redis/SMTP/SSH/DNS）** | TCP 协议均 `MaxConns = 64` 分配前验长（`8 KiB`..`32 KiB`）；LDAPv3 拒 `0x80` 不定长（`MaxBERDepth = 8`）；Memcached `MaxValueBytes = 16 KiB` 拒 `0x80`；MySQL 拒 `0xFFFFFF`；SMTP `MaxDataBytes = 32 KiB` 零外发黑洞；DNS `512B` 反放大 + 4096 桶 LRU。 | 免疫帧长炸弹 OOM、深度递归、开放中继、反射放大与共享缓存投毒。 |
| **Doctor 审计引擎（`ouroboros doctor`）** | `Lstat` + `SameFile` 拒符号链接；密钥 `<= 132 B`（bundle 密钥 `<= 144 B`）+ `clear` 擦除；`live_console_probe` 仅纯数字回环 IP、禁重定向/代理、`5s` 超时、`<= 512 KiB` 响应（核验 **60 族** + `421`）；可选第 8 项 `signed_bundle_audit` `<24h` 轮换预警。 | 免疫 SSRF、DNS Rebinding、符号链接替换与密钥日志泄露。 |
| **原生 TLS JA4、WebSocket、24/7 日志轮转与联邦** | TLS `MaxClientHelloBytes = 16 KiB`、`5s` peek、`0600` 私钥；WS `8 KiB` / `16` 帧 / `30s`；日志轮转 `0..16` 备份 + `Lstat` + `0600` `O_EXCL`；Webhook 最多 2 次重试；联邦 `<= 256 KiB`、`±5m` + `4096` Nonce Ring、`8192/10m` 表、双重防风暴。 | 免疫 Slowloris、超大帧 OOM、磁盘爆满、符号链接覆写与联邦广播风暴。 |
| **离线编译器、取证与 OpenMetrics** | `bridge` 单源 `<= 16 MiB`、`drift` 零 `edge` 导入、`preflight` 8 项；`forge` `<= 4 MiB`、HAR 零密钥；`forensics` `256 KiB/行`、`256 MiB` 上限；OpenMetrics 严格锁死 `66`（Core）+ `20`（Edge）= **`86`** 条固定序列。 | 抵御超大输入 OOM、TOCTOU 符号链接劫持与 TSDB 基数爆炸。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 30 个 `func Fuzz*` 跨 20 个包）

v6.0.0 在所有解析不可信外部输入的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 **30/30 有测包**常规执行）：

- **签名策略/场景分发包 7 步验签与防篡改（`internal/bundle/fuzz_test.go`，1 个目标，v6.0.0 新增）**：**`FuzzBundleVerify`（Fuzz #29）**
- **边缘代理策略加载、RE2 编译、Per-IP 突发 LRU 跟踪器与远程签名包 Fail-Safe 热切换（`internal/edge/fuzz_test.go`，3 个目标，v6.0.0 新增 #30）**：`FuzzEdgePolicyLoad`、`FuzzEdgeBurstTracker`、**`FuzzEdgeBundleApply`（Fuzz #30）**
- **自主攻击演练场配置与计分卡三格式渲染（`internal/adversary/fuzz_test.go`，1 个目标）**：`FuzzAdversaryOptionsAndScorecard`
- **Console 攻击拓扑图谱查询强校验与有界投影（`internal/console/fuzz_test.go`，1 个目标）**：`FuzzConsoleAttackGraphQuery`
- **有界 GraphQL、S3 游标、AI 网关、WebSocket 帧、Docker/OCI 与云密钥控制面（`internal/site/fuzz_test.go`，6 个目标）**：`FuzzGraphQLParser`、`FuzzS3ContinuationCursor`、`FuzzAIGatewayRequest`、`FuzzWSFrameParser`、`FuzzContainerAPIRequest`、`FuzzSecretsPlaneRequest`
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

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联、离线取证、多节点联防、签名策略分发审计与边缘实时分流，Ouroboros 会记录攻击来源 IP、`User-Agent`、规范化 `vhost`、36 字节被动 TLS JA4 指纹（`ja4`）、请求方法/路径/查询串、截断清理后的载荷样本（`<= 512 B`）、Vault/Consul/etcd 路由类型、LDAPv3 `BindDN`/认证机制/检索过滤器（绝不记录明文密码）、Memcached `ClientTag`/敏感键/写键名（绝不将原始令牌写入 `ClientTag` 或落盘缓存值）、Docker/OCI 逃逸探测路径、WebSocket 会话升级事件、SSH HASSH、Redis 敏感键、PostgreSQL/MySQL SQL 摘要与敏感表、SMTP `HELO`/发件人与收件人/`VRFY`/`DataBytes`（绝不落盘邮件正文）、DNS `qname`/`exfil_label`、AI 网关/RAG 路由、签名包非敏感元数据（`bundle_id`/`revision`/`key_id`/`issuer`，绝不记录密钥或包体明文）、`epoch_lag` 及 **30 通道** HoneyToken 血缘。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 及其全部轮转备份默认以 `0600` 权限创建；请妥善保管日志、TLS 私钥、签名包 HMAC 密钥、联邦密钥、离线取证报告、Webhook 告警与 STIX/Sigma/IOC 导出。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、自主攻击演练验证、签名策略分发与漂移审计、部署安全自检、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现任何高风险安全问题（签名策略包验签绕过/回滚绕过/TOCTOU 符号链接竞争/密钥明文泄露、`/federation/bundle` 或 `/control/cluster` 鉴权前信息泄露、Console UI v6.0 集群面板或攻击图谱 DOM/SVG XSS、Edge `BundlePuller` 重定向 SSRF/Fail-Safe 破环/锁倒置、回环/Bearer/CSP 绕过、`internal/adversary` 越界外联、Vault/Consul/etcd 路径穿越/载荷反射、Edge `BurstTracker` 锁嵌套/Allowlist 误伤、Bridge `drift` 符号链接绕过、LDAPv3 BER 长度炸弹/Memcached 超大载荷/MySQL 写拦截绕过、Container API 反射、Doctor SSRF/DNS Rebinding/密钥回显、TLS `prefixConn` Slowloris、WebSocket 帧 OOM、日志轮转符号链接竞争、联邦验签/重放/风暴缺陷、SMTP 开放中继、Forge HAR 密钥泄露、OpenMetrics 高基数标签注入、DNS 放大、解析 panic 或有界 DoS 绕过），请**勿**在公开 Issue 披露细节或附上真实密钥/日志，请通过仓库 GitHub Security Advisories 私密提交版本、脱敏配置与最小复现步骤。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [签名策略分发包、集群指挥面与边缘防回滚热更新手册（v6.0.0）](docs/signed-bundles-and-cluster-plane.md)
- [自主攻击演练场与纯 SVG 攻击拓扑图谱手册（v5.3.0）](docs/adversarial-gauntlet-and-graph.md)
- [云密钥控制面、Edge 突发分流与 Bridge 漂移手册（v5.2.0）](docs/secrets-plane-and-drift.md)
- [数据面、目录/缓存与邮件凭据诱捕手册（Redis、PG、SMTP、LDAPv3 & Memcached）](docs/data-decoys.md)
- [MySQL v10、Docker/OCI 容器逃逸诱捕与 Doctor 部署自检手册](docs/mysql-container-and-doctor.md)
- [原生 TLS JA4、WebSocket 与 24/7 韧性运维手册](docs/tls-ja4-and-websocket.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及 13 项 ATT&CK 离线取证手册](docs/federation-and-forensics.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge v6.0.0）](docs/edge-proxy.md)
- [离线五格式场景编译器与语义 Diff 指南（ouroboros-forge v6.0.0）](docs/forge.md)
- [Bridge 策略编译器、签名分发、Drift 漂移审计与 Sim 演练场指南（v6.0.0）](docs/bridge.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [可观测性、Console UI v6.0、行业预设与生产编排手册（v6.0.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v6.0.0）](docs/benchmarks.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
