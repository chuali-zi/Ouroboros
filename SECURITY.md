# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v5.3.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐：集成自主攻击智能体 5 原型对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`，100% 本地回环与离线取证核验）、Console UI v5.3 纯 SVG 交互式 5 层攻击拓扑图谱（`GET /control/attack-graph` `ouroboros-graph-v1`，鉴权前置 + 120 req/10s 零 goroutine 限流 + 查询域 ETag/304 + 零 `http://`/零内联 `style`/零 `innerHTML` 严格 CSP）、云密钥与控制面合成诱饵套件（HashiCorp Vault / HashiCorp Consul / etcd v3 HTTP/JSON Gateway，12 端点、通道 `28..30`、MITRE `T1555.006`）、`ouroboros-edge` Per-IP 自适应侦察突发自动分流（4096 O(1) LRU + 128 位 `bits.Mul64` 精确滑窗，0 堆分配）、`ouroboros-bridge drift` 策略漂移与覆盖率 CI 审计（`ouroboros-drift-v1`）、纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵、Memcached ASCII 缓存诱饵、MySQL Protocol v10 线缆诱饵、Docker Engine & OCI Registry v2 容器逃逸诱捕面、部署安全与 OpSec 7 项自检审计引擎（`ouroboros doctor`）、原生 TLS JA4 被动指纹与纯 Go RFC 6455 WebSocket 双向诱捕、`GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 13 项 MITRE ATT&CK 映射引擎、跨协议数据面 / 目录 / 缓存 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、支持原生 TLS 终结与多诱饵高可用池的零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编译器、原生 77 族 OpenMetrics 可观测性与 CI/CD 基线回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v5.3.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **29/29 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：确保蜜罐、联邦节点、演练场与边缘代理本身绝不会演变为新的生产攻击跳板、容器逃逸宿主、开放邮件中继（Open Relay）、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. 欺骗面、演练场、攻击图谱、云密钥面、Edge 突发分流、Bridge 漂移、目录/缓存/数据库、Doctor、TLS JA4、WebSocket 与联邦网安全不变量

- **零真实业务后端、零真实云密钥库/控制面、零真实目录/缓存状态污染、零真实容器、零真实 LLM 推理与零生产凭据**：默认画像 **Helios Cloud Ops**、4 套行业预设及所有自定义场景（含 `ouroboros-forge` 与 `ouroboros-bridge` 编译产物，全路由及临时 TLS 证书、Vault/Consul/etcd 云密钥面、LDAPv3 目录、Memcached 缓存、MySQL v10、Docker/OCI 容器 API、WebSocket、`GET /mcp` SSE、AI 网关/RAG、SMTP、Redis/PostgreSQL/UDP DNS/Git/S3 输出零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 泄露）中的服务、节点、密钥、目录 Entry、缓存键、容器/镜像、邮件主机与账号、AI 模型/RAG 文档、Redis 键空间、PostgreSQL/MySQL 表行、DNS 记录、Git OID 与 S3 工件均由内存确定性合成。进程不连接任何真实 Vault/Consul/etcd 集群、目录/域控、缓存、数据库、容器 Daemon、MTA/邮件上游、上游递归 DNS、对象存储、Git 仓库、KMS、云厂商 API 或真实大模型推理服务。
- **自主攻击智能体 5 原型对抗演练场边界（`internal/adversary/`, v5.3.0 新增）**：仅被顶层 `cmd/ouroboros-sim` 引用（无环 Import DAG，零第三方依赖、零 `os/exec`）；全部监听与回放严格限定于本地回环 **`127.0.0.1:0`**，永不对外发包、不可与 `-target` 混用；`Options.Validate()` 强检自定义场景 `<= 32 KiB` 且为合法 UTF-8、`Timeout` 钳位 `1s..120s`；日志取证前严格先停全部监听与 7 诱饵并执行 `store.Close()` 阻塞排空 `logSink`（零数据竞态）；`-gauntlet-out` 复用 `os.Lstat` 拒绝符号链接与非普通文件并原子 `0644` 落盘；三格式输出强制 `NaN`/`±Inf` 钳位 0、剥离终端控制字符并转义 Markdown 单元格防注入。
- **`GET /control/attack-graph` 与 Console UI v5.3 纯 SVG 图谱边界（`internal/console/`, v5.3.0 新增）**：零新增跨包依赖、`internal/engine` 零新增锁；请求严格遵循 **405 → 400（`ForceQuery`/`IsAbs`/`RawPath`/`ContentLength`）→ `authorize` 401/403（鉴权前置，绝不泄露 ETag）→ 零 goroutine 固定窗口限流（默认 `120 req/10s`，超限 `429` + `Retry-After: 1`）→ `parseAttackGraphQuery` 强白名单校验（仅 `campaign` `[A-Za-z0-9._:-]{1,128}` 与无前导零 `max_nodes` `8..512`，默认 `128`，硬边上限 `1024`，零悬空边）→ 单次 `SnapshotSince` + 查询域弱 ETag `304`**；前端图谱严格遵守 `page.html` 零 `http://`/`https://`、零内联事件、零内联 `style`/`.style.*`、零 `innerHTML` 与禁 `<foreignObject>`/`<image>` 红线，100% 免疫恶意 UA/Path/VHost/JA4 XSS。
- **云密钥与控制面合成诱饵套件边界（`C6`: `internal/site/secrets_plane.go`, v5.2.0 新增）**：挂接于 `C5` 后、`D CustomLures` 前，与 `C4`（`ai_gateway.go`）、`C5`（`container_decoy.go`）及 4 套预设 12 条 `custom_lures` 零路由冲突；覆盖 12 条合成端点（Vault 6、Consul 3、etcd v3 3），**零用户输入反射、零真实后端调用、零 `os/exec`**；`hasSecretsPathAnomaly` 与 `validSecretsSubpath` 强检 `1..128 B` / `1..6` 段、ASCII `[A-Za-z0-9._-]` 并拒绝 `..`/`%2e`/`%2f`/`%5c`/`%00`/`%25`/`\` 穿越（越界返回 `400` + `MarkExploitProbe`）；etcd POST 端点严检 `<= 32 KiB` JSON 对象（超限 `413`、畸形 `400`、非 POST `405`）与可选 `<= 256 B` Base64 `key`/`range_end`；自定义画像 100% 品牌化零 5 禁词泄露。
- **`ouroboros-edge` Per-IP 突发自动分流安全不变量（`internal/edge/burst.go`, v5.2.0 新增）**：零 `regexp`、零 `os/exec`、单扁平 `sync.Mutex`（**严禁与 `Breaker.mu`/`Proxy.reloadMu`/`VerdictCache.mu` 嵌套**）；侵入式双向链表 O(1) LRU 硬上限 `MaxBurstTrackedIPs = 4096`（淘汰复用节点防 OOM，稳态 `0 allocs`）+ `math/bits.Mul64` 128 位精确双窗比较（零浮点误差、零 64 位溢出）；默认关闭（`-auto-divert-burst 0` 零开销）；Stage 1 Allowlist CIDR/IP 绝对免疫永不入桶、`-mode alert-only` 免疫、触发后强制通过 `Breaker.AllowDivert(clientIP)` 熔断闸门（熔断即 Fail-Open 回源）。
- **`ouroboros-bridge drift` 离线漂移审计安全边界（`internal/bridge/drift.go`, v5.2.0 新增）**：仅导入 Go stdlib 与 `internal/scene`（**严格零 `internal/edge` 导入**，保持无环 Import DAG）；对 `-plan`（`<= 8 MiB` 文件或目录）、`-scenario`（`<= 32 KiB` 并经 `scene.Compile` 强检）与 `-governance` 全程执行 `os.Lstat` 拒符号链接 + `os.SameFile` 防 TOCTOU 竞争替换 + UTF-8 校验；根路径 `"/"` 严禁计入高价值覆盖率防虚假 100% 误判。
- **纯 Go RFC 4511 LDAPv3 ASN.1 BER 企业目录诱饵安全边界（`internal/ldapdecoy/`）**：仅依赖 Go 1.22 stdlib 与 `internal/scene`（**严禁导入 `internal/engine`、`regexp`、`os/exec` 或第三方库**）；`ReadMessage` 分配前严格拒绝不定长 `0x80`（`ErrIndefiniteLength`）、保留长度 `0xFF`、`numOctets > 4` 与超 `MaxPacketBytes`（`32 KiB`）帧，递归深度严限 `MaxBERDepth = 8` 且单报文节点 `<= MaxBERElements = 256`、`MaxDNBytes = 512`、`MaxPasswordBytes = 4096`；全部目录写操作恒返 **`50 (insufficientAccessRights)`**，StartTLS 恒返 **`52 (unavailable)`**；`defer conn.Close()` 先于 `defer OnProbe` 注册消除竞态且零输入反射。
- **纯 Go Memcached ASCII 缓存诱饵安全边界（`internal/memcacheddecoy/`）**：仅依赖 Go 1.22 stdlib 与 `internal/scene`（**严禁导入 `internal/engine`、`regexp`、`os/exec` 或第三方库**）；`ReadCommand` 严限 `MaxLineBytes = 4096`、`MaxKeyBytes = 250`、`MaxKeysPerGet = 32` 并拒绝二进制协议魔数 `0x80`、`NUL` 与非法控制字符；存储命令在分配载荷缓冲前校验 `bytes <= MaxValueBytes`（`16 KiB`），写操作纯内存黑洞吸收永不污染共享状态；`ClientTag` 提取器强制屏蔽原始 HoneyToken 形态防遥测凭据泄露。
- **纯 Go MySQL Protocol v10 线缆诱饵安全边界（`internal/mysqldecoy/`）**：仅依赖 Go 1.22 stdlib 与 `internal/scene`；`ReadPacket` 分配前严格校验 24-bit LE 长度 `<= MaxPacketBytes`（`32 KiB`）并拒绝 `0xFFFFFF` 多包分片哨兵；纯词法零正则 SQL 路由拦截 11 类写操作、写 CTE 与 `INTO OUTFILE`/`DUMPFILE` 恒返 `1142 42000`；8 张敏感诱饵表仅返回确定性品牌化行并签发 `ChannelMySQL = 24`，严格零输入反射。
- **Docker Engine & OCI Registry v2 容器逃逸诱捕面边界（`internal/site/container_decoy.go`）**：挂接于 C5 路由位覆盖 8 条端点（含 `normPath == "/v2"`）；**零真实容器、零宿主 Docker Socket 访问、零 `os/exec`、零用户输入反射**；`POST /containers/create` 强检 `<= 32 KiB` JSON 对象（`413`/`400`/`405`），触发 `container_escape_attempt` + `AdvanceDepth` 并签发 `ChannelContainerAPI = 25`；`/v2/<repo>/tags/list` 严检 `1..128 B`、`1..4` 段拒 `..` 穿越。
- **部署安全与 OpSec 自检审计引擎防 SSRF / 零密钥回显边界（`internal/doctor/`）**：仅依赖 stdlib 与 `internal/{bridge,edge,federation,scene,tlsfp}`（零 `cmd/`、`engine`、`console`、`os/exec`）；所有文件读取经 `os.Lstat` + `os.SameFile` 拒绝符号链接；密钥检查全程 `defer clear(...)` 擦除内存缓冲并严禁在 `Detail` 回显密钥字节；`live_console_probe` 严限 `http`/`https`、经 `netip.ParseAddr` 强检**纯数字回环 IP（`127.0.0.0/8` 或 `::1` 防 SSRF 与 DNS Rebinding）**，关闭重定向与环境代理（`tr.Proxy = nil`），响应体硬限 `512 KiB` 并强验零密钥回显、**60 族** OpenMetrics 与伪造 `Host: evil.example` 返回 `421`。
- **纯 Go 原生 TLS JA4 与证书硬化边界（`internal/tlsfp/`）**：纯 Go 1.22 标准库无环叶包；`WrapListener.Accept()` O(1) 零 I/O 返回真实 `*tls.Conn` 免疫 Slowloris，首次 `Read()` 限定 `MaxClientHelloBytes = 16 KiB` 与 `5s` 超时；`GenerateEphemeralCert` 使用 ECDSA P-256（24h，严禁 5 词泄露）；`LoadCertFiles` 执行 `Lstat` + `SameFile` + 私钥 `0600` + `clear(keyPEM)`。
- **RFC 6455 WebSocket 双向诱捕与 `GET /mcp` SSE 边界（`internal/site/{ws,mcp}.go`）**：WebSocket 限定 `MaxWSFrameBytes = 8 KiB`（分配前拦截回 `1009`）、`MaxWSFrames = 16`、`WSIdleTimeout = 10s`、`WSMaxDuration = 30s`；`Hijack()` 严禁在 `Store.Execute` 持锁内执行；`GET /mcp` 仅当 `Accept` 含 `text/event-stream` 输出有界 3 帧 SSE。
- **24/7 有界日志自动轮转与 Webhook 退避边界（`internal/engine/sinks.go`）**：`OpenLogWriter` 与每次 `logSink.rotate()` 均调用 `os.Lstat` 拒绝活动文件及 `.1..N` 备份槽的任何符号链接，`0600` + `O_CREATE|O_EXCL|O_WRONLY` 创建新文件，单后台协程绝不与 `Store.mu` 嵌套锁；Webhook 仅对网络错/`5xx` 重试最多 2 次（`50ms`/`150ms`），`4xx` 不重试。
- **RFC 5321/4954 ESMTP/SMTP 凭据诱捕与零外发黑洞边界**：`internal/smtpdecoy` 零 `internal/engine`/`regexp`/`os/exec`；`MaxLineBytes = 2048` 拒 `\x00` 与裸 `\r`；`DATA` 零存储黑洞严限 `MaxDataBytes = 32 KiB`（永不外发/落盘）；`STARTTLS` 恒返 `454`。
- **Edge 多诱饵高可用池、原生 TLS 与 L3/L4 自适应 Tarpit 安全红线**：支持 `-tls-listen` 原生 HTTPS 终结、多诱饵池 `1..16` 节点（0-alloc Jump Consistent Hash + 5s 冷却故障转移，仅全死才 Fail-Open 回源）；`-tarpit-min`/`-tarpit-max` 硬上限 `5s`，绝不作用于 Allowlist、Virtual-Patch、正常回源、`alert-only` 或熔断降级流量，断连即刻取消。
- **Forge 五格式 HAR 1.2 零密钥剥离与 Bridge `-nodes` 零密钥拓扑边界**：`internal/forge` 零 `regexp`、`4 MiB` 上界，`harHeader` 省略 `value` 零真实凭据入库，`diff` 经 `Lstat` + `SameFile` 拒符号链接；`federation-mesh.json`（`<= 16` 节点）严禁包含真实密钥并经 8 项 `preflight` 强检。
- **合成内部 AI 网关 / RAG、多节点 HMAC 联邦与离线全链路取证边界**：AI 网关 `<= 32 KiB` 零推理零反射；`internal/federation` 纯 stdlib 叶包（`0600` 密钥、`<= 256 KiB`、`±5m` + 4096 Nonce Ring、8192/10m 合并表、双重防风暴）；`internal/forensics` 纯 stdlib 叶包（`Lstat`/`SameFile`、`256 KiB/行`、`256 MiB` 上限、OWASP CSV 中和、**13 项 ATT&CK**）。
- **UDP DNS、深度 Git/S3、Redis/PG、云 IMDS/K8s 与 30 通道 HoneyToken**：DNS `512B` 反放大 + 栈位图防环 + 4096 桶 LRU；Git/S3 仅 `GET`/`HEAD` 防 `..`；Redis/PG 零 `engine`/`regexp` 且 PG 写返 `42501`；全部 5 枚二进制严禁 `os/exec`；全部 **30 通道**（`1..30`，unknown=`31`）4 形态令牌均锚定本进程 32B 随机 `instanceSecret`。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v5.3.0 在代码层将对外 HTTP/TLS 诱捕面、各协议监听面、联邦入站面、回环控制面及 Edge 管理面强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP / 云密钥面 C6 / Docker OCI C5 / WebSocket / AI 网关 / 云原生与迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | `StrictAuthority = false` 容忍任意 `Host`；HTTP/Container API/Vault/Consul/etcd 请求体上限 `32 KiB`；WebSocket 帧 `<= 8 KiB`、`<= 16` 帧、`30s` 硬寿命。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`。 |
| **原生 HTTPS/WSS + 被动 TLS JA4 诱捕面** | `ouroboros serve -tls-listen`（默认 `""` 关闭） | 先过 `server.limited`（128 槽）再过 `tlsfp.WrapListener` 返回真实 `*tls.Conn`（`MinVersion: TLS 1.2`, `h2`/`http/1.1`）；`MaxClientHelloBytes = 16 KiB`、`5s` peek 超时；PEM 私钥严格 `0600` 拒符号链接。 | 隔离 DMZ/蜜网直连或透传 TLS；生产可挂载经 `ouroboros doctor -tls-cert ... -tls-key ...` 审计通过的 `0600` PEM 证书。 |
| **SSH HASSH 诱捕面** | `ouroboros serve -ssh-listen`（默认 `""` 关闭） | 纯 Go RFC 4253 TCP；`DefaultMaxConns = 64`（`1..512`）、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec`。 | 隔离于蜜网 VLAN / DMZ，切勿与运维管理 SSH 混用。 |
| **Redis RESP2/RESP3 诱捕面** | `ouroboros serve -redis-listen`（默认 `""` 关闭） | 纯 Go TCP；`DefaultMaxConns = 64`、`MaxCommands = 128`、`MaxTotalCommandBytes = 32 KiB`。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产 Redis 混用。 |
| **PostgreSQL v3.0 诱捕面** | `ouroboros serve -pg-listen`（默认 `""` 关闭） | 纯 Go TCP；`DefaultMaxConns = 64`、`MaxQueries = 64`、`MaxMessageBytes = 32 KiB`；写操作恒返 `42501`。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产数据库混用。 |
| **MySQL Protocol v10 诱捕面** | `ouroboros serve -mysql-listen`（默认 `""` 关闭） | 纯 Go TCP；`DefaultMaxConns = 64`（`1..512`）、`DefaultMaxQueries = 64`（`1..512`）、`MaxPacketBytes = 32 KiB`（拒 `0xFFFFFF`）；11 类写操作 + CTE + `INTO OUTFILE` 恒返 `1142 42000`。 | 仅在蜜网 VLAN / DMZ 隔离部署（如 `:3306`），切勿与生产 MySQL 混用。 |
| **RFC 4511 LDAPv3 目录诱捕面** | `ouroboros serve -ldap-listen`（默认 `""` 关闭） | 纯 Go ASN.1 BER TCP；`DefaultMaxConns = 64`（`1..512`）、`DefaultMaxOps = 64`（`1..512`）、`MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`（拒 `0x80` 不定长）；写操作恒返 `50`，StartTLS 恒返 `52`。 | 仅在蜜网 VLAN / DMZ 隔离部署（如 `:3890`），切勿与企业域控或 OpenLDAP 混用。 |
| **Memcached ASCII 缓存诱捕面** | `ouroboros serve -memcached-listen`（默认 `""` 关闭） | 纯 Go ASCII TCP；`DefaultMaxConns = 64`（`1..512`）、`DefaultMaxCommands = 128`（`1..1024`）、`MaxLineBytes = 4096`、`MaxValueBytes = 16 KiB` 分配前拒超长与二进制 `0x80`；纯内存黑洞零共享状态污染。 | 仅在蜜网 VLAN / DMZ 隔离部署（如 `:11211`），切勿与生产缓存混用。 |
| **ESMTP/SMTP 凭据与零外发黑洞诱捕面** | `ouroboros serve -smtp-listen`（默认 `""` 关闭） | 纯 Go RFC 5321/4954 TCP；`DefaultMaxConns = 64`、`MaxCommands = 64`、`MaxLineBytes = 2048`、`MaxDataBytes = 32 KiB` 零存储黑洞（永不外发/落盘）。 | 隔离于蜜网 VLAN / DMZ（如 `:2525`），切勿与生产邮件 MTA 混用。 |
| **UDP DNS 外带金丝雀诱捕面** | `ouroboros serve -dns-listen`（默认 `""` 关闭） | 纯 Go RFC 1035 UDP；`512B` 反放大、栈位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速。 | 仅用于专用委派金丝雀子域（`*.oast.<domain>`），勿暴露为公网开放递归解析器。 |
| **多节点 HMAC 联邦入站面** | `ouroboros serve -fed-listen`（默认 `""` 关闭） | 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest`；强制 `0600` `-fed-key-file`、恒定时间验签、`±5m` + 4096 Nonce Ring。 | **严禁暴露至公网**；仅在私有 VPC/VPN 内网段互联并配白名单防火墙。 |
| **回环观测、攻击图谱、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081` 或 `off`） | `server.Local` 回环独占；`StrictAuthority = true`；连接槽 **`32`**；Console UI v5.3 + **11 强鉴权端点**（新增 `GET /control/attack-graph` 鉴权前置 + `120 req/10s` 限流；可由 `ouroboros doctor -live-console` 自动化验证 **60 族**）。 | **严禁**通过端口映射、K8s Service 或公网代理暴露；远程访问须经 SSH 隧道或共享回环侧车。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`、`-tls-listen` 与 `-admin`（默认 `off`） | Per-IP 突发自动分流（4096 LRU 0-alloc + Allowlist 免疫 + Breaker Fail-Open）+ 原生 TLS 终结（`0600` 私钥强检）+ 多诱饵池 `1..16` + L3/L4 Tarpit `<= 5s` + 原子热重载（零 `X-Ouroboros-*` 头）；`-admin` 回环独占暴露 `/edge/stats`、`/edge/metrics`（**17 族**）与 `/edge/reload`。 | `-console` 指向本机回环并配 `0600` `-key-file`；绝不对外暴露 `-admin`；首发建议 `-mode alert-only` 灰度。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 全部升级至 **`v5.3.0`**，维持无 Shell Distroless `nonroot`（`65532:65532`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`）、共享回环 Compose（`8081`/`8001` 永不对外映射）、硬化 `systemd`（`UMask=0077` + 轮转日志 + `ExecReload=/bin/kill -HUP $MAINPID`）与 K8s Pod Security `restricted`（`subPath` 避开 `..data` 符号链接 + RAM `emptyDir` `0600` 密钥 + 默认全拒 `NetworkPolicy`）；上线前与变更后均可串联运行 `ouroboros-bridge drift` + `ouroboros doctor` + `ouroboros-sim -gauntlet` 完成端到端安全闸门验证，详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)。

---

## 3. 观测、攻击图谱、核验、SSE、SOC 导出、OpenMetrics 鉴权、Console UI v5.3 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 11 个回环控制面接口）**：`GET /control/snapshot`、**`GET /control/attack-graph`（v5.3.0 新增：鉴权绝对前置零 ETag 泄露、零 goroutine `120 req/10s` 限流 `429`、参数强白名单校验 `400`、查询域弱 ETag `304`）**、`GET /control/signals?after=<uint64>`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`（全 **30 通道**）、`GET /control/export/stix21`、`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv`（OWASP 公式防护）、`GET /control/verdicts/stream`（`16 × 64` 槽，满载 `503`）、`GET /control/metrics`（原生 OpenMetrics，无 `ETag`）。
- **OpenMetrics 低基数安全红线（总计 77 族 / 83 序列，v5.3.0 保持冻结零破坏）**：
  - `GET /control/metrics` 严格限定 **60 个指标族、66 条固定时间序列**（仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 枚举带标签；只读投影端点 `/control/attack-graph` 遵循与其他控制台端点一致的规范，不增高基数指标族）；
  - `GET /edge/metrics` 严格限定 **17 个指标族、17 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 带标签）；
  - **严禁**任何高基数或敏感标签（禁止 Vault/Consul/etcd 键路径、BindDN、LDAP Filter、Memcached 键名/`ClientTag`、JA4、SNI、容器名、OCI 仓库名、MySQL 表名/SQL 文本、IP、`worker_id`、`campaign_id`、`token_id`、`origin_node_id`、`path`、`user_agent`、SMTP 邮箱/正文、AI Prompt、DNS `qname`、S3 key、Redis 键、密钥与动态纪元前缀）。
- **Console UI v5.3 严格 CSP 与纯 SVG XSS 免疫**：保持 `default-src 'none'; connect-src 'self'; script-src 'sha256-...'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` 零放松；`page.html` 绝对零 `http://`/`https://`（`<svg id="attackGraphSvg">` 遵循 HTML5 原生 SVG 命名空间不写 `xmlns`）、零内联事件、零内联 `style`；纯 SVG 攻击拓扑图谱与右侧节点详情抽屉 100% 通过 `createElementNS`/`createElement` + `.textContent` + `.replaceChildren()` 构建，严禁 `innerHTML`、`.style.*`、`<foreignObject>` 与 `<image>`，彻底免疫恶意 UA/Path/VHost/JA4 注入。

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
| **HTTP 连接与 SSE 控制面限流** | 诱捕面连接槽 `128`（HTTP 与 TLS 各自独立）；Console 连接槽 `32`；SSE `16` 并发订阅 × `64` 缓冲槽（满载 `503`）。 | 限制文件描述符耗尽与慢消费者阻塞热路径。 |
| **Console 攻击拓扑图谱（v5.3.0）** | 鉴权前置；零 goroutine 固定窗口限流 `120 req/10s`（`429` + `Retry-After: 1`）；查询 `<= 512 B`、`campaign <= 128 B`、`max_nodes` `8..512`（默认 `128`）、硬边上限 `1024`、零悬空边；纯 SVG 零 `innerHTML`/`<foreignObject>`。 | 免疫未授权枚举、查询 DoS、图爆炸 OOM 与前端 XSS 注入。 |
| **自主攻击演练场（`internal/adversary`, v5.3.0）** | 100% `127.0.0.1:0` 本地回环，禁与 `-target` 联用；场景 `<= 32 KiB`、超时钳位 `1s..120s`；`-gauntlet-out` `Lstat` 拒符号链接；先停网络与 `store.Close()` 排空日志再离线取证；NaN/Inf 与 Markdown 转义。 | 零外网风险、零数据竞态、零符号链接覆写与零 CI 报告注入。 |
| **云密钥与控制面合成诱饵（C6, v5.2.0）** | 12 端点纯内存合成（零真实 Vault/Consul/etcd、零 `os/exec`、零输入反射）；子路径 `<= 128 B` / `<= 6` 段拒 `..` 及编码穿越；etcd POST `<= 32 KiB`（`413`/`400`/`405`）且 Base64 `key`/`range_end <= 256 B`。 | 免疫路径穿越、超大 JSON OOM、载荷反射与越权命令执行。 |
| **`ouroboros-edge` Per-IP 突发自动分流（v5.2.0）** | 默认关闭（`-auto-divert-burst 0`）；侵入式 LRU 硬限 `MaxBurstTrackedIPs = 4096`（淘汰复用节点 0 alloc）；128 位 `bits.Mul64` 零溢出；Allowlist 与 `alert-only` 免疫；强制经 `Breaker.AllowDivert` Fail-Open 兜底。 | 免疫大流量 IP 扫库导致的内存暴涨、共享 NAT 误伤业务与锁嵌套死锁。 |
| **`ouroboros-bridge drift` 离线审计（v5.2.0）** | 零 `internal/edge` 导入；`os.Lstat` + `os.SameFile` 拒符号链接；`defense-plan.json <= 8 MiB`、`scenario.json <= 32 KiB` 强检；根 `/` 规则不计覆盖。 | 免疫符号链接逃逸、大文件 OOM 与宽泛根规则掩盖覆盖缺口。 |
| **RFC 4511 LDAPv3 诱饵（`-ldap-listen`）** | `DefaultMaxConns = 64`（`1..512`）、`DefaultMaxOps = 64`（`1..512`）、`MaxPacketBytes = 32 KiB`、`MaxBERDepth = 8`、`MaxBERElements = 256`、`MaxDNBytes = 512`、`MaxPasswordBytes = 4096`（拒 `0x80` 不定长与 `numOctets > 4`）；写操作恒返 `50`、StartTLS 返 `52`。 | 免疫 ASN.1 BER 长度炸弹 OOM、深度递归栈溢出、目录写入篡改与慢速连接占槽。 |
| **Memcached ASCII 诱饵（`-memcached-listen`）** | `DefaultMaxConns = 64`（`1..512`）、`DefaultMaxCommands = 128`（`1..1024`）、`MaxLineBytes = 4096`、`MaxKeyBytes = 250`、`MaxKeysPerGet = 32`、`MaxValueBytes = 16 KiB`（分配前验长拒超大写与二进制 `0x80`）；纯内存黑洞零共享污染；`ClientTag` 严禁令牌泄露。 | 免疫大值写 OOM、流错位、共享缓存投毒与遥测凭据回显。 |
| **MySQL v10 协议诱饵（`-mysql-listen`）** | `DefaultMaxConns = 64`（`1..512`）、`DefaultMaxQueries = 64`（`1..512`）、`MaxPacketBytes = 32 KiB`（分配前验长拒 `0xFFFFFF`）、`IdleTimeout = 15s` / `ConnMaxDuration = 60s`、`MaxConnectAttrs = 32`；11 类写操作/CTE/`INTO OUTFILE` 拒 `1142 42000`。 | 免疫多包分片/超大帧 OOM、ReDoS、写篡改与慢速连接占槽。 |
| **Docker Engine & OCI Registry v2（C5）** | `POST /containers/create` `<= 32 KiB` JSON 对象（`413`/`400`/`405`）；`/v2/<repo>/tags/list` `<= 128 B` / `<= 4` 段拒 `..`；零真实容器、零 `os/exec`、零反射。 | 免疫容器逃逸载荷执行、路径穿越与大包 OOM。 |
| **Doctor 审计引擎（`ouroboros doctor`）** | `Lstat` + `SameFile` 拒符号链接；密钥 `<= 132 B` + `clear` 擦除；`live_console_probe` 仅纯数字回环 IP、禁重定向/代理、`5s` 超时、`<= 512 KiB` 响应（核验 **60 族** + `421`）。 | 免疫 SSRF、DNS Rebinding、符号链接替换与密钥日志泄露。 |
| **原生 TLS JA4 与证书边界（`-tls-listen`）** | `MaxClientHelloBytes = 16 KiB`、`DefaultHandshakePeekTimeout = 5s`、`MaxCertFileBytes = 256 KiB`、私钥 `0600` + `Lstat`/`SameFile`；`Accept()` 零 I/O。 | 免疫 Slowloris 阻塞 Accept 循环、超大 ClientHello OOM 与私钥权限泄露。 |
| **RFC 6455 WebSocket & `GET /mcp` SSE** | `MaxWSFrameBytes = 8 KiB`（分配前拦截回 `1009`）、`MaxWSFrames = 16`、`WSIdleTimeout = 10s`、`WSMaxDuration = 30s`；`GET /mcp` SSE 仅 3 帧立即关闭。 | 免疫 WebSocket 超大帧 OOM、未掩码协议攻击与长连接槽耗尽。 |
| **24/7 日志轮转与 Webhook 重试** | `-log-max-backups` `0..16`（默认 `3`）、`Lstat` 禁符号链接 + `0600` `O_EXCL`；Webhook 最多重试 2 次（`50ms`/`150ms`），`webhookDrainMax = 2s`。 | 防止 24/7 长期运行磁盘爆满、符号链接覆写与停机挂起。 |
| **多节点 HMAC 联邦硬边界（`-fed-listen`）** | 连接槽 `32`；正文 `<= 256 KiB`（`413`）；批大小 `1..64`；`±5m` + `4096` Nonce Ring；`8192` 条 / `10m` 表；队列 `1024`；`MaxPeers = 32`；禁重定向。 | 免疫伪造信封、重放洪水、表膨胀与广播风暴。 |
| **ESMTP/SMTP 凭据与黑洞边界（`-smtp-listen`）** | `DefaultMaxConns = 64`（`1..512`）；`MaxCommands = 64`（`1..512`）；`IdleTimeout = 15s` / `ConnMaxDuration = 60s`；`MaxLineBytes = 2048`（拒裸 CR/NUL）；`MaxDataBytes = 32 KiB` 零存储黑洞（超限 `552` 断连）。 | 免疫 SMTP Smuggling、超大邮件 OOM 与开放中继风险。 |
| **合成 AI 网关 / RAG & 离线取证硬边界** | AI 网关 `<= 32 KiB`（`413`）零推理零反射；取证 `256 KiB/行`、`256 MiB` 上限、`4096` 战役、`8192` IOC、`Lstat` 禁符号链接。 | 杜绝 Prompt Injection、DoW、超大归档 OOM 与符号链接越界。 |
| **UDP DNS / 深度 Git & S3 / SSH / Redis / PG** | DNS `512B` 反放大 + 栈位图 + `4096` 桶 LRU；Git/S3 仅 `GET`/`HEAD` 防 `..`；TCP 协议均 `MaxConns = 64` 分配前验长；PG 写返 `42501`。 | 免疫反射放大、指针死循环、二进制帧 OOM 与 ReDoS。 |
| **离线编译器、`governance.json`、`-nodes` 与 `preflight`** | `bridge` 单源 `<= 16 MiB`（`Lstat` 拒符号链接）、`-nodes <= 16` 零真实密钥、`preflight` 8 项；`forge` 单源 `<= 4 MiB`、HAR 零密钥剥离、`diff` `Lstat` + `<= 32 KiB`；`sim` `-baseline-out`/`-compare`/`-gauntlet-out` `Lstat` + `<= 4 MiB`。 | 抵御超大输入 OOM、TOCTOU 符号链接劫持与凭据泄露。 |
| **`ouroboros-edge` 多诱饵池、Tarpit、热重载与 Fail-Open** | 策略 `<= 8 MiB`（拒符号链接，RE2 `<= 512 B`）；多诱饵 `1..16` 节点 + 5s 冷却故障转移；Tarpit `0..5s` 仅作用于 Stage 3 分流；`Breaker` 300s 0-alloc；`50ms` RPC 超时；`<= 64 KiB` body 重放。 | 单节点诱饵宕机不中断诱捕、全池不可用 100% Fail-Open 回源，正常业务零 Tarpit 影响。 |
| **战役、`OrgMesh`、`EpochWindow` 与 OpenMetrics** | `-campaigns` 默认 `256`（`1..4096`）；每战役 `64` Worker / `16` VHost / `8` JA4 / `256` 令牌 / `256` 变更环；OpenMetrics 严格锁死 `66`（Core）+ `17`（Edge）= **`83`** 条固定序列。 | 杜绝内存无界膨胀与 TSDB 基数爆炸。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 28 个 `func Fuzz*` 跨 19 个包）

v5.3.0 在所有解析不可信外部输入的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 **29/29 有测包**常规执行）：

- **自主攻击演练场配置与计分卡三格式渲染（`internal/adversary/fuzz_test.go`，1 个目标，v5.3.0 新增）**：**`FuzzAdversaryOptionsAndScorecard`（Fuzz #27）**
- **Console 攻击拓扑图谱查询强校验与有界投影（`internal/console/fuzz_test.go`，1 个目标，v5.3.0 新增）**：**`FuzzConsoleAttackGraphQuery`（Fuzz #28）**
- **边缘代理策略加载、RE2 编译与 Per-IP 突发 LRU 跟踪器（`internal/edge/fuzz_test.go`，2 个目标）**：`FuzzEdgePolicyLoad`、`FuzzEdgeBurstTracker`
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
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `deploy/systemd/`（`MemoryMax` / `CPUQuota` + 全套硬化指令）或 `deploy/k8s/`（Pod Security `restricted` + `NetworkPolicy` + 资源配额）限制进程总内存、CPU 与网络带宽，并在上线前运行 `ouroboros-bridge drift`、`ouroboros doctor` 与 `ouroboros-sim -gauntlet` 完成自动化核验。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联、离线取证、多节点联防与边缘实时分流，Ouroboros 会记录攻击来源 IP、`User-Agent`（含 `redis-client/*`、`pg-client/*`、`mysql-client/*`、`ldap-client/*`、`memcached-client/*`、`smtp-client/*`、`dns-client/*`）、规范化 `vhost`、36 字节被动 TLS JA4 指纹（`ja4`）、请求方法/路径/查询串、截断清理后的载荷样本（`<= 512 B`）、Vault/Consul/etcd 控制面路由类型（绝不反射输入载荷）、LDAPv3 `BindDN`/认证机制/检索 Base 与过滤器（绝不记录明文密码）、Memcached `ClientTag`/敏感键/写键名（绝不将原始令牌写入 `ClientTag` 或落盘缓存值）、Docker/OCI 逃逸探测路径（绝不创建容器或反射载荷）、WebSocket 会话升级事件（绝不落盘或反射客户端 WS 帧正文）、SSH HASSH、Redis 敏感键、PostgreSQL/MySQL SQL 摘要与敏感表、SMTP `HELO`/认证机制/发件人与收件人/`VRFY` 查询/`DataBytes`（绝不落盘或记录邮件正文）、DNS `qname`/`exfil_label`、AI 网关/RAG 路由与摩擦膨胀计数、`epoch_lag` 及 **30 通道** HoneyToken 血缘。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 及其全部轮转备份默认以 `0600` 权限创建；请妥善保管日志、TLS 私钥、离线取证报告、Webhook 告警、联邦密钥、STIX/Sigma/IOC 导出。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、自主攻击演练验证、策略漂移审计、部署安全自检、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现任何高风险安全问题（回环/Bearer/CSP 绕过、`/control/attack-graph` 鉴权前信息泄露/限流绕过/SVG XSS、`internal/adversary` 越界外联/符号链接竞争、Vault/Consul/etcd 路径穿越/载荷反射/路由劫持、Edge `BurstTracker` 锁嵌套/Allowlist 误伤/LRU 不变量破坏、Bridge `drift` 符号链接绕过、LDAPv3 BER 深度/长度炸弹 OOM 或写拦截绕过、Memcached 超大载荷/共享缓存污染/`ClientTag` 令牌泄露、MySQL 写拦截/分片包 OOM、Container API 反射/逃逸、Doctor SSRF/DNS Rebinding/密钥回显、TLS `prefixConn` Slowloris/证书权限/TOCTOU 绕过、WebSocket 帧解析 OOM/锁嵌套问题、日志轮转符号链接竞争、联邦验签/重放/风暴缺陷、SMTP 开放中继/Smuggling 绕过、Forge HAR 密钥泄露、Bridge `federation-mesh.json` 密钥嵌入绕过、Edge Tarpit 误作用于正常流量或 Fail-Open 破坏、OpenMetrics 高基数标签注入、DNS 放大、解析 panic 或有界 DoS 绕过），请**勿**在公开 Issue 披露细节或附上真实密钥/日志，请通过仓库 GitHub Security Advisories 私密提交版本、脱敏配置与最小复现步骤。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [自主攻击演练场与纯 SVG 攻击拓扑图谱手册（v5.3.0）](docs/adversarial-gauntlet-and-graph.md)
- [云密钥控制面、Edge 突发分流与 Bridge 漂移手册（v5.2.0）](docs/secrets-plane-and-drift.md)
- [数据面、目录/缓存与邮件凭据诱捕手册（Redis、PG、SMTP、LDAPv3 & Memcached）](docs/data-decoys.md)
- [MySQL v10、Docker/OCI 容器逃逸诱捕与 Doctor 部署自检手册](docs/mysql-container-and-doctor.md)
- [原生 TLS JA4、WebSocket 与 24/7 韧性运维手册](docs/tls-ja4-and-websocket.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及 13 项 ATT&CK 离线取证手册](docs/federation-and-forensics.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge v5.3.0）](docs/edge-proxy.md)
- [离线五格式场景编译器与语义 Diff 指南（ouroboros-forge v5.3.0）](docs/forge.md)
- [Bridge 策略编译器、Drift 漂移审计与 Sim 演练场指南（v5.3.0）](docs/bridge.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [可观测性、Console UI v5.3、行业预设与生产编排手册（v5.3.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v5.3.0）](docs/benchmarks.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
