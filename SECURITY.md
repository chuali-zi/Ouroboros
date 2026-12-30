# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v4.2.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的原生 TLS JA4 被动指纹与多协议动态目标主动防御循环蜜罐、纯 Go RFC 6455 WebSocket 双向诱捕与 `GET /mcp` Streamable HTTP SSE、24/7 有界日志自动轮转与 Webhook 退避重试、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 10 项 MITRE ATT&CK 映射引擎、跨协议数据面 / 邮件凭据黑洞与外带 DNS 金丝雀诱捕（Redis RESP2/RESP3、PostgreSQL v3.0 Wire、RFC 5321/4954 ESMTP/SMTP 与 RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线五格式场景编译器与语义 Diff、支持原生 TLS 终结与多诱饵高可用池的零停机热重载 Fail-Open 边缘代理、预渗透动态防御与联邦拓扑编译器、Console UI v4.2 态势平台、原生 68 族 OpenMetrics 可观测性与 CI/CD 基线回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v4.2.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **24/24 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：确保蜜罐、联邦节点与边缘代理本身绝不会演变为新的生产攻击跳板、开放邮件中继（Open Relay）、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. 欺骗面、TLS JA4、WebSocket、联邦网、离线取证、协议诱捕器、编译器与边缘代理安全不变量

- **零真实业务后端、零真实 LLM 推理与零生产凭据**：默认画像 **Helios Cloud Ops**、4 套行业预设及所有自定义场景（含 `ouroboros-forge` 与 `ouroboros-bridge` 编译产物，全路由及临时 TLS 证书、WebSocket、`GET /mcp` SSE、AI 网关/RAG、SMTP、Redis/PostgreSQL/UDP DNS/Git/S3 输出零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 泄露）中的服务、节点、密钥、邮件主机与账号、AI 模型/RAG 文档、Redis 键空间、PostgreSQL 表行、DNS 记录、Git OID 与 S3 工件均由内存确定性合成。进程不连接任何真实数据库、Redis、MTA/邮件上游、上游递归 DNS、对象存储、Git 仓库、KMS、云厂商 API 或真实大模型推理服务。
- **纯 Go 原生 TLS JA4 与证书硬化边界（`internal/tlsfp/`, v4.2.0 新增）**：`internal/tlsfp` 为纯 Go 1.22 标准库无环叶包（**严禁导入 `internal/*`、`regexp`、`os/exec` 或第三方库**）；`WrapListener.Accept()` O(1) 零 I/O 返回真实混凝土 `*tls.Conn` 免疫 Slowloris 阻塞 Accept 循环，首次 `Read()` 严格限定 `MaxClientHelloBytes = 16 KiB` 与 `DefaultHandshakePeekTimeout = 5s`，非 TLS 首字节立即原样回放不挂起；`GenerateEphemeralCert` 使用 ECDSA P-256（24h 有效期，Org 固定 `"Internal Services"`，CN 缺省 `"localhost"`，严禁出现 `ouroboros`/`helios`/`hlk`）；`LoadCertFiles` 严格执行 `os.Lstat` 禁符号链接与非普通文件、上限 `MaxCertFileBytes = 256 KiB`、`Open`+`Stat`+`os.SameFile` 防 TOCTOU、非 Windows 下私钥严格 `Perm() & 0077 == 0`（`0600`）且读完 `clear(keyPEM)` 清零内存。
- **RFC 6455 WebSocket 双向诱捕与 `GET /mcp` SSE 边界（`internal/site/{ws,mcp}.go`, v4.2.0 新增）**：WebSocket 严格限定 `MaxWSFrameBytes = 8 KiB`（分配前校验，超限回 Close `1009`）、`MaxWSFrames = 16`、`WSIdleTimeout = 10s`、`WSMaxDuration = 30s`；未掩码客户端帧、非零 RSV、非法/分片控制帧一律回 Close `1002` 并断开；`Hijack()` 与长连接帧循环严禁在 `Store.Execute` 持锁内执行，非 Upgrade 或非 `http.Hijacker` 优雅降级返回 `426 Upgrade Required`；回复 `session_ready` / `telemetry_ack` 严格零用户输入反射；`GET /mcp` 仅当 `Accept` 含 `text/event-stream` 时输出有界 3 帧 SSE 随即收束，不长时间占槽，其余非 `POST` 严格保持 `405 Allow: POST`。
- **24/7 有界日志自动轮转与 Webhook 退避边界（`internal/engine/sinks.go`, v4.2.0 新增）**：`OpenLogWriter` 与每次 `logSink.rotate()` 均调用 `os.Lstat` 拒绝活动文件及 `.1..N` 备份槽的任何符号链接或非普通文件，`0600` 属主独占权限 + `O_CREATE|O_EXCL|O_WRONLY` 创建新文件，全部轮转仅在单后台协程完成绝不与 `Store.mu` 嵌套锁；Webhook 仅对网络错/`5xx` 重试最多 2 次（`50ms`/`150ms`），`4xx` 不重试，全部等待受 `stopCtx` 与 `webhookDrainMax = 2s` 约束绝不阻塞停机。
- **RFC 5321/4954 ESMTP/SMTP 凭据诱捕与零外发黑洞边界**：`internal/smtpdecoy` **严禁导入 `internal/engine`、`regexp`、`os/exec` 或任何第三方库**；`ReadLine` 强制 `MaxLineBytes = 2048` 并拒绝 `\x00`、裸 `\r`（防御 SMTP Smuggling）、C0 控制字节与非法 UTF-8；`DATA` 采用零存储状态机 `readDataBlackhole` 严格限制 `MaxDataBytes = 32 KiB`（超限即刻返 `552 5.3.4` 并断开，**绝不缓存正文、绝不落盘、绝不向外部发信或 DNS MX 查询**）；`STARTTLS` 恒返 `454` 引导降级；`defer conn.Close()` 先于 `defer OnProbe` 注册杜绝竞态。
- **Edge 多诱饵高可用池、原生 TLS 与 L3/L4 自适应 Tarpit 安全红线**：`ouroboros-edge` 支持 `-tls-listen` 原生 HTTPS 终结（复用 `tlsfp.LoadCertFiles` `0600`/TOCTOU 或临时证书），多诱饵池严格限定 `1..16` 节点（`MaxDecoyPoolSize = 16`），采用无锁 0-alloc Jump Consistent Hash 与 5s 无锁冷却环序故障转移，仅在全池诱饵不可用时才 Fail-Open 回源；`-tarpit-min`/`-tarpit-max` 硬上限 `5s`（`MaxTarpitDuration`），**绝不作用于 Stage 1 Allowlist、Stage 2 Virtual-Patch、Stage 4 正常回源、`alert-only` 模式或 Breaker 熔断降级流量**，且客户端断连经 `select <-r.Context().Done()` 即刻释放协程不再转发上游。
- **Forge 五格式 HAR 1.2 零密钥剥离与 `diff` 防符号链接边界**：`internal/forge/parse.go` 全程零 `regexp`、`4 MiB` 上界；`ParseHAR` 严格剥离 URL Query、Fragment、Userinfo，结构体 `harHeader` 刻意省略 `value` 字段，仅凭头名推断认证元数据，保证**零真实生产 Token/Cookie/API Key 进入 `Spec` 或 `scenario.json`**；`ouroboros-forge diff` 经 `os.Lstat` + `os.SameFile` 拒绝符号链接并双边强制 `scene.Compile()` 校验。
- **Bridge `-nodes` 零密钥拓扑清单与 8 项 `preflight` 边界**：`federation-mesh.json`（`ouroboros-mesh-v1`、`<= 16` 节点）严禁包含任何真实密钥字节，`ValidateFederationMeshBytes` 拒绝 13 类敏感密钥键名并强检无重名节点、无端口冲突、无自环、全互联闭环与 SHA-256 一致性。
- **合成内部 AI 网关 / 企业 RAG 零推理零反射边界**：`internal/site/ai_gateway.go`（5 条路由）强制 `<= 32 KiB` 请求体硬上限（超限返回 `413`），绝不调用任何真实 LLM、绝不反射用户输入（模型与集合严格白名单），免疫 Prompt Injection 反控与防御侧 DoW。
- **多节点 HMAC 威胁裁决联邦防伪造、防重放与防广播风暴边界**：`internal/federation` 为纯 Go 1.22 标准库无环叶包；`LoadKeyFile` 强制 `Lstat` + `SameFile` + `mode & 0177 == 0`（`0600`/`0400`）与 `32..128 B`；入站 `POST /federation/ingest` 强制 `<= 256 KiB`、`hmac.Equal` 恒定时间验签、`±5m` + 4096 槽 Nonce Ring（`409`）、8192/10m 有界合并表；出站禁重定向，并由 `Store` 与 `Hub` 双重阻止远端裁决二次转发或自回环。
- **离线全链路取证引擎安全边界**：`internal/forensics` 为纯 Go 1.22 标准库无环叶包（零 `internal/*`、`os/exec`、`time.Now()`）；`AnalyzeFile` 与 `atomicWriteFile` 经 `Lstat` + `SameFile` 拒符号链接读/写；流式解析严守 `256 KiB/行`、`256 MiB` 上限、`4096` 战役上界、`8192` IOC 上界与 `256` 单战役时间线上界；Markdown/Sigma YAML/IOC CSV 分别执行控制字符转义、`yamlQuote` 与 OWASP 公式中和。
- **纯 Go RFC 1035 UDP DNS 反放大与零依赖边界**：`internal/dnsdecoy` 零 `internal/engine`/`regexp`/`os/exec`；强制 `12 <= len(pkt) <= 512` 且响应 `<= 512 B`；非标准/响应/超频包静默丢弃，畸形包仅回 12B `FORMERR`，`ANY`/`AXFR`/`IXFR` 恒返 `NOTIMP`；栈 `[8]uint64` 位图防环 + 4096 桶 LRU 限速；合成 IP 限定 RFC 5737/1918/3849。
- **深度 Git/S3 迷宫、Redis/PG 数据面、云 IMDS/K8s 与 `DiagWorkflow` 边界**：`labyrinth.go` 仅 `GET`/`HEAD` 防 `..` 穿越与零反射；`redisdecoy`/`pgdecoy` 零 `internal/engine`/`regexp` 且 PG 写操作恒返 `42501`；云 IMDS/K8s 绝不访问 `169.254.169.254` 或真实 K8s API；全部 5 枚二进制严禁 `os/exec`；绝不实施 Hack-Back。
- **23 通道多形态与纪元轮转 HoneyToken 严格作用域隔离**：所有 4 形态（`bearer`、`jwt`、`api_key`、`cookie`）与 **23 通道**（`1..23`，新增 **`23=websocket`**）诱饵令牌均锚定本进程 32 字节随机 `instanceSecret`，进程重启即失效。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v4.2.0 在代码层将对外 HTTP/TLS 诱捕面、各协议监听面、联邦入站面、回环控制面及 Edge 管理面强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP / WebSocket / AI 网关 / 云原生与迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | `StrictAuthority = false` 容忍任意 `Host`；HTTP 请求体上限 `32 KiB`；WebSocket 帧 `<= 8 KiB`、`<= 16` 帧、`30s` 硬寿命。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`。 |
| **原生 HTTPS/WSS + 被动 TLS JA4 诱捕面（v4.2.0）** | `ouroboros serve -tls-listen`（默认 `""` 关闭） | 先过 `server.limited`（128 槽）再过 `tlsfp.WrapListener` 返回真实 `*tls.Conn`（`MinVersion: TLS 1.2`, `h2`/`http/1.1`）；`MaxClientHelloBytes = 16 KiB`、`5s` peek 超时；PEM 私钥严格 `0600` 拒符号链接。 | 隔离 DMZ/蜜网直连或透传 TLS（需保留客户端原始 ClientHello 以捕获真实 JA4）；自签证书仅适用于靶场/内网，生产可挂载 `0600` PEM 证书。 |
| **SSH HASSH 诱捕面** | `ouroboros serve -ssh-listen`（默认 `""` 关闭） | 纯 Go RFC 4253 TCP；`DefaultMaxConns = 64`（`1..512`）、`MaxPacketBytes = 8 KiB`、零认证/Shell/`os/exec`。 | 隔离于蜜网 VLAN / DMZ，切勿与运维管理 SSH 混用。 |
| **Redis RESP2/RESP3 诱捕面** | `ouroboros serve -redis-listen`（默认 `""` 关闭） | 纯 Go TCP；`DefaultMaxConns = 64`、`MaxCommands = 128`、`MaxTotalCommandBytes = 32 KiB`。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产 Redis 混用。 |
| **PostgreSQL v3.0 诱捕面** | `ouroboros serve -pg-listen`（默认 `""` 关闭） | 纯 Go TCP；`DefaultMaxConns = 64`、`MaxQueries = 64`、`MaxMessageBytes = 32 KiB`；写操作恒返 `42501`。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产数据库混用。 |
| **ESMTP/SMTP 凭据与零外发黑洞诱捕面** | `ouroboros serve -smtp-listen`（默认 `""` 关闭） | 纯 Go RFC 5321/4954 TCP；`DefaultMaxConns = 64`（`1..512`）、`MaxCommands = 64`（`1..512`）、`MaxLineBytes = 2048`（防 Smuggling）、`MaxDataBytes = 32 KiB` 零存储黑洞（**永不外发、永不落盘**）。 | 隔离于蜜网 VLAN / DMZ（如 `:2525`），切勿与生产邮件 MTA 混用。 |
| **UDP DNS 外带金丝雀诱捕面** | `ouroboros serve -dns-listen`（默认 `""` 关闭） | 纯 Go RFC 1035 UDP；`512B` 反放大、栈位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速。 | 仅用于专用委派金丝雀子域（`*.oast.<domain>`），勿暴露为公网开放递归解析器。 |
| **多节点 HMAC 联邦入站面** | `ouroboros serve -fed-listen`（默认 `""` 关闭） | 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest`；强制 `0600` `-fed-key-file`、恒定时间验签、`±5m` + 4096 Nonce Ring。 | **严禁暴露至公网**；仅在私有 VPC/VPN 内网段互联并配白名单防火墙。 |
| **回环观测、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081` 或 `off`） | `server.Local` 回环独占；`StrictAuthority = true`；连接槽 **`32`**；Console UI v4.2 + 10 强鉴权端点。 | **严禁**通过端口映射、K8s Service 或公网代理暴露；远程访问须经 SSH 隧道或共享回环侧车。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`、`-tls-listen` 与 `-admin`（默认 `off`） | 原生 TLS 终结（`0600` 私钥强检）+ 多诱饵池 `1..16` + L3/L4 Tarpit `<= 5s` + 原子热重载（零 `X-Ouroboros-*` 头）；`-admin` 回环独占暴露 `/edge/stats`、`/edge/metrics`（15 族）与 `/edge/reload`。 | `-console` 指向本机回环并配 `0600` `-key-file`；绝不对外暴露 `-admin`；首发建议 `-mode alert-only` 灰度。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 全部升级至 **`v4.2.0`**，维持无 Shell Distroless `nonroot`（`65532:65532`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`）、共享回环 Compose（`8081`/`8001` 永不对外映射，预留 `-tls-listen` 与 `-log-max-bytes`/`-log-max-backups` 注释示例）、硬化 `systemd`（`UMask=0077` + 默认启用 `-log-max-bytes 52428800 -log-max-backups 5` + `ExecReload=/bin/kill -HUP $MAINPID`）与 K8s Pod Security `restricted`（`subPath` 避开 `..data` 符号链接 + RAM `emptyDir` `0600` 密钥 + 默认全拒 `NetworkPolicy`），详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)。

---

## 3. 观测、核验、SSE、SOC 导出、OpenMetrics 鉴权、Console UI v4.2 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 10 个回环控制面接口）**：`GET /control/snapshot`、`GET /control/signals?after=<uint64>`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`（全 **23 通道**）、`GET /control/export/stix21`（含 `x_ouroboros_ja4` 与 `"websocket-decoy"` 标签）、`GET /control/export/sigma`（Rule 3 含 `ws_decoy` 与 `selection_tls_ja4` `tls.ja4`）、`GET /control/export/iocs.json`（含 `type="ja4"` 与 `"websocket"` 协议）、`GET /control/export/iocs.csv`（OWASP 公式防护）、`GET /control/verdicts/stream`（`16 × 64` 槽，满载 `503`）、`GET /control/metrics`（原生 OpenMetrics，无 `ETag`）。
- **OpenMetrics 低基数安全红线（总计 68 族 / 74 序列）**：
  - `GET /control/metrics` 严格限定 **53 个指标族、59 条固定时间序列**（v4.2.0 末尾追加 `#51 ouroboros_tls_fingerprints_total`、`#52 ouroboros_websocket_sessions_total`、`#53 ouroboros_sink_log_rotations_total`；仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 枚举带标签）；
  - `GET /edge/metrics` 严格限定 **15 个指标族、15 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 带标签）；
  - **严禁**任何高基数或敏感标签（禁止 **JA4、SNI**、IP、`worker_id`、`campaign_id`、`token_id`、`origin_node_id`、`path`、`user_agent`、SMTP 邮箱/正文、AI Prompt、DNS `qname`、S3 key、Redis 键、SQL 文本、密钥与动态纪元前缀）。
- **Console UI v4.2 严格 CSP**：保持零外链 CDN、零内联事件处理器与 `script-src 'sha256-...'`；**11 格态势条**、战役 JA4 展示、日志轮转统计与 OpenMetrics 预览抽屉（**53 族 / 59 序列**）全部通过 `.textContent` 与 `Authorization: Bearer` 请求头安全交互。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认严格取 TCP `RemoteAddr`，完全忽略 `X-Forwarded-For` / `X-Real-IP`。
- **受控反代模式（`-trust-proxy=true`）**：仅当流量经受信任的 `ouroboros-edge` / Nginx / Envoy 转发且无法绕过反代直连诱捕端口时开启。
- **TLS JA4 终止位置注意**：若希望 `ouroboros` 记录攻击者真实客户端的 TLS JA4 指纹，需让攻击流量直达 `ouroboros -tls-listen`（或四层 TCP 透传），若经 L7 反向代理终结 TLS，则 `ouroboros` 将只观察到反代客户端的 JA4（或使用明文 `-listen`）。
- **SSH / Redis / PostgreSQL / SMTP / UDP DNS 监听面**：均直接取对端网络套接字 IP（自动解包 IPv4-in-IPv6），绝不信任 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **HTTP 连接与 SSE 控制面限流** | 诱捕面连接槽 `128`（HTTP 与 TLS 各自独立）；Console 连接槽 `32`；SSE `16` 并发订阅 × `64` 缓冲槽（满载 `503`）。 | 限制文件描述符耗尽与慢消费者阻塞热路径。 |
| **原生 TLS JA4 与证书边界（`-tls-listen`, v4.2.0）** | `MaxClientHelloBytes = 16 KiB`、`DefaultHandshakePeekTimeout = 5s`、`MaxCertFileBytes = 256 KiB`、私钥 `0600` + `Lstat`/`SameFile`；`Accept()` 零 I/O。 | 免疫 Slowloris 阻塞 Accept 循环、超大 ClientHello OOM 与私钥权限泄露。 |
| **RFC 6455 WebSocket & `GET /mcp` SSE（v4.2.0）** | `MaxWSFrameBytes = 8 KiB`（分配前拦截回 `1009`）、`MaxWSFrames = 16`、`WSIdleTimeout = 10s`、`WSMaxDuration = 30s`；`GET /mcp` SSE 仅 3 帧立即关闭。 | 免疫 WebSocket 超大帧 OOM、未掩码协议攻击与长连接槽耗尽。 |
| **24/7 日志轮转与 Webhook 重试（v4.2.0）** | `-log-max-backups` `0..16`（默认 `3`）、`Lstat` 禁符号链接 + `0600` `O_EXCL`；Webhook 最多重试 2 次（`50ms`/`150ms`），`webhookDrainMax = 2s`。 | 防止 24/7 长期运行磁盘爆满、符号链接覆写与停机挂起。 |
| **多节点 HMAC 联邦硬边界（`-fed-listen`）** | 连接槽 `32`；正文 `<= 256 KiB`（`413`）；批大小 `1..64`；`±5m` + `4096` Nonce Ring；`8192` 条 / `10m` 表；队列 `1024`；`MaxPeers = 32`；禁重定向。 | 免疫伪造信封、重放洪水、表膨胀与广播风暴。 |
| **ESMTP/SMTP 凭据与黑洞边界（`-smtp-listen`）** | `DefaultMaxConns = 64`（`1..512`）；`MaxCommands = 64`（`1..512`）；`IdleTimeout = 15s` / `ConnMaxDuration = 60s`；`MaxLineBytes = 2048`（拒裸 CR/NUL）；`MaxDataBytes = 32 KiB` 零存储黑洞（超限 `552` 断连）。 | 免疫 SMTP Smuggling、超大邮件 OOM 与开放中继风险。 |
| **合成 AI 网关 / RAG & 离线取证硬边界** | AI 网关 `<= 32 KiB`（`413`）零推理零反射；取证 `256 KiB/行`、`256 MiB` 上限、`4096` 战役、`8192` IOC、`Lstat` 禁符号链接。 | 杜绝 Prompt Injection、DoW、超大归档 OOM 与符号链接越界。 |
| **UDP DNS / 深度 Git & S3 / SSH / Redis / PG** | DNS `512B` 反放大 + 栈位图 + `4096` 桶 LRU；Git/S3 仅 `GET`/`HEAD` 防 `..`；TCP 协议均 `MaxConns = 64` 分配前验长；PG 写返 `42501`。 | 免疫反射放大、指针死循环、二进制帧 OOM 与 ReDoS。 |
| **离线编译器、`governance.json`、`-nodes` 与 `preflight`** | `bridge` 单源 `<= 16 MiB`（`Lstat` 拒符号链接）、`-nodes <= 16` 零真实密钥、`preflight` 8 项；`forge` 单源 `<= 4 MiB`、HAR 零密钥剥离、`diff` `Lstat` + `<= 32 KiB`；`sim` `-baseline-out`/`-compare` `Lstat` + `<= 4 MiB`。 | 抵御超大输入 OOM、TOCTOU 符号链接劫持与凭据泄露。 |
| **`ouroboros-edge` 多诱饵池、Tarpit、热重载与 Fail-Open** | 策略 `<= 8 MiB`（拒符号链接，RE2 `<= 512 B`）；多诱饵 `1..16` 节点 + 5s 冷却故障转移；Tarpit `0..5s` 仅作用于 Stage 3 分流；`Breaker` 300s 0-alloc；`50ms` RPC 超时；`<= 64 KiB` body 重放。 | 单节点诱饵宕机不中断诱捕、全池不可用 100% Fail-Open 回源，正常业务零 Tarpit 影响。 |
| **战役、`OrgMesh`、`EpochWindow` 与 OpenMetrics** | `-campaigns` 默认 `256`（`1..4096`）；每战役 `64` Worker / `16` VHost / `8` JA4 / `256` 令牌 / `256` 变更环；OpenMetrics 严格锁死 `59`（Core）+ `15`（Edge）= **`74`** 条固定序列。 | 杜绝内存无界膨胀与 TSDB 基数爆炸。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 20 个 `func Fuzz*` 跨 14 个包）

v4.2.0 在所有解析不可信外部输入的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 **24/24 有测包**常规执行）：

- **纯 Go TLS ClientHello JA4 解析（`internal/tlsfp/fuzz_test.go`，v4.2.0 新增，1 个目标）**：**`FuzzTLSClientHelloJA4`**
- **令牌与封闭配置解析（`internal/scene/fuzz_test.go`，3 个目标）**：`FuzzExtractRawToken`、`FuzzVerifyAnyToken`、`FuzzCompileScenario`
- **有界 GraphQL、S3 循环迷宫游标、合成 AI 网关与 RFC 6455 WebSocket 帧解析（`internal/site/fuzz_test.go`，v4.2.0 +1，共 4 个目标）**：`FuzzGraphQLParser`、`FuzzS3ContinuationCursor`、`FuzzAIGatewayRequest`、**`FuzzWSFrameParser`**
- **多节点 HMAC 联邦信封解析与防重放（`internal/federation/fuzz_test.go`，1 个目标）**：`FuzzFederationEnvelope`
- **离线取证双格式 JSONL/OCSF 流式解析（`internal/forensics/fuzz_test.go`，1 个目标）**：`FuzzForensicsIngest`
- **RFC 1035 UDP DNS 线缆与防环解析（`internal/dnsdecoy/fuzz_test.go`，1 个目标）**：`FuzzDNSWirePacket`
- **RFC 4253 二进制 SSH 解包与 HASSH（`internal/sshdecoy/fuzz_test.go`，1 个目标）**：`FuzzSSHReadPacketAndHASSH`
- **Redis RESP2/RESP3 有界解析器（`internal/redisdecoy/fuzz_test.go`，1 个目标）**：`FuzzRedisRESPParser`
- **PostgreSQL v3.0 线缆解析与词法 SQL 状态机（`internal/pgdecoy/fuzz_test.go`，1 个目标）**：`FuzzPGWireProtocol`
- **RFC 5321/4954 ESMTP/SMTP 线缆与零存储黑洞解析（`internal/smtpdecoy/fuzz_test.go`，1 个目标）**：`FuzzSMTPWireParser`
- **五格式场景离线解析与零密钥编译（`internal/forge/fuzz_test.go`，2 个目标）**：`FuzzForgeParseAuto`、`FuzzForgeParseHARAndAccessLog`
- **边缘代理策略加载与 RE2 编译（`internal/edge/fuzz_test.go`，1 个目标）**：`FuzzEdgePolicyLoad`
- **预渗透报告编译、OpSec 净化与 Nginx 配平（`internal/bridge/fuzz_test.go`，1 个目标）**：`FuzzBridgeCompileBundle`
- **封闭 Schema JSON 解码器（`internal/safejson/decode_test.go`，1 个目标）**：`FuzzDecodeReview`

> [!NOTE]
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `deploy/systemd/`（`MemoryMax` / `CPUQuota` + 全套硬化指令）或 `deploy/k8s/`（Pod Security `restricted` + `NetworkPolicy` + 资源配额）限制进程总内存、CPU 与网络带宽。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联、离线取证、多节点联防与边缘实时分流，Ouroboros 会记录攻击来源 IP、`User-Agent`（含 `redis-client/*`、`pg-client/*`、`smtp-client/*`、`dns-client/*`）、规范化 `vhost`、**36 字节被动 TLS JA4 指纹（`ja4`）**、请求方法/路径/查询串、截断清理后的载荷样本（`<= 512 B`）、WebSocket 会话升级事件（**绝不落盘或反射客户端 WS 帧正文**）、SSH HASSH、Redis 敏感键、PostgreSQL SQL 摘要/敏感表、SMTP `HELO`/认证机制/发件人与收件人/`VRFY` 查询/`DataBytes`（**绝不落盘或记录邮件正文**）、DNS `qname`/`exfil_label`、AI 网关/RAG 路由与摩擦膨胀计数、`epoch_lag` 及 **23 通道** HoneyToken 血缘。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 及其全部轮转备份默认以 `0600` 权限创建；请妥善保管日志、TLS 私钥、离线取证报告、Webhook 告警、联邦密钥、STIX/Sigma/IOC 导出。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现任何高风险安全问题（回环/Bearer/CSP 绕过、TLS `prefixConn` Slowloris/证书权限/TOCTOU 绕过、WebSocket 帧解析 OOM/锁嵌套问题、日志轮转符号链接竞争、联邦验签/重放/风暴缺陷、SMTP 开放中继/Smuggling 绕过、Forge HAR 密钥泄露、Bridge `federation-mesh.json` 密钥嵌入绕过、Edge Tarpit 误作用于正常流量或 Fail-Open 破坏、OpenMetrics 高基数标签注入、DNS 放大、解析 panic 或有界 DoS 绕过），请**勿**在公开 Issue 披露细节或附上真实密钥/日志，请通过仓库 GitHub Security Advisories 私密提交版本、脱敏配置与最小复现步骤。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [原生 TLS JA4、WebSocket 与 24/7 韧性运维手册（v4.2.0）](docs/tls-ja4-and-websocket.md)
- [数据面与邮件凭据诱捕手册（Redis RESP、PostgreSQL Wire & SMTP）](docs/data-decoys.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及离线取证手册](docs/federation-and-forensics.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge v4.2.0）](docs/edge-proxy.md)
- [离线五格式场景编译器与语义 Diff 指南（ouroboros-forge v4.2.0）](docs/forge.md)
- [Bridge 策略编译器与 Sim 回归指南（v4.2.0）](docs/bridge.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [可观测性、Console UI v4.2、行业预设与生产编排手册（v4.2.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v4.2.0）](docs/benchmarks.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
