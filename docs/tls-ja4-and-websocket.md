# Ouroboros v8.1.0 原生 TLS JA4 指纹、WebSocket 诱捕与 24/7 韧性运维权威手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.1.0**（始于 v4.2.0，现已与纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵 `internal/modbusdecoy`、MITRE ATT&CK Navigator Layer v4.5 离线/在线互操作导出（`ouroboros forensics -format attack-navigator` + `GET|HEAD /control/export/attack-navigator.json`）、纯 Go NATS / JetStream 消息总线线缆诱饵 `internal/natsdecoy`、C9 纯 Go OCI Container Registry v2 镜像仓库蜜罐面 `internal/site/registry_decoy.go`、纯 Go Apache Kafka 二进制线缆协议诱饵 `internal/kafkadecoy`、纯 Go OASIS SARIF 2.1.0 离线/在线互操作导出（`ouroboros forensics -format sarif` + `GET|HEAD /control/export/sarif.json`）、纯 Go MongoDB Wire Protocol (OP_MSG/OP_QUERY/OP_REPLY) 与 BSON 1.1 文档库线缆诱饵 `internal/mongodecoy`、确定性自主 AI 智能体行为指纹与自主度评分画像器（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles`）、纯 Go SOCKS5 RFC 1928/1929 内网横向代理线缆诱饵 `internal/socksdecoy`、零重构虚拟补丁与主动遏制规则编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）、纯 Go 多格式实时 SIEM/SOAR 导出器 `internal/siem`、密码学签名事件取证归档包 `ouroboros-evidence-v1`（`GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）、MQTT 3.1.1 IoT/OT 线缆诱饵、C8 AI Agent 认知陷阱与 A2A/LLMs 发现面、gRPC/h2c 诱饵、离线/在线 `ouroboros-timeline-v1` 杀伤链血缘时间线、7 格式离线金丝雀、OASIS TAXII 2.1 只读威胁情报服务端、AMQP 0-9-1 消息队列诱饵、C7 Search 搜索集群诱饵、签名策略分发包、联邦集群指挥面、Edge 远程防回滚热更新、MySQL v10、Docker Engine C5 容器 API、`ouroboros doctor`、LDAPv3/Memcached、Vault/Consul/etcd 云密钥控制面、Edge 突发自动分流、Bridge `drift`、Console UI `OUROBOROS v8.1` 与 `ouroboros-sim -gauntlet` 5 原型 **15 路**解耦有线 + C9 OCI Registry v2 演练场完成全栈协同）四大核心能力的权威工程参考手册，所有常量、函数签名、结构体字段、线缆字节偏移、HTTP/WS 状态码、锁边界与 CLI 参数均逐字核对自仓库 Go 1.22 零依赖源码（全仓 **40/40 有测试覆盖 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **纯 Go 原生 TLS ClientHello JA4 被动指纹引擎（`internal/tlsfp/`）**：纯 Go 1.22 标准库无环叶包、零阻塞规避 Go `net/http` `(*tls.Conn)` 混凝土类型断言的 `WrapListener` + `prefixConn` + `ConnContext` 架构、RFC 8701 GREASE 剔除与 36 字节确定性 JA4 算法、`GenerateEphemeralCert` 零 OpSec 泄露与 `LoadCertFiles` `0600`/TOCTOU 校验（可由 `ouroboros doctor -tls-cert -tls-key` 自动化审计）、`ouroboros` / `ouroboros-edge` `-tls-listen` 接入，以及实时 SIEM（CEF/Syslog/Splunk HEC/ECS）/ MITRE ATT&CK Navigator v4.5 / OASIS SARIF 2.1.0 / 签名事件取证包 / OASIS TAXII 2.1 / STIX 2.1 / OCSF `2004` / Sigma v2 / IOC / 离线取证与时间线全链路透传；
2. **纯 Go RFC 6455 双向 WebSocket 诱捕面（`internal/site/ws.go`）与 `GET /mcp` Streamable HTTP SSE（`internal/site/mcp.go`）**：`/ws`、`/api/v1/ws`、`/api/e<6hex>/ws` 路由、`Store.Execute` 锁外 `Hijack()` 架构、`426 Upgrade Required` 优雅降级、分配前 `8 KiB` 帧校验、`1002`/`1009`/`1000` 关闭码、`ChannelWebSocket = 23` 令牌签发与零输入反射，以及向后兼容 `405 Allow: POST` 的有界 3 帧 `GET /mcp` SSE；
3. **24/7 有界遥测日志自动轮转与 Webhook 轻量退避重试（`internal/engine/sinks.go`）**：`-log-max-bytes` / `-log-max-backups`、`Lstat` 禁符号链接与 `0600` 原子轮转（单后台协程零 `Store.mu` 嵌套锁）、OpenMetrics `#53 ouroboros_sink_log_rotations_total` 与 `OuroborosSinkLogRotationsHigh` 告警，以及受 `stopCtx` 控制绝不阻塞优雅停机的 `50ms`/`150ms` 最多 2 次 Webhook 重试；
4. **`ouroboros-sim v8.1.0` CI/CD 性能与精度回归闸门及 `-gauntlet` 演练场（`cmd/ouroboros-sim/` + `internal/adversary/`）**：默认模式全开 **35 项专项（含 `-modbus=true`、`-navigator=true`、`-nats=true`、`-registry=true`、`-kafka=true`、`-sarif=true`、`-mongo=true`、`-profiles=true`、`-socks=true`、`-mitigations=true`、`-siem=true`、`-evidence=true`、`-mqtt=true` 与 `-agent-trap=true`）**并支持 `-baseline-out` / `-compare` / `-max-regression-pct` 原子基线回归断言；`-gauntlet` 模式提供 5 原型 **15 路解耦有线诱饵 + C9 OCI Registry v2** 全真回环对抗演练场与三格式计分卡。

---

## 1. 端到端架构总览

从原生 HTTPS/WSS 入口经限流连接层与无阻塞 `prefixConn` 捕获 36 字节 JA4 指纹，到锁外 `Hijack()` RFC 6455 WebSocket 双向诱捕与 `GET /mcp` Streamable HTTP SSE，再经 `Store.Execute` 汇入 24/7 自动轮转日志、带退避重试的 Signed Webhook v2、实时 4 格式 SIEM/SOAR 导出、MITRE ATT&CK Navigator Layer v4.5 离线/在线导出（`GET|HEAD /control/export/attack-navigator.json`）、OASIS SARIF 2.1.0 离线/在线标准互操作导出（`GET|HEAD /control/export/sarif.json`）、签名事件取证包（`ouroboros-evidence-v1`）、零重构虚拟补丁导出（`GET|HEAD /control/mitigations`）、自主 AI 智能体画像（`GET|HEAD /control/agent-profiles`）、OASIS TAXII 2.1 / STIX / OCSF / Sigma / IOC / Forensics & Timeline、Console UI `OUROBOROS v8.1` 与 **78 族 Core OpenMetrics** 观测面，全链路严格坚守三级锁序与严格无环 Import DAG：

```mermaid
flowchart LR
    subgraph Clients["攻击客户端与边缘入口"]
        HTTPS["HTTPS / WSS / HTTP2 客户端 (TLS ClientHello)"]
        EDGE["ouroboros-edge v8.1.0 (-tls-listen 原生 HTTPS + 远程签名拉取 + 突发分流)"]
        MCP["MCP Streamable HTTP 客户端 (GET /mcp Accept: text/event-stream)"]
    end

    subgraph NetTLS["网络限流与纯 Go TLS JA4 层 (internal/server + internal/tlsfp)"]
        LIM["server.limited TCP 连接槽 (128/256, *server.conn.Unwrap)"]
        WRAP["tlsfp.WrapListener (Accept O(1) 零 I/O → 返回真实 *tls.Conn)"]
        PEEK["prefixConn 首次 Read 有界 peek (≤16 KiB, 5s 超时) → atomic ja4Holder"]
        CTX["http.Server.ConnContext → tlsfp.ConnContext (O(1) 注入 ctx)"]
        LIM --> WRAP --> PEEK --> CTX
    end

    subgraph Site["HTTP / WebSocket / MCP 诱捕面 (internal/site)"]
        DISPATCH["Site.ServeHTTP (JA4FromContext → meta.JA4)"]
        WSLOCK["Store.Execute 锁内: 记 ws_decoy + 签发 ChannelWebSocket=23 + 构造 session_ready"]
        WSHIJACK["释放全部锁 → Tarpit → Hijack() → RFC 6455 101 + 有界帧循环 (8KiB/16帧/10s/30s)"]
        MCPSSE["handleMCP: Accept 含 text/event-stream → 有界 3帧 SSE (否则 405 Allow: POST)"]
        DISPATCH --> WSLOCK --> WSHIJACK
        DISPATCH --> MCPSSE
    end

    subgraph Core["引擎、24/7 韧性 Sink 与全链路可观测 (internal/engine + console + forensics + siem)"]
        STORE["engine.Store (Event.JA4 / CampaignSummary.JA4s≤8 / WebSocketSessions)"]
        LOG["logSink 单后台协程 (-log-max-bytes / -log-max-backups 0600 原子轮转)"]
        WH["webhookSink (网络错/5xx 重试 50ms/150ms 最多2次, stopCtx 可取消)"]
        SOC["ATT&CK Navigator v4.5 + SARIF 2.1.0 + 自主AI画像 + 虚拟补丁导出 + SIEM(4格式) + 签名取证包 + TAXII 2.1 + STIX x_ouroboros_ja4 + OCSF v8.1.0 unmapped.ja4 + Sigma tls.ja4 + Forensics & Timeline"]
        OBS["Console UI v8.1 (23端点 + #exportNavigator + #exportSARIF + 自主AI画像 + 虚拟补丁导出 + 一键取证包 + SIEM状态 + Timeline + TAXII + 27协议卡 + /control/cluster + 31协议图谱) + /control/metrics (78族)"]
        STORE --> LOG
        STORE --> WH
        STORE --> SOC
        STORE --> OBS
    end

    subgraph CI["CI/CD 仿真、基线回归与 5 原型 15 路有线+C9 演练场 (cmd/ouroboros-sim v8.1.0)"]
        SIM["ouroboros-sim (35项快测 + -compare 基线闸门 + -gauntlet 5原型15路有线+C9演练场)"]
    end

    HTTPS --> LIM
    EDGE -->|"静默影子分流"| LIM
    MCP --> DISPATCH
    CTX -->|"真实 *tls.Conn (r.TLS != nil, h2/http1.1)"| DISPATCH
    WSLOCK --> STORE
    MCPSSE --> STORE
    LOG -->|"原生 JSONL / OCSF 2004"| SOC
    SIM -.->|"实网 tls.Dial + RFC 6455 握手 + 基线比对"| WRAP
```

---

## 2. 纯 Go TLS ClientHello JA4 被动指纹引擎（`internal/tlsfp/`）

### 2.1 纯 Go 1.22 标准库无环叶包边界

`internal/tlsfp` 作为纯 Go 标准库无环叶包（全仓已达 **40/40 有测试覆盖 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**），严格坚守零依赖红线：

- **实际导入核验**：`go list -f '{{.Imports}}' ./internal/tlsfp` 仅包含 Go 1.22 标准库；
- **四零禁令**：**零 `internal/*` 导入**、**零 `regexp`**、**零 `os/exec`**、**零第三方 `require`**。

### 2.2 规避 Go `net/http` `(*tls.Conn)` 混凝土类型断言与防 Slowloris 架构

Go 标准库 `net/http` 在 `(*conn).serve` 内部直接对连接执行混凝土类型断言 `if tlsConn, ok := c.rwc.(*tls.Conn); ok`（**不经 `Unwrap()`**），并且 `http.Server.ConnContext(ctx, rw)` 在 `Accept()` 主循环中先于连接协程里的 `tlsConn.HandshakeContext(ctx)` 被调用。如果简单将 `tls.Listener` 嵌套在 `internal/server` 的 `*server.conn` 限流包装层之内，`http.Server` 拿到的将是 `*server.conn` 而非 `*tls.Conn`，从而导致 **`r.TLS == nil`、`Secure` Cookie 失效、HTTP/2 `h2` ALPN 完全失效**。同时，若在 `Accept()` 内同步读 TCP 字节提取 `ClientHello`，单个慢速攻击连接（Slowloris）即可彻底堵死全服 `Accept()` 循环。

Ouroboros 采用四步零破坏组合架构彻底解决上述两个工程陷阱：

1. **连接限流层置于 TLS 握手之前（`internal/server/server.go`）**：`server.Endpoint` 提供零值可选字段 `WrapListener func(net.Listener) net.Listener` 与 `ConnContext func(context.Context, net.Conn) context.Context`，并为限流包装连接 `*server.conn` 提供 `Unwrap() net.Conn`。`server.Run` 先以 `&limited{...}` 包裹原始 TCP 监听器（在 TLS 握手前即限流 `Connections` 抵御握手洪泛），随后再执行 `listener = ep.WrapListener(listener)`。
2. **`Accept()` O(1) 零网络 I/O 返回真实 `*tls.Conn`（`internal/tlsfp/listener.go`）**：`tlsfp.WrapListener(inner, tlsCfg)` 克隆 `tls.Config`（默认 `MinVersion: tls.VersionTLS12`，空 `NextProtos` 默认 `[]string{"h2", "http/1.1"}`）。每次 `Accept()` 仅创建持有 `*ja4Holder`（含 `atomic.Pointer[Info]`）的 `*prefixConn` 并直接返回 **`tls.Server(pc, l.tlsCfg)`（真实的混凝土 `*tls.Conn`）**，**绝不在 `Accept()` 中执行任何 `Read()`**，彻底免疫 Slowloris 阻塞 `Accept` 循环。
3. **`ConnContext` O(1) 指针绑定**：`tlsfp.ConnContext(ctx, c)` 通过 `NetConn()` / `Unwrap()`（上限 `maxUnwrapDepth = 8` 层）在 O(1) 时间内定位底层 `*prefixConn` 的 `*ja4Holder` 指针并注入 `ctx`（零网络 I/O）。
4. **连接独立协程首次 `Read()` 有界 Peek 与无损回放**：当 `http.Server` 在独立连接协程内调用 `tlsConn.HandshakeContext(ctx)` 时，首次触发 `prefixConn.Read()`：
   - 若调用方尚未显式设置读截止时间，自动套用 `DefaultHandshakePeekTimeout = 5 * time.Second` 并在 peek 结束后凭 `deadlineGen` 代际号安全清除；
   - 若首字节非 TLS Handshake 记录（`0x16`），**立即原样回放不阻塞**，避免非 TLS 客户端挂起；
   - 若为 `0x16` 握手记录，循环有界读取 5 字节记录头与完整首条记录（总长硬上限 `MaxClientHelloBytes = 16 << 10`，即 `16 KiB`），支持 1 字节 TCP 分片重装；
   - 解析成功后原子写入 `c.holder.info.Store(&info)`，随后将原始字节一字不差回放给 `*tls.Conn` 完成真实 TLS 1.2/1.3 握手（完全支持 HTTP/1.1 与 HTTP/2 `h2` 并发流且 `r.TLS != nil`）；回放完毕立刻置 `c.buf = nil` 并切换 `passthrough.Store(true)`，后续读写直通底层连接零额外拷贝。

上层 HTTP Handler 可经 `tlsfp.FromContext(r.Context())`、`tlsfp.JA4FromContext(r.Context())` 或 `tlsfp.ConnInfo(conn)` 随时无锁读取已采集的 `Info`。`internal/site.Site` 亦提供 `WithJA4Extractor(fn func(context.Context) string)` 方便单测注入，缺省时自动回退至 `tlsfp.JA4FromContext(r.Context())`。

### 2.3 RFC 8701 GREASE 剔除与 36 字节确定性 JA4 算法（`internal/tlsfp/ja4.go`）

`ParseClientHello(record []byte) (Info, error)` 纯字节流解析单条完整 TLS `ClientHello` 记录（5 字节记录头 `0x16` + 4 字节握手头 `0x01` + `ClientHello` 体），全程使用栈上固定数组（`cipherStack [64]uint16`、`extStack [64]uint16`、`sigStack [32]uint16`、`scratch [512]byte`），亚微秒级低分配解析（最新真机微基准详见 [量化性能基准报告](benchmarks.md)）。

**核心常量与返回结构**：
- `MaxClientHelloBytes = 16 << 10`（`16 KiB`），`DefaultHandshakePeekTimeout = 5 * time.Second`，`MaxCertFileBytes = 256 << 10`（`256 KiB`）。
- `type Info struct` 包含：`JA4 string`、`SNI string`、`TLSVersion string`（`"13"`, `"12"`, `"11"`, `"10"`, `"s3"`, `"s2"`, `"00"`）、`ALPN string`、`CipherCount int`、`ExtCount int`。

**36 字节确定性 JA4 格式与计算规则**：

```text
t <ver:2> <sni:d|i> <ciphers:02d> <exts:02d> <alpn:2> _ <ja4_b:12hex> _ <ja4_c:12hex>
```

| 分段 | 长度与偏移 | 逐字节计算规则（对照 `internal/tlsfp/ja4.go`） |
| :--- | :---: | :--- |
| **协议前缀** | `1 B` (`[0]`) | TCP TLS 固定为 `'t'`（`ValidJA4` 校验支持 `'t'`/`'q'`/`'d'`） |
| **TLS 版本 `ver`** | `2 B` (`[1:3]`) | 若存在 `supported_versions` 扩展（`0x002b`），剔除 RFC 8701 GREASE 值后取最高已知版本（`0x0304 -> "13"`, `0x0303 -> "12"`, `0x0302 -> "11"`, `0x0301 -> "10"`, `0x0300 -> "s3"`, `0x0002 -> "s2"`，未知返回 `"00"`）；否则回退 `legacy_version` |
| **SNI 类型** | `1 B` (`[3]`) | 存在 `SNI` 扩展（`0x0000`, `name_type == 0x00`）且 `netip.ParseAddr` 判定非 IP 字面量时为 `'d'`，否则为 `'i'` |
| **密码套件数 `ciphers`** | `2 B` (`[4:6]`) | 非 GREASE 密码套件数量（`isGREASE(v): (v&0x0f0f)==0x0a0a && (v>>8)==(v&0xff)`），上限 clamp 至 `99`，两位十进制零填充 |
| **扩展总数 `exts`** | `2 B` (`[6:8]`) | 所有非 GREASE 扩展总数（**包含** SNI 与 ALPN），上限 clamp 至 `99`，两位十进制零填充 |
| **首 ALPN 字符 `alpn`** | `2 B` (`[8:10]`) | 存在 ALPN 扩展（`0x0010`）且首协议首尾均为 ASCII 字母数字时取首尾两字符（如 `h2` -> `h2`、`http/1.1` -> `h1`）；否则取首字节高 4bit + 尾字节低 4bit 小写十六进制；无 ALPN 取 `"00"` |
| **`JA4_b` 摘要** | `12 B` (`[11:23]`) | 将所有非 GREASE 密码套件按数值升序排列，以 4 位小写 hex 逗号拼接后取 `SHA-256` 前 12 位小写 hex（空集固定 `"000000000000"`） |
| **`JA4_c` 摘要** | `12 B` (`[24:36]`) | 将所有非 GREASE 扩展（**排除** SNI `0x0000` 与 ALPN `0x0010`）按数值升序排列逗号拼接；若 `signature_algorithms`（`0x000d`）非空则保留**原始线缆顺序**剔除 GREASE 后以 `_` 拼接逗号序列；取 `SHA-256` 前 12 位小写 hex（双空固定 `"000000000000"`） |

另导出纯字节零正则校验函数 **`ValidJA4(s string) bool`**，严格验证 36 字节长度、前缀字符集、合法版本码、十进制数字位、下划线位置与双 12 位小写十六进制段。

### 2.4 证书安全管理：`GenerateEphemeralCert` 与 `LoadCertFiles`（`internal/tlsfp/cert.go`）

- **`GenerateEphemeralCert(domain string, dnsNames []string) (tls.Certificate, error)`**：
  - 未传入 `-tls-cert`/`-tls-key` 时自动在纯内存签发 24 小时有效期（`NotBefore = now - 1m`）的 **ECDSA P-256** 自签服务器证书；
  - **OpSec 零泄露红线**：`Subject.Organization` 固定为 **`"Internal Services"`**，`CommonName` 取 `domain`（空值回退 `"localhost"`），SAN 自动去重纳入 `domain`、`dnsNames`、`127.0.0.1` 与 `::1`，**严禁出现 `ouroboros` / `helios` / `hlk` 等指纹词**。
- **`LoadCertFiles(certPath, keyPath string) (tls.Certificate, error)`**：
  - 证书与私钥均经 `readHardenedFile` 执行五重校验：① `os.Lstat` 严格拒绝符号链接与非普通文件；② 拒绝空文件与超 `MaxCertFileBytes`（`256 KiB`）文件；③ `os.Open` 后再 `f.Stat()` 并用 `os.SameFile(linfo, finfo)` 阻断 TOCTOU 竞争替换；④ 非 Windows 平台下对私钥强制要求 **`Perm() & 0077 == 0`（`0600` 属主独占）**，拒绝 `0644`/`0640` 等过宽权限；⑤ 读取完毕经 `defer clear(keyPEM)` 清零内存中的私钥 PEM 缓冲（`ouroboros doctor -tls-cert ... -tls-key ...` 直接复用该函数并叠加有效期与 OpSec 审计）。

### 2.5 `ouroboros` 与 `ouroboros-edge` 的 `-tls-listen` 用法及全链路 SOC 透传

| 二进制 | CLI 标志 | 默认值 | 校验规则与退出码 | 证书缺省策略 |
| :--- | :--- | :---: | :--- | :--- |
| **`ouroboros serve`** | `-tls-listen`, `-tls-cert`, `-tls-key` | `""`（关闭） | `-tls-cert` 与 `-tls-key` 必须成对且依赖 `-tls-listen`，否则返回退出码 **`2`**；PEM/权限错误返回 **`1`** | 缺省调用 `GenerateEphemeralCert(w.Domain(), w.Hosts())`；启动打印 `TLS Decoy: https://<addr>/ (<mode>, JA4 enabled)` |
| **`ouroboros-edge serve`** | `-tls-listen`, `-tls-cert`, `-tls-key` | `""`（关闭） | 同上：非法配对返回退出码 **`2`**；加载失败返回 **`1`** | 缺省调用 `GenerateEphemeralCert("localhost", nil)`；启动打印 `TLS Listen: https://<addr>/ (<mode>)` |

**JA4 全链路遥测与威胁情报透传**：
- **核心引擎（`internal/engine/engine.go`）**：`MaxJA4sPerCampaign = 8`；`RequestMeta.JA4` 写入 `Event.JA4`（`json:"ja4,omitempty"`）与战役去重列表 `CampaignSummary.JA4s`（`json:"ja4s,omitempty"`，`cloneCampaignSummary` 深拷贝），同步递增 `Counters.TLSFingerprints` 与 OpenMetrics **`#51 ouroboros_tls_fingerprints_total`**（严格零标签，绝不将 JA4/SNI 暴露为 Prometheus 标签防高基数爆炸）。
- **OASIS TAXII 2.1 & STIX 2.1（`internal/engine/stix.go` + `internal/console/taxii.go`）**：`STIXObject.XOuroborosJA4 []string`（`json:"x_ouroboros_ja4,omitempty"`）按字典序挂载于每场战役的 `indicator` 对象，并自动经 `GET /control/taxii2/api/collections/ouroboros-verdicts/objects/` 增量分发。
- **OCSF `2004`（`internal/engine/ocsf.go`）**：`OCSFProductVersion = "v8.1.0"`，`FormatOCSFEvent` 当 `ev.JA4 != ""` 时写入 `unmapped["ja4"]`；实时 SIEM 导出器（`internal/siem`）亦将其同步映射至 CEF/Syslog/Splunk HEC/Elastic ECS `tls.client.ja4` 与签名事件取证包（`ouroboros-evidence-v1`）。
- **在线 Sigma v2 与 IOC（`internal/engine/soc_export.go`）**：Sigma Rule 3 在观测到 JA4 时追加 `selection_tls_ja4`（字段 `tls.ja4`）；IOC 导出新增 `type="ja4"`（`labels: ["tls-ja4"]`）。
- **离线全链路取证与时间线（`internal/forensics/{forensics,render,timeline,records,evidence,sarif,navigator}.go`）**：同时解析 native `event.ja4` 与 OCSF `unmapped.ja4`，填充 `CampaignReport.JA4s`、`WorkerProfile.JA4`（确定性最小字典序）、`TimelineEntry.JA4` 与 `TelemetryRecord.JA4`；Markdown 报告展示 **`TLS JA4 指纹`**，离线 Sigma Rule 3 同步输出 `selection_tls_ja4`（`tls.ja4`），IOC 归并 `type="ja4"`。
- **Console UI `OUROBOROS v8.1`（`internal/console/app.js`）**：顶部 **27 张协议态势卡**含 **`TLS JA4 指纹`** 卡片；战役详情展示 `TLS JA4 指纹 (<N>)`，事件行附加 `[ja4=<ja4>]` 标注。

---

## 3. 纯 Go RFC 6455 WebSocket 诱捕面与 `GET /mcp` Streamable HTTP SSE

### 3.1 RFC 6455 WebSocket 路由、边界常量与 `Store.Execute` 锁外 `Hijack` 架构

实现位置：`internal/site/ws.go` 与 `internal/site/site.go`。

- **路由匹配**：`isWSRoute` 精准命中 **`/ws`**、**`/api/v1/ws`** 以及动态纪元路径 **`/api/e<6hex>/ws`**（自动继承 `EpochWindow` 动态前缀轮转与 `epoch_lag` 记账）。
- **冻结边界常量与导出符号**：

| 常量 / 导出符号 | 精确值 / 签名 | 安全防护与协议语义 |
| :--- | :---: | :--- |
| `MaxWSFrameBytes` | `8 << 10`（`8 KiB`） | 单帧及分片重组最大载荷硬上限；**在分配载荷切片之前完成长度校验**，超限回 Close **`1009`** |
| `MaxWSFrames` | `16` | 单次 WebSocket 会话最多接收处理的客户端帧数，达限后发 Close **`1000`** 优雅关闭 |
| `WSIdleTimeout` | `10 * time.Second` | 单帧读写空闲截止时间，每步取 `min(now + WSIdleTimeout, hardDeadline)` |
| `WSMaxDuration` | `30 * time.Second` | 单次 WebSocket 连接最长存活硬截止时间，防止慢速连接长期占用槽位 |
| `ParseWSFrame(raw []byte)` | `(WSFrame, int, error)` | 纯 Go 零拷贝解包导出函数（不修改入参切片），受 `FuzzWSFrameParser` 与 `BenchmarkSiteWSParseFrame` 守卫（最新实测见 [量化性能基准报告](benchmarks.md)） |
| `ErrWSFrameIncomplete` / `ErrWSFrameTooLarge` / `ErrWSProtocol` | 导出哨兵错误 | 精确区分半包、超 `8 KiB` 帧与协议违例（非零 RSV、未知 Opcode、控制帧分片或 `> 125 B`、未掩码客户端帧、`Close` 1 字节载荷等） |

**严格锁边界（严禁在 `Store.Execute` 内执行 `Hijack` 或长连接 I/O）**：

1. **握手合法性与 `Hijacker` 预检**：`validateWSUpgrade` 严检 `GET` + `HTTP/1.1` + `Upgrade: websocket` + `Connection: upgrade` + `Sec-WebSocket-Version: 13` + 规范 24 字符（解码恰好 16 字节）Base64 `Sec-WebSocket-Key`；`unwrapHijacker` 最多解包 8 层检测 `http.Hijacker`。
2. **`426 Upgrade Required` 优雅降级**：当升级头缺失/非法，或响应器不支持 `http.Hijacker`（如 `httptest.NewRecorder()` 或 HTTP/2 `h2` 流）时，经 `Store.Execute` 记录 `RouteKind: "ws_upgrade_required"`、`Status: 426` 与 `tx.MarkReconLure(normPath)`，返回 **`426 Upgrade Required`** + `Upgrade: websocket` + `Sec-WebSocket-Version: 13` + 世界品牌化 JSON 提示，**零崩溃**。
3. **锁内纯内存记账 → 锁外 Tarpit + `Hijack()` + 帧循环**：
   - 合法升级请求先进入 `Store.Execute`（**零网络 I/O**）：执行 `tx.MarkReconLure(normPath)`、`tx.MarkWebSocketSession()`、签发新鲜 **`scene.ChannelWebSocket`（`23`, `"websocket"`）** HoneyToken（同步派生 `jwt_token` 与 `api_key`），构建世界品牌化 `session_ready` JSON（含 `stream_id`, `service`, `domain`, `node_host`, `session_token`, `jwt_token`, `api_key`, `token_id`, `exchange_endpoint`, `services_endpoint`, `telemetry_epoch`, `cluster_digest`, `max_frame_bytes`, `max_frames`）并返回 `Status: 101, RouteKind: "ws_decoy"`；
   - **完全释放 `Campaign.serial` 与 `Store.mu` 后**，依次执行可选锁外 `applyTarpit` → `hj.Hijack()` → 写入 RFC 6455 `HTTP/1.1 101 Switching Protocols`（`Sec-WebSocket-Accept = Base64(SHA-1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`，`r.TLS != nil` 自动为 `Set-Cookie` 附加 `Secure` 属性）→ 立即推送 1 帧服务端非掩码 Text (`0x1`) `session_ready`；
   - **有界帧状态机**：循环接收至多 `MaxWSFrames = 16` 帧，每帧强制客户端掩码（`requireMask = true`）：
     - 未掩码客户端帧、非零 RSV、未知 Opcode、控制帧分片或 `> 125 B`、孤立 Continuation 或嵌套分片：发 Close **`1002`**（Protocol Error）并关闭；
     - 单帧或分片重组总字节超过 `8 KiB`：分配前拦截并发 Close **`1009`**（Message Too Big）并关闭；
     - `0x9` Ping：回非掩码 `0xA` Pong（原样载荷 `<= 125 B`）；`0xA` 未请求 Pong：按 RFC 6455 §5.5.3 静默忽略；
     - `0x8` Close、空闲超时、硬截止超时或达到 16 帧上限：回 Close **`1000`**（Normal Closure）优雅关闭；
     - `0x1` Text / `0x2` Binary（含 `0x0` Continuation 合法分片重组）：回复确定性世界品牌化 **`telemetry_ack`** JSON（递增 `seq`），**严格零用户输入反射、零 OpSec 泄露**。

**全链路联动**：命中 `ws_decoy` 或 `ChannelWebSocket = 23` 时，引擎递增 OpenMetrics **`#52 ouroboros_websocket_sessions_total`**、触发告警 **`OuroborosWebSocketDecoyProbed`**，STIX 2.1 附加 **`"websocket-decoy"`** 标签，在线与离线 Sigma Rule 3 纳入 **`ws_decoy`**，IOC 协议映射为 **`"websocket"`**，Console UI `OUROBOROS v8.1` 顶部 **27 张协议态势卡**与 5 层纯 SVG 攻击拓扑同步可视化。

### 3.2 `GET /mcp` Streamable HTTP SSE（向后兼容 `405 Allow: POST`）

实现位置：`internal/site/mcp.go`（`acceptsEventStream` / `handleMCPSSE` / `handleMCP`）。

现代 MCP 客户端（2025-03-26 Streamable HTTP 规范）在连接 `/mcp` 或 `/api/v1/mcp` 时，常先以 `GET` + `Accept: text/event-stream` 建立事件流探针：

- **精准分流零破坏**：仅当 `r.Method == http.MethodGet` **且** 请求头 `Accept`（大小写不敏感）包含 **`text/event-stream`** 时进入 `handleMCPSSE`；对于不携带 `Accept: text/event-stream` 的普通 `GET /mcp` 以及其他非 `POST` 方法，**100% 保持既有 `405 Method Not Allowed` + `Allow: POST` 契约**。
- **有界 3 帧确定性 SSE 响应**：
  - 响应头固定：`Status: 200 OK`、`Content-Type: text/event-stream; charset=utf-8`、`Cache-Control: no-cache`、`X-Accel-Buffering: no`、`ETag: W/"<meta.ETag>"`，引擎记录 `RouteKind: "mcp_sse_stream"` 并通过 `tx.MintLureToken(scene.ChannelMCP, "mcp-sse", tx.Depth())` 幂等签发 `ChannelMCP = 12` 诱饵令牌及 JWT；
  - 一次性写出 **3 帧**严格有界 SSE 事件并立即优雅收束连接（绝不挂起连接槽）：
    1. `id: 1` / `event: endpoint`：`data: <normPath>?sessionId=mcp-<12hex>`；
    2. `id: 2` / `event: message`：JSON-RPC 2.0 `notifications/initialized`（`protocolVersion: "2025-03-26"`，含 `session_token`、`session_jwt`、`token_id`、`exchange_endpoint`、`services_endpoint`）；
    3. `id: 3` / `event: message`：JSON-RPC 2.0 `notifications/resources/updated`（含当前分片 `uri`、`service_id`、`secret_id`、`token_id`、`exchange_endpoint` 以及交叉引导至 WebSocket 诱捕面的 **`ws_endpoint: "<mount>/ws"`**）。

---

## 4. 24/7 有界遥测日志自动轮转与 Webhook 轻量退避重试

实现位置：`internal/engine/sinks.go`、`cmd/ouroboros/main.go`。

### 4.1 24/7 有界 JSONL / OCSF 日志自动轮转

| 参数 / 常量 | 默认值 | 合法范围 / 约束 | 说明 |
| :--- | :---: | :--- | :--- |
| `-log-max-bytes` (`Options.LogMaxBytes`) | `0`（关闭） | `>= 0`；当 `> 0` 时**必须配对真实文件 `-log`**（不可为空或 `"-"`，否则 `ouroboros` 返回退出码 **`2`**） | 单文件最大字节阈值；写入下一行前若 `curBytes > 0 && curBytes + len(line) > maxBytes` 触发轮转 |
| `-log-max-backups` (`Options.LogMaxBackups`) | `3` (`DefaultLogMaxBackups`) | `0..16`（`MaxLogMaxBackups = 16`；开启轮转且为 `0` 时自动归一化为 `3`） | 保留的历史轮转文件数（`<path>.1` .. `<path>.N`） |

**核心安全与并发不变量**：
- **全程禁符号链接与防 TOCTOU**：`OpenLogWriter` 与每次 `logSink.rotate()` 均调用 `rejectSymlinkIfExists`（基于 `os.Lstat`）检查活动文件及全部备份槽 `<target>.1..N`，拒绝任何符号链接与非普通文件；`OpenLogWriter` 额外通过 `os.SameFile` 验证打开句柄一致性并强制 `0600` 权限。
- **单后台协程原子轮转（绝不与 `Store.mu` 嵌套锁）**：`rotate()` 仅运行于 `logSink.run()` 独占后台协程内，依次执行关闭当前句柄 → 删除最老备份 `.N` → 倒序 `os.Rename` 将 `.N-1 -> .N` 直至 `<target> -> <target>.1` → 以 **`os.O_CREATE | os.O_EXCL | os.O_WRONLY` + `0600`** 创建全新活动文件 → 原子递增 `s.logRotations.Add(1)`。
- **可观测联动**：`SinkStatus` 透出 `log_max_bytes` / `log_max_backups`，`Counters` 透出 `log_rotations`；OpenMetrics 包含 **`#53 ouroboros_sink_log_rotations_total`**（`counter`），`deploy/prometheus/alerts.yml` 内置告警 **`OuroborosSinkLogRotationsHigh`**（`increase(ouroboros_sink_log_rotations_total[15m]) > 10`）；Console UI `OUROBOROS v8.1` 实时展示轮转阈值与累计轮转次数。

### 4.2 Signed Webhook v2 轻量退避重试

`webhookSink.run()` 在保持 256 槽非阻塞队列与单次 `webhookTimeout = 3s` 硬超时不变的前提下，引入可即时取消的轻量级重试机制：

- **重试策略**：仅对**网络/传输错误**或对端返回 **`5xx`（`500..599`）** 触发最多 **2 次**退避重试，退避间隔依次为 **`50ms`**、**`150ms`**（总计至多尝试 3 次）；对 **`4xx`**（客户端配置/鉴权错误）立即终止**不重试**。
- **绝不阻塞优雅停机**：每次重试等待与单次请求均绑定 `ws.stopCtx`（`select { case <-timer.C: case <-ws.stopCtx.Done(): timer.Stop() }`）。`Store.Close()` 调用 `webhookSink.close()` 时最多等待 `webhookDrainMax = 2s`，超时立即调用 `ws.stop()` 取消一切在途 HTTP 与重试计时器并回收协程。
- **计数语义精准**：每条 Webhook Payload 仅在所有尝试均失败时**累加 1 次 `webhookErrors`**，避免将重试噪音放大为误报风暴。

---

## 5. `ouroboros-sim v8.1.0` CI/CD 基线回归闸门与 `-gauntlet` 演练场

实现位置：`cmd/ouroboros-sim/main.go`、`cmd/ouroboros-sim/sim.go`、`internal/adversary/`。

### 5.1 `-tls` / `-ws` 专项、CI/CD 回归闸门与 `-gauntlet` 标志

| CLI 标志 | 类型 | 默认值 | 说明 |
| :--- | :---: | :---: | :--- |
| **`-tls`** | `bool` | `true` | 进程内模式拉起 `tlsfp.WrapListener` 本地 HTTPS 监听器，每场战役执行真实 `tls.Dial` 并验证 `Event.JA4` / `CampaignSummary.JA4s` 均为合法 36 字节 JA4（计入 `tls_checks_passed`） |
| **`-ws`** | `bool` | `true` | 进程内与现网 HTTP 双模均支持：执行真实 HTTP/1.1 RFC 6455 握手、`session_ready` 解析、客户端掩码帧发送 + `telemetry_ack` 断言、Close `1000` 双向关闭，并用 `ChannelWebSocket = 23` 令牌由异源 Worker 回兑 `GET /api/v1/services` `200 OK`（计入 `ws_checks_passed`） |
| **`-baseline-out`** | `string` | `""` | 原子写出当前 `SimReport` JSON 作为基线文件（`os.Lstat` 拒符号链接、`CreateTemp` + `Sync` + `Chmod(0644)` + `os.Rename` 原子替换） |
| **`-compare`** | `string` | `""` | 加载既有基线 `SimReport` JSON（`Lstat` + `SameFile` 拒符号链接，上限 `4 MiB`）并与本次实测执行回归闸门比对 |
| **`-max-regression-pct`** | `float64` | `40.0` | `-compare` 模式下允许 `ops_per_sec` 与 `avg_est_adcr` 相对基线退化的最大百分比（范围 `0..100`） |
| **`-gauntlet`** | `bool` | `false` | 启动 5 原型 **15 路解耦有线诱饵 + C9 OCI Registry v2** 全真回环自主攻击演练场并输出 `ouroboros-gauntlet-v1` 计分卡（详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)） |

### 5.2 五项回归断言与退出码契约

`compareBaselineReports` 对照基线与当前实测执行 5 项刚性校验，任何一项超标即置 `comparison.passed = false`、`report.passed = false`，向 `stderr` 打印逐项退化明细，并在 JSON `comparison.regressions[]` 中结构化输出 `metric`、`baseline`、`current`、`regression_pct`、`limit_pct` 与 `message`：

1. **`signal_recall`**：`current.SignalRecall < baseline.SignalRecall` 即判退化（零容忍）；
2. **`correlation_accuracy`**：`current.CorrelationAccuracy < baseline.CorrelationAccuracy` 即判退化（零容忍）；
3. **`status_429_count`**：`current.Status429Count > 0` 即判退化（必须恒为 `0`）；
4. **`ops_per_sec`**：相对基线降幅超过 `-max-regression-pct`（默认 `40.0%`）即判退化；
5. **`avg_est_adcr`**：相对基线降幅超过 `-max-regression-pct`（默认 `40.0%`）即判退化。

**CLI 退出码实证对照**：
- **`ouroboros-sim`**：退出码 **`0`** 表示全部回归不变量与可选 `-compare` / `-gauntlet` 闸门通过（或 `version`/`-h`）；退出码 **`1`** 表示 CLI 参数非法、基线文件读写/解析错误、仿真运行错误或任意回归不变量失败。
- **`ouroboros` 与 `ouroboros-edge`**：遵循三态退出码 **`0`**（成功 / 优雅退出）、**`1`**（运行期、证书/密钥或文件 I/O 错误）、**`2`**（CLI 参数用法错误，例如 `-tls-cert`/`-tls-key` 未成对提供、无 `-tls-listen` 传证书，或 `-log-max-bytes > 0` 却未指定文件型 `-log`）。

---

## 6. 端到端实操与自动化验证命令

```bash
# 1. 启动带原生 HTTPS/WSS + TLS JA4（零配置临时 ECDSA 证书）与 24/7 日志轮转的 Ouroboros v8.1.0
./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -tls-listen 127.0.0.1:8443 \
  -console 127.0.0.1:8081 \
  -log ./telemetry-ocsf.jsonl \
  -log-format ocsf \
  -log-max-bytes 52428800 \
  -log-max-backups 5

# （可选）生产环境传入自有 PEM 证书与 0600 非符号链接私钥，并用 ouroboros doctor 预检：
# chmod 0600 /etc/ouroboros/tls.key
# ./ouroboros doctor -tls-cert /etc/ouroboros/tls.crt -tls-key /etc/ouroboros/tls.key
# ./ouroboros serve -listen 127.0.0.1:8080 -tls-listen 0.0.0.0:8443 \
#   -tls-cert /etc/ouroboros/tls.crt -tls-key /etc/ouroboros/tls.key

# 2. 验证 GET /mcp Streamable HTTP SSE（有界 3 帧）与普通 GET /mcp 保持 405 Allow: POST
curl -sk -H "Accept: text/event-stream" https://127.0.0.1:8443/mcp
curl -sk -i https://127.0.0.1:8443/mcp | head -n 6

# 3. 验证非 Upgrade 访问 /ws 优雅返回 426 Upgrade Required（零崩溃）
curl -sk -i https://127.0.0.1:8443/ws

# 4. 启动带原生 TLS 终结与突发自动分流的 ouroboros-edge v8.1.0
./ouroboros-edge serve \
  -listen 127.0.0.1:8000 \
  -tls-listen 127.0.0.1:8444 \
  -origin http://127.0.0.1:9000 \
  -decoy http://127.0.0.1:8080 \
  -auto-divert-burst 60 -auto-divert-window 10s -auto-divert-ttl 60s \
  -admin 127.0.0.1:8001

# 5. 执行 ouroboros-sim v8.1.0 5 原型 15 路解耦有线+C9 演练场与 35 项快测 CI/CD 回归基线闸门
./ouroboros-sim -gauntlet
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 6. 运行 TLS/WebSocket 竞态测试、Fuzz 目标与微基准
go test -race -count=1 ./internal/tlsfp/... ./internal/site/... ./internal/engine/...
go test -run='^$' -fuzz=FuzzTLSClientHelloJA4 -fuzztime=5s ./internal/tlsfp
go test -run='^$' -fuzz=FuzzWSFrameParser     -fuzztime=5s ./internal/site
go test -run='^$' -bench='BenchmarkTLS|BenchmarkSiteWSParseFrame' -benchmem -benchtime=200ms ./internal/tlsfp ./internal/site
```

---

## 7. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 包 #40 + `-modbus-listen` `:502` / 非 root `:1502` + Channel 42 `ChannelModbus` `"modbus"` + 第 15 路解耦有线 / +SSH 16 路 + 零出站拨号 AST 静态证明 + 9 项 Function Codes + MBAP `<= 260 B` 先检后分配防 OOM）与 MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` 第 13 格式 `ouroboros forensics -format attack-navigator` + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块 `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39 + `-nats-listen` `:4222` + Channel 40 + 零出站连接 AST 静态证明）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 纯 Docker Engine 5 路由收窄 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 包 #38 + Channel 39 + 零出站连接 AST 静态证明）与 OASIS SARIF 2.1.0 离线/在线标准互操作导出（`internal/forensics/sarif.go` 第 12 种离线格式 + 第 22 控制面端点 `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 包 #37 + Channel 38 + 零出站拨号 AST 静态证明）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 包 #36 + Channel 37 + 零出站拨号 AST 静态证明）与零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI 第 6 处 CSP 模块）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱与 A2A/LLMs 发现面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、联邦集群指挥面（`/federation/bundle` + `/control/cluster`）与边缘远程防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路**解耦有线（+ SSH 共 16 路）+ C9 OCI Registry v2 演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP、PostgreSQL Wire、SMTP、RFC 4511 LDAPv3 与 Memcached ASCII 诱捕详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、Docker Engine 容器逃逸诱捕（C5 收窄 5 路由）与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 全量 **31 包 81 项微基准**（含 `BenchmarkTLSParseClientHelloJA4`、`BenchmarkTLSListenerRoundTrip`、`BenchmarkSiteWSParseFrame`、`BenchmarkModbusWireSession` `67.92 µs/op`、`BenchmarkForensicsRenderAttackNavigator` `72.16 µs/op` / `87.94 MB/s`）、`ouroboros-sim v8.1.0` **35 项快测（`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet`（15/15，33 实兑通道，Grade `A+`，`110.35 ms`）实测详见 [量化性能基准报告](benchmarks.md)。
- **78 Core (84 序列) + 20 Edge (20 序列) = 98 OpenMetrics 指标族（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / `#exportNavigator` / 27 协议卡 / 31 协议图谱**）、**49 条 Prometheus 告警（29+10+10）**与 `deploy/` 编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与 OCSF `2004`（`v8.1.0`）契约详见 [系统架构与包契约](architecture.md)。
- **42 通道 HoneyToken**、C1..C9 全量多协议路由详见 [欺骗面与因果循环设计](deception-design.md)。
- 离线取证 JA4 聚合、**14 项冻结 MITRE ATT&CK v15.1**、**31 规范协议**与 **13 格式导出（含 `attack-navigator` 与 `sarif`）**详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 安全边界、证书 `0600`/TOCTOU 校验、日志防符号链接轮转与全仓 **50 个原生 Go `func Fuzz*`（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
- 全部 v8.1.0 创新交付状态矩阵详见 [核心技术创新总纲](innovations/README.md)。
