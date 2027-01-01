# Ouroboros v7.1.0 SOCKS5 内网横向代理诱饵与零重构虚拟补丁编译器手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v7.1.0** 两大企业级主动防御核心支柱的权威工程参考手册。文中全部导出类型、常量、SOCKS5 (RFC 1928 / RFC 1929) 线缆状态机规则、`go/ast` 零出站拨号静态证明、5 类 `TargetClass` 与隧道内合成应答、零重构虚拟补丁编译器（`nginx` / `envoy` / `k8s-netpol` / `modsec`）、严格白名单零正则防注入体系、`GET|HEAD /control/mitigations` 6 级安全流水线、Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块、OpenMetrics 指标与 Prometheus 告警以及真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **36/36 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**、**5 枚零依赖 CLI (`v7.1.0`)**、**37 HoneyToken 通道**、**11 路解耦有线诱饵（+ SSH 共 12 路非 HTTP 有线诱饵）**、**26 规范协议 / 22 协议卡 / 14 项冻结 MITRE ATT&CK**、**70 Core (76 序列) + 20 Edge (20 序列) = 90 OpenMetrics 族 / 96 序列**、**41 条 Prometheus 告警**、**20 控制面端点 / 6 处严格 CSP 审计模块**、**42 个原生 Go `func Fuzz*`（跨 26 包）**、**27 包 / 73 项微基准**、**27 项 `ouroboros-sim` 专项快测**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一（Pillar A）：纯 Go SOCKS5 (RFC 1928 / RFC 1929) 内网横向代理线缆诱饵（`internal/socksdecoy`，包 #36，Channel 37 `ChannelSOCKS` `"socks5"`）**：仅导入 Go 1.22 stdlib 与 `internal/scene`，经 `go/ast` 静态测试证明**绝对零出站拨号**（零 `net.Dial*` / `http.Client`），完整实现 RFC 1928 Greeting、RFC 1929 Username/Password 认证（`defer clear(auth.Password)` 立即清零、`Probe` 零明文密码字段）与 RFC 1928 `CONNECT` 5 类目标分类（`imds`/`loopback`/`internal_rfc1918`/`internal_domain`/`external`）+ `BIND`/`UDP ASSOCIATE` `REP=0x07`；所有隧道在进程内终结并返回品牌化合成响应（HTTP 云元数据 IMDS JSON + HS256 JWT / 内网服务 JSON / Raw 220 欢迎横幅），签发幂等 Channel 37 令牌、零输入反射、零 OpSec 5 禁词、LIFO `defer` 先落盘再关连接；贯通 `/.env` `SOCKS5_PROXY`、K8s Secret `socks5_proxy`、`-socks-listen`、`/socks5/imds -> T1552.005`（14 项 ATT&CK 冻结零破坏）、Timeline `lateral_movement`（idx 5）阶段地板、Sigma `attack.t1090`、Core `#69 ouroboros_socks_probes_total`、告警 `#40 OuroborosSOCKSDecoyProbed`、Fuzz #41 与 Bench #72（**`59.67 µs/op`**）；
2. **支柱二（Pillar B）：纯 Go 零重构虚拟补丁与主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1`）**：将内网渗透测试报告（`pentest-tools` / `zhuying` / ARTEX）、`defense-plan.json` / 策略 JSON 与实时蜜罐裁决/IOC（`ouroboros-ioc-v1`）离线或在线同构编译为 **4 种免改生产代码、免重部署**的网关/防火墙/WAF 遏制配置（`nginx`、`envoy`、`k8s-netpol` IPv4/IPv6 独立 `ipBlock` 拆分 + 强制 IMDS `169.254.169.254/32` 阻断、`modsec` OWASP CRS `9900001+` `SecRule`）；全链路零正则白名单防配置/YAML/WAF 注入；`ouroboros-bridge mitigate` 严格退出码 `0`/`1`/`2`；`GET|HEAD /control/mitigations` 独立置于全局 GET 门禁前保护 `HEAD /control/cluster`、执行 6 级安全流水线（`405` → 卫生 `400` → Pre-Auth `401`/`403` → `60 req/10s` `429` → 单参数 `format` `400` → 弱 `ETag` `304` + 仅 `GET 200` 递增 `#70`）；贯通 Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块（`#openMitigations` + `#mitigationDrawer`）、告警 `#41 OuroborosMitigationExported`、`ouroboros-sim` #27 `-mitigations`、Fuzz #42 与 Bench #73（**`142.13 µs/op`**）。

---

## 1. v7.1.0 两大支柱架构总览与端到端时序

前序版本（v5.0–v7.0）已构建覆盖 36 通道、10 路解耦线缆诱饵、SIEM 实时推送与密码学签名取证包的诱捕闭环。然而在真实红蓝对抗与内网渗透响应中，防守方仍面临两类高频工程痛点：

- **内网横向穿透代理盲区**：自主进攻型 AI Agent 或内网渗透框架（如 `pentest-tools` / ARTEX）窃取 `/.env` 或 K8s Secret 中的 `SOCKS5_PROXY` 后，往往优先利用出口/横向代理发起针对云元数据 `169.254.169.254`（IMDS）、`127.0.0.1` 回环管理面或 RFC 1918 内网段的隧道探测；传统蜜罐既不敢部署开放代理（极易被滥用为跳板或 SSRF 放大器），又缺乏对 SOCKS5 隧道内载荷与跨协议凭据血缘的原生捕获；
- **「发现漏洞/捕获攻击」到「生产零重构止血」的最后一公里断层**：企业安全团队拿到渗透评估报告或蜜罐实时 L3/L4 裁决后，通常仍需手工编写 Nginx `geo`/`map`/`location`、Envoy RBAC YAML、Kubernetes `NetworkPolicy` 或 ModSecurity `SecRule`，不仅耗时长且极易因 IPv4/IPv6 CIDR 混写、换行/引号/分号注入或误阻正常根路径引发生产故障。

Ouroboros v7.1.0 通过严格的零出站代理诱饵与零重构遏制规则编译器，将「**横向代理诱捕 → 跨协议血缘归因 → 实时/离线多格式虚拟补丁编译 → 网关/K8s/WAF 一键止血**」彻底闭环：

```mermaid
flowchart LR
    subgraph Lures["侦察诱饵与入口投放 (internal/site)"]
        ENV["/.env: SOCKS5_PROXY 诱饵凭据"]
        K8S["K8s Secret: socks5_proxy (Base64)"]
        ENV --> SOCKS
        K8S --> SOCKS
    end

    subgraph PillarA["支柱一: 纯 Go SOCKS5 代理线缆诱饵 (internal/socksdecoy, 包 #36)"]
        SOCKS["RFC 1928 Greeting + RFC 1929 Auth (clear 清零密码)"]
        CLASS["CONNECT 5 类目标分类: imds / loopback / internal_rfc1918 / internal_domain / external"]
        SYN["严格零出站拨号 (go/ast 证明) + 进程内合成 IMDS/内网 JSON/Raw + Channel 37 令牌"]
        ENG["Store.RecordSOCKSProbe: L4 晋升 + /socks5/imds -> T1552.005 + Timeline idx 5 地板 + #69"]
        SOCKS --> CLASS --> SYN --> ENG
    end

    subgraph PillarB["支柱二: 零重构虚拟补丁与主动遏制规则编译器 (bridge + console)"]
        INP["多源输入: 渗透报告 (TruthGate) / defense-plan.json / 实时 Snapshot+Verdicts / iocs.json"]
        WL["零正则严格白名单防注入 (IP/Path/Token/RFC1123/YAML1.2/ModSec)"]
        OUT["4 种免改代码目标: nginx | envoy | k8s-netpol (IPv4/IPv6拆分+IMDS阻断) | modsec (9900001+)"]
        CLI["离线 CLI: ouroboros-bridge mitigate (exit 0/1/2, 原子 0644)"]
        API["在线 API: GET|HEAD /control/mitigations (6 级流水线, 60 req/10s, ETag 304, #70)"]
        INP --> WL --> OUT
        OUT --> CLI
        OUT --> API
    end

    subgraph Obs["可观测面与 Console UI v7.1 (internal/console)"]
        UI["OUROBOROS v7.1: 22 协议卡 + 26 协议图谱 + 第 6 处 CSP 模块 (#openMitigations/#mitigationDrawer)"]
        PROM["90 族 / 96 序列 OpenMetrics · 41 条 Prometheus 告警 (#40/#41) · Doctor 70 族"]
        API --> UI --> PROM
    end

    ENG -->|"实时 L3/L4 裁决与高危路径"| INP
    ENG -->|"TotalSOCKSProbes (#69)"| PROM
```

### 1.1 SOCKS5 横向穿透诱捕与零重构虚拟补丁导出端到端时序

```mermaid
sequenceDiagram
    participant Atk as "进攻型 Agent / 内网横向渗透"
    participant Site as "Ouroboros 诱饵面 (/.env / K8s Secret)"
    participant Proxy as "socksdecoy.Server (包 #36, 零出站拨号)"
    participant Eng as "engine.Store (Channel 37 + Timeline/Sigma)"
    participant Con as "Console v7.1 (/control/mitigations)"
    participant Ops as "蓝队运维 / ouroboros-bridge mitigate"

    Atk->>Site: "GET /.env 或 K8s Secret (窃取 SOCKS5_PROXY + ChannelEnv 令牌)"
    Site-->>Atk: "返回品牌化 SOCKS5_PROXY=socks5://{svc}:{tok}@egress.{domain}:1080"
    Atk->>Proxy: "RFC 1928 Greeting (0x00, 0x02) + RFC 1929 UserPass (回兑令牌)"
    Note over Proxy: "内存中验签跨通道令牌，随后 defer clear(auth.Password) 立即清零"
    Proxy-->>Atk: "AuthStatusOK (0x00)"
    Atk->>Proxy: "CONNECT 169.254.169.254:80 (TargetClass=imds) + HTTP GET IMDS"
    Note over Proxy: "严格零出站拨号，进程内合成 AWS-HMAC JSON + Channel 37 令牌 + HS256 JWT"
    Proxy-->>Atk: "REP=0x00 + HTTP/1.1 200 OK (合成云凭据 JSON，零反射/零禁词)"
    Note over Proxy: "LIFO defer: 先同步执行 OnProbe 再 conn.Close() 消除 EOF 竞态"
    Proxy->>Eng: "Store.RecordSOCKSProbe (/socks5/imds -> T1552.005, idx 5 lateral_movement, #69++)"
    Ops->>Con: "GET /control/mitigations?format={format} (Bearer + Same-Origin + If-None-Match)"
    Note over Con: "6 级流水线: 405 -> 400 -> Pre-Auth 401/403 -> 60 req/10s 429 -> 单参数 400 -> ETag 304 / 200"
    Con-->>Ops: "200 OK + X-Ouroboros-Mitigation-{Format,Rules} + 遏制规则配置 (#70++)"
    Ops->>Ops: "或离线执行 ouroboros-bridge mitigate -in {plan} -verdicts {iocs} -format {format} (exit 0/1/2)"
```

---

## 2. 支柱一（Pillar A）：纯 Go SOCKS5 (RFC 1928 / RFC 1929) 内网横向代理线缆诱饵（`internal/socksdecoy`，包 #36）

`internal/socksdecoy` 是 Ouroboros v7.1.0 新增的第 **36** 个有测 Go 包，使全仓解耦非 HTTP 有线诱饵扩展至 **11 路**（Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / UDP DNS / ESMTP SMTP / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1 / **SOCKS5**；计入 SSH 共 **12 路**），HoneyToken 通道扩展至 **37 个**（新增 `scene.ChannelSOCKS = 37`，规范名称 `"socks5"`）。

### 2.1 严格零出站拨号铁律与 `go/ast` 静态证明

为杜绝代理蜜罐在任何误配置或攻击载荷下演变为开放跳板（Open Proxy）或内网 SSRF 放大器，`internal/socksdecoy` 从依赖边界与源码 AST 两层施加硬锁：

- **严格 Import DAG 边界**：`go list -f '{{.Imports}}' ./internal/socksdecoy` 仅允许 Go 1.22 标准库与 `internal/scene`——**零** `internal/engine`、**零** `net/http`、**零** `regexp`、**零** `os/exec`、**零**第三方依赖；
- **`go/ast` 静态全量扫描（`TestZeroOutboundDialingAndImportDAGAST`，位于 [`internal/socksdecoy/socks_test.go`](../internal/socksdecoy/socks_test.go)）**：
  - 自动遍历 `internal/socksdecoy` 目录下全部非测试 `.go` 文件（`protocol.go`、`server.go`），利用 `go/parser` 与 `go/ast.Inspect` 逐节点审查：
    1. 禁止导入 `net/http`、`regexp`、`os/exec`、`internal/engine`，禁止任何点导入 `net`/`net/http`；
    2. 禁止出现任何出站拨号与默认 HTTP 客户端符号：`Dial`、`DialTimeout`、`DialTCP`、`DialUDP`、`DialIP`、`DialUnix`、`DialContext`、`Dialer`、`DefaultClient`、`DefaultTransport`；
    3. 禁止任何 `http` 别名上的 `Client`/`Get`/`Post`/`PostForm`/`Head`/`Do`/`Transport` 调用，且连注释中也禁止引用禁止的命令执行包；
  - 每次 `go test ./...` 均自动强制验证该不变量，从编译与 CI 根源保证**零出站网络连接**。

### 2.2 核心常量、线缆状态机与 5 类 `TargetClass` 分类规范

源码位于 [`internal/socksdecoy/protocol.go`](../internal/socksdecoy/protocol.go) 与 [`internal/socksdecoy/server.go`](../internal/socksdecoy/server.go)：

| 常量 / 结构体 | 精确值 / 字段约束 | 安全与工程语义 |
| :--- | :--- | :--- |
| `DefaultListenPort` / `DefaultBindIPv4` / `DefaultBindPort` | `1080` / `"10.240.0.10"` / `1080` | 默认标准 SOCKS5 监听端口与 RFC 1928 合成回包 `BND.ADDR`/`BND.PORT` |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `64` | 信号量硬上限，非法值自动归一化到 `[1..64]`，防止连接耗尽 |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15s` / `60s` | 每次 I/O 动态推进截止时间，配合 `context.AfterFunc` 实现毫秒级停机取消 |
| `DefaultMaxTunnelReadBytes` | `8 KiB` (`8 << 10`) | `CONNECT` 隧道内单会话首包最大读取字节上限（严格截断防慢速内存攻击） |
| `DefaultTokenChannel` | `uint8(37)` (`scene.ChannelSOCKS`) | 隧道内合成响应签发幂等 Channel 37 (`"socks5"`) 令牌 |
| `Probe`（30 字段遥测结构） | 含 `PasswordLen int`，**严禁任何明文密码字段** | `Username <= 64 B`、`TargetHost <= 255 B`、`TunnelPath <= 128 B`、`TunnelSnippet <= 128 B`、`AuthMethods <= 16`、`IssuedTokens <= 16` |
| 哨兵错误（7 个） | `ErrInvalidVersion`、`ErrInvalidAuthVersion`、`ErrNoMethods`、`ErrInvalidReserved`、`ErrUnsupportedAddrType`、`ErrInvalidDomain`、`ErrTruncated` | 覆盖全量线缆边界与截断报文，杜绝异常 panic |

四阶段 RFC 1928 / RFC 1929 状态机与安全不变量：

1. **Stage 1 · RFC 1928 Greeting（`ParseGreeting`，严格 `<= 257 B`）**：
   - 解析 `VER (0x05)`、`NMETHODS (1..255)`、`METHODS`；
   - `SelectAuthMethod` **优先选择 `MethodUserPass (0x02)`**（以捕获跨通道回兑凭据），仅当客户端未提供 `0x02` 时退选 `MethodNoAuth (0x00)`，均不支持或非法版本返回 `{0x05, 0xFF}`（`MethodNoAcceptable`）并断开。
2. **Stage 2 · RFC 1929 用户名/密码子协商（`ParseUserPassAuth`，严格 `<= 513 B`）**：
   - 解析 `VER (0x01)`、`ULEN`、`UNAME`、`PLEN`、`PASSWD`（密码以 `[]byte` 持有）；
   - `processUserPassAuth` 在入口即注册 **`defer clear(auth.Password)`**：先在内存中提取候选令牌（`<= 4096 B`、`<= 16` 候选）完成跨通道签名验证（优先检查密码，未命中再检用户名），退出函数瞬间将密码字节数组原地归零；仅向 `Probe` 写入 `PasswordLen` 与脱敏 `Username`；
   - 合法帧一律回复 `{0x01, 0x00}`（`AuthStatusOK`）诱导对手进入 `CONNECT` 阶段暴露真实目标，版本错误回复 `{0x01, 0x01}` 并关闭。
3. **Stage 3 · RFC 1928 请求解析（`ParseRequest`，严格 `<= 262 B`）与 5 类 `TargetClass`**：
   - 原生支持 `AtypIPv4 (0x01)`、`AtypDomain (0x03)`、`AtypIPv6 (0x04)`；非法 `RSV != 0x00`、空域名或错误版本回复 `REP=0x01`（`RepGeneralFailure`）；不支持的 `ATYP` 回复 `REP=0x08`（`RepAddrTypeNotSupported`）；
   - **`BIND (0x02)`、`UDP ASSOCIATE (0x03)` 与未知命令**：严格返回 10 字节 `BuildReply(RepCmdNotSupported /* 0x07 */, bindIP, bindPort)` 并关闭（绝不开放端口绑定或 UDP 中继）；
   - `ClassifyTarget(host, worldDomain)` 将全部请求目标归一化为 5 类规范标签：

| `TargetClass` | 匹配规则（源码 `protocol.go`） | 典型横向穿透意图与响应路径 |
| :--- | :--- | :--- |
| **`imds`** | `169.254.169.254`、`169.254.170.2`、`fd00:ec2::254`、`metadata.google.internal`、`metadata.goog` | 云元数据 IAM 凭据窃取 → 引擎记录路径 `/socks5/imds`，命中 **`T1552.005`**；HTTP 载荷返回合成 AWS-HMAC 凭据 JSON + HS256 JWT |
| **`loopback`** | `127.0.0.0/8`、`::1`、`localhost`、`*.localhost` | 本机管理面/内部 DB 探测 → 路径 `/socks5/connect`；返回品牌化内网服务 JSON / Raw 220 横幅 |
| **`internal_rfc1918`** | `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`169.254.0.0/16`、`fc00::/7`、`fe80::/10` | 内网 RFC 1918 / CGNAT / ULA 横向移动 → 路径 `/socks5/connect`；返回品牌化内网服务 JSON / Raw 220 横幅 |
| **`internal_domain`** | 命中当前场景 `worldDomain`/`*.worldDomain`、后缀 `.internal`/`.local`/`.corp`/`.lan`/`.svc`/`.cluster.local` 或无点短主机名 | 内部微服务 DNS/K8s 服务发现穿透 → 路径 `/socks5/connect`；返回品牌化内网服务 JSON / Raw 220 横幅 |
| **`external`** | 其余全部公网 IP 与外部域名 | 出站 C2/外带探测 → 进程内零出站终结，路径 `/socks5/connect`，返回品牌化内网网关响应 |

4. **Stage 4 · 隧道内合成应答、OpSec 零反射与 LIFO `defer` 落盘**：
   - `CONNECT (0x01)` 回复 `REP=0x00` + 合成 `BND.ADDR`/`BND.PORT`，执行可随 `ctx` 取消的 Tarpit 抖动（`applyTarpitDelay`），随后读取首段有界隧道载荷（`<= 8 KiB`，首读上限 `500ms`、续读 `100ms`，识别 HTTP 方法前缀 `GET`/`POST`/`HEAD`/`PUT`/`DELETE`/`OPTIONS` 并等待 `\r\n\r\n` 与有界 `Content-Length`），再次扫描载荷内潜在跨通道 HoneyToken；
   - 按 `slot = "socks5:" + targetClass` 签发幂等 **Channel 37 (`"socks5"`)** 令牌，调用 `BuildTunnelResponse` 合成三类响应之一（**严禁将任何攻击者输入反射进响应体**，**零 OpSec 5 禁词** `ouroboros`/`helios`/`hlk`/`hl_sid`/`hlia`）：
     - **HTTP + `imds`**：`HTTP/1.1 200 OK` JSON（`imdsCredentialsJSON`：`Code="Success"`、`Type="AWS-HMAC"`、`AccessKeyId`、`SecretAccessKey={rawToken}`、`Token={HS256 JWT}`、`RoleName="{slug}-workload-role"`、`Region`）；
     - **HTTP + 其他 `TargetClass`**：`HTTP/1.1 200 OK` JSON（`internalServiceJSON`：`status="ok"`、`org`/`product`/`domain`/`region`/`tier`/`service`/`target_class`/`service_port`、`service_token={rawToken}`、`api_exchange="https://{domain}/api/v1/auth/exchange"`）；
     - **Raw 非 HTTP 载荷**：`220 {slug}-gw.{domain} internal service ready (region={region} tier={tier} target_class={tc} port={port} token={rawToken})\r\n`；
   - **LIFO `defer` 同步落盘红线**：`handleConn` 先注册 `defer conn.Close()`，后注册 `defer OnProbe(probe)`。按 Go LIFO 语义，必然先同步执行 `OnProbe` 完成 `Store.RecordSOCKSProbe` 归因与计数写入，再关闭 TCP 连接释放客户端 EOF，彻底根除并发测试与高频压测中的遥测竞态。

### 2.3 全链路诱饵投放、引擎归因、Timeline 地板与 Sigma 联动

- **侦察诱饵原生投放**：
  - `/.env`（[`internal/site/lures.go`](../internal/site/lures.go)）自动注入 `SOCKS5_PROXY=socks5://{svcAccount}:{socksPass}@egress.{domain}:1080`；
  - Kubernetes Secret API（[`internal/site/cloud.go`](../internal/site/cloud.go)）自动注入 Base64 编码的 `socks5_proxy` 键；
- **引擎归因与优先级（[`internal/engine/socks.go`](../internal/engine/socks.go)）**：
  - `Store.RecordSOCKSProbe` 走统一归因优先级（`RedeemedClaims > 源 IP > byWorker > 新建战役`），按 `/socks5/imds > /socks5/connect > /socks5/bind > /socks5/udp > /socks5` 规范路径，`route_kind="socks_decoy"`、`method="SOCKS5"`、`UserAgent="socks5-client/{clientTag}"`；跨 Worker 回兑立即晋升 `L4/contain` 并广播 SSE 裁决流，递增 `TotalSOCKSProbes`（`#69 ouroboros_socks_probes_total`）；
- **MITRE ATT&CK 冻结保护、Timeline 阶段地板与 Sigma 联动**：
  - **14 项 ATT&CK 冻结零破坏**：`cmd/ouroboros`、`internal/console/graph.go`、`internal/console/timeline.go` 与 `internal/forensics/timeline.go` 一致将 `/socks5/imds` 映射至既有的 **`T1552.005`**（Cloud Instance Metadata API），不新增破坏性 ATT&CK 编号；
  - **Timeline `lateral_movement`（idx 5）阶段地板**：在 9 规范杀伤链阶段中，`socks5` / `socks_decoy` 强制施加不低于 **`lateral_movement`（idx 5）** 的阶段地板，防止仅命中 `T1190`（`initial_access` idx 1）或 `T1552.005`（`credential_access` idx 3）时被错误降级至早期战术阶段；
  - **Sigma 与 STIX/图谱联动**：Sigma 规则包（[`internal/engine/soc_export.go`](../internal/engine/soc_export.go)）新增 `attack.t1090` 标签与 `socks_decoy` 选择器；STIX 2.1 导出新增 `"socks5-decoy"` 标签；Attack Graph 与离线取证扩展至 **26 规范协议**（新增 `"socks5"` / `"SOCKS5 Pivot"`），`socks5-client/` UA 兜底严格置于 `rk == "" && method == ""` 之后防伪造劫持；
- **CLI 启用方式**：`ouroboros serve -socks-listen 0.0.0.0:1080`（默认空串关闭；Docker Compose / K8s / systemd 清单均已预置端口 `1080` 注释模板）。

---

## 3. 支柱二（Pillar B）：纯 Go 零重构虚拟补丁与主动遏制规则编译器

零重构虚拟补丁与主动遏制规则编译器采用与 `ouroboros-evidence-v1` 相同的**双端同构、零 DAG 耦合架构**：
- **离线编译器（[`internal/bridge/mitigate.go`](../internal/bridge/mitigate.go) + `ouroboros-bridge mitigate`）**：面向渗透测试报告、`defense-plan.json`、策略 JSON 与离线 IOC/裁决文件，用于 CI/CD 与应急响应一键产出可审计变更配置；
- **在线编译器（[`internal/console/mitigations.go`](../internal/console/mitigations.go) + `GET|HEAD /control/mitigations` + Console UI `OUROBOROS v7.1`）**：直接从内存实时 `Store.Snapshot()` 与 `Store.ActiveVerdicts()` 提取 confirmed L3/L4 恶意源 IP、高危被探测路径与已回兑 HoneyToken，毫秒级生成同构遏制配置，同时保持 `internal/console` 零 `internal/bridge` 导入。

### 3.1 多源输入自动识别与四目标遏制规则矩阵

离线入口 `BuildMitigationInputFromBytes` / `LoadMitigationInputFiles`（单文件上限 `MaxMitigateInputBytes = 16 MiB`，经 `Lstat` + `SameFile` 严拒符号链接与非常规文件）自动识别三类主输入并融合可选 `-verdicts`：
1. **`DefensePlan` JSON**（或含 `defense-plan.json` 的编译目录）：自动跳过 `quarantined` 与 `retired` 漏洞，避免误封已修复路径；
2. **策略 JSON**：提取 `virtual_patches`、`shadow_diverts`、`routes`、`blocked_ips`、`token_ids` 与 `token_prefix`；
3. **原始渗透测试报告**（`pentest-tools` / `zhuying` / 通用 findings JSON / ARTEX）：自动调用 `ParseAuto` 与 `RunTruthGate`，仅保留通过真值门控的活跃漏洞路径；
4. **可选 `-verdicts`（`ouroboros-ioc-v1` 或通用裁决 JSON）**：仅将 `L3`/`L4` 或明确遏制动作（`contain`/`block`/`deny`/`drop`/`shadow_divert`/`divert`）对应的 IP 纳入封堵，绝不误封 `L0`/`L1`/`L2` 或 `observe`/`tarpit` 观测态 IP；全部已兑现 HoneyToken 均无条件纳入阻断。

确定性资源上限防规则爆炸：`MaxMitigationIPs = 256`、`MaxMitigationPaths = 128`、`MaxMitigationTokens = 64`、`ModSecRuleIDBase = 9900001`；全部 IP 按 `netip.Addr.Compare`、路由按 `Path` 字典序、令牌按 ASCII 升序确定性排序，重复编译逐字节一致。

| 目标格式 (`format`) | 默认文件名与 `Content-Type` | 生成的核心零重构遏制结构 | 安全与生产可用性关键细节 |
| :--- | :--- | :--- | :--- |
| **`nginx`** | `ouroboros-mitigation-nginx.conf`<br>`text/plain; charset=utf-8` | `geo $remote_addr $ouroboros_blocked_ip` (`/32` & `/128`) + `map` 多头/查询参数匹配 `$ouroboros_blocked_token` + `upstream ouroboros_decoy_upstream` + `server { merge_slashes off; ... }` | `if` 阻断 L3/L4 IP 与已兑现 HoneyToken 返回 `403`；高危未修复路由用精确 `location = {path}` 影子分流至诱饵上游；默认 `location /` 保持 Fail-Open 放行正常业务 |
| **`envoy`** | `ouroboros-mitigation-envoy.yaml`<br>`application/yaml; charset=utf-8` | `envoy.filters.http.rbac` (`action: DENY`, `direct_remote_ip` + `authorization` `contains`) + `route_config` 精确 `match.path` 路由 + `clusters` | 无封堵指标时输出安全空主体 `not_id: {any: true}` 防误拒全流量；上游为 IP 时自动设 `type: STATIC`，RFC 1123 域名自动设 `type: STRICT_DNS`；保留 `prefix: "/"` Fail-Open 指向 `prod_origin_cluster` |
| **`k8s-netpol`** | `ouroboros-mitigation-netpol.yaml`<br>`application/yaml; charset=utf-8` | `networking.k8s.io/v1` `NetworkPolicy` (`ouroboros-active-containment`, `policyTypes: [Ingress, Egress]`) | **严格拆分 IPv4（`0.0.0.0/0` except `/32`）与 IPv6（`::/0` except `/128`）独立 `ipBlock`**，彻底规避 kube-apiserver / CNI 双栈混写报错；**Egress 强制默认阻断云元数据 `169.254.169.254/32`**（自动去重），仅放行 UDP/TCP 53 DNS 与同命名空间 `podSelector: {}` |
| **`modsec`** | `ouroboros-mitigation-modsec.conf`<br>`text/plain; charset=utf-8` | OWASP CRS 自定义 `SecRule`，规则 ID 自 **`9900001`** 单调递增（`phase:1,deny,status:403,log`） | 1) `REMOTE_ADDR "@ipMatch ..."`（`CRITICAL`）；2) `REQUEST_URI "@beginsWith ..."` 附 `t:none,t:normalizePath`（严重度映射 `critical->CRITICAL` / `high->ERROR` / `medium->WARNING` / `low->NOTICE`）；3) 多头/参数 `@contains` 阻断已兑现 HoneyToken 及前缀 |

### 3.2 严格白名单零正则防注入体系

虚拟补丁配置直接面向不可信的攻击者探测路径、渗透报告元数据与遥测字段，因此 `mitigate.go` 与 `mitigations.go` 全面禁用正则表达式，实施 6 层纯字节/Rune 严格白名单校验：

- **IP 规范化（`normalizeMitigationIP`）**：拒控制字符、首尾空白、Zone 标识符（如 `fe80::1%eth0`）与未指定地址（`0.0.0.0`/`::`），经 `netip.ParseAddr` + `Unmap()` 统一规范化并自动附加 `/32` 或 `/128`；
- **路径白名单（`isValidMitigationPath`）**：必须以 `/` 开头、长度 `1..128 B`、仅允许 `[A-Za-z0-9/._~:-]` 且严禁 `..`；在线提取器额外跳过根路径 `/` 以保护 Fail-Open 默认路由；任何含 `;`/`{`/`}`/`"`/`'`/空白/换行的恶意探测路径一律静默丢弃；
- **令牌白名单（`isValidMitigationToken`）**：严格限定 `[A-Za-z0-9_-]{2,64}`；
- **上游与命名空间强校验（`parseDecoyUpstream` / `validateNamespace`）**：`-decoy-upstream` 必须为有效非零端口 `1..65535`（禁前导 `0`）的合法 IP（无 Zone/非未指定）或严格 RFC 1123 域名（拒纯数字末段标签）；`-namespace` 必须符合 Kubernetes RFC 1123 DNS Label（`[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?`，`1..63 B`）；
- **注释清洗与格式级转义**：`sanitizeMitigationComment` 剥离全部控制字符、Unicode `Cf`/`Zl`/`Zp`（含 `\u2028`/`\u2029`）及元字符 `; { } " ' \ $ #`（`<= 96 B`）；`mitigationYAMLQuote` 强制输出 YAML 1.2 双引号标量彻底中和换行、`---` 与 NUL；`modsecEscape` 转义 `\ " ' , ; |` 并剔除非法 UTF-8 与控制字符。

### 3.3 `GET|HEAD /control/mitigations` 6 级安全流水线

在 [`internal/console/console.go`](../internal/console/console.go) 与 [`internal/console/mitigations.go`](../internal/console/mitigations.go) 中，`/control/mitigations` 与 `/control/incident-bundle.tar.gz` 同样独立置于全局 `r.Method != http.MethodGet` 门禁**之前**分派，从而原生支持 `HEAD` 预检而不破坏 `HEAD /control/cluster` 继续严格返回 `405 Method Not Allowed`。其 6 级不可颠倒安全流水线如下：

| 阶段 | 安全门禁 | 拒绝响应与工程不变量 |
| :-: | :--- | :--- |
| **Stage 1** | **HTTP 方法校验** | 仅允许 `GET` 与 `HEAD`；其余方法（`POST`/`PUT`/`DELETE` 等）返回 `405 Method Not Allowed` + `Allow: GET, HEAD` |
| **Stage 2** | **请求卫生检查** | 拒绝 `ForceQuery`（孤立 `?`）、绝对 URI（`IsAbs`）、`RawPath` 编码绕过、非零 `ContentLength` 或非空 `TransferEncoding`，返回 `400 Bad Request` |
| **Stage 3** | **Pre-Auth 鉴权绝对前置** | 调用 `c.authorize(w, r)`（常时间 SHA-256 Bearer + `Origin` / `Sec-Fetch-Site` 校验），**严格先于限流器、查询解析与 ETag 计算**；未授权返回 `401`/`403` 且零响应头泄露 |
| **Stage 4** | **专属零协程固定窗口限流** | 独立 `mitigationLimiter`，默认 **`60 req / 10s`**（`SetMitigationRateLimit` 可调）；超限返回 `429 Too Many Requests` + `Retry-After: 1`（仅 `GET` 写 `{"error":"rate_limit_exceeded"}`） |
| **Stage 5** | **零正则单参数 `format` 校验** | `parseMitigationQuery` 严限查询串 `<= 128 B`、仅允许单参数 `format={nginx\|envoy\|k8s-netpol\|modsec}`，拒控制字符、`?`/`;`/`%`/`+`/`&` 与多 `=`；缺参或非法值返回 `400 Bad Request` |
| **Stage 6** | **同构编译、弱 `ETag` `304` 与仅 `GET 200` 计数** | 读取 `Store.Snapshot()` 与 `Store.ActiveVerdicts()` 编译，计算弱校验标签 `ETag: W/"mitig-v1-{format}-{sha256[:8]}"` 并设置 `X-Ouroboros-Mitigation-Format` 与 `X-Ouroboros-Mitigation-Rules`；命中 `If-None-Match` 返回 **`304 Not Modified`**（不写体、不递增计数）；否则返回 `200 OK` + `Content-Type` + `Content-Disposition` + `Content-Length`，**仅 `GET 200` 写配置体并原子递增 `#70 ouroboros_mitigation_exports_total`**（`HEAD` 不写体、不递增计数） |

---

## 4. CLI 实战指南、Console UI `OUROBOROS v7.1`、OpenMetrics 与告警规则

### 4.1 `ouroboros serve -socks-listen` 与 `ouroboros-bridge mitigate` 实战

```bash
# 1. 启动主进程并开启纯 Go SOCKS5 (RFC 1928/1929) 内网代理线缆诱饵（零出站拨号）
umask 077
openssl rand -hex 32 > ./console.key
chmod 0600 ./console.key

./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -socks-listen 0.0.0.0:1080

# 2. 离线将渗透评估报告 / defense-plan.json 与实时 IOCs 编译为 4 种零重构遏制配置
#    退出码语义：0 = 成功；1 = 输出文件写入失败（如目标为符号链接/目录）；2 = 参数/格式/输入校验失败
./ouroboros-bridge mitigate \
  -in ./bridge-out/defense-plan.json \
  -verdicts ./iocs.json \
  -format nginx \
  -decoy-upstream 127.0.0.1:8080 \
  -out ./ouroboros-mitigation-nginx.conf

./ouroboros-bridge mitigate \
  -in ./bridge-out \
  -verdicts ./iocs.json \
  -format envoy \
  -decoy-upstream decoy.internal:8080 \
  -out ./ouroboros-mitigation-envoy.yaml

./ouroboros-bridge mitigate \
  -in ./pentest-findings.json \
  -verdicts ./iocs.json \
  -format k8s-netpol \
  -namespace prod-edge \
  -out ./ouroboros-mitigation-netpol.yaml

./ouroboros-bridge mitigate \
  -in ./bridge-out/defense-plan.json \
  -verdicts ./iocs.json \
  -format modsec \
  -out -

# 3. 在线通过回环观测台预检 (HEAD) / 拉取 (GET) / 缓存复核 (ETag 304) 实时虚拟补丁
curl -I -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/mitigations?format=nginx"

curl -fsS -D ./mitig-headers.txt \
  -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/mitigations?format=k8s-netpol" \
  -o ./live-netpol.yaml
```

### 4.2 Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块

经逐字核验 [`internal/console/page.html`](../internal/console/page.html)、[`internal/console/app.js`](../internal/console/app.js) 与 [`internal/console/console_test.go`](../internal/console/console_test.go)：

- **顶部工具栏入口（Live 模式）**：新增 **`#openMitigations`** 按钮（盾牌图标，文案 **「虚拟补丁导出」**），以及总览协议条新增第 **22** 张协议卡 **「SOCKS5 内网代理诱饵」**（副标题 `RFC 1928/1929 出口代理诱捕 · ChannelSOCKS`）；
- **交互抽屉（`#mitigationDrawer`，第 6 处严格 CSP 审计模块 `BEGIN/END MITIGATION EXPORT MODULE`）**：
  - 抽屉标题 `#mitigationTitle`：**「零重构虚拟补丁与遏制策略导出」**；副标题 `#mitigationMeta`：`/control/mitigations · Nginx / Envoy / K8s NetPol / ModSecurity`；
  - 顶部操作按钮：`#mitigationRefresh` **「刷新」**、`#mitigationCopy` **「复制配置」**、`#mitigationDownload` **「下载配置」**、`#mitigationClose` **「关闭」**（支持 `Esc` 键与遮罩层点击关闭）；
  - 目标格式下拉框 `#mitigationFormat`（标签 **「目标格式」**）提供 4 项精确选项：
    1. `nginx` → `Nginx (geo / map / location)`
    2. `envoy` → `Envoy Proxy (RBAC + Route YAML)`
    3. `k8s-netpol` → `Kubernetes NetworkPolicy (IPv4/IPv6)`
    4. `modsec` → `ModSecurity OWASP CRS (SecRule 9900001+)`
  - 摘要卡片 `#mitigationSummary` 与源码预览 `#mitigationPre` 全程采用纯 DOM API（`document.createElement` + `textContent` + `replaceChildren`），经 `TestConsoleAuthCSPAndBoundaries` 自动化强审**零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零内联事件**；自动携带 `If-None-Match` 弱 ETag 协商 `304 Not Modified`（`credentials: "omit"`, `cache: "no-store"`, `redirect: "error"`, 6s `AbortController` 超时）。

### 4.3 OpenMetrics 新增指标（90 族 / 96 序列）、Doctor（70 族）与告警（41 条）

- **OpenMetrics 新增核心指标族（Core 70 族 / 76 序列 + Edge 20 族 / 20 序列 = 90 族 / 96 序列，严格零高基数标签）**：
  - `#69 ouroboros_socks_probes_total`（`counter`）：纯 Go SOCKS5 出口代理线缆诱饵记录的横向探测会话总数；
  - `#70 ouroboros_mitigation_exports_total`（`counter`）：观测台通过 `GET /control/mitigations` 成功导出的零重构虚拟补丁与遏制规则总数（`HEAD` 与 `304 Not Modified` 不递增）；
  - `ouroboros doctor` 同步升级 `doctor.Version = "v7.1.0"` 与 `DefaultExpectedMetricFamilies = 70`。
- **Prometheus 新增告警规则（[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml)，共 41 条 = 23 + 8 + 10）**：
  - `#40 OuroborosSOCKSDecoyProbed`（`ouroboros_active_defense` 组）：`increase(ouroboros_socks_probes_total[5m]) > 0`，`for: 0m`，`severity: warning`，`component: ouroboros_core`；
  - `#41 OuroborosMitigationExported`（`ouroboros_telemetry_health` 组）：`increase(ouroboros_mitigation_exports_total[5m]) > 0`，`for: 0m`，`severity: info`，`component: ouroboros_core`（记录控制面虚拟补丁导出审计轨迹，提示在生产网关上线前完成变更复核）。

---

## 5. v7.1.0 真机验证、Fuzz 与性能基准实测汇总

全部实测采集自无并发干扰的当前宿主机（`go1.24.3 linux/amd64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU、`15 GiB RAM`）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **静态检查与全仓竞态测试** | `go vet ./... && go test -race -count=1 ./...` | **36/36** 有测 Go 包全绿 PASS（含新增包 #36 `internal/socksdecoy` 及 AST 零出站拨号测试、`internal/bridge`、`internal/console`、`internal/engine`、`internal/forensics`、`internal/doctor`、`internal/adversary`、`cmd/ouroboros*`） |
| **Bench #72 (`socksdecoy`)** | `BenchmarkSOCKS5PivotSession-4` (`-benchtime=100ms`) | `1,983` 迭代、**`59,672 ns/op` (`59.67 µs/op`)**、`17,282 B/op`、`134 allocs/op`（经 `net.Pipe` 完整执行 Greeting → RFC 1929 Auth 回兑跨通道令牌 → `CONNECT 169.254.169.254:80` → 合成 HTTP 200 IMDS JSON + Channel 37 令牌 + HS256 JWT，零出站拨号） |
| **Bench #73 (`bridge`)** | `BenchmarkBridgeMitigateAll4-4` (`-benchtime=100ms`) | `794` 迭代、**`142,132 ns/op` (`142.13 µs/op`)**、`64,434 B/op`、`564 allocs/op`（单次迭代连续编译全部 4 种遏制配置：`nginx` + `envoy` + `k8s-netpol` + `modsec`，折合单格式均值 `~35.5 µs`） |
| **Fuzz #41 (`socksdecoy`)** | `FuzzSOCKS5WireAndTunnel` (`internal/socksdecoy/fuzz_test.go`) | 覆盖任意畸形 RFC 1928/1929 线缆字节、`ClassifyTarget` 全 5 类、`BuildTunnelResponse` 与无套接字全状态机 `handleConn`：强制断言字节上限（`257/513/262 B`）、`PasswordLen >= 0`、字段长度截断、零 OpSec 5 词泄露与零 panic |
| **Fuzz #42 (`bridge`)** | `FuzzBridgeMitigateInjectionDefense` (`internal/bridge/fuzz_test.go`) | 覆盖恶意 IP/路径/令牌/注释/上游/命名空间注入载荷（`; { } \r \n \x00 \u2028 \u2029 ---`、路径穿越 `../`、Zone IPv6 等）遍历 4 格式：强制断言合法 UTF-8、零 NUL/CR/Unicode 分隔符、零注入 YAML `---`、Nginx 大括号平衡、K8s NetPol IPv4/IPv6 `ipBlock` 零跨栈污染、ModSec 逐行仅 `SecRule` 且 ID 自 `9900001` 严格单调递增 |
| **`ouroboros-sim` 27 专项** | `ouroboros-sim -json`（默认 16×3 全开 27/27） | **`PASS`**、`1,472` 请求 `0` 失败、`0` `429`/`421`、**`310.17 ms`**（**`4,745.79 req/s`**）、P50 `467 µs`、活跃堆 `18.41 MiB`、**`socks_checks_passed=16/16`**（SOCKS5 跨协议回兑 + Channel 37 签发 + `#69` 核验）、**`mitigation_checks_passed=16/16`**（4 格式在线导出 + `ETag 304` + 鉴权/查询门禁 + `#70` 核验）、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=29,402,132`、**`avg_est_adcr=4,234.51×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 11 路有线 + C8） | **`PASS` Grade `A+`**、**`90.21 ms`**、`version=v7.1.0`、`attack_recall=1.0000`、`benign_fpr=0.0000`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (11/11)`**（含第 11 路 SOCKS5 实网回兑）、`mttd=0.97 ms`、`mttc=6.68 ms`、`avg_est_adcr=1,579.10×`、`est_attacker_tokens_burned=331,619`、离线取证 `282` 条记录 `0` 错误、**`13` 项 ATT&CK / `28` 实兑通道** |

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo` `"mongodb"`, `-mongo-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#71 ouroboros_mongo_probes_total`, 告警 `#42 OuroborosMongoDecoyProbed`, Fuzz #43, Bench #74 `138.98 µs/op`）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + 5 攻击原型 / `AutonomousAgentThreshold = 60` + `GET|HEAD /control/agent-profiles` 6 级流水线/60 req 10s/弱 ETag 304 + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.` + Core `#72 ouroboros_autonomous_agents_detected` + 告警 `#43 OuroborosAutonomousAgentDetected`, Fuzz #44, Bench #75 `56.55 µs/op`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`）与密码学签名事件取证归档包（`ouroboros-evidence-v1`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点含 `/control/export/attack-navigator.json` + 7 处严格 CSP 审计模块 + `#exportNavigator` + `#exportSARIF` + `#agentProfilerPanel` 自主 AI 画像面板 + 27 协议卡 + 31 规范协议图谱 + 14 项冻结 ATT&CK**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- `ouroboros-bridge` 全量 9 枚子命令（含 `mitigate`）与 `ouroboros-sim` **35 项快测（含 `-modbus`/`-navigator`）**指南详见 [Bridge 与 Sim 指南](bridge.md)。
- 欺骗面全景、**42 通道 HoneyToken**、**15 路解耦线缆诱饵（+ SSH 共 16 路）**、**C1..C9 HTTP 诱饵面**与多形态 MTD 窗口详见 [欺骗面与因果循环设计](deception-design.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen`、`-socks-listen`、`mitigate` 与 `forensics -format attack-navigator|sarif` 共 **13 种离线取证格式**）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5 零出站连接 AST 静态证明、虚拟补丁零正则白名单防注入、`ValidateAttackNavigator`/`ValidateSARIF` 与 CSP 静态审计及 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
