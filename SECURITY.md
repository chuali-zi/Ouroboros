# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v8.1.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐、ICS/OT 工业控制与云原生消息/镜像供应链诱捕、内网横向诱捕、零重构虚拟补丁、自主 AI 行为画像与标准威胁情报互操作闭环平台：集成**纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`，第 40 包，Channel 42 `ChannelModbus` `"modbus"`：仅导入 Go 1.22 stdlib 与 `internal/scene`，经 `go/ast` 全仓第 5 路静态单测 `TestZeroOutboundDialingAndImportDAGAST` 证明绝对零出站拨号、零 `net.Dial*`/`http.Client`/`regexp`/`os/exec`；`ReadFrame` 严格先读 7B MBAP 头校验 `ProtocolID == 0` 且 `2 <= Length <= 254` 后再分配 PDU 载荷防 OOM；完整 9 项 Function Codes + 异常 PDU，严格零真实 PLC 副作用、零跨连接状态污染、零 `0x03` 写入反射；`0x0F`/`0x10` 载荷扫描触发跨通道反向兑现后全量 `defer clear()` 物理零化且 `Probe` 22 字段与 `engine.ModbusProbe` 21 字段严格零明文写字节；4 层 LIFO `defer` 先零化、再 `OnProbe` 落盘、后 `conn.Close()`）**、**MITRE ATT&CK Navigator Layer Format v4.5 离线/在线同构导出（Layer-0 `internal/forensics/navigator.go` 第 13 格式 `ouroboros forensics -format attack-navigator` + `ValidateAttackNavigator <= 16 MiB` 强校验；在线第 23 号 Console 端点 `GET|HEAD /control/export/attack-navigator.json` 严守 6 阶安全管线：方法门控 → 请求卫生 → Pre-Auth → 60 req/10s 零 goroutine 限流 → 零正则 `?campaign={id}` 校验 → 查询作用域弱 ETag `304` + 仅 `GET 200` 调用无锁 `RecordNavigatorExport()`，全字段脱敏零明文密钥/口令）**、纯 Go NATS/JetStream 与 C9 OCI Registry v2、纯 Go Apache Kafka 与 OASIS SARIF 2.1.0、纯 Go MongoDB Wire 与自主 AI 智能体行为画像引擎、纯 Go SOCKS5 零出站代理诱饵与零重构虚拟补丁编译器、纯 Go 多格式实时 SIEM/SOAR 导出器与密码学签名事件取证归档包（`ouroboros-evidence-v1` 6/7 载荷冻结不变 + `ouroboros verify-evidence`）、纯 Go MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 时间线 / 离线金丝雀 / TAXII 2.1 / AMQP 0-9-1 / Search C7 / 签名策略分发包 / 集群指挥面 / `ouroboros doctor`（默认期望 **78 族**）/ `ouroboros-edge v8.1.0` / 5 原型 **15 路解耦有线诱饵（+ SSH 16 路）+ C9** 演练场、Console UI `OUROBOROS v8.1` 纯 SVG 5 层攻击拓扑图谱（**31 协议 / 42 通道 / 14 项冻结 ATT&CK**）、云密钥控制面、原生 **98 族 OpenMetrics（104 总时间序列）与 49 条告警**以及 CI/CD 基线回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v8.1.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **40/40 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：确保蜜罐、Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5 线缆诱饵、ATT&CK Navigator v4.5 与 SARIF 2.1.0 导出器、C9 OCI Registry v2 蜜罐面、自主 AI 画像引擎、零重构虚拟补丁编译器、SIEM 导出器、事件取证归档与验证器、16 路非 HTTP 诱饵、C8 AI 认知陷阱、在线/离线时间线、离线金丝雀资产、TAXII 2.1 只读情报服务、联邦节点、策略分发面、演练场与边缘代理本身绝不会演变为工控指令转发器、持久化消息/存储泄露源、消息扇出中继、镜像注入/反射源、帧长/压缩/BSON 递归 OOM 炸弹入口、开放代理跳板、SSRF 放大器、覆盖层/SARIF 控制字符注入或明文泄露源、网关/YAML/WAF 配置注入源、SIEM 日志注入/凭据泄露源、gzip/tar 压缩炸弹 OOM 入口、路径穿越/符号链接写覆盖源、MQTT 免费 C2 中继、XSS 载体、策略投毒入口、开放邮件中继、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. Modbus-TCP 诱饵、ATT&CK Navigator v4.5、NATS/C9、Kafka/SARIF 及全栈核心安全不变量

- **纯 Go Modbus-TCP ICS/OT 工控线缆诱饵安全边界（`internal/modbusdecoy/`, 包 #40, Channel 42 `ChannelModbus`, v8.1.0 新增）**：
  - **绝对零出站拨号与 `go/ast` 静态证明（全仓第 5 路）**：仅导入 Go 1.22 stdlib 与 `internal/scene`（零第三方工控驱动、零 `internal/engine`、零 `net/http`、零 `regexp`、零 `os/exec`）；`TestZeroOutboundDialingAndImportDAGAST`（[`internal/modbusdecoy/modbus_test.go`](internal/modbusdecoy/modbus_test.go)）每次 `go test` 自动用 `go/parser` + `go/ast.Inspect` 全量审查 `protocol.go`/`server.go`，静态封杀全部 10 类出站拨号选择器（`Dial`/`DialTimeout`/`DialTCP`/`DialUDP`/`DialIP`/`DialUnix`/`DialContext`/`Dialer`/`DefaultClient`/`DefaultTransport`）与禁止导入/注释，与 `socksdecoy`/`mongodecoy`/`kafkadecoy`/`natsdecoy` 共同组成 **5 路 AST 静态零出站拨号防线**；
  - **先检 7B MBAP 头再分配防 OOM 与栈缓冲零化**：`ReadFrame` 严格先读取固定 7 字节 MBAP 头并校验 `ProtocolID == 0` 且 `MinMBAPLength (2) <= Length <= MaxMBAPLength (254)`（确保总 ADU `<= MaxADULen (260B)`）后，才读入栈缓冲 `[MaxPDULen]byte`（`defer clear(pduStack[:])`）并复制 `Length-2` 字节，彻底免疫畸形 `0xFFFF` 超大帧 OOM；
  - **零真实 PLC 副作用、零跨连接污染、零 `0x03` 输入反射、`defer clear()` 与 LIFO 落盘**：`0x05`/`0x06` 仅写单连接临时数组并在退出时 `clear()`，`0x03` 绝不读取 `sess.tempRegs` 杜绝攻击者经写入再读回实现多寄存器拼接反射；`0x0F`/`0x10` 载荷扫描（`<= 4096B`，最多 16 候选）后立即 `defer clear(payload)` 与 `clear(sess.scanScratch)`；`modbusdecoy.Probe`（22 字段）与 `engine.ModbusProbe`（21 字段）严格零原始写入字节与凭据明文；`0x2B/0x0E` 7 项世界品牌化对象总 PDU 恒 `<= 249B <= 253B` 且经 OpSec 5 词洁净校验；`handleConn` 严格 4 层 LIFO `defer`（1 `conn.Close()` → 2 `OnProbe(probe)` → 3 `stopCancel()` → 4 `clear(temp/scratch)`）；`/.env` 严格维持 16 枚 `MintLureToken` 零日志轮转预算增量。
- **MITRE ATT&CK Navigator Layer v4.5 双端同构导出安全边界（`internal/forensics/navigator.go` & `internal/console/navigator.go`, v8.1.0 新增）**：
  - **严格 Import DAG 与 14 项冻结技术红线**：`internal/forensics` 维持 Layer-0 零 `internal/*` 依赖；`internal/console` 经 `TestConsoleImportDAGAndZeroForbiddenImportsAST` 静态禁止导入 `forensics` 与 `modbusdecoy`（追加 `"modbusdecoy"` 至 `forbiddenImports`）；`ValidateAttackNavigator` 强制 `<= 16 MiB`、零 NUL 与 ASCII 控制字符、严格单对象无尾随 JSON、非 null 切片、仅限 14 项冻结 ATT&CK 技术且严格 ASCII 升序零重复、`score ∈ [1,100]`、`#rrggbb` 色值、`comment <= 512B`；
  - **6 阶在线安全管线、脱敏约束与无锁计数器**：第 23 号端点 `GET|HEAD /control/export/attack-navigator.json` 严格按序执行（1）`GET|HEAD` 方法门控（`405 + Allow`）→（2）请求卫生检查（拒 `ForceQuery`/`IsAbs`/`RawPath`/Body/TE，`400`）→（3）Pre-Auth `c.authorize`（`401`/`403`）→（4）零 goroutine `navigatorLimiter`（`60 req/10s`，`429 + Retry-After: 1`）→（5）零正则 `parseAttackNavigatorQuery`（`<= 160B`，仅空或单参数 `?campaign={id}`，`400`）→（6）单次 `SnapshotSince` + 查询作用域弱 ETag `W/"attack-nav-v1-{qhash8}-{snapStamp}"` / `304` + `Cache-Control: no-store` + 仅 `GET 200` 递增无锁 `Store.navigatorExports`（`atomic.Uint64`）；`sanitizeNavigatorIndicator` 自动掩码 21 类敏感查询键与 14 类敏感文本前缀为 `[REDACTED]`，杜绝口令/令牌泄露。
- **纯 Go NATS/JetStream 线缆诱饵与 C9 OCI Registry v2 蜜罐面安全边界（`internal/natsdecoy/` & `internal/site/registry_decoy.go`）**：
  - `internal/natsdecoy`（包 #39, Ch40）：`TestZeroOutboundDialingAndImportDAGAST` 零出站拨号证明；`MaxLineBytes = 8 KiB` / `MaxPayloadBytes = 64 KiB` 先检后分配；`CONNECT`/`PUB`/`HPUB` 全量 `defer clear()` 零明文与零持久化零扇出；LIFO `defer`；
  - C9 OCI Registry v2（Ch41）：C5 -> C9 零冲突拆迁；仅 `GET`/`HEAD`、`hasEncodingAnomaly` 拦截、零正则 `validOCIRepoName`/`validOCIRef`/`validOCIDigest`、固定时间戳 USTAR `.tar.gz < 2 KiB` 四重 SHA-256 自洽、零反射、零 OpSec 5 禁词、5 步兼容判定序（`registry` 严格零 `T1610`）。
- **纯 Go Apache Kafka 诱饵、OASIS SARIF 2.1.0、MongoDB Wire、自主 AI 画像、SOCKS5、虚拟补丁、实时 SIEM 与签名取证包安全边界**：
  - `internal/kafkadecoy`（包 #38, Ch39）：AST 零出站、4B 先检 `8..64 KiB`、CRC32-C 拒压缩位、SASL `clear()`、`Produce` 零扇出；SARIF 2.1.0 `MaxSARIFResults = 1024`、`ValidateSARIF <= 32 MiB`、第 22 端点 6 级流水线（`60 req/10s` + 弱 ETag `304` + 仅 `GET 200` 递增 `#74`）；
  - `internal/mongodecoy`（包 #37, Ch38）：AST 零出站、16B Header 先检 `16..64 KiB` + BSON 深度 `<= 8`、SASL `clear()`、8 类写零持久化；`internal/engine/profile.go` 零 LLM 零锁确定性评分、显式路由优先于 UA 防伪造、`/control/agent-profiles` `60 req/10s`；
  - `internal/socksdecoy`（包 #36, Ch37）：AST 零出站拨号、RFC 1929 密码 `clear()`、`BIND`/`UDP` `REP=0x07`、`8 KiB` 隧道上限；`internal/bridge/mitigate.go` & `console/mitigations.go` 零正则白名单、`Lstat`+`SameFile`、仅封 `L3`/`L4`、`k8s-netpol` 拆分 IPv4/IPv6 + IMDS 阻断；
  - `internal/siem`（包 #35, Layer-0 stdlib）：4 格式防注入、Fail-Open `1024 [16..16384]` 队列、禁重定向、`file:// 0600`、`clear(token)`；`ouroboros-evidence-v1` 6/7 冻结载荷 + 域分离 HMAC-SHA256 + 4 维反炸弹上限（抵御 **10 GiB 全零 gzip 炸弹**）+ `30 req/10s`。
- **MQTT 3.1.1 / C8 AI 认知陷阱 / gRPC h2c / 时间线 / 金丝雀 / TAXII 2.1 / AMQP / Search C7 / 签名策略 / 演练场 / Doctor 边界**：
  - 全部 **15 路解耦有线诱饵**零 `internal/engine` 导入，全部 **16 路非 HTTP 有线诱饵**零 `regexp`/`os/exec`；`internal/adversary` 100% 限于 `127.0.0.1:0` 本地回环（**15 路解耦诱饵**）；`internal/doctor` `Lstat`+`SameFile` + 密钥 `clear` + 纯数字回环防 SSRF + 核验 **78 族** + `421`；默认画像、4 套预设与全部自定义场景严格清零 5 词品牌泄露。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v8.1.0 在代码层将对外 HTTP/TLS 诱捕面（含 C9 OCI Registry v2）、**16 路非 HTTP 有线协议监听面（含 5 路 AST 零出站拨号证明诱饵：Modbus-TCP、NATS、Kafka、MongoDB 与 SOCKS5）**、联邦入站与签名包分发面、回环控制面（含 ATT&CK Navigator v4.5 导出、SARIF 2.1.0 导出、自主 AI 行为画像、虚拟补丁导出、取证包、Timeline 与 TAXII 2.1）及 Edge 管理面强制拆分为独立监听器，异步 SIEM 仅做单向出站推送（或本机 `0600` 文件追加）：

| 监听面 / 通道 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP / C9 OCI Registry v2 / C8 AI 认知陷阱 / Search C7 / 云密钥面 C6 / Docker C5 / WebSocket / AI 网关 / 云原生与迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | `StrictAuthority = false` 容忍任意 `Host`；请求体上限 `32 KiB`；WebSocket 帧 `<= 8 KiB`、`<= 16` 帧、`30s` 硬寿命；C9 OCI Registry v2 仅 `GET`/`HEAD`、层 `< 2 KiB` 零反射；`/.env` 保持 16 枚令牌追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID`，K8s Secret 同步暴露 `modbus_plc_endpoint`/`modbus_unit_id`；支持全 **42 通道**及离线金丝雀 Channel 33 跨 MTD 首兑入账。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`。 |
| **原生 HTTPS/WSS + 被动 TLS JA4 诱捕面** | `ouroboros serve -tls-listen`（默认 `""` 关闭） | 先过 `server.limited`（128 槽）再过 `tlsfp.WrapListener` 返回真实 `*tls.Conn`（`MinVersion: TLS 1.2`）；`MaxClientHelloBytes = 16 KiB`、`5s` peek 超时；PEM 私钥 `0600` 拒符号链接。 | 隔离 DMZ/蜜网直连或四层透传；生产可挂载经 `ouroboros doctor` 审计通过的 `0600` PEM 证书。 |
| **16 路非 HTTP 有线协议诱捕面（含 v8.1.0 Modbus-TCP ICS/OT 与 NATS、Kafka、MongoDB、SOCKS5）** | `ouroboros serve -{modbus,nats,kafka,mongo,socks,mqtt,grpc,amqp,ssh,redis,pg,mysql,ldap,memcached,smtp,dns}-listen`（默认 `""` 关闭） | 纯 Go 零正则；TCP 协议均 `MaxConns = 64` 分配前验长；**Modbus-TCP、NATS、Kafka、MongoDB 与 SOCKS5 五路均经 `go/ast` 证明绝对零出站拨号 + 凭据/写载荷 `clear()` 清零 + 零持久化**；Modbus-TCP 零真实 PLC 副作用与零 `0x03` 反射；NATS/Kafka 零扇出；MQTT 零 C2 中继；SMTP 零外发；UDP DNS `512B` 反放大 + 4096 桶 LRU。 | 仅在蜜网/工控隔离 VLAN / DMZ 部署，切勿与真实 PLC/生产数据库/消息总线混用；非 root 容器与 systemd 下绑定 `-modbus-listen 0.0.0.0:1502` 并经端口映射或 DNAT 转发标准 `:502`。 |
| **单向出站异步 SIEM/SOAR 导出通道** | `ouroboros serve -siem-format -siem-url [-siem-token-file] [-siem-index]`（默认关闭） | 无入站监听端口；有界队列 `1024 [16..16384]` 非阻塞 Fail-Open；`http(s)://` 禁重定向、`3s` 超时、`4096 B` 排干；`tls://` `TLS 1.2+`；`file://` 强制 `0600` + `Lstat`/`SameFile`；令牌 `0600` + `clear()`；`RedactTargetURL` 脱敏。 | 出口防火墙/K8s `NetworkPolicy` 仅放行指定内网 SIEM 收集器 IP:Port，优先使用 `tls://` 或 `https://`。 |
| **多节点 HMAC 联邦入站与签名包分发面** | `ouroboros serve -fed-listen`（默认 `""` 关闭）+ `-bundle-file`/`-bundle-key-file` | 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest` 与 `GET /federation/bundle`；强制 `0600` 密钥、前置恒定时间 HMAC（`±5m`，`401` 零 ETag 泄露）、`4096` Nonce Ring、`SIGHUP` 防回滚热重载。 | **严禁暴露至公网**；仅在私有 VPC/VPN 内网段互联并配白名单防火墙。 |
| **回环观测、ATT&CK Navigator v4.5、SARIF 2.1.0、自主 AI 画像、虚拟补丁、取证包、Timeline、TAXII 2.1、集群指挥面、攻击图谱、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081` 或 `off`）+ 可选 `-evidence-key-file` | `server.Local` 回环独占；`StrictAuthority = true`；连接槽 **`32`**；**Console UI `OUROBOROS v8.1` + 23 个强鉴权控制面端点（新增第 23 号 `GET|HEAD /control/export/attack-navigator.json`；可由 `ouroboros doctor -live-console` 自动化核验 78 族）**。 | **严禁**通过端口映射、K8s Service 或公网代理暴露；远程访问须经 SSH 隧道、mTLS 网关或共享回环侧车。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`、`-tls-listen`、`-policy-url` 与 `-admin`（默认 `off`） | 远程签名策略防回滚热更新 + `Authorization: ApiKey` 提取 + Per-IP 突发自动分流（4096 LRU 0-alloc）+ 原生 TLS 终结 + 多诱饵池 `1..16` + L3/L4 Tarpit `<= 5s`（零 `X-Ouroboros-*` 头）；`-admin` 回环独占暴露 `/edge/{stats,metrics (20 族),reload}`。 | `-console` 指向本机回环并配 `0600` `-key-file`；绝不对外暴露 `-admin`；首发建议 `-mode alert-only` 灰度。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 全部 14 份清单统一升级至 **`v8.1.0`**，维持无 Shell Distroless `nonroot`（`65532:65532`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`）、共享回环 Compose（`8081`/`8001` 永不对外映射）、硬化 `systemd`（`UMask=0077` + `CapabilityBoundingSet=` + 轮转日志 + `ExecReload=/bin/kill -HUP $MAINPID`）与 K8s Pod Security `restricted`（`subPath` 避开 `..data` 符号链接 + RAM `emptyDir` `0600` 密钥 + 默认全拒 `NetworkPolicy`），并在 `docker-compose.yml`、`k8s/deployment-ouroboros.yaml` 与 `systemd/ouroboros.service` 补充注释化的 **`-modbus-listen 0.0.0.0:1502`（非 root 非特权端口，经端口映射/Service/DNAT 转发标准 `:502`）**、`-nats-listen 0.0.0.0:4222`、`-kafka-listen 0.0.0.0:9092`、`-mongo-listen 0.0.0.0:27017`、`-socks-listen 0.0.0.0:1080`、`-siem-*` 与 `-evidence-key-file` 配置模板；上线前与变更后均可串联运行 `ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor` + `ouroboros-sim -gauntlet` + `ouroboros verify-evidence` 完成端到端安全闸门验证，详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)。

---

## 3. 观测、ATT&CK Navigator v4.5、SARIF 2.1.0、自主 AI 画像、虚拟补丁、取证包、OpenMetrics 鉴权、Console UI v8.1 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 23 个回环控制面接口）**：
  - 核心 **18 个控制面端点**：`GET /control/snapshot`、`GET /control/cluster`（含 `siem` 脱敏状态对象，鉴权前置 + 弱 ETag `304`）、**`GET|HEAD /control/export/attack-navigator.json`（第 23 端点：6 阶安全管线 + `60 req/10s` + 零正则 `?campaign=` + 弱 ETag `304` + `X-Ouroboros-Navigator-Techniques` + 仅 `GET 200` 递增 `#78`）**、`GET|HEAD /control/export/sarif.json`（6 级流水线 + `60 req/10s` + 零正则 `?campaign=` + 弱 ETag `304` + `X-Ouroboros-SARIF-Results` + 仅 `GET 200` 递增 `#74`）、`GET|HEAD /control/agent-profiles`（6 级流水线 + `60 req/10s` + 零正则 `?campaign=` + 弱 ETag `304` + `X-Ouroboros-Autonomous-Agents`）、`GET|HEAD /control/mitigations`（6 级流水线 + `60 req/10s` + 单参数 `format` + 弱 ETag `304` + 仅 `GET 200` 递增 `#70`）、`GET|HEAD /control/incident-bundle.tar.gz`（6 级流水线 + `30 req/10s` + 零正则 `?campaign=` + 仅 `GET` 递增 `#68`）、`GET /control/attack-graph`（`120 req/10s` + 查询域弱 ETag `304`，31 规范协议）、`GET /control/timeline`（`120 req/10s` + 零正则校验 + 查询域弱 ETag `304`）、`GET /control/signals?after=<uint64>`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`（全 **42 通道**）、`GET /control/export/stix21`、`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv`（OWASP 公式防护）、`GET /control/verdicts/stream`（`16 × 64` 槽，满载 `503`）、`GET /control/metrics`（原生 OpenMetrics，无 `ETag`）；
  - **5 个 OASIS TAXII 2.1 只读端点**：`GET /control/taxii2/`、`GET /control/taxii2/api/`、`GET /control/taxii2/api/collections/`、`GET /control/taxii2/api/collections/{id}/`、`GET /control/taxii2/api/collections/{id}/objects/`（鉴权前置 `401`/`403`、`120 req/10s` 限流、`Accept` 406、零正则查询校验与查询域弱 ETag `304`）。
- **OpenMetrics 低基数安全红线（总计 98 族 / 104 总时间序列，v8.1.0 冻结）**：
  - `GET /control/metrics` 严格冻结 **78 个指标族、84 条固定时间序列**（v8.1.0 仅新增 2 个无标签计数器：`#77 ouroboros_modbus_probes_total`、`#78 ouroboros_navigator_exports_total`；仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 枚举带标签）；
  - `GET /edge/metrics` 严格限定 **20 个指标族、20 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 带标签）；
  - **严禁**任何高基数或敏感标签（禁止 Modbus `unit_id`/`function_code`/`register_addr`、Navigator `campaign_id`/`technique_id`、NATS `subject`/`sid`/`queue`/`client_name`/`username`、OCI Registry `repo`/`ref`/`digest`/`tag`、Kafka `topic`/`group`/`client_id`、SARIF `rule_id`/`campaign_id`、MongoDB `database`/`collection`、自主 AI 画像 `campaign_id`/`archetype`、SOCKS5 `target_host`/`target_port`、虚拟补丁 `format`/`namespace`、SIEM 目标/Token、取证包 `bundle_id`/`sha256`、MQTT/Agent Trap/gRPC/Timeline/TAXII/AMQP/Search/Vault/Consul/etcd/LDAP/Memcached/MySQL/Container/JA4/SNI、IP、`worker_id`、`token_id`、`path`、`user_agent`、密钥与动态纪元前缀）。
- **Console UI `OUROBOROS v8.1` 严格 CSP 与 7 大高敏感前端模块纯 DOM / 纯 SVG XSS 免疫**：保持 `default-src 'none'; connect-src 'self'; script-src 'sha256-...'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` 零放松；`page.html` 绝对零 `http://`/`https://` 外链、零内联事件、零内联 `style`；全部 **7 大**受审模块（`ATTACK GRAPH`、`CLUSTER PLANE`、`TAXII 2.1`、`TIMELINE`、`EVIDENCE & SIEM`（含 `#exportSARIF` 与新增 `#exportNavigator`）、`MITIGATION EXPORT`、`AGENT PROFILER`）均受 `internal/console/console_test.go` 自动化静态审计，100% 通过 `createElementNS`/`createElement` + `.textContent` + `.replaceChildren()` + `addEventListener` 构建，严禁 `innerHTML`、`.style.*`、`<foreignObject>`、`<image>`、外链 URL 与内联事件处理器。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认严格取 TCP `RemoteAddr`，完全忽略 `X-Forwarded-For` / `X-Real-IP`。
- **受控反代模式（`-trust-proxy=true`）**：仅当流量经受信任的 `ouroboros-edge` / Nginx / Envoy 转发且无法绕过反代直连诱捕端口时开启。
- **TLS JA4 终止位置注意**：若希望 `ouroboros` 记录攻击者真实客户端的 TLS JA4 指纹，需让攻击流量直达 `ouroboros -tls-listen`（或四层 TCP 透传）。
- **16 路非 HTTP 有线监听面（含 Modbus-TCP、NATS/JetStream、Apache Kafka、MongoDB Wire 与 SOCKS5）**：均直接取对端网络套接字 IP（自动解包 IPv4-in-IPv6），绝不信任 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **Modbus-TCP ICS/OT 工控线缆诱饵（`internal/modbusdecoy`, v8.1.0）** | 仅 stdlib + `internal/scene`；`go/ast` 静态封杀出站拨号；7B MBAP 头先检 `ProtocolID==0` & `Length 2..254`（`ADU <= 260B`）再分配；`MaxConns = 64`、`MaxCommands = 128`、`IdleTimeout = 15s`、`ConnMaxDuration = 60s`；`0x0F`/`0x10` 扫描 `<= 4096B` 并 `defer clear()`；`0x03` 零写入反射；`0x2B/0x0E` PDU `<= 249B`；LIFO `defer`。 | 免疫 `0xFFFF` 超大帧 OOM、跨连接状态污染、攻击者字节拼接反射、内存凭据残留、工控转发滥用与 TCP EOF 遥测竞态。 |
| **MITRE ATT&CK Navigator v4.5 导出（`forensics/navigator.go` & `console/navigator.go`, v8.1.0）** | `ValidateAttackNavigator <= 16 MiB`、零 NUL/控制字节、仅 14 项冻结技术 ASCII 升序、`comment <= 512B` 脱敏前 5 条 indicator；在线 `60 req/10s` 零 goroutine 限流、`?campaign={id} <= 160B` 零正则校验、弱 ETag `304`、仅 `GET 200` 无锁递增 `#78`。 | 免疫未鉴权高频渲染 DoS、查询参数注入、控制字符/明文口令泄露与高基数指标膨胀。 |
| **NATS / JetStream 与 OCI Registry v2 C9（`natsdecoy` / `registry_decoy.go`）** | NATS `go/ast` 零出站 + `8 KiB` 行 / `64 KiB` 载荷先检后分配 + `CONNECT`/`PUB`/`HPUB` `clear()` 零持久化零扇出；C9 仅 `GET`/`HEAD`、编码异常 `400`、`< 2 KiB` USTAR `.tar.gz` SHA-256 自洽、零反射。 | 免疫超大行/载荷 OOM、ReDoS、消息扇出中继、路径穿越与大文件内存膨胀。 |
| **Apache Kafka 二进制线缆诱饵与 OASIS SARIF 2.1.0 导出（`kafkadecoy` / `sarif.go`）** | Kafka `go/ast` 零出站 + 4B 大端先检 `[8..64 KiB]` + RecordBatch v2 CRC32-C 拒压缩位 + SASL `clear()` + Produce 零扇出；SARIF `MaxSARIFResults = 1024`、`ValidateSARIF <= 32 MiB`、URI `<= 8` 段 (`<= 256 B`)、在线 `60 req/10s` + 弱 ETag `304`。 | 免疫 `1 GiB` 帧长 OOM、压缩炸弹、路径穿越与未鉴权高频渲染 DoS。 |
| **MongoDB Wire 文档库诱饵与自主 AI 行为画像（`mongodecoy` / `profile.go`）** | MongoDB `go/ast` 零出站连接 + 16B Header 先检 `16..64 KiB` + BSON 深度 `<= 8` + SASL `clear()` + 8 类写零持久化；画像纯函数零锁、样本 `<= 2048`、无符号秒差防溢出、`NaN`/`±Inf` 净化、`/control/agent-profiles` `60 req/10s` + 弱 ETag `304`。 | 免疫 BSON 递归/OOM 炸弹、明文密码残留、UA 伪造刷分、整数溢出与前端 DOM XSS。 |
| **SOCKS5 代理诱饵与零重构虚拟补丁编译器（`socksdecoy` / `mitigate`）** | SOCKS5 `go/ast` 零出站拨号 + `8 KiB` 隧道上限 + 密码 `clear()` + `BIND`/`UDP` `REP=0x07`；虚拟补丁零正则白名单、`<= 16 MiB` 单输入、`256` IP / `128` 路径 / `64` 令牌、原子 `0644`、`GET|HEAD /control/mitigations` `60 req/10s`。 | 免疫开放代理跳板、SSRF、配置/YAML/WAF 注入与符号链接覆盖。 |
| **实时 SIEM/SOAR 导出器与签名事件取证包（`internal/siem` / `ouroboros-evidence-v1`）** | SIEM Layer-0 stdlib、队列 `1024 [16..16384]` 非阻塞、禁重定向、`file:// 0600`、`clear(token)`；取证包 6/7 冻结载荷 + 32M/64f/16M/64M 四维反炸弹（抵御 10 GiB 全零 gzip 炸弹）、仅 `TypeReg`、`30 req/10s`。 | 免疫下游故障拖垮蜜罐、日志注入、压缩炸弹 OOM、符号链接/路径穿越逃逸与 1 字节篡改。 |
| **MQTT 3.1.1 / C8 Agent Trap / gRPC h2c / 时间线 / 金丝雀 / TAXII 2.1 / AMQP / Search C7 / Bundle** | MQTT `64 KiB` + 零 C2 中继；C8 7 路由仅 `GET`/`HEAD`；gRPC `64 KiB` 帧 / 禁压炸弹；Timeline `120 req/10s`；Canary 严限 Ch33；TAXII `120 req/10s`；AMQP `64 KiB` + 表深 `<= 4`；Bundle `<= 8 MiB` 先认证再解码 + `StrictGreater` 防回滚。 | 免疫变长/帧长/HPACK/表深炸弹 OOM、C2 中继、策略投毒与回滚降级。 |
| **HTTP/TLS/Console 连接、SSE、攻击图谱、演练场与云密钥面** | HTTP/TLS 独立 `128` 槽、Console `32` 槽、SSE `16 × 64` 槽；`/control/attack-graph` `120 req/10s`、`max_nodes 8..512`、硬边 `1024`；演练场 100% 本地回环；Edge `MaxBurstTrackedIPs = 4096`（0 alloc）+ `Breaker` 300s 0-alloc。 | 限制 FD 耗尽、慢消费者阻塞、图爆炸 OOM、NAT 误伤与单诱饵宕机。 |
| **其他有线诱饵、Doctor、TLS JA4、WebSocket、24/7 日志轮转、联邦与 OpenMetrics** | TCP 诱饵 `MaxConns = 64` 分配前验长；DNS `512B` 反放大 + 4096 桶；Doctor 纯数字回环防 SSRF（核验 **78 族** + `421`）；日志轮转 `0..16` 备份 `0600` `O_EXCL`；联邦 `<= 256 KiB`、`±5m` + `4096` Nonce Ring；OpenMetrics 严格锁死 `84`（Core）+ `20`（Edge）= **`104`** 条固定序列。 | 免疫帧长炸弹、开放中继、反射放大、SSRF/DNS Rebinding、磁盘爆满、联邦风暴与 TSDB 基数爆炸。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 50 个 `func Fuzz*` 跨 31 个包）

v8.1.0 在所有解析不可信外部输入、线缆编码、ATT&CK Navigator / SARIF 序列化校验、OCI 镜像仓库路由、行为画像与策略/配置生成的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 **40/40 有测包**常规执行）：

- **纯 Go Modbus-TCP ICS/OT 工控线缆、MBAP 防 OOM 与 9-FC 状态机（`internal/modbusdecoy/fuzz_test.go`，1 个目标，v8.1.0 新增）**：**`FuzzModbusWireAndMBAP`（Fuzz #49）**
- **离线取证双格式 JSONL/OCSF 流式解析、签名事件取证包防炸弹验签、OASIS SARIF 2.1.0 与 MITRE ATT&CK Navigator v4.5 渲染/强审闭环（`internal/forensics/fuzz_test.go`，4 个目标，v8.1.0 +1）**：`FuzzForensicsIngest`、`FuzzEvidenceBundleVerify`、`FuzzForensicsSARIFRenderAndValidate`、**`FuzzForensicsAttackNavigatorRenderAndValidate`（Fuzz #50）**
- **纯 Go NATS / JetStream 文本线缆协议、防 OOM 与零正则主题匹配（`internal/natsdecoy/fuzz_test.go`，1 个目标）**：`FuzzNATSWireAndSubjects`
- **有界 GraphQL、S3 游标、AI 网关、WebSocket 帧、Docker C5、云密钥控制面、Search 搜索集群诱饵、C8 AI Agent 认知陷阱与 C9 OCI Registry v2 路由（`internal/site/fuzz_test.go`，9 个目标）**：`FuzzGraphQLParser`、`FuzzS3ContinuationCursor`、`FuzzAIGatewayRequest`、`FuzzWSFrameParser`、`FuzzContainerAPIRequest`、`FuzzSecretsPlaneRequest`、`FuzzSearchDecoyRequest`、`FuzzAgentTrapRoutes`、`FuzzRegistryV2Routes`
- **纯 Go Apache Kafka 二进制线缆帧、RecordBatch v2 CRC32-C 与 9 API 状态机（`internal/kafkadecoy/fuzz_test.go`，1 个目标）**：`FuzzKafkaWireFrameAndRecordBatch`
- **纯 Go MongoDB Wire (`OP_MSG`/`OP_QUERY`) 与 BSON 1.1 状态机（`internal/mongodecoy/fuzz_test.go`，1 个目标）**：`FuzzMongoWireAndBSON`
- **自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/fuzz_test.go`，1 个目标）**：`FuzzEngineAgentProfileClassifier`
- **纯 Go SOCKS5 (RFC 1928/1929) 线缆与隧道状态机（`internal/socksdecoy/fuzz_test.go`，1 个目标）**：`FuzzSOCKS5WireAndTunnel`
- **预渗透报告编译、OpSec 净化与零重构虚拟补丁 4 格式防注入（`internal/bridge/fuzz_test.go`，2 个目标）**：`FuzzBridgeCompileBundle`、`FuzzBridgeMitigateInjectionDefense`
- **纯 Go 四格式 SIEM/SOAR 编码与全字段防注入转义（`internal/siem/fuzz_test.go`，1 个目标）**：`FuzzSIEMFormatAndEscape`
- **纯 Go MQTT 3.1.1 / 3.1 线缆包解码与 §4.7.2 `$SYS` 隔离（`internal/mqttdecoy/fuzz_test.go`，1 个目标）**：`FuzzMQTTPacketDecode`
- **纯 Go gRPC / HTTP/2 (h2c) 帧解析、HPACK/Huffman 与 Protobuf 串提取（`internal/grpcdecoy/fuzz_test.go`，1 个目标）**：`FuzzGRPCH2FrameAndHPACK`
- **Console 攻击拓扑图谱、OASIS TAXII 2.1 与杀伤链时间线查询零正则强校验（`internal/console/fuzz_test.go`，3 个目标）**：`FuzzConsoleAttackGraphQuery`、`FuzzConsoleTAXII2Query`、`FuzzConsoleTimelineQuery`
- **纯 Go 多格式离线金丝雀资产合成与防注入验证（`internal/canary/fuzz_test.go`，1 个目标）**：`FuzzCanaryGenerate`
- **纯 Go AMQP 0-9-1 帧解析、字段表递归防护与连接状态机（`internal/amqpdecoy/fuzz_test.go`，1 个目标）**：`FuzzAMQPReadFrame`
- **签名策略/场景分发包 7 步验签与防篡改（`internal/bundle/fuzz_test.go`，1 个目标）**：`FuzzBundleVerify`
- **边缘代理策略加载、RE2 编译、Per-IP 突发 LRU 跟踪器与远程签名包 Fail-Safe 热切换（`internal/edge/fuzz_test.go`，3 个目标）**：`FuzzEdgePolicyLoad`、`FuzzEdgeBurstTracker`、`FuzzEdgeBundleApply`
- **自主攻击演练场配置与计分卡三格式渲染（`internal/adversary/fuzz_test.go`，1 个目标）**：`FuzzAdversaryOptionsAndScorecard`
- **RFC 4511 LDAPv3 ASN.1 BER 解码与目录会话状态机（`internal/ldapdecoy/fuzz_test.go`，1 个目标）**：`FuzzLDAPBERParser`
- **Memcached ASCII 线缆协议与分配前长度防爆解析（`internal/memcacheddecoy/fuzz_test.go`，1 个目标）**：`FuzzMemcachedParser`
- **MySQL Protocol v10 线缆与词法 SQL 状态机（`internal/mysqldecoy/fuzz_test.go`，1 个目标）**：`FuzzMySQLWireProtocol`
- **纯 Go TLS ClientHello JA4 解析（`internal/tlsfp/fuzz_test.go`，1 个目标）**：`FuzzTLSClientHelloJA4`
- **令牌与封闭配置解析（`internal/scene/fuzz_test.go`，3 个目标）**：`FuzzExtractRawToken`、`FuzzVerifyAnyToken`、`FuzzCompileScenario`
- **多节点 HMAC 联邦信封解析与防重放（`internal/federation/fuzz_test.go`，1 个目标）**：`FuzzFederationEnvelope`
- **RFC 1035 UDP DNS 线缆与防环解析（`internal/dnsdecoy/fuzz_test.go`，1 个目标）**：`FuzzDNSWirePacket`
- **RFC 4253 二进制 SSH 解包与 HASSH（`internal/sshdecoy/fuzz_test.go`，1 个目标）**：`FuzzSSHReadPacketAndHASSH`
- **Redis RESP2/RESP3 有界解析器（`internal/redisdecoy/fuzz_test.go`，1 个目标）**：`FuzzRedisRESPParser`
- **PostgreSQL v3.0 线缆解析与词法 SQL 状态机（`internal/pgdecoy/fuzz_test.go`，1 个目标）**：`FuzzPGWireProtocol`
- **RFC 5321/4954 ESMTP/SMTP 线缆与零存储黑洞解析（`internal/smtpdecoy/fuzz_test.go`，1 个目标）**：`FuzzSMTPWireParser`
- **五格式场景离线解析与零密钥编译（`internal/forge/fuzz_test.go`，2 个目标）**：`FuzzForgeParseAuto`、`FuzzForgeParseHARAndAccessLog`
- **封闭 Schema JSON 解码器（`internal/safejson/decode_test.go`，1 个目标）**：`FuzzDecodeReview`

> [!NOTE]
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `deploy/systemd/`（`MemoryMax` / `CPUQuota` + 全套硬化指令）或 `deploy/k8s/`（Pod Security `restricted` + `NetworkPolicy` + 资源配额）限制进程总内存、CPU 与网络带宽，并在上线前运行 `ouroboros-bridge verify-bundle`、`ouroboros-bridge drift`、`ouroboros doctor`、`ouroboros-sim -gauntlet` 与 `ouroboros verify-evidence` 完成自动化核验。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、MITRE ATT&CK Navigator v4.5 与 OASIS SARIF 2.1.0 标准互操作导出、自主 AI 攻击体行为画像、跨协议关联、零重构虚拟补丁生成、实时多格式 SIEM/SOAR 转发、密码学签名事件取证包归档与全协议诱捕，Ouroboros 会记录攻击来源 IP、`User-Agent`、规范化 `vhost`、36 字节被动 TLS JA4 指纹（`ja4`）、请求方法/路径/经脱敏的查询串（`Query`/`Summary` 在送往 ATT&CK Navigator、SARIF、SIEM 与离线记录流时自动掩码敏感凭据值为 `[REDACTED]`）、截断清理后的载荷样本（`<= 512 B`）、**16 路非 HTTP 诱饵**脱敏元数据（绝不记录明文密码、Modbus-TCP `0x0F`/`0x10` 原始写入字节、NATS `auth_token`/`jwt`/`nkey`/`sig` 与 `PUB`/`HPUB` 持久化正文、SCRAM Proof、Kafka `Produce` 持久化内容、邮件正文、AMQP 发布载荷明文或 gRPC 压缩解压值）及 **42 通道** HoneyToken 血缘（绝不落盘任何签名密钥或 SIEM 认证 Token）。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、工控隔离网、云环境或受控演练靶场中部署 Ouroboros。`-log` 及其全部轮转备份与 `file://` SIEM 输出均以 `0600` 权限创建；请妥善保管日志、TLS 私钥、SIEM 认证 Token（`-siem-token-file`）、事件取证包签名密钥（`-evidence-key-file`）、金丝雀/签名包/联邦密钥、导出的 ATT&CK Navigator 覆盖层与 SARIF 2.1.0 报告、签名事件取证归档包（`.tar.gz`）、导出的生产虚拟补丁配置及各类威胁情报导出。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、工控/消息总线/镜像仓库/文档库与内网代理诱捕、MITRE ATT&CK Navigator v4.5 与 OASIS SARIF 2.1.0 主动防御报告标准互操作导出、自主 AI 攻击体行为画像、零重构虚拟补丁规则编译、实时 SIEM/SOAR 导出、密码学签名事件取证归档与验签、离线/在线杀伤链血缘时间线、离线多格式金丝雀诱饵生成、OASIS TAXII 2.1 只读威胁情报输出、自主攻击演练验证、签名策略分发与漂移审计、部署安全自检、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现任何高风险安全问题（Modbus-TCP 诱饵出站拨号/MBAP OOM/`0x03` 写反射/`0x0F`/`0x10` 明文写字节残留/OpSec 泄露、ATT&CK Navigator v4.5 控制字符或明文密钥泄露/`ValidateAttackNavigator` 绕过/`/control/export/attack-navigator.json` 鉴权前泄露、NATS 诱饵出站拨号/OOM/扇出、C9 OCI Registry v2 输入反射/SHA-256 漂移、Kafka Broker 诱饵出站连接/压缩炸弹、SARIF 2.1.0 路径穿越/`ValidateSARIF` 绕过、Console UI v8.1 `page.html` 外链或 7 处审计模块 DOM XSS、MongoDB/SOCKS5 出站连接或 BSON/SASL 缺陷、自主 AI 画像引擎 UA 伪造刷分、虚拟补丁注入绕过、SIEM 防注入/Token 泄露/重定向 SSRF、事件取证包压缩炸弹/验签绕过、MQTT/C8/gRPC/Timeline/Canary/TAXII/AMQP/Search/Bundle/Federation/Edge/Doctor/TLS/WS/日志轮转/解析 panic 或有界 DoS 绕过），请**勿**在公开 Issue 披露细节或附上真实密钥/日志，请通过仓库 GitHub Security Advisories 私密提交版本、脱敏配置与最小复现步骤。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [Modbus-TCP 工控诱饵与 MITRE ATT&CK Navigator v4.5 导出手册（v8.1.0）](docs/modbus-and-attack-navigator.md)
- [NATS/JetStream 消息总线线缆诱饵与 OCI Registry v2 镜像仓库蜜罐面手册（v8.0.0）](docs/nats-and-oci-registry.md)
- [Apache Kafka 二进制线缆诱饵与 OASIS SARIF 2.1.0 主动防御导出手册（v7.3.0）](docs/kafka-and-sarif-export.md)
- [MongoDB Wire 线缆诱饵与自主 AI 攻击智能体行为画像手册（v7.2.0）](docs/mongodb-and-agent-profiler.md)
- [SOCKS5 内网横向代理诱饵与零重构虚拟补丁编译器手册（v7.1.0）](docs/socks5-and-virtual-patching.md)
- [实时多格式 SIEM/SOAR 导出器与密码学签名事件取证包手册（v7.0.0）](docs/siem-and-evidence-bundles.md)
- [MQTT 3.1.1 IoT/OT 诱饵与 AI Agent 认知陷阱手册（v6.4.0）](docs/mqtt-and-agent-trap.md)
- [gRPC / HTTP/2 诱饵与杀伤链血缘时间线手册（v6.3.0）](docs/grpc-and-timeline.md)
- [离线多格式金丝雀诱饵与 OASIS TAXII 2.1 威胁情报服务手册（v6.2.0）](docs/canary-and-taxii2.md)
- [AMQP 0-9-1 消息队列诱饵、合成搜索集群诱饵与全栈观测升级手册（v6.1.0）](docs/amqp-and-search-decoys.md)
- [签名策略分发包、集群指挥面与边缘防回滚热更新手册（v6.0.0）](docs/signed-bundles-and-cluster-plane.md)
- [自主攻击演练场与纯 SVG 攻击拓扑图谱手册（v5.3.0）](docs/adversarial-gauntlet-and-graph.md)
- [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](docs/secrets-plane-and-drift.md)
- [数据面、工控、目录/缓存、文档库、消息总线与邮件凭据诱捕手册](docs/data-decoys.md)
- [MySQL v10、Docker Engine 容器逃逸诱捕与 Doctor 部署自检手册](docs/mysql-container-and-doctor.md)
- [原生 TLS JA4、WebSocket 与 24/7 韧性运维手册](docs/tls-ja4-and-websocket.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge v8.1.0）](docs/edge-proxy.md)
- [离线五格式场景编译器、语义 Diff 与金丝雀生成器指南（ouroboros-forge v8.1.0）](docs/forge.md)
- [Bridge 策略编译器、虚拟补丁编译、签名分发、Drift 漂移审计与 Sim 演练场指南（v8.1.0）](docs/bridge.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及 14 项 ATT&CK 离线取证手册](docs/federation-and-forensics.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [可观测性、Console UI v8.1、行业预设与生产编排手册（v8.1.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v8.1.0）](docs/benchmarks.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
