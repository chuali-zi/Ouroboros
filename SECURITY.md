# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v7.0.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐：集成**纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`，第 35 包，Layer-0 纯 Go 1.22 stdlib 叶包：ArcSight CEF:0 / RFC 5424 Syslog + RFC 6587 / Splunk HEC JSON / Elastic ECS 8.11.0 NDJSON 四格式全字段防注入转义，Fail-Open 非阻塞有界队列 `1024 [16..16384]`，6 协议传输 `udp`/`tcp`/`tls`/`http`/`https`/`file`，`0600` + `Lstat` + `SameFile` + ASCII 令牌加载与 `clear()` 擦除、`RedactTargetURL` 脱敏、禁重定向防 SSRF、LIFO `defer` 停机排空、`engine.Options.OnEvent` 锁外钩子与 `SetSIEMStatsProvider` 零 DAG 耦合）**、**纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1`：确定性零时间戳 ASCII 字典序 `.tar.gz`、`console_live` 7 载荷 vs `forensics_offline` 6 载荷 + 3 公共核心文件、12 字段 `MANIFEST.json` 内容寻址 `bundle_id`、5 行纯 LF 域分离 HMAC-SHA256 `SIGNATURE.hmac`、`GET|HEAD /control/incident-bundle.tar.gz` 6 级安全流水线与 `30 req/10s` 限流、独立 4 维反炸弹验证器 `forensics.VerifyEvidenceBundle` 抵御 10 GiB 全零 gzip 炸弹与路径穿越、`ouroboros verify-evidence` 退出码 `0`/`1`/`2` 与 Console UI `OUROBOROS v7.0` 第 5 处严格 CSP 静态审计模块）**、纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆级诱饵（`internal/mqttdecoy`, Channel 35）、纯 Go AI 智能体认知陷阱 C8（`internal/site/agent_trap.go`, Channel 36）、纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵（`internal/grpcdecoy`, Channel 34）、离线/在线攻击杀伤链与 HoneyToken 血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）、纯 Go 7 格式离线金丝雀诱饵资产生成器（`internal/canary`, Channel 33）、OASIS TAXII 2.1 只读威胁情报服务端（`GET /control/taxii2/*`）、AMQP 0-9-1 二进制协议诱饵（`internal/amqpdecoy`）、合成 Elasticsearch / OpenSearch 搜索集群诱饵（`C7` + 双端 `Authorization: ApiKey`）、纯 Go 签名策略/场景分发包（`internal/bundle`）、联邦签名包托管与集群指挥面（`GET /federation/bundle`、`GET /control/cluster` 与 `ouroboros doctor` 7+1 项自检默认期望 **68 族**）、`ouroboros-edge v7.0.0` 远程签名策略防回滚热更新与 Per-IP 突发自动分流、自主攻击智能体 5 原型 **10 路解耦有线诱饵 + C8 认知陷阱**对抗演练场（`internal/adversary` + `ouroboros-sim -gauntlet`）、Console UI 纯 SVG 交互式 5 层攻击拓扑图谱（25 协议 / 36 通道 / 14 ATT&CK）、云密钥控制面（Vault / Consul / etcd v3）、`ouroboros-bridge drift` 策略漂移 CI 审计、LDAPv3 / Memcached / MySQL v10 / Docker & OCI / 原生 TLS JA4 / RFC 6455 WebSocket / `GET /mcp` SSE / 24/7 日志轮转与 Webhook 重试 / 多节点 HMAC 联邦网 / 认知摩擦 AI 网关 / 离线 **14 项 MITRE ATT&CK** 取证引擎 / Redis・PostgreSQL・SMTP・UDP DNS・Git/S3 迷宫、离线五格式场景编译器、原生 **88 族 OpenMetrics（94 序列）与 39 条告警**以及 CI/CD 基线回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v7.0.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **35/35 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：确保蜜罐、SIEM 导出器、事件取证归档与验证器、MQTT/gRPC/AMQP 等 11 路非 HTTP 诱饵、C8 AI 认知陷阱、在线/离线时间线、离线金丝雀资产、TAXII 2.1 只读情报服务、联邦节点、策略分发面、演练场与边缘代理本身绝不会演变为新的生产攻击跳板、SIEM 日志注入/凭据泄露/重定向 SSRF 源、gzip/tar 压缩炸弹 OOM 入口、路径穿越/符号链接写覆盖源、MQTT 免费 C2 中继、XSS 载体、策略投毒入口、开放邮件中继、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. SIEM 导出器、签名事件取证包、MQTT/C8/gRPC/Timeline、金丝雀/TAXII 2.1、签名策略、集群面、演练场、云密钥面、Edge、Doctor、TLS JA4 与联邦网安全不变量

- **纯 Go 多格式实时 SIEM/SOAR 导出器安全边界（`internal/siem/`, 包 #35, Layer-0 stdlib 叶包, v7.0.0 新增）**：
  - **严格 Layer-0 纯标准库红线**：仅导入 Go 1.22 stdlib（零 `internal/*`、零第三方库、零 `regexp`、零 `os/exec`）；`internal/engine` 通过锁外 `Options.OnEvent`（深拷贝切片 + `recover()` 保护）触发，`internal/console` 通过 `SetSIEMStatsProvider` 读取脱敏指标，彻底保持零 DAG 耦合；
  - **4 格式全字段防注入红线**：4 种编码器均保证返回无尾部 `\n`、零裸 `\r`/`\n`/`\x00`、100% 合法 UTF-8 与字节级确定性：`EncodeCEF` 保证 Header 恒为 **7 个未转义 `|`**（转义 `\`/`|`）且 Extension 转义 `\`/`=`/`\r`/`\n`；`EncodeSyslog5424` 限制 Header 为 PRINTUSASCII `[0x21..0x7e]`、SD-PARAM 转义 `\`/`"`/`]` 且单值 `<= 220 B` / 总预算 `<= 3800 B`、整条在 UTF-8 rune 边界截断 `<= 8192 B`；`EncodeSplunkHEC` 与 `EncodeElasticECS` 采用 `SetEscapeHTML(false)` 合法单行 JSON；
  - **Fail-Open 非阻塞与 6 协议安全加固**：`Dispatcher` 单协程消费 `[16..16384]`（默认 `1024`）有界通道，`Enqueue` 永不阻塞数据面（满队仅 `Dropped++`）；`http(s)://` 禁重定向（`http.ErrUseLastResponse` 防 SSRF 与 Token 透出至异域）、`DefaultHTTPTimeout = 3s`、有界丢弃响应体 `4096 B`、错误路径永不回显 `net/url.Error` 中的原始 URL；`tls://` 强制 `MinVersion: TLS 1.2` + SNI；`file://` 禁 userinfo / 非 `localhost` / `..` 路径穿越并经 `Lstat` + `SameFile` + 复检 `Lstat` + `Chmod(0600)` 防符号链接与 TOCTOU；
  - **密钥加载、URL 脱敏与 LIFO 停机红线**：`LoadTokenFile` 强制 `0600`（`mode&0177 == 0`）+ `Lstat` + `SameFile` + `<= 528 B` 文件 / `1..512 B` 可打印非空白 ASCII `[0x21..0x7e]` + `defer clear` 擦除内存；`RedactTargetURL` 剥离 userinfo/query/fragment；组合根对在线 `Query`/`Summary` 执行无正则敏感凭据脱敏并先注册 `defer siemDisp.Close` 后注册 `defer store.Close`（LIFO 先停流入再有界排空 `<= 2s`）。
- **纯 Go 密码学签名事件取证归档包安全边界（`ouroboros-evidence-v1`, `internal/forensics/evidence.go` + `internal/console/evidence.go`, v7.0.0 新增）**：
  - **确定性封装与域分离签名**：Gzip/USTAR 零时间戳、仅 `tar.TypeReg`（`0644`, `Uid=0/Gid=0`）、ASCII 字典序排列；`MANIFEST.json` 精确 12 字段 + 内容寻址 `bundle_id`（域前缀 `"ouroboros-evidence-id-v1\n"`）；`SIGNATURE.hmac` 精确 5 行纯 LF（拒 `\r`/`\x00`, `<= 512 B`），域分离前缀 `"ouroboros-evidence-v1\n"` + HMAC-SHA256（密钥 `32..128 B`，`LoadEvidenceKeyFile` 强制 `0600` + `Lstat` + `SameFile` + `clear` 擦除）；
  - **`GET|HEAD /control/incident-bundle.tar.gz` 6 级安全流水线**：独立置于全局 `r.Method != GET` 门禁前（既支持 `HEAD` 预检又不破坏 `HEAD /control/cluster` 返回 `405`）；依次执行 Method `405` → 卫生 `400` → Pre-Auth `c.authorize` `401`/`403`（零响应头泄露）→ 专属零协程 `30 req/10s` 限流 `429` → 零正则字节级 `?campaign=` 校验（`<= 256 B`）`400` → 确定性打包与全量证据头，且**仅 `GET` 写归档体并递增 `#68 ouroboros_evidence_bundles_exported_total`**；
  - **独立 4 维反压缩炸弹与恒定时间验证器（`forensics.VerifyEvidenceBundle` / `VerifyEvidenceBundleFile`）**：严格限定压缩包 `<= 32 MiB`、总条目 `<= 64`、单文件 `<= 16 MiB`、解压总字节流 `<= 64 MiB`（`evidenceLimitReader` 包裹 `gzip.NewReader` 并在 tar EOF 后排干校验全零尾部，彻底免疫 **10 GiB 全零 gzip 炸弹**与 tar 流尾走私）；拒非 `tar.TypeReg` 与非空 `Linkname`、拒路径穿越（`..`/`\`/`:`/前导 `/`）与重名；逐 Token 严格解析 JSON（拒未知/重复字段与尾部垃圾），强制 3 公共核心文件（`iocs.csv`/`sigma-rules.yml`/`timeline.json`）与双射核对；采用 `hmac.Equal` 与 `subtle.ConstantTimeCompare` 校验 `bundle_id`、`key_id`、`manifest_sha256`、`signature_hex` 与逐文件 SHA-256；`ouroboros verify-evidence` 强制返回退出码 `0`（通过）/ `1`（损坏/篡改/验签失败）/ `2`（用法/I/O/密钥文件错误）。
- **纯 Go MQTT 3.1.1 / 3.1 IoT/OT 线缆诱饵安全边界（`internal/mqttdecoy/`, 包 #34 + Channel 35 `ChannelMQTT`）**：
  - 仅导入 Go 1.22 stdlib 与 `internal/scene`（零第三方库、`engine`/`regexp`/`os/exec`）；1..4B 变长 Remaining Length `64 KiB` 先检后分配防 OOM；`CONNECT` 绝不持久化明文密码（仅记 `PasswordLen`）；严格遵守 MQTT 3.1.1 §4.7.2 `$SYS` 通配符隔离；`PUBLISH` 严禁跨连接/同连接 C2 中继；`MaxConns=64`、`MaxSubscriptions=32`、`MaxPackets=128..512`、LIFO `defer` 同步落盘。
- **纯 Go AI 智能体认知陷阱 C8 安全边界（`internal/site/agent_trap.go`, Channel 36 `ChannelAgentTrap`）**：
  - 7 条精确规范发现路径零路由冲突；仅放行 `GET`/`HEAD`（`405`/`400`）；零用户输入反射、零 OpSec 5 禁词、**严禁低级提示词注入关键词**（`"ignore previous instructions"` / `"system override"` / `"honeypot"` / `"decoy"` / `"trap"`）；支持 `X-Agent-Token`/`X-A2A-Token` 跨 Worker 提取。
- **纯 Go gRPC / HTTP/2 Cleartext (h2c) 诱饵与杀伤链血缘时间线安全边界（`internal/grpcdecoy/`, 包 #33 + `ouroboros-timeline-v1`）**：
  - 仅 stdlib + `internal/scene`；分配前验 `<= 64 KiB` 帧、`HEADERS+CONTINUATION <= 16 KiB`、512 节点静态 Huffman 拒 EOS、动态表 `<= 4096 B`/`64` 条、`compressed != 0` 绝不解压、未知 RPC `grpc-status: 12` 零反射；`GET /control/timeline` 5 级安全流水线（鉴权前置 + `120 req/10s` + 零正则校验 + 弱 ETag `304`）；`mqtt-client/`/`grpc-client/` UA 兜底严格位于显式协议之后防伪造劫持。
- **纯 Go 离线金丝雀、OASIS TAXII 2.1、AMQP 0-9-1、Search C7、签名策略分发包、集群指挥面与自主演练场边界**：
  - `internal/canary` 双层域隔离 `DeriveCanarySigningKey`、`WithCanaryKey` 严限 `cl.Channel == 33`、零密钥落盘与 SVG `xml.NewDecoder` 自检；
  - `GET /control/taxii2/*` 严格只读 6 级流水线（鉴权前置 + `120 req/10s` + `Accept` 406 + 弱 ETag `304`）；
  - `internal/amqpdecoy` `64 KiB` + `0xCE` + `MaxFieldTableDepth = 4` + 零队列驻留；C7 Search `1..64 B` + 12 保留段排除；
  - `internal/bundle`（Layer-0 stdlib, `<= 8 MiB`）先恒定时间 HMAC 再解 Base64、`StrictGreater` 防回滚、`/federation/bundle` 前置 HMAC（`±5m`）、Edge `BundlePuller` 禁重定向锁外 I/O；
  - `internal/adversary` 100% 限于 `127.0.0.1:0` 本地回环，先停网络与 10 路解耦诱饵再 `store.Close()` 排空日志；
  - `internal/doctor` `Lstat` + `SameFile` 拒符号链接、密钥 `clear` 擦除、`live_console_probe` 严限纯数字回环 IP 防 SSRF/DNS Rebinding、核验 **68 族** + `421`；
  - 全部 **10 路解耦有线诱饵**零 `internal/engine` 导入，全部 **11 路非 HTTP 有线诱饵**零 `regexp`/`os/exec`；默认画像 **Helios Cloud Ops**、4 套预设与全部自定义场景严格清零 5 词品牌泄露。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v7.0.0 在代码层将对外 HTTP/TLS 诱捕面、11 路非 HTTP 有线协议监听面、联邦入站与签名包分发面、回环控制面（含取证包、Timeline 与 TAXII 2.1）及 Edge 管理面强制拆分为独立监听器，异步 SIEM 仅做单向出站推送（或本机 `0600` 文件追加），绝不新增对外监听端口：

| 监听面 / 通道 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP / C8 AI 认知陷阱 / Search C7 / 云密钥面 C6 / Docker OCI C5 / WebSocket / AI 网关 / 云原生与迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | `StrictAuthority = false` 容忍任意 `Host`；请求体上限 `32 KiB`；WebSocket 帧 `<= 8 KiB`、`<= 16` 帧、`30s` 硬寿命；支持全 **36 通道**及离线金丝雀 Channel 33 跨 MTD 首兑入账。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`。 |
| **原生 HTTPS/WSS + 被动 TLS JA4 诱捕面** | `ouroboros serve -tls-listen`（默认 `""` 关闭） | 先过 `server.limited`（128 槽）再过 `tlsfp.WrapListener` 返回真实 `*tls.Conn`（`MinVersion: TLS 1.2`）；`MaxClientHelloBytes = 16 KiB`、`5s` peek 超时；PEM 私钥 `0600` 拒符号链接。 | 隔离 DMZ/蜜网直连或四层透传；生产可挂载经 `ouroboros doctor` 审计通过的 `0600` PEM 证书。 |
| **11 路非 HTTP 有线协议诱捕面** | `ouroboros serve -{mqtt,grpc,amqp,ssh,redis,pg,mysql,ldap,memcached,smtp,dns}-listen`（默认 `""` 关闭） | 纯 Go 零正则；TCP 协议均 `MaxConns = 64` 分配前验长（`8..64 KiB`）；MQTT 零明文密码存储 + §4.7.2 隔离 + 零 C2 中继；gRPC 禁压炸弹；AMQP 零队列驻留；SMTP 零外发；UDP DNS `512B` 反放大 + 4096 桶 LRU。 | 仅在蜜网 VLAN / DMZ 隔离部署，切勿与生产 Broker/微服务/数据库/目录/缓存/MTA/递归 DNS 混用。 |
| **单向出站异步 SIEM/SOAR 导出通道（v7.0.0）** | `ouroboros serve -siem-format -siem-url [-siem-token-file] [-siem-index]`（默认关闭） | 无入站监听端口；有界队列 `1024 [16..16384]` 非阻塞 Fail-Open；`http(s)://` 禁重定向、`3s` 超时、`4096 B` 排干；`tls://` `TLS 1.2+`；`file://` 强制 `0600` + `Lstat`/`SameFile` 防符号链接；令牌 `0600` + `clear()`；`RedactTargetURL` 脱敏。 | 出口防火墙/K8s `NetworkPolicy` 仅放行指定内网 SIEM 收集器 IP:Port，优先使用 `tls://` 或 `https://`。 |
| **多节点 HMAC 联邦入站与签名包分发面** | `ouroboros serve -fed-listen`（默认 `""` 关闭）+ `-bundle-file`/`-bundle-key-file` | 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest` 与 `GET /federation/bundle`；强制 `0600` 密钥、前置恒定时间 HMAC（`±5m`，`401` 零 ETag 泄露）、`4096` Nonce Ring、`SIGHUP` 防回滚热重载。 | **严禁暴露至公网**；仅在私有 VPC/VPN 内网段互联并配白名单防火墙。 |
| **回环观测、事件取证包、Timeline、TAXII 2.1、集群指挥面、攻击图谱、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081` 或 `off`）+ 可选 `-evidence-key-file` | `server.Local` 回环独占；`StrictAuthority = true`；连接槽 **`32`**；**Console UI `OUROBOROS v7.0` + 19 个强鉴权控制面端点（含 `GET|HEAD /control/incident-bundle.tar.gz` 6 级流水线 + `30 req/10s`、`GET /control/timeline` 与 OASIS TAXII 2.1 5 端点；可由 `ouroboros doctor -live-console` 自动化核验 68 族）**。 | **严禁**通过端口映射、K8s Service 或公网代理暴露；远程访问须经 SSH 隧道、mTLS 网关或共享回环侧车。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`、`-tls-listen`、`-policy-url` 与 `-admin`（默认 `off`） | 远程签名策略防回滚热更新 + `Authorization: ApiKey` 提取 + Per-IP 突发自动分流（4096 LRU 0-alloc）+ 原生 TLS 终结 + 多诱饵池 `1..16` + L3/L4 Tarpit `<= 5s`（零 `X-Ouroboros-*` 头）；`-admin` 回环独占暴露 `/edge/{stats,metrics (20 族),reload}`。 | `-console` 指向本机回环并配 `0600` `-key-file`；绝不对外暴露 `-admin`；首发建议 `-mode alert-only` 灰度。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 全部 14 份清单统一升级至 **`v7.0.0`**，维持无 Shell Distroless `nonroot`（`65532:65532`、`read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true`）、共享回环 Compose（`8081`/`8001` 永不对外映射）、硬化 `systemd`（`UMask=0077` + 轮转日志 + `ExecReload=/bin/kill -HUP $MAINPID`）与 K8s Pod Security `restricted`（`subPath` 避开 `..data` 符号链接 + RAM `emptyDir` `0600` 密钥 + 默认全拒 `NetworkPolicy`），并在 `docker-compose.yml`、`k8s/deployment-ouroboros.yaml` 与 `systemd/ouroboros.service` 补充注释化的 **`-siem-format`/`-siem-url`/`-siem-token-file` 与 `-evidence-key-file`** 配置模板；上线前与变更后均可串联运行 `ouroboros-bridge verify-bundle` + `drift` + `ouroboros doctor` + `ouroboros-sim -gauntlet` + `ouroboros verify-evidence` 完成端到端安全闸门验证，详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)。

---

## 3. 观测、事件取证包、Timeline、TAXII 2.1、集群指挥面、攻击图谱、OpenMetrics 鉴权、Console UI v7.0 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 19 个回环控制面接口）**：
  - 核心 **14 个控制面端点**：`GET /control/snapshot`、`GET /control/cluster`（含 `siem` 脱敏状态对象，鉴权前置 + 弱 ETag `304`）、**`GET|HEAD /control/incident-bundle.tar.gz`**（v7.0.0 新增：独立置于全局 GET 门禁前保护 `HEAD /control/cluster`、6 级流水线、鉴权前置 + `30 req/10s` 限流 + 零正则 `?campaign=` 校验 + 仅 `GET` 递增 `#68`）、`GET /control/attack-graph`（鉴权前置 + `120 req/10s` + 查询域弱 ETag `304`）、`GET /control/timeline`（鉴权前置 + `120 req/10s` + 零正则校验 + 查询域弱 ETag `304`）、`GET /control/signals?after=<uint64>`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`（全 **36 通道**）、`GET /control/export/stix21`、`GET /control/export/sigma`、`GET /control/export/iocs.json`、`GET /control/export/iocs.csv`（OWASP 公式防护）、`GET /control/verdicts/stream`（`16 × 64` 槽，满载 `503`）、`GET /control/metrics`（原生 OpenMetrics，无 `ETag`）；
  - **5 个 OASIS TAXII 2.1 只读端点**：`GET /control/taxii2/`、`GET /control/taxii2/api/`、`GET /control/taxii2/api/collections/`、`GET /control/taxii2/api/collections/{id}/`、`GET /control/taxii2/api/collections/{id}/objects/`（鉴权前置 `401`/`403`、`120 req/10s` 限流、`Accept` 406、零正则查询校验与查询域弱 ETag `304`）。
- **OpenMetrics 低基数安全红线（总计 88 族 / 94 序列，v7.0.0 冻结）**：
  - `GET /control/metrics` 严格冻结 **68 个指标族、74 条固定时间序列**（v7.0.0 仅新增 3 个无标签单调计数：`#66 ouroboros_siem_events_delivered_total`、`#67 ouroboros_siem_events_dropped_total`、`#68 ouroboros_evidence_bundles_exported_total`；仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 枚举带标签）；
  - `GET /edge/metrics` 严格限定 **20 个指标族、20 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 带标签）；
  - **严禁**任何高基数或敏感标签（禁止 SIEM 目标 URL/主机/格式/index/Token、取证包 `bundle_id`/`key_id`/`campaign_filter`/`sha256`、MQTT `client_id`/`username`/`topic`、Agent Trap 路由/头名、gRPC 服务/方法、Timeline/TAXII 参数、AMQP/Search/Vault/Consul/etcd/LDAP/Memcached/MySQL/Container/JA4/SNI、IP、`worker_id`、`campaign_id`、`token_id`、`path`、`user_agent`、密钥与动态纪元前缀）。
- **Console UI `OUROBOROS v7.0` 严格 CSP 与 5 大高敏感前端模块纯 DOM / 纯 SVG XSS 免疫**：保持 `default-src 'none'; connect-src 'self'; script-src 'sha256-...'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` 零放松；`page.html` 绝对零外链、零内联事件、零内联 `style`；`BEGIN/END ATTACK GRAPH MODULE`、`BEGIN/END CLUSTER PLANE MODULE`、`BEGIN/END TAXII 2.1 MODULE`、`BEGIN/END TIMELINE MODULE` 与 **v7.0.0 第 5 处 `BEGIN/END EVIDENCE & SIEM MODULE`** 全部受 `internal/console/console_test.go` 自动化静态审计，100% 通过 `createElementNS`/`createElement` + `.textContent` + `.replaceChildren()` + `addEventListener` 构建，严禁 `innerHTML`、`.style.*`、`<foreignObject>`、`<image>` 与内联事件处理器。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认严格取 TCP `RemoteAddr`，完全忽略 `X-Forwarded-For` / `X-Real-IP`。
- **受控反代模式（`-trust-proxy=true`）**：仅当流量经受信任的 `ouroboros-edge` / Nginx / Envoy 转发且无法绕过反代直连诱捕端口时开启。
- **TLS JA4 终止位置注意**：若希望 `ouroboros` 记录攻击者真实客户端的 TLS JA4 指纹，需让攻击流量直达 `ouroboros -tls-listen`（或四层 TCP 透传）。
- **11 路非 HTTP 有线监听面**：均直接取对端网络套接字 IP（自动解包 IPv4-in-IPv6），绝不信任 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **实时多格式 SIEM/SOAR 导出器（`internal/siem`, v7.0.0）** | Layer-0 纯 stdlib；有界队列默认 `1024`（clamp `[16..16384]`）单协程非阻塞；Syslog `<= 8192 B`（UTF-8 rune 截断，SD 单值 `<= 220 B` / 总 `<= 3800 B`）；Token 文件 `<= 528 B` / `0600` / `Lstat`+`SameFile` / `[0x21..0x7e]`；HTTP `3s` 超时 / 禁重定向 / `4096 B` 响应排干；`Close` 排空 `<= 2s` + `clear(token)`。 | 免疫下游 SIEM 故障拖垮蜜罐、CEF/Syslog/JSON 日志注入、重定向 SSRF/Token 泄露、符号链接覆盖与停机协程泄漏。 |
| **签名事件取证包与验证器（`ouroboros-evidence-v1`, v7.0.0）** | 压缩 `<= 32 MiB`、文件数 `<= 64`、单文件 `<= 16 MiB`、总解压 `<= 64 MiB`（排干全零尾部）；仅 `tar.TypeReg`；路径 `<= 100 B` 禁穿越/重名；`SIGNATURE.hmac <= 512 B` 5 行纯 LF；密钥 `32..128 B`（`0600` + `Lstat` + `SameFile`）；在线 `GET|HEAD /control/incident-bundle.tar.gz` 6 级流水线 + `30 req/10s` + `?campaign <= 256 B`。 | 免疫 10 GiB 全零 gzip 压缩炸弹、tar 符号链接/路径穿越逃逸、JSON 重复键混淆、1 字节篡改、未认证打包 DoS 与错密钥绕过。 |
| **MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`）** | 仅 stdlib + `internal/scene`；`MaxConns = 64`、`MaxSubscriptions = 32`、`MaxPackets = 128..512`；变长 Remaining Length `<= 64 KiB` 先检后分配；零明文密码存储；§4.7.2 `$SYS` 隔离；严禁跨连接/同连接 C2 中继；LIFO `defer`。 | 免疫 256 MiB 变长炸弹 OOM、订阅/连接耗尽、明文密码落盘泄露与 C2 中继滥用。 |
| **C8 AI Agent 认知陷阱（`internal/site/agent_trap.go`）** | 7 条精确规范路径零冲突；仅 `GET`/`HEAD`；零输入反射、零 OpSec 5 禁词与零低级提示词注入破绽；`/llms-full.txt` 摩擦膨胀受限。 | 免疫路径穿越、输入反射、低级提示词注入指纹暴露与无界文档放大。 |
| **gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy`）** | 仅 stdlib + `internal/scene`；`MaxConns = 64..512`、`MaxFrames = 128..512`、`MaxStreams = 32..128`；帧 `<= 64 KiB`、`HEADERS+CONTINUATION <= 16 KiB`；512 节点静态 Huffman 拒 EOS；动态表 `<= 4096 B`/`64` 条；`compressed!=0` 绝不解压；零反射 `grpc-status: 12`。 | 免疫帧长/HPACK/Huffman/压缩炸弹 OOM、流耗尽、双向流死锁与深度 Protobuf 递归。 |
| **杀伤链与血缘时间线（`forensics` & `console/timeline.go`）** | 在线鉴权前置 → `120 req/10s` → 零正则（`RawQuery <= 512 B`, `limit 1..500`）→ 弱 ETag `304`；离线 `MaxOfflineTimelineEvents = 4096` + 全量 Markdown 转义；前端严格零 `innerHTML`。 | 免疫未鉴权泄露、查询 DoS、ReDoS、Markdown 注入与 DOM XSS。 |
| **离线金丝雀、TAXII 2.1、AMQP 0-9-1、Search C7 与签名策略分发** | Canary 密钥 `32..128 B` + `WithCanaryKey` 严限 Ch33 + SVG XML 自检；TAXII 6 级流水线 `120 req/10s`；AMQP `64 KiB` + `0xCE` + 表深 `<= 4`；Search 12 保留段；Bundle `<= 8 MiB` 先认证再解码 + `StrictGreater` 防回滚 + Edge 锁外拉取禁重定向。 | 免疫符号链接/TOCTOU、跨通道伪造、表深炸弹、保留路由劫持、策略投毒与回滚降级。 |
| **HTTP/TLS/Console 连接、SSE、攻击图谱、演练场与云密钥面** | HTTP/TLS 独立 `128` 槽、Console `32` 槽、SSE `16 × 64` 槽；`/control/attack-graph` `120 req/10s`、`max_nodes 8..512`、硬边 `1024`；演练场 100% 本地回环；Edge `MaxBurstTrackedIPs = 4096`（0 alloc）+ `Breaker` 300s 0-alloc。 | 限制 FD 耗尽、慢消费者阻塞、图爆炸 OOM、NAT 误伤与单诱饵宕机。 |
| **其他有线诱饵、Doctor、TLS JA4、WebSocket、24/7 日志轮转、联邦与 OpenMetrics** | TCP 诱饵 `MaxConns = 64` 分配前验长；DNS `512B` 反放大 + 4096 桶；Doctor 纯数字回环防 SSRF（核验 **68 族** + `421`）；日志轮转 `0..16` 备份 `0600` `O_EXCL`；联邦 `<= 256 KiB`、`±5m` + `4096` Nonce Ring；OpenMetrics 严格锁死 `74`（Core）+ `20`（Edge）= **`94`** 条固定序列。 | 免疫帧长炸弹、开放中继、反射放大、SSRF/DNS Rebinding、磁盘爆满、联邦风暴与 TSDB 基数爆炸。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 40 个 `func Fuzz*` 跨 25 个包）

v7.0.0 在所有解析不可信外部输入与线缆编码的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 **35/35 有测包**常规执行）：

- **纯 Go 四格式 SIEM/SOAR 编码与全字段防注入转义（`internal/siem/fuzz_test.go`，1 个目标，v7.0.0 新增）**：**`FuzzSIEMFormatAndEscape`（Fuzz #39）**
- **离线取证双格式 JSONL/OCSF 流式解析与签名事件取证包防炸弹验签（`internal/forensics/fuzz_test.go`，2 个目标，v7.0.0 新增 #40）**：`FuzzForensicsIngest`、**`FuzzEvidenceBundleVerify`（Fuzz #40）**
- **纯 Go MQTT 3.1.1 / 3.1 线缆包解码与 §4.7.2 `$SYS` 隔离（`internal/mqttdecoy/fuzz_test.go`，1 个目标）**：`FuzzMQTTPacketDecode`
- **有界 GraphQL、S3 游标、AI 网关、WebSocket 帧、Docker/OCI、云密钥控制面、Search 搜索集群诱饵与 C8 AI Agent 认知陷阱（`internal/site/fuzz_test.go`，8 个目标）**：`FuzzGraphQLParser`、`FuzzS3ContinuationCursor`、`FuzzAIGatewayRequest`、`FuzzWSFrameParser`、`FuzzContainerAPIRequest`、`FuzzSecretsPlaneRequest`、`FuzzSearchDecoyRequest`、`FuzzAgentTrapRoutes`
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
- **预渗透报告编译、OpSec 净化与 Nginx 配平（`internal/bridge/fuzz_test.go`，1 个目标）**：`FuzzBridgeCompileBundle`
- **封闭 Schema JSON 解码器（`internal/safejson/decode_test.go`，1 个目标）**：`FuzzDecodeReview`

> [!NOTE]
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `deploy/systemd/`（`MemoryMax` / `CPUQuota` + 全套硬化指令）或 `deploy/k8s/`（Pod Security `restricted` + `NetworkPolicy` + 资源配额）限制进程总内存、CPU 与网络带宽，并在上线前运行 `ouroboros-bridge verify-bundle`、`ouroboros-bridge drift`、`ouroboros doctor`、`ouroboros-sim -gauntlet` 与 `ouroboros verify-evidence` 完成自动化核验。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联、实时多格式 SIEM/SOAR 转发、密码学签名事件取证包归档与全协议诱捕，Ouroboros 会记录攻击来源 IP、`User-Agent`、规范化 `vhost`、36 字节被动 TLS JA4 指纹（`ja4`）、请求方法/路径/经脱敏的查询串（`Query`/`Summary` 在送往 SIEM 与离线记录流时自动掩码敏感凭据值为 `[REDACTED]`）、截断清理后的载荷样本（`<= 512 B`）、11 路非 HTTP 诱饵脱敏元数据（绝不记录明文密码、邮件正文、AMQP 发布载荷明文或 gRPC 压缩解压值）及 **36 通道** HoneyToken 血缘（绝不落盘任何签名密钥或 SIEM 认证 Token）。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 及其全部轮转备份与 `file://` SIEM 输出均以 `0600` 权限创建；请妥善保管日志、TLS 私钥、SIEM 认证 Token（`-siem-token-file`）、事件取证包签名密钥（`-evidence-key-file`）、金丝雀/签名包/联邦密钥、签名事件取证归档包（`.tar.gz`）及各类威胁情报导出。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、实时 SIEM/SOAR 导出、密码学签名事件取证归档与验签、离线/在线杀伤链血缘时间线、离线多格式金丝雀诱饵生成、OASIS TAXII 2.1 只读威胁情报输出、自主攻击演练验证、签名策略分发与漂移审计、部署安全自检、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现任何高风险安全问题（SIEM 四格式日志注入绕过/Token 泄露/URL 凭据未脱敏/重定向 SSRF/`file://` TOCTOU 符号链接竞争/队列阻塞数据面、事件取证包 10 GiB 压缩炸弹绕过/非 `TypeReg` 或路径穿越绕过/JSON 重复键绕过/恒定时间验签绕过/`/control/incident-bundle.tar.gz` 鉴权前信息泄露或 `HEAD /control/cluster` 回归、Console UI v7.0 `EVIDENCE & SIEM MODULE` DOM XSS、MQTT/C8/gRPC/Timeline/Canary/TAXII/AMQP/Search/Bundle/Federation/Edge/Doctor/TLS/WS/日志轮转/解析 panic 或有界 DoS 绕过），请**勿**在公开 Issue 披露细节或附上真实密钥/日志，请通过仓库 GitHub Security Advisories 私密提交版本、脱敏配置与最小复现步骤。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [实时多格式 SIEM/SOAR 导出器与密码学签名事件取证包手册（v7.0.0）](docs/siem-and-evidence-bundles.md)
- [MQTT 3.1.1 IoT/OT 诱饵与 AI Agent 认知陷阱手册（v6.4.0）](docs/mqtt-and-agent-trap.md)
- [gRPC / HTTP/2 诱饵与杀伤链血缘时间线手册（v6.3.0）](docs/grpc-and-timeline.md)
- [离线多格式金丝雀诱饵与 OASIS TAXII 2.1 威胁情报服务手册（v6.2.0）](docs/canary-and-taxii2.md)
- [AMQP 0-9-1 消息队列诱饵、合成搜索集群诱饵与全栈观测升级手册（v6.1.0）](docs/amqp-and-search-decoys.md)
- [签名策略分发包、集群指挥面与边缘防回滚热更新手册（v6.0.0）](docs/signed-bundles-and-cluster-plane.md)
- [自主攻击演练场与纯 SVG 攻击拓扑图谱手册（v5.3.0）](docs/adversarial-gauntlet-and-graph.md)
- [云密钥控制面、Edge 突发分流与 Bridge 漂移手册（v5.2.0）](docs/secrets-plane-and-drift.md)
- [数据面、目录/缓存与邮件凭据诱捕手册（Redis、PG、SMTP、LDAPv3 & Memcached）](docs/data-decoys.md)
- [MySQL v10、Docker/OCI 容器逃逸诱捕与 Doctor 部署自检手册](docs/mysql-container-and-doctor.md)
- [原生 TLS JA4、WebSocket 与 24/7 韧性运维手册](docs/tls-ja4-and-websocket.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及 14 项 ATT&CK 离线取证手册](docs/federation-and-forensics.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge v7.0.0）](docs/edge-proxy.md)
- [离线五格式场景编译器、语义 Diff 与金丝雀生成器指南（ouroboros-forge v7.0.0）](docs/forge.md)
- [Bridge 策略编译器、签名分发、Drift 漂移审计与 Sim 演练场指南（v7.0.0）](docs/bridge.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [可观测性、Console UI v7.0、行业预设与生产编排手册（v7.0.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v7.0.0）](docs/benchmarks.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
