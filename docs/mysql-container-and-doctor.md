# Ouroboros v8.1.0 MySQL v10 协议诱饵、Docker Engine 容器逃逸诱捕面与部署安全自检手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.1.0**（始于 v5.0.0，历经 v6.0.0 扩展可选第 8 项 `signed_bundle_audit`、v8.0.0 将 C5 收窄为纯 Docker Engine 5 路由并将 OCI Registry v2 独立升级至 C9 [`internal/site/registry_decoy.go`](../internal/site/registry_decoy.go)，并于 **v8.1.0 将 `doctor.DefaultExpectedMetricFamilies` 升至 `78`、同步 `Version = "v8.1.0"`**）三大核心能力的权威工程参考手册，所有常量、函数签名、结构体字段、线缆报文布局、HTTP 状态码、权限/SSRF 安全不变量与 CLI 参数均逐字核对自仓库 Go 1.22 零依赖源码（全仓 **40/40 有测试覆盖 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **纯 Go MySQL Protocol v10 线缆诱饵（`internal/mysqldecoy/` + `internal/engine/mysql.go` + `-mysql-listen`）**：零 `internal/engine`/`regexp`/`os/exec` 依赖、`MaxPacketBytes = 32 KiB` 分配前长度校验并拒 `0xFFFFFF` 分片哨兵、`mysql_clear_password` + 20 字节确定性无 NUL salt + `ConnectAttrs._program_name` Worker 隔离、纯词法零正则 SQL 路由（11 类写操作 + 写 CTE + `INTO OUTFILE`/`DUMPFILE` 恒返 `1142 42000`）、8 张敏感诱饵表真实 Text ResultSet 签发 `ChannelMySQL = 24`（`"mysql"`）、`/.env` `MYSQL_URL` 与 K8s Secret `mysql_url` 跨协议投放、`FuzzMySQLWireProtocol` 及 2 项微基准；
2. **纯 Docker Engine 容器逃逸诱捕面 C5（`internal/site/container_decoy.go`）**：挂接于 `Site` C5 路由位（C4 `handleAIGateway` 后、C6 `handleSecretsPlane` / C7 `handleSearchDecoy` / C8 `handleAgentTrap` / C9 `handleRegistryV2` 与 D `CustomLures` 前），精准收窄为 **纯 Docker Engine 5 条端点**（`/_ping`、`/version`、`/containers/json`、`/images/json`、`/containers/create`；OCI Distribution Spec v1.1 路由由独立 C9 镜像仓库蜜罐面承载，详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)），严守零真实容器、零 `os/exec`、零用户输入反射红线，`POST /containers/create`（`<= 32 KiB` JSON 对象）触发 `container_escape_attempt` + `AdvanceDepth` 立即晋升 `L3`/`L4` + `201 Created` + `ChannelContainerAPI = 25`（`"container_api"`）、MITRE ATT&CK **`T1610`**（`Deploy Container` / `Execution`）、`FuzzContainerAPIRequest` 与 `BenchmarkSiteContainerAPI`；
3. **部署安全与 OpSec 自检审计引擎（`internal/doctor/` + `ouroboros doctor`）**：默认固定顺序 7 项离线与实时回环审计（`scenario_opsec`、`console_key_perms`、`federation_key_perms`、`tls_cert_audit`、`edge_policy_audit`、`bridge_bundle_preflight`、`live_console_probe`）+ 可选第 8 项 `signed_bundle_audit`（指定 `-bundle-file` 或 `-bundle-key-file` 时自动追加，验签 + 策略/场景解析 + `<24h` 轮换预警 + 密钥零回显）、纯数字回环 IP 防 SSRF/DNS Rebinding、默认核验 **78 族** OpenMetrics、`421 StrictAuthority` 探测、结构化文本与 `ouroboros-doctor-v1` JSON 报告、标准退出码 `0`/`1`/`2` 与 `BenchmarkDoctorRun-4`（**`1.84 ms/op`**）。

---

## 1. 端到端架构总览

从 `/.env` (`MYSQL_URL`) 与 K8s Secret (`mysql_url`) 投放诱饵凭据，到 MySQL Protocol v10 TCP 诱捕面与纯 Docker Engine 容器逃逸诱捕面 C5（与独立 C9 OCI Registry v2 蜜罐面职责零重叠），再汇入 `engine.Store`、**78 族 Core OpenMetrics（84 序列）**、**49 条 Prometheus 告警**、实时 4 格式 SIEM/SOAR 转发、MITRE ATT&CK Navigator Layer v4.5 覆盖层导出（`GET|HEAD /control/export/attack-navigator.json`）、OASIS SARIF 2.1.0 离线/在线标准互操作导出（`GET|HEAD /control/export/sarif.json`）、签名事件取证包（`ouroboros-evidence-v1`）、零重构虚拟补丁与主动遏制规则编译（`GET|HEAD /control/mitigations`）、自主 AI 智能体画像（`GET|HEAD /control/agent-profiles`）与 **14 项冻结 MITRE ATT&CK v15.1** 离线取证，并由 `ouroboros doctor` 在发布前与运行期闭环审计全套配置、密钥、证书、策略、签名分发包、产物与回环控制台：

```mermaid
flowchart LR
    subgraph Lures["凭据投放与攻击入口"]
        ENV["/.env (MYSQL_URL) 与 K8s Secret (mysql_url)"]
        SQLCLI["MySQL 客户端 (TCP v10 + ConnectAttrs._program_name)"]
        DOCLI["Docker Engine 客户端 (/_ping /version /containers/* /images/json)"]
    end

    subgraph MySQL["纯 Go MySQL v10 诱饵 (internal/mysqldecoy)"]
        MWIRE["ReadPacket (不超过32KiB, 拒 0xFFFFFF) + Handshake v10 (20B salt, mysql_clear_password)"]
        MLEX["纯词法零正则 SQL 路由 (11写操作/CTE/OUTFILE -> 1142 42000)"]
        MTBL["8张敏感表 Text ResultSet (签发 ChannelMySQL=24, 零反射)"]
        MWIRE --> MLEX --> MTBL
    end

    subgraph Container["纯 Docker Engine 诱捕面 (internal/site C5, 5路由)"]
        C5["handleContainerAPI (纯 Docker Engine 5路由; OCI /v2* 由独立 C9 承载)"]
        CCREATE["POST /containers/create (不超过32KiB -> container_escape_attempt + AdvanceDepth + 201 + ChannelContainerAPI=25)"]
        C5 --> CCREATE
    end

    subgraph Core["核心引擎、SOC 与观测 (internal/engine + console + forensics + siem)"]
        STORE["engine.Store (RecordMySQLProbe Worker隔离 + ContainerAPIProbes)"]
        SOC["STIX (mysql-decoy / container-api-decoy) + OCSF v8.1.0 + SIEM(4格式) + ATT&CK Navigator v4.5 + SARIF 2.1.0 + Mitigations(4格式) + Agent Profiles + Forensics (14项 ATT&CK / 31协议 / 13格式)"]
        OBS["Console UI v8.1 (23端点 + #exportNavigator + #exportSARIF + 自主AI画像 + 虚拟补丁抽屉 + 取证包 + SIEM状态 + Timeline + TAXII + 27协议卡 + 31协议图谱) + /control/metrics (78族/84序列)"]
        STORE --> SOC
        STORE --> OBS
    end

    subgraph Doctor["部署安全与 OpSec 自检 (internal/doctor + ouroboros doctor v8.1.0)"]
        DOCOFF["离线 6 项 + 可选第 8 项 signed_bundle_audit (-bundle-file/-bundle-key-file, 剩余不足24h WARN)"]
        DOCLIVE["实时第 7 项: live_console_probe (纯数字回环IP防SSRF + 78族校验 + 421 StrictAuthority)"]
        DOCOUT["FormatText / FormatJSON (ouroboros-doctor-v1, 退出码 0/1/2)"]
        DOCOFF --> DOCOUT
        DOCLIVE --> DOCOUT
    end

    ENV -->|"跨协议凭据回放"| SQLCLI
    SQLCLI --> MWIRE
    MTBL -->|"VerifyToken / MintToken / OnProbe"| STORE
    DOCLI --> C5
    CCREATE --> STORE
    DOCLIVE -.->|"Bearer 78族核验 + 伪造Host 421探测"| OBS
```

---

## 2. 纯 Go MySQL Protocol v10 线缆诱饵（`internal/mysqldecoy/`）

### 2.1 包边界与严格无环 Import DAG

`internal/mysqldecoy` 严格遵循 Ouroboros 协议诱捕器解耦范式：

- **实际导入核验**：`go list -f '{{.Imports}}' ./internal/mysqldecoy` 仅包含 Go 1.22 标准库与单一内部包 `internal/scene`；
- **四零禁令**：**零 `internal/engine` 导入**、**零 `regexp`**、**零 `os/exec`**、**零第三方 `require`**；
- **独立通道常量**：包内局部定义 `DefaultTokenChannel uint8 = 24`，在 `cmd/ouroboros/main.go` 接线时通过回调 `VerifyToken`、`MintToken` 与 `OnProbe` 注入 `scene.ChannelMySQL`（`24`）及 `engine.Store`。

### 2.2 冻结常量、哨兵错误与能力位协商

对照 `internal/mysqldecoy/wire.go` 与 `internal/mysqldecoy/server.go`：

| 常量 / 错误 / 类型 | 精确值 / 语义 | 安全边界与工程说明 |
| :--- | :--- | :--- |
| `MaxPacketBytes` | `32 << 10`（`32 KiB`） | 单帧 MySQL 报文最大载荷；`ReadPacket` 在分配载荷切片**之前**校验 24-bit LE 长度，超限或命中多包分片哨兵 `0xFFFFFF` 立即拒绝并返 `ErrPacketTooLarge` |
| `MaxConnectAttrs` | `32` | `HandshakeResponse41` 连接属性保留上限（键值分别裁剪至 `64 B` / `128 B`） |
| `DefaultMaxConns` / `MaxConnsUpperBound` | `64` / `512` | `Server.Serve` 并发连接信号量默认值与硬上界；退场时 `wg.Wait()` 排空全部在途会话 |
| `DefaultMaxQueries` / `MaxQueriesUpperBound` | `64` / `512` | 单连接最大 `COM_QUERY` 次数（超限返回 `1226 42000` 并断开）；总帧数硬限 `max(MaxQueries*4, 256)` |
| `DefaultIdleTimeout` / `DefaultConnMaxDuration` | `15s` / `60s` | 每帧刷新 `min(now + IdleTimeout, connDeadline)` 截止时间，防慢速连接占槽 |
| `DefaultServerVersion` / `DefaultAuthPlugin` | `"8.0.39"` / `"mysql_clear_password"` | v10 服务端版本标识（支持自定义覆盖并净化至 `<= 128 B`）与默认明文认证插件 |
| `DefaultTokenChannel` | `uint8(24)` | 与 `scene.ChannelMySQL = 24`（`"mysql"`）精确对齐 |
| 哨兵错误 | `ErrInvalidPacket`, `ErrPacketTooLarge`, `ErrUnsupportedProtocol` | 区分截断/畸形包、超 `32 KiB` 或 `0xFFFFFF` 哨兵、缺失 `CLIENT_PROTOCOL_41` 或未授权 SSL 升级请求 |
| `DefaultServerCapabilities` | 10 项能力位组合 | `CapLongPassword \| CapFoundRows \| CapLongFlag \| CapConnectWithDB \| CapProtocol41 \| CapTransactions \| CapSecureConnection \| CapPluginAuth \| CapConnectAttrs \| CapPluginAuthLenencClientData`；**刻意剔除 `CapSSL`（`CLIENT_SSL`）与 `CapDeprecateEOF`（`CLIENT_DEPRECATE_EOF`）**，确保握手保持明文凭据捕获且 Text ResultSet 统一输出标准 EOF (`0xfe`) 帧 |

**导出的线缆编解码函数（`internal/mysqldecoy/wire.go`）**：
- `ReadPacket(r io.Reader, maxBytes int) (seq uint8, payload []byte, bytesRead int, err error)`
- `EncodePacket(seq uint8, payload []byte) []byte`
- `EncodeInitialHandshake(connID uint32, serverVersion string, salt [20]byte, capabilities uint32, authPlugin string) []byte`
- `ParseHandshakeResponse41(payload []byte) (HandshakeResponse41, error)`
- `EncodeOK(seq uint8, affectedRows, lastInsertID uint64, statusFlags, warnings uint16) []byte`
- `EncodeERR(seq uint8, code uint16, sqlState, message string) []byte`
- `EncodeEOF(seq uint8, warnings, statusFlags uint16) []byte`
- `EncodeResultSet(seq uint8, columns []string, rows [][]string, statusFlags uint16) []byte`

### 2.3 握手、凭据捕获、Worker 隔离与生命周期不变量

1. **服务端先行 Initial Handshake v10 (`seq = 0`)**：基于 `SHA-256(world.Seed | connID | "|mysql-salt|" | ip)` 确定性派生 20 字节无 NUL 可打印 ASCII 盐值，拆分为 `auth_plugin_data_part_1`（8 字节）与 `part_2`（12 字节 + NUL），声明插件 `"mysql_clear_password"`。
2. **多认证模式兼容与零误报伪造判定**：`ParseHandshakeResponse41` 完整支持 `CapPluginAuthLenencClientData`、`CapSecureConnection` 与 NUL 终止三种载荷布局，对 `mysql_native_password` 二进制散列安全跳过伪造判定，握手均回 `OK (0x00)` 诱导继续探测。
3. **`ConnectAttrs._program_name` 并发回环 Worker 隔离**：按 `mysql-client/<ProgramName>` → `mysql-client/<ClientName>` → `"mysql-client"` 派生指纹，确保多战役共享回环零串话。
4. **防遥测竞态 Defer 顺序**：先注册 `defer conn.Close()` 后注册 `defer OnProbe(probe)`（LIFO 执行）。

### 2.4 纯词法零正则 SQL 路由、写操作拦截与 8 张敏感诱饵表

`COM_QUERY` 经单遍纯词法扫描器 `splitSQLStatements` 与 `tokenizeSQL` 解析，全程**零 `regexp`、零用户输入反射**：

- **11 类写操作 + CTE + 文件导出强拦截（恒返 `1142 42000`）**：拦截 `INSERT`/`UPDATE`/`DELETE`/`DROP`/`ALTER`/`TRUNCATE`/`CREATE`/`GRANT`/`REVOKE`/`REPLACE`/`LOAD`、写 CTE 及 `INTO OUTFILE`/`DUMPFILE`。
- **8 张敏感诱饵表（真实 Text ResultSet 签发 `ChannelMySQL = 24`）**：`users`、`api_keys`、`secrets`、`credentials`、`tokens`、`sessions`、`deployments`、`service_accounts`。

| 敏感表名 | 返回列（6 列） | HoneyToken 投放列 | 行数（`SELECT *` / `COUNT(*)`） |
| :--- | :--- | :--- | :---: |
| `users` | `id, username, email, role, api_token, active` | `api_token` | `2` / `2` |
| `api_keys` | `id, key_name, service_slug, scope, secret_key, status` | `secret_key` | `2` / `2` |
| `secrets` | `id, secret_id, scope, key_name, secret_value, tier` | `secret_value` | `2` / `2` |
| `credentials` | `id, principal, provider, access_key_id, secret_token, region` | `secret_token` | `1` / `1` |
| `tokens` | `id, token_type, subject, audience, token_value, status` | `token_value` | `1` / `1` |
| `sessions` | `id, session_user, cookie_name, session_token, client_ip, state` | `session_token` | `1` / `1` |
| `deployments` | `id, deployment_id, service_id, release_tag, tier, verify_token` | `verify_token` | `2` / `2` |
| `service_accounts` | `id, account, role, scope, endpoint, bearer_token` | `bearer_token` | `1` / `1` |

### 2.5 跨协议诱饵投放、CLI 接线、Fuzz 与微基准

- **诱饵投放与 CLI**：`/.env`（`MYSQL_URL`）与 K8s Secret（`mysql_url`）；`ouroboros serve -mysql-listen 0.0.0.0:3306`；联动 `#54 ouroboros_mysql_probes_total`、`OuroborosMySQLDecoyProbed`、STIX `"mysql-decoy"`、MITRE `T1213` 与 Console UI `OUROBOROS v8.1`。
- **Fuzz 与微基准（`v8.1.0`）**：
  - **`FuzzMySQLWireProtocol`**（`internal/mysqldecoy/fuzz_test.go`，全仓 **50 个**原生 Go Fuzz 目标之一）；
  - **`BenchmarkMySQLReadPacket-4`** 与 **`BenchmarkMySQLRoundTrip-4`**（全仓 **31 包 / 81 项**微基准实测明细见 [量化性能基准报告](benchmarks.md)）。

---

## 3. 纯 Docker Engine 容器逃逸诱捕面 C5（`internal/site/container_decoy.go`）

### 3.1 C5 路由位收窄与 C5 -> C9 零冲突架构拆迁

在 `internal/site/site.go` 分发流水线中，**C5 `handleContainerAPI(tx, r, normPath, pb)`** 严格插入在 **C4 `handleAIGateway`** 之后、**C6 `handleSecretsPlane` / C7 `handleSearchDecoy` / C8 `handleAgentTrap` / C9 `handleRegistryV2`** 与 **D `CustomLures`** 之前：

- **C5 -> C9 零冲突职责分离**：自 v8.0.0 起，C5 精准收窄为 **5 条纯 Docker Engine API 路由**，原附着于 C5 的 OCI Registry v2（`/v2`、`/v2/_catalog`、`/v2/{repo}/tags/list`）已全面升级并独立拆迁至 **C9 `handleRegistryV2`**（[`internal/site/registry_decoy.go`](../internal/site/registry_decoy.go)，Channel 41 `ChannelRegistry` `"registry"`，新增 `manifests/{ref}` 与确定性 `.tar.gz` `blobs/{digest}` 全链路拉取与字节级 SHA-256 100% 自洽，详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)）；
- **安全红线**：C5 100% 严守零真实容器、零宿主 Docker Socket、零 `os/exec`、零用户输入反射，且绝不匹配 `/v1.*`、`/v2*` 或 `/registry/...`，与 C4 AI 网关、C9 OCI Registry v2 及预设自定义诱饵 100% 路由互斥。

### 3.2 全部 5 条纯 Docker Engine 端点规范

| # | HTTP 方法与路径 | `route_kind` | 响应状态与关键响应头 | 诱捕载荷、令牌签发与状态机行为 |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `GET/HEAD /_ping` | `container_api_ping` | `200` `text/plain`；`Api-Version: 1.45` | 返回 `"OK"`，记 `MarkReconLure("/_ping")` |
| 2 | `GET/HEAD /version` | `container_api_version` | `200` JSON；`Api-Version: 1.45` | 合成 Docker Engine `26.1.4` 元数据 |
| 3 | `GET/HEAD /containers/json` | `container_api_containers` | `200` JSON 数组；`Api-Version: 1.45` | 返回 3 个世界品牌化 `running` 容器，内嵌 **`ChannelContainerAPI = 25`** 令牌 |
| 4 | `GET/HEAD /images/json` | `container_api_images` | `200` JSON 数组；`Api-Version: 1.45` | 返回基于 `world.Services()` 派生的品牌化 OCI 镜像列表 |
| 5 | `POST /containers/create` | `container_api_create` | `201 Created`（超 `32 KiB` `413`；畸形 `400`；非 POST `405`） | 触发 **`container_escape_attempt`** + **`AdvanceDepth`**（晋升 `L3`/`L4`）+ `ChannelContainerAPI = 25` |

> [!NOTE]
> **历史日志向后兼容**：离线与在线归因引擎均保留 **5 步兼容判定序**，历史 v5.0–v7.3 日志中带有 `route_kind = container_api_registry_*` 的记录仍保持归类为 `container_api` + `T1610`；而实时产生的 C9 OCI Registry v2 事件（`registry_*`）归类为 `registry` + `T1530` + `T1213`（严格零 `T1610`），详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。

### 3.3 MITRE ATT&CK `T1610`、全链路 SOC 联动与 Fuzz/微基准

- **全链路联动**：MITRE ATT&CK **`T1610`**（`Deploy Container`）、`ChannelContainerAPI = 25`、`#55 ouroboros_container_api_probes_total`、`OuroborosContainerAPIDecoyProbed`、STIX `"container-api-decoy"`、Sigma Rule 3、实时 4 格式 SIEM 转发与 Console UI `OUROBOROS v8.1`。
- **Fuzz 与微基准（`v8.1.0`）**：
  - **`FuzzContainerAPIRequest`**（`internal/site/fuzz_test.go`）；
  - **`BenchmarkSiteContainerAPI-4`**（最新真机实测明细见 [量化性能基准报告](benchmarks.md)）。

---

## 4. 部署安全与 OpSec 自检审计引擎（`internal/doctor/` + `ouroboros doctor`）

### 4.1 架构契约、无环 DAG 与核心类型

`internal/doctor`（全仓 **40/40 有测 Go 包**之一）用于在上线前 CI/CD 闸门、容器启动预检或现场运维排障时一次性审计场景 OpSec、密钥文件权限、TLS 证书、边缘策略、Bridge 产物、签名策略分发包与实时回环控制台：

- **严格无环 Import DAG**：`internal/doctor` 仅导入 Go 1.22 标准库与 6 个既有内部包 `internal/{bridge,bundle,edge,federation,scene,tlsfp}`（**零 `cmd/`、`internal/engine`、`internal/console`、`internal/siem`、`internal/socksdecoy`、`internal/mongodecoy`、`internal/kafkadecoy`、`internal/natsdecoy`、`internal/modbusdecoy`、`os/exec` 或第三方库**）；
- **冻结常量与导出签名（`internal/doctor/doctor.go`）**：
  - `SchemaVersion = "ouroboros-doctor-v1"`、**`Version = "v8.1.0"`**；
  - `SeverityPass = "pass"`、`SeverityWarn = "warn"`、`SeverityFail = "fail"`；
  - **`DefaultExpectedMetricFamilies = 78`**、`DefaultProbeTimeout = 5 * time.Second`、`DefaultCertWarnWindow = 72 * time.Hour`、`DefaultBundleWarnWindow = 24 * time.Hour`；
  - `Options` 支持 `BundleFile`、`BundleKeyFile`；`Run(ctx, opts) *Report`、`FormatText(rep)`、`FormatJSON(rep)`。

### 4.2 默认 7 项 + 可选第 8 项 `signed_bundle_audit` 检查规范

**100% 向后兼容原则**：当 `BundleFile == ""` 且 `BundleKeyFile == ""` 时，`Report.Checks` **严格仅输出原 7 项**（`len(Checks) == 7`）；当指定其中任意一项时，自动追加第 8 项 **`signed_bundle_audit`**（`len(Checks) == 8`）。未配置的核心目标项标记 `Skipped: true, Passed: true` 且不计入 `PassCount`/`WarnCount`/`FailCount`，**`Report.Passed = (FailCount == 0)`**（`warn` 不阻断通过）：

| 顺序 | 检查项 (`Name`) | CLI 参数 | 精确检查逻辑与 `pass` / `warn` / `fail` 判定规则 |
| :-: | :--- | :--- | :--- |
| 1 | `scenario_opsec` | `-scenario <file>` | `Lstat` + `SameFile` 拒符号链接、`<= 32 KiB`、UTF-8、`scene.Compile()`；同时扫描原始 JSON 与解码后的 `World` 全字段是否含 5 词：硬禁词或自定义画像泄密 → **`fail`**；内置默认演示画像无硬禁词 → **`warn`**；洁净自定义画像 → **`pass`** |
| 2 | `console_key_perms` | `-key-file <file>` | `Lstat` + `SameFile`、`<= 132 B`、`0600`、`32..128 B` `[A-Za-z0-9_-]`、`defer clear(...)` 零回显 |
| 3 | `federation_key_perms` | `-fed-key-file <file>` | 调用 `federation.LoadKeyFile(path)`（`0600`/`0400`、拒符号链接、`32..128 B`）并 `defer clear(key)` |
| 4 | `tls_cert_audit` | `-tls-cert <file>` + `-tls-key <file>` | 单边传参 → **`fail`**；`tlsfp.LoadCertFiles` + 解析 X.509 校验有效期与 5 词 OpSec；剩余 `<= 72h` → **`warn`**；否则 **`pass`** |
| 5 | `edge_policy_audit` | `-plan <file\|dir>` | 调用 `edge.LoadPolicyFile` 验证 `defense-plan.json` 完整性、Schema、RE2 虚拟补丁正则与分流规则 |
| 6 | `bridge_bundle_preflight` | `-dir <bundle-dir>` | 调用 `bridge.PreflightDir` 并注入 `edge.LoadPolicyBytes` 执行全部 **8 项**离线联检 |
| 7 | `live_console_probe` | `-live-console <url>`（配 `-key-file`） | 纯数字回环 IP（`127.0.0.0/8` 或 `::1` 防 SSRF/DNS Rebinding）、禁重定向与代理、`5s` 超时；**Probe A** 核验 `/control/metrics` `200 OK`、零密钥回显与精确 **78 族**；**Probe B** 伪造 `Host: evil.example` 精确返 **`421`** |
| 8 *(可选)* | `signed_bundle_audit` | `-bundle-file <file>` + `-bundle-key-file <file>` | 仅在指定任一字段时追加；仅指定其一 → **`fail`**；依次执行 `bundle.LoadKeyFile`（`0600`/拒符号链接/`defer clear(key)`）→ `bundle.ReadFile` → 7 步 `bundle.Verify` → `edge.LoadPolicyBytes` →（可选）`scene.Compile`；有效期剩余 **`< 24h`（`DefaultBundleWarnWindow`）** → **`warn`**（提醒轮换）；否则 **`pass`**；`Detail` 仅含安全元数据（`bundle_id`, `revision`, `key_id`, `issuer`, `virtual_patches`, `shadow_diverts`）且经 `redactSecret` 双重脱敏 |

### 4.3 `ouroboros doctor` CLI 用法、退出码与实测输出

```bash
# 1. 离线审计场景画像 OpSec、0600 密钥、TLS 证书、边缘策略、Bridge 产物与签名策略包（全 8 项）
ouroboros doctor \
  -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key \
  -fed-key-file ./fed.key \
  -tls-cert ./server.crt -tls-key ./server.key \
  -plan ./out/defense/defense-plan.json \
  -dir ./out/defense \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key

# 2. 叠加实时回环控制台 78 族 OpenMetrics 与 421 StrictAuthority 实网探测（输出 JSON 供 CI 解析）
ouroboros doctor \
  -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key \
  -bundle-file ./out/signed-bundle.json \
  -bundle-key-file ./bundle.key \
  -live-console http://127.0.0.1:8081 \
  -json
```

**确定性退出码契约（`cmd/ouroboros/main.go`）**：
- 退出码 **`0`**：全部已配置检查均通过（允许存在 `warn`，例如内置演示画像、证书剩余 `<= 72h` 或签名策略包剩余 `< 24h`）；
- 退出码 **`1`**：存在任意 1 项或以上 `fail` 检查（或标准输出写入失败）；
- 退出码 **`2`**：CLI 参数非法、存在多余位置参数、或未指定任何一项检查目标参数（`-scenario` / `-key-file` / `-fed-key-file` / `-tls-cert` / `-tls-key` / `-plan` / `-dir` / `-bundle-file` / `-bundle-key-file` / `-live-console`）。

**真实 CLI 执行输出示例（`v8.1.0`）**：

```text
$ ouroboros doctor -scenario config/presets/k8s-platform-ops.json -key-file ./console.key
Ouroboros Doctor v8.1.0 (ouroboros-doctor-v1) · PASS · pass=2 warn=0 fail=0 skip=5
  [PASS] scenario_opsec: world=afe98c9b76b1180a domain=stratos-k8s.internal token_prefix=sk8s services=4 lures=3 opsec=clean
  [PASS] console_key_perms: mode=0600 key_bytes=64 charset=url-safe
  [SKIP] federation_key_perms: not configured
  [SKIP] tls_cert_audit: not configured
  [SKIP] edge_policy_audit: not configured
  [SKIP] bridge_bundle_preflight: not configured
  [SKIP] live_console_probe: not configured
```

- **微基准实测（`v8.1.0`）**：`BenchmarkDoctorRun-4`（完整执行默认全部 7 项检查，含磁盘 `Lstat`/X.509/Bridge 8 项预检与本地回环 Console **78 族**双探针）实测 **`1.84 ms/op`**（`1,837,287 ns/op`, `437,688 B/op`, `3,079 allocs/op`，完整明细见 [量化性能基准报告](benchmarks.md)）。

---

## 5. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, Channel 42 `ChannelModbus`）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`internal/forensics/navigator.go` 第 13 离线格式 + 第 23 号控制面端点 `GET|HEAD /control/export/attack-navigator.json` + `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS/JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站拨号 AST 静态证明, Channel 40）与独立升级的 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go`, Channel 41, C5 -> C9 零冲突拆迁, USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka`）与 OASIS SARIF 2.1.0 主动防御标准互操作导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处严格 CSP 审计模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo`）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` + Console UI 第 7 处严格 CSP 审计模块 `#agentProfilerPanel`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS`）与零重构虚拟补丁/主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` + Console UI 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`, 第 35 包, Layer-0 纯 stdlib 叶包）与密码学签名事件取证归档包（`ouroboros-evidence-v1`、`GET|HEAD /control/incident-bundle.tar.gz`、`ouroboros forensics -format bundle` 与 `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱 / A2A & LLMs 发现蜜罐面（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + Channel 33）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 签名策略分发包（`internal/bundle`）、集群指挥面与 `signed_bundle_audit` 完整用法**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）**演练场与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- Vault/Consul/etcd 云密钥控制面（C6）、Edge Per-IP 突发自动分流与 `ouroboros-bridge drift` 详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- 全仓 **31 包 81 项**微基准、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- Modbus-TCP、NATS/JetStream、Kafka Broker、MongoDB Wire、Redis RESP2/RESP3、PostgreSQL v3.0、ESMTP/SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- 原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE 与 24/7 日志轮转详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦网、合成 AI 网关/RAG 与 **14 项冻结 MITRE ATT&CK v15.1 / 31 协议 / 13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- **78 族 Core（84 序列）+ 20 族 Edge（20 序列）= 98 族 OpenMetrics（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / 27 协议卡 / 31 规范协议**）、**49 条 Prometheus 告警（29+10+10）**与生产编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 安全边界、`0600` 权限、SSRF 防护与 **50 个原生 Go `func Fuzz*`（跨 31 包）**清单详见 [SECURITY.md](../SECURITY.md)。
