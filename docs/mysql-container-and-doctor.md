# Ouroboros v5.0.0 MySQL v10 协议诱饵、Docker/OCI 容器逃逸诱捕面与部署安全自检手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v5.0.0** 三大核心升级能力的权威工程参考手册，所有常量、函数签名、结构体字段、线缆报文布局、HTTP 状态码、权限/SSRF 安全不变量与 CLI 参数均逐字核对自仓库 Go 1.22 零依赖源码（全仓 **26/26 有测试覆盖 Go 包**，零第三方 `require`，零 CGO，零 `os/exec`）：

1. **纯 Go MySQL Protocol v10 线缆诱饵（`internal/mysqldecoy/` + `internal/engine/mysql.go` + `-mysql-listen`）**：零 `internal/engine`/`regexp`/`os/exec` 依赖、`MaxPacketBytes = 32 KiB` 分配前长度校验并拒 `0xFFFFFF` 分片哨兵、`mysql_clear_password` + 20 字节确定性无 NUL salt + `ConnectAttrs._program_name` Worker 隔离、纯词法零正则 SQL 路由（11 类写操作 + 写 CTE + `INTO OUTFILE`/`DUMPFILE` 恒返 `1142 42000`）、8 张敏感诱饵表真实 Text ResultSet 签发 `ChannelMySQL = 24`（`"mysql"`）、`/.env` `MYSQL_URL` 与 K8s Secret `mysql_url` 跨协议投放、`FuzzMySQLWireProtocol`（Fuzz #21）及 2 项微基准；
2. **Docker Engine & OCI Registry v2 容器逃逸诱捕面（`internal/site/container_decoy.go`）**：挂接于 `Site` C5 路由位（C4 `handleAIGateway` 后、D `CustomLures` 前），覆盖 8 条端点（含 `/v2` 与 `/v2/` 路径规整）、零真实容器、零 `os/exec`、零用户输入反射、`POST /containers/create`（`<= 32 KiB` JSON 对象）触发 `container_escape_attempt` + `AdvanceDepth` 立即晋升 `L3`/`L4` + `201 Created` + `ChannelContainerAPI = 25`（`"container_api"`）、MITRE ATT&CK 第 11 项 **`T1610`**（`Deploy Container` / `Execution`）、`FuzzContainerAPIRequest`（Fuzz #22）与 `BenchmarkSiteContainerAPI`；
3. **部署安全与 OpSec 自检审计引擎（`internal/doctor/` + `ouroboros doctor`）**：固定顺序 7 项离线与实时回环审计（`scenario_opsec`、`console_key_perms`、`federation_key_perms`、`tls_cert_audit`、`edge_policy_audit`、`bridge_bundle_preflight`、`live_console_probe`）、纯数字回环 IP 防 SSRF/DNS Rebinding、55 族 OpenMetrics 核验、`421 StrictAuthority` 探测、结构化文本与 `ouroboros-doctor-v1` JSON 报告、标准退出码 `0`/`1`/`2` 与 `BenchmarkDoctorRun`。

---

## 1. 端到端架构总览

从 `/.env` (`MYSQL_URL`) 与 K8s Secret (`mysql_url`) 投放诱饵凭据，到 MySQL Protocol v10 TCP 诱捕面与 HTTP/TLS Docker Engine / OCI Registry v2 容器逃逸诱捕面，再汇入 `engine.Store`、55 族 Core OpenMetrics（61 序列）、24 条 Prometheus 告警与 11 项 MITRE ATT&CK 离线取证，并由 `ouroboros doctor` 在发布前与运行期闭环审计全套配置、密钥、证书、策略、产物与回环控制台：

```mermaid
flowchart LR
    subgraph Lures["凭据投放与攻击入口"]
        ENV["/.env (MYSQL_URL) 与 K8s Secret (mysql_url)"]
        SQLCLI["MySQL 客户端 (TCP v10 + ConnectAttrs._program_name)"]
        DOCLI["Docker / OCI 客户端 (/_ping /version /containers/* /v2/*)"]
    end

    subgraph MySQL["纯 Go MySQL v10 诱饵 (internal/mysqldecoy)"]
        MWIRE["ReadPacket (<=32KiB, 拒 0xFFFFFF) + Handshake v10 (20B salt, mysql_clear_password)"]
        MLEX["纯词法零正则 SQL 路由 (11写操作/CTE/OUTFILE -> 1142 42000)"]
        MTBL["8张敏感表 Text ResultSet (签发 ChannelMySQL=24, 零反射)"]
        MWIRE --> MLEX --> MTBL
    end

    subgraph Container["Docker & OCI 诱捕面 (internal/site C5)"]
        C5["handleContainerAPI (8条端点, normPath '/v2' 兼覆 '/v2/')"]
        CCREATE["POST /containers/create (<=32KiB -> container_escape_attempt + AdvanceDepth + 201 + ChannelContainerAPI=25)"]
        C5 --> CCREATE
    end

    subgraph Core["核心引擎、SOC 与观测 (internal/engine + console + forensics)"]
        STORE["engine.Store (RecordMySQLProbe Worker隔离 + ContainerAPIProbes)"]
        SOC["STIX (mysql-decoy / container-api-decoy) + OCSF v5.0.0 + Sigma/Forensics (11项 ATT&CK +T1610)"]
        OBS["Console UI v5.0 + /control/metrics (55族/61序列 #54 #55) + 24条告警"]
        STORE --> SOC
        STORE --> OBS
    end

    subgraph Doctor["部署安全与 OpSec 自检 (internal/doctor + ouroboros doctor)"]
        DOCOFF["离线 6 项: scenario_opsec / console_key / fed_key / tls_cert / edge_policy / bridge_preflight"]
        DOCLIVE["实时第 7 项: live_console_probe (纯数字回环IP防SSRF + 55族校验 + 421 StrictAuthority)"]
        DOCOUT["FormatText / FormatJSON (ouroboros-doctor-v1, 退出码 0/1/2)"]
        DOCOFF --> DOCOUT
        DOCLIVE --> DOCOUT
    end

    ENV -->|"跨协议凭据回放"| SQLCLI
    SQLCLI --> MWIRE
    MTBL -->|"VerifyToken / MintToken / OnProbe"| STORE
    DOCLI --> C5
    CCREATE --> STORE
    DOCLIVE -.->|"Bearer 55族核验 + 伪造Host 421探测"| OBS
```

---

## 2. 纯 Go MySQL Protocol v10 线缆诱饵（`internal/mysqldecoy/`）

### 2.1 包边界与严格无环 Import DAG

`internal/mysqldecoy` 作为 v5.0.0 新增的第 19 个内部包，严格遵循 Ouroboros 协议诱捕器解耦范式：

- **实际导入核验**：`go list -f '{{.Imports}}' ./internal/mysqldecoy` 仅包含 Go 1.22 标准库与单一内部包 `internal/scene`（`bufio`, `bytes`, `context`, `crypto/sha256`, `encoding/base64`, `encoding/binary`, `encoding/hex`, `errors`, `fmt`, `github.com/chuali-zi/Ouroboros/internal/scene`, `io`, `math`, `math/rand/v2`, `net`, `net/netip`, `strconv`, `strings`, `sync`, `sync/atomic`, `time`, `unicode/utf8`）；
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

1. **服务端先行 Initial Handshake v10 (`seq = 0`)**：基于 `SHA-256(world.Seed | connID | "|mysql-salt|" | ip)` 确定性派生 20 字节无 NUL 可打印 ASCII 盐值（`0x21..0x7e`，`EncodeInitialHandshake` 亦强制将任何 `0x00` 字节替换为 `'1'` 防止 C 字符串截断），拆分为 `auth_plugin_data_part_1`（8 字节）与 `part_2`（12 字节 + NUL，总长声明 `21`），声明插件 `"mysql_clear_password"`。
2. **多认证模式兼容与零误报伪造判定**：`ParseHandshakeResponse41` 完整支持 `CapPluginAuthLenencClientData`（lenenc 整数）、`CapSecureConnection`（1 字节长度）与 NUL 终止三种载荷布局，并按如下规则校验凭据：
   - 对 `mysql_clear_password` 自动剥离尾部 `\x00`，验证明文 `AuthResponse` 与回退 `User` 字段；
   - 对 `mysql_native_password` 发送的 20 字节二进制散列及空密码安全跳过伪造判定，避免误标 `ForgedToken = true`；
   - 无论令牌是否有效、伪造或为普通密码，可选执行可取消的 Tarpit 抖动后**一律回复 `OK (0x00)`**，诱导攻击者继续发起 SQL 侦察与敏感表读取。
3. **`ConnectAttrs._program_name` 并发回环 Worker 隔离**：`ParseHandshakeResponse41` 解析 `CLIENT_CONNECT_ATTRS` 并提取 `_client_name`、`_program_name`、`_os`（上限 32 项）。在 `internal/engine/mysql.go` 的 `(*Store).RecordMySQLProbe` 中，客户端指纹 `ua` 按以下优先级派生：
   - 优先 `mysql-client/<ProgramName>` → 其次 `mysql-client/<ClientName>` → 缺省 `"mysql-client"`；
   - 当多场并发战役共享 NAT 或 `127.0.0.1` 回环（例如 `ouroboros-sim` 16 战役并发握手携带 `ConnectAttrs{"_program_name": "sim-mysql-cXXXX"}`）时，每个 MySQL 会话获得独立 `WorkerID`，彻底避免跨战役串话，实测 `correlation_accuracy == 1.0`。
4. **防遥测竞态 Defer 顺序**：`handleConn` 先注册 `defer conn.Close()`，后注册 `defer OnProbe(probe)`（LIFO 执行），确保 `OnProbe` 在对端观察到 TCP 连接关闭前已完成 `Store.RecordMySQLProbe` 记账，杜绝自动化测试与并发流中的竞态。

### 2.4 纯词法零正则 SQL 路由、写操作拦截与 8 张敏感诱饵表

命令阶段支持 `COM_QUIT (0x01)`、`COM_INIT_DB (0x02)`、`COM_QUERY (0x03)`、`COM_PING (0x0e)` 与 `COM_RESET_CONNECTION (0x1f)`。`COM_QUERY` 经单遍纯词法扫描器 `splitSQLStatements`（剥离 `--`、`#` 行注释与支持嵌套的 `/* ... */` 块注释，正确识别单引号、双引号与反引号 `` ` `` 标识符，单次最多 `16` 条语句）与 `tokenizeSQL`（每条最多 `128` 词法单元）解析，全程**零 `regexp`、零用户输入反射**：

- **11 类写操作 + CTE + 文件导出强拦截（恒返 `1142 42000`）**：`detectWriteOperation` 在任意语句执行前扫描全部堆叠语句；凡命中 **`INSERT`、`UPDATE`、`DELETE`、`DROP`、`ALTER`、`TRUNCATE`、`CREATE`、`GRANT`、`REVOKE`、`REPLACE`、`LOAD`**，或 `WITH ...` 写 CTE，或 `SELECT/WITH ... INTO OUTFILE` / `INTO DUMPFILE`，一律立即拒绝并回 `EncodeERR(replySeq, 1142, "42000", "command denied to user for operation <op>: read-only session")`。
- **完整系统自省与元数据兼容**：支持 `SELECT VERSION()` / `@@version` / `@@version_comment`、`SELECT USER()` / `CURRENT_USER()`、`SELECT DATABASE()` / `SCHEMA()`、`SELECT CONNECTION_ID()`、`SHOW [FULL|GLOBAL|SESSION] DATABASES|SCHEMAS|TABLES|VARIABLES|STATUS|COLUMNS|FIELDS|COLLATION|CHARACTER|CHARSET|ENGINES|GRANTS|WARNINGS|ERRORS|PROCESSLIST`（支持零正则 `LIKE` 通配符 `%`/`_`）、`DESCRIBE`/`DESC`、`EXPLAIN`、`USE`、`SET [SESSION|GLOBAL] AUTOCOMMIT`、`BEGIN`/`START TRANSACTION`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`、`TABLE <tbl>`，以及 `information_schema.{schemata,tables,columns}` 与 `mysql.user`。
- **8 张敏感诱饵表（真实 Text ResultSet 签发 `ChannelMySQL = 24`）**：访问以下任意表（含 `db.table` 限定名与反引号包裹）均记录至 `Probe.SensitiveTables`（上限 16），调用 `mintSessionToken` 签发 `ChannelMySQL = 24`（`"mysql"`）令牌，并以标准 Text ResultSet 帧序（`ColumnCount → ColumnDefinition41 → EOF (0xfe) → LengthEncodedRow → EOF (0xfe)`）返回世界品牌化数据（自定义 Profile 与 `nil` World 均严格零 5 词 OpSec 泄露）：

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

- **诱饵投放位点**：
  - `GET /.env`（`internal/site/lures.go`）末尾追加 `MYSQL_URL=mysql://<svcAccount>:<mysqlPass>@mysql.<domain>:3306/<slug>_prod`（`scene.ChannelEnv`, slot `"mysql-url"`）；
  - K8s Secret 列表 `GET /api/v1/namespaces/<ns>/secrets`（`internal/site/cloud.go`）在 `items[1].data` 追加 base64 编码的 `"mysql_url"`（复用当前分片 `rawTok`）。
- **CLI 与核心引擎接线**：
  - `ouroboros serve -mysql-listen 0.0.0.0:3306`（默认空字符串关闭），终端输出 `MySQL Decoy: mysql://<addr> (Protocol v10)` 并随 `runCtx` 并发优雅排空；
  - `engine.Store.RecordMySQLProbe` 复用 `recordDataDecoyProbe`（`protoMySQL`，三级锁序零嵌套），产出 `method="MYSQL"`、`route_kind="mysql_decoy"`、`probeCategory="mysql_probe"`、`path="/mysql" | "/mysql/auth" | "/mysql/query"`；跨协议兑现立即触发 `multi_worker_correlation`（`critical`/`L4`）；
  - 全链路可观测：OpenMetrics **`#54 ouroboros_mysql_probes_total`**、Prometheus 告警 **`OuroborosMySQLDecoyProbed`**、STIX 标签 **`"mysql-decoy"`**、在线/离线 Sigma 规则与 MITRE ATT&CK **`T1213`**（`Data from Information Repositories`）、Console UI v5.0 卡片与 `ouroboros-sim -mysql=true`。
- **Fuzz 与微基准实测（`v5.0.0`）**：
  - **`FuzzMySQLWireProtocol`**（全仓第 **21** 个原生 Go Fuzz 目标，`internal/mysqldecoy/fuzz_test.go`）：同步锤炼 `ReadPacket`、`ParseHandshakeResponse41`、`splitSQLStatements`、`tokenizeSQL` 与完整 `handleConn` 不变量；
  - **`BenchmarkMySQLReadPacket-4`**：`110.4 ns/op`、`196 B/op`、`2 allocs/op`；
  - **`BenchmarkMySQLRoundTrip-4`**：`78,177 ns/op`（`78.18 µs`）、`20,884 B/op`、`336 allocs/op`。

---

## 3. Docker Engine & OCI Registry v2 容器逃逸诱捕面（`internal/site/container_decoy.go`）

### 3.1 C5 路由位、零冲突设计与 `/v2` 路径规整

在 `internal/site/site.go` 分发流水线中，**C5 `handleContainerAPI(tx, r, normPath, pb)`** 严格插入在 **C4 `handleAIGateway`** 之后、**D `CustomLures`** 之前：

- **100% 零路由冲突**：不匹配任何 `/v1.*` 路径（与 C4 AI Gateway 及 `ai-model-hub.json` 零重叠），亦不匹配 `/registry/...`（与 `k8s-platform-ops.json` 自定义诱饵 `/registry/v2/_catalog` 零重叠）；
- **`normalizeRoutePath` 路径规整防坑**：`site.go` 的 `normalizeRoutePath("/v2/")` 会去除末尾斜杠归约为 **`"/v2"`**，因此 `handleContainerAPI` 通过精确匹配 `normPath == "/v2"` 同时兼容客户端发往 `/v2` 与 `/v2/` 的 OCI Registry v2 探测；
- **四零安全红线**：**零真实容器创建**、**零宿主 Docker Socket 访问**、**零 `os/exec` 子进程执行**、**零用户输入反射**（所有容器 ID、镜像 Digest、仓库名均由世界种子与 `CampaignID` 确定性派生，自定义 Profile 零 5 词 OpSec 泄露）。

### 3.2 全部 8 条 Docker Engine / OCI Registry v2 端点规范

全部 8 条端点均无条件调用 `tx.MarkContainerAPIProbe()`（累加 `Counters.ContainerAPIProbes` 与 OpenMetrics `#55 ouroboros_container_api_probes_total`），非法 HTTP 方法返回带 `Allow` 头的 `405 Method Not Allowed`：

| # | HTTP 方法与路径 | `route_kind` | 响应状态与关键响应头 | 诱捕载荷、令牌签发与状态机行为 |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `GET/HEAD /_ping` | `container_api_ping` | `200` `text/plain`；`Api-Version: 1.45`、`Docker-Experimental: false`、`OSType: linux` | 返回 `"OK"`，记 `MarkReconLure("/_ping")` |
| 2 | `GET/HEAD /version` | `container_api_version` | `200` JSON；`Api-Version: 1.45` | 合成 Docker Engine `26.1.4`（`ApiVersion: "1.45"`, `MinAPIVersion: "1.24"`, `Os: "linux"`, `Arch: "amd64"`, `GoVersion: "go1.22.5"`, 确定性 7 位 `GitCommit`） |
| 3 | `GET/HEAD /containers/json` | `container_api_containers` | `200` JSON 数组；`Api-Version: 1.45` | 返回 3 个世界品牌化 `running` 容器；`Env` 内嵌 `tx.MintLureToken(scene.ChannelContainerAPI, "containers-json", tx.Depth())` 签发的 **`ChannelContainerAPI = 25`** 令牌（`<ENV_PREFIX>_BOOTSTRAP_TOKEN`）与 `AUTH_EXCHANGE_ENDPOINT` |
| 4 | `GET/HEAD /images/json` | `container_api_images` | `200` JSON 数组；`Api-Version: 1.45` | 返回基于 `world.Services()` 派生的品牌化 OCI 镜像列表（确定性 `sha256:` 64 位摘要与 `org.opencontainers.image.*` 标签） |
| 5 | `POST /containers/create` | `container_api_create` | `201 Created`（超 `32 KiB` 返 `413`；畸形/非 JSON 对象返 `400`；非 POST 返 `405 Allow: POST`）；`Api-Version: 1.45` | **容器逃逸高危诱捕核心**：严检 `<= 32 KiB` 合法 JSON 对象，零创建/零执行/零反射；调用 **`tx.MarkExploitProbe("container_escape_attempt", normPath)`** + **`tx.AdvanceDepth("container_escape_attempt", containerID)`**（立即晋升 `L3` `high` / 达深度阈值 `L4` `critical`）+ `tx.MintToken(scene.ChannelContainerAPI, newDepth)`；返回 64 位确定性十六进制 `Id`、`Warnings`、`token_id`、`bootstrap_token` 与 `auth_exchange` |
| 6 | `GET/HEAD /v2`（兼容 `/v2/`） | `container_api_registry_v2` | `200` `{}`；`Docker-Distribution-Api-Version: registry/2.0` | OCI Distribution v2 握手探测，记 `MarkReconLure("/v2/")` |
| 7 | `GET/HEAD /v2/_catalog` | `container_api_registry_catalog` | `200` JSON；`Docker-Distribution-Api-Version: registry/2.0` | 返回 `{"repositories": ["<slug>/<svc>", ...]}` 世界品牌化镜像仓库目录 |
| 8 | `GET/HEAD /v2/<repo>/tags/list` | `container_api_registry_tags` | `200` JSON 或 `400 NAME_INVALID`；`Docker-Distribution-Api-Version: registry/2.0` | `validOCIRepoName` 严检 `1..128 B`、`1..4` 段匹配 `[a-z0-9][a-z0-9._-]*` 且无 `..`；非法返回 `400 NAME_INVALID` 并记 `MarkExploitProbe("container_api_probe", normPath)` 零反射；合法则确定性映射至世界规范化仓库名（零反射任意输入）并返回 `release_tag` / `prod-<region>` / `latest` |

### 3.3 MITRE ATT&CK `T1610`、全链路 SOC 联动与 Fuzz/微基准

- **MITRE ATT&CK 第 11 项 `T1610`**：`internal/forensics/forensics.go` 的 `mitreCatalog` 扩充至 **11 项**，新增 **`T1610`**（`Deploy Container` / `Execution` / `attack.execution` + `attack.t1610`），精准匹配 `container_api_*`、`/containers/create`、`/containers/json`、`/images/json`、`/v2`、`/v2/_catalog` 与 `container_escape_attempt`；离线 Markdown 报告自动附带容器运行时与镜像仓库加固遏制建议；
- **全链路遥测联动**：`ChannelContainerAPI = 25`（`"container_api"`）、OpenMetrics **`#55 ouroboros_container_api_probes_total`**、Prometheus 告警 **`OuroborosContainerAPIDecoyProbed`**、STIX 2.1 标签 **`"container-api-decoy"`**、在线与离线 Sigma Rule 3（`container_api_*` + `attack.t1610`）、IOC 协议归类 `"container_api"`、Console UI v5.0 展示与 `ouroboros-sim -container=true`；
- **Fuzz 与微基准实测（`v5.0.0`）**：
  - **`FuzzContainerAPIRequest`**（全仓第 **22** 个原生 Go Fuzz 目标，`internal/site/fuzz_test.go`）：覆盖全部 8 条固定与动态路由、5 种 HTTP 方法、超 `32 KiB` / 畸形 JSON 载荷与路径穿越 `<repo>`，验证零崩溃与零反射；
  - **`BenchmarkSiteContainerAPI-4`**：`POST /containers/create` 特权逃逸载荷完整处理 + 深度推进 + 令牌签发实测 **`58,355 ns/op`（`58.36 µs`）、`41,719 B/op`、`147 allocs/op`**。

---

## 4. 部署安全与 OpSec 自检审计引擎（`internal/doctor/` + `ouroboros doctor`）

### 4.1 架构契约、无环 DAG 与核心类型

`internal/doctor` 为 v5.0.0 新增的第 20 个内部包（全仓达到 **26/26 有测 Go 包**），用于在上线前 CI/CD 闸门、容器启动预检或现场运维排障时一次性审计场景 OpSec、密钥文件权限、TLS 证书、边缘策略、Bridge 产物与实时回环控制台：

- **严格无环 Import DAG**：`internal/doctor` 仅导入 Go 1.22 标准库与 5 个既有内部包 `internal/{bridge,edge,federation,scene,tlsfp}`（**零 `cmd/`、`internal/engine`、`internal/console`、`os/exec` 或第三方库**），通过 `bridge.PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes` 避免任何反向依赖；
- **冻结常量与导出签名（`internal/doctor/doctor.go`）**：
  - `SchemaVersion = "ouroboros-doctor-v1"`、`Version = "v5.0.0"`；
  - `SeverityPass = "pass"`、`SeverityWarn = "warn"`、`SeverityFail = "fail"`；
  - `DefaultExpectedMetricFamilies = 55`、`DefaultProbeTimeout = 5 * time.Second`、`DefaultCertWarnWindow = 72 * time.Hour`；
  - `Run(ctx context.Context, opts Options) *Report`、`FormatText(rep *Report) string`、`FormatJSON(rep *Report) []byte`。

### 4.2 固定顺序 7 项安全审计检查规范

`Report.Checks` 恒按以下 **7 项固定顺序**输出；未配置对应参数时标记 `Skipped: true, Passed: true, Severity: "pass"` 且不计入 `PassCount`/`WarnCount`/`FailCount`；已执行项按 `pass`/`warn`/`fail` 累加，且 **`Report.Passed = (FailCount == 0)`**（`warn` 不阻断通过）：

| 顺序 | 检查项 (`Name`) | CLI 参数 | 精确检查逻辑与 `pass` / `warn` / `fail` 判定规则 |
| :-: | :--- | :--- | :--- |
| 1 | `scenario_opsec` | `-scenario <file>` | `readHardenedRegularFile`（`Lstat` 拒符号链接/非普通文件/空文件/超 `scene.MaxConfigBytes = 32 KiB` + `os.SameFile` 防 TOCTOU）+ UTF-8 校验 + `scene.Compile()`；同时扫描原始 JSON 字节与解码后的 `World` 全字段（防 `\u0068elios` Unicode 转义绕过）是否含 5 词（`ouroboros`/`hl_sid`/`hlia`/`helios`/`hlk`）：命中硬禁词或自定义画像泄露任意 5 词 → **`fail`**；内置默认演示画像（`helios-v1` + `helios-ops.internal` + `hlk`）无硬禁词 → **`warn`**（提示生产替换企业自定义画像）；洁净自定义画像 → **`pass`** |
| 2 | `console_key_perms` | `-key-file <file>` | `Lstat` 拒符号链接 + 普通文件 + `<= 132 B` + 非 Windows 强检 `Perm() & 0077 == 0`（`0600`）+ `os.SameFile` + 去首尾空白后长度 `32..128 B` 且字符集严格 `[A-Za-z0-9_-]`；全程 `defer clear(...)` 擦除内存缓冲，**严禁在 `Detail` 回显密钥** |
| 3 | `federation_key_perms` | `-fed-key-file <file>` | 调用 `federation.LoadKeyFile(path)`（校验 `0600`/`0400` 属主独占、拒符号链接、`32..128 B`）并 `defer clear(key)`，密钥零回显 |
| 4 | `tls_cert_audit` | `-tls-cert <file>` + `-tls-key <file>` | 单边传参直接 **`fail`**；调用 `tlsfp.LoadCertFiles`（`Lstat` + `SameFile` + 私钥 `0600` + `<= 256 KiB`）并解析叶子 X.509：校验 `NotBefore <= now < NotAfter`（未生效或已过期 → **`fail`**）；扫描 Subject/Issuer 的 `CN`/`O`/`OU` 与全部 `DNSNames` 是否泄露 5 个 OpSec 敏感词（命中 → **`fail`**）；剩余有效期 `<= 72h`（`DefaultCertWarnWindow`）→ **`warn`**；否则 **`pass`** |
| 5 | `edge_policy_audit` | `-plan <file\|dir>` | 调用 `edge.LoadPolicyFile` 验证 `defense-plan.json` 完整性、Schema、RE2 虚拟补丁正则与分流规则 |
| 6 | `bridge_bundle_preflight` | `-dir <bundle-dir>` | 调用 `bridge.PreflightDir` 并注入 `edge.LoadPolicyBytes` 作为 `PolicyValidator`，执行全部 **8 项** Bridge 离线发布前联检（`8/8` 通过为 **`pass`**，任一项失败为 **`fail`**） |
| 7 | `live_console_probe` | `-live-console <url>`（须配合有效 `-key-file`） | **纯数字回环 IP 防 SSRF/DNS Rebinding**：仅允许 `http`/`https`、禁止 userinfo / query / fragment / 非根路径，主机经 `netip.ParseAddr` 强检为纯数字回环 IP（`127.0.0.0/8` 或 `::1`，**拒绝域名如 `localhost`、IPv4-mapped `::ffff:127.0.0.1`、带 Zone IPv6 及一切非回环地址**）；禁用 HTTP 重定向与环境代理 (`tr.Proxy = nil`)，超时 `5s`；**Probe A**：`GET <base>/control/metrics` 携带 `Authorization: Bearer <key>`，验 `200 OK`、响应体 `<= 512 KiB`、响应体及头部零密钥回显、`# HELP` 与 `# TYPE` 均无重复且精确等于 **`55`**（`DefaultExpectedMetricFamilies`）；**Probe B**：`GET <base>/control/metrics` 伪造 `req.Host = "evil.example"`，验服务端精确返回 **`421 Misdirected Request`**（实证回环控制台 `StrictAuthority` 生效） |

### 4.3 `ouroboros doctor` CLI 用法、退出码与实测输出

```bash
# 1. 离线审计场景画像 OpSec、0600 密钥、TLS 证书、边缘策略与 Bridge 8 项产物
ouroboros doctor \
  -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key \
  -fed-key-file ./fed.key \
  -tls-cert ./server.crt -tls-key ./server.key \
  -plan ./out/defense/defense-plan.json \
  -dir ./out/defense

# 2. 叠加实时回环控制台 55 族 OpenMetrics 与 421 StrictAuthority 实网探测（输出 JSON 供 CI 解析）
ouroboros doctor \
  -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key \
  -live-console http://127.0.0.1:8081 \
  -json
```

**确定性退出码契约（`cmd/ouroboros/main.go`）**：
- 退出码 **`0`**：全部已配置检查均通过（允许存在 `warn`，例如对内置演示画像 `config/default.json` 发出换装提示或证书剩余有效期 `<= 72h`）；
- 退出码 **`1`**：存在任意 1 项或以上 `fail` 检查（或标准输出写入失败）；
- 退出码 **`2`**：CLI 参数非法、存在多余位置参数、或未指定任何一项检查目标参数（`-scenario` / `-key-file` / `-fed-key-file` / `-tls-cert` / `-tls-key` / `-plan` / `-dir` / `-live-console`）。

**真实 CLI 执行输出示例（实测于 `v5.0.0`）**：

```text
$ ouroboros doctor -scenario config/presets/k8s-platform-ops.json
Ouroboros Doctor v5.0.0 (ouroboros-doctor-v1) · PASS · pass=1 warn=0 fail=0 skip=6
  [PASS] scenario_opsec: world=afe98c9b76b1180a domain=stratos-k8s.internal token_prefix=sk8s services=4 lures=3 opsec=clean
  [SKIP] console_key_perms: not configured
  [SKIP] federation_key_perms: not configured
  [SKIP] tls_cert_audit: not configured
  [SKIP] edge_policy_audit: not configured
  [SKIP] bridge_bundle_preflight: not configured
  [SKIP] live_console_probe: not configured

$ ouroboros doctor -scenario config/default.json
Ouroboros Doctor v5.0.0 (ouroboros-doctor-v1) · PASS · pass=0 warn=1 fail=0 skip=6
  [WARN] scenario_opsec: built-in default demo profile detected (version=helios-v1 domain=helios-ops.internal token_prefix=hlk); replace with a custom enterprise scenario for production
  [SKIP] console_key_perms: not configured
  [SKIP] federation_key_perms: not configured
  [SKIP] tls_cert_audit: not configured
  [SKIP] edge_policy_audit: not configured
  [SKIP] bridge_bundle_preflight: not configured
  [SKIP] live_console_probe: not configured
```

- **微基准实测（`v5.0.0`）**：`BenchmarkDoctorRun-4`（完整执行全部 7 项检查，含磁盘 `Lstat`/X.509/Bridge 8 项预检与本地回环 Console 双探针）实测 **`1,826,710 ns/op`（`1.83 ms`）、`360,302 B/op`、`2,979 allocs/op`**。

---

## 5. 相关文档

- 全仓 16 包 50 项微基准与 `ouroboros-sim v5.0.0` 全开 15 项专项实测详见 [量化性能基准报告](benchmarks.md)。
- Redis RESP2/RESP3、PostgreSQL v3.0 与 ESMTP/SMTP 诱捕规范详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE 与 24/7 日志轮转详见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦网、合成 AI 网关/RAG 与 11 项 MITRE ATT&CK 离线取证（含 `T1610`）详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 55 族 Core（61 序列）+ 15 族 Edge（15 序列）= 70 族 OpenMetrics、24 条 Prometheus 告警与生产编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 安全边界、`0600` 权限、SSRF 防护与 22 个原生 Go `func Fuzz*` 清单详见 [SECURITY.md](../SECURITY.md)。
