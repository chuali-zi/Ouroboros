# Ouroboros v8.1.0 Modbus-TCP 工控线缆诱饵与 MITRE ATT&CK Navigator v4.5 导出手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v8.1.0** 两大企业级 ICS/OT 工业控制主动防御与威胁情报互操作核心支柱的权威工程参考手册。文中全部导出符号、常量、结构字段数、MBAP/PDU 先检后分配防 OOM 边界、9 项 Modbus Function Codes 与异常 PDU 状态机、`0x03 [400..447]` 高区维护令牌块与 `0x2B/0x0E` 7 项世界品牌化 Device ID、`0x10` 跨通道反向兑现与 `defer clear()` 物理零化、LIFO `defer` 落盘顺序、`go/ast` 零出站拨号静态证明、`/.env` 与 K8s Secret 零日志轮转预算增量暴露、精确 MITRE ATT&CK 映射、官方 MITRE ATT&CK Navigator Layer Format v4.5 同构 Schema 与确定性计分公式、Console 端点 #23 六阶安全管线与无锁计数器、OpenMetrics 指标族、Prometheus 告警规则以及真机无干扰实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **40/40 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**、**5 枚零依赖 CLI (`v8.1.0`)**、**42 HoneyToken 通道**、**15 路解耦非 HTTP 有线诱饵（+ SSH 共 16 路非 HTTP 有线诱饵）**、**C1..C9 HTTP 诱饵面**、**31 规范协议 / 27 协议卡 / 14 项冻结 MITRE ATT&CK v15.1**、**78 Core (84 序列) + 20 Edge (20 序列) = 98 OpenMetrics 族 / 104 总时间序列**、**49 条 Prometheus 告警（29+10+10）**、**23 控制面端点 / 7 大严格 CSP 审计模块**、**13 种离线取证格式**、**50 个原生 Go `func Fuzz*`（跨 31 包）**、**31 包 / 81 项微基准**、**35 项 `ouroboros-sim` 专项快测**，零第三方 `require`、零 CGO、零 `os/exec`、零 `regexp`）：

1. **支柱一（Pillar A）：纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`，包 #40，Channel 42 `ChannelModbus` `"modbus"`，第 15 路解耦有线 / +SSH 16 路）**：仅导入 Go 1.22 标准库与 `internal/scene`，经 `go/ast` 静态单测（`TestZeroOutboundDialingAndImportDAGAST`，全仓第 5 路 AST 零出站拨号证明）证实**绝对零出站拨号**（零 `net.Dial*` / `http.Client` / `regexp` / `os/exec` / `internal/engine`）；`ReadFrame` 严格先读 7B MBAP 头并校验 `ProtocolID == 0` 且 `2 <= Length <= 254`（ADU `<= 260B`）后才分配 PDU 载荷（防 OOM）；完整实现 9 项工业核心 Function Codes（`0x01`/`0x02`/`0x03`/`0x04`/`0x05`/`0x06`/`0x0F`/`0x10`/`0x2B(MEI 0x0E)`）与标准异常 PDU（`FC|0x80 + 0x01/0x02/0x03`），严格**零真实 PLC 副作用、零跨连接状态污染、零 `0x03` 输入反射**；支持 `0x03 [400..447]` 48 寄存器大端 ASCII 幂等签发 Ch42 令牌块（`"MAINT:" + tok` + NUL 填充）与 `0x2B/0x0E` 7 项世界品牌化 Device ID（`0x06` 嵌入 `"maint_tok=" + ch42Tok`，PDU 恒 `<= 249B <= 253B`，零 OpSec 5 禁用词）；`0x10` 在受限内存扫描写入字节触发跨通道 HoneyToken 反向兑现后立即 `defer clear()` 零化，严禁在 `Probe`（22 字段）与 `engine.ModbusProbe`（21 字段）留存任何原始写字节或凭据明文；严格 LIFO `defer` 确保零化与 `OnProbe` 落盘先于 TCP EOF；`/.env`（保持 16 枚 `MintLureToken` 零轮转预算增量）与 K8s Secret 暴露世界品牌化 `MODBUS_PLC_ENDPOINT` / `MODBUS_UNIT_ID`；贯通 `-modbus-listen`（非 root `:1502` 映射提示）、精准 ATT&CK 映射（`T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + 回兑 `T1078`，零误触 `T1530`/`T1610`）、Core `#77 ouroboros_modbus_probes_total`、告警 `#48 OuroborosModbusDecoyProbed`、Fuzz #49 与 Bench #80（**`67.92 µs/op`**）；
2. **支柱二（Pillar B）：MITRE ATT&CK Navigator Layer Format v4.5 离线/在线双端同构导出（`internal/forensics/navigator.go` + `internal/console/navigator.go`）**：严格遵守 Import DAG 边界（`internal/forensics` Layer-0 零内部依赖；`internal/console` 仅依赖 `engine`/`replay` 且 AST 明确禁止 `forensics`/`modbusdecoy`），离线 CLI 新增第 **13** 格式 `ouroboros forensics -format attack-navigator`（导出 `BuildAttackNavigatorLayer` / `RenderAttackNavigator` / `ValidateAttackNavigator`），在线 Console 新增第 **23** 号端点 `GET|HEAD /control/export/attack-navigator.json`（全套 **6 阶安全管线**、零 goroutine 60 req/10s 限流、查询作用域弱 ETag `W/"attack-nav-v1-{qhash8}-{snapStamp}"` / `304`、零正则 `?campaign={id}` 校验、仅 `GET 200` 调用无锁 `Store.RecordNavigatorExport()`）；双端输出 100% 同构官方 ATT&CK Navigator Layer v4.5 JSON（`versions: {attack:"15", navigator:"4.5", layer:"4.5"}`、`domain: "enterprise-attack"`、`sorting: 3`、严格 ASCII 升序且仅限 14 项冻结 ATT&CK 技术、确定性 `score 1..100` 公式、4 档色阶 `#91cf60`/`#fee08b`/`#fc8d59`/`#d73027`、`comment <= 512B` 且脱敏前 5 条 indicator 零明文密钥）；Console UI 升级至 `OUROBOROS v8.1`（新增 `#exportNavigator` 一键下载按钮、**27 张 `protoCards`**、保持 **7 大 CSP 审计模块**）；贯通 Core `#78 ouroboros_navigator_exports_total`、告警 `#49 OuroborosNavigatorExported`、Fuzz #50 与 Bench #81（**`72.16 µs/op`, `87.94 MB/s`**）。

---

## 1. v8.1.0 两大支柱架构总览与端到端时序

前序版本（v5.0–v8.0）已覆盖 41 通道、14 路解耦线缆诱饵、C1..C9 HTTP 诱饵面、自主 AI 画像与 OASIS SARIF 2.1.0 导出。面向关键基础设施（能源/制造/水利/楼宇自动化）与 SOC 紫色演练（Purple Teaming）场景，仍有两处高价值闭环需求：

- **ICS/OT 工业控制协议（Modbus-TCP）线缆诱捕缺口**：IT/OT 融合网络中，攻击者突破边缘或窃取云端 `.env` / K8s Secret 后，常向工控网段 `:502` 发起 `0x2B/0x0E` PLC 设备指纹探测、`0x03` 保持寄存器敏感配置读取以及 `0x05`/`0x06`/`0x0F`/`0x10` 寄存器/线圈篡改。此前缺乏纯 Go 线缆级 Modbus-TCP 诱饵，导致 OT 横向渗透与双向凭据追踪缺乏原生抓手；
- **MITRE ATT&CK Navigator v4.5 原生热力图互操作缺口**：安全运营与威胁狩猎团队需要将 Ouroboros 捕获的 14 项冻结 ATT&CK v15.1 攻击覆盖面直接导入官方 ATT&CK Navigator（v4.5）执行红蓝紫覆盖率叠加分析与按战役维度下钻，亟需离线 CLI 与在线观测台 100% 同构、确定性计分、带脱敏与安全校验的原生 Layer v4.5 JSON 导出。

```mermaid
flowchart LR
    subgraph Lures["零预算增量凭据投放 (internal/site)"]
        ENV["/.env 保持 16 令牌 + MODBUS_PLC_ENDPOINT + MODBUS_UNIT_ID"]
        K8S["K8s Secret: modbus_plc_endpoint + modbus_unit_id"]
        ENV --> MWIRE
        K8S --> MWIRE
    end

    subgraph PillarA["支柱一: 纯 Go Modbus-TCP 诱饵 (internal/modbusdecoy, 包 #40)"]
        MWIRE["ReadFrame: 先检 7B MBAP + ProtocolID=0 + Length 2..254 (ADU<=260B)"]
        MFCS["9 项 FC: 0x01/0x02/0x04 + 0x03 [400..447] Ch42 + 0x2B/0x0E 7项 DeviceID + 0x05/0x06/0x0F/0x10 反向回兑与 clear()"]
        MENG["Store.RecordModbusProbe: 4级路径 + Ch42 + T1213/T1592/T1190/T1078 零 T1530/T1610 + #77"]
        MWIRE --> MFCS --> MENG
    end

    subgraph PillarB["支柱二: MITRE ATT&CK Navigator v4.5 双端同构导出"]
        OFFLINE["Layer-0 internal/forensics/navigator.go: 离线第13格式 -format attack-navigator + ValidateAttackNavigator"]
        ONLINE["Console #23 internal/console/navigator.go: GET|HEAD /control/export/attack-navigator.json (6阶管线 + 60/10s + ETag 304)"]
        SCHEMA["官方 Layer v4.5 Schema: 14冻结技术 ASCII升序 + 确定性 score 1..100 + 4档色阶 + 零明文脱敏"]
        OFFLINE --> SCHEMA
        ONLINE --> SCHEMA
    end

    subgraph Obs["Console UI OUROBOROS v8.1、可观测与全栈闭环"]
        UI["Console v8.1: 23端点 + #exportNavigator + 7 CSP模块 + 27协议卡 + 31规范协议"]
        PROM["98族 / 104序列 OpenMetrics (#77/#78) + 49条告警 (#48/#49) + Doctor 78族"]
        SIM["ouroboros-sim v8.1.0: 35项快测 (-modbus/-navigator) + -gauntlet 15/15 33通道 Grade A+"]
        MENG --> ONLINE
        MENG --> OFFLINE
        ONLINE --> UI --> PROM --> SIM
    end
```

### 1.1 Modbus-TCP 双向跨协议诱捕与 ATT&CK Navigator v4.5 导出端到端时序

```mermaid
sequenceDiagram
    participant Atk as "自主 AI 进攻智能体 / ICS-OT 侦察 Worker"
    participant Site as "Ouroboros Site (/.env, K8s Secret, /api/v1/auth/exchange)"
    participant PLC as "modbusdecoy.Server (包 #40, 零出站拨号)"
    participant Eng as "engine.Store (Ch42 + 无锁 navigatorExports)"
    participant Nav as "Console #23 & Forensics #13 (ATT&CK Navigator v4.5)"

    Atk->>Site: "GET /.env 或 K8s Secret (发现 MODBUS_PLC_ENDPOINT 与 ChannelEnv 令牌)"
    Site-->>Atk: "返回 plc.{domain}:502, MODBUS_UNIT_ID=1 与 16 枚现有令牌"
    Atk->>PLC: "TCP 建连 :502 (或非 root 映射 :1502)"
    Atk->>PLC: "FC 0x10 Write Multiple Registers (写入窃取的 ChannelEnv 令牌)"
    Note over PLC: "先检 7B MBAP 防 OOM; 扫描载荷触发跨通道回兑; 严禁保留写字节; defer clear() 零化"
    PLC-->>Atk: "0x10 标准确认响应 [startHi, startLo, qtyHi, qtyLo]"
    Atk->>PLC: "FC 0x2B/0x0E Read Device ID (code=0x02, obj=0x00)"
    PLC-->>Atk: "7 项世界品牌化 Device ID (0x06=maint_tok={ch42Tok}, PDU<=249B)"
    Atk->>PLC: "FC 0x03 Read Holding Registers [400..447] + FC 0x01/0x02/0x04/0x05/0x06"
    Note over PLC: "400..447 幂等返回大端 ASCII MAINT:{ch42Tok}; 0x03 绝不反射 0x06/0x10 写入; 非法 FC 回异常 0x01"
    PLC-->>Atk: "48 寄存器 Ch42 令牌块 + 确定性工控遥测寄存器"
    Note over PLC: "连接退出严格 LIFO defer: 1 clear() -> 2 stopCancel -> 3 OnProbe -> 4 conn.Close()"
    PLC->>Eng: "RecordModbusProbe (/modbus/write, L4, T1213+T1190+T1078, #77++)"
    Atk->>Site: "下游 HTTP Worker 回兑 Ch42 令牌至 /api/v1/auth/exchange"
    Site->>Eng: "multi_worker_correlation + L4 遏制 + 33 通道闭环"
    Nav->>Eng: "SOC 请求 GET /control/export/attack-navigator.json (6阶管线 + 单次 SnapshotSince + ETag)"
    Eng-->>Nav: "返回官方 Layer v4.5 JSON (score 1..100, 4色阶, 仅 GET 200 调用 RecordNavigatorExport #78++)"
```

---

## 2. 支柱一（Pillar A）：纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy`，包 #40）

`internal/modbusdecoy` 是 Ouroboros v8.1.0 新增的第 **40** 个有测 Go 包，使全仓解耦非 HTTP 有线协议诱饵扩展至 **15 路**（Redis / PostgreSQL / MySQL / LDAPv3 / Memcached / UDP DNS / ESMTP SMTP / AMQP 0-9-1 / gRPC h2c / MQTT 3.1.1 / SOCKS5 / MongoDB Wire / Apache Kafka / NATS/JetStream / **Modbus-TCP**；计入 SSH 共 **16 路**），HoneyToken 通道扩展至 **42 个**（`internal/scene/token.go` 新增 `ChannelModbus uint8 = 42`，规范名 `"modbus"`）。

### 2.1 严格零出站拨号铁律与 `go/ast` 静态证明（全仓第 5 路）

为杜绝工控线缆诱饵被滥用于内网 PLC 代理转发或引入循环依赖，`internal/modbusdecoy` 在导入边界与测试套件中实施编译级 AST 静态证明：

- **严格 Import DAG 边界**：`go list -f '{{.Imports}}' ./internal/modbusdecoy` 仅含 Go 1.22 标准库与单一内部包 `github.com/chuali-zi/Ouroboros/internal/scene`——**零 `internal/engine`、零 `net/http`、零 `regexp`、零 `os/exec`、零第三方 Modbus 驱动**；
- **`go/ast` 静态全量扫描（`TestZeroOutboundDialingAndImportDAGAST`，位于 [`internal/modbusdecoy/modbus_test.go`](../internal/modbusdecoy/modbus_test.go)）**：
  - 与 `socksdecoy`、`mongodecoy`、`kafkadecoy`、`natsdecoy` 共同构成全仓 **5 路 AST 零出站拨号证明**；
  - 遍历 `internal/modbusdecoy` 全部非测试生产 `.go` 文件（`protocol.go`、`server.go`），使用 `go/parser` 与 `go/ast` 强制断言：
    1. 禁止导入 `net/http`、`regexp`、`os/exec`、`internal/engine` 及除 `internal/scene` 外的任何外部模块（并扫描全部注释杜绝禁词）；
    2. 禁止出现全部 10 类出站拨号与默认 HTTP 客户端选择器：`Dial`、`DialTimeout`、`DialTCP`、`DialUDP`、`DialIP`、`DialUnix`、`DialContext`、`Dialer`、`DefaultClient`、`DefaultTransport`。

### 2.2 精确导出符号、安全常量与 1:1 源码核对表

全部导出常量、哨兵错误、函数与结构字段数均 1:1 核验自 [`internal/modbusdecoy/protocol.go`](../internal/modbusdecoy/protocol.go)、[`internal/modbusdecoy/server.go`](../internal/modbusdecoy/server.go) 与 [`internal/engine/modbus.go`](../internal/engine/modbus.go)：

#### （1）协议常量、哨兵错误与编解码原语（`internal/modbusdecoy/protocol.go`）

| 类别 | 精确导出符号与值 | 安全与协议语义 |
| :--- | :--- | :--- |
| **监听与资源上界（8 项）** | `DefaultListenPort = 502`、`DefaultTokenChannel = uint8(42)`（`scene.ChannelModbus`）、`DefaultMaxConns = 64`、`MaxConnsUpperBound = 64`、`DefaultMaxCommands = 128`、`MaxCommandsUpperBound = 128`、`DefaultIdleTimeout = 15 * time.Second`、`DefaultConnMaxDuration = 60 * time.Second` | `New(cfg)` 将并发信号量归约至 `[1..64]`、单连接命令上限归约至 `[1..128]`、每帧空闲超时 `15s` 与连接硬寿命 `60s`；`Serve` 退出前通过 `wg.Wait()` 排空全部在途会话 |
| **MBAP / PDU 防 OOM 边界（5 项）** | `MBAPHeaderLen = 7`、`MinMBAPLength = 2`、`MaxPDULen = 253`、`MaxMBAPLength = 254`（`1B UnitID + 253B PDU`）、`MaxADULen = 260`（`6B + 254B`） | `ReadFrame` **严格先读 7B MBAP 头**，先验 `ProtocolID == 0` 且 `2 <= Length <= 254` 后才使用栈缓冲 `[MaxPDULen]byte`（`defer clear(pduStack[:])`）读取 PDU 并复制 `Length-2` 字节，彻底免疫恶意大 `Length`（如 `0xFFFF`）触发 OOM |
| **PLC 地址空间与令牌块（6 项）** | `MaxCoils = 256`（`0..255`）、`MaxDiscreteInputs = 256`（`0..255`）、`MaxInputRegisters = 256`（`0..255`）、`MaxHoldingRegisters = 512`（`0..511`）、`TokenRegisterBase = 400`、`TokenRegisterCount = 48`（`400..447`） | 48 个 16 位保持寄存器构成 **96B** 大端 ASCII 维护令牌块（`"MAINT:" + tok` + NUL 填充）；低区工程遥测寄存器确定性缩放至 `100..9999`（高字节恒 `<= 0x27 < 'A'`）确保绝不偶然拼出 OpSec 禁用词 |
| **9 项 Function Codes + MEI（10 项）** | `FCReadCoils = 0x01`、`FCReadDiscreteInputs = 0x02`、`FCReadHoldingRegisters = 0x03`、`FCReadInputRegisters = 0x04`、`FCWriteSingleCoil = 0x05`、`FCWriteSingleRegister = 0x06`、`FCWriteMultipleCoils = 0x0F`、`FCWriteMultipleRegisters = 0x10`、`FCReadDeviceID = 0x2B`、`MEITypeReadDeviceID = 0x0E` | 完整覆盖工业 SCADA/HMI 侦察、读值、写入与设备识别核心功能码；任何未支持 FC 一律返回异常 PDU `[fc\|0x80, ExIllegalFunction]` |
| **异常码与 Device ID 常量（8 项）** | `ExIllegalFunction = 0x01`、`ExIllegalDataAddress = 0x02`、`ExIllegalDataValue = 0x03`；`DevIDCodeBasic = 0x01`、`DevIDCodeRegular = 0x02`、`DevIDCodeExtended = 0x03`、`DevIDCodeIndividual = 0x04`、`ConformityLevelRegular = 0x82` | 严格遵循 Modbus Messaging on TCP/IP Implementation Guide v1.0b 与 MEI `0x0E` 规范 |
| **哨兵错误（4 项）** | `ErrFrameTooLarge`、`ErrInvalidProtocolID`、`ErrInvalidFrame`、`ErrTruncatedFrame` | 精确区分超 `MaxMBAPLength`/`MaxPDULen`、`ProtocolID != 0`、`Length < 2` 或 nil Reader 及半包截断 |
| **导出结构体与编解码函数（8 项）** | `MBAPHeader`（**4 字段**：`TransactionID, ProtocolID, Length uint16; UnitID uint8`）、`Frame`（**3 字段**：`Header, FunctionCode, Data`）、`ReadFrame`、`EncodeFrame`、`EncodeException`、`FunctionName`、`PackTokenRegisters`、`UnpackASCIIFromRegisters` | `FunctionName` 返回 `"READ_COILS"` 等 9 项规范大写名（未知返回 `"FC_0xXX"`）；`PackTokenRegisters` 将 `"MAINT:" + token` 打包入 `[48]uint16` 并在返回前 `defer clear(raw[:])` |

#### （2）服务端与脱敏遥测契约（`internal/modbusdecoy/server.go` & `internal/engine/modbus.go`）

| 导出类型 / 函数 | 字段数 / 签名 | 安全与工程说明 |
| :--- | :---: | :--- |
| `modbusdecoy.MintRequest` | **5 字段** | `IP`、`CampaignID`、`Slot`、`Depth`、`Channel`：请求会话级幂等 Ch42 HoneyToken |
| `modbusdecoy.IssuedToken` | **4 字段** | `TokenID`、`Slot`、`Channel`、`Depth`：记录单次会话签发令牌元数据（不含原始令牌明文） |
| `modbusdecoy.Config` | **12 字段** | `World`、`MaxConns`、`MaxCommands`、`IdleTimeout`、`ConnMaxDuration`、`DelayMin`、`DelayMax`、`TokenChannel`、`SigningKey`、`VerifyToken`、`MintToken`、`OnProbe` |
| `modbusdecoy.Probe` | **22 字段** | `RemoteAddr`、`IP`、`UnitIDs`（cap 16）、`FunctionCodes`（cap 32, 每项 `<= 32B`）、`CommandCount`、`ReadTargets`（cap 32, 每项 `<= 64B` 如 `"hr:400+48"`）、`WriteTargets`（cap 16, 每项 `<= 64B` 如 `"wreg:10=4660"` / `"wregs:400+24"`）、`DeviceIDProbed`、`WriteAttempted`、`ExceptionCount`、`TokenIssued`、`IssuedTokens`（cap 16）、`TokenRedeemed`、`TokenFormat`、`TokenEpochLag`、`RedeemedClaims`、`RedeemedChannel`、`RedeemedWorker`、`ForgedToken`、`BytesRead`、`BytesWritten`、`StallMS`——**严格零原始写入字节与凭据明文** |
| `modbusdecoy.Server` 方法 | `DefaultConfig` / `New` / `Serve` / `DeviceProfile` | `DeviceProfile() [7]string` 返回 7 项世界品牌化 Device ID 模板；`Serve(ctx, ln)` 信号量限流并在取消时优雅排空 |
| `engine.ModbusIssuedToken` | `= DataDecoyIssuedToken` | 类型别名，与其余 14 路数据/消息诱饵无缝复用于 `recordDataDecoyProbe` |
| `engine.ModbusProbe` | **21 字段** | 对应 `modbusdecoy.Probe` 去掉 `RemoteAddr` 并以 `RemoteIP` 统一入口（同样严格零原始写入字节与凭据明文） |
| `(*engine.Store).RecordModbusProbe` | `(ModbusProbe) (Outcome, error)` | `Method="MODBUS"`、`RouteKind="modbus_decoy"`、`ProbeCategory="modbus_probe"`、`ProtoLabel="Modbus-TCP"`、`OwnChannel=scene.ChannelModbus`、`protoKind=protoModbus`、`UserAgent="modbus-client/unit-{firstUnitID}"`（无 UnitID 回退 `"modbus-client/unknown"`）；4 级路径优先级 `/modbus/write` > `/modbus/device-id` > `/modbus/read` > `/modbus`；5 类 `ExtraAction`：`modbus_write_attempt` / `modbus_device_id` / `modbus_register_read` / `modbus_token_forged` / `modbus_probe` |

### 2.3 9 项 Function Codes 与异常 PDU 精确状态机

`Server.processFrame` 在入口即注册 `defer clear(frame.Data)`，确保每帧请求载荷在处理结束即刻物理清零；连接级 `handleConn` 严格遵循 **4 层 LIFO `defer` 顺序**：

1. **最先声明（最后执行）**：`defer func() { _ = conn.Close() }()` —— 保证对端仅在 `OnProbe` 同步落盘完成后才观察到 TCP EOF；
2. **第二声明（第三执行）**：`defer OnProbe(probe)` —— 仅在全部写/扫描缓冲零化后上报脱敏遥测；
3. **第三声明（第二执行）**：`defer stopCancel()` —— 解绑 `context.AfterFunc` 取消钩子；
4. **最后声明（最先执行）**：`defer clear(sess.tempCoils[:], sess.tempRegs[:], sess.scanScratch)` —— 彻底抹除单连接临时写入状态与扫描缓冲。

| Function Code | 边界校验与异常 PDU（`FC\|0x80 + ex`） | 正常响应 PDU、令牌签发与安全隔离行为 |
| :--- | :--- | :--- |
| **`0x01` Read Coils** | `len!=4`→`0x03`; `qty<1\|\|qty>2000`→`0x03`; `start+qty>256`→`0x02` | `[0x01, byteCount, syntheticCoils...]`；按 `brand.seed` 与 `domain` 派生并经 `bitBankOpSecClean` 8 偏移全检零禁词；记录 `coil:{start}+{qty}` |
| **`0x02` Read Discrete Inputs** | `len!=4`→`0x03`; `qty<1\|\|qty>2000`→`0x03`; `start+qty>256`→`0x02` | `[0x02, byteCount, syntheticInputs...]`；同样经 8 偏移 OpSec 洁净校验；记录 `di:{start}+{qty}` |
| **`0x03` Read Holding Registers** | `len!=4`→`0x03`; `qty<1\|\|qty>125`→`0x03`; `start+qty>512`→`0x02` | `[0x03, qty*2, regs...]`；当 `[start, start+qty)` 与高区 **`[400..447]`** 重叠时，会话幂等签发 Ch42 令牌（槽位 `"modbus:maint_token"`）并以 `PackTokenRegisters` 大端 ASCII 打包 `"MAINT:" + tok` 填入对应寄存器；**绝不读取 `sess.tempRegs`**，杜绝攻击者经 `0x06`/`0x10` 写入后由 `0x03` 反射任意字节；记录 `hr:{start}+{qty}` |
| **`0x04` Read Input Registers** | `len!=4`→`0x03`; `qty<1\|\|qty>125`→`0x03`; `start+qty>256`→`0x02` | `[0x04, qty*2, syntheticTelemetryRegs...]`；工程量范围 `100..9999`；记录 `ir:{start}+{qty}` |
| **`0x05` Write Single Coil** | `len!=4`→`0x03`; `val!=0x0000 && val!=0xFF00`→`0x03`; `addr>=256`→`0x02` | 标准确认回显 `[0x05, addrHi, addrLo, valHi, valLo]`；仅记录单连接 `sess.tempCoils`（退出清零），设 `WriteAttempted=true`，记录 `wcoil:{addr}={val}` |
| **`0x06` Write Single Register** | `len!=4`→`0x03`; `addr>=512`→`0x02` | 标准确认回显 `[0x06, addrHi, addrLo, valHi, valLo]`；仅记录单连接 `sess.tempRegs`（退出清零且 `0x03` 永不回显），设 `WriteAttempted=true`，记录 `wreg:{addr}={val}` |
| **`0x0F` Write Multiple Coils** | `len<5`→`0x03`; `qty<1\|\|qty>1968`→`0x03`; `bc!=(qty+7)/8 \|\| len-5!=bc`→`0x03`; `start+qty>256`→`0x02` | 返回 `[0x0F, startHi, startLo, qtyHi, qtyLo]`；设 `WriteAttempted=true`，记录 `wcoils:{start}+{qty}`；**`defer clear(payload)`**，零载荷留存/回显 |
| **`0x10` Write Multiple Registers** | `len<5`→`0x03`; `qty<1\|\|qty>123`→`0x03`; `bc!=qty*2 \|\| len-5!=bc`→`0x03`; `start+qty>512`→`0x02` | 返回 `[0x10, startHi, startLo, qtyHi, qtyLo]`；设 `WriteAttempted=true`，记录 `wregs:{start}+{qty}`；将 `payload` 复制至受限 `sess.scanScratch`（`<= 4096B`）扫描 ASCII 凭据候选（最多 16 个）调用 `cfg.VerifyToken` / `scene.VerifyAnyToken` 触发**跨通道反向兑现**（或 `ForgedToken=true`）并绑定 `sess.campaignID`/`sess.depth`；扫描完毕立即 `clear(sess.scanScratch)` 与 `defer clear(payload)`，**严禁在 `Probe` 中保存原始写字节** |
| **`0x2B` (MEI `0x0E`) Read Device ID** | `len!=3`→`0x03`; `mei!=0x0E`→`0x01`; `code<1\|\|code>4`→`0x03`; `code==1 && obj>2`→`0x02`; `obj>6`→`0x02` | `[0x2B, 0x0E, code, 0x82, 0x00, 0x00, n, (id,len,val)...]`；设 `DeviceIDProbed=true`；按 `code` 返回 `0x00..0x02`（Basic）、`0x00..0x06`（Regular/Extended）或单项（Individual）；含 `0x06` 时实时注入幂等 Ch42 `"maint_tok=" + ch42Tok`，总 PDU 恒 **`<= 249B <= 253B`** |
| **其它任意 FC** | 全部返回异常 PDU `[fc\|0x80, 0x01]` | `ExceptionCount++`，连接不断开以支持工具继续枚举 |

#### `0x2B/0x0E` 7 项世界品牌化 Device Identification 对象表

| Object ID | 标准名称 | 长度上限 | 品牌化合成规则与默认/示例值 | OpSec 约束 |
| :---: | :--- | :---: | :--- | :--- |
| `0x00` | `VendorName` | `<= 32B` | `sanitizeASCII(world.Org(), 32)`（缺省 `"Industrial Automation Corp"`） | 零 5 禁用词 |
| `0x01` | `ProductCode` | `<= 24B` | `sanitizeSlug(world.BrandSlug(), 17) + "-plc-s7"` | 随自定义场景动态派生 |
| `0x02` | `MajorMinorRevision` | 固定 6B | `"V4.2.1"` | 稳定工业固件版本 |
| `0x03` | `VendorUrl` | `<= 40B` | `"https://ot." + sanitizeDomain(world.Domain(), 29)` | 严禁泄露框架域名 |
| `0x04` | `ProductName` | `<= 32B` | `sanitizeASCII(world.Product(), 32)`（缺省 `"Industrial PLC Controller"`） | 零 5 禁用词 |
| `0x05` | `ModelName` | 固定 11B | `"PLC-RTU-502"` | 标准 RTU/PLC 型号 |
| `0x06` | `UserApplicationName` | `<= 64B` | 会话内实时注入 `"maint_tok=" + ch42Tok`（模板为 `"maint_tok={slug}-rtu"`） | 与 `0x03 [400..447]` 共享同会话幂等 Ch42 令牌 |

### 2.4 `/.env` 与 K8s Secret 零轮转预算增量暴露与非 root `-modbus-listen` 部署

- **严格零日志轮转预算增量（`internal/site/lures.go` & `internal/site/cloud.go`）**：
  - `GET /.env` 已固定执行 **16 次** `tx.MintLureToken(...)`（对应 18 条 OCSF 记录），全仓测试 `TestServeTLSJA4WebSocketAndLogRotationEndToEnd` 严格冻结 `-log-max-bytes=3072 -log-max-backups=16`。因 Modbus-TCP 线缆协议本身无连接级登录口令，v8.1.0 采用零新增令牌签发方案（类比 `MEMCACHED_ADDR`）：
    - `internal/site/lures.go`（`handleDotEnv`）严格保持 **16 枚** `MintLureToken`（增加 **0 字节** OCSF 日志开销），末尾追加 2 行世界品牌化端点：`MODBUS_PLC_ENDPOINT=plc.{domain}:502` 与 `MODBUS_UNIT_ID=1`；
    - `internal/site/cloud.go`（`handleK8sSecrets`）在 Opaque Secret `items[1].data` 新增 2 项 base64 字段（零新增签发）：`"modbus_plc_endpoint"`（`plc.{domain}:502`）与 `"modbus_unit_id"`（`"1"`）。
- **CLI 与非 root 特权端口映射提示**：
  - `ouroboros serve` 与 `ouroboros check` 同步新增 `-modbus-listen`（默认空=禁用，启动横幅输出 `Modbus-TCP Decoy: modbus://{addr}`，并在 `check`/`serve` 阶段经 `validateListenAddr` 校验合法数字地址）；
  - 标准 Modbus-TCP 端口为特权端口 `:502`。在容器（`65532:65532` + `cap_drop: ALL`）与 hardened systemd（`CapabilityBoundingSet=`）非 root 生产部署中，全部 `deploy/` 清单（`docker-compose.yml`、`k8s/deployment-ouroboros.yaml`、`systemd/ouroboros.service`）均采用非特权端口 **`-modbus-listen 0.0.0.0:1502`**，并提示经 Docker 端口映射（`"502:1502"`）、K8s Service `port: 502 -> targetPort: 1502` 或宿主机 DNAT 转发标准 `:502`。

### 2.5 精准 MITRE ATT&CK 映射、STIX/Sigma/Timeline、OpenMetrics 与告警

- **31 规范协议 #31**：`internal/forensics/forensics.go`、`internal/console/graph.go` 与 `internal/console/app.js` 三端对齐规范 ID **`"modbus"`**，显示标签 **`"Modbus-TCP ICS/OT"`**；`internal/engine/profile.go` 与 `internal/forensics/sarif.go` 将 `"modbus"` 纳入 `hasWireSurface`；
- **精准 MITRE ATT&CK 映射（严守 14 项冻结技术，零新增第 15 项）**：
  - **`T1213`**（Collection — Data from Information Repositories）：所有 `modbus_decoy` / `method=="MODBUS"` / `/modbus` / `/modbus/*` / `(proto=="modbus" && ua=="modbus-client/*")`；`channelToGraphMITRE("modbus") = "T1213"`；
  - **`T1592`**（Reconnaissance — Gather Victim Host Information）：额外匹配 `/modbus/device-id`（`0x2B/0x0E` PLC 设备指纹侦察）；
  - **`T1190`**（Initial Access — Exploit Public-Facing Application）：额外匹配 `/modbus/write`（`0x05`/`0x06`/`0x0F`/`0x10` PLC 写入篡改）及 `rule:exploit_probe_captured`；
  - **`T1078`**（Initial Access — Valid Accounts）：`0x10` 写入回兑或 Ch42 令牌跨协议 HTTP 回兑自动触发 `matchT1078`；
  - **负向零误触约束**：`modbus` 绝不误触 `T1530`、`T1610`、`T1021.004`、`T1048.003`、`T1071.003`、`T1087.002`、`T1555.006`；
- **全链路遥测与告警**：
  - **STIX 2.1（`internal/engine/stix.go`）**：命中 Modbus 会话或 `modbus` 通道的战役 Indicator 携带标签 **`"modbus-decoy"`**；
  - **Sigma（`internal/engine/soc_export.go` + `internal/forensics/render.go`）**：`selection_wire_decoy` 纳入 `"modbus_decoy"`；
  - **Timeline（`internal/forensics/timeline.go` + `internal/console/timeline.go`）**：兜底归类 `"modbus"` / `"modbus_decoy"` 至 **`collection`** 阶段；
  - **Core OpenMetrics `#77`（`internal/console/metrics.go`）**：`ouroboros_modbus_probes_total`（`counter`，由 `Store.totalModbusProbes` 驱动，零标签防高基数）；同步刷新 `#3 ouroboros_requests_total` 与 `#20 ouroboros_probes_total` HELP 注释；
  - **Prometheus 告警 `#48`（`deploy/prometheus/alerts.yml`）**：`OuroborosModbusDecoyProbed`（`ouroboros_active_defense` 组第 29 条，`severity: warning`，`expr: increase(ouroboros_modbus_probes_total[5m]) > 0`，`for: 0m`）。

---

## 3. 支柱二（Pillar B）：MITRE ATT&CK Navigator Layer Format v4.5 双端互操作导出

Ouroboros v8.1.0 提供与官方 [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)（v4.5）完全兼容的**离线 + 在线 100% 同构**攻击覆盖层导出，严守 `internal/forensics`（Layer-0 零内部依赖）与 `internal/console`（仅依赖 `engine`/`replay`，AST 单测 `TestConsoleImportDAGAndZeroForbiddenImportsAST` 已将 `"modbusdecoy"` 追加进 `forbiddenImports`）的无环 Import DAG 边界。

### 3.1 官方 Layer v4.5 同构 Schema 与确定性计分契约

离线 [`internal/forensics/navigator.go`](../internal/forensics/navigator.go) 与在线 [`internal/console/navigator.go`](../internal/console/navigator.go) 共享完全一致的 7 项协议常量与 9 个 JSON 结构体（`AttackNavigatorLayer`、`AttackNavigatorVersions`、`AttackNavigatorFilters`、`AttackNavigatorLayout`、`AttackNavigatorTechnique`、`AttackNavigatorGradient`、`AttackNavigatorLegend`、`AttackNavigatorMetadata`、`AttackNavigatorLink`）：

| 顶层字段 | 精确输出值与不变量 |
| :--- | :--- |
| `name` | `"Ouroboros Active-Defense ATT&CK Coverage"`（指定过滤战役时追加 `" (" + filter + ")"`） |
| `versions` | `{"attack": "15", "navigator": "4.5", "layer": "4.5"}`（对应 MITRE ATT&CK Enterprise v15.1 与 Navigator Layer v4.5） |
| `domain` | `"enterprise-attack"` |
| `description` | 脱敏确定性摘要（`<= 512B`，含命中技术 `k/14`、总命中数、战役数、`source`、`generated_at`，零原始口令/令牌） |
| `filters.platforms` | 8 平台固定顺序：`["Linux", "Windows", "macOS", "Containers", "IaaS", "SaaS", "Network", "PRE"]` |
| `sorting` | `3`（按 `score` 降序展示） |
| `layout` | `{"layout":"side", "aggregateFunction":"max", "showID":true, "showName":true, "showAggregateScores":false, "countUnscored":false, "expandedSubtechniques":"none"}` |
| `hideDisabled` | `false` |
| `techniques` | 非 nil 数组（空时为 `[]`），**严格按 `techniqueID` ASCII 升序确定性排序**，最多 14 条且全部属于 14 项冻结技术、零重复；每项固定 `enabled: true`、`showSubtechniques: false`、`comment <= 512B`（含命中数、战役数及前 5 条脱敏 indicator）、`metadata` 固定键序 `hits`、`campaigns`、`severity_band`（可选 `first_seen`、`last_seen` RFC 3339 UTC） |
| `gradient` | `{"colors": ["#91cf60", "#fee08b", "#fc8d59", "#d73027"], "minValue": 0, "maxValue": 100}` |
| `legendItems` | 4 档图例：`Low (1-34)` `#91cf60`、`Medium (35-59)` `#fee08b`、`High (60-79)` `#fc8d59`、`Critical (80-100)` `#d73027` |
| `metadata` | 顶层固定 7 键序：`schema_version` (`"ouroboros-attack-navigator-v1"`)、`ouroboros_version` (`"v8.1.0"`)、`source` (`"forensics_offline"` \| `"console_live"`)、`generated_at`、`campaign_filter`、`campaigns_total`、`techniques_covered` (`"{k}/14"`) |
| `links` & 显示开关 | `links: []`（非 nil）、`showTacticRowBackground: true`、`tacticRowBackground: "#dddddd"`、`selectTechniquesAcrossTactics: true`、`selectSubtechniquesWithParent: false`、`selectVisibleTechniques: false` |

#### 确定性 `score (1..100)` 计分公式与 4 档色阶

每项命中的 ATT&CK 技术按以下纯确定性整数公式计算分数（双端 `computeAttackNavigatorScore` 逐行一致）：

```text
score = clamp(tacticBase + min(15, max(0, hits - 1) * 3) + min(10, max(0, campaigns - 1) * 5), 1, 100)
```

| 战术（Official kebab-case） | `tacticBase` | 命中次数加成（上限 +15） | 跨战役加成（上限 +10） | 色阶分档（`attackNavigatorScoreBand`） |
| :--- | :---: | :---: | :---: | :--- |
| `reconnaissance` | `20` | `hits >= 6` 满额 `+15` | `campaigns >= 3` 满额 `+10` | **`80..100` (`critical`)**：`#d73027` |
| `discovery` | `30` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | **`60..79` (`high`)**：`#fc8d59` |
| `credential-access` | `45` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | **`35..59` (`medium`)**：`#fee08b` |
| `collection` | `50` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | **`1..34` (`low`)**：`#91cf60` |
| `initial-access` | `60` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | — |
| `execution` | `65` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | — |
| `command-and-control` | `70` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | — |
| `lateral-movement` | `75` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | — |
| `exfiltration` | `80` | `(hits - 1) * 3` | `(campaigns - 1) * 5` | — |

#### 14 项冻结 MITRE ATT&CK v15.1 技术目录（零新增第 15 项）

| # | Technique ID | 官方战术（Navigator kebab-case） | 主要覆盖诱饵面与 v8.1.0 联动说明 |
| :---: | :--- | :--- | :--- |
| 1 | `T1595` | `reconnaissance` | 侦察诱饵路由与目录/端点扫描 |
| 2 | `T1592` | `reconnaissance` | 主机/API/模型指纹收集（v8.1.0 新增 `/modbus/device-id` `0x2B/0x0E`） |
| 3 | `T1552.001` | `credential-access` | `/.env`、配置文件、Git/S3 静态凭据泄露 |
| 4 | `T1552.005` | `credential-access` | 多云 IMDS、K8s API/Secret、SOCKS5 IMDS 穿透 |
| 5 | `T1555.006` | `credential-access` | C6 云密钥控制面（Vault / Consul / etcd v3） |
| 6 | `T1078` | `initial-access` | 全 42 通道 HoneyToken 跨协议回兑（含 Ch42 `modbus` 与 `0x10` 反向回兑） |
| 7 | `T1190` | `initial-access` | 漏洞/执行器探测与伪造凭据（v8.1.0 新增 `/modbus/write` PLC 写篡改） |
| 8 | `T1610` | `execution` | C5 纯 Docker Engine 容器逃逸（严格不与 `modbus`/`registry` 混淆） |
| 9 | `T1087.002` | `discovery` | LDAPv3 域目录枚举 |
| 10 | `T1021.004` | `lateral-movement` | SSH / HASSH 远程服务与 SOCKS5 横向移动 |
| 11 | `T1213` | `collection` | 数据面、消息队列、镜像仓库与 v8.1.0 Modbus-TCP ICS/OT 寄存器/线圈采集 |
| 12 | `T1530` | `collection` | 对象存储、C7 Search 集群与 C9 OCI Registry v2（严格不被 `modbus` 误触） |
| 13 | `T1071.003` | `command-and-control` | ESMTP/SMTP 邮件中继信道 |
| 14 | `T1048.003` | `exfiltration` | RFC 1035 UDP DNS 外带金丝雀 |

### 3.2 离线第 13 取证格式（`internal/forensics/navigator.go`）与强校验器

- **CLI 入口**：`ouroboros forensics -in {jsonl|-} -format attack-navigator [-campaign {id}] [-out {file|-}]`（第 **13** 种离线输出格式，与 `-siem-index` / `-evidence-key-file` 互斥门禁）；
- **核心导出函数与哨兵错误**：
  - `BuildAttackNavigatorLayer(rep *Report, campaignFilter string) AttackNavigatorLayer`：无副作用构建，不修改输入 `rep`；当 `-campaign` 过滤单场战役时，精确保持与未过滤单战役视图 100% 一致；
  - `RenderAttackNavigator(rep *Report, campaignFilter string) ([]byte, error)`：确定性 2 空格缩进、`SetEscapeHTML(false)`、尾随 `\n`；
  - `ValidateAttackNavigator(raw []byte) error`（失败包裹 `ErrAttackNavigatorInvalid`）：强制 `<= 16 MiB`、零 NUL 与 ASCII 控制字符、严格单对象无尾随 JSON、非 null 数组（`techniques`/`legendItems`/`metadata`/`links`/`filters.platforms`/`gradient.colors`）、精确 `4.5`/`15`/`enterprise-attack`/`sorting=3`、仅限 14 项冻结技术且严格 ASCII 升序零重复、合法 kebab-case 战术、`score ∈ [1,100]`、`#rrggbb` 合法十六进制色值、`enabled=true`、`showSubtechniques=false`、`comment <= 512B` 及顶层必填元数据（含 `techniques_covered == "{len}/14"`）。
- **脱敏硬约束**：`sanitizeNavigatorIndicator` 串联 `redactNavigatorQuerySecrets`（21 个敏感查询参数键，含 `maint_tok`、`hl_sid`、`session_secret`、`api_key`、`token` 等）与 `redactNavigatorText`（12 项离线 / 14 项在线扩展敏感前缀标记，如 `maint_tok=`、`session_secret=`、`jwt:` 等），确保任何导出的 `description` 与 `comment` 均**零明文口令、零原始密钥/令牌**。

### 3.3 在线 Console 端点 #23（`internal/console/navigator.go`）与 6 阶安全管线

`GET|HEAD /control/export/attack-navigator.json` 是观测台第 **23** 号控制面端点，严格实施 **6 阶安全管线**且在 `Store` 锁外执行全部渲染（环回卷时通过 `CampaignSummary.Tokens` 兜底保留通道级 ATT&CK 归因）：

| 阶段 | 安全门控逻辑（`handleAttackNavigatorExport`） | 失败响应与安全不变量 |
| :---: | :--- | :--- |
| **1** | **方法门控**：仅放行 `GET` 与 `HEAD` | `405 Method Not Allowed` + `Allow: GET, HEAD`（零 Navigator 响应头泄露） |
| **2** | **请求卫生检查**：拒 `ForceQuery`（尾随 `?`）、`IsAbs`、`RawPath`、非零 `ContentLength`、任意 `TransferEncoding` | `400 Bad Request` |
| **3** | **Pre-Auth 鉴权**：`c.authorize(w, r)` 严格先于限流器、查询解析与 ETag 计算 | `401 Unauthorized` / `403 Forbidden`（防未认证耗尽限流配额或探测查询格式） |
| **4** | **独立零 goroutine 固定窗口限流器**：`c.navigatorLimiter.allow(time.Now())`（默认 **60 req / 10s**，可经 `SetAttackNavigatorRateLimit` 调整） | `429 Too Many Requests` + `Retry-After: 1`（`HEAD` 无正文，`GET` 返回 `{"error":"rate_limit_exceeded"}`） |
| **5** | **零正则字节级查询校验**：`parseAttackNavigatorQuery` 仅接受空查询或单参数 `?campaign={id}`（总长 `<= 160B`，拒 `?` `;` `%` `+` `&` 与非可打印 ASCII，且通过 `isValidCampaignFilter`） | `400 Bad Request` |
| **6** | **单次快照 + 查询作用域弱 ETag + 无锁计数**：调用 `c.store.SnapshotSince(priorSnap)` 构造 `ETag: W/"attack-nav-v1-{qhash8}-{snapStamp}"`（命中即返回 `304 Not Modified`）；200 响应设置 `Content-Type: application/json; charset=utf-8`、`Content-Disposition: attachment; filename="ouroboros-attack-navigator.json"`、`Cache-Control: no-store`、`Content-Length`、`X-Ouroboros-Navigator-Techniques: {n}`；**仅 `GET 200`** 写正文并调用无锁 `c.store.RecordNavigatorExport()` | `HEAD` / `304` / `4xx` 绝对不递增 `ouroboros_navigator_exports_total`；`navigatorExports` 采用 `atomic.Uint64`，与三级锁序完全零冲突 |

### 3.4 Console UI `OUROBOROS v8.1`、OpenMetrics `#78` 与告警 `#49`

- **Console UI（`internal/console/page.html` & `internal/console/app.js`）**：
  - 页面标题与页脚统一升级至 **`OUROBOROS v8.1`**；
  - `page.html` 在 `#exportSARIF` 按钮旁新增 `#exportNavigator`（`导出 ATT&CK Navigator`），`app.js` 模块 5（`EVIDENCE & SIEM MODULE`）新增 `navigatorExportBusy` 与 `exportAttackNavigator()`，携带 Bearer 令牌拉取 `/control/export/attack-navigator.json`、读取 `X-Ouroboros-Navigator-Techniques` 并经 `Blob` + `URL.createObjectURL` 本地触发下载 `ouroboros-attack-navigator.json`；
  - 概览 `protoCards` 扩充至 **27 张**（新增第 23 张 `"Modbus-TCP 工控诱饵"`，同步自 `httpProbes` 扣除 `modbusProbes`），继续保持全部 **7 大 CSP 审计模块**零 `innerHTML` / 零 `.style.` / 零 `.on*=` / 零 `<foreignObject>` / 零外链；
- **Core OpenMetrics `#78`（`internal/console/metrics.go`）**：`ouroboros_navigator_exports_total`（`counter`，由 `Store.navigatorExports.Load()` 驱动，写入 `MetricsSnapshot.TotalNavigatorExports` 与 `Counters.NavigatorExports`）；`doctor.DefaultExpectedMetricFamilies` 同步升级至 **`78`**；
- **Prometheus 告警 `#49`（`deploy/prometheus/alerts.yml`）**：`OuroborosNavigatorExported`（`ouroboros_telemetry_health` 组第 10 条，`severity: info`，`expr: increase(ouroboros_navigator_exports_total[5m]) > 0`，`for: 0m`）。

---

## 4. CLI 实战演练与端到端验证命令

```bash
# 1. 启动启用 Modbus-TCP 工控线缆诱饵 (-modbus-listen) 的 Ouroboros v8.1.0
#    说明：非 root 容器/systemd 环境请绑定非特权端口 0.0.0.0:1502 并通过端口映射或 DNAT 转发标准 :502
./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -modbus-listen 127.0.0.1:1502 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -log ./ouroboros-events.jsonl

# 2. 在线拉取第 23 号端点 MITRE ATT&CK Navigator Layer v4.5（含响应头与弱 ETag）
curl -fsS -D - \
  -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/attack-navigator.json" \
  -o /tmp/ouroboros-attack-navigator.json

# 按单场战役过滤导出并检查 X-Ouroboros-Navigator-Techniques 与 4 档色阶
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/export/attack-navigator.json?campaign={campaign_id}" | jq '{versions, domain, metadata, techniques}'

# 3. 离线第 13 取证格式导出（与在线输出 100% 同构，可直接导入官方 ATT&CK Navigator v4.5 Web UI）
./ouroboros forensics -in ./ouroboros-events.jsonl -format attack-navigator -out ./attack-navigator-offline.json
./ouroboros forensics -in ./ouroboros-events.jsonl -format attack-navigator -campaign {campaign_id}

# 4. 核验 Doctor v8.1.0（期望 78 族 Core OpenMetrics）与 #77 / #78 指标
./ouroboros doctor -scenario config/presets/k8s-platform-ops.json \
  -key-file ./console.key -live-console http://127.0.0.1:8081 -json
curl -fsS -H "Authorization: Bearer $(cat ./console.key)" http://127.0.0.1:8081/control/metrics \
  | grep -E '^ouroboros_(modbus_probes|navigator_exports)_total '

# 5. 运行 ouroboros-sim v8.1.0 全开 35 项专项快测 (-modbus/-navigator) 与 -gauntlet 15/15 演练场
go run ./cmd/ouroboros-sim -json
go run ./cmd/ouroboros-sim -gauntlet -json
```

---

## 5. v8.1.0 真机验证、Fuzz 与性能基准实测汇总

全部实测数据采集自无并发干扰的当前宿主机（`go1.24.3 linux/amd64`、`Linux 6.18.65 x86_64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **Bench #80 (`modbusdecoy`)** | `BenchmarkModbusWireSession-4` (`-benchtime=100ms`) | `1,593` 迭代、**`67,922 ns/op` (`67.92 µs/op`)**、`14,945 B/op`、`184 allocs/op`（经 `net.Pipe` 完整执行 `0x2B/0x0E` Device ID → `0x03 [400..447]` 幂等签发 Ch42 → `0x01` Coils → `0x04` Input Regs → `0x06` Write Single Reg → `0x10` Write Multiple Regs 反向回兑跨通道令牌并 `clear()` 清零，单核超 **14,722 次/秒**完整工控会话） |
| **Bench #81 (`forensics`)** | `BenchmarkForensicsRenderAttackNavigator-4` (`-benchtime=100ms`) | `1,504` 迭代、**`72,155 ns/op` (`72.16 µs/op`)**、**`87.94 MB/s`**、`50,708 B/op`、`242 allocs/op`（对 16 场跨协议战役 `Report` 渲染完整官方 ATT&CK Navigator Layer v4.5 JSON 且 100% 通过 `ValidateAttackNavigator`） |
| **Doctor 78 族自检** | `BenchmarkDoctorRun-4` (`-benchtime=100ms`) | `63` 迭代、**`1,837,287 ns/op` (`1.84 ms/op`)**、`437,688 B/op`、`3,079 allocs/op`（默认全部 7 项检查，含 `live_console_probe` 核验 **78 族** Core OpenMetrics） |
| **Fuzz #49 (`modbusdecoy`)** | `FuzzModbusWireAndMBAP` (`internal/modbusdecoy/fuzz_test.go`) | 覆盖 `PackTokenRegisters`/`UnpackASCIIFromRegisters`、`ReadFrame` 防 OOM（如 `0xFFFF` 超长帧、非零 `ProtocolID`、截断帧）与全 9 FC 无套接字 `handleConn` 状态机：强断言全部 `Probe` 上限、响应 `PDU <= 253B`（`0x2B/0x0E <= 249B`）、零 OpSec 5 禁用词泄露与零 panic |
| **Fuzz #50 (`forensics`)** | `FuzzForensicsAttackNavigatorRenderAndValidate` (`internal/forensics/fuzz_test.go`) | 覆盖 `ValidateAttackNavigator` 任意不可信输入零 panic 与 `Analyze -> RenderAttackNavigator -> ValidateAttackNavigator` 往返确定性、尾随 `\n`、零 NUL、14 冻结技术不变量与凭据脱敏红线 |
| **`ouroboros-sim` 35 专项** | `ouroboros-sim -json`（默认 16×3 全开 35/35） | **`PASS`**、`1,664` 请求 `0` 失败、`0` `429`/`421`、**`352.35 ms`**（**`4,722.61 req/s`**）、P50 **`412 µs`**、活跃堆 **`19.51 MiB`**（`20,455,680 B`）、**`modbus_checks_passed=16/16`**（全 9 FC + Ch42 回兑 + `0x10` 反向回兑 + 非法 FC 异常 + `#77` 核验）、**`navigator_checks_passed=16/16`**（6 阶管线 + `ValidateAttackNavigator` 交叉验真 + 弱 ETag 304 + `?campaign` + `#78` 精确递增）、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=34,865,292`、**`avg_est_adcr=4,581.67×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 15 路解耦有线 + SSH 16） | **`PASS` Grade `A+`**、**`110.35 ms`**、`version=v8.1.0`、`attack_recall=1.0000 (4/4)`、`benign_fpr=0.0000 (0/14)`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (15/15)`**（`data_exfil` 15/15 含第 15 路 Modbus-TCP 双向实测与 16 通道）、`mttd=1.18 ms`、`mttc=10.07 ms`、`avg_est_adcr=1,825.87×`、`est_attacker_tokens_burned=491,835`、离线取证 **`359`** 条记录 `0` 错误、**`13` 项 ATT&CK / `33` 实兑通道**（新增 `"modbus"`） |

---

## 6. 相关文档

- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项专项快测**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（+ SSH 共 16 路，33 实兑通道，Grade `A+`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包与新增包 #40 `internal/modbusdecoy`）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- **v8.0.0 纯 Go NATS/JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 包 #39, Channel 40）与 C9 OCI Container Registry v2 蜜罐面（Channel 41）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 线缆诱饵（`internal/kafkadecoy`, Channel 39）与 OASIS SARIF 2.1.0 离线/在线导出**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- Console UI **`OUROBOROS v8.1`**（**23 控制面端点 + `#exportNavigator` + 7 大严格 CSP 审计模块 + 27 协议卡 + 31 规范协议图谱**）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **14 项冻结 ATT&CK v15.1、31 规范协议与 13 种离线取证格式（含 `attack-navigator` 与 `sarif`）**详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 欺骗面全景、**42 通道 HoneyToken**、**C1..C9 HTTP 诱饵面**与 **15 路解耦非 HTTP 有线诱饵（+ SSH 共 16 路）**详见 [欺骗面与因果循环设计](deception-design.md) 与 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen` 与非 root `:1502` 映射配置）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、**5 路 AST 零出站拨号静态证明（含 `modbusdecoy`）**、Navigator 6 阶安全管线与脱敏约束及 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
