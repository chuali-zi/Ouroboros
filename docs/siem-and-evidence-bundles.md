# Ouroboros v7.0.0 实时多格式 SIEM/SOAR 导出器与密码学签名事件取证包手册

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Fail-Open 边缘代理](edge-proxy.md) · [Bridge 与 Sim 指南](bridge.md) · [离线场景编译器](forge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md)

本文档是 **Ouroboros v7.0.0** 重大里程碑版本两大企业级 SOC / Incident Response（IR）核心支柱的权威工程参考手册。文中全部导出类型、结构体字段、安全常量、4 种企业级 SIEM 线缆格式防注入转义规则、6 种传输协议与密钥卫生机制、确定性 `.tar.gz` 事件取证包（`ouroboros-evidence-v1`）12 字段 Manifest 与域分离 HMAC-SHA256 签名规范、`GET|HEAD /control/incident-bundle.tar.gz` 6 级安全流水线、独立防炸弹验证器、CLI 子命令与退出码、OpenMetrics 指标与 Prometheus 告警、Console UI `OUROBOROS v7.0` 契约以及真机实测基准均 1:1 核验自仓库 Go 1.22 纯标准库源码（全仓 **35/35 有测试覆盖 Go 包**、**7 个 Layer-0 纯 stdlib 叶包**、**5 枚零依赖 CLI (`v7.0.0`)**、**36 HoneyToken 通道**、**10 路解耦有线诱饵（+ SSH 共 11 路非 HTTP 有线诱饵）**、**C8 Agent Trap 7 路由**、**25 规范协议 / 21 协议卡 / 14 项 MITRE ATT&CK**、**68 Core (74 序列) + 20 Edge (20 序列) = 88 OpenMetrics 族 / 94 序列**、**39 条 Prometheus 告警**、**40 个原生 Go `func Fuzz*`（跨 25 包）**、**26 包 / 71 项微基准**、**25 项 `ouroboros-sim` 专项快测**，零第三方 `require`、零 CGO、零 `os/exec`）：

1. **支柱一（Pillar A）：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`，包 #35，Layer-0 纯 stdlib 叶包）**：零第三方库、零 `internal/*` 导入、零 `regexp`、零 `os/exec`，原生实现 **ArcSight CEF:0**（`EncodeCEF`）、**RFC 5424 Syslog**（`EncodeSyslog5424` + TCP/TLS RFC 6587 `FrameSyslogOctetCount`）、**Splunk HEC JSON**（`EncodeSplunkHEC`）与 **Elastic Common Schema (ECS) 8.11.0 NDJSON**（`EncodeElasticECS`）四种企业级线缆格式及全字段防注入转义；配套 Fail-Open 非阻塞有界队列 `Dispatcher`（默认 `1024`，自动 clamp `[16..16384]`）、**6 种传输协议**（`udp://`, `tcp://`, `tls://`, `http://`, `https://`, `file://`）、`LoadTokenFile`（`0600` + `Lstat` + `SameFile` + `[0x21..0x7e]` ASCII 校验 + `clear` 擦除）、`RedactTargetURL` 脱敏、LIFO `defer` 停机排空顺序、`engine.Options.OnEvent` 锁外深拷贝 + `recover()` 钩子与 `console.SetSIEMStatsProvider` 零 DAG 耦合接入；贯通 `ouroboros serve -siem-*`、`ouroboros forensics -format cef|syslog|splunk-hec|ecs`、Core `#66`/`#67`、Prometheus `#38 OuroborosSIEMEventsDropped`、`ouroboros-sim` #24 `-siem`、Fuzz #39 `FuzzSIEMFormatAndEscape` 与 Bench #70 `BenchmarkSIEMFormatAll4`（**`16.71 µs/op` / `214.12 MB/s`**）；
2. **支柱二（Pillar B）：纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1`）**：在 `internal/forensics/evidence.go`（离线打包 + 独立防炸弹验证器）与 `internal/console/evidence.go`（在线导出 + 6 级安全流水线）双端实现 100% 同构的确定性 `.tar.gz` 归档格式（Gzip/USTAR 零时间戳、ASCII 字典序、`console_live` 7 载荷 vs `forensics_offline` 6 载荷、3 个强制公共核心文件 `iocs.csv`/`sigma-rules.yml`/`timeline.json`、12 字段 `MANIFEST.json` + 内容寻址 `bundle_id`、`SIGNATURE.hmac` 5 行纯 LF 域分离 `"ouroboros-evidence-v1\n"` HMAC-SHA256 + `key_id`）；在线端点 `GET|HEAD /control/incident-bundle.tar.gz` 独立置于全局 GET 门禁前保护 `HEAD /control/cluster`、执行 Pre-Auth + `30 req/10s` 专属限流 + 零正则 `?campaign=` 校验 + 仅 GET 递增 `#68`；独立验证器 `forensics.VerifyEvidenceBundle` 强制 4 维反炸弹上限（32 MiB 压缩 / 64 文件 / 16 MiB 单文件 / 64 MiB 解压总流防 10 GiB 全零炸弹）、仅 `tar.TypeReg`、恒定时间验签与逐文件 SHA-256；贯通 `ouroboros serve -evidence-key-file`、`ouroboros forensics -format bundle`、全新独立子命令 `ouroboros verify-evidence`（退出码 `0`/`1`/`2`）、Console UI **`OUROBOROS v7.0`** 第 5 处严格 CSP 静态审计模块（一键取证包下载 + SIEM 实时状态面板）、Core `#68`、Prometheus `#39 OuroborosEvidenceBundleExported`、`ouroboros-sim` #25 `-evidence`、Fuzz #40 `FuzzEvidenceBundleVerify` 与 Bench #71 `BenchmarkEvidenceBundleExportAndVerify`（**`3.42 ms/op` / `3.66 MB/s`**）。

---

## 1. v7.0.0 两大支柱架构总览与端到端时序

前序版本（v6.0–v6.4）已构建覆盖 **36 通道 HoneyToken、10 路解耦有线诱饵（+ SSH 共 11 路）、C8 AI 认知陷阱、25 规范协议与 14 项 MITRE ATT&CK** 的诱捕与分析引擎。但在企业级 SOC 实战与应急响应（IR）归档移交环节，蓝队仍面临两项关键工程缺口：

- **SIEM/SOAR 实时接入缺口**：传统蜜罐依赖外部 Filebeat / Fluentd / Logstash 采集器轮询本地日志文件并做二次正则解析，引入延迟、外部组件攻击面与日志注入风险；同时多 SIEM 厂商（ArcSight/QRadar CEF、Syslog RFC 5424/6587、Splunk HEC、Elastic ECS 8.11.0）格式互不兼容，直接阻塞数据面或泄露 URL/Token 均不可接受；
- **事件取证交接链（Chain of Custody）缺口**：发生高危入侵战役时，应急响应人员需要一键打包全部关联图谱、时间线、IOC、Sigma 规则、STIX 2.1 与快照，向法务、监管或外部 IR 团队离线移交，且接收方须能在**零外部工具、零信任归档来源**的前提下抵御 gzip/tar 压缩炸弹、路径穿越与 1 字节篡改，完成密码学完整性与真实性核验。

Ouroboros v7.0.0 以严格无环、零外部依赖的两大支柱彻底闭环「**实时诱捕 → 锁外无阻塞多格式 SIEM 推送 + 确定性签名取证包导出 → 离线独立防炸弹验签 → 88 族 OpenMetrics / 39 条告警 / Console UI v7.0**」：

```mermaid
flowchart LR
    subgraph Core["核心因果引擎与零 DAG 耦合边界 (internal/engine)"]
        EXEC["Store.Execute / Record*Probe (三级锁序内完成归因与记账)"]
        HOOK["fanOutSinks: 锁外深拷贝 + recover() 调用 Options.OnEvent"]
        SNAP["Store.Snapshot() / MetricsSnapshot() (68 Core 指标基座)"]
        EXEC --> HOOK
        EXEC --> SNAP
    end

    subgraph PillarA["支柱一: 纯 Go 实时 SIEM/SOAR 导出器 (internal/siem, 包 #35, Layer-0 stdlib)"]
        ENC["4 格式防注入编码: EncodeCEF / EncodeSyslog5424 / EncodeSplunkHEC / EncodeElasticECS"]
        DISP["Fail-Open Dispatcher (有界队列默认 1024, clamp 16..16384, 单后台协程)"]
        TX["6 协议传输: udp:// | tcp:// (RFC 6587) | tls:// (TLS1.2+) | http(s):// (Splunk/Bearer) | file:// (0600 TOCTOU)"]
        HYG["密钥与脱敏: LoadTokenFile (0600+Lstat+SameFile) + RedactTargetURL + LIFO defer 排空"]
        DISP --> ENC --> TX
        HYG -.-> DISP
    end

    subgraph PillarB["支柱二: 密码学签名事件取证归档包 (ouroboros-evidence-v1)"]
        LIVE["Console 在线导出: GET|HEAD /control/incident-bundle.tar.gz (6 级流水线, 30 req/10s, 7 载荷)"]
        OFF["Forensics 离线打包: ouroboros forensics -format bundle (6 载荷 + 3 公共核心文件)"]
        ARC["确定性 .tar.gz: Gzip/USTAR 零时间戳 + ASCII 字典序 + 12 字段 MANIFEST.json + 5 行 SIGNATURE.hmac"]
        VER["独立防炸弹验证器: forensics.VerifyEvidenceBundle / ouroboros verify-evidence (32M/64f/16M/64M, 退出码 0/1/2)"]
        LIVE --> ARC
        OFF --> ARC
        ARC --> VER
    end

    subgraph Obs["可观测面、集群状态与 Console UI v7.0 (internal/console)"]
        PROV["SetSIEMStatsProvider (零 siem 导入) → /control/cluster siem + #66/#67"]
        UI["OUROBOROS v7.0 (第 5 处 CSP 审计模块: 一键取证下载 + SIEM 状态面板 + #68)"]
        PROM["88 族 / 94 序列 OpenMetrics · 39 条 Prometheus 告警 (#38/#39) · Doctor 68 族"]
        PROV --> UI --> PROM
    end

    HOOK -->|"非阻塞 Enqueue (永不阻塞数据面)"| DISP
    SNAP --> LIVE
    DISP -.->|"lock-free Stats()"| PROV
    LIVE -->|"仅 GET 递增 #68"| UI
```

### 1.1 实时 SIEM 推送、在线取证包签发与离线防炸弹验签端到端时序

```mermaid
sequenceDiagram
    participant Atk as "攻击者 / 多 Worker 战役"
    participant Eng as "engine.Store (三级锁序 + OnEvent)"
    participant Root as "cmd/ouroboros 组合根 (脱敏/推理/LIFO)"
    participant SIEM as "siem.Dispatcher (Layer-0, 1024 队列)"
    participant SOC as "企业 SIEM / SOAR (Splunk/Elastic/Syslog/CEF)"
    participant Con as "Console v7.0 (/control/incident-bundle.tar.gz)"
    participant IR as "蓝队 IR / ouroboros verify-evidence"

    Atk->>Eng: "跨协议侦察与 HoneyToken 回兑 (36 通道 / 25 协议)"
    Note over Eng: "在三级锁序内完成归因、信号生成与状态落账，随后释放全部锁"
    Eng->>Root: "fanOutSinks 锁外调用 Options.OnEvent(evCopy, sigCopy)"
    Note over Root: "无正则脱敏 Query/Summary + 推导 25 协议与 14 项 ATT&CK"
    Root->>SIEM: "Dispatcher.Enqueue(siem.Event) (非阻塞 select, 满队仅 Dropped++)"
    SIEM->>SOC: "后台协程格式化 + 发送 (CEF / RFC5424+6587 / Splunk HEC / ECS 8.11.0)"
    SOC-->>SIEM: "2xx / Socket ACK → Delivered++ (失败仅 Errors++, 零阻塞引擎)"
    IR->>Con: "GET /control/incident-bundle.tar.gz?campaign={id} (Bearer + Same-Origin)"
    Note over Con: "6 级流水线: 405 → 400 → Pre-Auth 401/403 → 30 req/10s 429 → 零正则校验 → 确定性打包"
    Con-->>IR: "200 OK + X-Ouroboros-Evidence-{SHA256,Signed,Bundle-ID} + 7 载荷签名 .tar.gz (#68++)"
    IR->>IR: "ouroboros verify-evidence -bundle {file} -key-file {key} -require-signed"
    Note over IR: "32MiB/64文件/16MiB/64MiB 反炸弹 → 仅 TypeReg → 严格 JSON → 恒定时间 HMAC 与逐文件 SHA-256"
    IR-->>IR: "输出 EvidenceVerifyResult (exit 0 PASS / exit 1 篡改或验签失败 / exit 2 I/O或密钥错误)"
```

---

## 2. 支柱一（Pillar A）：纯 Go 多格式实时 SIEM/SOAR 导出器（`internal/siem`，包 #35）

`internal/siem` 是 Ouroboros v7.0.0 新增的第 **35** 个 Go 包，位于严格单向无环 Import DAG 的 **Layer-0 纯 Go 1.22 标准库叶包层**（全仓 Layer-0 纯 stdlib 叶包增至 **7** 个：`bundle`, `federation`, `forensics`, `safejson`, `server`, `siem`, `tlsfp`）：

- **严格零内部/外部依赖红线**：`go list -f '{{.Imports}}' ./internal/siem` 仅包含 Go 标准库（`bytes`, `context`, `crypto/tls`, `encoding/json`, `errors`, `fmt`, `io`, `net`, `net/http`, `net/url`, `os`, `runtime`, `strconv`, `strings`, `sync`, `sync/atomic`, `time`, `unicode/utf8`），**零** `internal/*` 导入、**零**第三方依赖、**零** `regexp`、**零** `os/exec`；
- **零 DAG 耦合接入设计**：`internal/engine` 通过 `Options.OnEvent func(ev Event, signals []Signal)` 锁外回调对外广播，绝不导入 `internal/siem`；`internal/console` 通过 `SetSIEMStatsProvider(fn SIEMStatsProvider)` 注入独立非敏感结构 `console.SIEMStats`，绝不导入 `internal/siem`；三者仅在顶层组合根 `cmd/ouroboros` 与 `cmd/ouroboros-sim` 完成装配。

### 2.1 导出常量、哨兵错误与核心类型契约

源码位于 [`internal/siem/siem.go`](../internal/siem/siem.go)、[`internal/siem/format.go`](../internal/siem/format.go)、[`internal/siem/dispatcher.go`](../internal/siem/dispatcher.go) 与 [`internal/siem/transport.go`](../internal/siem/transport.go)：

| 常量 / 哨兵错误 | 精确值 | 工程作用与安全边界 |
| :--- | :--- | :--- |
| `Version` | `"v7.0.0"` | 随 CEF Header、Syslog SD、Splunk/ECS 载荷及 HTTP `User-Agent: Ouroboros/v7.0.0` 输出的版本标识 |
| `FormatCEF` / `FormatSyslog` / `FormatSplunkHEC` / `FormatECS` | `"cef"` / `"syslog"` / `"splunk-hec"` / `"ecs"` | 四种规范 SIEM 输出格式（`FormatNone = ""` 表示关闭；`ValidateFormat` 拒绝 `\r`/`\n`/`\x00`） |
| `ECSVersion` | `"8.11.0"` | `EncodeElasticECS` 输出的 Elastic Common Schema 版本 |
| `DefaultQueueSize` / 队列范围 | `1024` / `[16..16384]` | 异步 Fail-Open 有界通道默认容量，非正值取 `1024`，过小/过大自动 clamp 到 `[16..16384]` |
| `DefaultSyslogMaxBytes` | `8192` | 单条 RFC 5424 Syslog 报文绝对字节上限（在合法 UTF-8 rune 边界截断） |
| `DefaultSyslogFacility` / `EnterprisePEN` | `16` (`local0`) / `"32473"` | RFC 5424 PRI 计算基数（`PRI = 16*8 + sev`）与文档标准私有企业号 `[ouroboros@32473 ...]` |
| `MaxTokenBytes` / `MaxTokenFileBytes` | `512` / `528` | `LoadTokenFile` 允许的最大 Token 长度与文件总字节上限（含可选首尾换行） |
| `DefaultHTTPTimeout` / `DefaultDialTimeout` / `DefaultWriteTimeout` | `3s` / `3s` / `3s` | HTTP(S) 请求超时、TCP/UDP/TLS 拨号超时与单次套接字写截止时间 |
| `DefaultFlushTimeout` | `2s` | `Dispatcher.Close(ctx)` 默认有界排空截止时间（超时强制取消在途 I/O 防停机挂死） |
| `ErrInvalidFormat` / `ErrInvalidTarget` / `ErrInvalidTokenFile` / `ErrClosed` | 4 个包级哨兵错误 | 结构化错误分类；`ValidateTargetURL` 与传输错误绝不回显原始 URL 凭据或查询串 |

核心导出结构体与函数：
- `siem.Event`（28 字段标准化事件/信号结构体，支持 `RecordType = "event" | "signal"`、完整多协议与 MITRE/HoneyToken 上下文）；
- `siem.FormatOptions`（`Host`, `PID`, `Index`, `Source`, `SourceType`, `ProductVer`）；
- `siem.Config`（`Format`, `TargetURL`, `Token`, `Index`, `Host`, `QueueSize`, `HTTPClient`, `TLSConfig`, `DialTimeout`, `WriteTimeout`）；
- `siem.Stats`（无锁快照：`Enabled`, `Format`, `TargetRedacted`, `QueueDepth`, `QueueCapacity`, `Delivered`, `Dropped`, `Errors`——绝不暴露 Token 或原始查询串）；
- 格式化与工具函数：`NormalizeFormat`、`ValidateFormat`、`ValidateTargetURL`、`RedactTargetURL`、`LoadTokenFile`、`FormatEvent`、`FormatBatch`、`EncodeCEF`、`EncodeSyslog5424`、`FrameSyslogOctetCount`、`EncodeSplunkHEC`、`EncodeElasticECS`、`NewDispatcher`。

### 2.2 四种企业级线缆格式规范与防注入转义细节

全部 4 种格式化器均保证：**返回值不含尾部 `\n`、绝不包含裸 `\r`/`\n`/`\x00`、100% 合法 UTF-8、100% 字节级确定性**（同一输入重复编码逐字节相等）：

| 格式与编码函数 | 线缆结构规范 | 严重度映射 | 防注入转义与边界保护 | HTTP 认证与 Content-Type |
| :--- | :--- | :--- | :--- | :--- |
| **ArcSight CEF:0** (`EncodeCEF`) | `CEF:0\|Ouroboros\|ActiveDefense\|{ver}\|{sigID}\|{name}\|{sev}\|{ext}`；扩展键固定序：`rt`, `cat`, `src`, `requestMethod`, `request`, `requestClientApplication`, `act`, `cs1..cs6`(+`Label`: `CampaignID`/`WorkerID`/`HoneyTokenID`/`MITRE`/`JA4`/`Protocol`), `cn1/cn2`(+`Label`: `CausalDepth`/`HTTPStatus`), `dhost`, `externalId`, `msg` | `info` → `1`<br>`low` → `3`<br>`medium` → `5`<br>`high` → `8`<br>`critical` → `10` | Header 严格保证**恰好 7 个未转义竖线分隔符**（`\` 转 `\\`、竖线转 `\|`、剥 `\x00`、其余控制字符 → 空格）；Extension 值转义 `\` → `\\`、`=` → `\=`、`\r` → `\r`、`\n` → `\n`、剥 `\x00`、控制字符 → 空格 | `text/plain; charset=utf-8`<br>`Authorization: Bearer {token}` |
| **RFC 5424 Syslog** (`EncodeSyslog5424` + `FrameSyslogOctetCount`) | `{pri}1 {RFC3339UTC} {host} ouroboros {pid} {msgid} [ouroboros@32473 ...sd...] {msg}`；TCP/TLS 流传输自动加 RFC 6587 §3.4.1 前缀 `{len} {msg}` | `local0 (16)*8 + sev`:<br>`critical` → `2` (`130`)<br>`high` → `3` (`131`)<br>`medium` → `4` (`132`)<br>`low` → `5` (`133`)<br>`info` → `6` (`134`) | Header 令牌严限 PRINTUSASCII `[0x21..0x7e]`（`host<=255`, `pid<=128`, `msgid<=32`）；SD-PARAM 单值上限 `220B`、总 SD 预算 `3800B`，按 rune 转义 `\`/`"`/`]`、剥 `\x00`；整条消息在 UTF-8 rune 边界截断 `<= 8192B` | `text/plain; charset=utf-8`<br>`Authorization: Bearer {token}`（流传输用 `tcp://`/`tls://`） |
| **Splunk HEC JSON** (`EncodeSplunkHEC`) | 单行 JSON（`SetEscapeHTML(false)`）：`{"time":{epochSec},"host":"...","source":"ouroboros","sourcetype":"ouroboros:telemetry","index":"...","event":{28 fields}}` | 字符串枚举 `info` / `low` / `medium` / `high` / `critical` | 全字段强制 `strings.ToValidUTF8` + 剥离 `\x00` + `json.Encoder` 标准 JSON 字符串转义，剥离尾部换行保证严格单行 | `application/json`<br>`Authorization: Splunk {token}` |
| **Elastic ECS 8.11.0 NDJSON** (`EncodeElasticECS`) | 单行 NDJSON（`SetEscapeHTML(false)`）：`@timestamp`, `ecs.version="8.11.0"`, `message`, `host.name`, `event.{id,kind,category,type,action,severity,outcome,module,dataset}`, 可选 `source`/`http`/`url`/`user_agent`/`network`/`threat` (`MITRE ATT&CK`)/`ouroboros` | `event.severity` 映射 `1`/`3`/`5`/`8`/`10`，同步保留 `ouroboros.severity_label` | `record_type=="signal"` 自动映射 `event.kind="alert"`, `event.type=["indicator"]`, `dataset="ouroboros.signal"`（否则 `event`/`["access"]`/`ouroboros.event`）；全字段合法 UTF-8 + 剥 `\x00` | `application/json`<br>`Authorization: Bearer {token}` |

### 2.3 Fail-Open 异步调度器、6 种传输协议与密钥/停机安全机制

- **Fail-Open 非阻塞有界队列（`Dispatcher`）**：
  - `NewDispatcher` 启动**唯一 1 个后台工作协程**消费容量为 `clampQueueSize(cfg.QueueSize)`（默认 `1024`，范围 `[16..16384]`）的有界通道；
  - `Enqueue(ev)` 深拷贝 `MITREIDs`/`Signals`（防调用方并发改写切片），在 `mu.RLock()` 下执行非阻塞 `select { case d.ch <- cloned: ... default: d.dropped.Add(1) }`——下游 SIEM 宕机、高延迟或队列满载时，**绝不阻塞蜜罐数据面，仅原子递增 `Dropped`**；
  - 传输层出错仅原子递增 `Errors`，绝不 panic 或影响主引擎。
- **6 种企业级传输协议（`internal/siem/transport.go`）**：
  - **`udp://host:port`**：单条记录作为独立 UDP 数据报投递，写失败自动重置连接并重拨一次（禁止携带路径）；
  - **`tcp://host:port`**：长连接流传输，自动断线重连一次；`FormatSyslog` 自动启用 RFC 6587 `FrameSyslogOctetCount`，其余格式追加 `\n` 分隔；
  - **`tls://host:port`**：同 `tcp://` 帧封装，强制 `MinVersion: tls.VersionTLS12` 并自动注入 `ServerName`（SNI）；
  - **`http://` 与 `https://`**：每条记录 `POST` 提交；默认 `Timeout = 3s`、`TLSClientConfig.MinVersion = TLS 1.2`、强制 `CheckRedirect` 返回 `http.ErrUseLastResponse`（防重定向 SSRF 与 Authorization 凭据泄露至第三方域名）、响应体有界排干 `<= 4096 B`（防内存耗尽与连接复用失效）、仅 `2xx` 计为成功、所有报错一律使用 `redactedURL` 绝不透出 `net/url.Error` 中的原始 URL；
  - **`file:///abs/path`（或 `file://localhost/abs/path`）**：拒绝 userinfo、拒绝非 `localhost` 主机名、拒绝 `..` 路径穿越与目录尾斜杠；通过 `openHardenedAppendFile` 执行 `Lstat`（拒符号链接/非常规文件）→ `O_CREATE|O_APPEND|O_WRONLY (0600)` → `f.Stat()` + `os.SameFile` → 复检 `os.Lstat` 防 TOCTOU 符号链接竞争 → 强制 `f.Chmod(0600)`。
- **密钥加载、URL 脱敏与零泄漏停机顺序**：
  - **`LoadTokenFile(path)`**：严格校验 `os.Lstat` 非常规文件/符号链接拒绝、非 Windows 强制 owner-only 权限（`mode&0177 == 0`，如 `0600`/`0400`）、`os.SameFile` 防 TOCTOU、大小 `<= 528 B`、剥离最多一组外层换行后校验 `1..512 B` 且全字节属于可打印非空白 ASCII `[0x21..0x7e]`；读取缓冲与 `Dispatcher`/`httpTransport` 内部拷贝在退出时全部经 `clear()` 内存擦除；
  - **`RedactTargetURL(raw)`**：剥离 `userinfo`、`?query` 与 `#fragment`（非法或含控制字节返 `"[redacted-invalid-url]"`），启动横幅、错误信息与 `/control/cluster` `siem.target_redacted` 仅显示脱敏地址；
  - **LIFO `defer` 停机排空顺序（`cmd/ouroboros/main.go`）**：在 `ouroboros serve` 启动装配阶段，**先注册 `defer disp.Close(flushCtx)`（`DefaultFlushTimeout = 2s`），随后在 `engine.New` 成功后注册 `defer store.Close()`**。因 Go `defer` 严格按后进先出（LIFO）执行，收到 `SIGINT`/`SIGTERM` 时先关闭 `store` 终止所有新事件流入，再执行 `disp.Close` 有界排空队列并关闭传输、擦除 Token，保证零数据竞态与零尾部事件丢失；
  - **锁外 `engine.Options.OnEvent` 钩子与敏感字段实时脱敏**：`Store.fanOutSinks` 在完全释放 `Campaign.serial` 与 `Store.mu` 后深拷贝 `Event.Signals` 与 `Signal.Evidence`，经 `invokeEventHook`（带 `defer recover()` 隔离钩子异常）回调组合根；组合根对 `Query` 和 `Summary` 执行无正则线性扫描脱敏（屏蔽 `password`/`secret`/`token`/`api_key`/`Authorization: Bearer|Basic` 等凭据值为 `[REDACTED]`），同步推导 25 规范协议、14 项 MITRE ATT&CK 与 L1–L4 置信档位后送入 `disp.Enqueue`。

---

## 3. 支柱二（Pillar B）：纯 Go 密码学签名事件取证归档包（`ouroboros-evidence-v1`）

事件取证包（`ouroboros-evidence-v1`）在 `internal/console/evidence.go`（实时观测台在线打包）与 `internal/forensics/evidence.go`（离线取证打包 + 独立防炸弹验证器）双端独立实现且保持 **100% 字节级格式同构**（维持 `internal/console` 零 `internal/forensics` 导入的无环 DAG 纪律）。

### 3.1 确定性 `.tar.gz` 归档、12 字段 `MANIFEST.json` 与 5 行 `SIGNATURE.hmac` 规范

1. **字节级确定性压缩与归档封装**：
   - Gzip 头固定：`Name = ""`、`Comment = ""`、`ModTime = 1970-01-01T00:00:00Z`、`OS = 255`；
   - Tar 头固定：`Format = tar.FormatUSTAR`、`Typeflag = tar.TypeReg`、`Mode = 0644`、`Uid = 0`、`Gid = 0`、`Uname = ""`、`Gname = ""`、`ModTime = 1970-01-01T00:00:00Z`；
   - 所有归档条目（载荷文件 + `MANIFEST.json` + 签名模式下的 `SIGNATURE.hmac`）严格按 **ASCII 字典序升序**写入；同一份输入与密钥在任意宿主机、任意时刻生成的 `.tar.gz` 逐字节完全一致。
2. **双来源载荷矩阵与 3 个强制公共核心文件**：
   - **公共核心文件（必选 3 项，验证器强制核验）**：`iocs.csv`、`sigma-rules.yml`、`timeline.json`；
   - **`console_live` 在线导出（7 载荷 + `MANIFEST.json` [+ `SIGNATURE.hmac`]）**：`attack-graph.json`、`iocs.csv`、`iocs.json`、`sigma-rules.yml`、`snapshot.json`、`stix21.json`、`timeline.json`；
   - **`forensics_offline` 离线导出（6 载荷 + `MANIFEST.json` [+ `SIGNATURE.hmac`]）**：`forensics-report.json`、`forensics-report.md`、`iocs.csv`、`sigma-rules.yml`、`timeline.json`、`timeline.md`。
3. **`MANIFEST.json` 精确 12 字段 Schema（2 空格缩进、`SetEscapeHTML(false)`）**：

| # | 字段名 | 类型 | 约束与语义说明 |
| :-: | :--- | :--- | :--- |
| 1 | `schema_version` | `string` | 固定 `"ouroboros-evidence-v1"` |
| 2 | `version` | `string` | 固定 `"v7.0.0"` |
| 3 | `bundle_id` | `string` | 内容寻址标识：`evid-{16位小写hex}`，由 `SHA-256("ouroboros-evidence-id-v1\n" \|\| source \|\| "\n" \|\| campaign_filter \|\| "\n" \|\| Σ(path \|\| "\x00" \|\| sha256 \|\| "\n"))[:8]` 派生 |
| 4 | `source` | `string` | `"console_live"` 或 `"forensics_offline"` |
| 5 | `generated_at` | `string` | RFC 3339 UTC 时间戳（必须以 `Z` 结尾，年份 `1970..9999`） |
| 6 | `campaign_filter` | `string` | 可选战役过滤 ID（空串表示全量，上限 `256 B`，有效 UTF-8 无控制字符） |
| 7 | `signed` | `bool` | 是否附带 `SIGNATURE.hmac` 密码学签名 |
| 8 | `signature_alg` | `string` | 已签名固定 `"HMAC-SHA256"`；未签名必须为空串 `""` |
| 9 | `key_id` | `string` | 已签名固定 16 位小写 hex `hex(SHA-256(key)[:8])`（不可逆）；未签名必须为空串 `""` |
| 10 | `file_count` | `int` | 载荷文件数量（与 `len(files)` 严格相等，不含 `MANIFEST.json` / `SIGNATURE.hmac`） |
| 11 | `total_bytes` | `int64` | 所有载荷文件字节总和（与 `Σ files[i].size` 严格相等） |
| 12 | `files` | `[]EvidenceFileEntry` | 严格 ASCII 升序数组，每项含 `path`、`size`、`sha256`（64 位小写 hex） |

4. **`SIGNATURE.hmac` 精确 5 行纯 LF 域分离签名规范**：
   - 仅当配置了 `32..128 B` 密钥（`EvidenceMinKeyBytes = 32`, `EvidenceMaxKeyBytes = 128`）时生成；严格禁止 `\r` 与 `\x00`，总长上限 `512 B`；
   - 签名原文采用域分离前缀 `"ouroboros-evidence-v1\n"` 拼接原始 `MANIFEST.json` 字节：`MAC = HMAC-SHA256(key, "ouroboros-evidence-v1\n" || rawManifestBytes)`，彻底隔离于联邦签名与策略包签名密钥域：

```text
schema_version=ouroboros-evidence-v1
signature_alg=HMAC-SHA256
key_id=0123456789abcdef
manifest_sha256=<64-char-lowercase-hex-sha256-of-MANIFEST.json>
signature_hex=<64-char-lowercase-hex-hmac-sha256>
```

### 3.2 `GET|HEAD /control/incident-bundle.tar.gz` 6 级安全流水线

在 [`internal/console/console.go`](../internal/console/console.go) 与 [`internal/console/evidence.go`](../internal/console/evidence.go) 中，`/control/incident-bundle.tar.gz` 路由被精准置于 `Console.ServeHTTP` 的全局 `r.Method != http.MethodGet` 门禁**之前**独立分派——这样既原生支持 `HEAD` 预检响应头与归档摘要，又绝不放松全局 GET-only 门禁，确保 `HEAD /control/cluster`、`HEAD /control/snapshot` 等既有端点继续严格返回 `405 Method Not Allowed`。其 6 级不可颠倒安全流水线如下：

| 阶段 | 安全门禁 | 拒绝响应与不变量 |
| :-: | :--- | :--- |
| **Stage 1** | **HTTP 方法校验** | 仅允许 `GET` 与 `HEAD`；其余方法返回 `405 Method Not Allowed` + `Allow: GET, HEAD` |
| **Stage 2** | **请求卫生检查** | 拒绝 `ForceQuery`（孤立 `?`）、绝对 URI（`IsAbs`）、`RawPath` 编码绕过、非零 `ContentLength` 或非空 `TransferEncoding`，返回 `400 Bad Request` |
| **Stage 3** | **Pre-Auth 鉴权绝对前置** | 调用 `c.authorize(w, r)`（常时间 SHA-256 Bearer + `Origin` / `Sec-Fetch-Site` 校验），**严格先于限流器、查询解析与归档打包**；未认证返回 `401`/`403` 且零证据头泄露 |
| **Stage 4** | **专属零协程固定窗口限流** | 独立扁平锁 `evidenceLimiter`，默认 **30 req / 10s**（`SetEvidenceRateLimit` 可调）；超限返回 `429 Too Many Requests` + `Retry-After: 1`（仅 `GET` 写 `{"error":"rate_limit_exceeded"}`） |
| **Stage 5** | **零正则字节级 `?campaign=` 校验** | `parseEvidenceQuery` 仅接受空查询或单参数 `?campaign={id}`（`<= 256 B`，禁控制字符、`?`/`;`/`%`/`+`/`&` 与多 `=`，`isValidCampaignFilter` 校验）；非法返回 `400` |
| **Stage 6** | **确定性打包、全量证据头与仅 GET 计数** | 锁外 `BuildEvidenceBundleFromSnapshot`（签名密钥拷贝后 `defer clear(signingKey)`），返回 `Content-Type: application/gzip`、`Content-Disposition: attachment; filename="ouroboros-evidence-{bundle_id}.tar.gz"`、`Content-Length`、`X-Ouroboros-Evidence-SHA256`、`X-Ouroboros-Evidence-Signed`、`X-Ouroboros-Evidence-Bundle-ID`、`Cache-Control: no-store`；**仅 `GET` 写归档体并递增 `#68 ouroboros_evidence_bundles_exported_total`**，`HEAD` 直接返回且不递增计数 |

### 3.3 独立防炸弹验证器（`forensics.VerifyEvidenceBundle` & `VerifyEvidenceBundleFile`）

接收方使用 `forensics.VerifyEvidenceBundle`（或 `VerifyEvidenceBundleFile`，内含 `Lstat` + `SameFile` 防符号链接与 TOCTOU 替换校验）对任意不可信 `.tar.gz` 执行零信任全量验签：

| 防护维度 | 源码常量 / 机制 | 抵御的攻击向量 |
| :--- | :--- | :--- |
| **4 维反压缩炸弹上限** | `MaxEvidenceCompressedBytes = 32 MiB`<br>`MaxEvidenceFiles = 64`<br>`MaxEvidenceSingleFileBytes = 16 MiB`<br>`MaxEvidenceTotalBytes = 64 MiB` | `evidenceLimitReader` 包裹 `gzip.NewReader` 限制总解压字节流 `<= 64 MiB`，并在 tar EOF 后**排干并验证尾部全零字节**与 gzip trailer，彻底击溃 **10 GiB 全零 gzip 炸弹**、超多文件头洪水与 tar 流尾走私数据 |
| **严格条目类型与路径卫生** | 仅允许 `tar.TypeReg` 且 `Linkname == ""`；路径限制 `[0x21..0x7e]`、`<= 100 B`、禁前/后 `/`、禁 `\`/`:`/`..`、`path.Clean(name) == name`、禁重名条目 | 彻底免疫 tar 符号链接/硬链接逃逸、目录/FIFO/设备节点注入、路径穿越（`../evil`）与重名覆盖 |
| **逐 Token 严格 JSON 与双射校验** | `decodeEvidenceManifestStrict`（拒未知字段、重复字段、非整数、尾部垃圾）+ 校验 3 公共核心文件 + `MANIFEST.json` 与归档载荷严格 1:1 双射 + 严格升序 + `bundle_id` 恒定时间比对 | 彻底免疫 JSON 重复键混淆攻击、未声明幽灵文件夹带、载荷遗漏或摘要列表伪造 |
| **恒定时间签名与逐文件摘要校验** | `hmac.Equal` + `subtle.ConstantTimeCompare` 校验 `key_id`、`manifest_sha256`、`signature_hex` 及每个载荷文件的 `Size` 与 `SHA-256`；支持 `RequireSigned` 策略与 4 个语义哨兵错误（`ErrEvidenceInvalid` / `ErrEvidenceDigestMismatch` / `ErrEvidenceSignatureInvalid` / `ErrEvidenceKeyInvalid`） | 免疫时序侧信道、1 字节载荷/Manifest/签名篡改、错误密钥混用与未签名包降级攻击 |

---

## 4. CLI 实战指南、Console UI v7.0、OpenMetrics 与告警规则

### 4.1 `ouroboros serve` 实时 SIEM 导出与签名取证包配置

```bash
umask 077
openssl rand -hex 32 > ./console.key
openssl rand -hex 32 > ./siem.token
openssl rand -hex 32 > ./evidence.key
chmod 0600 ./console.key ./siem.token ./evidence.key

# 示例 A：实时推送 Elastic ECS 8.11.0 至 HTTPS 集群，并开启在线签名事件取证包
./ouroboros serve \
  -scenario config/presets/k8s-platform-ops.json \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file ./console.key \
  -siem-format ecs \
  -siem-url https://siem.internal:9200/ouroboros-events/_doc \
  -siem-token-file ./siem.token \
  -evidence-key-file ./evidence.key

# 示例 B：实时推送 Splunk HEC（指定 -siem-index）
./ouroboros serve \
  -console 127.0.0.1:8081 -key-file ./console.key \
  -siem-format splunk-hec \
  -siem-url https://splunk-hec.internal:8088/services/collector/event \
  -siem-token-file ./siem.token \
  -siem-index secops_honeypot

# 示例 C：实时通过 TLS RFC 6587 Octet-Counting 推送 RFC 5424 Syslog，或通过 TCP 推送 CEF
./ouroboros serve -siem-format syslog -siem-url tls://syslog.internal:6514
./ouroboros serve -siem-format cef    -siem-url tcp://arcsight.internal:514
```

参数安全配对校验（非法组合一律返回退出码 `2`）：
- `-siem-format` 与 `-siem-url` 必须成对提供；
- `-siem-token-file` 仅允许在启用 `-siem-format` + `-siem-url` 时指定；
- `-siem-index` 仅允许在 `-siem-format splunk-hec` 时指定；
- `-evidence-key-file` 要求开启 `-console`（`-console off` 时拒绝启动）。

### 4.2 `ouroboros forensics` 离线 4 格式 SIEM 转换、取证包打包与 `ouroboros verify-evidence`

```bash
# 1. 将离线 JSONL / OCSF 2004 日志流式转换为 4 种企业 SIEM 格式（支持 -campaign 过滤与 -siem-index）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format cef        -out ./events.cef
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format syslog     -out ./events.syslog
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format splunk-hec -siem-index secops -out ./events.hec.jsonl
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format ecs        -campaign camp-9ee1f09cb13f -out ./events.ecs.ndjson

# 2. 离线生成 HMAC-SHA256 签名事件取证包（ouroboros-evidence-v1, forensics_offline 6 载荷）
./ouroboros forensics -in ./ouroboros-ocsf.jsonl -format bundle \
  -evidence-key-file ./evidence.key \
  -out ./incident-offline.tar.gz

# 3. 在线从回环观测台执行 HEAD 预检与 GET 下载（console_live 7 载荷，仅 GET 递增 #68）
curl -I -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/incident-bundle.tar.gz"
curl -fsS -D ./evidence-headers.txt \
  -H "Authorization: Bearer $(cat ./console.key)" \
  "http://127.0.0.1:8081/control/incident-bundle.tar.gz" \
  -o ./incident-live.tar.gz

# 4. 独立离线防炸弹强验签（严格退出码：0=通过，1=归档损坏/篡改/验签失败，2=参数/I/O/密钥文件错误）
./ouroboros verify-evidence -bundle ./incident-live.tar.gz -key-file ./evidence.key -require-signed
./ouroboros verify-evidence -bundle ./incident-offline.tar.gz -key-file ./evidence.key -require-signed -json
```

### 4.3 Console UI `OUROBOROS v7.0`、OpenMetrics（88 族 / 94 序列）与告警（39 条）

- **Console UI `OUROBOROS v7.0` 第 5 处严格 CSP 静态审计模块（`BEGIN/END EVIDENCE & SIEM MODULE`）**：
  - 延续完整严格 CSP（`default-src 'none'; connect-src 'self'; script-src 'sha256-...'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`），自动化单测强审零 `innerHTML`、零 `.style.`、零 `foreignObject`、零 `<image`、零内联事件；
  - Live 模式顶部工具栏提供「**下载取证包 (.tar.gz)**」按钮（`#exportEvidence`），经 `fetch("/control/incident-bundle.tar.gz", {headers: {Authorization: "Bearer ..."}, cache: "no-store", credentials: "omit", redirect: "error"})` 获取二进制 Blob 并下载，同时在通知栏展示 `Bundle-ID`、签名状态与 `X-Ouroboros-Evidence-SHA256` 完整摘要；
  - Live 模式新增「**SIEM / SOAR 实时转发状态**」面板（`#siemStatusPanel`），读取 `GET /control/cluster` 新增的 `siem` 字段，纯 DOM 渲染状态徽章（`未启用` / `实时转发中` / `已启用 · 存在告警`，当 `errors > 0 || dropped > 0` 时触发）、脱敏目标 URL（`target_redacted`）、导出格式、队列水位（`queue_depth / queue_capacity`）、已投递与丢弃/错误数，并提供 `#siemRefresh` 一键刷新。
- **OpenMetrics 新增指标族（Core 68 族 / 74 序列 + Edge 20 族 / 20 序列 = 88 族 / 94 序列，严格零高基数标签）**：
  - `#66 ouroboros_siem_events_delivered_total`（`counter`）：异步 SIEM/SOAR 导出器成功投递的事件与告警总数；
  - `#67 ouroboros_siem_events_dropped_total`（`counter`）：异步 SIEM/SOAR 导出器因队列满载或停机取消丢弃的事件总数；
  - `#68 ouroboros_evidence_bundles_exported_total`（`counter`）：观测台通过 `GET /control/incident-bundle.tar.gz` 成功导出的事件取证归档包总数（`HEAD` 不递增）；
  - `ouroboros doctor` 同步升级 `doctor.Version = "v7.0.0"` 与 `DefaultExpectedMetricFamilies = 68`。
- **Prometheus 新增告警规则（`deploy/prometheus/alerts.yml`，共 39 条 = 22 + 7 + 10）**：
  - `#38 OuroborosSIEMEventsDropped`：`increase(ouroboros_siem_events_dropped_total[5m]) > 0`，`for: 1m`，`severity: warning`，`component: ouroboros_core`；
  - `#39 OuroborosEvidenceBundleExported`：`increase(ouroboros_evidence_bundles_exported_total[5m]) > 0`，`for: 0m`，`severity: info`，`component: ouroboros_core`（用于记录取证包导出审计轨迹并提示留存 `X-Ouroboros-Evidence-SHA256`）。

---

## 5. v7.0.0 真机验证、Fuzz 与性能基准实测汇总

全部实测采集自无并发干扰的当前宿主机（`go1.24.3 linux/amd64`、`INTEL(R) XEON(R) PLATINUM 8581C CPU @ 2.10GHz`、`4` vCPU、`15 GiB RAM`）：

| 验证项 | 执行命令 / 目标 | 真机实测结果 |
| :--- | :--- | :--- |
| **静态检查与全仓竞态测试** | `go vet ./... && go test -race -count=1 ./...` | **35/35** 有测 Go 包全绿 PASS（含新增包 #35 `internal/siem` 与 `internal/forensics`、`internal/console`、`internal/engine`、`internal/doctor`、`cmd/ouroboros`、`cmd/ouroboros-sim`） |
| **Bench #70 (`siem`)** | `BenchmarkSIEMFormatAll4-4` (`-benchtime=100ms`) | `7,100` 迭代、**`16,710 ns/op` (`16.71 µs/op`)**、**`214.12 MB/s`**、`10,600 B/op`、`85 allocs/op`（单次迭代连续编码全部 4 种 SIEM 格式：CEF + RFC 5424 Syslog + Splunk HEC + Elastic ECS 8.11.0） |
| **Bench #71 (`forensics`)** | `BenchmarkEvidenceBundleExportAndVerify-4` (`-benchtime=100ms`) | `34` 迭代、**`3,416,280 ns/op` (`3.42 ms/op`)**、**`3.66 MB/s`**、`2,212,334 B/op`、`4,020 allocs/op`（单次迭代完成 6 载荷渲染 + 确定性 tar.gz 封装 + HMAC-SHA256 签名 + 全量反炸弹 & 逐文件 SHA-256 验签往返） |
| **Fuzz #39 (`siem`)** | `FuzzSIEMFormatAndEscape` (`internal/siem/fuzz_test.go`) | 覆盖任意不可信控制字符、`\r\n\x00\|\\="]`、非法 UTF-8 与 `>16 KiB` 超长多字节载荷：断言 CEF 恒为 7 未转义 `\|`、Syslog `<= 8192 B` 且合法 UTF-8 + PRINTUSASCII + RFC 6587、Splunk/ECS 合法单行 JSON 与 100% 确定性，**零 panic / 零注入** |
| **Fuzz #40 (`forensics`)** | `FuzzEvidenceBundleVerify` (`internal/forensics/fuzz_test.go`) | 覆盖非法 gzip、路径穿越 `../evil.txt`、符号链接、`console_live` 7 载荷与 `forensics_offline` 6 载荷无签名/已签名双分支强断言：失败必 `Valid==false`、无密钥必 `SignatureVerified==false`、签名校验通过必匹配 `EvidenceKeyID`，**零 panic / 零绕过** |
| **`ouroboros-sim` 25 专项** | `ouroboros-sim -json`（默认 16×3 全开 25/25） | **`PASS`**、`1,456` 请求 `0` 失败、`0` `429`/`421`、**`302.00 ms`**（**`4,821.19 req/s`**）、P50 `382 µs`、活跃堆 `17.58 MiB`、**`siem_checks_passed=16/16`**（全量投递 + 4 格式防注入 + `#66`/`#67` 核验）、**`evidence_checks_passed=16/16`**（在线签发 + `VerifyEvidenceBundle` 跨端验签 + 1 字节篡改拒收 + 错密钥拒收 + `#68` 核验）、`signal_recall=1.0000`、`correlation_accuracy=1.0000`、`total_est_tokens=28,679,374`、**`avg_est_adcr=4,199.63×`** |
| **`ouroboros-sim -gauntlet`** | `ouroboros-sim -gauntlet -json`（5 原型 10 路有线 + C8） | **`PASS` Grade `A+`**、**`94.87 ms`**、`version=v7.0.0`、`attack_recall=1.0000`、`benign_fpr=0.0000`、`fail_open=1.0000 (3/3)`、**`cross_protocol=1.0000 (10/10)`**、`mttd=1.27 ms`、`mttc=7.66 ms`、`avg_est_adcr=1,549.44×`、`est_attacker_tokens_burned=318,960`、离线取证 `270` 条记录 `0` 错误、**`13` 项 ATT&CK / `27` 实兑通道** |

---

## 6. 相关文档

- **v8.1.0 后续演进：纯 Go Modbus-TCP ICS/OT 工控 PLC 有线诱饵（`internal/modbusdecoy`, 第 40 包, 零出站拨号 AST 静态证明, `-modbus-listen` `:502` / 非 root `:1502`, Channel 42 `ChannelModbus` `"modbus"`, 第 15 路解耦有线 / +SSH 16 路, MBAP `<= 260 B` 先检后分配防 OOM, 9 项 Function Codes 含 `0x03 [400..447]` 48 寄存器 Ch42 维护令牌块与 `0x2B/0x0E` 7 项世界品牌设备指纹, `0x10` 反向跨通道回兑 + `defer clear()` 清零, 零跨连接持久/扇出, LIFO `defer`, `/.env` 保持 16 令牌零轮转预算增量追加 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` & K8s Secret `modbus_plc_endpoint`/`modbus_unit_id`, `T1213` + `/modbus/device-id -> T1592` + `/modbus/write -> T1190` + `T1078` 零误触 `T1530`/`T1610`, Timeline `collection` 阶段, Core `#77 ouroboros_modbus_probes_total`, 告警 `#48 OuroborosModbusDecoyProbed`, Fuzz #49, Bench #80 `67.92 µs/op`）与纯 Go MITRE ATT&CK Navigator Layer v4.5 双端互操作导出（离线 Layer-0 `internal/forensics/navigator.go` `ouroboros forensics -format attack-navigator` 第 13 种格式 + 在线第 23 控制面端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-Navigator-Techniques`/仅 `GET 200` 无锁递增 `#78`, `ouroboros-attack-navigator-v1` + 官方 Layer v4.5 14 项冻结 MITRE ATT&CK v15.1 + 确定性 `1..100` 计分与 4 档色阶 + `ValidateAttackNavigator` + Console UI `OUROBOROS v8.1` 第 5 处严格 CSP 审计模块内置 `#exportNavigator` + Core `#78 ouroboros_navigator_exports_total` + 告警 `#49 OuroborosNavigatorExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #50, Bench #81 `72.16 µs/op / 87.94 MB/s`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 后续演进：纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy`, 第 39 包, 零出站连接 AST 静态证明, Channel 40 `ChannelNATS` `"nats"`, `MaxLineBytes=8 KiB`/`MaxPayloadBytes=64 KiB` 先检后分配防 OOM, `CONNECT` 扫描后 `defer clear()` 清零, 零正则 `ValidSubject`/`MatchSubject` 5 品牌主题 Ch40 三形态, `PUB`/`HPUB` 零持久化零扇出, LIFO `defer`, `/.env` 第 16 枚 `NATS_URL` & K8s Secret `nats_url`, `-nats-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#75 ouroboros_nats_probes_total`, 告警 `#46 OuroborosNATSDecoyProbed`, Fuzz #47, Bench #78 `137.45 µs/op`）与纯 Go OCI Container Registry v2 镜像仓库蜜罐面 C9（`internal/site/registry_decoy.go`, Channel 41 `ChannelRegistry` `"registry"`, C5 收窄纯 Docker Engine 5 路由零冲突拆迁, 5 组 OCI Distribution Spec v1.1 路由放行 `/v2/_search` 与 `/registry/v2/_catalog`, 确定性 USTAR `.tar.gz < 2 KiB` Manifest/Config/Layer/`diff_ids` 字节级 SHA-256 100% 自洽, K8s Secret `oci_registry_url`/`oci_registry_token`, 5 步兼容判定序, `T1530` + `T1213` 零 `T1610`, Core `#76 ouroboros_registry_probes_total`, 告警 `#47 OuroborosRegistryDecoyProbed`, Fuzz #48, Bench #79 `74.80 µs/op`）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 后续演进：纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy`, 第 38 包, 零出站连接 AST 静态证明, Channel 39 `ChannelKafka` `"kafka"`, 9 大 API 状态机 + KIP-511 `ApiVersions` + Castagnoli CRC32-C RecordBatch v2 61B 头 + PLAIN/SCRAM 内存扫描 `clear()` 清零 + 零持久化零扇出 + LIFO `defer`, `-kafka-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Core `#73 ouroboros_kafka_probes_total`, 告警 `#44 OuroborosKafkaDecoyProbed`, Fuzz #45, Bench #76 `93.53 µs/op`）与纯 Go OASIS SARIF 2.1.0 主动防御标准互操作导出（离线 `internal/forensics/sarif.go` `ouroboros forensics -format sarif` 第 12 种格式 + 在线第 22 控制面端点 `GET|HEAD /control/export/sarif.json` 6 级流水线/60 req 10s/零正则 `?campaign=`/弱 ETag `304`/`X-Ouroboros-SARIF-Results`/仅 `GET 200` 递增 `#74`, `ouroboros-sarif-v1` + 8 规范规则 `OURO-001`..`OURO-008` + 14 项冻结 MITRE ATT&CK v15.1 + `MaxSARIFResults=1024` + 离线/在线 `OURO-003` 同构判定 + `ValidateSARIF` + Console UI `OUROBOROS v7.3` 第 5 处严格 CSP 审计模块内置 `#exportSARIF` + Core `#74 ouroboros_sarif_exports_total` + 告警 `#45 OuroborosSARIFExported`, `ouroboros-evidence-v1` 6/7 载荷冻结不变, Fuzz #46, Bench #77 `2.62 ms/op / 87.92 MB/s`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 后续演进：纯 Go MongoDB Wire Protocol (OP_MSG / OP_QUERY / OP_REPLY) 与 BSON 1.1 文档库线缆诱饵（`internal/mongodecoy`, 第 37 包, 零出站拨号 AST 静态证明, Channel 38 `ChannelMongo` `"mongodb"`, `-mongo-listen`, `T1213` + `T1078` 零 `T1530`, Timeline `collection` 阶段, Fuzz #43, Bench #74 `138.98 µs/op`）与确定性自主 AI 智能体行为指纹及自主度评分画像器（`internal/engine/profile.go` `ouroboros-agent-profile-v1` + `GET|HEAD /control/agent-profiles` 6 级流水线/60 req 10s/弱 ETag 304 + Console UI `OUROBOROS v7.2` 第 7 处严格 CSP 审计模块 `#agentProfilerPanel` / `.apW0`..`.apW10` 零 `.style.` + Core `#71`/`#72` + 告警 `#42`/`#43`, Fuzz #44, Bench #75 `56.55 µs/op`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 后续演进：纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy`, 第 36 包, 零出站拨号 AST 静态证明, Channel 37 `ChannelSOCKS` `"socks5"`, `-socks-listen`, `/socks5/imds -> T1552.005`, Timeline `lateral_movement` idx 5 地板, Sigma `attack.t1090`, Fuzz #41, Bench #72 `59.67 µs/op`）与纯 Go 零重构虚拟补丁及主动遏制规则编译器（`internal/bridge/mitigate.go` + `ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations` 6 级流水线/60 req 10s/ETag 304 + Console UI `OUROBOROS v7.1` 第 6 处严格 CSP 审计模块 `#openMitigations`/`#mitigationDrawer`；编译输出 `nginx`/`envoy`/`k8s-netpol` IPv4/IPv6 + IMDS 阻断/`modsec` `9900001+`, Fuzz #42, Bench #73 `142.13 µs/op`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **全仓 31 包 / 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测（含 `-modbus`/`-navigator`，`352.35 ms` / `4,722.61 req/s` / `avg_est_adcr=4,581.67×`）**与 `-gauntlet` 5 原型 **15 路解耦有线诱饵（15/15，+ SSH 共 16 路，33 实兑通道，Grade `A+`，`110.35 ms`）**计分卡详见 [量化性能基准报告](benchmarks.md)。
- **v6.4.0 纯 Go MQTT 3.1.1 IoT/OT 诱饵（`internal/mqttdecoy`, Channel 35）与 C8 AI Agent 认知陷阱（Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 纯 Go gRPC / HTTP/2 (h2c) 诱饵与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 离线 7 格式金丝雀诱饵与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **40/40 有测 Go 包（含 7 个 Layer-0 纯 stdlib 叶包）**严格无环 Import DAG、三级锁序与有界内存常量详见 [系统架构与包契约](architecture.md)。
- Console UI **`OUROBOROS v8.1`**（**7 处严格 CSP 审计模块** + **23 个**控制面端点 + `#exportNavigator` + `#exportSARIF` + **27 张**协议卡 + **31** 规范协议 + 14 项冻结 ATT&CK）、**98 族 OpenMetrics（104 序列：Core 78 族 84 序列 + Edge 20 族 20 序列）**与 **49 条 Prometheus 告警（29+10+10）**详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 离线日志取证、**13 种 `forensics` 导出格式（含 `attack-navigator` 与 `sarif`）**与 `verify-evidence` 工作流详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- 5 枚零依赖二进制全量 CLI 参数（含 `-modbus-listen`、`-nats-listen`、`-kafka-listen`、`-mongo-listen`、`-socks-listen`、`ouroboros-bridge mitigate`、`-siem-*`、`-evidence-key-file`、`forensics -format attack-navigator|sarif` 与 `verify-evidence`）、Docker/K8s/systemd 清单与升级步骤详见 [构建与生产部署指南](deployment.md)。
- 严格安全边界、SIEM 密钥/防注入/防重定向红线、取证包 4 维反炸弹红线、Modbus-TCP/NATS/Kafka/MongoDB/SOCKS5 零出站连接 AST 静态证明、`ValidateAttackNavigator`/`ValidateSARIF` 与 CSP 静态审计及 **50 个 Fuzz 目标（跨 31 包）**详见 [安全边界与合规](../SECURITY.md)。
