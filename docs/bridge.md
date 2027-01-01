# Ouroboros v8.1.0 Bridge 策略与虚拟补丁编译器、签名分发、Drift 审计与 Sim 演练指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md) · [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md) · [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md) · [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md) · [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md) · [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md) · [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md) · [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md) · [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md) · [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md) · [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md) · [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md) · [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md) · [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md) · [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md) · [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [核心技术创新总纲](innovations/README.md) · [全景技术调研百科](landscape/README.md)

本文档为 **Ouroboros v8.1.0** 的两大纯 Go 1.22 零依赖工程组件提供完整的技术规格与运维手册：
- **`ouroboros-bridge`（`cmd/ouroboros-bridge` + `internal/bridge`，`v8.1.0`）**：预渗透到动态防御策略编译器、零重构虚拟补丁与主动遏制规则编译器（`mitigate`：`nginx` / `envoy` / `k8s-netpol` IPv4/IPv6 独立拆分 + 强制 IMDS 阻断 / `modsec` `9900001+` 四格式、全链路零正则白名单防注入、退出码 `0`/`1`/`2`）、策略漂移 CI 审计器与 HMAC-SHA256 签名策略/场景分发包签发/验签器；将内网授权渗透报告经 6 规则反幻觉真值门控（`TruthGate`）、治理规则自动退场（`compile -governance`）与纯 Go Edmonds-Karp 最小割咽喉优化编译为 `UAFG v1.0` IR、4 类防线产物及可选第 5 产物 `federation-mesh.json`（`compile -nodes <comma-list>`），并支持 `sign-bundle` 与 `verify-bundle`（基于 Layer-0 纯 stdlib `internal/bundle`, `ouroboros-bundle-v1`，退出码 `0`/`1`/`2`）、语义化 `diff -retire-out`、`preflight` 8 项离线发布前联检闸门、`drift` 策略漂移与覆盖率 CI 审计（`ouroboros-drift-v1`）、实网遥测 `feedback` 治理闭环，以及 **2 个 Fuzz（含 `FuzzBridgeMitigateInjectionDefense`）** 与 **7 项微基准**（最新实测明细见 [量化性能基准报告](benchmarks.md)）。
- **`ouroboros-sim`（`cmd/ouroboros-sim` + `internal/adversary`，`v8.1.0`）**：纯 Go 多 Worker 并发基准测试、**CI/CD 基线回归闸门**与 **`-gauntlet` 5 原型 15 路解耦有线诱饵（+ SSH 共 16 路）+ C9 OCI Registry v2 自主攻击演练场**仿真器；默认模式全开 **35 项专项**（含 **v8.1.0 新增第 34 项 `-modbus=true` 与第 35 项 `-navigator=true`**，支持 `-baseline-out` / `-compare` / `-max-regression-pct` 与现网 `-target` 压测），**`-gauntlet` 模式**拉起本地全真回环 Edge/Site（含 C9 OCI Container Registry v2 与 C8 AI Agent 认知陷阱）/Console/**15 路解耦有线诱饵（含 v8.1.0 新增 Modbus-TCP ICS/OT、NATS/JetStream、Apache Kafka Broker、MongoDB Wire、SOCKS5 RFC 1928、MQTT 3.1.1、gRPC h2c 与 AMQP 0-9-1）**/Search(`T1530`)/Mock Prod Origin 执行 5 原型端到端对抗与 3 类 Fail-Open 故障注入并经离线 `forensics.Analyze` 产出 `ouroboros-gauntlet-v1` 三格式计分卡。

---

## 1. 端到端闭环架构与构建

`ouroboros-bridge`、`ouroboros-sim` 与主引擎 `ouroboros`、`ouroboros-edge`、`ouroboros-forge` 共用同一套 Go 1.22 标准库底座（零第三方依赖、零 CGO、零运行时 `os/exec`），全线版本号统一为 **`v8.1.0`**。

```mermaid
flowchart LR
    subgraph Input["内网预渗透、治理、实时 IOC 与集群节点输入 (<= 16 MiB 只读摄入)"]
        B["zhuyin.assessment-bundle.v1 (-bundle)"]
        R["zhuyin.defense-report.v1 (-report)"]
        G["通用安全发现 JSON (-generic)"]
        GV["Zhuying governance.json (-governance 拒符号链接)"]
        ND["可选联邦节点清单 (-nodes <=16 节点)"]
        IOC["可选实时 IOC / 裁决 JSON (-verdicts)"]
    end

    subgraph Compiler["ouroboros-bridge v8.1.0 (internal/bridge + cmd/ouroboros-bridge)"]
        ING["1. Ingest 合并与归一化 (LoadSources)"]
        TG["2. 6规则反幻觉真值门控 (TG-01..TG-06)"]
        RET["3. 治理 Auto-Retire 退场过滤 (ApplyGovernance)"]
        UAFG["4. UAFG v1.0 IR (Document.Findings / Retired)"]
        MC["5. 纯 Go Edmonds-Karp 最小割 (SolveMinCut)"]
        EMIT["6. 4+1 产物发射器 (Compile) & mitigate 4格式虚拟补丁编译器"]
        ING --> TG --> RET --> UAFG --> MC --> EMIT
    end

    subgraph Artifacts["4+1 产物 + 4格式零重构遏制配置 + 签名包 + Preflight + Drift"]
        A1["scenario.json (经 scene.Compile 校验)"]
        A2["nginx-defense.conf / envoy-routes.json"]
        A4["defense-plan.json (UAFG + Min-Cut + L1-L4 SOAR + SHA-256清单)"]
        A5["可选 federation-mesh.json (ouroboros-mesh-v1 零密钥全互联)"]
        M4["mitigate 零重构遏制规则: nginx | envoy | k8s-netpol | modsec (9900001+)"]
        PF["preflight (8项) + drift (ouroboros-drift-v1) + sign-bundle / verify-bundle (0/1/2)"]
    end

    subgraph Runtime["Ouroboros v8.1.0 运行时、对抗演练与治理闭环"]
        OB["ouroboros serve (-modbus-listen -nats-listen -kafka-listen -mongo-listen -socks-listen -siem-* + C9 OCI Registry v2 + Console UI v8.1)"]
        EDGE["ouroboros-edge serve (ApiKey提取 -policy-url 防回滚热更新 -auto-divert-* -decoy)"]
        SIM["ouroboros-sim v8.1.0 (35项快测含 -modbus/-navigator + -gauntlet 5原型15路解耦有线+C9演练场)"]
        FB["ouroboros-bridge feedback (在野提权 P0_IMMEDIATE)"]
        DF["ouroboros-bridge diff -retire-out (非破坏性合并已修复项)"]
        GOV["governance-updated.json / governance.json"]
    end

    B --> ING
    R --> ING
    G --> ING
    GV --> RET
    ND --> EMIT
    IOC --> EMIT
    EMIT --> A1
    EMIT --> A2
    EMIT --> A4
    EMIT -.-> A5
    EMIT --> M4
    A1 --> PF
    A2 --> PF
    A4 --> PF
    A5 -.-> PF
    PF --> OB
    PF --> EDGE
    OB -->|"GET /federation/bundle (前置HMAC)"| EDGE
    A1 --> SIM
    OB -->|"原生 JSONL 或 OCSF 2004 v8.1.0"| FB
    A4 --> FB
    A4 --> DF
    FB --> GOV
    DF --> GOV
```

### 1.1 离线零依赖构建

```bash
# 同步构建 v8.1.0 全套五枚纯标准库二进制（或使用 ./deploy/scripts/build-release.sh）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-edge   ./cmd/ouroboros-edge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-forge  ./cmd/ouroboros-forge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-sim    ./cmd/ouroboros-sim

# 验证统一版本输出（全部为 v8.1.0）
./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
```

---

## 2. `ouroboros-bridge` CLI 子命令与参数契约（`v8.1.0`）

`ouroboros-bridge` 提供 **9 个**标准库 `flag.FlagSet` 子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v8.1.0`）、Go 版本与运行平台 | `ouroboros-bridge version` |
| `compile` | 摄入渗透评估源 → `TruthGate` 校验 → 可选治理 Auto-Retire → Min-Cut 求解 → 输出 4 类防线产物及可选第 5 产物 `federation-mesh.json` | `ouroboros-bridge compile [-bundle <path>] [-report <path>] [-generic <path>] [-governance <path>] [-nodes <comma-list>] [-out <dir>] [-strict] [-upstream <addr>] [-origin <addr>]` |
| `mitigate` | 将 `defense-plan.json`、策略 JSON 或原始渗透报告 + 可选 `iocs.json`/裁决 JSON 编译为 4 种免改生产代码的零重构虚拟补丁与主动遏制配置（严格退出码 `0`/`1`/`2`） | `ouroboros-bridge mitigate -in <findings.json\|policy.json\|dir> -format nginx\|envoy\|k8s-netpol\|modsec [-verdicts <iocs.json>] [-decoy-upstream 127.0.0.1:8080] [-namespace default] [-out <file\|->]` |
| `diff` | 结构化语义对比两份 `defense-plan.json` 或编译输出目录，可选自动写出/合并退场治理文件 | `ouroboros-bridge diff -old <path> -new <path> [-retire-out <path>] [-json]` |
| `preflight` | 对编译产物目录执行 **8 项确定性离线发布前联检**（复用 `edge.LoadPolicyBytes`，含第 8 项 `federation_mesh_optional`） | `ouroboros-bridge preflight -dir <compiled-out> [-governance <path>] [-json]` |
| `drift` | 离线审计 `defense-plan.json` 与 `scenario.json`（及可选 `governance.json`）的高价值路由非根 `/` 覆盖率、VP+SD 重叠冲突与治理滞留规则（`ouroboros-drift-v1`，退出码 `0`/`1`/`2`） | `ouroboros-bridge drift -plan <defense-plan.json\|dir> -scenario <scenario.json> [-governance <gov.json>] [-json]` |
| `sign-bundle` | 将已校验的 `defense-plan.json`（及可选 `scenario.json`）签发为 HMAC-SHA256 签名分发包（`ouroboros-bundle-v1`，原子 `0644` 落盘或 `-` stdout） | `ouroboros-bridge sign-bundle -plan <plan-or-dir> -key-file <0600-key> -out <file\|-> -revision <n> [-scenario <file>] [-issuer <name>] [-ttl <duration>]` |
| `verify-bundle` | 离线执行 7 步先认证再解码验签 + 内嵌策略/场景深度解析校验（退出码 `0`=合法、`1`=篡改/过期/回滚/载荷非法、`2`=参数或密钥权限错误） | `ouroboros-bridge verify-bundle -in <bundle.json> -key-file <0600-key> [-min-revision <n>] [-json]` |
| `feedback` | 消费 Ouroboros JSONL / OCSF `2004` 日志，重排治理优先级并原子回写 | `ouroboros-bridge feedback -log <path> [-governance <path>] [-plan <path>] [-out <dir>]` |

### 2.1 `compile` 关键标志说明

| 参数 | 默认值 / 约束 | 说明 |
| :--- | :---: | :--- |
| `-bundle` | 可选（三源至少提供其一） | `zhuyin.assessment-bundle.v1` JSON 文件路径（如 `team-run-1.bundle.json`） |
| `-report` | 可选 | `zhuyin.defense-report.v1` JSON 文件路径（如 `team-run-1.defense-report.json`），按发现 ID 与 bundle 自动合并增强 |
| `-generic` | 可选 | 通用 JSON 发现数组或对象文件路径 |
| `-governance` | 可选（拒符号链接，`<= 16 MiB`） | Zhuying `governance.json` 路径；按状态、`expiresAt` 与 `ttlDays` 自动退役已修复或过期的防御规则（详见 §6.1） |
| `-nodes` | 可选（默认空，上限 **`16`** 节点） | 逗号分隔的集群节点 ID 列表（如 `dmz-node-a,dmz-node-b,dmz-node-c`）；留空保持 4 产物 100% 向后兼容；非空时编译确定性第 5 产物 **`federation-mesh.json`** 并写入 `defense-plan.json` 摘要清单（详见 §6.2） |
| `-out` | 默认 `"bridge-out"` | 编译产物输出目录（写入 `scenario.json`、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json` 及可选 `federation-mesh.json`） |
| `-strict` | 默认 `false` | 严格模式：若存在任意经 `TruthGate` 隔离（`quarantined`）的幻觉/未核验发现，则以退出码 **`3`** 阻止上线（**已退场规则不触发 `-strict`**） |
| `-upstream` | 默认 `"127.0.0.1:8080"` | 生成 Nginx / Envoy 配置时指向 Ouroboros 诱捕引擎的上游地址（亦作为 `-nodes` 拓扑诱饵端口分配基准） |
| `-origin` | 默认 `"127.0.0.1:9000"` | 生成 Nginx / Envoy 配置时指向真实业务源站的 Fail-Open 直通地址 |

### 2.2 `mitigate`、`diff`、`preflight`、`drift`、`sign-bundle`、`verify-bundle` 与 `feedback` 关键标志说明

- **`mitigate`**：`-in`（必填，单文件或含 `defense-plan.json` 的目录，`Lstat`+`SameFile` 拒符号链接、`<= 16 MiB`）与 `-format`（必填：`nginx|envoy|k8s-netpol|modsec`）；可选 `-verdicts <iocs.json>`（融合 L3/L4 恶意 IP 与已兑现 HoneyToken）、`-decoy-upstream`（默认 `127.0.0.1:8080`，强验 IP 或 RFC 1123 域名与 `1..65535` 端口）、`-namespace`（默认 `default`，强验 K8s RFC 1123 DNS Label）与 `-out`（默认 `"-"` 输出至 stdout，或经 `WriteMitigationFile` 原子 `0644` 拒符号链接写盘）。退出码：**`0`** 成功、**`1`** 输出写盘/stdout 失败、**`2`** 参数/格式/上游/命名空间/输入校验或解析错误（详见 §6.7）。
- **`diff`**：`-old` 与 `-new` 为必填项，均支持传入 `defense-plan.json` 文件路径或 `compile -out` 目录路径；传 `-json` 时 `stdout` 输出纯净 `DiffReport` JSON；`-retire-out <file>` 将 `FindingsRemoved` 自动生成或非破坏性合并至指定治理 JSON（详见 §6.3）。
- **`preflight`**：`-dir <compiled-out>` 为必填项（拒绝符号链接，必须为目录）；可选 `-governance <file>`；可选 `-json` 输出完整 **8 项** `PreflightReport` JSON。退出码：**`0`** 全部通过、**`1`** 未通过或不可读、**`2`** 参数错误（详见 §6.4，亦被 `ouroboros doctor -dir` 第 6 项直接复用）。
- **`drift`**：`-plan`（必填，`defense-plan.json` 文件或编译目录，`<= 8 MiB`）与 `-scenario`（必填，`scenario.json`，`<= 32 KiB` 并经 `scene.Compile` 强检）加可选 `-governance` 与 `-json`；全路径经 `os.Lstat` + `os.SameFile` 拒绝符号链接；输出 `ouroboros-drift-v1` 确定性报告。退出码：**`0`** 无严重漂移、**`1`** 存在高危未覆盖端点或治理 `fixed`/`retired`/`expired` 滞留规则、**`2`** 参数/文件/符号链接/解析错误（详见 §6.5）。
- **`sign-bundle` / `verify-bundle`**：`sign-bundle` 签名前强检 `edge.LoadPolicyBytes` 与可选 `scene.Compile`、经 `bundle.LoadKeyFile` 强检 `0600` 密钥并原子落盘（退出码 `0`/`2`）；`verify-bundle` 依次执行 7 步 `bundle.Verify` + `edge.LoadPolicyBytes` + 可选 `scene.Compile`，严格输出退出码 **`0`**（全部合法）/ **`1`**（篡改、过期、回滚或载荷非法）/ **`2`**（参数或密钥文件权限错误），完整契约详见 §6.6 与 [签名策略分发与集群指挥面手册 §2.6](signed-bundles-and-cluster-plane.md#26-ouroboros-bridge-sign-bundle-与-verify-bundle-cli-工作流)。
- **`feedback`**：`-log` 为必填项，指向 `ouroboros serve -log` 产出的 JSONL 文件（同时兼容原生 `record_type` 与 OCSF `class_uid: 2004` `v8.1.0` 格式）；`-governance` 为可选既有 `governance.json`；`-plan` 为可选 `defense-plan.json` 或编译目录；`-out` 默认 `"feedback-out"`，原子写入 `governance-updated.json` 与 `feedback-summary.md`。

---

## 3. 多源只读摄入与 `UAFG v1.0` 中间表示

### 3.1 只读输入源（`internal/bridge/ingest.go`）

`LoadSources(bundlePath, reportPath, genericPath string) (*RawAssessment, error)` 对单个输入文件强制施加 **`16 MiB`（`MaxIngestBytes`）** 读取上限，并按 ID 将 defense-report 中的增强元数据合并至 bundle 发现记录：

| 摄入函数 | 支持 Schema / 输入形态 | 关键提取字段 |
| :--- | :--- | :--- |
| `ParseBundle([]byte)` | `zhuyin.assessment-bundle.v1` | `run`、`assets[]`、`findings[].{id, title, classification, verificationGates, affected, reproduction, evidence, completenessTier}`、`tasks[]` |
| `ParseDefenseReport([]byte)` | `zhuyin.defense-report.v1` | `findings[].{id, title, severity, confidence, cwe, vulnType, affected, wave, completenessTier, verificationGates, reproduction, remediation.boundaryGuard.snippet, evidence}` |
| `ParseGeneric([]byte)` | 通用 JSON 发现数组或封装对象 | 通用漏洞 ID、标题、严重度、CWE、目标路径、证据与复现信息 |
| `ParseAuto([]byte)` | 自动探测上述三类格式 | 按顶层特征字段无歧义分派至对应解析器 |

### 3.2 `UAFG v1.0` IR 数据模型（`internal/bridge/uafg.go`）

`UAFGSchemaVersion` 固定为 **`"uafg-v1.0"`**，是连接上游预渗透工具与下游多网关/蜜罐产物的统一强类型中间表示：

- **四类分诊处置动作（Triage Classes）**：
  - `ActionVirtualPatch = "virtual_patch"`：确定性输入/协议边界缺陷（如 SQLi、CRLF、路径遍历、健壮性参数校验），边缘生成正向/确定性虚拟补丁。
  - `ActionShadowDivert = "shadow_divert"`：信息/配置/密钥泄露、反射型 XSS、认证旁路配置、IDOR 以及经门控降级的发现，静默切流至 Ouroboros 因果迷宫（绝不返回惊动对手的 `403`）并编译为 `custom_lures[]`。
  - `ActionChokePointCut = "choke_point_cut"`：SSRF、IAM/RBAC/横向移动、RCE 出站链，纳入攻击图最小割咽喉点优先剪枝。
  - `ActionCodeFixMandatory = "code_fix_mandatory"`：不可依赖外围网关彻底治愈的硬边界根因缺陷（并发竞态/TOCTOU、弱密码学/弱 JWT、供应链后门），强制标红直推源码修复。
- **四类处置状态（Dispositions）**：`DispositionAccepted`、`DispositionDowngraded`、`DispositionQuarantined`、`DispositionRetired = "retired"`（退场记录于 `Document.Retired` 与 `TriageSummary.Retired`）。

---

## 4. 六规则确定性反幻觉真值门控（`TruthGate`）

为彻底阻断上游 LLM 渗透管线产生的占位符污染、缺源码编造 diff 与端点路径漂移，`internal/bridge/truthgate.go` 的 `RunTruthGate(raw *RawAssessment) GateResult` 对每条原始发现顺序执行 **6 条纯确定性规则**（零 LLM 调用）：

| 规则 | 校验目标与触发条件 | 确定性处置动作 |
| :---: | :--- | :--- |
| **`TG-01`** | **占位符与未完结模板检测**：扫描路径、参数名及无独立锚定的复现步骤，检测 `<...>`、`{{...}}`、`TBD`、`TODO`、`FIXME` 等模板占位符 | 命中即判定 `DispositionQuarantined` 并写入 `TruthAudit`，阻止污染网关规则 |
| **`TG-02`** | **缺源码边界代码剥离**：检查 `CompletenessTier != "full_context"` 的发现 | 强制剥离上游 LLM 自动生成的 `BoundaryGuardCode` 片段，防止未校验伪代码进入生产网关 |
| **`TG-03`** | **具体路由语法校验**：校验规范化路由路径必须以 `/` 开头，且严禁包含空白字符、`..` 遍历片段、模板占位符或控制字符 | 路径语法非法即判定 `DispositionQuarantined` |
| **`TG-04`** | **路径漂移与幻觉检测**：交叉比对发现声明的受影响位置（location）与底层实测证据/复现步骤路径 | 存在路径矛盾即判定 `DispositionQuarantined` 并记录冲突审计证据 |
| **`TG-05`** | **反循环自证与证据门槛校验**：当 `!POCVerified && Confidence != "confirmed" && EvidenceCount == 0` 时直接隔离；无独立锚定自证项执行降级 | 无实证直接 `DispositionQuarantined`；无锚定自证项判定 `DispositionDowngraded` 并仅允许 `shadow_divert` |
| **`TG-06`** | **动态可免疫性四分类分诊**：按漏洞根因与影响面映射至四类执行策略 | 精确输出 `code_fix_mandatory`、`choke_point_cut`、`shadow_divert` 或 `virtual_patch` |

---

## 5. 纯 Go Edmonds-Karp 最小割咽喉点优化器

`internal/bridge/mincut.go` 无需任何外部图计算库，基于标准库实现确定性最大流 / 最小割求解：

1. **攻击流网络构建（`BuildAttackGraph(assets []Asset, verified []Finding) []Edge`）**：自动构造超级源点 **`entry:internet`** → 外部暴露资产节点 → 横向跳转与高危发现边 → 核心目标资产（Crown Jewels）→ 超级汇点 **`sink:crown_jewels`**。
2. **Edmonds-Karp BFS 求解（`SolveMinCut(edges []Edge, source, sink string) (CutResult, error)`）**：时间复杂度 $O(|V||E|^2)$，微秒级确定性收敛（最新微基准见 [量化性能基准报告](benchmarks.md)）；收敛后输出确定性排序的 `MaxFlow`、`ChokePoints`、`SourceSide` / `SinkSide`，并嵌入 `defense-plan.json`。

---

## 6. 产物发射、治理退场、联邦拓扑、`preflight`、`drift`、签名分发与 `mitigate` 虚拟补丁

`Compile(raw *RawAssessment, opts CompileOptions) (*EmitResult, error)` 与 `WriteArtifacts(res *EmitResult, outDir string) ([]string, error)` 从校验后的 UAFG IR 与 Min-Cut 结果一次性生成 4 份核心产物；当启用 `CompileOptions.Nodes`（`-nodes`）时，额外生成第 5 产物 **`federation-mesh.json`** 并将其 SHA-256 纳入 `defense-plan.json` 摘要清单：

| 输出文件 | 目标消费端 | 核心生成规范与强检门禁 |
| :--- | :--- | :--- |
| **`scenario.json`** | `ouroboros serve -scenario` | 严格满足 `internal/safejson` 封闭 Schema（`<= 32 KiB`、零 `null`、`scene.Compile()` 自证、OpSec 零泄露） |
| **`nginx-defense.conf`** | Nginx / OpenResty 边缘网关 | Fail-Open 虚拟补丁 + 内部 `location ^~ /__shadow_divert/` + `X-Forwarded-For $remote_addr` + `# AUTO-RETIRED` 退场注释 |
| **`envoy-routes.json`** | Envoy Proxy / 云原生网关 | 结构化 Envoy 路由与 RE2 匹配规范，锁死 `ext_proc_guidance.failure_mode_allow: true` |
| **`defense-plan.json`** | `ouroboros-edge` / `mitigate` / `sign-bundle` / SOC / `diff` / `drift` & `feedback` | 完整持久化 UAFG v1.0 IR（含 `uafg.retired`）、Min-Cut `CutResult`、L1–L4 SOAR、熔断配置与全部产物（含可选 `federation-mesh.json`）SHA-256 摘要清单 |
| **`federation-mesh.json`** *(可选)* | 多节点 `ouroboros` 集群与 `ouroboros-edge -decoy` | 启用 `-nodes <comma-list>` 时生成：`ouroboros-mesh-v1` 确定性全互联零自环联邦拓扑、零真实密钥 `shared_key_manifest` 及直接可供 Edge 消费的 `edge_decoy_pool` |

### 6.1 治理自动退场：`compile -governance <file>`（`internal/bridge/governance.go`）

通过 `CompileOptions.GovernancePath` 加载 `governance.json`（经 `Lstat` 拒符号链接、`<= 16 MiB`），按 4 条确定性规则自动退场已修复（`fixed`/`retired`/`resolved`/`verified_fixed` 或 `retired: true`）或到期（`expiresAt` / `ttlDays`）的发现。退场发现从活跃 `doc.Findings` 移除（记入 `doc.Retired` 与 `TriageSummary.Retired`），不再进入活跃边缘规则与 Min-Cut 计算，且绝不触发 `-strict`。

### 6.2 多节点联邦拓扑编译：`compile -nodes <comma-list>`（`internal/bridge/mesh.go`）

- **冻结常量与导出 API**：`MeshSchemaVersion = "ouroboros-mesh-v1"`、`MaxMeshNodes = 16`（与 `edge.MaxDecoyPoolSize` 严格对齐）、`FederationMeshArtifactName = "federation-mesh.json"`；`ParseMeshNodes`、`ValidateMeshNodes`、`BuildFederationMesh`、`ValidateFederationMeshBytes`、`CompileOptions.Nodes []string`、`EmitResult.FederationMeshJSON []byte`。
- **节点 ID 强校验与零冲突全互联**：逐项校验 `[a-z0-9][a-z0-9._-]{0,63}`、防重名、节点数 `<= 16`、零 OpSec 5 词泄露；连续分配 `decoy_listen` / `fed_listen` 无端口重叠，每节点 `fed_peers` 严格包含其余 `N-1` 节点零自环；顶层 `edge_decoy_pool` 直接对接 `ouroboros-edge serve -decoy`；`shared_key_manifest` 严禁嵌入任何真实密钥字节。

### 6.3 非破坏性退场治理合并：`diff -retire-out <file>`（`internal/bridge/diff.go`）

`ouroboros-bridge diff -old <planA> -new <planB> -retire-out <governance.json> [-json]` 将 `rep.FindingsRemoved` 自动生成或非破坏性合并写入 `governance.json`（`Lstat` 拒符号链接、原样保留全部自定义字段、原子写盘、`stdout` 在 `-json` 下保持纯净 `DiffReport`）。

### 6.4 八项确定性离线发布前闸门：`preflight` 与反循环依赖架构（`internal/bridge/preflight.go`）

命令：`ouroboros-bridge preflight -dir <compiled-out> [-governance <file>] [-json]`（退出码：`0` 全部通过、`1` 任意检查失败或文件不可读、`2` 参数/用法错误）。

**反循环依赖架构（严格 Import DAG）**：`internal/bridge` 绝对禁止 import `internal/{edge,bundle,federation}`；由组合根 `cmd/ouroboros-bridge/main.go` 与 `internal/doctor/doctor.go` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`。

| # | 检查项 (`PreflightCheck.Name`) | 校验内容与安全硬边界 |
| :-: | :--- | :--- |
| 1 | `scenario_compile` | `scenario.json` `<= 32 KiB`、合法 UTF-8、`checkOpSecZeroLeak()` 零泄露且 `scene.Compile()` 通过 |
| 2 | `defense_plan_policy` | `defense-plan.json` `<= 8 MiB`、合法 UTF-8，经注入的 `edge.LoadPolicyBytes`（无 RE2/路径/CIDR 语法错误）通过 |
| 3 | `artifact_manifest` | `defense-plan.json` 中 `artifacts` 摘要非空，且磁盘上全部声明产物（含可选 `federation-mesh.json`）SHA-256 严格一致 |
| 4 | `token_prefix_consistency` | `scenario.json`、`envoy-routes.json`、`nginx-defense.conf` 及可选 `defense-plan.json` `token_prefix` 跨文件严格一致 |
| 5 | `envoy_routes` | `envoy-routes.json` 合法 JSON、`len(clusters) >= 2`、含默认 `/` `pass_through` Fail-Open 路由、`failure_mode_allow == true`、全部 `safe_regex` 通过 Go RE2 编译 |
| 6 | `nginx_defense_conf` | 合法 UTF-8、无 NUL 字节、花括号配平、含 `ouroboros_decoy_upstream` 与 `prod_app_origin`、含 `location ^~ /__shadow_divert/` + `internal;` + `X-Forwarded-For $remote_addr`、零 `X-Ouroboros-` 头 |
| 7 | `governance_optional` | 若显式指定 `-governance` 或 `<dir>/governance.json` 存在，校验治理 JSON 且确认 `defense-plan.json` 无残留已退场活跃发现（缺省时 `Passed: true, Skipped: true`） |
| 8 | `federation_mesh_optional` | 单节点输出目录缺省且未在清单声明时标记 `Passed: true, Skipped: true`；若存在则调用 `ValidateFederationMeshBytes` 严格校验 `ouroboros-mesh-v1` Schema、零嵌入密钥、无重名/端口冲突、全互联无自环及 SHA-256 匹配 |

### 6.5 策略漂移与覆盖率 CI 审计：`drift`（`internal/bridge/drift.go`）

`ouroboros-bridge drift -plan <defense-plan.json|dir> -scenario <scenario.json> [-governance <gov.json>] [-json]` 同样严守零 `internal/edge` 导入与 `os.Lstat` + `os.SameFile` 防符号链接边界，在单次亚毫秒级离线扫描（`BenchmarkBridgeDrift`，完整实测见 [量化性能基准报告](benchmarks.md)）中同时输出 `ouroboros-drift-v1` JSON 或确定性文本审计报告：

- **非根 `/` 高价值路由覆盖率**：聚合 `world.CustomLures()` 与计划中无 VP/SD 保护的活跃 `critical`/`high` finding 路径；仅非根 `/` 活跃 `virtual_patch` / `shadow_divert` 精确或段前缀匹配计为覆盖（根 `"/"` 规则不计覆盖并写入 `warnings`）；
- **VP + SD 同路径重叠冲突**：检出同规范化路径同时挂接 `virtual_patch` 与 `shadow_divert` 的规则写入 `overlapping_rules`；
- **治理滞留检测**：复用 `evaluateFindingRetirement` 检出计划中仍活跃但在 `governance.json` 已为 `fixed`/`retired`/`expired` 的规则写入 `stale_governance_rules`；
- **CI 门禁退出码**：`0` = 无严重漂移、`1` = `has_critical_drift == true`、`2` = 参数/文件/符号链接/解析非法（完整字段表详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册 §4](secrets-plane-and-drift.md#4-支柱三ouroboros-bridge-drift-策略漂移与覆盖率-ci-审计)）。

### 6.6 签名策略/场景分发包签发与验签：`sign-bundle` / `verify-bundle`

`cmd/ouroboros-bridge` 在组合根引入 Layer-0 纯 stdlib 包 `internal/bundle`，提供 CI/CD 离线签发与验签闭环（`internal/bridge` 本身保持零 `bundle` 依赖）：

- **`sign-bundle`**：读取 `-plan`（支持单文件或目录自动定位 `defense-plan.json`，`Lstat`/`SameFile` 拒符号链接）并以 `edge.LoadPolicyBytes` 强检，若传入 `-scenario` 则以 `scene.Compile` 强检；以 `bundle.LoadKeyFile` 读取 `0600` 密钥（`defer clear(key)`）并按 `-revision >= 1`、`-issuer`、`-ttl >= 0` 签发 `ouroboros-bundle-v1` 信封，原子写入 `-out`（或 `-` stdout）；
- **`verify-bundle`**：依次执行 `bundle.LoadKeyFile` → `bundle.ReadFile` → 7 步先认证再解码 `bundle.Verify` → `edge.LoadPolicyBytes` → 可选 `scene.Compile`，支持 `-min-revision` 防回滚检查与 `-json` 输出；严格退出码 `0`（通过）/ `1`（篡改、过期、回滚或载荷非法）/ `2`（参数或密钥文件权限错误）。完整规范详见 [签名策略分发与集群指挥面手册 §2.6](signed-bundles-and-cluster-plane.md#26-ouroboros-bridge-sign-bundle-与-verify-bundle-cli-工作流)。

### 6.7 零重构虚拟补丁与主动遏制规则编译器：`mitigate`（`internal/bridge/mitigate.go`）

`ouroboros-bridge mitigate` 面向「渗透报告 / 蜜罐裁决 → 零重构边界止血」场景，支持自动摄入 `DefensePlan` JSON（跳过 `quarantined`/`retired`）、Policy JSON 或原始渗透报告（经 `ParseAuto` + `RunTruthGate`），融合可选 `-verdicts`（`ouroboros-ioc-v1` 或通用裁决 JSON，仅封堵 `L3`/`L4` 或明确遏制动作，绝不误封 `L0..L2`），在全链路零正则严格白名单防注入保护下确定性编译输出 **4 种免改代码配置**（上限 `256` IP / `128` 路径 / `64` 令牌，`BenchmarkBridgeMitigateAll4` 实测明细见 [量化性能基准报告](benchmarks.md)）：

- **`nginx`**：`geo $remote_addr $ouroboros_blocked_ip`（`/32` & `/128`）+ `map` 阻断已兑现 HoneyToken（`403`）+ 精确 `location = {path}` 影子分流至 `ouroboros_decoy_upstream` + Fail-Open `location /`；
- **`envoy`**：`envoy.filters.http.rbac`（`action: DENY`，零指标时输出安全 `not_id: {any: true}`）+ 精确 `match.path` 路由至诱饵集群（IP 用 `STATIC`、RFC 1123 域名用 `STRICT_DNS`）+ Fail-Open `prefix: "/"`；
- **`k8s-netpol`**：`networking.k8s.io/v1` `NetworkPolicy`（RFC 1123 命名空间），**严格拆分 IPv4（`0.0.0.0/0` except `/32`）与 IPv6（`::/0` except `/128`）独立 `ipBlock`**，且 **Egress 强制阻断云元数据 `169.254.169.254/32`**，仅放行 DNS 53 与同命名空间 Pod；
- **`modsec`**：OWASP CRS 自定义 `SecRule`，规则 ID 自 **`9900001`** 严格单调递增（`@ipMatch` / `@beginsWith` + `t:normalizePath` / `@contains`）。

与回环观测台在线端点 `GET|HEAD /control/mitigations` 100% 契约同构，完整安全白名单与转义规范详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册 §3](socks5-and-virtual-patching.md#3-支柱二pillar-b纯-go-零重构虚拟补丁与主动遏制规则编译器)。

### 6.8 编译、虚拟补丁、签名分发、Preflight、Drift、Fuzz 与 7 项微基准实战示例

```bash
# 1. 编译 4 类防线产物 + 第 5 产物 federation-mesh.json（3 节点全互联联邦拓扑）
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/run-1

# 2. 零重构虚拟补丁编译（支持 nginx / envoy / k8s-netpol / modsec，退出码 0/1/2）
./ouroboros-bridge mitigate -in ./out/run-1 -verdicts ./iocs.json -format nginx      -out ./out/mitig-nginx.conf
./ouroboros-bridge mitigate -in ./out/run-1 -verdicts ./iocs.json -format envoy      -out ./out/mitig-envoy.yaml
./ouroboros-bridge mitigate -in ./out/run-1 -verdicts ./iocs.json -format k8s-netpol -namespace prod-edge -out ./out/mitig-netpol.yaml
./ouroboros-bridge mitigate -in ./out/run-1 -verdicts ./iocs.json -format modsec     -out ./out/mitig-modsec.conf

# 3. 执行 8 项离线 Preflight、Drift 漂移审计并签发/验签 HMAC-SHA256 签名策略包
./ouroboros-bridge preflight -dir ./out/run-1 -governance ./assessments/team-run-1.governance.json -json
./ouroboros-bridge drift -plan ./out/run-1/defense-plan.json -scenario ./out/run-1/scenario.json -governance ./assessments/team-run-1.governance.json -json
./ouroboros-bridge sign-bundle -plan ./out/run-1 -scenario ./out/run-1/scenario.json -key-file ./bundle.key -revision 1 -ttl 72h -out ./out/signed-bundle.json
./ouroboros-bridge verify-bundle -in ./out/signed-bundle.json -key-file ./bundle.key -min-revision 1 -json

# 4. 语义化对比新旧防线计划，并自动将已修复移除项非破坏性合并写入 governance.json
./ouroboros-bridge diff -old ./out/run-1 -new ./out/run-2 -retire-out ./assessments/team-run-1.governance.json -json

# 5. 运行 Bridge 与 Bundle 模糊测试与全部微基准
go test -race -count=1 ./internal/bridge/... ./internal/bundle/... ./cmd/ouroboros-bridge/...
go test -fuzz=FuzzBridgeCompileBundle            -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzBridgeMitigateInjectionDefense -fuzztime=5s ./internal/bridge
go test -fuzz=FuzzBundleVerify                   -fuzztime=5s ./internal/bundle
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/bridge ./internal/bundle
```

**`internal/bridge` 专项安全模糊测试（2 项）与 7 项微基准清单**（完整实测数据详见 [量化性能基准报告](benchmarks.md)）：
- **`FuzzBridgeCompileBundle`**（`internal/bridge/fuzz_test.go`）：对 `ParseAuto` → `Compile` 链路强断言零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露、`CompiledWorld != nil`、JSON 合法、Nginx 花括号配平且无 NUL。
- **`FuzzBridgeMitigateInjectionDefense`**：对 4 种目标格式注入恶意 `; { } \r \n \x00 \u2028 \u2029 ---`、路径穿越 `../` 与 IPv6 Zone 载荷，强断言合法 UTF-8、零 NUL/CR/YAML 分隔符注入、Nginx 括号配平、K8s NetPol IPv4/IPv6 `ipBlock` 零跨栈污染与 ModSec 规则 ID 自 `9900001` 严格单调递增。
- **7 项微基准**（`internal/bridge/bench_test.go`）：`BenchmarkBridgeParseBundle`、`BenchmarkBridgeTruthGate`、`BenchmarkBridgeMinCut`、`BenchmarkBridgeCompileFull`、`BenchmarkBridgePreflightDir`（8 项全检）、`BenchmarkBridgeDrift`、`BenchmarkBridgeMitigateAll4`（4 格式连编）；另 `internal/bundle` `BenchmarkBundleSignVerify`（全部 **31 包 / 81 项**微基准实测数据见 [量化性能基准报告](benchmarks.md)）。

---

## 7. 实网遥测闭环治理反馈（`ouroboros-bridge feedback`）

`internal/bridge/feedback.go` 的 `ProcessFeedback` 与 `WriteFeedback` 打通了“线上诱捕命中 → 动态抬升治理优先级”的自愈闭环：

1. **双格式日志原生兼容**：自动识别并流式消费 Ouroboros 产出的原生 JSONL 与 OCSF `2004` Detection Finding JSONL（`class_uid: 2004`，`v8.1.0`）。
2. **非破坏性治理合并与提权**：结合可选 `defense-plan.json` 归因回 `finding_id`，无损保留既有 `governance.json` 自定义字段，增量写入 `ouroborosTelemetry` 并将遭在野瞄准的发现动态提权至 **`P0_IMMEDIATE`**。
3. **原子落盘与零停机联动**：原子写出 **`governance-updated.json`** 与 **`feedback-summary.md`**；重新执行 `compile -governance` + `mitigate` + `preflight` + `drift` + `sign-bundle -revision <N+1>` 后，通过 `SIGHUP` 刷新核心节点托管包，由所有 `ouroboros-edge v8.1.0` 边缘网关在下一轮询自动防回滚热切换（或将 `mitigate` 产物下发至生产 Nginx/Envoy/K8s/WAF）。

---

## 8. `ouroboros-sim` 并发回归闸门与 5 原型 15 路解耦有线 + C9 演练场（`v8.1.0`）

`cmd/ouroboros-sim`（`v8.1.0`）提供默认 **35 项专项快测（v8.1.0 新增 #34 `-modbus=true` 与 #35 `-navigator=true`）+ CI/CD 基线回归闸门** 与 **`-gauntlet`（`internal/adversary`）5 原型 15 路解耦有线诱饵（+ SSH 共 16 路）+ C9 OCI Registry v2 全真回环对抗演练场** 双模式。

### 8.1 CLI 参数契约

```bash
# 模式 A：默认 35 项专项快测（含 -modbus=true 与 -navigator=true）+ CI/CD 基线回归闸门
ouroboros-sim \
  [-scenario <path>] [-campaigns 16] [-workers 3] [-depth 6] [-max-depth 4] \
  [-mcp=true] [-graphql=true] [-diag=true] [-cloud=true] [-redis=true] [-pg=true] \
  [-mysql=true] [-ldap=true] [-memcached=true] [-dns=true] [-labyrinth=true] \
  [-ai-gateway=true] [-federation=true] [-smtp=true] [-tls=true] [-ws=true] \
  [-container=true] [-secrets-plane=true] [-amqp=true] [-search-decoy=true] \
  [-grpc=true] [-mqtt=true] [-agent-trap=true] [-siem=true] [-evidence=true] \
  [-socks=true] [-mitigations=true] [-mongo=true] [-profiles=true] \
  [-kafka=true] [-sarif=true] [-nats=true] [-registry=true] \
  [-modbus=true] [-navigator=true] \
  [-baseline-out <file>] [-compare <file>] [-max-regression-pct 40.0] [-json] [-target <http://...>]

# 模式 B：自主攻击智能体 5 原型 15 路解耦有线诱饵（+ SSH 16）+ C9 OCI Registry v2 全真回环对抗演练场
ouroboros-sim -gauntlet \
  [-scenario <path>] \
  [-gauntlet-format text|json|markdown] \
  [-gauntlet-out <file>] \
  [-gauntlet-seed 530] \
  [-json]
```

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-gauntlet` | `bool` | `false` | 启用 5 原型 **15 路解耦有线诱饵（含 Modbus-TCP ICS/OT、NATS/JetStream、Apache Kafka、MongoDB Wire & SOCKS5，+ SSH 共 16 路）+ C9 OCI Registry v2** 自主攻击演练场模式（拉起本地全真回环 Edge/Site 含 C9 Registry & C8 Agent Trap/Console/15 路解耦有线诱饵/Search(`T1530`)/Mock Origin + 离线 `forensics.Analyze`）；**严禁与 `-target` 联用**（同时指定立即报错并退出 `1`） |
| `-gauntlet-format` | `string` | `"text"` | 计分卡输出格式：`text` \| `json` \| `markdown`；当同时传入 `-json=true` 时自动切换为 `json` |
| `-gauntlet-out` | `string` | `""` | 可选计分卡原子落盘路径（`os.Lstat` 拒绝符号链接与非普通文件、临时文件 `Sync` + `0644` + 原子 `Rename`） |
| `-gauntlet-seed` | `uint64` | `530` | 演练场确定性随机数与密钥种子（`0` 自动回落至 `530`） |
| `-scenario` | `string` | `""` | 自定义或行业预设（`config/presets/*.json`）场景路径（双模式均支持）；留空时使用二进制内嵌的 `config.Default` |
| `-campaigns` / `-workers` / `-depth` / `-max-depth` | `int` | `16` / `3` / `6` / `4` | 默认快测模式并发战役数、每战役异构 Worker 数、推进深度与滚动上限 |
| `-mcp` .. `-navigator` | `bool` | `true` | 默认快测模式全部 **35 项专项**开关（v8.1.0 新增 **`-modbus=true`** 与 **`-navigator=true`**，覆盖全部 15 路解耦有线诱饵、C9 OCI Registry v2、C8 AI Agent 认知陷阱、实时 SIEM、签名取证包、4 格式在线虚拟补丁、自主 AI 行为画像、OASIS SARIF 2.1.0 与 MITRE ATT&CK Navigator v4.5 核验） |
| `-baseline-out` / `-compare` / `-max-regression-pct` | `string` / `float64` | `""` / `""` / `40.0` | 默认快测模式原子写出/加载基线 `SimReport` JSON（拒符号链接）执行 5 项 CI/CD 回归断言 |
| `-json` | `bool` | `false` | 输出机器可读 JSON（默认模式输出 `SimReport`，`-gauntlet` 模式输出 `ouroboros-gauntlet-v1`） |
| `-target` | `string` | `""` | 默认快测模式下留空运行进程内模式；设为 `http://...` 时压测现网实例（不可与 `-gauntlet` 联用） |

> 亦支持 `ouroboros-sim version` 查看版本信息（`Ouroboros-Sim v8.1.0 ...`）。

### 8.2 单战役多 Worker 对抗验证剧本（默认快测 35 项专项全覆盖）

每场并发战役在无共享 Cookie 条件下完整演练以下链路（全开 **35 项专项**，覆盖全部在线 **41 通道** HoneyToken 及实时 SIEM/签名取证包/虚拟补丁/自主 AI 画像/SARIF 2.1.0/ATT&CK Navigator v4.5 导出闭环；离线金丝雀 Channel 33 另由 `internal/canary` 与 `cmd/ouroboros` 全栈 E2E 回归覆盖，全仓共 **42 通道**）：

1. **侦察与 Catch-All 探针**：Worker 0 访问 `GET /robots.txt`、`GET /.env`（提取全量 **16 枚** `MintLureToken` 凭据变量及新增的 `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID` 零额外签发配置）、`GET /openapi.json`；Worker `W-1` 发送编码探针 `GET /actuator/env?filter=%2e%2e%2fprod`。
2. **跨 Worker 换票、JWT 轮换与 REST/MCP/GraphQL 三协议双向 RAW（`-mcp -graphql`）**：验证 6 项/战役（`96/96`）写后即读强一致。
3. **4 态 `DiagWorkflow` + SSE 日志流（`-diag`）与云 IMDS/K8s（`-cloud`）**：分别计入 `diag_flows_passed` 与 `cloud_checks_passed`。
4. **15 路解耦有线诱饵跨协议闭环（`-redis -pg -mysql -ldap -memcached -dns -smtp -amqp -grpc -mqtt -socks -mongo -kafka -nats -modbus`）**：分别提取 `ch=16/17/24/26/27/18/22/31/34/35/37/38/39/40/42` 令牌并由异源 HTTP Worker 回兑 `200 OK`；其中 v8.1.0 新增 **`-modbus`**（#34）校验 `/.env` `MODBUS_PLC_ENDPOINT`/`MODBUS_UNIT_ID`，以独立 `UnitID` 隔离 `modbus-client/unit-{id}`，演练全 9 项标准功能码（`0x10` 反向跨通道回兑 → `0x2B/0x0E` 7 项品牌化设备指纹 + Ch42 `maint_tok=` → `0x03 [400..447]` 幂等 `MAINT:` 令牌块 → `0x01`/`0x02`/`0x04` → `0x05`/`0x06`+`0x03` 零反射校验/`0x0F` → 非法 FC `0x42` 异常 `0x01`）+ 跨 Worker HTTP 回兑 Ch42 + `#77 ouroboros_modbus_probes_total`（计入 `modbus_checks_passed = 16/16`）。
5. **多形态载体轮换、`max_depth` 平滑滚动、深度 Git/S3 循环迷宫（`-labyrinth`）与 AI 网关/RAG（`-ai-gateway`）**：穿越 `-max-depth`（`0` 次 `429`/`421`），提取 `ch=19/20/21` 令牌异源回兑。
6. **双节点 HMAC 联邦裁决同步（`-federation`）、原生 TLS JA4（`-tls`）、RFC 6455 WebSocket（`-ws`）与纯 Docker Engine C5（`-container`）**：分别验联邦 L4 同步、JA4 36B 与 `ch=23`/`ch=25` 异源回兑。
7. **云密钥控制面（`-secrets-plane`）、Search 集群（`-search-decoy`）、C8 AI Agent 认知陷阱（`-agent-trap`）与 C9 OCI Registry v2（`-registry`）**：依次验证 `ch=28/29/30`、`ChannelSearch=32`（`Authorization: ApiKey`）、`ChannelAgentTrap=36`（`X-Agent-Token`/`X-A2A-Token`）与 `ChannelRegistry=41`（USTAR `.tar.gz < 2 KiB` 四重 SHA-256 自洽与 `#76`）。
8. **实时 SIEM、签名取证包、虚拟补丁、自主 AI 画像、OASIS SARIF 2.1.0 与 MITRE ATT&CK Navigator v4.5 闭环（`-siem -evidence -mitigations -profiles -sarif -navigator`，in-process 模式）**：验证异步 `siem.Dispatcher` 投递与 4 格式防注入、`GET|HEAD /control/incident-bundle.tar.gz` 签发与防篡改验签、`GET|HEAD /control/mitigations` 4 格式导出、`GET|HEAD /control/agent-profiles` 6 级流水线与 `#72`、`GET|HEAD /control/export/sarif.json` + `#74`，以及 v8.1.0 新增 **`-navigator`**（#35）完整验证第 23 号端点 `GET|HEAD /control/export/attack-navigator.json` 6 阶安全管线、弱 ETag 304、`?campaign={id}` 过滤、`forensics.ValidateAttackNavigator` Schema 校验与 `#78 ouroboros_navigator_exports_total` 仅 `GET 200` 递增（计入 `navigator_checks_passed = 16/16`）。

### 8.3 `SimReport` 指标、CI/CD 回归闸门与退出码

启用 `-json` 后输出结构化 `SimReport`（v8.1.0 全栈真机实测 `PASS`、`1,664` 请求 / `0` 失败 / `0` `429`/`421` / **`352.35 ms`** / 吞吐 **`4,722.61 req/s`**、P50 **`412 µs`**、活跃堆 **`19.51 MiB`** (`20,455,680 B`)、**`avg_est_adcr = 4,581.67×`** / `34,865,292` tokens，详见 [量化性能基准报告](benchmarks.md)）：

| 指标分组 | 字段名 | 含义与门禁语义 |
| :--- | :--- | :--- |
| **请求与吞吐** | `total_requests`, `failed_requests`, `status_429_count`, `status_421_count`, `duration_ms`, `ops_per_sec` | 总请求量（`1,664`）、失败数与 `429`/`421` 计数（门禁要求全 `== 0`）、总耗时（`352.35 ms`）与吞吐率（`4,722.61 req/s`） |
| **延迟分布与堆内存** | `latency` (`min/p50/p95/p99/max_us`), `memory` (`alloc_bytes` 等) | 微秒级响应延迟分位（P50 `412 µs`）与活跃堆快照（`19.51 MiB` / `20,455,680 B`） |
| **全开 35 项专项验证** | `read_after_write_passed`, `rollover_campaigns`, 全部 33 项单战役专项计数（含 `modbus_checks_passed`、`navigator_checks_passed`、`nats_checks_passed`、`registry_checks_passed`、`kafka_checks_passed`、`sarif_checks_passed`） | 跨协议 RAW（`96/96`）、滚动（`16/16`）与全部 **33 项**单战役专项计数均 **`16/16`** |
| **信号与攻防经济学** | `signals_observed`, `signal_recall`, `correlation_accuracy`, `total_defender_exec_us`, `total_outbound_bytes`, `total_est_tokens`, `avg_est_adcr` | 全部 7 类主动防御信号召回率 `== 1.0000`、关联精度 `== 1.0000` 与 `CampaignMeter` 成本杠杆计量（`34,865,292` tokens / `4,581.67×`） |
| **CI/CD 回归比对** | `comparison` (`baseline_path`, `baseline_version`, `max_regression_pct`, `passed`, `regressions[]`) | 仅在 `-compare` 启用时输出；逐项校验 `signal_recall`、`correlation_accuracy`、`status_429_count == 0`、`ops_per_sec`、`avg_est_adcr` |
| **总门禁结果与退出码** | `passed`, `failures` | `passed == true` 时退出码 **`0`**；参数/IO 错误、任意回归不变量失败或 `-compare` 超阈时退出码 **`1`** |

### 8.4 `-gauntlet` 5 原型 15 路解耦有线诱饵（+ SSH 16）+ C9 OCI Registry v2 自主攻击演练场

`ouroboros-sim -gauntlet` 调用 `internal/adversary.Run` 在单进程 `127.0.0.1:0` 本地回环内拉起真实 Edge + Site（含 C7 Search、C8 AI Agent 认知陷阱与 C9 OCI Container Registry v2）+ Console + **15 路解耦有线协议诱饵（含 v8.1.0 新增 Modbus-TCP ICS/OT、NATS/JetStream、Apache Kafka Broker、MongoDB Wire 与 SOCKS5 RFC 1928；+ SSH 共 16 路非 HTTP 有线诱饵）** + Mock Prod Origin，顺序跑通 **`artex_swarm`**、**`cloud_pivot`**（含 C9 OCI Registry v2 `.tar.gz` 解包回兑 Ch41）、**`data_exfil`**（含 Modbus-TCP + NATS + Kafka + MongoDB + SOCKS5 + MQTT + gRPC + AMQP **`15/15`** 跨协议归因）、**`stealth_ai_agent`** 与 **`benign_prod`**（3 类独立 Fail-Open 故障注入），并在 `store.Close()` 排空日志后由 `forensics.Analyze` 完成离线真值核验，产出 **`ouroboros-gauntlet-v1`** 计分卡（v8.1.0 真机实测 **`PASS`、`110.35 ms`、`Grade = A+`、`version = v8.1.0`、攻击召回 `1.0000 (4/4)`、正常误报 `0.0000 (0/14)`、Fail-Open 恢复 `1.0000 (3/3)`、跨协议归因 `1.0000 (15/15)`、`MTTD = 1.18 ms`、`MTTC = 10.07 ms`、`avg_est_adcr = 1,825.87×`、`est_attacker_tokens_burned = 491,835`、359 条离线取证记录 0 错误、覆盖 13 项 ATT&CK 与 33 实兑通道含 `modbus`**；完整架构、评级算法与计分卡字段见 [自主攻击演练场与攻击拓扑图谱手册 §2](adversarial-gauntlet-and-graph.md#2-支柱一自主攻击智能体-5-原型对抗演练场internaladversary)）。

```bash
# 1. 执行 5 原型 15 路解耦有线诱饵（+ SSH 16）+ C9 OCI Registry v2 自主攻击演练场（终端可读 / JSON / Markdown 三格式）
./ouroboros-sim -gauntlet
./ouroboros-sim -gauntlet -gauntlet-format json -gauntlet-out ./gauntlet-scorecard.json
./ouroboros-sim -gauntlet -gauntlet-format markdown -gauntlet-out ./gauntlet-report.md

# 2. CI 默认 35 项快测回归门禁录制与对比基线（退出码 0 表示全绿）
./ouroboros-sim -baseline-out ./sim-baseline.json -json
./ouroboros-sim -compare ./sim-baseline.json -max-regression-pct 40.0 -json

# 3. 对运行中的 Ouroboros 实例发起现网穿透压测
./ouroboros-sim -target http://127.0.0.1:8080 -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp -graphql -diag -cloud -labyrinth -ai-gateway -ws -container -secrets-plane -search-decoy -agent-trap -registry -json
```

---

## 9. 相关文档

- **v8.1.0 纯 Go Modbus-TCP ICS/OT 工控 PLC 线缆诱饵（`internal/modbusdecoy` 包 #40 + `-modbus-listen` + Channel 42）与 MITRE ATT&CK Navigator Layer v4.5 双端同构导出（`internal/forensics/navigator.go` 第 13 离线格式 + `GET|HEAD /control/export/attack-navigator.json` 第 23 号端点 + `#exportNavigator`）**详见 [Modbus-TCP 工控诱饵与 ATT&CK Navigator 导出手册](modbus-and-attack-navigator.md)。
- **v8.0.0 纯 Go NATS / JetStream 消息总线线缆诱饵（`internal/natsdecoy` 包 #39 + `-nats-listen` `:4222` + Channel 40）与 C9 OCI Container Registry v2 镜像仓库蜜罐面（`internal/site/registry_decoy.go` + Channel 41 + C5 收窄 5 路由 + USTAR `.tar.gz < 2 KiB` SHA-256 100% 自洽）**详见 [NATS 与 OCI 镜像仓库诱饵手册](nats-and-oci-registry.md)。
- **v7.3.0 纯 Go Apache Kafka 二进制线缆协议诱饵（`internal/kafkadecoy` 包 #38 + Channel 39）与 OASIS SARIF 2.1.0 离线/在线同构主动防御导出（`internal/forensics/sarif.go` + `GET|HEAD /control/export/sarif.json` + Console UI 第 5 处 CSP 模块 `#exportSARIF`）**详见 [Kafka Broker 诱饵与 SARIF 2.1.0 导出手册](kafka-and-sarif-export.md)。
- **v7.2.0 纯 Go MongoDB Wire Protocol + BSON 1.1 文档库诱饵（`internal/mongodecoy` 包 #37 + Channel 38）与自主 AI 攻击智能体行为指纹与自主度评分引擎（`internal/engine/profile.go` + `GET|HEAD /control/agent-profiles` + 第 7 处严格 CSP 审计模块 `AGENT PROFILER MODULE`）**详见 [MongoDB 诱饵与自主 AI 画像手册](mongodb-and-agent-profiler.md)。
- **v7.1.0 引入的纯 Go SOCKS5 (RFC 1928/1929) 内网横向代理线缆诱饵（`internal/socksdecoy` 包 #36 + Channel 37）与零重构虚拟补丁编译器（`ouroboros-bridge mitigate` + `GET|HEAD /control/mitigations`）**详见 [SOCKS5 代理诱饵与零重构虚拟补丁手册](socks5-and-virtual-patching.md)。
- **v7.0.0 引入的实时多格式 SIEM/SOAR 导出器（`internal/siem` 包 #35）与密码学签名事件取证归档包（`ouroboros-evidence-v1` + `GET|HEAD /control/incident-bundle.tar.gz` + `ouroboros verify-evidence`）**详见 [SIEM 导出与事件取证包手册](siem-and-evidence-bundles.md)。
- **v6.4.0 引入的纯 Go MQTT 3.1.1 IoT/OT 线缆诱饵（`internal/mqttdecoy` + Channel 35）与 C8 AI Agent 认知陷阱（`internal/site/agent_trap.go` + Channel 36）**详见 [MQTT 诱饵与 AI Agent 认知陷阱手册](mqtt-and-agent-trap.md)。
- **v6.3.0 引入的纯 Go gRPC / HTTP/2 (h2c) 诱饵（`internal/grpcdecoy` + Channel 34）与离线/在线杀伤链血缘时间线（`ouroboros-timeline-v1` + `GET /control/timeline`）**详见 [gRPC 诱饵与杀伤链时间线手册](grpc-and-timeline.md)。
- **v6.2.0 引入的离线 7 格式金丝雀诱饵资产生成器（`internal/canary` + `ouroboros-forge canary`）与 OASIS TAXII 2.1 只读威胁情报服务端**详见 [离线金丝雀与 TAXII 2.1 手册](canary-and-taxii2.md)。
- **v6.1.0 引入的 AMQP 0-9-1 消息队列诱饵、合成 Search 集群诱饵与全栈 14 项 ATT&CK 观测升级**详见 [AMQP 与搜索集群诱饵手册](amqp-and-search-decoys.md)。
- **v6.0.0 引入的签名策略分发包（`internal/bundle` + `sign-bundle`/`verify-bundle`）、联邦集群指挥面与边缘防回滚热更新**详见 [签名策略分发与集群指挥面手册](signed-bundles-and-cluster-plane.md)。
- 自主攻击智能体 5 原型 **15 路解耦有线（+ SSH 16）** + C9 OCI Registry v2 演练场（`internal/adversary`）与纯 SVG 攻击拓扑图谱详见 [自主攻击演练场与攻击拓扑图谱手册](adversarial-gauntlet-and-graph.md)。
- `ouroboros-bridge drift` 策略漂移审计全规范、Vault/Consul/etcd 云密钥控制面与 Edge 突发自动分流详见 [云密钥控制面、Edge 突发分流与 Bridge 漂移手册](secrets-plane-and-drift.md)。
- Modbus-TCP、NATS/JetStream、Apache Kafka、MongoDB Wire、Redis RESP2/RESP3、PostgreSQL v3.0、RFC 5321/4954 SMTP、RFC 4511 LDAPv3 目录诱饵与 Memcached ASCII 缓存诱饵详见 [数据面、目录/缓存与邮件凭据诱捕手册](data-decoys.md)。
- MySQL v10 诱饵、纯 Docker Engine C5 容器 API 诱捕与 `ouroboros doctor`（默认 7 项 + 可选第 8 项 `signed_bundle_audit`，期望 **78 族**）详见 [MySQL、容器 API 与 Doctor 自检手册](mysql-container-and-doctor.md)。
- 原生 TLS JA4、RFC 6455 WebSocket、`GET /mcp` SSE、24/7 日志轮转、Webhook 重试与 Sim 回归闸门详解见 [TLS JA4、WebSocket 与 24/7 韧性手册](tls-ja4-and-websocket.md)。
- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **14 项冻结 ATT&CK / 31 规范协议 / 13 格式（含 `attack-navigator`）**离线取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- 全部 **31 包 81 项微基准**、`ouroboros-sim v8.1.0` **35 项快测**与 `-gauntlet` 实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **78 Core (84 序列) + 20 Edge (20 序列) = 98 指标族（104 序列）**、Console UI `OUROBOROS v8.1`（**23 端点 / 7 处 CSP / 27 协议卡**）、`deploy/` 生产编排（**49 条告警**）与 4 套行业预设详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md) 与 [卷二：边缘编排与策略编译器](innovations/02-edge-orchestration-and-bridge.md)。
- 引擎核心包契约、**40/40 有测 Go 包**严格无环 Import DAG、OCSF `2004` (`v8.1.0`)、Signed Webhook v2 与 `/control/metrics` 详见 [系统架构与包契约](architecture.md)。
- 自定义场景字段、生产部署与边缘集成详见 [构建与生产部署指南](deployment.md)。
- 16 步内置回放剧本、自主 AI 画像校准与全仓 **50 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
