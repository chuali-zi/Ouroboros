# Ouroboros v4.1.0 Bridge 策略编译器与 Sim 回归仿真指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面与邮件凭据诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [Fail-Open 边缘代理](edge-proxy.md) · [离线场景编译器](forge.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [核心技术创新总纲](innovations/README.md) · [全景技术调研百科](landscape/README.md)

本文档为 **Ouroboros v4.1.0** 的两大纯 Go 1.22 零依赖工程组件提供完整的技术规格与运维手册：
- **`ouroboros-bridge`（`cmd/ouroboros-bridge` + `internal/bridge`，`v4.1.0`）**：预渗透到动态防御策略编译器（Pre-Pentest-to-Dynamic-Defense Compiler），将内网授权渗透报告经 6 规则反幻觉真值门控（`TruthGate`）、治理规则自动退场（`compile -governance`）与纯 Go Edmonds-Karp 最小割咽喉优化编译为 `UAFG v1.0` IR、4 类防线产物及 **v4.1.0 可选第 5 产物 `federation-mesh.json`（`compile -nodes <comma-list>`，零密钥全互联联邦拓扑 + `edge_decoy_pool`）**，可直接驱动 `ouroboros-edge v4.1.0` 多诱饵一致性哈希池与零停机热重载，并提供语义化 `diff -retire-out`、**`preflight` 8 项离线发布前联检闸门（新增第 8 项 `federation_mesh_optional`）**、实网遥测 `feedback` 治理闭环，以及原生模糊测试 `FuzzBridgeCompileBundle` 与 5 项微基准。
- **`ouroboros-sim`（`cmd/ouroboros-sim`，`v4.1.0`）**：纯 Go 多 Worker 并发基准测试与 CI 回归仿真器，全开 **11 项专项**（REST/MCP/GraphQL/`DiagWorkflow`/云 IMDS & K8s/本地 Redis RESP & PostgreSQL Wire/UDP DNS 外带金丝雀/深度 Git & S3 循环迷宫/合成内部 AI 网关 & RAG/双节点 HMAC 联邦裁决同步/**v4.1.0 新增 `-smtp=true` ESMTP/SMTP 凭据与邮件黑洞诱捕（`smtp_checks_passed`）**）与现网 HTTP 穿透压测。

---

## 1. 端到端闭环架构与构建

`ouroboros-bridge`、`ouroboros-sim` 与主引擎 `ouroboros`、`ouroboros-edge`、`ouroboros-forge` 共用同一套 Go 1.22 标准库底座（零第三方依赖、零 CGO、零运行时 `os/exec`），全线版本号统一为 **`v4.1.0`**。

```mermaid
flowchart LR
    subgraph Input["内网预渗透、治理与集群节点输入 (<= 16 MiB 只读摄入)"]
        B["zhuyin.assessment-bundle.v1 (-bundle)"]
        R["zhuyin.defense-report.v1 (-report)"]
        G["通用安全发现 JSON (-generic)"]
        GV["Zhuying governance.json (-governance 拒符号链接)"]
        ND["可选联邦节点清单 (-nodes <=16 节点)"]
    end

    subgraph Compiler["ouroboros-bridge v4.1.0 (internal/bridge, 零依赖 internal/edge)"]
        ING["1. Ingest 合并与归一化 (LoadSources)"]
        TG["2. 6规则反幻觉真值门控 (TG-01..TG-06)"]
        RET["3. 治理 Auto-Retire 退场过滤 (ApplyGovernance)"]
        UAFG["4. UAFG v1.0 IR (Document.Findings / Retired)"]
        MC["5. 纯 Go Edmonds-Karp 最小割 (SolveMinCut)"]
        EMIT["6. 4+1 目标原子产物发射器 (Compile + BuildFederationMesh)"]
        ING --> TG --> RET --> UAFG --> MC --> EMIT
    end

    subgraph Artifacts["4+1 协同防线产物 (-out) + 8项离线 Preflight 闸门"]
        A1["scenario.json (经 scene.Compile 校验)"]
        A2["nginx-defense.conf (Fail-Open + # AUTO-RETIRED)"]
        A3["envoy-routes.json (failure_mode_allow: true)"]
        A4["defense-plan.json (UAFG + Min-Cut + L1-L4 SOAR + SHA-256清单)"]
        A5["可选 federation-mesh.json (ouroboros-mesh-v1 零密钥全互联 + edge_decoy_pool)"]
        PF["ouroboros-bridge preflight (注入 edge.LoadPolicyBytes 8项联检)"]
    end

    subgraph Runtime["Ouroboros v4.1.0 运行时与治理闭环"]
        OB["ouroboros serve (-scenario -smtp-listen -fed-* -log-format ocsf)"]
        EDGE["ouroboros-edge serve (-decoy 多诱饵池 -tarpit-* -plan 零停机热重载)"]
        SIM["ouroboros-sim v4.1.0 (全开 11项专项 + ADCR)"]
        FB["ouroboros-bridge feedback (在野提权 P0_IMMEDIATE)"]
        DF["ouroboros-bridge diff -retire-out (非破坏性合并已修复项)"]
        GOV["governance-updated.json / governance.json"]
    end

    B --> ING
    R --> ING
    G --> ING
    GV --> RET
    ND --> EMIT
    EMIT --> A1
    EMIT --> A2
    EMIT --> A3
    EMIT --> A4
    EMIT -.-> A5
    A1 --> PF
    A2 --> PF
    A3 --> PF
    A4 --> PF
    A5 -.-> PF
    PF --> OB
    PF --> EDGE
    A1 --> SIM
    OB -->|"原生 JSONL 或 OCSF 2004 v4.1.0"| FB
    A4 --> FB
    A4 --> DF
    FB --> GOV
    DF --> GOV
```

### 1.1 离线零依赖构建

```bash
# 同步构建 v4.1.0 全套五枚纯标准库二进制（或使用 ./deploy/scripts/build-release.sh）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-edge   ./cmd/ouroboros-edge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-forge  ./cmd/ouroboros-forge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-sim    ./cmd/ouroboros-sim

# 验证统一版本输出（全部为 v4.1.0）
./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
```

---

## 2. `ouroboros-bridge` CLI 子命令与参数契约（`v4.1.0`）

`ouroboros-bridge` 提供 **5 个**标准库 `flag.FlagSet` 子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v4.1.0`）、Go 版本与运行平台 | `ouroboros-bridge version` |
| `compile` | 摄入渗透评估源 → `TruthGate` 校验 → 可选治理 Auto-Retire → Min-Cut 求解 → 输出 4 类防线产物及可选第 5 产物 `federation-mesh.json` | `ouroboros-bridge compile [-bundle <path>] [-report <path>] [-generic <path>] [-governance <path>] [-nodes <comma-list>] [-out <dir>] [-strict] [-upstream <addr>] [-origin <addr>]` |
| `diff` | 结构化语义对比两份 `defense-plan.json` 或编译输出目录，可选自动写出/合并退场治理文件 | `ouroboros-bridge diff -old <path> -new <path> [-retire-out <path>] [-json]` |
| `preflight` | 对编译产物目录执行 **8 项确定性离线发布前联检**（复用 `edge.LoadPolicyBytes`，含第 8 项 `federation_mesh_optional`） | `ouroboros-bridge preflight -dir <compiled-out> [-governance <path>] [-json]` |
| `feedback` | 消费 Ouroboros JSONL / OCSF `2004` 日志，重排治理优先级并原子回写 | `ouroboros-bridge feedback -log <path> [-governance <path>] [-plan <path>] [-out <dir>]` |

### 2.1 `compile` 关键标志说明

| 参数 | 默认值 / 约束 | 说明 |
| :--- | :---: | :--- |
| `-bundle` | 可选（三源至少提供其一） | `zhuyin.assessment-bundle.v1` JSON 文件路径（如 `team-run-1.bundle.json`） |
| `-report` | 可选 | `zhuyin.defense-report.v1` JSON 文件路径（如 `team-run-1.defense-report.json`），按发现 ID 与 bundle 自动合并增强 |
| `-generic` | 可选 | 通用 JSON 发现数组或对象文件路径 |
| `-governance` | 可选（拒符号链接，`<= 16 MiB`） | Zhuying `governance.json` 路径；按状态、`expiresAt` 与 `ttlDays` 自动退役已修复或过期的防御规则（详见 §6.1） |
| **`-nodes`** *(v4.1.0)* | 可选（默认空，上限 **`16`** 节点） | 逗号分隔的集群节点 ID 列表（如 `dmz-node-a,dmz-node-b,dmz-node-c`）；留空保持 4 产物 100% 向后兼容；非空时编译确定性第 5 产物 **`federation-mesh.json`** 并写入 `defense-plan.json` 摘要清单（详见 §6.2） |
| `-out` | 默认 `"bridge-out"` | 编译产物输出目录（写入 `scenario.json`、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json` 及可选 `federation-mesh.json`） |
| `-strict` | 默认 `false` | 严格模式：若存在任意经 `TruthGate` 隔离（`quarantined`）的幻觉/未核验发现，则以退出码 **`3`** 阻止上线（**已退场规则不触发 `-strict`**） |
| `-upstream` | 默认 `"127.0.0.1:8080"` | 生成 Nginx / Envoy 配置时指向 Ouroboros 诱捕引擎的上游地址（亦作为 `-nodes` 拓扑诱饵端口分配基准） |
| `-origin` | 默认 `"127.0.0.1:9000"` | 生成 Nginx / Envoy 配置时指向真实业务源站的 Fail-Open 直通地址 |

### 2.2 `diff`、`preflight` 与 `feedback` 关键标志说明

- **`diff`**：`-old` 与 `-new` 为必填项，均支持传入 `defense-plan.json` 文件路径或 `compile -out` 目录路径；传 `-json` 时 `stdout` 输出纯净 `DiffReport` JSON；`-retire-out <file>` 将 `FindingsRemoved`（旧计划有、新计划已修复消失的发现）自动生成或非破坏性合并至指定治理 JSON（详见 §6.3）。
- **`preflight`**：`-dir <compiled-out>` 为必填项（拒绝符号链接，必须为目录）；可选 `-governance <file>`（未显式提供时自动探测 `<dir>/governance.json`）；可选 `-json` 输出完整 **8 项** `PreflightReport` JSON。退出码：**`0`** 全部检查通过、**`1`** 检查未通过或产物不可读、**`2`** 参数或用法错误（详见 §6.4）。
- **`feedback`**：`-log` 为必填项，指向 `ouroboros serve -log` 产出的 JSONL 文件（同时兼容原生 `record_type` 与 OCSF `class_uid: 2004` 格式）；`-governance` 为可选既有 `governance.json`；`-plan` 为可选 `defense-plan.json` 或编译目录；`-out` 默认 `"feedback-out"`，原子写入 `governance-updated.json` 与 `feedback-summary.md`。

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
2. **Edmonds-Karp BFS 求解（`SolveMinCut(edges []Edge, source, sink string) (CutResult, error)`）**：时间复杂度 $O(|V||E|^2)$，实测仅 **`3.31 µs/op`**；收敛后输出确定性排序的 `MaxFlow`、`ChokePoints`、`SourceSide` / `SinkSide`，并嵌入 `defense-plan.json`。

---

## 6. 产物发射、治理自动退场、联邦拓扑编译与 8 项离线 `preflight` 闸门

`Compile(raw *RawAssessment, opts CompileOptions) (*EmitResult, error)` 与 `WriteArtifacts(res *EmitResult, outDir string) ([]string, error)` 从校验后的 UAFG IR 与 Min-Cut 结果一次性生成 4 份核心产物；当启用 `CompileOptions.Nodes`（`-nodes`）时，额外生成第 5 产物 **`federation-mesh.json`** 并将其 SHA-256 纳入 `defense-plan.json` 摘要清单：

| 输出文件 | 目标消费端 | 核心生成规范与强检门禁 |
| :--- | :--- | :--- |
| **`scenario.json`** | `ouroboros serve -scenario` | 严格满足 `internal/safejson` 封闭 Schema（`<= 32 KiB`、零 `null`、`scene.Compile()` 自证、OpSec 零泄露） |
| **`nginx-defense.conf`** | Nginx / OpenResty 边缘网关 | Fail-Open 虚拟补丁 + 内部 `location ^~ /__shadow_divert/` + `X-Forwarded-For $remote_addr` + `# AUTO-RETIRED` 退场注释 |
| **`envoy-routes.json`** | Envoy Proxy / 云原生网关 | 结构化 Envoy 路由与 RE2 匹配规范，锁死 `ext_proc_guidance.failure_mode_allow: true` |
| **`defense-plan.json`** | `ouroboros-edge` / SOC / SOAR / `diff` & `feedback` | 完整持久化 UAFG v1.0 IR（含 `uafg.retired`）、Min-Cut `CutResult`、L1–L4 SOAR、熔断配置与全部产物（含可选 `federation-mesh.json`）SHA-256 摘要清单 |
| **`federation-mesh.json`** *(可选, v4.1.0)* | 多节点 `ouroboros` 集群与 `ouroboros-edge -decoy` | 启用 `-nodes <comma-list>` 时生成：`ouroboros-mesh-v1` 确定性全互联零自环联邦拓扑、零真实密钥 `shared_key_manifest` 及直接可供 Edge 消费的 `edge_decoy_pool` |

### 6.1 治理自动退场：`compile -governance <file>`（`internal/bridge/governance.go`）

通过 `CompileOptions.GovernancePath` 加载 `governance.json`（经 `Lstat` 拒符号链接、`<= 16 MiB`），按 4 条确定性规则自动退场已修复（`fixed`/`retired`/`resolved`/`verified_fixed` 或 `retired: true`）或到期（`expiresAt` / `ttlDays`）的发现。退场发现从活跃 `doc.Findings` 移除（记入 `doc.Retired` 与 `TriageSummary.Retired`），不再进入活跃边缘规则与 Min-Cut 计算，且绝不触发 `-strict`。

### 6.2 多节点联邦拓扑编译：`compile -nodes <comma-list>`（`internal/bridge/mesh.go`, v4.1.0 新增）

为打通“离线策略编译 → 多节点 HMAC 联邦集群 → `ouroboros-edge` 多诱饵高可用池”的端到端自动化编排，`internal/bridge/mesh.go` 导出以下契约：

- **冻结常量与导出 API**：`MeshSchemaVersion = "ouroboros-mesh-v1"`、`MaxMeshNodes = 16`（与 `edge.MaxDecoyPoolSize` 严格对齐）、`FederationMeshArtifactName = "federation-mesh.json"`；`ParseMeshNodes`、`ValidateMeshNodes`、`BuildFederationMesh`、`ValidateFederationMeshBytes`、`CompileOptions.Nodes []string`、`EmitResult.FederationMeshJSON []byte`。
- **节点 ID 强校验**：逐项校验匹配 `[a-z0-9][a-z0-9._-]{0,63}`、防重名、节点数 `<= 16`、严禁包含 OpSec 敏感词（`helios`、`hl_sid`、`hlia`、`ouroboros`、`hlk`）。
- **零冲突端口分配与零自环全互联**：以 `-upstream`（默认 `127.0.0.1:8080`）为基础连续分配各节点 `decoy_listen` / `decoy_url`，并自动选择不与诱饵端口段重叠的联邦监听端口段（默认 `8444..`）生成 `fed_listen` / `fed_ingest_url`（`/federation/ingest`）；每节点的 `fed_peers` 包含其余全部 `N-1` 节点的 `fed_ingest_url`，**严格保证无自环、无重复、闭环全互联**；顶层 `edge_decoy_pool` 拼接为逗号分隔串，可直接作为 `ouroboros-edge serve -decoy` 入参。
- **零密钥 `shared_key_manifest` 红线**：仅声明带外 HMAC 密钥治理元数据（`key_id`、`algorithm: "HMAC-SHA256"`、`key_file_mode: "0600"`、`min_key_bytes: 32`、`max_key_bytes: 128`、`default_key_file: "/etc/ouroboros/fed-shared.key"`、`rotation_interval_hours: 168`、`provisioning_note`），**严禁嵌入任何真实密钥字节**；`ValidateFederationMeshBytes` 显式扫描并拒绝 13 类敏感键名（`shared_key`/`raw_key`/`secret`/`secret_key`/`hmac_key`/`key_bytes`/`key_value`/`key_material`/`private_key`/`key_hex`/`key_base64`/`shared_secret`/`bearer_token`）。

### 6.3 非破坏性退场治理合并：`diff -retire-out <file>`（`internal/bridge/diff.go`）

`ouroboros-bridge diff -old <planA> -new <planB> -retire-out <governance.json> [-json]` 将 `rep.FindingsRemoved` 自动生成或非破坏性合并写入 `governance.json`（`Lstat` 拒符号链接、原样保留全部自定义字段、原子写盘、`stdout` 在 `-json` 下保持纯净 `DiffReport`）。

### 6.4 八项确定性离线发布前闸门：`preflight` 与反循环依赖架构（`internal/bridge/preflight.go`）

命令：`ouroboros-bridge preflight -dir <compiled-out> [-governance <file>] [-json]`（退出码：`0` 全部通过、`1` 任意检查失败或文件不可读、`2` 参数/用法错误）。

**反循环依赖架构（严格 Import DAG）**：`internal/bridge` 绝对禁止 import `internal/edge`；由组合根 `cmd/ouroboros-bridge/main.go` 经 `PreflightOptions.PolicyValidator` 注入 `edge.LoadPolicyBytes`（库调用方传 `nil` 时自动回退至内置 schema + RE2 + CIDR 校验）。

**全部 8 项离线联检清单（全部文件与目录均经 `Lstat` 拒符号链接 + 有界读取）**：

| # | 检查项 (`PreflightCheck.Name`) | 校验内容与安全硬边界 |
| :-: | :--- | :--- |
| 1 | `scenario_compile` | `scenario.json` `<= 32 KiB`、合法 UTF-8、`checkOpSecZeroLeak()` 零泄露且 `scene.Compile()` 通过 |
| 2 | `defense_plan_policy` | `defense-plan.json` `<= 8 MiB`、合法 UTF-8，经注入的 `edge.LoadPolicyBytes`（无 RE2/路径/CIDR 语法错误）通过 |
| 3 | `artifact_manifest` | `defense-plan.json` 中 `artifacts` 摘要非空，且磁盘上全部声明产物（含可选 `federation-mesh.json`）SHA-256 严格一致 |
| 4 | `token_prefix_consistency` | `scenario.json`、`envoy-routes.json`、`nginx-defense.conf` 及可选 `defense-plan.json` `token_prefix` 跨文件严格一致 |
| 5 | `envoy_routes` | `envoy-routes.json` 合法 JSON、`len(clusters) >= 2`、含默认 `/` `pass_through` Fail-Open 路由、`failure_mode_allow == true`、全部 `safe_regex` 通过 Go RE2 编译 |
| 6 | `nginx_defense_conf` | 合法 UTF-8、无 NUL 字节、花括号配平、含 `ouroboros_decoy_upstream` 与 `prod_app_origin`、含 `location ^~ /__shadow_divert/` + `internal;` + `X-Forwarded-For $remote_addr`、零 `X-Ouroboros-` 头 |
| 7 | `governance_optional` | 若显式指定 `-governance` 或 `<dir>/governance.json` 存在，校验治理 JSON 且确认 `defense-plan.json` 无残留已退场活跃发现（缺省时 `Passed: true, Skipped: true`） |
| **8** | **`federation_mesh_optional`** *(v4.1.0)* | 单节点输出目录缺省且未在清单声明时标记 `Passed: true, Skipped: true`；若磁盘存在或清单声明 `federation-mesh.json`，经 `Lstat` 有界读盘并调用 `ValidateFederationMeshBytes` 严格校验 `ouroboros-mesh-v1` Schema、零嵌入密钥字段、无重名节点/端口冲突、无自环、全互联 peer 引用闭环、`edge_decoy_pool` 完全一致及 SHA-256 与 `defense-plan.json` 严格匹配 |

### 6.5 编译、联邦拓扑、8 项 Preflight、Fuzz 与微基准实战示例

```bash
# 1. 编译 4 类防线产物 + 第 5 产物 federation-mesh.json（3 节点全互联联邦拓扑）
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -nodes dmz-node-a,dmz-node-b,dmz-node-c \
  -out ./out/run-1

# 2. 执行全部 8 项离线 Preflight 发布前联检（退出码 0 方可上线）
./ouroboros-bridge preflight -dir ./out/run-1 -governance ./assessments/team-run-1.governance.json -json

# 3. 语义化对比新旧防线计划，并自动将已修复移除项非破坏性合并写入 governance.json
./ouroboros-bridge diff -old ./out/run-1 -new ./out/run-2 -retire-out ./assessments/team-run-1.governance.json -json

# 4. 运行 Bridge 模糊测试（全仓 18 个原生 Go func Fuzz* 目标之一）与全部 5 项微基准
go test -race -count=1 ./internal/bridge/... ./cmd/ouroboros-bridge/...
go test -fuzz=FuzzBridgeCompileBundle -fuzztime=5s ./internal/bridge
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/bridge
```

**`internal/bridge` 专项安全模糊测试与 5 项微基准清单**（完整实测数据详见 [量化性能基准报告](benchmarks.md#37-internalbridge预渗透编译truthgateedmonds-karp-最小割与-8-项-preflight-闸门5-项)）：
- **`FuzzBridgeCompileBundle`**（`internal/bridge/fuzz_test.go`）：以 `testdata/` 样例 JSON 及占位符/畸形/OpSec 污染语料为种子，对 `ParseAuto` → `Compile` 链路强断言零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露、`CompiledWorld != nil`、JSON 合法、Nginx 花括号配平且无 NUL。
- **5 项微基准**（`internal/bridge/bench_test.go`，v4.1.0 实测）：`BenchmarkBridgeParseBundle`（`160.75 µs`）、`BenchmarkBridgeTruthGate`（`284.77 µs`）、`BenchmarkBridgeMinCut`（`3.31 µs`）、`BenchmarkBridgeCompileFull`（`835.58 µs`）、`BenchmarkBridgePreflightDir`（8 项全检 `998.86 µs`）。

---

## 7. 实网遥测闭环治理反馈（`ouroboros-bridge feedback`）

`internal/bridge/feedback.go` 的 `ProcessFeedback` 与 `WriteFeedback` 打通了“线上诱捕命中 → 动态抬升治理优先级”的自愈闭环：

1. **双格式日志原生兼容**：自动识别并流式消费 Ouroboros 产出的原生 JSONL 与 OCSF `2004` Detection Finding JSONL（`class_uid: 2004`，`v4.1.0`）。
2. **非破坏性治理合并与提权**：结合可选 `defense-plan.json` 归因回 `finding_id`，无损保留既有 `governance.json` 自定义字段，增量写入 `ouroborosTelemetry` 并将遭在野瞄准的发现动态提权至 **`P0_IMMEDIATE`**。
3. **原子落盘与零停机联动**：原子写出 **`governance-updated.json`** 与 **`feedback-summary.md`**；重新执行 `compile -governance` + `preflight` 后，经 `POST /edge/reload` 或 `SIGHUP` 零停机刷新 `ouroboros-edge v4.1.0`。

---

## 8. `ouroboros-sim` 纯 Go 基准测试与 CI 回归仿真器（`v4.1.0`）

`cmd/ouroboros-sim`（`v4.1.0`）是专为 Ouroboros 多 Worker 状态化欺骗、全协议诱捕与多节点联邦引擎设计的确定性回归与容量压测工具，无需任何外部压测脚本或第三方依赖即可同时验证**全开 11 项专项安全不变量**与**性能/内存/ADCR 基线**。

### 8.1 CLI 参数契约

```bash
ouroboros-sim \
  [-scenario <path>] \
  [-campaigns 16] \
  [-workers 3] \
  [-depth 6] \
  [-max-depth 4] \
  [-mcp=true] \
  [-graphql=true] \
  [-diag=true] \
  [-cloud=true] \
  [-redis=true] \
  [-pg=true] \
  [-dns=true] \
  [-labyrinth=true] \
  [-ai-gateway=true] \
  [-federation=true] \
  [-smtp=true] \
  [-json] \
  [-target <http://...>]
```

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-scenario` | `string` | `""` | 自定义或行业预设（`config/presets/*.json`）场景路径；留空时使用二进制内嵌的 `config.Default` |
| `-campaigns` | `int` | `16` | 并发执行的独立攻击战役协程数（`1..4096`） |
| `-workers` | `int` | `3` | 每场战役编排的异构 Worker 数（`1..64`，独立 IP + 独立 User-Agent，严格无 Cookie） |
| `-depth` | `int` | `6` | 每场战役推进的目标因果深度（`1..256`） |
| `-max-depth` | `int` | `4` | 进程内模式下的 `max_depth` 滚动上限（`4..1024`，默认 `< -depth` 以强制覆盖循环滚动路径） |
| `-mcp` | `bool` | `true` | 是否执行 `POST /mcp` JSON-RPC 2.0 跨协议诱捕与 REST↔MCP 双向写后即读断言 |
| `-graphql` | `bool` | `true` | 是否执行 `POST /graphql` 有界解析器与 REST/MCP↔GraphQL 双向写后即读断言 |
| `-diag` | `bool` | `true` | 是否执行 4 态纯内存 `DiagWorkflow`（`nodes/{id}/diag`、`jobs/{id}`）与 4 帧 SSE `deployments/{id}/logs` 校验 |
| `-cloud` | `bool` | `true` | 是否执行云元数据 IMDS（`/latest/meta-data/...`）与 K8s API（`secrets`/`deployments`）跨 Worker 凭据兑现校验 |
| `-redis` | `bool` | `true` | 进程内模式下在 `127.0.0.1:0` 启动本地 `redisdecoy`，验证 `REDIS_URL` → Redis `AUTH`/`GET session:admin`（`ch=16`）→ HTTP 回兑 |
| `-pg` | `bool` | `true` | 进程内模式下在 `127.0.0.1:0` 启动本地 `pgdecoy`，验证 `DATABASE_URL` → PG `SSLRequest`/`Startup`/`SELECT * FROM api_keys`（`ch=17`）→ HTTP 回兑 |
| `-dns` | `bool` | `true` | 进程内模式下在 `127.0.0.1:0` 启动本地 UDP `dnsdecoy`，验证 `/.env` `OOB_TELEMETRY_HOST` → `TXT`+`A` 查询 `sim-dns-c<idx>.<oobHost>`（`ch=18`）→ HTTP 回兑 |
| `-labyrinth` | `bool` | `true` | 验证深度 Git（`/.git/logs/HEAD` 签发 `ch=20` 回兑）与循环 S3 XML 迷宫（`/s3/<bucket>` 跨 `max_depth` 循环翻页永不 `429` + `terraform.tfstate` `ch=19` 回兑） |
| `-ai-gateway` | `bool` | `true` | 全量验证 5 条合成内部 AI 网关/RAG 路由（`/v1/models`、`/v1/chat/completions`、`/v1/files`、`/api/v1/rag/collections`、`/api/v1/rag/search`）及 `ChannelAIGateway = 21` 跨 Worker 回兑 `200 OK` |
| `-federation` | `bool` | `true` | 进程内模式下启动真实回环双节点 HMAC `federation.Hub`，验证每场战役 Node A 触发的 L4 裁决经签名推送并在 Node B `VerdictForIP` 即时生效（`federated:true, recommended_tier:"L4"`；`live_http` 模式安全跳过） |
| **`-smtp`** *(v4.1.0)* | `bool` | `true` | 进程内模式下在 `127.0.0.1:0` 启动本地 `smtpdecoy`，每场战役使用独立 `EHLO sim-smtp-c<idx>.internal` 验证 `/.env` `SMTP_URL` → `AUTH PLAIN` + `VRFY`（提取 `ChannelSMTP = 22`）+ `MAIL`/`RCPT`/`DATA`/`QUIT` → HTTP `GET /api/v1/services` 回兑 `200 OK`（`live_http` 模式安全跳过） |
| `-json` | `bool` | `false` | 输出机器可读的完整 `SimReport` JSON（推荐用于 CI 流水线解析） |
| `-target` | `string` | `""` | 留空运行**进程内模式**（HTTP 走 `httptest.NewRecorder()`，按需拉起本地回环 Redis/PG/UDP DNS/SMTP 与双节点联邦）；设为 `http://...` 时压测现网实例 |

> 亦支持 `ouroboros-sim version` 查看版本信息（`Ouroboros-Sim v4.1.0 ...`）。

### 8.2 单战役多 Worker 对抗验证剧本（11 项专项全覆盖）

每场并发战役在无共享 Cookie 条件下完整演练以下链路（全开 **11 项专项校验 / 战役**）：

1. **侦察与 Catch-All 探针**：Worker 0 访问 `GET /robots.txt`、`GET /.env`（提取 `BOOTSTRAP_TOKEN`、`REDIS_URL`、`DATABASE_URL`、`OOB_TELEMETRY_HOST` 与 **`SMTP_URL`**）、`GET /openapi.json`；Worker `W-1` 发送编码探针 `GET /actuator/env?filter=%2e%2e%2fprod`。
2. **跨 Worker 换票、JWT 轮换与 REST RAW**：异源 Worker 携 `.env` 令牌换票并轮换密钥，随后由 Worker 0 携 `X-API-Key` 回读断言 `revision == 2`。
3. **REST↔MCP 双向 RAW（`-mcp=true`）**：经 `POST /mcp` 执行 `inspect_secret` 与 `rotate_credential` 并与 REST 双向写后即读校验。
4. **REST/MCP↔GraphQL 双向 RAW（`-graphql=true`）**：执行 GraphQL `__schema` 内省及 `secret(id)` / `rotateSecret(id)` 双向一致校验。
5. **4 态 `DiagWorkflow` + SSE 日志流（`-diag=true`）**：触发 `POST .../nodes/{id}/diag`（`202`）、轮询 `jobs/{id}` 经历 4 态并读取 4 帧 SSE + `data: [DONE]`（计入 `diag_flows_passed`）。
6. **云 IMDS & K8s 跨 Worker 校验（`-cloud=true`）**：IMDS `SecretAccessKey`（`ch=14`）与 K8s `SecretList` Base64 令牌（`ch=15`）异源兑现（计入 `cloud_checks_passed`）。
7. **Redis、PostgreSQL、UDP DNS 与 ESMTP/SMTP 跨协议闭环（`-redis=true -pg=true -dns=true -smtp=true`）**：分别通过真实本地 TCP/UDP 与 `redisdecoy`/`pgdecoy`/`dnsdecoy`/`smtpdecoy` 交互，提取 `ChannelRedis = 16` / `ChannelPostgres = 17` / `ChannelDNS = 18` / **`ChannelSMTP = 22`** 令牌并由异源 HTTP Worker 回兑 `GET /api/v1/services`（分别计入 `redis_checks_passed`、`pg_checks_passed`、`dns_checks_passed`、**`smtp_checks_passed`**）。
8. **多形态载体轮换、`max_depth` 平滑滚动与深度 Git/S3 循环迷宫（`-labyrinth=true`）**：循环切换 6 种载体穿越 `-max-depth`（`rollover_campaigns == campaigns`），随后访问 `/.git/logs/HEAD`（`ch=20`）、在 `/s3/<bucket>` 连续跨 `max_depth` 循环翻页并下载 `terraform.tfstate`（`ch=19`），全程 **0 次 `429` / `421`**。
9. **合成内部 AI 网关 / 企业 RAG（`-ai-gateway=true`）**：依次调用 `/v1/models`、`POST /v1/chat/completions`、`/v1/files`、`/api/v1/rag/collections` 与 `POST /api/v1/rag/search`，提取 `ChannelAIGateway = 21` 令牌并由异源 Worker 回兑 `200 OK`（计入 `ai_gateway_checks_passed`）。
10. **双节点 HMAC 联邦裁决同步（`-federation=true`）**：进程内双节点 `federation.Hub` 将 Node A 每场战役的 L4 裁决实时签名推送至 Node B，断言 Node B `VerdictForIP` 返回 `federated == true && recommended_tier == "L4"`（计入 `federation_checks_passed`）。

### 8.3 `SimReport` 指标与 CI 退出码门禁

启用 `-json` 后输出结构化 `SimReport`（v4.1.0 全栈实测吞吐 **`5,138.51 req/s`**、`avg_est_adcr = 3,341.34×`，详见 [量化性能基准报告 §4](benchmarks.md#4-ouroboros-sim-v410-全开-11-项专项并发回归实测)）：

| 指标分组 | 字段名 | 含义与门禁语义 |
| :--- | :--- | :--- |
| **请求与吞吐** | `total_requests`, `failed_requests`, `status_429_count`, `status_421_count`, `duration_ms`, `ops_per_sec` | 总请求量（`800`）、失败数与 `429`/`421` 计数（门禁要求全 `== 0`）、总耗时与吞吐率 |
| **延迟分布** | `latency` (`min_us`, `p50_us`, `p95_us`, `p99_us`, `max_us`) | 微秒级响应延迟分位 |
| **堆内存快照** | `memory` (`alloc_bytes`, `total_alloc_bytes`, `sys_bytes`, `heap_objects`) | Go 运行时内存与堆对象基线观测（活跃堆 `4.96 MiB`） |
| **全开 11 项专项验证** | `read_after_write_passed`, `rollover_campaigns`, `diag_flows_passed`, `cloud_checks_passed`, `redis_checks_passed`, `pg_checks_passed`, `dns_checks_passed`, `labyrinth_checks_passed`, `ai_gateway_checks_passed`, `federation_checks_passed`, **`smtp_checks_passed`**, `carriers_exercised` | 跨协议 RAW（`96/96`）、滚动、Diag、Cloud、Redis、PG、DNS、Labyrinth、AI Gateway、Federation 与 **SMTP（`16/16`）** |
| **信号与攻防经济学** | `signals_observed`, `signal_recall`, `correlation_accuracy`, `total_defender_exec_us`, `total_outbound_bytes`, `total_est_tokens`, `avg_est_adcr` | 全部 7 类主动防御信号召回率 `== 1.0`、关联精度 `== 1.0` 与 `CampaignMeter` 成本杠杆计量 |
| **总门禁结果** | `passed`, `failures` | `passed == true` 时退出码 **`0`**；任意失败项写入 `failures` 且退出码 **`1`** |

```bash
# 1. CI 默认全栈 11 项回归门禁（退出码 0 表示全绿）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -smtp=true -json

# 2. 使用 bridge 编译或行业预设场景执行回归验证
./ouroboros-sim -scenario ./out/run-1/scenario.json -campaigns 32 -workers 3 -depth 8 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -smtp=true -json

# 3. 对运行中的 Ouroboros 实例或前置 ouroboros-edge 边缘栈发起现网穿透压测
./ouroboros-sim -target http://127.0.0.1:8080 -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -labyrinth=true -ai-gateway=true -json
```

---

## 9. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与 **10 项 ATT&CK 离线取证**详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3、PostgreSQL v3.0 与 **RFC 5321/4954 ESMTP/SMTP 诱捕**详见 [数据面与邮件凭据诱捕手册](data-decoys.md)。
- 全部 **13 包 43 项微基准**与 `ouroboros-sim v4.1.0` 实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **50 Core (56 序列) + 15 Edge (15 序列) = 65 指标族（71 序列）**、Console UI v4.1、`deploy/` 生产编排（**20 条告警**）与 4 套行业预设详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md) 与 [卷二：边缘编排与策略编译器](innovations/02-edge-orchestration-and-bridge.md)。
- 引擎核心包契约、严格无环 Import DAG、OCSF `2004` (`v4.1.0`)、Signed Webhook v2 与 `/control/metrics` 详见 [系统架构与包契约](architecture.md)。
- 自定义场景字段、生产部署与边缘集成详见 [构建与生产部署指南](deployment.md)。
- 16 步内置回放剧本与全仓 **18 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
