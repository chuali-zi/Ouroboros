# Ouroboros v4.0.0 Bridge 策略编译器与 Sim 回归仿真指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [Fail-Open 边缘代理](edge-proxy.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [核心技术创新总纲](innovations/README.md) · [全景技术调研百科](landscape/README.md)

本文档为 **Ouroboros v4.0.0** 的两大纯 Go 1.22 零依赖工程组件提供完整的技术规格与运维手册：
- **`ouroboros-bridge`（`cmd/ouroboros-bridge` + `internal/bridge`，`v4.0.0`）**：预渗透到动态防御策略编译器（Pre-Pentest-to-Dynamic-Defense Compiler），将内网授权渗透报告经 6 规则反幻觉真值门控（`TruthGate`）、治理规则自动退场（`compile -governance`）与纯 Go Edmonds-Karp 最小割咽喉优化编译为 `UAFG v1.0` IR 及 4 类热生效防线产物（可直接驱动 `ouroboros-edge v4.0.0` 零停机 `SIGHUP` / `POST /edge/reload` 原子热重载），并提供语义化 `diff -retire-out`、`preflight` 7 项离线发布前联检闸门、实网遥测 `feedback` 治理闭环，以及原生模糊测试 `FuzzBridgeCompileBundle` 与 5 项微基准。
- **`ouroboros-sim`（`cmd/ouroboros-sim`，`v4.0.0`）**：纯 Go 多 Worker 并发基准测试与 CI 回归仿真器，全开 **10 项专项**（REST/MCP/GraphQL/`DiagWorkflow`/云 IMDS & K8s/本地 Redis RESP & PostgreSQL Wire/UDP DNS 外带金丝雀/深度 Git & S3 循环迷宫/**合成内部 AI 网关 & RAG（`-ai-gateway=true`）与双节点 HMAC 联邦裁决同步（`-federation=true`）**）与现网 HTTP 穿透压测。

---

## 1. 端到端闭环架构与构建

`ouroboros-bridge`、`ouroboros-sim` 与主引擎 `ouroboros`、`ouroboros-edge`、`ouroboros-forge` 共用同一套 Go 1.22 标准库底座（零第三方依赖、零 CGO、零运行时 `os/exec`），全线版本号统一为 **`v4.0.0`**。

```mermaid
flowchart LR
    subgraph Input["内网预渗透与治理输入源 (<= 16 MiB 只读摄入)"]
        B["zhuyin.assessment-bundle.v1 (-bundle)"]
        R["zhuyin.defense-report.v1 (-report)"]
        G["通用安全发现 JSON (-generic)"]
        GV["Zhuying governance.json (-governance 拒符号链接)"]
    end

    subgraph Compiler["ouroboros-bridge v4.0.0 (internal/bridge, 零依赖 internal/edge)"]
        ING["1. Ingest 合并与归一化 (LoadSources)"]
        TG["2. 6规则反幻觉真值门控 (TG-01..TG-06)"]
        RET["3. 治理 Auto-Retire 退场过滤 (ApplyGovernance)"]
        UAFG["4. UAFG v1.0 IR (Document.Findings / Retired)"]
        MC["5. 纯 Go Edmonds-Karp 最小割 (SolveMinCut)"]
        EMIT["6. 4目标原子产物发射器 (Compile + scene.Compile)"]
        ING --> TG --> RET --> UAFG --> MC --> EMIT
    end

    subgraph Artifacts["四类协同防线产物 (-out) + 7项离线 Preflight 闸门"]
        A1["scenario.json (经 scene.Compile 校验)"]
        A2["nginx-defense.conf (Fail-Open + # AUTO-RETIRED)"]
        A3["envoy-routes.json (failure_mode_allow: true)"]
        A4["defense-plan.json (UAFG + Min-Cut + L1-L4 SOAR)"]
        PF["ouroboros-bridge preflight (注入 edge.LoadPolicyBytes 7项联检)"]
    end

    subgraph Runtime["Ouroboros v4.0.0 运行时与治理闭环"]
        OB["ouroboros serve (-scenario -log-format ocsf + 可选 HMAC 联邦)"]
        EDGE["ouroboros-edge serve (-plan, SIGHUP / POST /edge/reload 零停机热重载)"]
        SIM["ouroboros-sim v4.0.0 (全开 10项专项 + ADCR)"]
        FB["ouroboros-bridge feedback (在野提权 P0_IMMEDIATE)"]
        DF["ouroboros-bridge diff -retire-out (非破坏性合并已修复项)"]
        GOV["governance-updated.json / governance.json"]
    end

    B --> ING
    R --> ING
    G --> ING
    GV --> RET
    EMIT --> A1
    EMIT --> A2
    EMIT --> A3
    EMIT --> A4
    A1 --> PF
    A2 --> PF
    A3 --> PF
    A4 --> PF
    PF --> OB
    PF --> EDGE
    A1 --> SIM
    OB -->|"原生 JSONL 或 OCSF 2004 v4.0.0"| FB
    A4 --> FB
    A4 --> DF
    FB --> GOV
    DF --> GOV
```

### 1.1 离线零依赖构建

```bash
# 同步构建 v4.0.0 全套五枚纯标准库二进制（或使用 ./deploy/scripts/build-release.sh）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-edge   ./cmd/ouroboros-edge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-forge  ./cmd/ouroboros-forge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-sim    ./cmd/ouroboros-sim

# 验证统一版本输出（全部为 v4.0.0）
./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
```

---

## 2. `ouroboros-bridge` CLI 子命令与参数契约（`v4.0.0`）

`ouroboros-bridge` 提供 **5 个**标准库 `flag.FlagSet` 子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v4.0.0`）、Go 版本与运行平台 | `ouroboros-bridge version` |
| `compile` | 摄入渗透评估源 → `TruthGate` 校验 → 可选治理 Auto-Retire → Min-Cut 求解 → 输出 4 类防线产物 | `ouroboros-bridge compile [-bundle <path>] [-report <path>] [-generic <path>] [-governance <path>] [-out <dir>] [-strict] [-upstream <addr>] [-origin <addr>]` |
| `diff` | 结构化语义对比两份 `defense-plan.json` 或编译输出目录，可选自动写出/合并退场治理文件 | `ouroboros-bridge diff -old <path> -new <path> [-retire-out <path>] [-json]` |
| `preflight` | 对编译产物目录执行 **7 项确定性离线发布前联检**（复用 `edge.LoadPolicyBytes`） | `ouroboros-bridge preflight -dir <compiled-out> [-governance <path>] [-json]` |
| `feedback` | 消费 Ouroboros JSONL / OCSF `2004` 日志，重排治理优先级并原子回写 | `ouroboros-bridge feedback -log <path> [-governance <path>] [-plan <path>] [-out <dir>]` |

### 2.1 `compile` 关键标志说明

| 参数 | 默认值 / 约束 | 说明 |
| :--- | :---: | :--- |
| `-bundle` | 可选（三源至少提供其一） | `zhuyin.assessment-bundle.v1` JSON 文件路径（如 `team-run-1.bundle.json`） |
| `-report` | 可选 | `zhuyin.defense-report.v1` JSON 文件路径（如 `team-run-1.defense-report.json`），按发现 ID 与 bundle 自动合并增强 |
| `-generic` | 可选 | 通用 JSON 发现数组或对象文件路径 |
| `-governance` | 可选（拒符号链接，`<= 16 MiB`） | **v3.1.0 新增**：Zhuying `governance.json` 路径；按状态、`expiresAt` 与 `ttlDays` 自动退役已修复或过期的防御规则（详见 §6.1） |
| `-out` | 默认 `"bridge-out"` | 编译产物输出目录（写入 `scenario.json`、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json`） |
| `-strict` | 默认 `false` | 严格模式：若存在任意经 `TruthGate` 隔离（`quarantined`）的幻觉/未核验发现，则以退出码 **`3`** 阻止上线（**已退场规则不触发 `-strict`**） |
| `-upstream` | 默认 `"127.0.0.1:8080"` | 生成 Nginx / Envoy 配置时指向 Ouroboros 诱捕引擎的上游地址 |
| `-origin` | 默认 `"127.0.0.1:9000"` | 生成 Nginx / Envoy 配置时指向真实业务源站的 Fail-Open 直通地址 |

### 2.2 `diff`、`preflight` 与 `feedback` 关键标志说明

- **`diff`**：`-old` 与 `-new` 为必填项，均支持传入 `defense-plan.json` 文件路径或 `compile -out` 目录路径；传 `-json` 时 `stdout` 输出纯净 `DiffReport` JSON；**v3.1.0 新增 `-retire-out <file>`**，将 `FindingsRemoved`（旧计划有、新计划已修复消失的发现）自动生成或非破坏性合并至指定治理 JSON（详见 §6.2）。
- **`preflight`**（v3.1.0 新增）：`-dir <compiled-out>` 为必填项（拒绝符号链接，必须为目录）；可选 `-governance <file>`（未显式提供时自动探测 `<dir>/governance.json`）；可选 `-json` 输出完整 `PreflightReport` JSON。退出码：**`0`** 全部检查通过、**`1`** 检查未通过或产物不可读、**`2`** 参数或用法错误（详见 §6.3）。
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
- **四类处置状态（Dispositions）**：
  - `DispositionAccepted`：通过全部真值规则校验，允许生成对应目标防线产物。
  - `DispositionDowngraded`：缺乏独立锚定证据的自证发现，禁止生成硬拦截虚拟补丁，自动降级为仅影子观测/分流（`shadow_divert`）。
  - `DispositionQuarantined`：命中占位符、漂移幻觉路径、非法路由或完全无验证依据，隔离写入审计轨迹且严禁生成边缘规则。
  - **`DispositionRetired = "retired"`（v3.1.0）**：经 `governance.json` 状态、到期时间或 TTL 判定已退场的发现，从活跃 `Document.Findings` 中剔除并记录至 `Document.Retired []RetiredFinding`（`json:"retired,omitempty"`）与 `TriageSummary.Retired`（`json:"retired,omitempty"`）。
- **核心 IR 导出结构体**：`Document`、`RetiredFinding`、`Asset`、`Finding`、`Edge`、`ChokePoint`、`MitigationAction`、`TruthAudit`（全部配备完整稳定 JSON 标签；`DefensePlan` 保持既有顶层字段不变，避免与 `internal/edge` 内嵌信封 `TokenPrefix` 产生字段遮蔽）。

---

## 4. 六规则确定性反幻觉真值门控（`TruthGate`）

为彻底阻断上游 LLM 渗透管线产生的占位符污染、缺源码编造 diff 与端点路径漂移，`internal/bridge/truthgate.go` 的 `RunTruthGate(raw *RawAssessment) GateResult` 对每条原始发现顺序执行 **6 条纯确定性规则**（零 LLM 调用）：

| 规则 | 校验目标与触发条件 | 确定性处置动作 |
| :---: | :--- | :--- |
| **`TG-01`** | **占位符与未完结模板检测**：扫描路径、参数名及无独立锚定的复现步骤，检测 `<...>`、`{{...}}`、`TBD`、`TODO`、`FIXME` 等模板占位符（若具体 PoC 复现步骤已验证且仅摘要说明中提及 `<payload>` 则放行） | 命中即判定 `DispositionQuarantined` 并写入 `TruthAudit`，阻止污染网关规则 |
| **`TG-02`** | **缺源码边界代码剥离**：检查 `CompletenessTier != "full_context"` 的发现 | 强制剥离上游 LLM 自动生成的 `BoundaryGuardCode` 片段，防止未校验伪代码进入生产网关 |
| **`TG-03`** | **具体路由语法校验**：校验规范化路由路径必须以 `/` 开头，且严禁包含空白字符、`..` 遍历片段、模板占位符或控制字符 | 路径语法非法即判定 `DispositionQuarantined` |
| **`TG-04`** | **路径漂移与幻觉检测**：交叉比对发现声明的受影响位置（location）与底层实测证据/复现步骤路径，检出协调者折叠导致的端点矛盾 | 存在路径矛盾即判定 `DispositionQuarantined` 并记录冲突审计证据 |
| **`TG-05`** | **反循环自证与证据门槛校验**：当 `!POCVerified && Confidence != "confirmed" && EvidenceCount == 0` 时直接隔离；对缺乏独立锚定句柄的自证发现执行降级 | 无实证直接 `DispositionQuarantined`；无锚定自证项判定 `DispositionDowngraded` 并仅允许 `shadow_divert` |
| **`TG-06`** | **动态可免疫性四分类分诊**：按漏洞根因与影响面映射至四类执行策略 | 精确输出 `code_fix_mandatory`（竞态/TOCTOU、弱密码学/JWT、供应链）、`choke_point_cut`（SSRF、IAM/RBAC/横向、RCE 出站）、`shadow_divert`（信息/配置/密钥泄露、反射型 XSS、认证旁路配置、IDOR、降级项）或 `virtual_patch`（确定性输入/健壮性/SQLi/CRLF/遍历） |

---

## 5. 纯 Go Edmonds-Karp 最小割咽喉点优化器

`internal/bridge/mincut.go` 无需任何外部图计算库，基于标准库实现确定性最大流 / 最小割求解，帮助安全与运维团队在大量分散叶子发现中精准定位成本最低的全局阻断咽喉：

1. **攻击流网络构建（`BuildAttackGraph(assets []Asset, verified []Finding) []Edge`）**：
   - 自动构造确定性超级源点 **`entry:internet`** → 外部暴露资产节点 → 横向跳转与高危发现边 → 核心目标资产（Crown Jewels）→ 超级汇点 **`sink:crown_jewels`**。
2. **Edmonds-Karp BFS 求解（`SolveMinCut(edges []Edge, source, sink string) (CutResult, error)`）**：
   - 采用广度优先搜索（BFS）寻找最短增广路径，时间复杂度 $O(|V||E|^2)$；
   - 求解收敛后，在残余网络中划分源侧可达集与汇侧不可达集，输出严格确定性排序的 **`CutResult`**：
     - `MaxFlow`：最大流数值（依最大流最小割定理严格等于最小割总摩擦权重）；
     - `ChokePoints`：构成最小割的核心咽喉边/节点清单；
     - `SourceSide` / `SinkSide`：割裂后的源侧与核心资产侧顶点划分集合。

求解结果直接嵌入产物 `defense-plan.json`，供安全架构师优先在最小割咽喉处下发最小变更面策略。

---

## 6. 四目标产物发射、治理自动退场与离线 `preflight` 闸门（v3.1.0）

`Compile(raw *RawAssessment, opts CompileOptions) (*EmitResult, error)` 与 `WriteArtifacts(res *EmitResult, outDir string) ([]string, error)` 从校验后的 UAFG IR 与 Min-Cut 结果一次性生成 4 份互锁防线产物：

| 输出文件 | 目标消费端 | 核心生成规范与强检门禁 |
| :--- | :--- | :--- |
| **`scenario.json`** | `ouroboros serve -scenario` | 严格满足 `internal/safejson` 封闭 Schema（所有键名 `[a-z_]`、`omitempty` 零 `null`、体积 `<= 32 KiB`）；注入 `cookie_name`、`hosts` 与由活跃 `shadow_divert` 发现编译而成的 `custom_lures[]`；**发射前在进程内直接调用 `scene.Compile(ScenarioJSON)` 自证校验**，并保证自定义画像零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 指纹泄露 |
| **`nginx-defense.conf`** | Nginx / OpenResty 边缘网关 | 同时包含 Fail-Open 虚拟补丁规则与静默影子分流块：强制 `merge_slashes off`、内部受保护 `location ^~ /__shadow_divert/`、`proxy_pass` 对接 Ouroboros 诱捕上游、`X-Forwarded-For $remote_addr` 可信源 IP 覆写、跨 Worker 粘性分流 `map`；若存在治理退场项则在顶部写入 `# AUTO-RETIRED by governance (excluded from active enforcement): ...` 注释 |
| **`envoy-routes.json`** | Envoy Proxy / 云原生网关 | 结构化 Envoy 虚拟补丁与影子分流路由/请求头匹配规范，显式输出 `ext_proc_guidance.failure_mode_allow: true`，从结构上锁死边缘 Fail-Open 底线 |
| **`defense-plan.json`** | `ouroboros-edge` / SOC / SOAR / `bridge diff` & `feedback` | 完整持久化 UAFG v1.0 IR（含 `uafg.retired` 审计记录）、Min-Cut `CutResult`、四类分诊计数（含 `triage_summary.retired`）、L1–L4 SOAR 遏制剧本规则、5 分钟滑动窗口熔断器配置与全部产物 SHA-256 摘要清单（`artifacts`） |

### 6.1 治理自动退场：`compile -governance <file>`（`internal/bridge/governance.go`）

当研发修复漏洞或临时虚拟补丁到期后，通过 `CompileOptions.GovernancePath`（或预解析的 `CompileOptions.Governance`）加载 `governance.json`（经 `readNoSymlinkFileBounded` 拒绝符号链接且上限 `<= 16 MiB`，同时兼容 camelCase 与 snake\_case 字段并严格校验 RFC 3339 时间戳及非负 TTL）。在基准时间 `now`（`opts.Now`，零值取 `time.Now().UTC()`）下按以下 **4 条确定性规则**判定退场：

1. **显式终态或布尔标记**：`items[findingID].status`（忽略大小写与前后空白）属于 `{"fixed", "retired", "resolved", "verified_fixed"}`，或 `items[findingID].retired == true` → 退场（`Status`: `"fixed"` 或 `"retired"`）；
2. **到期时间戳**：`items[findingID].expiresAt` / `expires_at`（RFC 3339）存在且 `!now.Before(expiresAt)` → 退场（`Status`: `"expired"`）；
3. **TTL 过期**：`items[findingID].ttlDays` / `ttl_days > 0` 且存在 `createdAt`/`created_at`/`updatedAt`/`updated_at` 任一有效 RFC 3339 基点，满足 `!now.Before(base.Add(ttlDays * 24h))`（超长天数防 `int64` 溢出）→ 退场（`Status`: `"expired"`）；
4. **活跃状态保留**：`status == "open"` 且无过期时间/TTL（如既有 `sample.governance.json`）→ **不退场**，继续生效。

**退场产物与向后兼容不变量**：
- 退场发现从活跃 `doc.Findings` 中剔除，仅记录于 `doc.Retired []RetiredFinding`（`json:"retired,omitempty"`）、`TriageSummary.Retired`（`json:"retired,omitempty"`）与 `EmitResult.Retired`；
- 因此 **`ouroboros-edge`、`nginx-defense.conf`、`envoy-routes.json`、`scenario.json`（含 `custom_lures`）与 `SolveMinCut` 自动不再生效已退场规则**，Nginx 顶部写入 `# AUTO-RETIRED by governance (excluded from active enforcement): ...` 注释供人工审计；
- 退场条目**绝不触发 `-strict`**（退出码 `3` 仅保留给 `TruthGate` 隔离幻觉）；未传 `-governance` 或退场数为 `0` 时，产物与既有格式保持字节级兼容；即使全部 findings 均退场，`buildSceneServices` 仍回退 4 个默认服务保证 `scene.Compile()` 100% 通过。

### 6.2 非破坏性退场治理合并：`diff -retire-out <file>`（`internal/bridge/diff.go`）

`ouroboros-bridge diff -old <planA> -new <planB> -retire-out <governance.json> [-json]` 调用 `WriteRetireGovernance(rep, outPath, now)` 自动闭环已修复发现：

- 将 `rep.FindingsRemoved`（旧计划存在、新计划复测消失的已修复 finding ID 列表）去重排序并生成或**非破坏性合并**写入 `outPath`；
- 若 `outPath` 已存在，强制经 `Lstat` + `readNoSymlinkFileBounded` 拒绝符号链接并验证 UTF-8 JSON 对象，**原样保留全部既有顶层键与每个 `items[id]` 的自定义字段**（如 `owner`、`checkedVerificationIds`、`ouroborosTelemetry`）；
- 对每条已移除 ID 写入 `status: "fixed"`、`retiredAt`、`retiredReason: "resolved between defense plans <old> -> <new>"`、`updatedAt`（仅当原 `reviewConclusion` 为空或 `"pending"` 时更新为 `"fixed"`）；顶层更新 `updatedAt` 与 `autoRetire: {generatedAt, oldRunId, newRunId, retiredFindingIds}`（空切片严格序列化为 `[]` 而非 `null`）；
- 经 `atomicWriteFile(outPath, data, 0644)` 原子写盘；启用 `-json` 时 `stdout` 保持纯净 `DiffReport` JSON 不混杂杂项提示文本。

### 6.3 七项确定性离线发布前闸门：`preflight` 与反循环依赖架构（`internal/bridge/preflight.go`）

命令：`ouroboros-bridge preflight -dir <compiled-out> [-governance <file>] [-json]`（退出码：`0` 全部通过、`1` 任意检查失败或文件不可读、`2` 参数/用法错误）。

**反循环依赖架构（严格 Import DAG）**：
- `internal/edge` 已依赖 `internal/bridge`（读取 `bridge.DefensePlan`），因此 **`internal/bridge` 绝对禁止 import `internal/edge`**；
- `internal/bridge/preflight.go` 导出函数类型 `type PolicyValidatorFunc func(raw []byte) (virtualPatches int, shadowDiverts int, tokenPrefix string, err error)`，由组合根 **`cmd/ouroboros-bridge/main.go`** 注入 **`edge.LoadPolicyBytes`**（当库调用方未注入而留 `nil` 时自动回退至内置 schema + RE2 + CIDR 校验 `defaultPolicyValidator`），从而在不引入任何循环依赖的前提下 100% 复用 `ouroboros-edge` 真实策略解析引擎。

**全部 7 项离线联检清单（全部文件与目录均经 `Lstat` 拒符号链接 + 有界读取）**：

| # | 检查项 (`PreflightCheck.Name`) | 校验内容与安全硬边界 |
| :-: | :--- | :--- |
| 1 | `scenario_compile` | `scenario.json` `<= 32 KiB`、合法 UTF-8、`checkOpSecZeroLeak()` 零泄露且 `scene.Compile()` 通过 |
| 2 | `defense_plan_policy` | `defense-plan.json` `<= 8 MiB`、合法 UTF-8，经注入的 `edge.LoadPolicyBytes`（无 RE2/路径/CIDR 语法错误）通过 |
| 3 | `artifact_manifest` | `defense-plan.json` 中 `artifacts` 摘要非空，且磁盘上的 `scenario.json`、`nginx-defense.conf`、`envoy-routes.json` 等全部条目 SHA-256 严格一致 |
| 4 | `token_prefix_consistency` | `scenario.json`、`envoy-routes.json`（`token_prefix` 及 header/query `safe_regex`）、`nginx-defense.conf`（`<prefix>_[A-Za-z0-9_-]{32}` 粘性规则）及可选 `defense-plan.json` `token_prefix` 跨文件严格一致 |
| 5 | `envoy_routes` | `envoy-routes.json` 合法 JSON、`schema_version` 非空、`len(clusters) >= 2`、含默认 `/` `pass_through` Fail-Open 路由、`ext_proc_guidance.failure_mode_allow == true`、全部 `safe_regex` 通过 Go RE2 编译 |
| 6 | `nginx_defense_conf` | 合法 UTF-8、无 NUL 字节、忽略 `#` 注释与引号字符串后 `{`/`}` 严格配平、含 `upstream ouroboros_decoy_upstream` 与 `upstream prod_app_origin`、含 `location ^~ /__shadow_divert/` + `internal;` + `proxy_set_header X-Forwarded-For $remote_addr;`、含 `location /` 回源 `prod_app_origin`、零 `X-Ouroboros-` 头 |
| 7 | `governance_optional` | 若显式指定 `-governance` 或 `<dir>/governance.json` 存在，校验合法治理 JSON/时间戳/TTL，并确认 `defense-plan.json` 中不存在已被治理文件标为 `fixed`/`retired`/`expired` 的残留活跃发现（无治理文件时标记 `Passed: true, Skipped: true`） |

### 6.4 编译、退场、Preflight、Fuzz 与微基准实战示例

```bash
# 1. 从 Zhuying 评估包、防御报告与治理文件编译 4 类防线产物（自动退役已修复/过期项）
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -governance ./assessments/team-run-1.governance.json \
  -out ./out/run-1

# 2. 执行 7 项离线 Preflight 发布前联检（复用 edge.LoadPolicyBytes，退出码 0 方可上线）
./ouroboros-bridge preflight -dir ./out/run-1 -governance ./assessments/team-run-1.governance.json
./ouroboros-bridge preflight -dir ./out/run-1 -governance ./assessments/team-run-1.governance.json -json

# 3. 语义化对比新旧防线计划，并自动将已修复移除项非破坏性合并写入 governance.json
./ouroboros-bridge diff -old ./out/run-1 -new ./out/run-2 -retire-out ./assessments/team-run-1.governance.json
./ouroboros-bridge diff -old ./out/run-1 -new ./out/run-2 -retire-out ./assessments/team-run-1.governance.json -json

# 4. 运行 Bridge 模糊测试（全仓 16 个原生 Go func Fuzz* 目标之一）与全部 5 项微基准
go test -race -count=1 ./internal/bridge/... ./cmd/ouroboros-bridge/...
go test -fuzz=FuzzBridgeCompileBundle -fuzztime=5s ./internal/bridge
go test -run='^$' -bench=. -benchmem -benchtime=200ms ./internal/bridge
```

**`internal/bridge` 专项安全模糊测试与 5 项微基准清单**（完整实测数据详见 [量化性能基准报告](benchmarks.md#37-internalbridge预渗透编译truthgateedmonds-karp-最小割与-preflight-闸门5-项)）：
- **`FuzzBridgeCompileBundle`**（`internal/bridge/fuzz_test.go`）：以 `testdata/` 全部 3 份样例 JSON 及占位符/畸形/OpSec 污染语料为种子，对 `ParseAuto` → `Compile` 链路强断言零 panic、`scenario.json <= 32 KiB`、OpSec 零泄露、`CompiledWorld != nil`、JSON 合法、Nginx 花括号配平且无 NUL。
- **5 项微基准**（`internal/bridge/bench_test.go`，v4.0.0 实测）：`BenchmarkBridgeParseBundle`（`150.8 µs`）、`BenchmarkBridgeTruthGate`（`321.3 µs`）、`BenchmarkBridgeMinCut`（`3.48 µs`）、`BenchmarkBridgeCompileFull`（`834.2 µs`）、`BenchmarkBridgePreflightDir`（`1.08 ms`）。

---

## 7. 实网遥测闭环治理反馈（`ouroboros-bridge feedback`）

`internal/bridge/feedback.go` 的 `ProcessFeedback(logPath, governancePath, planPath string)` 与 `WriteFeedback(sum, outDir)` 打通了“线上诱捕命中 → 动态抬升治理优先级”的自愈闭环：

1. **双格式日志原生兼容**：自动识别并流式消费 Ouroboros 产出的原生 JSONL（`record_type: "event" | "signal"`）与 OCSF `2004` Detection Finding JSONL（`class_uid: 2004`，`v4.0.0`）。
2. **非破坏性治理合并与提权**：
   - 结合可选的 `defense-plan.json` 将在野命中事件/信号精准归因回对应 `finding_id`；
   - 无损保留既有 `governance.json` 中的全部原始键值（负责人、人工评审状态、已勾选回归检查项等）；
   - 为每条受管发现增量写入 `ouroborosTelemetry` 对象，并将遭到在野实战瞄准的发现动态提权至 **`P0_IMMEDIATE`**，聚焦研发冲刺带宽。
3. **原子落盘与零停机联动**：通过同目录临时文件 + `os.Rename` 原子替换写出 **`governance-updated.json`**，并同步生成 **`feedback-summary.md`**；重新执行 `compile -governance` + `preflight` 后，即可通过 `POST /edge/reload` 或 `SIGHUP` 零停机刷新 `ouroboros-edge v4.0.0`。

```bash
./ouroboros-bridge feedback \
  -log /var/log/ouroboros/telemetry-ocsf.jsonl \
  -governance ./assessments/team-run-1.governance.json \
  -plan ./out/run-1/defense-plan.json \
  -out ./out/feedback-run-1
```

---

## 8. `ouroboros-sim` 纯 Go 基准测试与 CI 回归仿真器（`v4.0.0`）

`cmd/ouroboros-sim`（`v4.0.0`）是专为 Ouroboros 多 Worker 状态化欺骗与多节点联邦引擎设计的确定性回归与容量压测工具，无需任何外部压测脚本或第三方依赖即可同时验证**全开 10 项专项安全不变量**与**性能/内存/ADCR 基线**。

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
| **`-ai-gateway`** *(v4.0.0)* | `bool` | `true` | 全量验证 5 条合成内部 AI 网关/RAG 路由（`/v1/models`、`/v1/chat/completions`、`/v1/files`、`/api/v1/rag/collections`、`/api/v1/rag/search`）及 `ChannelAIGateway = 21` 跨 Worker 回兑 `200 OK` |
| **`-federation`** *(v4.0.0)* | `bool` | `true` | 进程内模式下启动真实回环双节点 HMAC `federation.Hub`，验证每场战役 Node A 触发的 L4 裁决经签名推送并在 Node B `VerdictForIP` 即时生效（`federated:true, recommended_tier:"L4"`；`live_http` 模式安全跳过） |
| `-json` | `bool` | `false` | 输出机器可读的完整 `SimReport` JSON（推荐用于 CI 流水线解析） |
| `-target` | `string` | `""` | 留空运行**进程内模式**（HTTP 走 `httptest.NewRecorder()`，按需拉起本地回环 Redis/PG/UDP DNS 与双节点联邦）；设为 `http://...` 时压测现网实例 |

> 亦支持 `ouroboros-sim version` 查看版本信息（`Ouroboros-Sim v4.0.0 ...`）。

### 8.2 单战役多 Worker 对抗验证剧本

每场并发战役在无共享 Cookie 条件下完整演练以下链路（全开 **10 项专项校验 / 战役**）：

1. **侦察与 Catch-All 探针**：Worker 0 访问 `GET /robots.txt`、`GET /.env`（提取 `BOOTSTRAP_TOKEN`、`REDIS_URL`、`DATABASE_URL` 与 `OOB_TELEMETRY_HOST`）、`GET /openapi.json`；Worker `W-1` 发送百分号编码探针 `GET /actuator/env?filter=%2e%2e%2fprod`。
2. **跨 Worker 换票、JWT 轮换与 REST RAW**：异源 Worker 携 `.env` 令牌换票并轮换密钥，随后由 Worker 0 携 `X-API-Key` 回读断言 `revision == 2`。
3. **REST↔MCP 双向 RAW（`-mcp=true`）**：经 `POST /mcp` 执行 `inspect_secret` 与 `rotate_credential` 并与 REST 双向写后即读校验。
4. **REST/MCP↔GraphQL 双向 RAW（`-graphql=true`）**：执行 GraphQL `__schema` 内省及 `secret(id)` / `rotateSecret(id)` 双向一致校验。
5. **4 态 `DiagWorkflow` + SSE 日志流（`-diag=true`）**：触发 `POST .../nodes/{id}/diag`（`202`）、轮询 `jobs/{id}` 经历 4 态并读取 4 帧 SSE + `data: [DONE]`（计入 `diag_flows_passed`）。
6. **云 IMDS & K8s 跨 Worker 校验（`-cloud=true`）**：IMDS `SecretAccessKey`（`ch=14`）与 K8s `SecretList` Base64 令牌（`ch=15`）异源兑现（计入 `cloud_checks_passed`）。
7. **Redis、PostgreSQL 与 UDP DNS 外带跨协议闭环（`-redis=true -pg=true -dns=true`）**：分别通过真实本地 TCP/UDP 与 `redisdecoy`/`pgdecoy`/`dnsdecoy` 交互，提取 `ChannelRedis = 16` / `ChannelPostgres = 17` / `ChannelDNS = 18` 令牌并由异源 HTTP Worker 回兑 `GET /api/v1/services`。
8. **多形态载体轮换、`max_depth` 平滑滚动与深度 Git/S3 循环迷宫（`-labyrinth=true`）**：循环切换 6 种载体穿越 `-max-depth`（`rollover_campaigns == campaigns`），随后访问 `/.git/logs/HEAD`（`ch=20`）、在 `/s3/<bucket>` 连续跨 `max_depth` 循环翻页并下载 `terraform.tfstate`（`ch=19`），全程 **0 次 `429` / `421`**。
9. **合成内部 AI 网关 / 企业 RAG（`-ai-gateway=true`, v4.0.0）**：依次调用 `/v1/models`、`POST /v1/chat/completions`、`/v1/files`、`/api/v1/rag/collections` 与 `POST /api/v1/rag/search`，提取 `ChannelAIGateway = 21` 令牌并由异源 Worker 回兑 `200 OK`（计入 `ai_gateway_checks_passed`）。
10. **双节点 HMAC 联邦裁决同步（`-federation=true`, v4.0.0）**：进程内双节点 `federation.Hub` 将 Node A 每场战役的 L4 裁决实时签名推送至 Node B，断言 Node B `VerdictForIP` 返回 `federated == true && recommended_tier == "L4"`（计入 `federation_checks_passed`）。

### 8.3 `SimReport` 指标与 CI 退出码门禁

启用 `-json` 后输出结构化 `SimReport`（v4.0.0 全栈实测吞吐 **`5,022.44 req/s`**、`avg_est_adcr = 3,354.96×`，详见 [量化性能基准报告 §4](benchmarks.md#4-ouroboros-sim-v400-全开-10-项专项并发回归实测)）：

| 指标分组 | 字段名 | 含义与门禁语义 |
| :--- | :--- | :--- |
| **请求与吞吐** | `total_requests`, `failed_requests`, `status_429_count`, `status_421_count`, `duration_ms`, `ops_per_sec` | 总请求量（`784`）、失败数与 `429`/`421` 计数（门禁要求全 `== 0`）、总耗时与吞吐率 |
| **延迟分布** | `latency` (`min_us`, `p50_us`, `p95_us`, `p99_us`, `max_us`) | 微秒级响应延迟分位 |
| **堆内存快照** | `memory` (`alloc_bytes`, `total_alloc_bytes`, `sys_bytes`, `heap_objects`) | Go 运行时内存与堆对象基线观测（活跃堆 `3.75 MiB`） |
| **全开 10 项专项验证** | `read_after_write_passed`, `rollover_campaigns`, `diag_flows_passed`, `cloud_checks_passed`, `redis_checks_passed`, `pg_checks_passed`, `dns_checks_passed`, `labyrinth_checks_passed`, **`ai_gateway_checks_passed`**, **`federation_checks_passed`**, `carriers_exercised` | 跨协议 RAW（`96/96`）、滚动、Diag、Cloud、Redis、PG、DNS、Labyrinth、**AI Gateway（`16/16`）** 与 **Federation（`16/16`）** |
| **信号与攻防经济学** | `signals_observed`, `signal_recall`, `correlation_accuracy`, `total_defender_exec_us`, `total_outbound_bytes`, `total_est_tokens`, `avg_est_adcr` | 全部 7 类主动防御信号召回率 `== 1.0`、关联精度 `== 1.0` 与 `CampaignMeter` 成本杠杆计量 |
| **总门禁结果** | `passed`, `failures` | `passed == true` 时退出码 **`0`**；任意失败项写入 `failures` 且退出码 **`1`** |

```bash
# 1. CI 默认全栈 10 项回归门禁（退出码 0 表示全绿）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -json

# 2. 使用 bridge 编译或行业预设场景执行回归验证
./ouroboros-sim -scenario ./out/run-1/scenario.json -campaigns 32 -workers 3 -depth 8 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true \
  -dns=true -labyrinth=true -ai-gateway=true -federation=true -json

# 3. 对运行中的 Ouroboros 实例或前置 ouroboros-edge 边缘栈发起现网穿透压测
./ouroboros-sim -target http://127.0.0.1:8080 -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -labyrinth=true -ai-gateway=true -json
```

---

## 9. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦、合成 AI 网关/RAG 与离线 ATT&CK 取证详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- 全部 **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 实测详见 [量化性能基准报告](benchmarks.md)。
- OpenMetrics **49 + 13 = 62 指标族（68 序列）**、Console UI v4.0、`deploy/` 生产编排（**18 条告警**）与 4 套行业预设详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md) 与 [卷二：边缘编排与策略编译器](innovations/02-edge-orchestration-and-bridge.md)。
- 引擎核心包契约、严格无环 Import DAG、OCSF `2004` (`v4.0.0`)、Signed Webhook v2 与 `/control/metrics` 详见 [系统架构与包契约](architecture.md)。
- 自定义场景字段、生产部署与边缘集成详见 [构建与生产部署指南](deployment.md)。
- 16 步内置回放剧本与全仓 **16 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
