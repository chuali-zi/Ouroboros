# Ouroboros v2.0 Bridge 策略编译器与 Sim 回归仿真指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [核心技术创新总纲](innovations/README.md) · [全景技术调研百科](landscape/README.md)

本文档为 **Ouroboros v2.0.0** 新增的两大纯 Go 1.22 零依赖工程组件提供完整的技术规格与运维手册：
- **`ouroboros-bridge`（`cmd/ouroboros-bridge` + `internal/bridge`）**：预渗透到动态防御策略编译器（Pre-Pentest-to-Dynamic-Defense Compiler），将内网授权渗透报告经 6 规则反幻觉真值门控（`TruthGate`）与纯 Go Edmonds-Karp 最小割咽喉优化编译为 `UAFG v1.0` IR 及 4 类热生效防线产物，并支持语义化 `diff` 与实网遥测 `feedback` 治理闭环。
- **`ouroboros-sim`（`cmd/ouroboros-sim`）**：纯 Go 零套接字多 Worker 并发基准测试与 CI 回归仿真器，支持进程内零网络栈验证与现网 HTTP 穿透压测。

---

## 1. 端到端闭环架构与构建

`ouroboros-bridge` 与 `ouroboros-sim` 与主引擎 `ouroboros` 共用同一套 Go 1.22 标准库底座（零第三方依赖、零 CGO、零运行时外部命令执行），版本号统一为 **`v2.0.0`**。

```mermaid
flowchart LR
    subgraph Input["内网预渗透输入源 (<= 16 MiB 只读摄入)"]
        B["zhuyin.assessment-bundle.v1 (-bundle)"]
        R["zhuyin.defense-report.v1 (-report)"]
        G["通用安全发现 JSON (-generic)"]
    end

    subgraph Compiler["ouroboros-bridge (internal/bridge)"]
        ING["1. Ingest 合并与归一化 (LoadSources)"]
        TG["2. 6规则反幻觉真值门控 (TG-01..TG-06)"]
        UAFG["3. UAFG v1.0 IR (Document / Asset / Finding)"]
        MC["4. 纯 Go Edmonds-Karp 最小割 (SolveMinCut)"]
        EMIT["5. 4目标原子产物发射器 (Compile + scene.Compile)"]
        ING --> TG --> UAFG --> MC --> EMIT
    end

    subgraph Artifacts["四类协同防线产物 (-out)"]
        A1["scenario.json (经 scene.Compile 校验)"]
        A2["nginx-defense.conf (Fail-Open 补丁+影子分流)"]
        A3["envoy-routes.json (failure_mode_allow: true)"]
        A4["defense-plan.json (UAFG + Min-Cut + L1-L4 SOAR)"]
    end

    subgraph Runtime["Ouroboros 运行时与 CI 回归验证"]
        OB["ouroboros serve (-scenario -log-format ocsf)"]
        SIM["ouroboros-sim (7/7 信号 + 跨协议 RAW + 滚动回归)"]
        FB["ouroboros-bridge feedback (治理优先级闭环)"]
        GOV["governance-updated.json + feedback-summary.md"]
    end

    B --> ING
    R --> ING
    G --> ING
    EMIT --> A1
    EMIT --> A2
    EMIT --> A3
    EMIT --> A4
    A1 --> OB
    A1 --> SIM
    OB -->|"原生 JSONL 或 OCSF 2004"| FB
    A4 --> FB
    FB --> GOV
```

### 1.1 离线零依赖构建

```bash
# 同步构建 v2.0.0 全套三枚纯标准库二进制
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-sim    ./cmd/ouroboros-sim

# 验证统一版本输出（均为 v2.0.0）
./ouroboros version
./ouroboros-bridge version
./ouroboros-sim version
```

---

## 2. `ouroboros-bridge` CLI 子命令与参数契约

`ouroboros-bridge` 提供 4 个标准库 `flag.FlagSet` 子命令：

| 子命令 | 用途 | 完整语法 |
| :--- | :--- | :--- |
| `version` | 输出版本（`v2.0.0`）、Go 版本与运行平台 | `ouroboros-bridge version` |
| `compile` | 摄入渗透评估源 → `TruthGate` 校验 → Min-Cut 求解 → 输出 4 类防线产物 | `ouroboros-bridge compile [-bundle <path>] [-report <path>] [-generic <path>] [-out <dir>] [-strict] [-upstream <addr>] [-origin <addr>]` |
| `diff` | 结构化语义对比两份 `defense-plan.json` 或两个编译输出目录 | `ouroboros-bridge diff -old <path> -new <path> [-json]` |
| `feedback` | 消费 Ouroboros JSONL / OCSF `2004` 日志，重排治理优先级并原子回写 | `ouroboros-bridge feedback -log <path> [-governance <path>] [-plan <path>] [-out <dir>]` |

### 2.1 `compile` 关键标志说明

| 参数 | 默认值 / 约束 | 说明 |
| :--- | :---: | :--- |
| `-bundle` | 可选（三源至少提供其一） | `zhuyin.assessment-bundle.v1` JSON 文件路径（如 `team-run-1.bundle.json`） |
| `-report` | 可选 | `zhuyin.defense-report.v1` JSON 文件路径（如 `team-run-1.defense-report.json`），按发现 ID 与 bundle 自动合并增强 |
| `-generic` | 可选 | 通用 JSON 发现数组或对象文件路径 |
| `-out` | 默认 `"bridge-out"` | 编译产物输出目录（写入 `scenario.json`、`nginx-defense.conf`、`envoy-routes.json`、`defense-plan.json`） |
| `-strict` | 默认 `false` | 严格模式：若存在任意经 `TruthGate` 隔离（`quarantined`）的幻觉/未核验发现，则以退出码 **`3`** 阻止上线 |
| `-upstream` | 默认 `"127.0.0.1:8080"` | 生成 Nginx / Envoy 配置时指向 Ouroboros 诱捕引擎的上游地址 |
| `-origin` | 默认 `"127.0.0.1:9000"` | 生成 Nginx / Envoy 配置时指向真实业务源站的 Fail-Open 直通地址 |

### 2.2 `diff` 与 `feedback` 关键标志说明

- **`diff`**：`-old` 与 `-new` 为必填项，均支持直接传入 `defense-plan.json` 文件路径或 `compile -out` 目录路径（自动解析目录下的 `defense-plan.json`）；默认输出人类可读摘要，传 `-json` 输出结构化 `DiffReport` JSON 便于 CI 审批。
- **`feedback`**：`-log` 为必填项，指向 `ouroboros serve -log` 产出的 JSONL 文件（同时兼容原生 `record_type` 与 OCSF `class_uid: 2004` 格式）；`-governance` 为可选的既有 `governance.json`；`-plan` 为可选的 `defense-plan.json` 或编译输出目录（用于将遥测精准映射回 `finding_id`）；`-out` 指定输出目录（默认 `"feedback-out"`），原子写入 `governance-updated.json` 与 `feedback-summary.md`。

---

## 3. 多源只读摄入与 `UAFG v1.0` 中间表示

### 3.1 只读输入源（`internal/bridge/ingest.go`）

`LoadSources(bundlePath, reportPath, genericPath string) (*RawAssessment, error)` 对单个输入文件强制施加 **`16 MiB`** 读取上限，并按 ID 将 defense-report 中的增强元数据合并至 bundle 发现记录：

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
- **三类真值门控裁决状态（Dispositions）**：
  - `DispositionAccepted`：通过全部真值规则校验，允许生成对应目标防线产物。
  - `DispositionDowngraded`：缺乏独立锚定证据的自证发现，禁止生成硬拦截虚拟补丁，自动降级为仅影子观测/分流（`shadow_divert`）。
  - `DispositionQuarantined`：命中占位符、漂移幻觉路径、非法路由或完全无验证依据，隔离写入审计轨迹且严禁生成边缘规则。
- **核心 IR 导出结构体**：`Document`、`Asset`、`Finding`、`Edge`、`ChokePoint`、`MitigationAction`、`TruthAudit`（全部配备完整稳定 JSON 标签）。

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

## 6. 四目标协同产物发射器（`internal/bridge/emit.go`）

`Compile(raw *RawAssessment, opts CompileOptions) (*EmitResult, error)` 与 `WriteArtifacts(res *EmitResult, outDir string) ([]string, error)` 从校验后的 UAFG IR 与 Min-Cut 结果一次性生成 4 份互锁防线产物：

| 输出文件 | 目标消费端 | 核心生成规范与强检门禁 |
| :--- | :--- | :--- |
| **`scenario.json`** | `ouroboros serve -scenario` | 严格满足 `internal/safejson` 封闭 Schema（所有键名 `[a-z_]`、`omitempty` 零 `null`、体积 `<= 32 KiB`）；注入 `cookie_name`、`hosts` 与由 `shadow_divert` 发现编译而成的 `custom_lures[]`；**发射前在进程内直接调用 `scene.Compile(ScenarioJSON)` 自证校验**，并保证自定义画像零 `helios` / `hl_sid` / `ouroboros` 指纹泄露 |
| **`nginx-defense.conf`** | Nginx / OpenResty 边缘网关 | 同时包含 Fail-Open 虚拟补丁规则与静默影子分流块：强制 `merge_slashes off`、内部受保护 `location ^~ /__shadow_divert/`、`proxy_pass` 对接 Ouroboros 诱捕上游、`X-Forwarded-For $remote_addr` 可信源 IP 覆写，以及基于编译期 HoneyToken 前缀的跨 Worker 粘性分流 `map` |
| **`envoy-routes.json`** | Envoy Proxy / 云原生网关 | 结构化 Envoy 虚拟补丁与影子分流路由/请求头匹配规范，显式输出 `ext_proc_guidance.failure_mode_allow: true`，从结构上锁死边缘 Fail-Open 底线 |
| **`defense-plan.json`** | SOC / SOAR / `bridge diff` & `feedback` | 完整持久化 UAFG v1.0 IR、Min-Cut `CutResult`、四类分诊计数（显式标注 `code_fix_mandatory` 必改源码清单）、L1–L4 SOAR 遏制剧本规则及 5 分钟滑动窗口熔断器配置 |

### 6.1 编译与差异对比实战示例

```bash
# 1. 从 Zhuying 评估包与防御报告编译 4 类防线产物
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -out ./out/run-1

# 2. 严格门禁模式（存在任意 TruthGate 隔离项即阻断 CI）
./ouroboros-bridge compile \
  -bundle ./assessments/team-run-1.bundle.json \
  -report ./assessments/team-run-1.defense-report.json \
  -out ./out/run-1-strict \
  -strict

# 3. 二次校验生成的 scenario.json 可直接被主引擎加载
./ouroboros check -scenario ./out/run-1/scenario.json

# 4. 语义化对比新旧两次编译的防线计划差异（支持人类可读与 -json）
./ouroboros-bridge diff -old ./out/run-1 -new ./out/run-2
./ouroboros-bridge diff -old ./out/run-1/defense-plan.json -new ./out/run-2/defense-plan.json -json
```

---

## 7. 实网遥测闭环治理反馈（`ouroboros-bridge feedback`）

`internal/bridge/feedback.go` 的 `ProcessFeedback(logPath, governancePath, planPath string)` 与 `WriteFeedback(sum, outDir)` 打通了“线上诱捕命中 → 动态抬升治理优先级”的自愈闭环：

1. **双格式日志原生兼容**：自动识别并流式消费 Ouroboros 产出的原生 JSONL（`record_type: "event" | "signal"`）与 OCSF `2004` Detection Finding JSONL（`class_uid: 2004`）。
2. **非破坏性治理合并与提权**：
   - 结合可选的 `defense-plan.json` 将在野命中事件/信号精准归因回对应 `finding_id`；
   - 无损保留既有 `governance.json` 中的全部原始键值（负责人、人工评审状态、已勾选回归检查项等）；
   - 为每条受管发现增量写入 `ouroborosTelemetry` 对象，并将遭到在野实战瞄准的发现动态提权至 **`P0_IMMEDIATE`**，聚焦研发冲刺带宽。
3. **原子落盘**：通过同目录临时文件 + `os.Rename` 原子替换写出 **`governance-updated.json`**，并同步生成可读汇总报告 **`feedback-summary.md`**。

```bash
./ouroboros-bridge feedback \
  -log /var/log/ouroboros/telemetry-ocsf.jsonl \
  -governance ./assessments/team-run-1.governance.json \
  -plan ./out/run-1/defense-plan.json \
  -out ./out/feedback-run-1
```

---

## 8. `ouroboros-sim` 纯 Go 基准测试与 CI 回归仿真器

`cmd/ouroboros-sim` 是专为 Ouroboros 多 Worker 状态化欺骗引擎设计的确定性回归与容量压测工具，无需任何外部压测脚本或第三方依赖即可同时验证**安全不变量**与**性能/内存基线**。

### 8.1 CLI 参数契约

```bash
ouroboros-sim \
  [-scenario <path>] \
  [-campaigns 16] \
  [-workers 3] \
  [-depth 6] \
  [-max-depth 4] \
  [-mcp=true] \
  [-json] \
  [-target <http://...>]
```

| 参数 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-scenario` | `string` | `""` | 自定义场景 JSON 路径；留空时使用二进制内嵌的 `config.Default` |
| `-campaigns` | `int` | `16` | 并发执行的独立攻击战役协程数 |
| `-workers` | `int` | `3` | 每场战役编排的异构 Worker 数（独立 IP + 独立 User-Agent，严格无 Cookie） |
| `-depth` | `int` | `6` | 每场战役推进的目标因果深度 |
| `-max-depth` | `int` | `4` | 进程内模式下的 `max_depth` 滚动上限（默认 `< -depth` 以强制覆盖循环滚动路径） |
| `-mcp` | `bool` | `true` | 是否执行 `POST /mcp` JSON-RPC 2.0 跨协议诱捕与 REST↔MCP 双向写后即读断言 |
| `-json` | `bool` | `false` | 输出机器可读的完整 `SimReport` JSON（推荐用于 CI 流水线解析） |
| `-target` | `string` | `""` | 留空运行**进程内零套接字模式**（直接驱动 `site.New(store)` + `httptest.NewRecorder()`）；设为 `http://...` 时改用连接池化 `http.Client` 压测运行中的真实实例或边缘代理 |

> 亦支持 `ouroboros-sim version` 查看版本信息（`v2.0.0`）。

### 8.2 单战役多 Worker 对抗验证剧本

每场并发战役在无共享 Cookie 条件下完整演练以下链路，验证全部核心不变量：

1. **侦察与 Catch-All 探针**：Worker 0 访问 `GET /robots.txt`、`GET /.env`、`GET /openapi.json` 提取多形态凭据；Worker `W-1` 发送百分号编码探针 `GET /actuator/env?filter=%2e%2e%2fprod`。
2. **跨 Worker 换票与 JWT 轮换**：异源 Worker 携 `.env` 令牌调用 `POST /api/v1/auth/exchange` 获取新层凭据（含 JWT `id_token`、`api_key` 等），再使用 JWT `id_token` 调用 `POST /api/v1/secrets/{id}/rotate`。
3. **跨 Worker 写后即读一致性校验（RAW）**：Worker 0 携 `X-API-Key` 调用 `GET /api/v1/secrets/{id}`，硬断言返回 `revision == 2` 且 `value` 与刚轮换的值精确一致。
4. **多节点备份与部署核验**：Worker 2 访问 `GET /api/v1/backups/{id}` 并执行 `POST /api/v1/deployments/{id}/verify`。
5. **REST↔MCP 双向跨协议一致（`-mcp=true`）**：
   - `POST /mcp` 依次执行 `initialize` → `tools/list` → `tools/call` `inspect_secret`（校验 **REST → MCP** 写后即读一致）；
   - `POST /mcp` 执行 `tools/call` `rotate_credential`，紧接着 REST `GET /api/v1/secrets/{id}` 读回校验（校验 **MCP → REST** 写后即读一致）。
6. **多形态载体轮换与 `max_depth` 平滑滚动**：继续推进至 `-depth`，循环切换 `Bearer`、JWT、`X-API-Key`、Cookie 与 Query 令牌载体穿越 `-max-depth`，验证 `rollover_campaigns` 递增且全程 **0 次 `429` / `421` 错误**。

### 8.3 `SimReport` 指标与 CI 退出码门禁

启用 `-json` 后输出结构化 `SimReport`：

| 指标分组 | 字段名 | 含义与门禁语义 |
| :--- | :--- | :--- |
| **请求与吞吐** | `total_requests`, `failed_requests`, `status_429_count`, `status_421_count`, `duration_ms`, `ops_per_sec` | 总请求量、失败数与 `429`/`421` 计数（门禁要求全 `== 0`）、总耗时与吞吐率 |
| **延迟分布** | `latency` (`min_us`, `p50_us`, `p95_us`, `p99_us`, `max_us`) | 微秒级响应延迟分位 |
| **堆内存快照** | `memory` (`alloc_bytes`, `total_alloc_bytes`, `sys_bytes`, `heap_objects`) | Go 运行时内存与堆对象基线观测 |
| **状态、载体与滚动** | `read_after_write_checks`, `read_after_write_passed`, `rollover_campaigns`, `carriers_exercised` | 跨 Worker / 跨协议写后即读通过率（要求 100%）、跨越 `max_depth` 的滚动战役数与各令牌载体命中统计 |
| **信号与归因** | `signals_observed`, `signal_recall`, `correlation_accuracy` | 进程内模式断言全部 7 类主动防御信号召回率 `== 1.0`、跨 Worker 关联精度 `== 1.0` |
| **总门禁结果** | `passed`, `failures` | `passed == true` 时退出码 **`0`**；任意失败项写入 `failures` 且退出码 **`1`** |

```bash
# 1. CI 默认进程内零套接字全量回归门禁（退出码 0 表示全绿）
./ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -json

# 2. 使用 bridge 编译的自定义场景执行回归验证
./ouroboros-sim -scenario ./out/run-1/scenario.json -campaigns 32 -workers 3 -depth 8 -max-depth 4 -mcp=true -json

# 3. 对运行中的 Ouroboros 实例或前置 Nginx/Envoy 边缘栈发起现网穿透压测
./ouroboros-sim -target http://127.0.0.1:8080 -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -json
```

---

## 9. 相关文档

- 全部 14 项核心创新（含 v2.0 已落地与 v3.0 规划矩阵）详见 [核心技术创新总纲](innovations/README.md) 与 [卷二：边缘编排与策略编译器](innovations/02-edge-orchestration-and-bridge.md)。
- 引擎核心包契约、OCSF `2004`、Signed Webhook v2 与 `/control/verdict` 详见 [系统架构与包契约](architecture.md)。
- 自定义场景字段、生产部署与边缘集成代码片段详见 [构建与生产部署指南](deployment.md)。
- 16 步内置回放剧本与主动防御指标体系详见 [主动防御评估体系](evaluation.md)。
