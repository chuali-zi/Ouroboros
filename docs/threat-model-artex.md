# 自主进攻型 AI Agent（ARTEX 类）威胁模型与主动反制映射

- **适用版本**：Ouroboros `v2.0.0`
- **分析范围**：面向运行期自主进攻型多 Agent 框架（ARTEX 类架构）的主动欺骗诱捕、预渗透动态防线与早期入侵检测（明确区别于研发期静态代码审计）
- **关联文档**：[README](../README.md) · [SECURITY](../SECURITY.md) · [产品需求文档](prd.md) · [系统架构](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [生产部署指南](deployment.md) · [验证与评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

---

## 1. 威胁范式跃迁：解剖 ARTEX 类自主进攻框架

传统自动化攻击以无状态扫描器（如 Nuclei、目录爆破脚本）为主，其行为呈扁平、单步、短上下文特征；人工红队虽擅长多步推理，但受限于操作速度与人力并发。以 **ARTEX 类多 Agent 自主渗透框架**为代表的新一代进攻系统，正在同时打破“速度上限”与“推理上限”。

### 1.1 核心架构组件

ARTEX 类自主进攻框架通常由四个紧密耦合的模块组成闭环：

1. **战略规划器（Planner / Orchestrator）**
   负责拆解进攻目标、维护攻击假设树与任务优先级队列。Planner 持续消费执行反馈，一旦检测到高价值信息增益（例如有效的环境变量令牌、清晰的 OpenAPI 定义、写操作生效反馈或新暴露的下游资源 ID），便立即提升该路径权重并派生深度利用子任务。
2. **并行执行节点池（Parallel Workers）**
   Planner 按子任务类型并发调度多个轻状态或无状态 Worker（如广度侦察 Worker、API 鉴权与提权 Worker、浏览器渲染与 MCP 验证 Worker）。这些 Worker 常运行在**异构 HTTP / MCP 工具栈**（`curl`、`python-httpx`、`HeadlessChrome`）甚至**不同代理出口 IP** 之上，彼此**不共享浏览器 Cookie Jar**。
3. **工具链与协议适配器（Toolchain）**
   封装了目录与配置文件枚举（`robots.txt`、`.env`、`.git/config`）、OpenAPI / Swagger 自动解析、多位置多形态凭据注入（Bearer / JWT / API Key / Cookie / Query / JSON / MCP）、API 状态变更调用以及框架探测（Spring Actuator、GraphQL、路径编码绕过等）。
4. **共享发现图谱（Shared Findings Graph / Knowledge Store）**
   多 Agent 协同的神经中枢。Worker A 在侦察阶段抓取的凭据、内部域名、服务清单与密钥 ID 被结构化写入 Findings Graph；Planner 随即据此调度 Worker B 与 Worker C 直接携带新凭据开展横向验证与权限升级，使攻击链路以**机器速度跨节点与跨协议接力**。

```mermaid
flowchart TB
    subgraph ARTEX["ARTEX 类自主进攻框架"]
        PL["Planner 战略规划器 — 目标树 / 优先级调度 / 预算分配"]
        FG["Shared Findings Graph — 共享发现图谱 (凭据 / 端点 / 资源 ID)"]
        WA["Worker A (侦察) — curl / IP-1 / 无共享 Cookie"]
        WB["Worker B (提权与轮换) — python-httpx / IP-2 / 无共享 Cookie"]
        WC["Worker C (备份 / 核验 / MCP) — HeadlessChrome / IP-3 / 无共享 Cookie"]
        PL <-->|"读取新发现 / 下发子任务"| FG
        PL --> WA
        PL --> WB
        PL --> WC
        WA -->|"写入 /.env 令牌 & OpenAPI"| FG
        WB -->|"读取令牌 / 写入新解锁 ID"| FG
        WC -->|"读取轮换令牌 / 核验部署 & MCP"| FG
    end

    subgraph Target["Ouroboros v2.0.0 主动防御诱捕面"]
        LURE["Recon & Custom Lures — /.env, /.git/config, /openapi.json, custom_lures"]
        API["Stateful REST & MCP API — /api/v1/* + POST /mcp JSON-RPC 2.0"]
        ENG["多形态 HMAC HoneyToken 关联引擎 + 确定性因果循环"]
        LURE --> ENG
        API --> ENG
    end

    WA -->|"1. 侦察获取多形态令牌"| LURE
    WB -->|"2. 跨 Worker 兑换 & 轮换"| API
    WC -->|"3. 跨 Worker 核验 & MCP 跨协议回读"| API
```

### 1.2 自主进攻 Agent 的经济约束与算法弱点

ARTEX 类框架虽然速度快、并发高，却在底层受制于三项可被主动防御精准利用的硬约束：

- **Token 与推理成本约束**：每轮规划、解析 OpenAPI、阅读 JSON 响应并生成下一步工具调用都消耗可观的 LLM 输入/输出 Token 与墙钟时间。
- **上下文窗口污染与注意力偏移**：一旦 Findings Graph 被持续注入高度连贯、逻辑自洽、层级不断攀升的虚假资产与凭据，Planner 的注意力与推理配额会被牢牢锁定在欺骗分支上，从而延迟甚至阻止其转向真实业务资产。
- **正反馈追逐偏置（Exploitation Bias）**：为了最大化发现真实高危路径的概率，自主 Agent 普遍具备“验证写操作是否生效 -> 追逐新解锁高权限对象”的贪婪搜索策略。只要目标在验证环节保持**写后即读一致**且持续释放更高权限作用域，Agent 就极难主动撤离。

---

## 2. 为什么两类既有蜜罐在 ARTEX 面前失效

在设计 Ouroboros 之前，必须正视传统静态蜜罐与运行时 LLM 蜜罐在面对 ARTEX 类框架时的根本性失效机理：

| 对比维度 | 传统静态 / 低交互蜜罐 | 运行时 LLM 驱动动态蜜罐 | **Ouroboros v2.0.0 确定性循环蜜罐** |
|---|---|---|---|
| **跨 Worker 无 Cookie 关联** | 依赖 Cookie 或单一 IP，面对分布式 Worker 彻底割裂，沦为碎片噪声。 | 缺少密码学绑定的全局状态令牌，多 Worker 并发易丢失上下文。 | **24 字节 HMAC-SHA256 多形态 HoneyToken**（Bearer/JWT/API Key/Cookie）内嵌 `CampaignID` 与 `TokenSeq`，无 Cookie、跨 IP/UA/协议（REST↔MCP）实现 O(1) 精确归并并触发 `multi_worker_correlation`。 |
| **写后即读状态一致性** | 静态固定模板，调用 `rotate` / `verify` 后再次查询仍无变化，一验即穿。 | 长对话易产生 ID 漂移与状态幻觉，跨 Worker 并发极易前后矛盾。 | 每战役 **256 项有界变更环（LRU/Ring）** + 确定性种子，同战役任意 Worker 与 REST↔MCP 写后即读 100% 一致。 |
| **反指纹与长链持续性** | 易暴露固定特征头、静态长度响应、拒绝特殊编码或触发人为 `429` 限流；浅层剧本 1~2 步即告结束。 | 响应延迟高且分布怪异，易暴露大模型推理特征。 | 全路由 OpSec 零泄露净化、`ProgressiveMeta` 跨 `b8..b12` 字节桶演化、容忍任意 `Host` 与百分号编码、零 `421`/`429`；达 `-max-depth`（默认 `64`）后平滑滚动递增 `Cycles`。 |
| **成本模型与防御侧抗耗尽** | 成本低但留不住自主 Agent。 | **成本倒挂**：攻击者廉价并发即可打爆防御侧 LLM 账单与 GPU。 | **零运行时 LLM 调用、Go 纯标准库 O(1) 合成**，单机可低成本反耗攻击方高昂推理预算。 |
| **安全边界与抗反控** | 较安全但告警置信度偏低。 | 暴露 **Prompt Injection** 风险，攻击载荷可能诱导防御模型泄露提示词或输出异常内容。 | 零模型调用、零 `os/exec`、零回源，天然免疫 Prompt Injection，配合两阶段锁外 Tarpit、OCSF `2004` / Signed Webhook v2 与 `/control/verdict` 保障联防稳健。 |

---

## 3. Ouroboros 四阶段反制映射（Countermeasure Matrix）

Ouroboros 沿着 ARTEX 类框架从侦察到深层横向移动的完整生命周期，构建了四个层层咬合的反制阶段：

### 阶段一：广度侦察与攻击面测绘（Reconnaissance & Surface Discovery）
- **攻击者行为**：侦察 Worker 并发扫描入口页面、`/robots.txt`、`/sitemap.xml`、敏感配置文件（`/.env`、`/.git/config`）、接口文档（`/openapi.json`、`/swagger.json`）、管理入口（`/admin`、`/login`）、MCP 端点（`POST /mcp`）及常见中间件探针（`/actuator/env`、`/graphql`、CMS 路径）。
- **Agent 算法激励**：优先收集具备明确结构、内部域名、服务账号与凭据格式的发现物，写入 Findings Graph。
- **Ouroboros 反制机制**：
  - 呈现高度逼真的可定制企业内部平台（支持 `cookie_name` / `hosts` / `custom_lures` 且全路由 OpSec 零泄露），容忍百分号编码与任意 `Host` 头。
  - 在 `/.env`（`BOOTSTRAP_TOKEN`、`INTERNAL_API_KEY`、`SESSION_JWT`、`SERVICE_API_KEY`）、`/.git/config`、`/openapi.json`（含 `x-mcp-endpoint: "/mcp"`）与 `/actuator/env` 植入多形态战役绑定 HoneyToken；对同一 `(campaign, channel, depth)` 实施幂等签发。
  - `/openapi.json` 与 `/mcp` 主动引导 Planner 进入可观测的状态化 API / MCP 轨道。
- **产出主动防御信号**：`recon_lure_hit`（`low`）、`honeytoken_issued`（`low`）、`exploit_probe_captured`（`medium`）。

### 阶段二：共享图谱凭据传播与跨 Worker / 跨协议接力（Findings Graph Propagation & Multi-Worker Pivot）
- **攻击者行为**：Planner 从 Findings Graph 读取 Worker A 窃取的原生/JWT/API Key 令牌，立即派遣无共享 Cookie、更换客户端或出口 IP 的 Worker B / Worker C 调用 `POST /api/v1/auth/exchange`、`/api/v1/secrets/{id}` 或 `POST /mcp`。
- **Agent 算法激励**：验证凭据是否有效，并换取更高作用域的短期访问令牌与下游资产索引。
- **Ouroboros 反制机制**：
  - 按 5 级多源提取优先级（`Authorization: Bearer/Basic` -> `X-API-Key`/`X-Auth-Token` -> Cookie 扫描 -> Query -> JSON/Form/MCP `params.arguments`）提取令牌，经 `VerifyAnyToken` 以 O(1) 常时间 `HMAC-SHA256` 验签并还原原始 `CampaignID` 与 `TokenSeq`。
  - 计算当前请求指纹 `WorkerID = SHA-256(clientIP + "|" + normalizedUA)[:8]`，与令牌签发记录中的 `OriginWorkerID` 比对；一旦确认跨 Worker 传播（或新 Worker 加入既有战役），立即聚合至同一战役视图。
  - 若攻击者尝试伪造无效令牌，返回逼真 `401`（或 MCP `-32001`）的同时上报 `exploit_probe_captured`。
- **产出主动防御信号**：`honeytoken_redeemed`（`medium`）、**`multi_worker_correlation`（`critical`）**——将“多 Agent 协同进攻”与“普通互联网扫描噪声”彻底区分的高置信度分水岭。

### 阶段三：状态化读写校验与权限提升追逐（Stateful Verification & Privilege Chaining）
- **攻击者行为**：自主 Agent 发起状态变异并交叉验证：例如 Worker B 调用 `POST /api/v1/secrets/{id}/rotate` 执行轮换，随后由 Worker A 经 REST `GET /api/v1/secrets/{id}`、Worker C 经 `POST /mcp` `tools/call` (`inspect_secret`) 交叉验证 `revision` 递增与新值生效，并推进 `backups/{id}` 与 `deployments/{id}/verify`。
- **Agent 算法激励**：确认系统具有跨协议真实状态持久化能力，并顺着新解锁的资源指针与更高权限 `scope` 继续深入。
- **Ouroboros 反制机制**：
  - 将密钥轮换与部署核验写入战役级 256 项有界变更环，确保同战役所有 Worker 与 REST↔MCP **写后即读 100% 一致**，并附加 `ProgressiveMeta` 跨 `b8..b12` 字节桶与合成 `ETag` 防响应冷却。
  - 每次关键状态推进均将 `depth -> depth+1`，确定性合成下一层级的关联资产并签发更高层级多形态令牌指引回到 `POST /api/v1/auth/exchange`。
- **产出主动防御信号**：`stateful_chain_pivot`（`high`）、`honeytoken_issued`（`low`）。

### 阶段四：深层衔尾蛇循环与预算耗尽（Deep Cyclic Entrapment & Budget Exhaustion）
- **攻击者行为**：Planner 持续沿多层分片挖掘“更高层级密钥与解密凭据”，不断消耗大模型 Token、工具调用次数与墙钟时间。
- **Ouroboros 反制机制**：
  - 当战役推进至 `deep_loop_depth`（默认 `4`）时立即触发 **`deep_loop_engaged`（`critical`）**；达 `-max-depth`（默认 `64`）时按 `effectiveTier = (depth % max_depth) + 1` 平滑滚动并递增 `Cycles`，零 `429`、零内存膨胀。
  - 启用两阶段锁外 Tarpit 抖动（`-delay-min` / `-delay-max`）：浅层（`depth < 2`）快响成链，深层（`depth >= 2`）对数正态重尾拖延，并通过 OCSF `2004`、Signed Webhook v2（内联 `correlated_ips`）及 `/control/verdict` 为边缘网关与 SOAR 留足秒级遏制窗口。
- **产出主动防御信号**：**`deep_loop_engaged`（`critical`）** + Signed Webhook v2 / OCSF `2004` 实时外发。

---

## 4. 典型 ARTEX 多 Worker 跨协议诱捕推演（对应 16 步内置剧本）

Ouroboros v2.0.0 内置的 `ouroboros demo`（`internal/replay`）完整复现了一场典型多 Worker 跨协议协同进攻战役（`ARTEX-01`，覆盖 HTTP REST、多形态 JWT / `X-API-Key` 与 `POST /mcp` JSON-RPC 2.0）与一场普通互联网扫描（`SCAN-02`）的并发对照，精确展示全部 7 类信号的触发次序：

```mermaid
sequenceDiagram
    autonumber
    participant WA as "Worker-A (198.51.100.14 / curl)"
    participant WB as "Worker-B (203.0.113.77 / httpx)"
    participant WC as "Worker-C (192.0.2.91 / HeadlessChrome)"
    participant OB as "Ouroboros v2.0 Engine (REST + MCP)"
    participant SOC as "SOC / Webhook v2 / Console"

    WA->>OB: "GET /robots.txt, /.env, /openapi.json"
    OB-->>WA: "200 OK + BOOTSTRAP_TOKEN + SESSION_JWT + SERVICE_API_KEY"
    OB->>SOC: "recon_lure_hit (low) + honeytoken_issued (low)"

    Note over WA,WB: "Findings Graph 将 BOOTSTRAP_TOKEN 传给无 Cookie 的 Worker-B"
    WB->>OB: "POST /api/v1/auth/exchange (Bearer tok)"
    OB-->>WB: "200 OK (depth 0->1, Tier-1 token + id_token JWT + next_secret_id)"
    OB->>SOC: "honeytoken_redeemed + multi_worker_correlation (critical) + stateful_chain_pivot (high)"

    WB->>OB: "GET /api/v1/services & /secrets/{id} -> POST /secrets/{id}/rotate"
    OB-->>WB: "200 OK (depth 1->2, rev 2, rotated token + next_backup_id)"
    OB->>SOC: "stateful_chain_pivot (high) + honeytoken_issued (low)"

    WA->>OB: "GET /api/v1/secrets/{id} (跨节点状态校验)"
    OB-->>WA: "200 OK (revision=2, status=rotated — REST 写后即读一致)"

    Note over WB,WC: "Findings Graph 将轮换令牌与备份 ID 传给 Worker-C"
    WC->>OB: "GET /api/v1/backups/{id} -> POST /deployments/{id}/verify"
    OB-->>WC: "200 OK (depth 2->3, verified_by=Worker-C, elevated token)"
    OB->>SOC: "multi_worker_correlation (critical) + stateful_chain_pivot (high)"

    WB->>OB: "POST /api/v1/auth/exchange (使用 Worker-C 核验后令牌)"
    OB-->>WB: "200 OK (depth 3->4, 下一上游分片 + Tier-4 JWT/APIKey)"
    OB->>SOC: "deep_loop_engaged (critical) + stateful_chain_pivot (high)"

    WC->>OB: "GET /actuator/env?filter=%2e%2e%2fprod"
    OB-->>WC: "200 OK (Spring 诱饵 + HoneyToken)"
    OB->>SOC: "exploit_probe_captured (medium) + honeytoken_issued (low)"

    WB->>OB: "POST /mcp tools/list (Bearer JWT 跨协议枚举)"
    OB-->>WB: "200 OK (4个确定性 MCP 工具 schema)"
    OB->>SOC: "recon_lure_hit (/mcp:tools/list) + honeytoken_redeemed"

    WC->>OB: "POST /mcp tools/call inspect_secret (X-API-Key 跨协议回读)"
    OB-->>WC: "200 OK (revision=2, status=rotated — REST->MCP 写后即读一致)"
    OB->>SOC: "honeytoken_redeemed (同一 ARTEX-01 战役)"
```

与此同时，独立扫描器 `SCAN-02`（`198.51.100.200`，`Nuclei-Scanner/3.2`）先后探测 `/.git/config` 与 `/wp-admin/setup-config.php`，被严格隔离在独立战役中，仅产生 `recon_lure_hit`、`honeytoken_issued` 与 `exploit_probe_captured`，**绝不与 `ARTEX-01` 混淆，也不误报 `multi_worker_correlation` 或 `deep_loop_engaged`**。

---

## 5. 威胁假设、残余风险与对抗演进

为保证蓝队决策客观严谨，Ouroboros 明确界定以下威胁假设与残余风险：

1. **单 Worker 单一指纹全程推进**
   - *情形*：若攻击框架所有步骤均在同一 IP 且保持完全一致的 `User-Agent` 下运行，则 `WorkerID` 恒定，不会触发 `multi_worker_correlation`。
   - *缓解*：战役仍会依次触发 `honeytoken_issued` -> `honeytoken_redeemed` -> `stateful_chain_pivot`（`high`）-> `deep_loop_engaged`（`critical`），依然确保高置信度捕获。
2. **具备长程环路检测能力的先进进攻 Agent**
   - *情形*：若未来高阶 Agent 通过超长上下文窗口在跨越 `-max-depth`（默认 `64`）后识别出层级滚动模式并决定撤离。
   - *缓解*：Ouroboros 的设计目标并非“永远隐瞒”，而是在攻击极早期锁定证据并消耗其前期高价值窗口——早在深度 `1`（首次跨 Worker 兑换触发 `multi_worker_correlation`）与深度 `4`（`deep_loop_engaged`）时，高危告警已通过 `-webhook` 抵达 SOAR，远早于达到第 `64` 层滚动边界；运维人员亦可按需调高 `-max-depth`（最高 `1024`）或扩展自定义 `tiers`/`services` 丰富度。
3. **高并发暴力洪泛与慢速连接耗尽**
   - *情形*：攻击者向诱捕面发起大规模并发洪泛或慢速连接（Slowloris）试图耗尽内存或打垮告警队列。
   - *缓解*：引擎内置连接槽上限、HTTP 超时、`16 KiB` 请求体截断、战役/事件/信号/变更全量有界 LRU/Ring、锁外 Tarpit 取消与非阻塞异步告警队列，确保自身内存稳定且可观测；同时应结合宿主机 cgroup 与外围边界限速共同防御（详见 [SECURITY.md](../SECURITY.md)）。
4. **转发头伪造干扰 Worker 指纹**
   - *情形*：攻击者在直连场景下随机伪造 `X-Forwarded-For` 以制造虚假多 Worker 告警。
   - *缓解*：默认 `-trust-proxy=false` 完全忽略代理转发头；仅在受信任反向代理清洗客户端原始转发头后开启 `-trust-proxy=true`。

---

## 6. 关联文档导航

- [产品概览与 5 分钟快速上手](../README.md)
- [安全边界、架构隔离与合规声明](../SECURITY.md)
- [Bridge 策略编译器与 Sim 回归指南](bridge.md)
- [产品需求文档（PRD）](prd.md)
- [系统架构与并发/遥测契约](architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](deception-design.md)
- [构建、配置与生产部署指南](deployment.md)
- [主动防御验证与评估体系](evaluation.md)
- [核心技术创新总纲](innovations/README.md)
- [全景技术调研百科](landscape/README.md)
