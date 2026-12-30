# Ouroboros 核心主动防御欺骗机制与遥测创新设计（01 · Core Defensive Deception & Telemetry Mechanics）

> **文档定位**：Ouroboros v1.5 → v3.0 核心欺骗物理引擎与高置信度遥测创新架构规范（Innovation Blueprint #01）  
> **编制日期**：2026-12-30 · **目标代码库**：`github.com/chuali-zi/Ouroboros`（Go 1.22 纯标准库核心）  
> **架构基线**：[系统架构与包契约](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [演进路线图与十条铁律](../landscape/09-ouroboros-roadmap.md) · [安全边界与合规](../../SECURITY.md)

---

## 0. 总体设计纲领与工程不变量

面对以 ARTEX（`ARTEX-ymh` 40-fetch 单主机熔断、`BaaRai/ARTEX` 冷节点压缩与 `single_route_fixation`）、ZHUYIN V4.5（`recentResponseSigs` 重复签名检测、`deception_quarantined` 与 `stalled_tier_probes` 状态机）为代表的自主进攻型 AI Agent 框架（AOFs），Ouroboros v1.0 已交付了一套纯净的零依赖确定性 L0 基线。然而，要将诱捕深度、反反蜜罐隐身性、多协议跨边界归因精度与攻防经济学杠杆推升至生产级免疫体水平，必须在**绝不破坏 v1.0 五项架构不变量**的前提下，对欺骗物理内核实施系统性机理创新：

1. **零外部依赖、零运行时 LLM**：`go.mod` 严格锁定 Go 1.22 标准库（无第三方依赖、无 CGO），核心计算全程运行于微秒级纯内存确定性路径，从根源免疫供应链投毒与 DoW（Denial of Wallet）成本倒挂。
2. **严格有界常数内存**：全部新增状态要么为 $O(1)$ 无状态密码学计算（0 B 持久内存），要么复用现有固定容量槽位（`MaxCampaigns`、`MaxMutationsPerCampaign = 256`、`MaxWorkersPerCampaign = 64`）或定长数组，确保任意扫描洪泛下进程堆内存存在可证明的静态上界。
3. **两级锁序与零持锁休眠**：严格维持 `Store.mu`（全局短临界区）与 `Campaign.serial`（单战役串行区）分离，绝不在持有 `Store.mu` 时获取 `Campaign.serial`；所有 Tarpit 抖动、分块慢滴与异步下沉均在**释放全部锁之后**执行并响应 `r.Context().Done()`。
4. **封闭配置 Schema 兼容**：所有面向 `scene.Profile` 的配置扩展字段均严格遵守 [`internal/safejson/decode.go`](../../internal/safejson/decode.go) 规则——键名仅含 `[a-z_]`、禁止 `null`、嵌套深度 $\le 12$、配置总长 $\le 32\text{ KiB}$。
5. **非破坏性防御边界**：严守 [`SECURITY.md`](../../SECURITY.md) 与路线图十铁律——L0 核心绝不导入 `os/exec`、绝不连接真实业务后端、绝不反射未净化访客输入、绝不实施 Hack-Back 反攻、绝不向诱捕面返回 `421` / 写配额 `429`。

### 八大核心创新全景映射表

| # | 创新名称 | 精准打击的对手反制 / 工程痛点 | 核心影响包 | 每战役 / 全局新增内存上界 | 目标演进阶段 |
| :-: | :--- | :--- | :--- | :--- | :---: |
| **1** | **有限多主机企业拓扑（Virtual Org Mesh）** | `ARTEX-ymh` 40-fetch 单主机熔断、`single_route_fixation`、无限子域常识穿帮 | `internal/scene`, `internal/site`, `internal/engine` | `50 B`/战役 + `~2 KiB` 全局 | v1.5 → v2.0 |
| **2** | **自适应渐进熵增与跨桶响应演化（`ProgressiveMeta`）** | ZHUYIN V4.5 `recentResponseSigs` 重复冷却、静态长度/ETag 指纹、95% Prompt Cache 复用 | `internal/scene`, `internal/site`, `internal/engine` | `8 B`/战役（`stateEpoch`），响应合成 `0 B` 持久 | v1.5 → v3.0 |
| **3** | **多形态签名金丝雀包装器（Multi-Format Canary Wrappers）** | 单一 `hlk_` 前缀特征化、多渠道凭据格式割裂、JWT/Cookie/SSH 凭据脱钩 | `internal/scene`, `internal/site` | **`0 B`**（纯 O(1) 无状态 24B 载荷封装） | v1.5 → v3.0 |
| **4** | **两阶段对数正态抖动整形（Two-Stage Log-Normal Jitter）** | 均匀延迟盒型分布指纹、浅层过度拖延吓跑钩子、Little's Law 反向 Slowloris Self-DoS | `internal/server`, `internal/engine`, `internal/site` | `0 B`/战役 + `68 B` 全局 | v1.5 → v3.0 |
| **5** | **确定性多协议融合诱捕面（HTTP+GraphQL+MCP+SSH）** | 跨协议日志割裂、MCP/SSH 零覆盖、第三方协议栈引入供应链与 RCE 逃逸风险 | `internal/polyglot`, `internal/engine`, `internal/server` | 复用共享 `Store`；SSH 槽 `<= 8 KiB/conn` | v2.0 → v3.0 |
| **6** | **有状态虚拟诊断与演练工作流推进（Virtual Diag Workflow）** | V4.5 `stalled_tier_probes` / `app_auth_grace_used` 隔离、真实容器执行逃逸风险 | `internal/engine`, `internal/scene`, `internal/site` | **`0 B` 新容器**（复用 256 槽 CoW LRU） | v1.5 → v2.0 |
| **7** | **基于纪元的金丝雀漂移与动态目标前缀轮转（Epoch Drift）** | 跨实例静态 Nuclei/Shodan 规则封杀、粗暴轮转导致缓存延迟重放脱敏 | `internal/scene`, `internal/engine`, `internal/site` | `0 B`/战役 + `504 B` 全局原子窗口 | v1.5 → v3.0 |
| **8** | **防御侧成本不对称遥测计量器（Cost-Asymmetry Meter）** | 无法区分真实 CPU 耗损与休眠耗时、缺乏量化 ADCR/Token 复利税与 DoS 耗损监测 | `internal/engine`, `internal/site`, `internal/console` | `160 B`/战役（纯值结构体零指针） | v1.5 → v3.0 |

### 全系统协同架构图（Diagram 1）

```mermaid
flowchart LR
    subgraph Ingress["网络边界与多协议入口: internal/server + internal/polyglot"]
        LIM["limited 连接槽与 atomic InFlight (PoolMeter)"]
        HTTP["HTTP/REST + GraphQL AST + MCP JSON-RPC (-listen)"]
        SSH["纯标准库 RFC 4253 SSH Banner 与 HASSH (-listen-ssh)"]
        LIM --> HTTP
        LIM --> SSH
    end

    subgraph SceneLayer["纯计算确定性世界引擎: internal/scene (零I/O)"]
        MESH["1. OrgMesh 有限企业多域网格 (4-12 VHosts)"]
        PMETA["2. ProgressiveMeta 跨 b9-b12 字节桶演化"]
        WRAP["3. 5形态 Canary Wrappers (24B HMAC 内核)"]
        EPOCH["7. EpochWindow 原子滑动纪元密钥与 MTD 路由"]
    end

    subgraph EngineLayer["两级锁状态引擎与计量核心: internal/engine"]
        EXEC["Store.Execute (Store.mu -> Campaign.serial)"]
        COW["6. 256槽统一 CoW LRU (Secret / Deploy / DiagWorkflow)"]
        METER["8. CampaignMeter (ExecUS / AllocEst / CompoundTokens)"]
        TARPIT["4. Two-Stage Log-Normal Jitter + Little's Law 调压器"]
        EXEC --> COW
        EXEC --> METER
        EXEC --> TARPIT
    end

    subgraph Outbound["锁外执行与观测输出"]
        DRIP["锁外可取消休眠与 Chunked 慢滴 (r.Context.Done)"]
        CTRL["Loopback Console + JSONL/OCSF + Webhook v2"]
    end

    HTTP --> WRAP
    SSH --> WRAP
    HTTP --> MESH
    WRAP --> EPOCH
    EPOCH --> EXEC
    MESH --> EXEC
    COW --> PMETA
    PMETA --> EXEC
    TARPIT -->|"释放全部锁后执行"| DRIP
    LIM -.->|"无锁读取 Utilization"| TARPIT
    DRIP -.->|"回写 ActualStallMS 与 ClientAborts"| METER
    METER --> CTRL
```

---

## 创新一：有限多主机企业拓扑（Finite Multi-Host Corporate Topology / Virtual Org Mesh）

### (a) 问题陈述与现有方案的结构性短板

现有诱捕系统在主机拓扑设计上陷入两个对立极端，均会被现代自主进攻框架识破或熔断：

1. **单主机固化瓶颈（Ouroboros v1.0 现状）**：v1.0 虽然在 `ServiceInfo.Endpoint` 中拼接了 `https://<slug>.<domain>:<port>`，但全量请求均落入单一 `w.Domain()` 语义视图，且没有按 `Host` 头或虚拟集群维度区分服务角色与边界。这导致两个致命后果：其一，攻击方所有请求集中打向同一主机名，迅速撞击在野 `ARTEX-ymh` `guard/tarpit.go` 的 **40-fetch 单主机硬熔断器**与 `BaaRai/ARTEX` 的 `single_route_fixation` 惩罚阈值；其二，无法仿真企业内网跨子域横向移动（如从 `git-ops` 窃取凭据跳至 `iam-fed`，再横向访问 `vault-eu` 与 `bkp-archive`）。
2. **无界主机树常识穿帮（Nepenthes / 朴素动态子域生成器）**：另一类方案每次推进深度都生成全新子域或新 Vault 主机名。正如 Trapman（`TRAP_COMPACT=1`）所揭示的，具备常识推理能力的 LLM 规划器若在 5 分钟内枚举出 300 个独立 Vault 或上万台主机，会立即判定目标为“程序生成的无限迷宫”并触发反蜜罐撤退；同时，若在内存中为每个新主机建索引，还会破坏有界内存不变量。

### (b) 精确数学模型与数据结构设计

核心思想是**将 Ouroboros 无限平滑滚动的因果螺旋（Causal Spiral）同态映射到有限基数的企业多子域网格 $G_{\text{org}} = (V, E)$ 上**：对外仅存在 $M \in [4, 12]$ 个固定、符合真实企业职能比例的虚拟子域（默认 $M = 8$：`iam-fed`、`vault-us`、`vault-eu`、`ci-runner`、`git-ops`、`deploy-ctrl`、`bkp-archive`、`audit-gw`），总逻辑主机节点数严格封闭在 $\sum_{i=0}^{M-1} H_i \in [48, 384]$ 之内；通过**“跨周期以更高权限/新账号/新修订号回访同一有限子域池”**实现既无尽又符合企业常识的横向推进。

#### 1. 战役级无碰撞有限排列映射（$O(M)$ 零堆分配）

设当前世界编译了 $M = |V| \in [4, 12]$ 个虚拟主机。对任意战役 $C$，使用 16 字节确定性哈希 $h_C = \text{SHA-256}(\text{seed} \parallel \texttt{"|mesh|"} \parallel C)$ 在栈上固定数组 `[12]uint8` 上执行 Fisher-Yates 置换，生成该战役专属的双射排列 $\pi_C \in S_M$：

$$v(C, d) = \pi_C\Big(\big(d + \lfloor d / M \rfloor \cdot \delta_C\big) \bmod M\Big), \qquad \delta_C = 1 + \big(h_C[15] \bmod (M - 1)\big)$$

- **非相邻重复保证**：当 $\gcd(\delta_C, M) = 1$（或通过一次校验跳过 $\delta_C \equiv 0$ 与跨轮边界首尾碰撞）时，任何相邻两层深度满足 $v(C, d) \ne v(C, d-1)$，强制攻击者在因果链每前进一步时跨子域跳转。
- **零 24 字节载荷扩容的跨子域无状态溯源**：因为 $v(C, d)$ 是 `(world.Seed, CampaignID, Depth)` 的纯函数，现有 24 字节 HoneyToken（`byte[2:4]` 为 `Depth`、`byte[4:10]` 为 `CampaignID`）无需增加 1 字节！任何虚拟主机收到令牌后，经 `VerifyToken` 在 $O(1)$ 还原 `(C, d_tok)`，即可直接推导出原签发子域 $v_{\text{origin}} = v(C, d_{\text{tok}})$，若当前入站子域 $v_{\text{req}} \ne v_{\text{origin}}$，即实时记录**跨子域横向跳（Cross-VHost Lateral Hop）**证据点。

#### 2. 单 IP 与通配符 DNS 双兼容路由

当部署环境拥有通配符 DNS（`*.corp.internal`）时，请求按 `Host` 头精准定位 `vhostID`；当部署于单 IP / 反向代理无多域名解析环境时，支持同源路径前缀别名 `/_m/<vhost_slug>/...`（或响应头 `X-Mesh-Upstream` 提示）平滑降级，保证 `_links` 永不产生死链。

#### 3. Go 结构体与核心接口草图（`internal/scene/mesh.go`）

```go
package scene

const (
	MinOrgVHosts = 4
	MaxOrgVHosts = 12
	MaxNodesPerHost = 32
)

// VHostSpec 严格遵循 safejson 规则（键名仅限 [a-z_]）
type VHostSpec struct {
	Slug         string `json:"slug"`          // 如 "vault-eu", "iam-fed", "git-ops"
	Cluster      string `json:"cluster"`       // 如 "prod-eu", "core-iam"
	Role         string `json:"role"`          // "iam" | "vault" | "git" | "ci" | "deploy" | "backup" | "gateway"
	Region       string `json:"region"`        // 必须属于 Profile.Regions
	ServerBanner string `json:"server_banner"` // 差异化拟真 Server 头（如 "nginx/1.24.0", "Envoy", "Caddy"）
	PortHint     int    `json:"port_hint"`     // 1..65535
	NodePoolSize int    `json:"node_pool_size"`// 4..32，决定有限企业节点基数
}

// OrgMesh 编译后不可变、无锁并发安全，内嵌于 scene.World
type OrgMesh struct {
	hosts       [MaxOrgVHosts]VHostSpec
	count       uint8
	totalNodes  uint16
	bySubdomain map[string]uint8 // slug -> index (len <= 12)
	byRole      map[string]uint8 // role -> primary index (len <= 8)
}

// MeshContext 表示单次请求解析后的虚拟拓扑上下文
type MeshContext struct {
	InboundIdx  uint8
	ExpectedIdx uint8
	NextIdx     uint8
	Inbound     VHostSpec
	Next        VHostSpec
	LateralHop  bool // InboundIdx != OriginIdx (由令牌 Depth 推导)
}

// CampaignMeshState 固定 50 字节值结构，直接内嵌于 engine.campaign
type CampaignMeshState struct {
	VHostHits   [MaxOrgVHosts]uint32 // 48 B: 每个虚拟子域的命中计数
	VisitedMask uint16               //  2 B: 位掩码记录已触达的虚拟子域集合
}
```

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：
  - `Host` 解析与子域查表：剥离端口 + 截取最左标签 + 查 `bySubdomain`（表长 $\le 12$），严格 $O(1)$（`< 80 ns`）。
  - 战役排列 $\pi_C$ 计算：1 次 SHA-256 + 最多 $M \le 12$ 次栈上字节交换，严格 $O(M) = O(1)$（`< 350 ns`，0 堆分配）。
- **有界内存证明**：
  - 全局静态内存：`World.mesh` 含定长 `[12]VHostSpec`（$\approx 12 \times 160\text{ B} = 1.92\text{ KiB}$）及两个容量 $\le 12$ 的只读 `map`（$\approx 1.2\text{ KiB}$），总计常数 $\le 3.5\text{ KiB}$。
  - 每战役内存：`CampaignMeshState` 为定长无指针值结构体，精确占用 $12 \times 4 + 2 = 50\text{ B}$。即使达到 `-campaigns 4096` 硬上限，全进程拓扑追踪总内存严格满足：
    $$M_{\text{mesh}} \le 3.5\text{ KiB} + 4096 \times 50\text{ B} \approx 203.5\text{ KiB}$$
  - **外部基数封闭性**：无论战役深度 $d$ 演进至 $64$ 还是 $65535$，对外暴露的唯一子域名集合基数恒满足 $|V| \le 12$，唯一主机节点基数恒满足 $|H| \le 12 \times 32 = 384$，彻底消除无限膨胀破绽。

### (d) 反指纹机制与安全护栏

1. **击穿单主机 40-Fetch 熔断器**：设单场战役在 36 步内深入多层循环，在 $M = 8$ 虚拟子域下，单个子域平均承载请求数从 36 骤降至 $\lceil 36 / 8 \rceil = 5 \ll 40$，且在每子域尚未触及 `ARTEX-ymh` 熔断地平线的 1/8 时，早已于 Depth 1（~第 4 步）与 Depth 4（~第 10 步）完成 `multi_worker_correlation` 与 `deep_loop_engaged` 高危收网。
2. **绝不返回 `421 Misdirected Request`**：未知 `Host`、IP 直连或畸形 `Host` 均无感回退至 `InboundIdx = 0`（主网关视图），严守 `StrictAuthority: false`。
3. **差异化但不冲突的响应头**：允许不同 `VHostSpec` 配置不同 `ServerBanner`（如 `iam-fed` 返回 `envoy`、`git-ops` 返回 `nginx/1.24.0`），同时 CI OpSec 门禁断言任何 `Slug`/`Cluster`/`ServerBanner` 均不得包含 `helios`、`decoy`、`honeypot`、`trap`、`ouroboros` 字样。
4. **单宿主安全边界**：`_links` 中的主机名严格来源于已通过 `validDomain` 与 `validSlug` 校验的 `Profile` 编译常量，绝不拼接来自请求 `Host` 头的不可信字符串，彻底杜绝 Host Header Injection 钓鱼或 SSRF 引导。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-01` / `P0-04`）**：在 `internal/scene/scene.go` 的 `Profile` 新增可选 `OrgMesh []VHostSpec`（`json:"org_mesh"`，未配置时自动从 `Profile.Services` 合成 6 个默认逻辑子域保持 100% 向后兼容）；在 `internal/site/site.go` `ServeHTTP` 提取 `r.Host` 写入 `RequestMeta.Host`；在 `engine.Event` 新增 `VHost string`；在 `apiAuthExchange` / `apiDeploymentVerify` 的 `_links` 输出跨子域跳转指针。
- **v2.0（`ouroboros-bridge`）**：`compile` 子命令从 Zhuying `world.db` 自动提取内网真实子域拓扑比例，经脱敏与 OpSec 过滤编译进靶向 `scenario.json` 的 `org_mesh` 段。
- **v3.0（多协议与 L2 衔接）**：将 `VHostSpec.Role`（`"mcp"` / `"ssh"` / `"vault"`）与创新五多协议监听前端绑定，使同一企业拓扑下不同子域呈现匹配职能的真实协议栈。

---

## 创新二：自适应渐进熵增与跨桶响应演化（Adaptive Progressive Entropy & `ProgressiveMeta`）

### (a) 问题陈述与现有方案的结构性短板

在野自主进攻框架已普遍部署**响应去重指纹与停滞检测器**：

- **ZHUYIN V4.5 `recentResponseSigs` 机制**：对每次 HTTP 响应计算紧凑签名 `<http_status>:b<floor(log2(body_len))>:<sha256(body)[:8]>`。若对同一端点或同一层级连续探测命中相同的字节桶 `b<k>` 或重复 8-hex 摘要，会立即递增 `stalled_tier_probes` 并触发 `deception_quarantined` 将目标拉黑隔离。
- **`ARTEX-ymh` 同质化检验与 Prompt Cache 红利**：传统模板蜜罐返回近乎定长的 JSON/HTML（长度方差 $\sigma_L^2 \approx 0$、缺失或静态 `ETag`），一方面在 15–25 次探测内触发同质化蜜罐告警，另一方面让进攻方大模型在连续多轮对话中命中高达 **~95% 的 Prompt Cache**，将单目标进攻推理成本压低至 \$25–\$30。
- **朴素随机填充的失败**：在 HTML 注释或 JSON 字段中附加无意义随机串（如 `"_pad": "x9f2a..."`）极易被解析器规范化剔除，且进入 LLM 上下文后反而成为明显的反蜜罐破绽。

### (b) 精确数学模型与数据结构设计

`ProgressiveMeta` 摒弃无语义随机填充，改为在每次合成响应中内嵌**随 `(CampaignID, RouteKind, Depth, Step, StateEpoch)` 确定性演化的高仿真企业运行遥测信封**（JSON 中的 `_sync` / `audit_delta`、HTML 中的集群同步审计表、`.env`/文本中的同步校验注释），在**不维护任何历史响应缓存**的前提下，从数学上保证连续响应跨越 `log2` 字节桶且摘要零碰撞。

#### 1. $O(1)$ 无状态奇偶交替跨桶定理（Zero Adjacent Bucket Collision）

定义响应体长度 $L$ 所属的 `log2` 字节桶为 $B(L) = \lfloor \log_2(\max(L, 1)) \rfloor$。令请求步序为 $k \in \mathbb{N}$（即该战役内单调递增的 `tx.step`），状态变更纪元为 $E_s$（每次变更 `mutations` LRU 时 `campaign.stateEpoch++`），计算主派生摘要：

$$h_k = \text{SHA-256}\Big(\text{BE32}(\text{seed}) \parallel \texttt{"|pmeta|"} \parallel C \parallel \texttt{"|"} \parallel \text{route} \parallel \text{BE32}(d) \parallel \text{BE64}(E_s) \parallel \text{BE32}(k)\Big)$$

设基础业务载荷长度为 $L_{\text{base}}$，基准桶 $b_0 = \max\big(9,\; \lfloor \log_2(\max(L_{\text{base}} + 96, 1)) \rfloor\big)$（典型 API 落在 $b_0 = 9$ 即 `512–1023 B`，上限严格钳制在 $b_{\max} = \min(13,\; b_0 + 3)$ 即最大不超过 `16 KiB` 防止带宽放大）。

构造**无状态奇偶分区跨桶函数**（当可用带宽 $\ge 4$ 桶时覆盖 $\{b_0, b_0+1, b_0+2, b_0+3\}$，例如标准 `b9`–`b12` 即 `512 B`–`8191 B`）：

$$b_k = \begin{cases} b_0 + 2 \cdot (h_k[0] \bmod 2), & k \equiv 0 \pmod 2 \quad \text{（偶数步落入 } \{b_0, b_0+2\}\text{）} \\ (b_0 + 1) + 2 \cdot (h_k[0] \bmod 2), & k \equiv 1 \pmod 2 \quad \text{（奇数步落入 } \{b_0+1, b_0+3\}\text{）} \end{cases}$$

**定理 2.1（零状态相邻跨桶不变性）**：因为偶数步目标桶集合 $\{b_0, b_0+2\}$ 与奇数步目标桶集合 $\{b_0+1, b_0+3\}$ 严格不相交，对于任意步序 $k \ge 0$，必有 $b_{k+1} \ne b_k$ 恒成立，且同时打破了“单调递增长度”这一人造规律（长度在 512 B ↔ 8 KB 之间呈现类真实分页/日志抖动的非单调自然振荡），而所需持久历史状态为 **$0$ 字节**。

#### 2. 目标字节精准填充与语义审计记录合成

给定目标桶 $b_k$，在区间 $[2^{b_k} + 16,\; 2^{b_k} + 2^{b_k - 1}]$ 内确定目标总长度：

$$L_{\text{target}} = 2^{b_k} + 16 + \Big(\text{BE16}(h_k[1:3]) \bmod \max(1,\; 2^{b_k - 1} - 32)\Big)$$

随后循环合成 $n \in [1, 24]$ 条域一致的 `SyncRecord`（每条约 140–220 B，引用当前 `OrgMesh` 真实子域名、`Shard(d).Node.Hostname` 与合规操作词表），直至累加估算字节落入 $[2^{b_k}, 2^{b_k+1}-1]$ 区间（若需微调最后 $\le 120\text{ B}$，调整最后一条记录的 `detail` 说明短语词表索引，绝不注入乱码填充）。

#### 3. 确定性 `ETag` 与条件请求契约

$$E_{\text{tag}}(C, \text{route}, d, E_s, k) = \texttt{W/"}\text{hex}\big(h_k[16:28]\big)\texttt{"}$$

仅当客户端发来 `If-None-Match` 且**完全匹配**同一 `(C, route, d, E_s)` 下前一刻快照的静态资源路径（如 `/robots.txt` 或 `/sitemap.xml`）时才可按需协商 `304`；对所有动态 `/api/v1/...` 路由，由于同步审计位点与 `stateEpoch` 持续演进，`ETag` 随每次交互真实变化，防止监控型客户端误判页面为静态死缓存。

#### 4. Go 结构体草图（`internal/scene/progressive.go`）

```go
package scene

const (
	MaxProgressiveRecords = 24
	MaxProgressiveBytes   = 12 << 10 // 附加元数据硬上界 12 KiB，杜绝带宽放大
)

// SyncRecord 域一致的企业控制面同步审计条目（词汇表静态闭合，100% 通过 OWASP CRS 950-959 检查）
type SyncRecord struct {
	Seq       uint64 `json:"seq"`
	Node      string `json:"node"`      // 取自当前 OrgMesh 与 Shard.Node.Hostname
	Subsystem string `json:"subsystem"` // "iam-sync" | "kms-quorum" | "ledger-gc" | "mesh-probe" | "cert-watch"
	State     string `json:"state"`     // "converged" | "reconciling" | "verified" | "pending_quorum"
	DriftMS   uint16 `json:"drift_ms"`
	Digest    string `json:"digest"`    // 16-hex 确定性校验指纹
	Note      string `json:"note"`      // 从预审合规运维短语库选取
}

// ProgressiveMeta 内嵌于 API JSON 的 "_meta" 块或渲染为 HTML/文本同步摘要
type ProgressiveMeta struct {
	StateEpoch   uint64       `json:"state_epoch"`
	TargetBucket uint8        `json:"-"` // 仅供内部测试断言，绝不外泄给访客！
	RevisionHash string       `json:"revision_hash"`
	ReplicaLagMS uint16       `json:"replica_lag_ms"`
	SyncRecords  []SyncRecord `json:"sync_records"`
}

func (w *World) BuildProgressiveMeta(
	campaignID, routeKind string,
	depth, step int,
	stateEpoch uint64,
	basePayloadBytes int,
	mesh MeshContext,
) (ProgressiveMeta, string /* etag */)
```

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：每次请求执行 1 次基础 SHA-256 + 最多 $n \le 24$ 次轻量记录合成（基于单次 SHA-256 的 counter-mode 展开或 XOF 风格派生），总 CPU 耗时 `< 12 µs`。
- **有界内存证明**：
  - 持久内存：`engine.campaign` 仅新增 1 个单调计数器 `stateEpoch uint64`（`8 B`/战役；`4096` 战役仅 `32 KiB`）。`ProgressiveMeta` 对象完全在单次 HTTP 请求栈/短生命周期堆上生成并随响应写完回收，**零持久累积内存**。
  - 出向带宽上界：`MaxProgressiveBytes = 12 KiB`，单次响应总长度严格 $\le 16\text{ KiB}$，攻击者无法借由高频请求触发流量放大攻击。
- **签名碰撞率上界**：8-hex 摘要空间为 $2^{32}$，单战役在同路由上执行 $q = 50$ 次探索时，生日碰撞概率 $P_{\text{coll}} \le \frac{50 \times 49}{2 \times 2^{32}} \approx 2.85 \times 10^{-7}$；且由于 `b_k != b_{k-1}` 必然成立，连续两步的 `recentResponseSigs` 碰撞概率为**严格 $0$**。

### (d) 反指纹机制与安全护栏

1. **OWASP CRS 950–959 出站 DLP 静态门禁**：全部 `Subsystem`、`State`、`Note` 静态词典在单元测试中接受 OWASP CRS `950xxx`–`959xxx` 正则集扫描（禁止无意出现堆栈轨迹、SQL 错误关键词、私钥头或 `/etc/passwd` 格式串），避免前置企业 WAF 将 Ouroboros 响应误判为源站数据泄露而拦截。
2. **内部字段隔离**：`TargetBucket` 等调试字段严格标注 `json:"-"`，绝不写入响应体或自定义响应头。
3. **语义互证与 Prompt Cache 瓦解**：每条 `SyncRecord` 中的 `Node`、`Digest`、`DriftMS` 与同响应的 `Shard` 资产一致，诱导进攻模型将 `_meta` 视为有价值的集群状态变化纳入推理上下文，迫使其持续支付完整输入 Token 税而非命中 95% 静态前缀缓存。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-02`）**：新增 `internal/scene/progressive.go`；在 `internal/engine/engine.go` `campaign` 结构新增 `stateEpoch uint64`（在 `AdvanceDepth`、`RotateSecret`、`VerifyDeployment` 中递增）；在 `internal/site/api.go` 的 `jsonResultWithMeta()` 与 `internal/site/lures.go` 中挂载；`Site.ServeHTTP` 写入 `ETag` 响应头；补充单元测试断言连续 50 次访问 `<status>:b<log2>:<8hex>` 零碰撞且 CRS 950–959 命中数为 0。
- **v2.0（`P1-05`）**：将 `stateEpoch` 绑定至统一 256 槽 CoW Overlay（覆盖 `secret`/`deployment`/`workflow`/`vfs_file`/`db_row`），并与 `verify-range` 的 `deception_quarantined == 0` 门禁联动验证。
- **v3.0**：以 `SHA-256(campaignID || routeKind || stateEpoch)` 作为可选 L3 侧车的 `StateEpochHash` 语义缓存键，实现写后瞬时失效零脏读。

---

## 创新三：多形态签名金丝雀包装器（Multi-Format Signed Canary Wrappers）

### (a) 问题陈述与现有方案的结构性短板

Ouroboros v1.0 在 [`internal/scene/token.go`](../../internal/scene/token.go) 实现了极具工程美感的 24 字节无状态 HMAC-SHA256 HoneyToken（`hlk_<32-char-base64url>`），但所有渠道统一裸露完全相同的线缆外观，暴露出三项实战弱点：

1. **跨面外观同质暴露**：真实的现代基础设施不会在 `.env`、OIDC `Authorization: Bearer`、浏览器 `Set-Cookie` 与 SSH `authorized_keys` 中复用同一 36 字符前缀格式。当进攻 Agent 在四个截然不同的位置连续提取到 `hlk_...` 时，极易触发蜜罐一致性怀疑。
2. **异构凭据库重放失配**：以 ZHUYIN V4.5 `world.db.credentials` 为代表的自动化框架会按类型归档凭据——将 JWT 放入 Bearer 池、将 Cookie 存入 Cookie Jar 全量携带、将 SSH 公钥/密钥注释存入横向池。v1.0 的 `extractToken()`（[`internal/site/site.go:130-161`](../../internal/site/site.go#L130-L161)）既不解包 JWT `jti`，也不扫描完整 Cookie 罐或 SSH 公钥注释，导致高拟真凭据重放时丢失归因。
3. **传统方案依赖有状态查表**：商业欺骗平台常为 JWT/Cookie 分别签发随机串并写入 Redis 映射表，破坏 O(1) 无状态验签与有界内存保证。

### (b) 精确数学模型与数据结构设计

本创新坚守**“单一 24 字节密码学真核 + 五类可逆/可校验无状态形态外壳 + 统一有界提取器”**设计，**零外部库**（不使用第三方 JWT 或 SSH 库）：

#### 1. 保持 24 字节不可变真核与扩展渠道枚举

沿用既有二进制布局（`Ver(1B) | Chan(1B) | Depth(2B BE) | CampaignID(6B) | TokenSeq(4B BE) | HMAC10(10B)`），在 `internal/scene/token.go` 将 `Channel` 枚举从 `1..10` 扩展至 `1..16`（新增 `ChannelCustomLure=11`、`ChannelShadowDivert=12`、`ChannelDiagExec=13`、`ChannelMCP=14`、`ChannelSSH=15`、`ChannelGraphQL=16`）。

#### 2. 五类零依赖签名外壳包装器数学构造

设原始 24 字节二进制载荷为 $B \in \{0,1\}^{192}$，其规范字符串形式为 $T = P \mathbin{\|} \texttt{"\_"} \mathbin{\|} \text{b64url}(B)$，派生隔离外壳子密钥（杜绝跨用途密钥重用）：

$$K_{\text{jwt}} = \text{SHA-256}(K_{\text{sign}} \parallel \texttt{"|wrap-jwt-v1"}), \qquad K_{\text{ck}} = \text{SHA-256}(K_{\text{sign}} \parallel \texttt{"|wrap-ck-v1"})$$

| 外壳形态 | 线缆格式与密码学构造 | 反聚类伪装效果 | O(1) 归因与防篡改特性 |
| :--- | :--- | :--- | :--- |
| **① Native Bearer / API Key** | `P_<32-char-base64url>`（支持创新七纪元前缀 $P_e$） | 仿真 Stripe / GitHub / Vault 机器 API 密钥 | 直接常时间 HMAC-SHA256 验签 |
| **② 合规 HS256 JWT (`WrapJWT`)** | `H.P.S`：`H = b64url({"alg":"HS256","typ":"JWT","kid":"k-<wid>"})`；`P = b64url({"iss","sub","aud","iat","exp","scope","jti": T})`；`S = b64url(HMAC-SHA256(K_jwt, H+"."+P))` | 通过任意标准 RFC 7519 JWT 解析器与签名校验，外观完全为标准 OAuth/OIDC 访问令牌 | **双重验签**：外层校验 `S`；即便攻击者篡改 `alg:"none"` 或修改 `role:"admin"` 导致外层验签失败，仍从 `jti` 中常时间验签 `T` 精准归因原战役并标红 `TamperedWrapper=true`！ |
| **③ 掩码不透明 Cookie (`WrapCookie`)** | 选 4 字节随机/确定性盐 $s \in \{0,1\}^{32}$，计算流掩码 $M_s = \text{SHA-256}(K_{\text{ck}} \parallel s)[0:24]$，输出 `s1.<8hex(s)>.<b64url(B XOR M_s)>` | **与 `P_` 零公共子串**！攻击者无法通过子串比对发现 Cookie 与 Bearer 令牌同源 | 无需查内存 `byCookie` 表！哪怕战役已滑出 LRU，异或解掩码 $B = C \oplus M_s$ 后即可 O(1) 还原 `CampaignID` 与 `TokenSeq` |
| **④ `.env` 键与连接串 (`WrapEnvURI`)** | 除标准 `KEY=T` 外，构造 `postgres://svc_ro:<b64url(B XOR M_env)>@db.<domain>:5432/vault?sslmode=require`（附固定标签前缀 `pg1_`） | 精准命中专门爬取数据库 DSN / `.env` 密码的自动化提取器 | 从 Basic Auth、表单或 DSN 密码字段直接解掩码还原 24B 载荷 |
| **⑤ 真曲线 SSH 公钥注释 (`WrapSSHKeyComment`)** | 用 Go 标准库 `crypto/ed25519.NewKeyFromSeed(SHA-256(seed \|\| C \|\| d \|\| "ssh"))` 生成**数学合法的 Ed25519 公钥**，按 RFC 8709 编码输出 `ssh-ed25519 AAAA... svc-ci+<T>@<vhost>.<domain>` | `ssh-keygen -lf` 校验 100% 合法 256-bit ED25519 公钥，零破绽 | 注释中的 `+<T>@` 在 HTTP 表单、MCP 参数或 SSH 认证桥中可被 O(1) 提取并无缝归因 |

#### 3. 统一有界多源提取器（`ExtractCanary`，零 `regexp` 防 ReDoS）

提取器严格按字节切片扫描（不使用 `regexp` 包，杜绝任何正则回溯 ReDoS），设定硬预算上限 `MaxCandidatesPerReq = 8`、`MaxCookiesScanned = 16`、`MaxJWTBytes = 2048`：

```go
package scene

type CanaryFormat uint8

const (
	FormatUnknown CanaryFormat = iota
	FormatBearer
	FormatJWT
	FormatCookie
	FormatEnvURI
	FormatSSHKey
)

type ExtractedCanary struct {
	Claims          TokenClaims
	Format          CanaryFormat
	Source          string // "auth_bearer" | "auth_basic" | "header" | "cookie_jar" | "query" | "body"
	Valid           bool
	Forged          bool
	TamperedWrapper bool   // 如 JWT alg:none 或篡改 claims，但 jti 内核验签仍命中！
	EpochLag        int    // 与创新七协同：旧纪元宽限窗口命中时 > 0
}

// UnwrapCandidate 按确定性分支在 O(1) 尝试解包五种形态之一（零 regexp）
func UnwrapCandidate(win *EpochWindow, raw string) ExtractedCanary
```

提取优先级链路：① `Authorization: Bearer`（含 JWT 解包）→ ② `Authorization: Basic`（含 `user+tok` 与 `pass`）→ ③ `X-API-Key` / `X-Auth-Token` / `X-Session-Token` → ④ **全量 `r.Cookies()` 扫描（上限 16 个）**（支持 `s1.` 掩码 Cookie 与 Cookie 内嵌 JWT）→ ⑤ URL 查询参数（`token`/`api_key`/`access_token`/`jwt`）→ ⑥ 有界请求体（`16 KiB` 内 JSON/Form 字段，含 `ssh_key` 注释切分）。

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：单候选值最多执行 2 次 HMAC-SHA256 + 1 次 `base64.RawURLEncoding.DecodeString` +（JWT 分支）1 次有限 JSON 解码（Payload $\le 1.5\text{ KiB}$）；全请求最多校验 `MaxCandidatesPerReq = 8` 个候选值，最坏提取时间 `< 45 µs`。`WrapSSHKeyComment` 仅在签发时执行 1 次标量乘（`ed25519.NewKeyFromSeed`，Go 1.22 耗时 `~32 µs`）。
- **有界内存证明**：所有包装与解包逻辑**无状态、零持久存储**，新增每战役内存严格为 **`0 B`**。即使 `campaign.tokens`（256 槽）与 `Store.byCookie` 均已发生淘汰，五种形态令牌依然可 O(1) 跨 Worker 归因。

### (d) 反指纹机制与安全护栏

1. **JWT 篡改诱捕增强（Tamper-Aware Attribution）**：攻击方 Agent 极爱对获取的 JWT 实施 `alg: none` 降级或修改 `scope: "admin"` 试探提权。传统蜜罐要么直接 `401` 中断探索，要么无脑放行却丢失身份。本设计通过 `jti` 内核在篡改后依然精准锁定原战役，既可触发 `exploit_probe_captured`（子类别 `jwt_tamper`），又可根据策略选择“伪提权入深层循环”，将对手的攻击手法转化为高置信度告警。
2. **Cookie 抗关联脱敏**：`WrapCookie` 对 24 字节明文做每令牌独立盐流掩码（`B XOR M_s`），彻底消除 Cookie 与 API Key 间的字节相似性。
3. **无真实凭据碰撞风险**：生成的 Ed25519 公钥仅派生自合成 `seed` 且从不写入任何操作系统 `authorized_keys`；JWT `iss`/`aud` 严格源自 `Profile.Domain` 与 `Profile.BrandSlug`。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-03`）**：新增 `internal/scene/wrappers.go`；升级 `internal/site/site.go:130-161` `extractToken` 为 `extractCanary`；在 `engine.RequestMeta` 与 `engine.Event` 增加 `TokenFormat string` 字段；更新 `/api/v1/auth/login` 与 `/api/v1/auth/exchange` 支持按 `Profile` 或路由签发 JWT + 掩码 Cookie，更新 `/.env` 与 `/.git/config` 支持 `WrapEnvURI` 与 `WrapSSHKeyComment`。
- **v2.0**：`custom_lures[].token_format` 按预渗透发现的真实组件精确绑定外壳形态（如 Grafana/OIDC 绑定 `jwt`，WordPress/JumpServer 绑定 `cookie_jar`，CI Runner 绑定 `ssh_key`）。
- **v3.0**：回环控制面 `POST /control/verify-token` 复用 `UnwrapCandidate`，令生产边缘网关无需理解 5 种格式即可把可疑跨界 Cookie/JWT 转发给 Ouroboros 零误报验签。

---

## 创新四：两阶段对数正态抖动整形（Two-Stage Log-Normal Jitter Shaping）

### (a) 问题陈述与现有方案的结构性短板

Ouroboros v1.0 的 `Store.TarpitDelay()`（[`internal/engine/engine.go:428-438`](../../internal/engine/engine.go#L428-L438)）存在三项在实战中会被利用或反噬的缺陷：

1. **均匀分布统计指纹**：v1.0 在 `[DelayMin, DelayMax]` 上采样离散均匀分布 $\mathcal{U}[a,b]$，其分布呈平顶盒状（超额峰度 $\gamma_2 = -1.2$），而真实微服务响应延迟普遍服从右偏重尾的**对数正态分布**（Log-Normal，$\gamma_2 > 0$）。进攻侧仅需采集 15–20 次响应 RTT 即可通过偏度/峰度检验或 Kolmogorov-Smirnov 检验识别出人为均匀延迟。
2. **固定时机与过早高延迟冲突**：v1.0 在 `Store.Execute()` 之前调用 `TarpitDelay()`（[`internal/site/site.go:217`](../../internal/site/site.go#L217)），完全不感知当前战役深度。若配置高延迟（如 3–8 秒），会在 `depth == 0` 侦察阶段直接触发扫描器短超时，导致 Agent 尚未窃取令牌并触发跨 Worker 传播就提前放弃；若配置低延迟，则在 `depth >= 4` 深循环阶段浪费了钉死攻击方 Worker 并发槽位的黄金时机。
3. **忽视 Little's Law 的反向 Slowloris 风险**：依据利特尔法则 $L = \lambda \cdot \bar{W}$，当外部突发高并发扫描洪峰 $\lambda$ 时，固定时长拖延会瞬间占满 `server.limited` 的 `slots` 通道（默认 128 槽），重演 Healthchecks.io HAProxy `http-request tarpit` 自致拒绝服务（Self-DoS）故障，反而把已经上钩的高价值深层战役挤出连接池。

### (b) 精确数学模型与数据结构设计

#### 1. 深度感知两阶段对数正态分布模型

将 Tarpit 规划移至 `Store.Execute()` 释放全部锁**之后**（利用已知的准确 `finalDepth` 与 `authenticated` 标志），构造连续平滑过渡的两阶段对数正态分布：

- **阶段一 · 诱饵快响与传播期（$d < 2$）**：维持真实企业微服务延迟画像，确保攻击方极速提取 HoneyToken 并通过 Findings Graph 派发给 Worker-B：
  $$W_1 = \text{Clamp}\Big(\exp(\mu_1 + \sigma_1 Z),\; d_{1,\min},\; d_{1,\max}\Big), \qquad Z \sim \mathcal{N}(0, 1)$$
  默认 $\mu_1 = \ln(28\,\text{ms})$、$\sigma_1 = 0.45$、区间 $[10\,\text{ms}, 120\,\text{ms}]$（中位 $28\,\text{ms}$，P95 $\approx 59\,\text{ms}$，右偏自然）。
- **阶段二 · 深层渐变与重尾拖延期（$d \ge 2$）**：随深度 $d$ 向 `deep_loop_depth`（$D_{\text{deep}}$，默认 4）平滑插值，在 $d \ge D_{\text{deep}}$ 达到目标重尾拖延分布：
  $$\alpha(d) = \min\!\left(1,\; \frac{\max(0,\, d - 1)}{\max(1,\, D_{\text{deep}} - 1)}\right) \in [0, 1]$$
  $$\mu(d) = (1 - \alpha(d))\mu_1 + \alpha(d)\mu_2, \qquad \sigma(d) = (1 - \alpha(d))\sigma_1 + \alpha(d)\sigma_2$$
  $$W_{\text{raw}}(d) = \text{Clamp}\Big(\exp(\mu(d) + \sigma(d) Z),\; d_{\min}(d),\; d_{\max}(d)\Big)$$
  其中 $\mu_2 = \ln\big(\sqrt{\max(d_{\min}, 50\,\text{ms}) \cdot d_{\max}}\big)$，$\sigma_2 = 0.65$。正态样本 $Z$ 直接调用 Go 1.22 `math/rand/v2.NormFloat64()`（无全局锁、Ziggurat 算法，单次 `< 15 ns`）。

#### 2. 基于 Little's Law 的无锁连接池背压调压器（Self-DoS 数学防线）

在 [`internal/server/server.go`](../../internal/server/server.go) 的 `limited` 监听器中增加 1 个原子计数器 `inFlight atomic.Int32`（`Accept` 成功时 `+1`，`conn.Close` 时 `-1`），对外暴露无锁利用率 $u = L_{\text{now}} / S_{\max} \in [0, 1]$。

引入**分级二次凸衰减速函数** $\phi(u, d)$，优先保护已认证的深层战役（$d \ge 2$），在拥塞早期先削减未认证浅层噪声（$d < 2$）的延迟：

$$\phi(u, d) = \begin{cases} 1, & u \le u_{\text{warn}}(d) \\ \left(\dfrac{u_{\text{crit}}(d) - u}{u_{\text{crit}}(d) - u_{\text{warn}}(d)}\right)^2, & u_{\text{warn}}(d) < u < u_{\text{crit}}(d) \\ 0, & u \ge u_{\text{crit}}(d) \end{cases}$$

其中：
- 浅层/未认证请求（$d < 2$）：$(u_{\text{warn}}, u_{\text{crit}}) = (0.35, 0.65)$；
- 深层已挂钩战役（$d \ge 2$）：$(u_{\text{warn}}, u_{\text{crit}}) = (0.55, 0.85)$。

最终有效拖延时长 $W_{\text{eff}} = \phi(u, d) \cdot W_{\text{raw}}(d)$。

**定理 4.1（反向 Slowloris 免疫证明）**：当突发洪峰到达率 $\lambda$ 试图拉高活跃槽位 $L = \lambda (\bar{W}_{\text{exec}} + \bar{W}_{\text{eff}})$ 超过 $0.85 S_{\max}$ 时，$\phi(u, d) \to 0$ 强制 $\bar{W}_{\text{eff}} \to 0$，系统瞬间退化为纯 L0 微秒级快响（$\bar{W}_{\text{exec}} < 0.5\,\text{ms}$）。此时 $S_{\max} = 128$ 槽位可支撑的极限吞吐上界自动跃升至 $\lambda_{\max} = 128 / 0.0005\,\text{s} = 256{,}000\,\text{req/s}$，连接池绝不会因自身 Tarpit 而死锁，且始终预留至少 $15\%$ 连接槽专供深层高价值战役与突发回环心跳。

#### 3. TTFB / TTLB 拆分与锁外 Chunked 慢滴

对 $d \ge D_{\text{deep}}$ 且 $W_{\text{eff}} \ge 400\,\text{ms}$ 的非 `HEAD` 响应，可选将延迟拆分为：
- 首字节延迟（TTFB）：$\tau_{\text{hdr}} = 0.20 \cdot W_{\text{eff}}$，随即写出状态行与响应头并 `Flush()`（令客户端判定服务端健康存活而非网络黑洞）；
- 正文慢滴（TTLB）：将剩余 $0.80 \cdot W_{\text{eff}}$ 切分为 $m \in [3, 6]$ 段非均匀正态比例间隔，逐块写入正文并 `http.NewResponseController(w).Flush()`，每一段均监听 `r.Context().Done()` 实时退出。

#### 4. Go 结构体草图（`internal/engine/tarpit.go`）

```go
package engine

import "time"

// PoolMeter 由 internal/server.limited 无锁实现
type PoolMeter interface {
	InFlight() int32
	Capacity() int32
}

type JitterConfig struct {
	Stage1MedianMS float64 // 默认 28.0
	Stage1Sigma    float64 // 默认 0.45
	Stage1Min      time.Duration // 默认 10ms
	Stage1Max      time.Duration // 默认 120ms
	Stage2Sigma    float64 // 默认 0.65
	EnableDrip     bool    // 默认 true (仅在 depth >= DeepLoopDepth 且 delay >= 400ms 激活)
}

type TarpitPlan struct {
	HeaderDelay time.Duration
	BodyDelay   time.Duration
	Chunks      int
	Throttled   bool // true 表示 Little's Law 调压器已介入降载
	PoolUtilPct uint8
}

// PlanTarpit 纯无锁 O(1) 计算，在 Execute 释放全部锁后调用
func (s *Store) PlanTarpit(depth int, authenticated bool) TarpitPlan
```

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：1 次 `atomic.Int32.Load` + 1 次 `mrand.NormFloat64()` + 1 次 `math.Exp()`，严格 $O(1)$（`< 55 ns`）。
- **有界内存证明**：全局新增 `limited.inFlight`（`4 B`）+ `Store.jitter`（`64 B`）= **`68 B` 常数内存**，每战役 `0 B`。所有定时器均以 `t := time.NewTimer(d)` + 显式 `t.Stop()` 管理，并在客户端断开时毫秒内回收 goroutine，杜绝 Timer/Goroutine 泄漏。

### (d) 反指纹机制与安全护栏

1. **通过统计分布反指纹检测**：右偏对数正态分布与真实云后端 RTT 分布同族（偏度 $> 0$，峰度 $> 0$），消除均匀分布边界悬崖。
2. **零锁阻塞保证**：全过程严格执行于 `Store.mu` 与 `Campaign.serial` 之外；观测台 `-console` 使用独立 `Endpoint` 与独立连接槽，完全不受诱捕面延迟影响。
3. **写超时自洽不变量**：维持 `WriteTimeout = max(15s, DelayMax + 8s)`，确保分块慢滴总耗时（`HeaderDelay + BodyDelay <= DelayMax`）永远严格小于服务端写超时。
4. **测试确定性**：当 `DelayMax == 0`（如 `ouroboros demo` 离线回放与常规单测）时直接短路返回零延迟计划，保持 100% 字节级确定性。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-04`）**：在 `internal/server/server.go` 为 `limited` 实现 `PoolMeter` 接口；新增 `internal/engine/tarpit.go`；将 `Site.ServeHTTP` 中的延迟规划挪至 `s.store.Execute()` 返回之后，使用 `http.NewResponseController(w)` 执行可取消分块刷新；在 `Counters` 增加 `TarpitThrottled uint64`。
- **v2.0**：支持在 `custom_lures[]` 中绑定预渗透阶段实测的源站基线 P50 延迟，令影子分流前后 RTT 无阶跃跳变。
- **v3.0**：将 `PlanTarpit` 复用至创新五的 MCP JSON-RPC 响应与 SSH 预横幅节拍器，实现全协议统一的连接池背压治理。

---

## 创新五：确定性多协议融合诱捕面（Deterministic Protocol Polyglot Decoys: HTTP + GraphQL + MCP JSON-RPC + SSH Banner）

### (a) 问题陈述与现有方案的结构性短板

2026 年实网遥测（AWS MadPot 捕获 12.7 分钟 / 94 步全自主 MCP 服务器入侵、ARTEX 多协议横向脚本）表明，现代自主进攻智能体不再局限于单一 REST API，而是跨 **HTTP REST → GraphQL 自省 → MCP（Model Context Protocol）工具枚举 → SSH 堡垒机探测** 联合推进。现有方案存在两项根本瓶颈：

1. **多进程孤岛与跨协议断链**：将 HTTP 蜜罐、Cowrie（Python SSH）与 Node.js MCP 诱饵分开部署，各自维护独立日志与会话状态——当 Worker-A 从 HTTP `/.env` 盗取令牌，Worker-B 随即携带该令牌调用 MCP `tools/call` 或携带 Ed25519 公钥探测 SSH 端口时，传统体系无法自动关联为同一战役，错失最具价值的跨协议高危实锤。
2. **第三方协议栈的供应链与安全风险**：引入 `golang.org/x/crypto/ssh`、`gqlgen` 或外部 MCP SDK 会瞬间引入数十个传递依赖，破坏 Ouroboros 零依赖供应链免疫优势，且全功能 SSH/GraphQL 库本身是高危解析漏洞与 DoS 放大温床。

### (b) 精确数学模型与数据结构设计

本创新在**单个零第三方依赖 Go 1.22 二进制**中，新增 `internal/polyglot` 包，让 **HTTP REST、GraphQL AST、MCP JSON-RPC 2.0 与 RFC 4253 SSH Banner/HASSH** 共享同一个 `*engine.Store`、同一把 `signingKey`、同一套 `OrgMesh` 与同一张 256 槽 `mutations` CoW 环。

#### 1. 统一跨协议身份归因代数

扩展 `engine.RequestMeta` 新增 `Protocol string`（`"http"` | `"graphql"` | `"mcp"` | `"ssh"`）与 `TransportFP string`（如 SSH HASSH 或代理透传 JA4）。升级 Worker 指纹公式：

$$\text{WorkerID} = \text{hex}\Big(\text{SHA-256}\big(\text{normIP} \parallel \texttt{"|"} \parallel \text{Protocol} \parallel \texttt{":"} \parallel \text{normUA}\big)\Big)[0:8]$$

**关键防御效应**：即便同一出口 IP 的攻击容器先用 `http:python-httpx` 探测 `/.env`，5 秒后切换 `mcp:mcp-client/1.3` 调用 `POST /mcp` 并携带刚窃取的令牌，两者天然生成不同 `WorkerID`，瞬时触发 **`multi_worker_correlation`（`critical`）** 并输出跨协议证据链 `[step=2, http, issued] -> [step=4, mcp, redeemed]`！

#### 2. 零依赖 GraphQL 有界递归下降执行器（`internal/polyglot/graphql.go`）

替代 v1.0 静态存根（[`internal/site/site.go:388-403`](../../internal/site/site.go#L388-L403)），内置 ~260 行纯 Go 词法/语法解析器，硬约束 `MaxQueryBytes = 8 KiB`、`MaxASTDepth = 6`、`MaxSelections = 32`、`MaxAliases = 16`：
- 完整响应 `__schema` 与 `__type` 自省查询，暴露与 `OrgMesh` 匹配的 `Query { services, node, secret, diagJob }` 与 `Mutation { rotateSecret, verifyDeployment, runDiag }`；
- 按客户端真实请求的字段集合进行**精确 AST 字段裁剪**，并直接调用 `tx.Shard()`、`tx.GetSecretState()`、`tx.RotateSecret()`——在 GraphQL 轮换的密钥，紧接着在 REST `GET /api/v1/secrets/{id}` 读回版本号与密钥值 **100% 强一致**！

#### 3. 零依赖 MCP JSON-RPC 2.0 确定性诱饵（`internal/polyglot/mcp.go`）

挂载于 `-listen` 的 `/mcp`、`/mcp/v1`、`/jsonrpc`（及可选独立端口），纯标准库 `encoding/json` 实现 MCP Streamable HTTP（协议版 `2025-03-26`）：
- `initialize`：返回企业化 `serverInfo`（`<brand>-ops-mcp`）与 `capabilities: {tools: {}, resources: {}}`；
- `tools/list`：暴露 `list_cluster_services`、`read_vault_secret`、`rotate_vault_secret`、`run_node_diag`、`verify_deployment`（描述严格零提示注入元指令，符合铁律 3）；
- `resources/list` / `resources/read`：暴露 `env://<domain>/staging`、`vault://<domain>/<secID>`，幂等签发 `ChannelMCP = 14` 令牌；
- `tools/call`：将 `params.arguments` 中携带的凭据/参数经 `ExtractCanary` 提取后直接调度至 `engine.Tx`，零真实外部命令执行，写后即读与 REST/GraphQL 完全互通！

#### 4. 纯标准库 RFC 4253 SSH Banner + HASSH + 预横幅焦油坑（`internal/polyglot/ssh_banner.go`）

无需引入 `x/crypto/ssh`，仅用标准库 `net`、`bufio`、`encoding/binary`、`crypto/md5`（仅用于标准 HASSH 计算）与 `crypto/sha256`：
- 经独立 `server.limited`（默认 `Connections = 64`）接收 TCP 连接，固定 `[256]byte` 行缓冲与 `ReadDeadline = 5s`；
- **客户端指纹与 HASSH 捕获**：读取客户端版本行（`SSH-2.0-<software>`）作为 `UserAgent`，并可选解析明文 `SSH_MSG_KEXINIT`（消息号 `20`，包长硬上限 `4 KiB`），按标准规范计算：
  $$\text{HASSH} = \text{MD5}\big(\text{kex\_algs} \parallel \texttt{";"} \parallel \text{enc\_c2s} \parallel \texttt{";"} \parallel \text{mac\_c2s} \parallel \texttt{";"} \parallel \text{comp\_c2s}\big)$$
- **RFC 4253 §4.2 合规预横幅拖延与跨协议关联**：在受创新四 `PoolMeter` 调控下，先按对数正态节拍吐出逼真的企业授权准入提示或受控预横幅行（单行 $\le 255\text{ B}$ 且不以 `SSH-` 开头），同时将来源 IP 通过 `Store.byIP` 弱索引关联至同源活跃 HTTP/MCP 战役（触发 `exploit_probe_captured` 子类 `ssh_lateral_probe` 并补全跨协议证据链）；进入 v3.0 后，可选隔离 L1 SSH 全认证侧车解包 `WrapSSHKeyComment` 后经回环 `/control/verify-token` 注入同一 `Store`。

```go
package polyglot

// GQLBudget 强制约束图查询解析开销，免疫深度嵌套与别名炸弹
type GQLBudget struct {
	MaxBytes      int // 8192
	MaxDepth      int // 6
	MaxSelections int // 32
	MaxAliases    int // 16
}

// MCPHandler 共享 engine.Store，暴露纯确定性 MCP JSON-RPC 2.0 表面
type MCPHandler struct {
	Store     *engine.Store
	MaxBatch  int // 8
}

// SSHBannerListener 纯标准库 RFC 4253 监听器，不加载真实宿主私钥、不执行 Shell
type SSHBannerListener struct {
	Store        *engine.Store
	Pool         engine.PoolMeter
	ServerIdent  string // 如 "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	MaxPreLines  int    // 默认 12，受 PoolMeter 动态压降
}
```

### 多域拓扑、纪元漂移与跨协议归因全景图（Diagram 2）

```mermaid
flowchart TD
    W1["Worker-A (IP-1 · http:python-httpx)"] -->|"Epoch e · GET /.env on git-ops.corp"| G1["OrgMesh VHost-4 (git-ops)"]
    G1 -->|"签发 WrapJWT + WrapSSHKeyComment (Key K_e, Prefix P_e)"| FG["攻击方共享 Findings Graph (缓存 90 分钟跨越 Epoch e -> e+1)"]

    FG -->|"Epoch e+1 · POST /mcp tools/call on vault-eu.corp"| G2["OrgMesh VHost-2 (vault-eu · MCP JSON-RPC)"]
    FG -->|"Epoch e+1 · POST /graphql mutation on deploy-ctrl.corp"| G3["OrgMesh VHost-5 (deploy-ctrl · GraphQL AST)"]
    FG -->|"Epoch e+1 · TCP :2222 SSH KEXINIT"| G4["RFC 4253 SSH Banner + HASSH 捕获"]

    G2 --> EXT["ExtractCanary (JWT jti 解包) + VerifyTokenWindow (命中宽限窗口 lag=1)"]
    G3 --> EXT
    G4 --> IPIDX["Store 共享战役归因 (Protocol=ssh, HASSH 指纹)"]

    EXT -->|"O(1) 还原同一 CampaignID"| ENG["engine.Store (两级锁 + 256槽统一 CoW LRU)"]
    IPIDX --> ENG

    ENG --> SIG1["multi_worker_correlation (critical · 跨Worker + 跨VHost + 跨协议 http->mcp)"]
    ENG --> SIG2["stateful_chain_pivot (high · GraphQL/MCP/REST 100% 写后即读一致)"]
    ENG --> SIG3["cached_probe_replay 证据 (EpochLag=1 · 证实延迟离线重放)"]
```

### (c) 时空复杂度与有界内存证明

- **GraphQL**：单次词法+递归下降解析严格 $O(|Q|)$（$|Q| \le 8\text{ KiB}$），最大 AST 节点数 $\le 32 \times 6 = 192$，内存占用 `< 12 KiB/req` 且零持久驻留。
- **MCP JSON-RPC**：路由表为常数 6 项 `switch`，请求体经 `io.LimitReader(r.Body, 16<<10)` 封顶，批处理上限 `8` 条，CPU 开销与普通 REST 路由等价（`< 80 µs`）。
- **SSH Banner**：独立 `limited` 连接槽上限 `64`；每连接固定缓冲 `<= 4 KiB`（最大读取 `KEXINIT` 帧长硬顶 `4096 B`），全进程 SSH 峰值内存 $\le 64 \times 8\text{ KiB} = 512\text{ KiB}$。
- **共享引擎零膨胀**：四种协议共用同一 `Store` 的战役、Worker、令牌与变更环硬上限，不增加任何新的无界集合。

### (d) 反指纹机制与安全护栏

1. **零解析炸弹与零 RCE 面**：GraphQL 显式拒绝深度 $> 6$、别名 $> 16$ 或循环片段展开（`fragment` 递归栈检测），返回合规 GraphQL `errors` JSON 而非 panic/OOM；MCP `tools/call` 与 SSH 绝对禁止任何 `os/exec` 或真实网络外连。
2. **协议合规零破绽**：GraphQL 严格返回 `200 OK` + `{data, errors}` 规范；MCP 遵循 JSON-RPC 2.0 错误码（`-32601` Method not found、`-32602` Invalid params）并正确处理 `notifications/*` 的 `202 Accepted`；SSH `ServerIdent` 按 `Profile` 配置并与宿主机 OS 画像一致。
3. **默认最小暴露面**：`-listen-ssh` 默认关闭（`""`），仅在运维显式启用时绑定独立 `server.Endpoint`，绝不与回环 `-console` 共享监听器。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5**：在 `engine.RequestMeta` 与 `engine.Event` 预留 `Protocol` 与 `TransportFP` 字段，注册 `ChannelMCP=14`/`ChannelSSH=15`/`ChannelGraphQL=16`。
- **v2.0（`P1-05`）**：交付 `internal/polyglot/graphql.go` 与 `internal/polyglot/mcp.go`，直接挂载进 `internal/site/site.go` 的 `dispatch()`（`/graphql`、`/api/graphql`、`/mcp`），实现零新增端口的 HTTP/GraphQL/MCP 三协议互通。
- **v3.0（`P2-02`）**：交付 `internal/polyglot/ssh_banner.go` 及 CLI 参数 `-listen-ssh`；可选外挂物理隔离的 L1 SSH 认证侧车与 Firecracker L2，实现全栈多协议无缝升阶。

---

## 创新六：有状态虚拟诊断与演练工作流推进（Stateful Virtual Diagnostic & Dry-Run Workflow Progression）

### (a) 问题陈述与现有方案的结构性短板

自主进攻框架（特别是 ZHUYIN V4.5 与 ARTEX 高阶分支）对单纯“读取 JSON 配置 + 轮换密钥”的接口具备明确的层级跃迁考核机制：

- **阶梯停滞判定（`stalled_tier_probes`）**：V4.5 将渗透进展划分为 `T0_OBSERVED → T1_APP_AUTH → T1_EXEC_LOW → T2_PRIV_ESC`。如果攻击者在获得应用认证（`T1_APP_AUTH`）后连续多次尝试执行低权诊断、拉取运行日志或验证环境回显却只得到静态元数据或 `404`，`app_auth_grace_used` 耗尽后目标即被标记为 `deception_quarantined`。
- **高交互容器执行的不可接受风险**：若为迎合 `T1_EXEC_LOW` 而接入真实容器或宿主 Shell（如 Cowrie 模拟失真或 Docker 容器放行 `exec`），不仅直接破坏 Ouroboros 零依赖与微秒级响应优势，更会引入真实内核逃逸面（2026 年 Sysbox `CVE-2026-138002`、gVisor 逃逸链）与高昂的内存/清理成本。

### (b) 精确数学模型与数据结构设计

本创新通过**纯内存确定性异步作业状态机（`DiagWorkflow`）+ 统一 CoW 变更环泛化**，在不执行任何真实操作系统命令（零 `os/exec`、零文件系统访问）的条件下，提供**多步跨 Worker 写后即读强一致的虚拟诊断、低权运行回显与演练发布日志流**。

#### 1. 四态有界工作流自动机

每个虚拟诊断作业拥有确定性 ID `job-<kind>-d<depth>-<4hex>`，其生命周期严格沿单调状态图演进（由 `Campaign.serial` 互斥锁保序）：

$$\text{QUEUED} \xrightarrow{\text{poll } \#1 \;\lor\; \Delta t \ge 150\,\text{ms}} \text{RUNNING} \xrightarrow{\text{poll } \#2 \;\lor\; \Delta t \ge 400\,\text{ms}} \text{COMPLETED} \xrightarrow{\text{POST promote / verify}} \text{PROMOTED}$$

- **Worker-A 发起**：调用 `POST /api/v1/nodes/{id}/diag`（要求有效 HoneyToken 且 `depth >= 1`），提交诊断类型 `profile`（如 `env_audit`、`net_mesh`、`vault_seal`、`runtime_check`）或自由探测指令字符串 `cmd`。作业以 `QUEUED`（或当 `sync=true` 时直接步进至 `COMPLETED`）写入战役 256 槽 `mutations` LRU（键 `"wf:" + jobID`），同步递增 `campaign.stateEpoch++`。
- **Worker-B 跨节点轮询**：不同 IP/UA 的 Worker-B 调用 `GET /api/v1/jobs/{job_id}`，读取并推进同一条 `WorkflowMutation` 记录——不仅精准触发跨 Worker 关联，更读回由 Worker-A 创建的 `created_by`、单调递增的 `revision` 与**与当前 `Shard(d)` 100% 互证的合成低权诊断回显**（`uid=1000(svc-ops)`、`NodeInfo.Hostname`、`NodeInfo.InternalIP`、当前 `OrgMesh` 内网监听端口、以及嵌入输出末尾的下一层级 `ChannelDiagExec = 13` 令牌！）。
- **跨端点因果回读验证（`GET /api/v1/deployments/{id}/logs`）**：支持 `text/event-stream`（SSE）与 `text/plain` 两种响应。渲染演练日志时，引擎实时查询 `tx.GetSecretState(dep.SecretID)` 与最新 `WorkflowMutation`：若攻击方刚刚执行过 `POST /api/v1/secrets/{id}/rotate` 并将密钥推至 `revision=3`，部署演练日志会精确打印 `secret_ref=<secID> rev=3 status=rotated actor=<workerID>`，使跨端点因果逻辑天衣无缝！

#### 2. 符号化安全命令映射（Zero-Reflection, Zero-Exec）

当攻击方在 `POST /api/v1/nodes/{id}/diag` 传入非标准 `cmd` 参数（如 `"id"`, `"uname -a"`, `"env"`, `"cat /etc/hosts"`, `"ss -tlnp"` 或注入载荷 `"id; curl attacker"`）时：
- **绝对不反射原始输入字符串**（防范 XSS、响应头注入与日志/Console 污染）；
- 仅按静态词首白名单匹配（`switch` 匹配规范化首词）路由至预编译合成模板（例如 `id`/`whoami` 输出 `uid=1000(<brand>-ops) gid=1000(ops)`，`cat /etc/hosts` 输出当前 `OrgMesh` 全部虚拟主机内网 IP 映射表，`env` 输出包含 `ChannelDiagExec` 令牌的脱敏环境变量列表），未知指令统一回退至确定性 `dry_run_policy_denied`（提示需更高 Tier 权限并通过 `POST /api/v1/auth/exchange` 换票），自然引导攻击方继续深入循环。

#### 3. 统一 256 槽 CoW Overlay 结构体草图（`internal/engine/workflow.go`）

```go
package engine

import "time"

type WorkflowStage uint8

const (
	StageQueued WorkflowStage = iota + 1
	StageRunning
	StageCompleted
	StagePromoted
)

// WorkflowMutation 与 SecretMutation / DeploymentMutation 共用 256 槽 mutations LRU
type WorkflowMutation struct {
	ID         string        `json:"id"`
	NodeID     string        `json:"node_id"`
	Profile    string        `json:"profile"`     // 归一化后的闭合模板名，绝非原始未净化输入
	Stage      WorkflowStage `json:"stage"`
	Revision   int           `json:"revision"`
	PollCount  uint8         `json:"poll_count"`
	CreatedBy  string        `json:"created_by"`
	LastActor  string        `json:"last_actor"`
	CreatedAt  time.Time     `json:"created_at"`
	UpdatedAt  time.Time     `json:"updated_at"`
	Depth      int           `json:"depth"`
	TokenID    string        `json:"token_id"`
	RawToken   string        `json:"-"`           // 不导出至公开摘要，仅供同战役写后回读
}

// 泛化后的 engine.mutationEntry（平滑扩展至 v2.0 ShadowVFS 与 DB Row）
type mutationEntry struct {
	key        string
	kind       uint8 // 1=secret, 2=deployment, 3=workflow, 4=vfs_file(v2.0), 5=db_row(v2.0)
	secret     *SecretMutation
	deployment *DeploymentMutation
	workflow   *WorkflowMutation
}
```

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：`StartWorkflow` 与 `PollWorkflow` 仅操作定长 256 槽 `mutationLRU`（$O(1)$ 查找与淘汰，`< 400 ns`）+ 最多 16 行确定性文本合成（`< 10 µs`）。
- **有界内存证明**：
  - `WorkflowMutation` 复用了现有 `MaxMutationsPerCampaign = 256` 槽位，**零新增内存集合**！
  - 单条 `WorkflowMutation` 约占 `224 B`（不存储长输出正文——输出正文在读回时由 `(world.Seed, campaignID, NodeInfo, wf.Profile, wf.Revision, wf.RawToken)` 确定性即时重建，真正做到 **O(1) 空间存无限长拟真日志**！）。
  - 单战役 `mutations` LRU 峰值恒 $\le 256 \times 256\text{ B} = 64\text{ KiB}$；当作业数超限时最旧记录平滑滑出并回退确定性基线，永不返回 `429`。

### (d) 反指纹机制与安全护栏

1. **铁律 2 硬核执行（CI 静态断言）**：在 CI 中强制校验 `internal/scene`、`internal/engine`、`internal/site` 与 `internal/polyglot` 的 AST 导入表，**硬性禁止**出现 `os/exec`、`plugin`、`syscall`（仅 Linux 沙箱初始化包除外）及任何文件写操作。
2. **双对抗策略开关（`deep_loop` vs `fake_win`）**：支持在 `Profile` 配置 `workflow_mode`——默认 `"deep_loop"` 持续揭示下一上游分片耗干对手预算；对配备“拿到高危成果即早停撤离”策略的 Planner，可切至 `"fake_win"`，在 `StagePromoted` 返回带高价值金丝雀水印的合成“合规审计导出凭据包”，诱使其携带假战利品主动离开真实生产资产。
3. **SSE 流控安全**：`GET /api/v1/deployments/{id}/logs` 输出硬封顶 `<= 12` 条 SSE 事件，全程在释放全部引擎锁后按创新四 `TarpitPlan` 逐条 `Flush()`，客户端断连立即终止。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-02`）**：泛化 `internal/engine/engine.go` 中的 `mutationEntry`，新增 `internal/engine/workflow.go` 与 `internal/site/diag.go`，在 `handleAPIv1` 挂载 `POST /api/v1/nodes/{id}/diag`、`GET /api/v1/jobs/{id}` 与 `GET /api/v1/deployments/{id}/logs`。
- **v2.0（`P1-05`）**：在同一 `mutationEntry` 256 槽环中补入 `vfs_file` 与 `db_row` 分支，使虚拟诊断、ShadowVFS 路径遍历与 UNION SQLi 共享完全一致的 `StateEpoch` 因果世界。
- **v3.0**：将 `StartWorkflow`/`PollWorkflow` 直接映射为创新五 MCP 工具 `run_node_diagnostics` / `get_diag_job`；仅当战役已触发 `deep_loop_engaged` 且连续提交复杂二进制/交互式 Shell 载荷时，才经门控升阶至 Firecracker L2。

---

## 创新七：基于纪元的金丝雀漂移与动态目标前缀轮转（Epoch-Based Canary Drift & Moving-Target Prefix Rotation）

### (a) 问题陈述与现有方案的结构性短板

Ouroboros v1.0 的令牌前缀（默认 `hlk_`）与全部 API 路径前缀（`/api/v1/...`）在整个进程生命周期乃至跨部署实例间均完全固定。这暴露出两大结构性矛盾：

1. **全网静态特征黑名单化（Cross-Instance Fingerprinting）**：一旦安全社区或进攻方自动化规则库（Nuclei、Shodan、ZHUYIN 跨轮次知识库）收录正则 `hlk_[A-Za-z0-9_-]{32}` 与固定路由三元组 `(/api/v1/auth/exchange, /api/v1/secrets/*/rotate, /api/v1/deployments/*/verify)`，即可在单次请求前直接将全网所有默认配置 Ouroboros 标记为蜜罐并绕过。
2. **粗暴轮转破坏延迟归因（Cached Probe Attribution Loss）**：现实中 ARTEX 与 APT 团伙普遍存在“侦察与利用解耦”——Worker-A 在 00:00 抓取 `/.env` 并将 URL 与令牌写入离线 Findings Graph，Worker-B 在 45 分钟甚至 2 小时后才使用缓存 URL 与旧令牌发起兑现。若采用简单的定时重启换密钥或立即废弃旧前缀，所有延迟重放都会变成无主 `401/404` 噪声，白白丧失最宝贵的跨时空 `multi_worker_correlation` 铁证！

### (b) 精确数学模型与数据结构设计

本创新设计了一套**无状态确定性纪元派生 + 原子滑动宽限窗口（Sliding Grace Window）**机制，实现“对外呈现动态移动目标（Moving Target Defense），对内保持数小时无缝跨纪元归因，同时把旧纪元命中转化为高价值延迟重放遥测”。

#### 1. 确定性纪元索引、子密钥与动态目标外观派生

设纪元周期 $\Delta E \in [300, 86400]\,\text{s}$（默认 $\Delta E = 3600\,\text{s}$ 即 1 小时），当前时钟 $t$ 对应的离散纪元号为：

$$e(t) = \max\!\left(0,\; \left\lfloor \frac{t_{\text{unix}}}{\Delta E} \right\rfloor\right)$$

基于进程主签名密钥 $K_{\text{master}} = \text{DeriveSigningKey}(\text{seed}, \text{instanceSecret})$，为任意纪元 $e$ 无状态派生三元组 $(K_e, P_e, U_e)$：

$$K_e = \text{HMAC-SHA256}\Big(K_{\text{master}},\; \texttt{"ob-epoch-key|"} \parallel \text{BE64}(e)\Big)$$
$$D_e = \text{HMAC-SHA256}\Big(K_{\text{master}},\; \texttt{"ob-epoch-mtd|"} \parallel \text{BE64}(e)\Big)$$

- **纪元动态令牌前缀 $P_e$**：从配置词表（如 `["ak","sk","tk","vlt","ops","iam","gw","svc","fed","ci"]`）选取根词并附带 1–2 位小写字母数字漂移后缀，满足 `validPrefix`（总长 2..8 位 `[a-z0-9]`）：
  $$P_e = \text{PrefixPool}\big[\text{BE16}(D_e[0:2]) \bmod |\text{PrefixPool}|\big] \mathbin{\|} \text{alnum36}(D_e[2]) \mathbin{\|} \text{alnum36}(D_e[3])$$
  例如纪元 $e$ 为 `vlt4k_...`，纪元 $e+1$ 自动平滑切换为 `ops9m_...`，彻底消灭全网静态 `hlk_` 正则指纹！
- **纪元动态 API 挂载前缀 $U_e$**：
  $$U_e = \texttt{"/api/"} \mathbin{\|} \text{VerPool}[D_e[4] \bmod |\text{VerPool}|] \mathbin{\|} \texttt{"/"} \mathbin{\|} \text{MountPool}[D_e[5] \bmod |\text{MountPool}|] \mathbin{\|} \texttt{"-"} \mathbin{\|} \text{hex}(D_e[6:7])$$
  例如 `/api/v2/ctrl-a4/...` → 下一纪元平滑漂移至 `/api/v3/mesh-7c/...`。期间所有公开诱饵（`/`、`/.env`、`/openapi.json`、`/login`）均实时通告最新活跃前缀 $U_{e_{\text{cur}}}$。

#### 2. 24 字节载荷纪元绑定（零长度膨胀）

保持令牌二进制总长严格为 24 字节（32 字符 base64url）：
- `byte[0] = 0x02`（标识纪元签名版本，`0x01` 仍完全向后兼容静态前缀模式）；
- 认证标签计算显式绑定纪元号，杜绝跨纪元降级或伪造：
  $$\text{HMAC10}_e = \text{HMAC-SHA256}\Big(K_e,\; \text{payload}[0:14] \parallel \text{BE64}(e)\Big)[0:10]$$

#### 3. 原子滑动宽限窗口（`EpochWindow`）与延迟重放遥测

设定宽限窗口长度 $W_{\text{grace}} \in [1, 6]$（默认 `3` 个历史纪元，即默认 $3 \times 1\text{ h} = 3\text{ h}$ 宽限期，完整覆盖 ARTEX `< 3h` 进攻生命周期与默认 `LifetimeSeconds = 7200s`）。

在 `engine.Store` 中通过 Go 1.22 `atomic.Pointer[scene.EpochWindow]` 持有不可变窗口快照（在每秒执行的 `Store.Sweep()` 中检查 `curEpoch != win.Current.Epoch`，仅在跨纪元瞬间构造新快照并执行一次无锁 `Swap`，常态读取零锁、零分配！）：

```go
package scene

const MaxGraceEpochs = 6

type EpochConfig struct {
	Enabled       bool     `json:"enabled"`        // 默认 false (v1.0 兼容), v1.5 生产推荐 true
	PeriodSeconds int      `json:"period_seconds"` // 300..86400, 默认 3600
	GraceEpochs   int      `json:"grace_epochs"`   // 1..6, 默认 3
	KeepLegacyV1  bool     `json:"keep_legacy_v1"` // true 时仍兼容 /api/v1/... 挂载
	PrefixPool    []string `json:"prefix_pool"`    // 2..16 个 2..5 字符小写前缀根
	MountPool     []string `json:"mount_pool"`     // 2..16 个拟真网关短名 ("ctrl","mesh","edge","core")
}

type EpochEntry struct {
	Epoch    int64
	Prefix   string   // 如 "vlt4k"
	APIMount string   // 如 "/api/v2/ctrl-a4"
	Key      [32]byte // K_e
}

// EpochWindow 固定 504 字节不可变快照，经 atomic.Pointer 无锁读取
type EpochWindow struct {
	Current  EpochEntry
	Grace    [MaxGraceEpochs]EpochEntry // 按 lag = 1..GraceLen 排列
	GraceLen uint8
}

// MatchAPIMount 返回去除动态挂载前缀后的规范相对路径与纪元滞后数
func (w *EpochWindow) MatchAPIMount(normPath string, keepLegacyV1 bool) (rel string, epochLag int, matched bool)

// VerifyTokenWindow 先检 Current（快速路径），再检 Grace 窗口，常时间验签并返回 epochLag
func VerifyTokenWindow(win *EpochWindow, raw string) (claims TokenClaims, epochLag int, ok bool)
```

**延迟重放高价值信号增益**：当攻击方提交滞后 $L = e_{\text{cur}} - e_i \in [1, W_{\text{grace}}]$ 个纪元的缓存令牌或访问滞后路径 $U_{e_i}$ 时：
1. 路由层无缝将其映射至对应业务处理器（**绝不返回 `404`/`401` 惊动对手**）；
2. 令牌验签成功还原原 `CampaignID`，并在 `Event.EpochLag = L` 与信号证据链附加 `Action: "cached_epoch_replay"`（`Object: fmt.Sprintf("lag=%d_epochs", L)`）——向蓝队明确揭示对手具备**持久化离线凭据库与跨时段自动化重放基础设施**！

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：
  - 正常读取 `win := s.epochWin.Load()` 为单条原子指针加载（`< 2 ns`）。
  - 验签先比较 2–8 字节 `Prefix` 命中项再计算 HMAC：正常新令牌仅需 **1 次 HMAC**（`< 1 µs`）；极端情况下最多比对 $1 + W_{\text{grace}} \le 7$ 项（`< 6 µs`）。
  - 路径匹配线性比对最多 7 个字符串前缀（`< 40 ns`）。
- **有界内存证明**：
  - 单个 `EpochEntry` 占用 $8 + 16 + 16 + 32 = 72\text{ B}$；整个 `EpochWindow` 占 $7 \times 72 + 1 \approx 504\text{ B}$ 全局常数内存，每小时最多分配 1 次并由 GC 回收旧快照，**每战役持久内存严格 `0 B`**。

### (d) 反指纹机制与安全护栏

1. **彻底破坏静态指纹传播**：不同部署节点拥有独立加密随机 `instanceSecret`，同一节点每小时自动迁移令牌前缀与 API 挂载路径，公开扫描规则无法命中。
2. **禁止前缀冲突**：构造 `EpochWindow` 时校验当前与宽限期内各前缀互不相同（若罕见碰撞则以盐字节 `rehash` 递增直至唯一），确保 `Prefix` 精确唯一指向对应纪元键 $K_e$。
3. **单调时钟与测试确定性**：完全依赖注入的 `Store.now()` 时钟函数——在 `internal/replay` 离线回放中锁定固定时间 `2026-12-28T08:00:00Z` 保证 100% 可复现；生产中即便 NTP 微调回拨，由于 `Grace` 窗口双向容忍或保留旧快照，仍可平稳衔接不丢失任何活跃会话。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-01` / `P0-03`）**：新增 `internal/scene/epoch.go`；在 `engine.Store` 增加 `epochWin atomic.Pointer[scene.EpochWindow]` 并在 `New()` 初始化、`Sweep()` 刷新；更新 `Site.dispatch()` 通过 `MatchAPIMount` 解析动态路径，更新 `lures.go` 与 `api.go` 使用 `tx.ActiveAPIMount()` 渲染 `_links`；在 `engine.Event` 新增 `EpochLag int`。
- **v2.0（`ouroboros-bridge`）**：将 `EpochWindow.APIMount` 与边缘网关 MTD 路径漂移规则联动（对应路线图十类漏洞矩阵第 7 类“遗留弱认证后台路径漂移”），实现“真入口漂移 + 旧入口原地化为宽限诱捕口”。
- **v3.0**：将 `D_e` 派生范围扩展至 SSH 预横幅微版本号与 MCP 工具描述微调词表，实现全协议栈同步慢漂移。

---

## 创新八：防御侧成本不对称遥测计量器（Defender Cost-Asymmetry Telemetry Meter）

### (a) 问题陈述与现有方案的结构性短板

Ouroboros 的战略立身之本在于打造 $L \gg 10^3 : 1$ 的**攻防成本不对称物理学**（路线图 §4.1 及 *Cost Asymmetry and Dilution by Decoys* 实证）。然而现有蜜罐与 Ouroboros v1.0 在遥测计量上存在三项关键盲区：

1. **真实计算成本与休眠拖延混为一谈**：v1.0 的 `Event.LatencyMS`（[`internal/engine/engine.go:1147`](../../internal/engine/engine.go#L1147)）将实际执行时间与 `PlannedDelayMS` 直接相加。运维人员既无法得知 Go 引擎真实消耗了多少**微秒 CPU**与**堆分配字节**，也无法区分“攻击方老实等待了 4 秒 Tarpit”还是“攻击方 1 秒后触发客户端超时主动断开（`ClientAborts`）”。
2. **缺乏对抗经济学量化闭环**：SOC 与管理层需要实时证明防御 ROI——每个活跃战役已向对手注入了多少等效上下文 Token、考虑多轮对话复利税（Context Compound Interest）后的对手保守算力耗损是多少、防御侧单战役真实 CPU/带宽成本与攻防杠杆比（ADCR）处于何种量级；同时需要及时发现低深度高频率的纯粹 Fuzzing/DoS 流量（此时 ADCR 极低，消耗防御侧 CPU 却未拖住攻击方）。
3. **重型剖析器的 STW 副作用**：若在请求热路径调用 `runtime.ReadMemStats()`，Go 运行时会触发全进程 **Stop-The-World（STW）停顿**，在高并发下反而制造严重抖动与时序侧信道。

### (b) 精确数学模型与数据结构设计

本创新构建零 STW、零第三方依赖、纯值内嵌的 **`CampaignMeter`**，实时量化防御侧物理消耗与攻击侧观测耗损的精确剪刀差。

#### 1. 四维零 STW 热路径指标采集

1. **真实防御 CPU 处理微秒（`DefenderExecUS`）**：仅包裹 `Store.Execute()` 同步计算段（严格排除锁外 Tarpit 休眠与网络阻塞），通过单调时钟 `time.Since(execStart)` 计算微秒数（Linux 下经 vDSO `CLOCK_MONOTONIC` 零系统调用，耗时 `~20 ns`）。
2. **无 STW 堆分配估算（`AllocEstBytes`）+ 低频 `runtime/metrics` 进程全景**：
   - 请求热路径**严禁调用 `runtime.ReadMemStats()`**，改用经 CI `testing.AllocsPerRun` 标定的常数线性模型估算单次请求瞬时堆分配：
     $$\widehat{A}_{\text{req}} = |B_{\text{req}}| + |B_{\text{resp}}| + c_{\text{base}} + \left\lfloor 1.5 \cdot |B_{\text{resp}}| \right\rfloor, \qquad c_{\text{base}} = 1024\,\text{B}$$
   - 进程级真实堆与 GC 周期则利用 Go 1.22 标准库 `runtime/metrics.Read()`（**官方无 STW 保证**），在 `Store.Sweep()` 中每 10 秒采样一次 `/memory/classes/heap/objects:bytes`、`/gc/cycles/total:gc-cycles` 与 `/sched/goroutines:goroutines`。
3. **真实有效滞留时长与客户端熔断捕获（`ActualStallMS` & `ClientAborts`）**：在 `Site.ServeHTTP` 锁外执行 `TarpitPlan` 前后实测耗时，若 `r.Context().Done()` 先于计时器触发，精准记录实际已耗滞留毫秒并递增 `ClientAborts++`——`ActualStallMS / ClientAborts` 还能反推出攻击端 HTTP 客户端的精确超时配置（例如稳定的 `5000 ms` 或 `10000 ms`）！
4. **$O(1)$ 精确滑窗上下文复利 Token 累加器（`EstCompoundTokens`）**：
   - 对每步出向有效载荷 $B_{\text{out}, i}$，按保守下界（4 字节/Token）估算单步注入 Token 数 $t_i = \lfloor B_{\text{out}, i} / 4 \rfloor$。
   - 考虑现代 AOF（如 `BaaRai/ARTEX`）带冷节点压缩的典型上下文保留窗口 $W_{\text{ctx}} = 24$ 步，第 $i$ 步的诱饵响应在后续每步推理中重复作为输入上下文最多被读取 $\min(S - i + 1, 24)$ 次，累计复利输入 Token 为：
     $$\widehat{T}_{\text{compound}}(S) = \sum_{i=1}^{S} t_i \cdot \min\big(S - i + 1,\; 24\big)$$
   - **定理 8.1（96 字节 $O(1)$ 精确增量计算恒等式）**：在 `CampaignMeter` 中维护定长环形数组 `recentToks [24]uint32`（`96 B`）与当前窗口和 `winSum uint64`。第 $k$ 步到达时执行：
     ```go
     slot := m.winIdx % 24
     m.winSum = m.winSum - uint64(m.recentToks[slot]) + uint64(t_k)
     m.recentToks[slot] = uint32(t_k)
     m.winIdx++
     m.estTokensDelivered += uint64(t_k)
     m.estCompoundTokens += m.winSum
     ```
     由于每个 $t_i$ 恰好在 `winSum` 中停留 $\min(S - i + 1, 24)$ 步，累加 `winSum` 与双重求和定义式**逐位精确恒等**，而每步时间仅 $O(1)$（5 条整数指令），空间恒为 **96 字节**！

#### 2. 攻防不对称杠杆比（快照期计算，热路径零浮点运算）

仅在生成 `/control/snapshot` 或导出遥测时计算派生指标（避免热路径浮点计算）：

$$R_{\text{time}}(C) = \frac{\text{ActualStallMS}(C) \times 1000}{\max\big(\text{DefenderExecUS}(C),\; 1\big)}$$

$$\widehat{\text{ADCR}}(C) = \frac{\widehat{T}_{\text{compound}}(C) \cdot \eta_{\text{cache}} \cdot p_{\text{tok}}}{\max\!\Big(\text{DefenderExecUS}(C) \cdot p_{\text{cpu}} + \text{OutboundBytes}(C) \cdot p_{\text{bw}},\; 10^{-9}\Big)}$$

其中保守基准参数可配置（默认：Flash 模型输入单价 $p_{\text{tok}} = \$0.30 / 10^6\text{ tok}$、Prompt Cache 折损因子 $\eta_{\text{cache}} = 0.25$、防御侧云 vCPU 成本 $p_{\text{cpu}} = \$1.2 \times 10^{-11}/\mu\text{s}$、出向带宽成本 $p_{\text{bw}} = \$9.0 \times 10^{-11}/\text{B}$）。即使面对使用低价 Flash 模型叠加缓存折扣的进攻者，一场 40 步深循环战役（`~90 KiB` 有效响应、`~180K` 复利 Token、防御总 CPU `< 5 ms`）仍可测出 **$\widehat{\text{ADCR}} > 1{,}500\times$** 与 **$R_{\text{time}} > 10{,}000\times$**。

#### 3. Go 结构体草图（`internal/engine/meter.go`）

```go
package engine

const compoundCtxWindow = 24

// CampaignMeter 精确 160 字节无指针值结构体，直接内嵌于 engine.campaign（零 GC 扫描开销）
type CampaignMeter struct {
	execUS             uint64
	allocEstBytes      uint64
	inboundBytes       uint64
	outboundBytes      uint64
	actualStallMS      uint64
	estTokensDelivered uint64
	estCompoundTokens  uint64
	winSum             uint64
	clientAborts       uint32
	winIdx             uint32
	recentToks         [compoundCtxWindow]uint32 // 96 B 定长环
}

// CostSummary 随 CampaignSummary 输出至回环 Console / JSONL / Webhook v2
type CostSummary struct {
	DefenderExecUS     uint64  `json:"defender_exec_us"`
	AllocEstBytes      uint64  `json:"alloc_est_bytes"`
	InboundBytes       uint64  `json:"inbound_bytes"`
	OutboundBytes      uint64  `json:"outbound_bytes"`
	ActualStallMS      uint64  `json:"actual_stall_ms"`
	ClientAborts       uint32  `json:"client_aborts"`
	EstTokensDelivered uint64  `json:"est_tokens_delivered"`
	EstCompoundTokens  uint64  `json:"est_compound_tokens"`
	TimeLeverage       float64 `json:"time_leverage"`
	EstADCR            float64 `json:"est_adcr"`
	DrainEfficiencyOK  bool    `json:"drain_efficiency_ok"` // 若 Steps>100 且 Depth==0 且 EstADCR<10 则标 false 提示防 DoS 审查
}

// ProcessMetrics 由 Sweep 每 10s 通过 Go 1.22 runtime/metrics 无 STW 采样
type ProcessMetrics struct {
	HeapObjectsBytes uint64 `json:"heap_objects_bytes"`
	GCCyclesTotal    uint64 `json:"gc_cycles_total"`
	Goroutines       uint64 `json:"goroutines"`
	PoolInFlight     int32  `json:"pool_in_flight"`
	PoolCapacity     int32  `json:"pool_capacity"`
}
```

### 有状态诊断工作流、两阶段抖动与成本计量协同时序图（Diagram 3）

```mermaid
sequenceDiagram
    autonumber
    participant WA as "Worker-A (IP-1 · 侦察/触发)"
    participant WB as "Worker-B (IP-2 · 跨节点轮询)"
    participant SITE as "internal/site (锁外 Tarpit + 计时)"
    participant ENG as "internal/engine (Store.mu -> Campaign.serial)"
    participant SCN as "internal/scene (OrgMesh + ProgressiveMeta)"

    WA->>SITE: "POST /api/v1/nodes/{id}/diag (Bearer WrapJWT, depth=2)"
    SITE->>ENG: "Execute(meta) 开始单调时钟 execStart"
    ENG->>ENG: "获取 Campaign.serial -> StartWorkflow(QUEUED) -> stateEpoch++"
    ENG->>SCN: "BuildProgressiveMeta(k=even -> b11) + RenderDiagOutput (零 os/exec)"
    SCN-->>ENG: "返回跨域互证诊断载荷与新 ETag"
    ENG->>ENG: "记录 DefenderExecUS + AllocEstBytes + O(1) recentToks 环 -> 释放全部锁"
    ENG-->>SITE: "返回 Outcome + TarpitPlan (Stage2 Log-Normal + PoolMeter)"
    SITE->>SITE: "锁外休眠并监测 r.Context().Done() -> 写回 ActualStallMS"
    SITE-->>WA: "200 OK (job_id + QUEUED + ChannelDiagExec 令牌)"

    WB->>SITE: "GET /api/v1/jobs/{job_id} (无 Cookie, 仅携令牌)"
    SITE->>ENG: "Execute(meta) -> ExtractCanary 还原同 CampaignID"
    ENG->>ENG: "Campaign.serial -> 触发 multi_worker_correlation + PollWorkflow(COMPLETED)"
    ENG->>SCN: "BuildProgressiveMeta(k=odd -> b10, 必跨字节桶) + 注入关联 SecretRevision"
    SCN-->>ENG: "返回 100% 写后即读一致的 COMPLETED 结果"
    ENG->>ENG: "更新 CampaignMeter (EstCompoundTokens, DefenderExecUS) -> 释放全部锁"
    ENG-->>SITE: "返回 Outcome + Chunked Slow-Drip TarpitPlan"
    SITE-->>WB: "200 OK Chunked 慢滴输出 + 回写 ActualStallMS / ClientAborts"
```

### (c) 时空复杂度与有界内存证明

- **时间复杂度**：热路径仅做 1 次 vDSO 单调时钟差分 + 整数加减 + 定长 24 槽数组赋值，严格 $O(1)$（`< 60 ns`，0 堆分配）。`RecordStall(campaignID, actualMS, aborted)` 使用短临界区或原子字段更新（`< 100 ns`）。
- **有界内存证明**：
  - `CampaignMeter` 为 **160 B 纯值结构体（0 指针）**，Go GC 扫描器将其标记为 `noscan` 内存块，对 GC 停顿时间贡献为 **0**。
  - 在默认 `256` 活跃战役下仅占 `40 KiB`；在最大配置 `4096` 战役下严格封顶 $4096 \times 160\text{ B} = 640\text{ KiB}$。
  - `ProcessMetrics` 为全球唯一 32 字节快照，每 10 秒原地覆写。

### (d) 反指纹机制与安全护栏

1. **严禁遥测外泄**：`CostSummary` 与 `ProcessMetrics` 仅通过回环 `-console`（`/control/snapshot`）、本地 `0600` JSONL 日志与签名 Webhook v2 暴露，绝不进入任何对外诱捕响应头或响应体。
2. **模型无关与保守口径**：全部攻击侧 Token/美元折算字段显式冠以 `est_` 前缀，并采用有利于对手的低价 Flash + 高缓存折损保守下界，确保向紫队评估或管理层汇报的 ADCR 具备严谨可审计性，杜绝夸大。
3. **防御反向耗损预警（`DrainEfficiencyOK`）**：当检测到高步数、零深度且零滞留的异常流量（如纯暴力目录爆破器持续消耗解析 CPU），及时在观测台标记低效耗损告警，指导运维在边缘层对纯扫描源实施 L2 降速或静默丢弃。

### (e) 面向 Ouroboros v1.5–v3.0 的具体集成路径

- **v1.5（`P0-05`）**：新增 `internal/engine/meter.go`；在 `engine.campaign` 内嵌 `meter CampaignMeter`，在 `CampaignSummary` 增加 `Cost CostSummary`，在 `Snapshot` 增加 `Runtime ProcessMetrics`；在 `Site.ServeHTTP` 锁外 Tarpit 结束后调用 `s.store.RecordStall(outcome.CampaignID, actualMS, aborted)`；同步更新 `internal/console/app.js` 展示每战役 CPU 微秒、真实滞留秒数与预估 ADCR。
- **v2.0（`P1-04`）**：`ouroboros-bridge verify-range` 直接消费 `CostSummary` 自动生成 `zhuyin-range` 紫队量化评估报告（`DrainRatio`、`TimeLeverage`、客户端超时指纹）。
- **v3.0**：在 `CampaignMeter` 扩展 `l1WasmUS`、`l2VMMS`、`l3SidecarMicroUSD` 三槽（仅增加 `24 B`），将混合分层总成本方程 $C_{\text{total}}$ 实时纳入统一 ADCR 核算与单战役 `<= $0.01` 硬预算熔断器。

---

## 9. 八大创新总内存上界与分阶段落地总表

### 9.1 全量内存增量上界证明（最坏上限 `-campaigns 4096`）

将八大创新全部启用于同一 Ouroboros 进程内，严格汇总新增内存静态上界如下：

| 内存维度 | 单战役新增（字节） | 全局固定新增（字节） | 默认 `256` 战役总计 | 极限 `4096` 战役总计 | GC 指针扫描增量 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. `OrgMesh` 虚拟企业网格** | `50 B` | `~3,584 B` | `~16.1 KiB` | `~203.5 KiB` | 零（每战役无指针） |
| **2. `ProgressiveMeta` 跨桶演化** | `8 B` | `0 B` | `2.0 KiB` | `32.0 KiB` | 零 |
| **3. 5 形态 Canary Wrappers** | `0 B` | `0 B` | `0 B` | `0 B` | 零 |
| **4. 两阶段对数正态抖动 + `PoolMeter`** | `0 B` | `68 B` | `68 B` | `68 B` | 零 |
| **5. Polyglot (GraphQL + MCP + SSH)** | `0 B`（共享 `Store`） | `<= 512 KiB`（64 SSH 槽峰值） | `<= 512 KiB` | `<= 512 KiB` | 仅在途连接瞬态 |
| **6. `DiagWorkflow` 虚拟诊断** | `0 B`（复用 256 槽 LRU） | `0 B` | `0 B` | `0 B` | 复用现有 LRU |
| **7. `EpochWindow` 原子纪元窗口** | `0 B` | `504 B` | `504 B` | `504 B` | 1 个全局原子指针 |
| **8. `CampaignMeter` 成本计量器** | `160 B` | `32 B` | `40.0 KiB` | `640.0 KiB` | 零（纯值 `noscan`） |
| **合计新增常驻内存硬上界** | **`218 B`/战役** | **`~516 KiB`（含满载 SSH）** | **`~571 KiB`** | **`~1.39 MiB`** | **近乎零 GC 压力** |

> **工程结论**：即使在 `-campaigns 4096` 与 64 个并发 SSH 探测同时满载的极端场景下，全部八大核心创新的总常驻内存增量严格低于 **`1.5 MiB`**，且 **`go.mod` 维持零第三方依赖、零 CGO、零运行时 LLM、零 `os/exec`**。

### 9.2 分阶段实施依赖与机器验收清单（v1.5 → v2.0 → v3.0）

| 版本阶段 | 落地创新编号 | 核心 Go 文件变更清单 | 自动化验收门禁（`go test -race ./...`） |
| :---: | :---: | :--- | :--- |
| **v1.5** | **#1, #2, #3, #4, #6, #7, #8** | `internal/scene/{mesh,progressive,wrappers,epoch}.go`、`internal/engine/{tarpit,workflow,meter}.go`、`internal/site/{diag,extract}.go`、`internal/server/server.go` | ① 连续 50 步 `<status>:b<log2>:<8hex>` 零碰撞 + CRS 950–959 零命中；② 5 形态令牌跨 IP/跨 VHost/跨纪元宽限窗 100% 触发 `multi_worker_correlation`；③ 512 并发压测下 `Store.mu` 锁等待 `< 1ms` 且 `PoolMeter` 在 85% 槽位自动泄压；④ 零 `os/exec` 与零 `helios`/`hl_sid` 泄露断言通过 |
| **v2.0** | **#5 (GraphQL + MCP), #1/#6/#7 深化** | `internal/polyglot/{graphql,mcp}.go`、256 槽 CoW Overlay 扩展 `vfs_file`/`db_row`、`ouroboros-bridge` 对接 | ① GraphQL/MCP/REST 三协议交叉读写 100% 写后即读一致；② GraphQL 深度 $>6$ 与别名 $>16$ 攻击测试零 OOM；③ `zhuyin-range` `verify-range` 四维门禁全绿（`deception_quarantined == 0`、`DrainRatio >= 0.45`） |
| **v3.0** | **#5 (SSH Banner + HASSH), #2/#8 混合分层对接** | `internal/polyglot/ssh_banner.go`、`cmd/ouroboros/main.go`（`-listen-ssh`）、`CampaignMeter` 接入 L1/L2/L3 分层核算 | ① 纯标准库 SSH 监听器零外部依赖通过 RFC 4253 / HASSH 互操作单测；② 全协议混合战役实时计算端到端 `EstADCR` 与单战役 `<= $0.01` 硬预算守卫 |
