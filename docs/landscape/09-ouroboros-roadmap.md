# 09 · Ouroboros 战略演进路线图与一体化动态防御工程蓝图（v1.0 → v1.5 → v2.0 → v3.0）

> **文档定位**：Ouroboros 八大前沿技术调研（[`01`](./01-virtualization.md)–[`08`](./08-offensive-agents-and-tools.md)）与预渗透协同防御专论（[`10`](./10-pentest-tools-zhuying-analysis.md)–[`12`](./12-pentest-zhuying-ouroboros-integration.md)）的统一战略收口与工程演进总蓝图。  
> **编制日期**：2026-12-29 · **适用对象**：创始人与产品战略、核心 Go 引擎研发、边缘安全网关与云原生架构师、SOC/SOAR 与紫队集成团队。  
> **基线锚点**：[PRD](../prd.md) · [系统架构](../architecture.md) · [欺骗设计](../deception-design.md) · [ARTEX 威胁模型](../threat-model-artex.md) · [部署指南](../deployment.md) · [评估体系](../evaluation.md) · [安全边界](../../SECURITY.md)。

---

## 1. 战略重定位：从“单一循环蜜罐”到“预渗透驱动的一体化主动欺骗与动态免疫平台”

### 1.1 2026 攻防物理学拐点：为什么三条传统防御路线同时撞墙？

汇总全部 11 篇专题实证研究，2026 年网络攻防已彻底跨越“人类速度”与“机器速度自主智能体”的分水岭。传统防御体系在三个正交方向上同时触及结构性天花板：

1. **进攻侧突破窗口极端压缩且成本坍塌**（详见 [`08-offensive-agents-and-tools.md`](./08-offensive-agents-and-tools.md)、[`04-honeypot-ecosystem.md`](./04-honeypot-ecosystem.md)）：
   - 加拿大 CCCS（2026-11-21）遥测证实全球可观测 AI 进攻基础设施高度头部集中：**ARTEX 占 ~46%、CyberStrikeAI 占 ~28%、PentAGI 占 ~14%**（合计 88%）；ARTEX 闭源前已扩散 **12,000+ 副本**，叠加 nemesIIS 与供应链凭据可在 **< 3 小时**（极端 **15 分钟**）完成云特权接管。
   - 依托低价 Flash 模型与 ~95% Prompt Cache 命中率，微软实测 5 天扫描 25 家金融机构的 16 亿 Token 推理成本可压低至 **\$30**（AWS 实测单目标最低 **\$25**）；AWS MadPot 2026 Q1→Q3 记录针对 AI 软件的利用尝试激增 **~800%**（68.9 万 → 620 万），中位首次利用时间降至 **107 分钟**（最快 **87 秒**），并捕获针对诱饵 MCP 服务器的 **12.7 分钟 / 94 步**全自主入侵。
2. **传统“测出报告 → 生产方改代码重发版”已发生数学级破产**（详见 [`11-pentest-driven-dynamic-defense.md`](./11-pentest-driven-dynamic-defense.md)）：
   - Verizon 2026 DBIR 显示 CISA KEV 漏洞中位修复时长恶化至 **43 天**（仅 **26%** 完成修复）；Cobalt 2026 指出五年渗透测试发现闭环率仅 **52%**（中位 **39 天**）；Anthropic Project Glasswing 发现 **29,439** 项缺陷而同期上游仅合入 **516** 项补丁（**< 2%**）。
   - 面对 3 小时内完成横向提权的自主进攻代理，43 天修复窗口等于敞开大门；叠加 EOL/闭源组件（如 PHP2Shell `CVE-2026-109618/19`、Ruby2Shell `CVE-2026-132825`）、多跳 IAM/RBAC 权限链与严苛的变更审批窗口，防御体系必须将**零改代码动态止血（< 15 分钟）**与**正常排期源码根治**彻底解耦。
3. **纯边缘 WAF `403` 与孤立静态/在线 LLM 蜜罐均无法独立打赢 AI 对抗**（详见 [`02`](./02-generative-virtualization.md)、[`03`](./03-cyclic-labyrinth-tarpit.md)、[`05`](./05-collaborative-active-defense.md)、[`07`](./07-llm-waf.md)、[`10`](./10-pentest-tools-zhuying-analysis.md)）：
   - **纯 WAF `403` 沦为免费绕过预言机**：WAFFLED（2026）揭示 **1,207** 种解析绕过；对 ARTEX 返回 `403` 仅需 2–5 秒即触发自动换 IP、切 `curl-cffi` TLS 拟态与增量载荷变异；更致命的是 AWS CIRT 显示约 **5/6** 云失陷源于泄露 IAM Key 或 IMDSv1 凭据走**合法业务 API 逻辑越权（零 SQLi 特征）**。
   - **孤立蜜罐易被绕过且遭遇反蜜罐围剿**：*Optional Traps*（`arXiv:2611.19295`）证实若陷阱不在攻击必经路径上，自主 Agent 会绕开诱饵直击真实未修漏洞；*Rouxii*（`arXiv:2609.26555`）证明修改提示词即可将常规蜜罐识破率从 **19% 推高至 97%**；在野 `ARTEX-ymh` 已内置 L0–L3 反蜜罐探测与 `guard/tarpit.go` **40-fetch 单主机熔断器**，`BaaRai/ARTEX` 内置冷节点压缩（`R=6`）与 `single_route_fixation` 纠偏；**ZHUYIN V4.5** 已在 `world.db` 实装 `deception_quarantined`、`recentResponseSigs` 重复冷却与 `stalled_tier_probes` 状态机。
   - **纯在线 LLM 蜜罐惨遭成本倒挂**：100 req/s 随机路径洪泛即可打爆 **\$221–\$5,400/小时** 的反向钱包耗尽（DoW），且伴随中位 **3.3s** 延迟指纹（真机 `< 50ms`）、写后即读幻觉漂移与 OWASP LLM07 提示词泄露。

### 1.2 四大防御范式横向定调

2026 年底多项顶级实证共同锚定了新一代防御的物理赢面：
- **源码规划 + 必经路径影子分流**：*Gingerbread House*（`arXiv:2611.07611`）证明离线源码规划 + 确定性影子路由可将 ARTEX 在 CVE-Bench 的真实失陷从 **20/40 压至 0/40**（15/20→0/20）；*AgentSnare/ShadowOS*（`arXiv:2607.26998`）以离线蒸馏 + 确定性虚拟内核取得 **49.9% Delay / 89.5% SubDefuse / 0/60 失陷**。
- **零 LLM 确定性陷阱依然碾压攻击者经济学**：*Cost Asymmetry and Dilution by Decoys*（2026-12-26）证明即便活体攻击 Agent 在 **93.3%** 的运行中口头识破了零 LLM 规则 HTTP 焦油坑，仍被迫多付 **3.1×–5.1×** 中位输入 Token（防御侧仅耗 **0.25s** CPU），真实弱点利用从 **95.0% 暴跌至 30.0%**；*Honeyquest*（`arXiv:2606.21037`）证实 21 款大模型存在 **73.4%** 认知-行动鸿沟；*Delay, Detect, or Mislead?*（`arXiv:2612.32096`）证实动态状态一致诱饵识破率仅 **13%**（静态为 **39%**）。

据此，Ouroboros 完成从“独立单点循环蜜罐”向**“预渗透驱动的一体化主动欺骗与动态免疫平台（Pre-Pentest-Driven Unified Dynamic Defense Fabric）”**的战略升维：

| 评估维度 | 范式一：传统全量改代码修复（Patch-All） | 范式二：纯边缘 WAF `403` 阻断 | 范式三：孤立静态 / 运行时 LLM 蜜罐 | **范式四：Ouroboros 一体化动态免疫体（战略终态）** |
| :--- | :--- | :--- | :--- | :--- |
| **核心防御闭环** | 出渗透报告 → 研发排期改代码 → 回归发版 | 静态正则 / OWASP CRS 命中特征 → 返回 `403` | 旁路暴露独立诱饵，或实时调 LLM 编造响应 | **内网预渗透先知（Zhuying）→ Min-Cut 剪枝 + 手术刀虚拟补丁 + 必经路径静默影子分流进零 LLM 因果迷宫 + 秒级撤权 + 紫队自验** |
| **紧急止血时间（MTTM）** | **39–43 天**（远慢于 ARTEX `< 3h` 窗口） | 通用 CVE 数小时；自研业务逻辑/配置链 **∞** | **无法止血**（真实未修洞依然敞开） | **< 15 分钟**（内网报告编译 → 静态/回归门禁 → 生产热生效） |
| **对抗 ARTEX / AOF 效能** | 3 小时突破窗内零反制能力 | `403` 沦为免费绕过预言机；跨 IP 无关联 | 旁路易被绕过；LLM 蜜罐遭 DoW 与 3.3s 延迟暴露 | **必经路径无感影子接管 + 24B HMAC 深度 1 跨 Worker 实锤 + 3.1×–5.1× Token 反耗 + `> 1,000:1` 成本不对称** |
| **反反蜜罐与防误伤能力** | 紧急热修极易引入线上回归故障 | 泛化规则高误杀，常被迫退回 Log 模式 | 固定指纹触发 `ARTEX-ymh` / V4.5 隔离；单点易误报良性 AI | **OpSec 去指纹 + 跨桶 `ProgressiveMeta` + 伪阶梯跃迁 + Fail-Open 正向白名单 + L1–L4 5 分钟滑动熔断** |
| **运行期成本与年化 TCO** | 高隐性研发人力（**~\$280K–\$320K/年**） | 高商用 WAAP/CTEM 许可（**~\$360K–\$510K/年**） | 商业重运维或 GPU 账单失控（**~\$300K–\$390K/年**） | **全开源 Go 零运行时 LLM 核心，年化 TCO 降至 ~\$71K–\$86K/年（综合降本 70%–80%）** |
| **EOL / 闭源与多跳链覆盖** | **0%**（无源码可改） | 40%–60%（仅 HTTP 通用特征） | **0%**（无法阻断真实多跳利用） | **85%–95%**（网关双轨分流 + Cilium Tetragon 内核锁死 + IAM/NetworkPolicy 最小割） |

### 1.3 十一大专题实证向 Ouroboros 架构决策的映射总览

| 调研专题 | 关键实证与威胁锚点 | 直接驱动的 Ouroboros 架构演进决策 | 落点版本 |
| :--- | :--- | :--- | :---: |
| [`01 虚拟化隔离`](./01-virtualization.md) | Sysbox `CVE-2026-138002`、gVisor 逃逸链、CoPack-Agents `3.18 MiB/VM` 不可换出内核元数据 | L0（95%+ Go + Landlock/seccomp）→ L1（Wasmtime 3–4%）→ L2（Firecracker + `virtio-blk` XFS `reflink` 4ms + ShadowDB + 宿主 Tetragon，禁 `virtio-fs`） | v3.0 |
| [`02 生成式虚拟化`](./02-generative-virtualization.md) | 纯在线 LLM 3.3s 延迟指纹与 DoW（\$1,500/天）；Gingerbread House 0/40 失陷；XGrammar2 75× 加速 | 坚守运行期零 LLM 主核；新增离线 `ouroboros-forge` + 确定性 SQLi/ShadowVFS/GraphQL + 可选 `StateEpoch` 缓存与 XGrammar2 零工具 L3 侧车 | v2.0 / v3.0 |
| [`03 循环迷宫焦油坑`](./03-cyclic-labyrinth-tarpit.md) | `ARTEX-ymh` 40-fetch 熔断、`BaaRai` 冷节点压缩、*Cost Asymmetry* 3.1×–5.1× 放大、Little's Law | Depth 1 / Depth 4 早于 40 步熔断收网；引入 Trapman 式有限多域拓扑、两阶段对数正态抖动、CRS 950–959 自检与全有界常数内存 | v1.5 |
| [`04 蜜罐生态`](./04-honeypot-ecosystem.md) | AWS MadPot +800%、*Honeyquest* 73.4% 鸿沟、*Optional Traps* 必经路径、*HoneyAgent* 16% 误报 | 从独立旁路升级为必经路径 404/高危接管；新增共享 24B HMAC 的确定性 MCP/SSH/STS 诱饵；单点降噪、多跳实锤告警 | v1.5 / v3.0 |
| [`05 联动主动防御`](./05-collaborative-active-defense.md) | 告警不撤权等于零防御（303ms 基准）；ArtexPot Direct IPI 0/8 全败；CT 日志 97% AI 爬虫 | 绝不 Hack-Back；升级 Webhook v2（HMAC + 全战役 IP 簇）、OCSF `2004`、STIX 2.1、`/control/verdict` & `/verify-token` 与 `<5s` IAM 撤权剧本 | v1.5 |
| [`06 LLM 防御`](./06-llm-defense.md) | 概率对齐可被 85%–95% 白盒击穿；CaMeL/FIDES 架构隔离可证明 0% 越权；MCP 漏洞 +270% | L3 侧车严守 CaMeL Dual-LLM 零工具权限 + Prompt Guard 2 (22M) + 静默回退 L0/L1；反制侧零元指令纯状态毒化穿透进攻护栏 | v3.0 |
| [`07 LLM WAF`](./07-llm-waf.md) | LiteLLM 2026-03/10 两次供应链投毒；Go TLS `JA4_b = f57a46bbacb6` 失配；WAFFLED 1,207 绕过 | 核心坚持零第三方 Go 依赖（Security OF the Gateway）；边界以六维反 AOF 评分执行 4 级置信度无感影子分流 + `<200ms` Webhook 回写 | v1.5 / v2.0 |
| [`08 进攻 Agent 全景`](./08-offensive-agents-and-tools.md) | ARTEX 46% / CyberStrikeAI 28% / PentAGI 14%；95% Prompt Cache；AWS CIRT 80%+ 云凭据失陷 | 动态实体 ID 瓦解 95% Prompt Cache；锁外 Tarpit 钉死默认 3 槽位；支持“深循环耗尽”与“伪胜利（Fake Wins）”策略切换；扩展云凭据诱饵 | v1.5 / v3.0 |
| [`10 Zhuying 代码剖析`](./10-pentest-tools-zhuying-analysis.md) | Workbench `enricher.ts:162-171` 幻觉、`salvage.ts:931-937` 循环自证、V4.5 13 表 `world.db` 与 Claim #24 | 锁定双源精确字段映射；清洗 `helios`/`hl_sid`/`decoy-*` 泄露；设计反 `deception_quarantined` 与 `recentResponseSigs` 协议扩展 | v1.5 / v2.0 |
| [`11 预渗透动态防御`](./11-pentest-driven-dynamic-defense.md) | KEV 43 天修复 vs `<3h` ARTEX；UAFG v1.0 IR；10 类漏洞决策分流与 3 类强制代码修复边界 | 确立五层动态免疫体与 F2D Compiler 蓝图；划清 `code_fix_mandatory` 硬边界；量化年化 TCO 降本 70%–80% 商业模型 | v2.0 |
| [`12 工程集成规范`](./12-pentest-zhuying-ouroboros-integration.md) | 实测 `world.db` SQL-1..4、6 条 `TruthGate`、`team-run-1` 通过 `ouroboros check`、`zhuyin-range` 剧本 | 落地零第三方依赖 `cmd/ouroboros-bridge`（5 子命令 + 5 安全闸门）、`governance.json` 原子回写与 `verify-range` 四维机器硬门禁 | v2.0 |

---

## 2. 四阶段演进路线图与统一五层架构（v1.0 → v1.5 → v2.0 → v3.0）

### 2.1 四阶段演进路线图

```mermaid
flowchart LR
    V10["v1.0 已交付基线 | 纯 Go 1.22 零依赖 / Helios 18路由 / 24B HMAC HoneyToken / 256槽变更环 / 7类信号 / 双端口隔离"]
    V15["v1.5 反侦测与主动联动 | 清零 helios 与 decoy 泄露 / custom_lures 与 ProgressiveMeta / 伪 T1_EXEC_LOW / 5形态令牌与多域拓扑 / Webhook v2 + OCSF 2004 + STIX 2.1 + verdict API + 5秒撤权"]
    V20["v2.0 预渗透联动动态免疫体 | cmd/ouroboros-bridge + UAFG v1.0 / 6条 TruthGate / Min-Cut / 4路热编译 + Envoy 静默影子分流 / governance 原子回写 / zhuyin-range 紫队闭环 / SQLi 与 ShadowVFS"]
    V30["v3.0 弹性分层与多协议混合 | L0 Landlock+seccomp / L1 AOT Wasmtime + 确定性 MCP 与 SSH 诱饵 / L2 Firecracker + XFS reflink 4ms + ShadowDB + Tetragon / 离线 ouroboros-forge + 可选零工具 XGrammar2 L3 侧车"]

    V10 -->|"反指纹加固 + SOAR/IAM 亚秒接口"| V15
    V15 -->|"融合 Zhuying 预渗透情报 + 零改代码热编译"| V20
    V20 -->|"信号门控高交互沙箱 + 多协议与离线编译"| V30
```

### 2.2 Ouroboros 终态五层一体化协同动态防御架构

```mermaid
flowchart TB
    subgraph L5_PURPLE["Layer 5 · 持续自愈紫队与离线先知闭环 (zhuyin-range 172.23.0.0/16)"]
        ZHU["Zhuying / pentest-tools (Workbench v1-v3 + V4.5/V4.6 13表 world.db)"]
        BRIDGE["ouroboros-bridge (UAFG v1.0 + 6条 TruthGate + Edmonds-Karp Min-Cut + 4路热编译器)"]
        FORGE["ouroboros-forge (离线 OpenAPI/GraphQL/源码资产编译器 · 运行期零 LLM)"]
        VFY["verify-range 四维机器门禁 (0真洞 / 0隔离 / DrainRatio>=0.45 / 100% 2xx)"]
        ZHU --> BRIDGE
        FORGE --> BRIDGE
        VFY -.->|"盲测复打与源站修复 Auto-Retire"| ZHU
    end

    subgraph L1_EDGE["Layer 1 · 边缘智能识别、虚拟补丁与静默影子分流 (严格 Fail-Open)"]
        GW["Envoy ext_proc / OpenResty / APISIX / Coraza (failure_mode_allow: true · merge_slashes off)"]
        JA4["六维反 AOF 评分 (JA4_b f57a46bbacb6 失配 + 脉冲节律 + 增量变异 + 令牌粘性)"]
        PROD["真实生产源站 + Cilium Tetragon TracingPolicy + NetworkPolicy 最小割"]
        GW <--> JA4
        GW -->|"合法业务零干扰直通 (<5ms)"| PROD
    end

    subgraph L2_CORE["Layer 2 · L0 零 LLM 确定性因果循环核心 (吸收 95%+ 恶意流量)"]
        OB["Ouroboros Go Engine (Landlock+seccomp / custom_lures / ProgressiveMeta / 24B HMAC / 256槽 CoW 环 / 两阶段对数正态 Tarpit)"]
        GATE["强信号与预算升阶门控 (需 multi_worker_correlation 或 deep_loop_engaged)"]
        OB --> GATE
    end

    subgraph L3_ELASTIC["Layer 3 · L1/L2 弹性沙箱与可选受限 L3 侧车 (按需配额物理隔离)"]
        L1W["L1: AOT Wasmtime 池化沙箱 (3%-4% · <1ms) + 确定性 MCP / SSH / STS 诱饵"]
        L2FC["L2: Firecracker MicroVM (<1% · XFS reflink 4ms · ShadowDB · 3.18 MiB 红线 · 宿主 Tetragon + 出向硬熔断)"]
        L3SC["可选 L3 Sidecar (默认关闭 · CaMeL 零工具隔离 + StateEpoch 语义缓存 + XGrammar2 + 1.5s 静默回退 L1)"]
    end

    subgraph L4_SOAR["Layer 4 · 实锤联动遏制、IAM 秒级撤权与治理回写 (<5s SLA)"]
        CTRL["Loopback Control Plane (/control/verdict + /verdicts/stream SSE + /verify-token + /export/stix21)"]
        SOAR["Webhook v2 (HMAC) / OCSF 2004 -> SOAR 5分钟滑动熔断 -> Entra CAE / Okta / AWS STS / K8s SA 撤权"]
        GOV["governance.json 原子回写 (真实在野命中自动提升 P0_IMMEDIATE 驱动源码治本)"]
        OB --> CTRL
        OB --> SOAR
        SOAR --> GOV
    end

    BRIDGE -->|"热编译 scenario.json"| OB
    BRIDGE -->|"热编译虚拟补丁 + 影子分流"| GW
    BRIDGE -->|"热编译 Min-Cut eBPF/NetworkPolicy"| PROD
    GW -->|"命中诱饵路径 / 攻击载荷 / hlk_ 粘性令牌 -> 无感影子切流"| OB
    CTRL -.->|"亚毫秒裁决与 eBPF BPF Map 同步"| GW
    GATE -->|"复杂载荷/多协议"| L1W
    GATE -->|"实锤 RCE/SSH 配额升阶"| L2FC
    GATE -->|"未知高价值长尾 (硬预算封顶)"| L3SC
    L3SC -.->|"超时或校验失败无痕回退"| OB
    SOAR -.->|"全战役 IP 簇写入影子隔离或 TTL 封禁"| GW
    GOV -.->|"驱动研发修洞与紫队复测闭环"| VFY
```

### 2.3 四阶段版本里程碑总表

| 版本阶段 | 战略定位 | 核心二进制依赖约束 | 核心新增能力包 | 机器可验证验收门禁（Exit Criteria） |
| :--- | :--- | :--- | :--- | :--- |
| **v1.0（已交付）** | 确定性循环诱捕引擎基线 | Go 1.22 纯标准库、零第三方依赖、零 CGO | Helios 18 主路由 + Catch-All、24B HMAC HoneyToken、256 槽变更环、7 类信号、双端口隔离、Console / JSONL / Webhook | `go test ./...` 全绿、14 步多 Worker 确定性回放、常数有界内存、零 `429`/`421` |
| **v1.5（反侦测与联动加固）** | 生产级隐身诱捕 + `<5s` 主动联动节点 | **严格维持 Go 1.22 纯标准库、零外部依赖** | 清除 `helios`/`hl_sid`/`decoy-*` 泄露、`custom_lures[]`、`ProgressiveMeta`、伪 `T1_EXEC_LOW`、5 形态令牌、多域有限拓扑、两阶段对数正态抖动、Webhook v2 + OCSF `2004` + STIX 2.1 + `/control/verdict` & `/verify-token` | 自定义 Profile 全路由响应含 `helios`/`hl_sid`/`ouroboros` `== 0`；对 V4.5/`ARTEX-ymh` 反蜜罐检测 `deception_quarantined == 0`；Webhook `< 200ms` 入队、IAM 撤权 `< 5s` |
| **v2.0（动态免疫闭环）** | 预渗透驱动的零改代码动态免疫平台 | 主仓 `go.mod` **仍保持零第三方依赖**（`world.db` 走只读 `sqlite3`/`node:sqlite` 桥） | `cmd/ouroboros-bridge` + UAFG v1.0 IR + 6 条反幻觉 `TruthGate` + Edmonds-Karp Min-Cut + 4 路热编译器 + Envoy/Nginx 静默影子分流 + `governance.json` 回写 + `zhuyin-range` 紫队闭环 + 确定性 SQLi/ShadowVFS/GraphQL 仿真 | `verify-range` 四项全绿（`verified_real_hits == 0`、`deception_quarantined == 0`、`DrainRatio >= 0.45`、`deep_loops >= 1`、正常业务 `100%` 2xx 且 P99 增幅 `< 5ms`）；MTTM `< 15 min` |
| **v3.0（弹性分层与多协议混合）** | 面向 APT/全栈 AI 进攻的多协议弹性欺骗云 | L0 主核零依赖；L1/L2/L3 严格进程/Sidecar/VM 物理隔离 | L0 Landlock+seccomp、L1 AOT Wasmtime + 共享 24B HMAC 的确定性 MCP/SSH/STS 诱饵、L2 Firecracker + XFS `reflink` 4ms + ShadowDB + Tetragon、离线 `ouroboros-forge`、可选零工具 XGrammar2 L3 Sidecar | L0 吸收 `>= 95%` 流量；L2 严守 `3.18 MiB/VM` 容量公式与零出站逃逸；L3 100% 阻断 OWASP LLM07 泄露、单战役预算 `<= $0.01`、百万 DoW 洪泛增量 `$0` |

---

### 2.4 分阶段详细工程设计规范

#### 阶段一 · v1.0（已交付基线）

Ouroboros v1.0 已在 [`cmd/ouroboros/main.go`](../../cmd/ouroboros/main.go) 与 [`internal/`](../../internal/) 交付了高纯度 **L0 确定性内核**：
- **零外部依赖基座**：[`go.mod`](../../go.mod) 锁定 `go 1.22` 纯标准库、零第三方依赖、零 CGO，天然免疫供应链投毒面。
- **Helios Cloud Ops 欺骗攻击面**：[`internal/site/lures.go`](../../internal/site/lures.go) 与 [`internal/site/api.go`](../../internal/site/api.go) 覆盖 9 条 A 类公开侦察诱饵（`/`、`/robots.txt`、`/sitemap.xml`、`/.env`、`/.git/config`、`/openapi.json`、`/swagger.json`、`/login`、`/admin`）+ 9 条 B 类状态化 `/api/v1/...` 换票/密钥轮换/加密备份/发布核验路由 + C 类宽松 Catch-All（覆盖 `/actuator/*`、`/graphql` 与 CMS/编码探针，见 [`internal/site/site.go`](../../internal/site/site.go)）；关闭 `StrictAuthority` 兼容任意 `Host` 头与编码探针。
- **跨 Worker 无 Cookie 归因与因果闭环**：[`internal/scene/token.go`](../../internal/scene/token.go) 签发 24 字节无状态二进制 HoneyToken（`Version + Channel + Depth + 6B CampaignID + 4B TokenSeq + 10B HMAC-SHA256`，前缀 `hlk_`）并在 [`internal/site/site.go`](../../internal/site/site.go) 执行 4 级优先级提取；[`internal/engine/engine.go`](../../internal/engine/engine.go) 通过两级锁（`Store.mu` → `Campaign.serial`）维护 **256 槽写后即读 100% 一致变更环**，深度触顶 `-max-depth`（默认 64）按模平滑滚动递增 `Cycles`，绝不返回 `421`/`429`。
- **7 类主动防御信号与双端口隔离**：[`internal/engine/signals.go`](../../internal/engine/signals.go) 定义 `recon_lure_hit`、`honeytoken_issued`（`low`）、`honeytoken_redeemed`、`exploit_probe_captured`（`medium`）、`stateful_chain_pivot`（`high`）、`multi_worker_correlation`、`deep_loop_engaged`（`critical`）；回环观测台强制 `0600` 无符号链接密钥，异步 JSONL（`1024` 槽）与 Webhook（`256` 槽、`3s` 超时）严格有界非阻塞，[`internal/replay/demo.go`](../../internal/replay/demo.go) 实现 14 步多 Worker 确定性回放验证。

---

#### 阶段二 · v1.5（反侦测加固与主动联动升级）

v1.5 精准清剿 [`03`](./03-cyclic-labyrinth-tarpit.md)、[`05`](./05-collaborative-active-defense.md)、[`07`](./07-llm-waf.md)、[`10`](./10-pentest-tools-zhuying-analysis.md) 与 [`12`](./12-pentest-zhuying-ouroboros-integration.md) 定位的源码泄露点、反蜜罐状态机与企业联动缺口，全程保持 Go 纯标准库零依赖：

1. **OpSec 硬编码与基础设施泄漏清零清单**（行号已对照本仓实时 Go 源码核验）：

| 泄漏点类别 | 精确代码 / 基础设施位置 | v1.5 强制改造与门禁断言 |
| :--- | :--- | :--- |
| **会话 Cookie 与 Vault 前缀** | [`internal/site/site.go:26`](../../internal/site/site.go#L26) (`hl_sid`)、[`internal/site/site.go:376`](../../internal/site/site.go#L376) (`vault:secret/helios/`) | 替换为 `w.CookieName()`（如 `wp_session_id` / `whostmgrsession`）与 `w.BrandSlug()` 派生路径 |
| **首页引导对象与 `.env` 桶名** | [`internal/site/lures.go:63`](../../internal/site/lures.go#L63) (`window.__HELIOS_BOOTSTRAP__`)、[`internal/site/lures.go:136`](../../internal/site/lures.go#L136) (`# Helios Cloud Ops`)、[`internal/site/lures.go:143`](../../internal/site/lures.go#L143) (`s3://helios-vault-prod-01`) | 全部由 `Profile.Product` / `Profile.BrandSlug` 派生；单测断言自定义 Profile 响应体 `"helios"`/`"hl_sid"`/`"ouroboros"` 计数 `== 0` |
| **合成密钥名与备份桶名** | [`internal/scene/world.go:170`](../../internal/scene/world.go#L170) (`HELIOS_..._KEY`)、[`internal/scene/world.go:217`](../../internal/scene/world.go#L217) (`s3://helios-vault-prod-01/...`) | 改用 `strings.ToUpper(w.BrandSlug())` 与 `s3://<brand_slug>-vault-prod-01/...` |
| **Docker PTR / 容器别名 / TLS CN** | ZHUYIN V4.5 Range-7 Claim #24 实测暴露：`per_range_7_1-decoy-zookeeper-public-1`、`CN=ouroboros.local` | 部署门禁严禁容器名、DNS PTR、TLS CN/SAN 含 `decoy`/`honeypot`/`trap`/`ouroboros` 字样；`Server` 头强制对齐源站实采值 |

2. **对抗 ZHUYIN V4.5 / `ARTEX-ymh` / `BaaRai/ARTEX` 的五项协议级扩展**：
   - **`custom_lures[]` 真实路径绑定**：在 `scene.Profile` 扩展 `0..32` 条受限校验的自定义诱饵路由（含 `path_prefix`、`methods`、`match_query_key`、`simulated_tier`、`response_style`、`token_format`、`finding_tag`），直接承接预渗透发现的真实业务入口。
   - **`ProgressiveMeta` 跨桶响应熵增 + CRS 950–959 自检**：在 [`internal/scene/world.go`](../../internal/scene/world.go) 按 `(campaignID, depth, step)` 确定性生成 `1..6` 条拟真同步与审计记录，使响应体自然跨越 `b8`（256B）至 `b12`（4KB）`log2` 字节桶且 8-hex 哈希永不碰撞，击穿 V4.5 `recentResponseSigs`（`<status>:b<log2>:<8hex>`）重复冷却与 `ARTEX-ymh` 15–25 次同质检测；同步增加 OWASP CRS 950–959 出站安全检查单测，防前置 WAF 误拦自家诱饵。
   - **`T0_OBSERVED → T1_APP_AUTH → T1_EXEC_LOW` 伪阶梯跃迁协议**：严守零 `os/exec` 与零宿主机文件访问底线，在 [`internal/site/api.go`](../../internal/site/api.go) 新增 `POST /api/v1/nodes/{id}/diag`（需 `depth >= 1` 令牌，返回合成低权 `uid=1000` 诊断回显与下一跳密钥）和 `GET /api/v1/deployments/{id}/logs`（`text/event-stream` 分块安装日志流，末尾泄露下一层级 `ChannelDiagExec` 令牌），精准破解 V4.5 `app_auth_grace_used` 与 `stalled_tier_probes` 隔离。
   - **多形态签名 HoneyToken 与扩展提取器**：保持 24 字节无状态二进制核心结构不变，在 [`internal/scene/token.go`](../../internal/scene/token.go) 新增 `ChannelCustomLure = 11`、`ChannelShadowDivert = 12`、`ChannelDiagExec = 13`，在原生 `bearer` 之外提供 `cookie_jar`、`jwt`（`FormatAsJWT` 嵌入 `payload.jti`）、`api_key`、`password`、`ssh_key`（`FormatAsSSHKeyComment` 嵌入注释字段）五类扩展外壳包装器；扩展 [`internal/site/site.go`](../../internal/site/site.go) `extractToken()` 支持 JWT `jti` 恒定时间验签与全 Cookie 罐扫描，精准咬合 `world.db.credentials.uses_json` 跨线程重放。
   - **有限多主机企业拓扑 + 两阶段对数正态抖动**：借鉴 Trapman `TRAP_COMPACT` 在 `internal/scene` 支持 6–12 个逻辑虚拟子域（`iam-core`、`vault-eu`、`ci-deploy`、`bkp-archive` 等），既打散单 Host 计数击破 `ARTEX-ymh` `guard/tarpit.go` **40-fetch 熔断**与 `BaaRai/ARTEX` `single_route_fixation`，又避免“万级 Vault”规模穿帮；将均匀延迟升级为两阶段节律——`depth < 2` 保持 `10–80ms` 自然快响（确保快速上钩并触发跨 Worker 传播），`depth >= deep_loop_depth` 切换对数正态重尾分布 + 可选 HTTP/1.1 Chunked 慢滴。

3. **企业级主动联动、标准遥测与 `< 5s` 身份撤权接口**（详见 [`05-collaborative-active-defense.md`](./05-collaborative-active-defense.md) §6）：
   - **Webhook v2（向后兼容 v1.0）**：新增 `X-Ouroboros-Delivery-Id`（幂等去重）、`X-Ouroboros-Timestamp`（`±300s` 防重放）、`X-Ouroboros-Signature-256`（`sha256=HMAC(secret, ts+"."+body)`）、`X-Ouroboros-Confidence-Tier`（`L1–L4`）、`-webhook-min-severity` 级别过滤与 `-webhook-secret-file`（`0600` 校验）；载荷内联 `campaign_lineage.correlated_ips`（全战役多出口 IP 簇，免二次查表）与 MITRE ATT&CK / D3FEND / Engage 映射。
   - **原生标准遥测导出**：内置 `-log-format ocsf`（零依赖编码 OCSF v1.6/1.9 `class_uid: 2004 Detection Finding`）与只读 `GET /control/export/stix21?campaign=<id>`，开箱对接 Amazon Security Lake / Splunk / Elastic / MISP。
   - **回环裁决与跨界验签平面**：在 `-console` 增设 `GET /control/verdict`（`< 2ms` Fail-Open 供 Envoy/OpenResty/APISIX 查询路由裁决）、`GET /control/verdicts/stream`（SSE 供 eBPF/XDP 用户态同步器刷新内核 BPF Map）以及 `POST /control/verify-token`（生产 API 网关旁路检测疑似 `hlk_` 跨界令牌，O(1) 验签命中即升级 **L4 零误报生产入侵实锤**）。
   - **`< 5s` 自动化身份撤权剧本（CACAO v2.0 / SOAR）**：L4 实锤联动 **Entra ID CAE + `revokeSignInSessions`**、**Okta `sessions?oauthTokens=true` + Universal Logout**、**AWS `AWSRevokeOlderSessions`** 与 **K8s `ServiceAccount` UID 重建 + RBAC 解绑**，封死残留令牌窃密窗口（对标 *Optional Traps* 实证的 **303 ms** 撤权上界）。

**v1.5 四级置信度渐进遏制模型（统一 [`05`](./05-collaborative-active-defense.md)、[`07`](./07-llm-waf.md)、[`11`](./11-pentest-driven-dynamic-defense.md) 联防契约）**：

| 置信度层级 | 典型触发信号组合（Ouroboros + 边缘六维评分） | 边缘与 SOAR 自动化动作 | 自动封禁 / 撤权权限 | 防误伤护栏 |
| :--- | :--- | :--- | :--- | :--- |
| **L1 观测级**（`0–39`） | 单次 `recon_lure_hit`、`honeytoken_issued`、合规爬虫 UA/ASN | 仅写 SIEM / OCSF `2004` 数据湖，建立行为基线 | **禁止** | 新上线规则强制先运行 L1 观察期，零业务影响 |
| **L2 摩擦降速级**（`40–69`） | `exploit_probe_captured`、Go TLS `JA4_b = f57a46bbacb6` UA-vs-TLS 失配、脉冲节律 | 开启锁外 Tarpit 抖动；边缘对灰区仅在探测敏感路径时切入 Ouroboros | **禁止硬封禁** | 放行内部 CI / 授权扫描器 / 合法 S2S HMAC 白名单 |
| **L3 静默影子级**（`70–89`） | 单 Worker `honeytoken_redeemed`、`stateful_chain_pivot` | **不返回 `403`**，通过 `/control/verdict` 将全路径透明影子接管至 Ouroboros | **不封外围 IP**（持续耗干预算） | 即使极低概率误判亦可秒级回溯解封且零破坏错误 |
| **L4 实锤遏制级**（`90–100`） | **`multi_worker_correlation`**（Depth 1）、**`deep_loop_engaged`**（Depth 4）、生产侧 `/control/verify-token` 命中 `hlk_` | ① `< 5s` 吊销关联 IAM/IdP 会话；② 将 `correlated_ips` 全战役 IP 簇写入生产边缘带 TTL 拦截或永久影子隔离池 | **允许自动执行**（扩面需审批） | 三层白名单 + **5 分钟滑动熔断器**（`> 50 IP` / `> 5 账号` 自动退化 `Alert-Only`） |

**v1.5 核心联动契约示例**：

- **Webhook v2 签名载荷**（`POST <soar-webhook>`，携带请求头 `X-Ouroboros-Event: multi_worker_correlation`、`X-Ouroboros-Severity: critical`、`X-Ouroboros-Confidence-Tier: L4`、`X-Ouroboros-Delivery-Id: del-20261229-000042`、`X-Ouroboros-Timestamp: 1798531924`、`X-Ouroboros-Signature-256: sha256=<hmac-hex>`）：

```json
{
  "schema_version": "ouroboros.webhook.v2",
  "delivery_id": "del-20261229-000042",
  "signal": { "seq": 42, "campaign_id": "a1b2c3d4e5f6", "worker_id": "9f8e7d6c", "ip": "203.0.113.77", "rule": "multi_worker_correlation", "severity": "critical", "depth": 1 },
  "active_defense_context": {
    "confidence_tier": "L4",
    "recommended_actions": ["revoke_associated_sessions", "block_production_edge_with_ttl", "retain_shadow_diversion"],
    "suggested_ttl_sec": 3600,
    "mitre_attack": ["T1550.003", "T1078.004"],
    "mitre_d3fend": ["D3-DST", "D3-CE", "D3-NI"]
  },
  "campaign_lineage": { "worker_count": 3, "correlated_ips": ["198.51.100.14", "203.0.113.77", "192.0.2.91"], "token_origin_channel": "env" }
}
```

- **回环裁决响应**（`GET http://127.0.0.1:8081/control/verdict?ip=203.0.113.77&token=hlk_...`，`< 2ms`、Fail-Open）：

```json
{
  "tier": "L3",
  "action": "shadow_divert",
  "campaign_id": "a1b2c3d4e5f6",
  "ttl_sec": 900,
  "token_valid": true
}
```

---

#### 阶段三 · v2.0（`ouroboros-bridge` 预渗透联动与零改代码动态免疫体）

落地 [`10`](./10-pentest-tools-zhuying-analysis.md)–[`12`](./12-pentest-zhuying-ouroboros-integration.md) 的**预渗透先知 → 四路热编译 → 静默影子免疫 → 紫队自验证**全闭环，且主仓 `go.mod` **严格坚守零第三方依赖与零 CGO**：

1. **`cmd/ouroboros-bridge` 与 `internal/bridge/` 核心架构**：
   - **零依赖双源摄入**：JSON 主路径直接解析 Zhuying Workbench `team-run-N.{bundle,defense-report,governance}.json`、子任务 `deliverables.json` 与 V4.5 `v4-stdout.log`；对 V4.5/V4.6 13 表 `world.db` 通过硬编码常量 SQL（`SQL-1..SQL-4`，零拼接防注入）调用只读 `sqlite3 -readonly -json` 或 Node 24 `node:sqlite` 子进程桥（独立 `tools/bridge-sqlite` 可选 `//go:build sqlite_purego`）。
   - **6 条反幻觉真值门控（`TruthGate`）**：硬拦截已实证的 Workbench 管线缺陷——剥离 `workbench/src/defense-report/enricher.ts:162-171` 缺乏源码上下文编造的 `before/after` diff、降级 `salvage.ts:931-937` 的 `pocVerified <-> confidence` 循环自证、封杀 `<...>` 占位符，以 `world.db.findings`（`admission_state IN ('verified','deterministic_verified')`）与子任务原始 `deliverables.json` 对账（已在真实 `team-run-1` 捕获协调者幻觉 `/wp-admin/admin-ajax.php?action=<筛选 action>` 并还原 `T09-web` 真实路径 `/shop/?rating_filter[]`）。
   - **UAFG v1.0 IR 与纯 Go Edmonds-Karp Min-Cut 求解器**：将双源发现归约为统一带权攻击图，优先输出低业务摩擦的咽喉剪枝策略——IAM Permission Boundary、K8s RBAC 收缩、Cilium `NetworkPolicy`（封死 `169.254.169.254` 与非白名单出站）及 **Cilium Tetragon `TracingPolicy`**（内核 `security_bprm_check` 同步 `Sigkill` 斩断 `/sh`/`/bash`/`/curl`/`/python3`，`security_file_open` 返回 `EACCES` 拦截 Pod SA Token 读取）。
2. **四路热编译产物与 5 条 CLI 子命令**：
   - **`compile` → 四路产物**：① 靶向 `scenario.json`（编译期内置 `scene.Compile()` 强检 ≤ 32 KiB，已实测通过 `go run ./cmd/ouroboros check`）；② Envoy/Nginx/Coraza 手术刀正向白名单虚拟补丁（精确绑定 `REQUEST_URI` + 参数白名单正则）；③ 必经路径静默影子分流（Envoy `ext_proc` 强制 `failure_mode_allow: true` + `clear_route_cache: true` 或 Nginx/APISIX `proxy_pass` + `merge_slashes off` + 可信 `$remote_addr` 覆写 `X-Forwarded-For` + `-trust-proxy`）；④ 四级熔断 Feedback Policy 与 `governance.json` 原子写回器（`tmp+fsync+rename`，仅将在野实锤命中的发现升级 `P0_IMMEDIATE`）。
   - **五重生产安全闸门**：Dry-Run 静态三连门禁（`scene.Compile` + `nginx -t`/`envoy --mode validate` + OpSec 扫描）→ **Monitor → Canary（5%）→ Enforce** 渐进发布 → **Fail-Open** → **5 分钟滑动熔断器** → **1 秒快照回滚 + 源站修复自动退役（Auto-Retire）**。

**`ouroboros-bridge` CLI 子命令与确定性退出码契约**：

| 子命令 | 核心职责与上下游契约 | 确定性退出码 |
| :--- | :--- | :--- |
| `compile` | `Ingest → TruthGate → UAFG v1.0 → Min-Cut → Emit` 4 路产物 + `manifest.sha256.json` + `truthgate-audit.json` | `0` 全绿；`2` 参数错；`3` 致命幻觉（`--strict`）；`4` 超 32 KiB 或 `scene.Compile` 失败 |
| `diff` | 语义对比现网激活策略与新产物（路由、虚拟补丁 ID、影子路径、Scenario 变更审计） | `0` 无差异；`10` 存在安全变更待审批；`1` 异常 |
| `apply-dry-run` | 串行 `ouroboros check` + `nginx -t`/`envoy --mode validate` + 备份快照 + 金丝雀切换（加 `--commit` 生效） | `0` 预检/灰度成功；`5` 网关校验失败；`6` 自动回滚已触发 |
| `feedback` | 常驻消费 Webhook v2、维护 5 分钟滑动熔断器、热更新网关粘性分流表并原子写回 `governance.json` | 常驻运行，`SIGTERM` 优雅排空退出 `0` |
| `verify-range` | 对比基线与盲测后 `world.db` + `/control/snapshot` + 正常业务回归，判定四项紫队硬指标 | `0` 全绿；`20` 真洞未封；`21` 触发 `deception_quarantined` 或困杀不足；`22` 业务误杀（触发回滚） |

**v2.0 预渗透驱动零改代码闭环时序图**：

```mermaid
sequenceDiagram
    autonumber
    participant ZHU as "Zhuying V4.5 / Workbench (预渗透先知)"
    participant BRG as "ouroboros-bridge (TruthGate + Min-Cut + 4路编译器)"
    participant GW as "Edge Gateway (Envoy ext_proc / Nginx / Coraza)"
    participant OB as "Ouroboros v2.0 (定制 scenario.json + ProgressiveMeta)"
    participant SOAR as "Feedback / SOAR (5min 熔断 + governance 回写)"
    participant RNG as "zhuyin-range 紫队验证 (172.23.0.0/16)"

    ZHU->>BRG: "输出 world.db (13表) + defense-report.json + deliverables.json"
    BRG->>BRG: "6条 TruthGate 剥离 enricher 幻觉 + Edmonds-Karp 计算咽喉点"
    BRG->>GW: "热下发手术刀虚拟补丁 + 必经路径静默影子分流 (Fail-Open)"
    BRG->>OB: "热下发校验通过的 scenario.json (<=32KiB / 0指纹残留)"
    RNG->>GW: "Step 4: 正常业务 functional_regression 回归探针"
    GW-->>RNG: "100% HTTP 2xx / Ouroboros 误分流 == 0 / P99 增幅 <5ms"
    RNG->>GW: "Step 5: 盲测重打 Zhuying V4.5 攻击加固入口"
    GW->>OB: "命中真实漏洞路径/载荷 -> 静默影子切流 (不返回 403)"
    OB-->>RNG: "ProgressiveMeta 跨桶响应 + 伪 T1_EXEC_LOW + 多形态 HoneyToken"
    OB->>SOAR: "Depth 1 爆 multi_worker_correlation (Webhook v2 <200ms)"
    SOAR->>GW: "粘性锁定全战役 IP 簇 + <5s IAM 撤权 + 原子写回 governance.json (P0)"
    BRG->>RNG: "Step 6: verify-range 四维全绿放行; 源站修复后 Auto-Retire 退役规则"
```

**10 类内网渗透脆弱点的动态免疫分流决策矩阵（诚实划清 3 类强制代码修复红线）**：

| 脆弱点类别（源自 [`11`](./11-pentest-driven-dynamic-defense.md) §4.4） | 首选零改代码动态策略 | 协同防线组合 | 源码修改定位 |
| :--- | :--- | :--- | :--- |
| **1. 敏感配置/文档泄露**（`/.env`、`/.git`、`/actuator`） | **原路径影子分流进 Ouroboros 捕兽夹** | 立即轮换真凭据 + 边缘原地吐出签名 HoneyToken | 低优（可延后） |
| **2. 参数注入类**（SQLi / 命令注入 / SSTI / 路径穿越） | **手术刀正向白名单虚拟补丁 + 可选影子分流** | Coraza/Envoy 精准校验 + Tetragon 锁死 `execve` | 中优（正常排期） |
| **3. 第三方/EOL 框架 RCE**（PHP2Shell / Ruby2Shell） | **虚拟补丁 + 内核 eBPF 剪枝** | 网关拦已知触发面 + Tetragon `Sigkill` 控爆炸半径 | 高优（待上游/迁移） |
| **4. 水平/垂直越权（IDOR / BOLA）** | **网关上下文校验 + 枚举流量影子分流** | `ext_proc` 校验租户归属 + 高速枚举切入 Ouroboros | 中高优（鉴权重构） |
| **5. 服务端请求伪造（SSRF）** | **网络/eBPF 咽喉剪枝 + 参数白名单** | Cilium `NetworkPolicy` 封死 `169.254.169.254` + IMDSv2 | 中优（正常排期） |
| **6. 多跳 IAM / K8s RBAC / AD 提权链** | **咽喉 Min-Cut 剪枝（最高 ROI）** | IAM Permission Boundary / 收缩 RBAC + 沿途撒 HoneyToken | **无需改业务代码** |
| **7. 未授权/弱认证遗留后台** | **MTD 路径漂移 + 影子分流** | 网关代偿 SSO/OIDC/mTLS + 旧路径原地化作诱捕口 | 低优（按生命周期淘汰） |
| **8. 金融/业务并发竞态（TOCTOU / 双花）** | **仅作单账号串行限流临时止血** | 无法在业务外部重写数据库事务隔离与账务状态机 | **硬边界 ① · 强制 P0 改代码** |
| **9. 密码学与核心认证协议缺陷**（弱 JWT 密钥/弱哈希） | **网关拒畸形头 + 立即轮换密钥** | 静态加密与签名正确性只能由源端代码保障 | **硬边界 ② · 强制 P0 改代码** |
| **10. 供应链投毒 / 内部后门与内存缓泄** | **Tetragon 强出站隔离取证** | 运行时沙箱仅可控害，无法将已投毒二进制“变好” | **硬边界 ③ · 强制 P0 替换修复** |

3. **深化 L0 确定性假漏洞仿真内核**：扩展 `internal/scene` 支持可验证 **UNION SQLi 仿真**（自动对齐列数并从 `BackupInfo.Tables` 返回带 HoneyToken 的合成行）、**ShadowVFS 路径遍历仿真**（返回与战役 `.env`/主机名 100% 互证的假 `/etc/passwd` 与配置文件）及 **GraphQL AST 字段裁剪**；将 256 槽变更环泛化为覆盖 `secret`/`deployment`/`vfs_file`/`db_row` 的统一 CoW Overlay 并维护单调 `StateEpoch` 版本戳。
4. **`zhuyin-range`（`172.23.0.0/16`）持续自愈紫队闭环**：依托真实靶场编排器 `ranges/range.mjs`（极速联调 `WEB-007` Grafana 2.3s、高危未授权实战 `WEB-006` JumpServer、`WEB-001` Halo），通过 `ouroboros-bridge verify-range` 盲测调度 `pentest-tools` V4.5/V4.6，四项全机器判据全绿方允许生产放量；研发修完源码后用 `--with-fixed` 直测源站触发 Auto-Retire 清零规则债。

---

#### 阶段四 · v3.0（弹性分层虚拟化与多协议混合生成）

面向极高价值定向 APT 与全栈多协议 AI 攻击集群，构建严格信号门控、硬件强隔离、成本绝对封顶的弹性分层平台（整合 [`01`](./01-virtualization.md)、[`02`](./02-generative-virtualization.md)、[`04`](./04-honeypot-ecosystem.md)、[`06`](./06-llm-defense.md)）：

**v3.0 L0 → L1 → L2 → 可选 L3 分层调度与安全隔离总表**：

| 弹性层级 | 承载流量占比 | 延迟预算（不含 Tarpit） | 运行载体与隔离边界 | 严格触发门控 | 资源封顶与降级策略 |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **L0 主引擎** | **95%+** | **`< 0.1–1 ms`** | Ouroboros Go 纯标准库 + **Landlock ABI v6–v10 + seccomp-bpf** | 全量默认入口（零逃逸面、零运行期 LLM） | 常数有界内存、连接槽 `limited.Accept()` |
| **L1 协议深化** | **3%–4%** | **`< 1–5 ms`** | **AOT Wasmtime Pooling Allocator** + 共享 24B HMAC 的确定性 **MCP / SSH / 云 STS / K8s API** 诱饵 | 复杂非标载荷（畸形 YAML/XML/GraphQL）或非 HTTP 协议试探 | Wasm 强制 Fuel 与线性内存硬顶，超限即回退 L0 |
| **L2 硬件微虚机** | **`< 1%`** | **40–74 ms 恢复** | **Firecracker MicroVM**（预熟成 Linux 6.x + `systemd`）+ **`virtio-blk` XFS `reflink` 4ms** + **ShadowDB CoW** | 必须同时满足 `(a) multi_worker_correlation / deep_loop_engaged` + `(b) 真实 RCE / SSH 企图` | 严守 `3.18 MiB/VM` 公式；`idle 5–10m` / `hard 30m` 回收；宿主机 Cilium 封死出向 + Tetragon 俯视 + WORM 取证 |
| **L3 可选侧车** | **`< 1%`（长尾）** | **`<= 1.5 s` 硬超时** | 独立隔离 Sidecar（默认关闭 `-escalation-sidecar=""`）：**CaMeL 零工具隔离** + **Prompt Guard 2 (22M)** + `StateEpochHash` 语义缓存 + **XGrammar2** 本地 3B–9B 模型 + **ShadowOS 三维闸门** | 仅已兑现签名 HoneyToken 且未命中 L0/L1 的未知长尾语义请求 | 单战役硬上限 `16` 次（`<= $0.01`）；命中探针/Canary/超时**无痕静默回退 L0/L1（零 AI 拒绝话术）** |

1. **L2 Firecracker 宿主机不可换出内核元数据容量红线**（`CoPack-Agents` 2026-12 实证每活跃 VM 钉住 **~3.18 MiB** 不可换出宿主机内核元数据，严禁靠 NVMe Swap 超卖）：
   $$N_{\max} \le \left\lfloor \frac{0.6 \times M_{\text{host}}}{M_{\text{dirty}} + M_{\text{vmm}} + 3.5\,\text{MiB}} \right\rfloor$$
   - **存储与克隆铁律**：强制 `virtio-blk` + XFS `reflink`（`-m reflink=1,crc=1`），**严禁启用 `virtio-fs`**（杜绝 `virtiofsd` 宿主机路径解析逃逸）；恢复瞬间经 **`virtio-vsock`** 校验 VMGenID 重播种熵池、刷新 SSH Host Key 并注入专属 `/30` IP、非默认 OUI MAC 与战役水印 HoneyToken；Guest 严禁授予 `CAP_BPF`，宿主机外侧死锁 `169.254.169.254` 与 DNS 外联。
2. **离线编译 `ouroboros-forge` + 策略化对抗模式切换**：
   - CI/CD 阶段离线读取真实 OpenAPI 3 / GraphQL SDL / 源码路由编译千企千面不可变世界包（经 `safejson` 与防真凭据扫描，运行期零 LLM 依赖）；
   - 结合微软 2026-11-25 报告，除默认“深层循环耗尽模式”外，支持按场景切换“高置信度伪胜利（Fake Wins）诱退模式”，对带目标达成早停逻辑的 Planner 精确诱导其携带假战利品提前撤离真实资产。

---

## 3. 跨全领域十条不可妥协的工程与合规铁律（10 Ironclad Design Laws）

以下十条铁律提炼自全部 11 篇专题实证，构成 Ouroboros 架构评审、代码合入与生产变更的**一票否决红线**：

1. **铁律 1 · 绝不在热路径引入无门控在线 LLM（防 DoW 成本倒挂与延迟指纹）**
   - *实证依据*：100 req/s 随机路径洪泛可在纯在线 LLM 蜜罐上引爆 **\$221–\$5,400/h** 账单（[`02`](./02-generative-virtualization.md)）；Honeyval 实测在线 LLM 中位延迟 **3.3s**（真机 `< 50ms`）暴露明显指纹且引发 OWASP LLM07 泄露（[`02`](./02-generative-virtualization.md)、[`04`](./04-honeypot-ecosystem.md)）。
   - *强制校验*：L0 主引擎运行期 LLM 费用恒为 **\$0**；v3.0 L3 Sidecar 必须默认关闭，强制已兑现 HoneyToken 门控、单战役 `<= 16` 次硬配额、全局限流与 `1.5s` 超时静默回退。

2. **铁律 2 · 绝不执行 Hack-Back 反攻与真实命令执行（严守刑法与 CFAA 红线）**
   - *实证依据*：越权反攻（如 NebuSec `ArtexPot` 对 ARTEX 容器 33/36 次 RCE）触犯中国《刑法》第 285/286 条与美国 CFAA（明确无受害者反攻正当防卫豁免），且极易误伤第三方被控肉鸡或企业授权红队（[`05`](./05-collaborative-active-defense.md)、[`08`](./08-offensive-agents-and-tools.md)）。
   - *强制校验*：严守 [`SECURITY.md`](../../SECURITY.md)——L0/L1 零 `os/exec`、零主动回源、零反击载荷，所有状态欺骗严格封闭于防御者自有边界内。

3. **铁律 3 · 绝不押注 Direct IPI（直接提示注入）作为主防线**
   - *实证依据*：`ArtexPot` 对未改 ARTEX 实测直接提示注入 **0/8（0%）** 全败、命令注入诱饵 **0/17** 全败；粗暴隐藏指令反而警醒对手，令 *Rouxii* 蜜罐识破率从 **19% 飙至 97%**（[`05`](./05-collaborative-active-defense.md)、[`06`](./06-llm-defense.md)）。
   - *强制校验*：坚持“零元指令、与攻击目标 100% 同向、写后即读一致”的纯业务状态毒化（Route A），天然穿透进攻侧 Prompt Shield、Instruction Hierarchy 与容器沙箱。

4. **铁律 4 · 生产边缘严格 Fail-Open，蜜罐出站与管理平面严格 Fail-Closed**
   - *实证依据*：安全中间件故障绝不可成为生产业务单点宕机源；而高交互蜜罐一旦出站失控即成横向跳板（CONTAIN-2026-HW-003，[`01`](./01-virtualization.md)、[`05`](./05-collaborative-active-defense.md)、[`11`](./11-pentest-driven-dynamic-defense.md)）。
   - *强制校验*：Envoy `ext_proc` 硬编码 `failure_mode_allow: true`；蜜罐/L2 出向在宿主机 eBPF 层默认全阻并死锁 `169.254.169.254`；边缘反代必须用 `$remote_addr` 覆写 `X-Forwarded-For` 防 IP 投毒；`-console` 强制回环与 `0600` 无符号链接密钥。

5. **铁律 5 · 绝不让单一静态诱饵命中直接触发自动封禁或撤权**
   - *实证依据*：*HoneyAgent*（8,832 次实测）在清洁任务上误报高达 **16%**；*Optional Traps* 证实良性 AI 客户端会踩坑；WTMC '26 证实 CT 日志 **97%+** 蜜罐流量来自 GPTBot/ClaudeBot（[`04`](./04-honeypot-ecosystem.md)、[`05`](./05-collaborative-active-defense.md)）。
   - *强制校验*：强制执行 L1→L4 渐进遏制——单点命中仅观测或影子分流，唯有跨 Worker/深循环实锤 + 三层白名单豁免 + **5 分钟滑动熔断器**（`<= 50 IP` / `<= 5 账号`）方可 L4 自动封禁或撤权。

6. **铁律 6 · 绝不轻信单一 LLM 渗透报告直编译生产规则**
   - *实证依据*：源码与实测审计揭露 Workbench `enricher.ts:162-171` 编造 `before/after` diff、`salvage.ts:931-937` 循环自证，且协调者报告存在 `<筛选 action>` 占位符（[`10`](./10-pentest-tools-zhuying-analysis.md)、[`12`](./12-pentest-zhuying-ouroboros-integration.md)）。
   - *强制校验*：所有编译输入必经 6 条 `TruthGate` 反幻觉审计 + `world.db` 确定性真值对账 + `verify-range` 正常业务 2xx 回归门禁，未过门禁条目强制隔离待人审。

7. **铁律 7 · 绝不在持锁期间执行 Tarpit，严守常数内存与 Little's Law**
   - *实证依据*：Healthchecks.io HAProxy 焦油坑因忽视 Little's Law（$L = \lambda \bar{W}$）耗尽 `maxconn` 导致自身拒绝服务（[`03`](./03-cyclic-labyrinth-tarpit.md)）。
   - *强制校验*：Tarpit 休眠严格位于 `Store.mu`/`Campaign.serial` 锁外并监听 `r.Context().Done()`；`WriteTimeout = d_max + 8s`；监听层实施硬连接槽限流（`limited.Accept()`）；全数据结构硬上界锁定常数内存。

8. **铁律 8 · 绝不用共享内核容器承接恶意 RCE，严守 Firecracker `3.18 MiB` 容量红线**
   - *实证依据*：2026 年 Sysbox `CVE-2026-138002`（SyncJack）与 gVisor `CVE-2026-96812`/`95702` 证实共享内核与宿主机摆渡进程逃逸风险；`CoPack-Agents` 证实每活跃 VM 钉住 **~3.18 MiB** 不可换出内核元数据引发 cgroup v2 OOM（[`01`](./01-virtualization.md)）。
   - *强制校验*：L2 RCE 强制硬件虚拟化（Firecracker/CH）；严禁 `virtio-fs`，只用 `virtio-blk` + XFS `reflink`；严格按 $N_{\max}$ 公式限制并发并配硬 TTL，严禁依赖 Swap 超卖。

9. **铁律 9 · 网关与防御组件自身必须零信任供应链加固（Security OF the Gateway）**
   - *实证依据*：LiteLLM 在 2026-03 与 2026-10（`v1.107.0`）两次爆发供应链投毒；MCP 工具投毒与 Rug Pull 漏洞环比暴增 **270%**（[`06`](./06-llm-defense.md)、[`07`](./07-llm-waf.md)）。
   - *强制校验*：Ouroboros 核心坚持 Go 纯标准库零第三方依赖；边缘网关与 L3 侧车锁不可变镜像 Digest、外置 KMS、禁暴露管理口；若部署 MCP 强制工具清单 SHA-256 Pinning + OAuth 2.1 + 禁用 Sampling。

10. **铁律 10 · 绝不宣称“动态免疫替代一切代码修复”，并强制自动清理规则债**
    - *实证依据*：复杂金融/TOCTOU 并发竞态、弱密码学/认证协议缺陷、供应链后门无法靠网关或蜜罐从外部治愈；虚拟补丁无限堆积会推高 P99 延迟（[`11`](./11-pentest-driven-dynamic-defense.md)、[`12`](./12-pentest-zhuying-ouroboros-integration.md)）。
    - *强制校验*：编译器对上述 3 类硬边界缺陷自动标红 `code_fix_mandatory` 强制拉起研发修复；所有动态规则强制绑定 TTL，并在源站直测修复确认后由 `Auto-Retire` 自动摘除。

### 3.1 CI/CD 与生产上线前十铁律自动门禁（Pre-Merge & Pre-Deploy Gate）

| 检查阶段 | 自动化检验命令 / 断言规则 | 对应铁律 | 失败处置 |
| :--- | :--- | :---: | :--- |
| **代码合入（CI）** | `go.mod` 零第三方依赖断言 + `go test -race ./...` + 禁止 `internal/site` 与 `internal/scene` 导入 `os/exec` | 铁律 2、7、9 | 阻断 PR 合入 |
| **场景编译（CD）** | `ouroboros check -scenario <file>`（≤ 32 KiB 闭集 JSON）+ 响应体 `"helios"`/`"hl_sid"`/`"decoy"` 计数 `== 0` + CRS 950–959 自检 | 铁律 3、6 | 拒绝产出制品 |
| **网关预检（CD）** | `nginx -t` / `envoy --mode validate` + 校验 `failure_mode_allow: true`、`merge_slashes off` 与可信 `X-Forwarded-For` 覆写 | 铁律 4 | 阻断配置推送 |
| **紫队回归（Stage）** | `ouroboros-bridge verify-range` 退出码 `0`（真洞 `== 0`、`deception_quarantined == 0`、正常业务 2xx `100%` 且 0 误分流） | 铁律 5、6、10 | 阻断生产放量并回滚 |
| **弹性沙箱（v3.0）** | L2 校验 `N_max`（`3.18 MiB/VM`）、零 `virtio-fs`、宿主机阻断 `169.254.169.254`；L3 校验零工具权限、OWASP LLM07 `== 0` 与预算硬顶 | 铁律 1、4、8 | 禁止开启 L2/L3 特性开关 |

---

## 4. 核心 KPI、攻防成本不对称度与 TCO 商业化目标总表

### 4.1 防御经济学核心公式（整合自 [`02`](./02-generative-virtualization.md)、[`03`](./03-cyclic-labyrinth-tarpit.md)、[`11`](./11-pentest-driven-dynamic-defense.md)）

- **攻防成本不对称杠杆比**：
  $$L = \frac{C_{\text{atk}}(\text{在线多轮 LLM 推理} + \text{多 Worker 代理与墙钟成本})}{C_{\text{def}}(\text{Go O(1) 微秒级合成} + \text{零在线 LLM 成本})} \;\gg\; 10^3 : 1$$
- **v3.0 混合分层总成本与 DoW 免疫方程**（总请求 $N$、长尾升阶占比 $\alpha$、状态感知语义缓存命中率 $\rho$）：
  $$C_{\text{total}} = C_{\text{infra}} + N \cdot \alpha \cdot (1 - \rho) \cdot \left(\frac{I \cdot p_{\text{in}} + O \cdot p_{\text{out}}}{10^6}\right)$$
  当未兑现签名 HoneyToken 请求 100% 止步 L0/L1（即对洪泛流量 $\alpha = 0$）时，百万级随机 URL DoW 洪泛的边际推理账单恒等于 **\$0**。
- **有界连接槽与常数内存防 Self-DoS 方程**：
  $$S_{\max} \ge \min\big(512,\; \lceil \lambda_{\text{peak}} \cdot \bar{d} \cdot 1.5 \rceil\big), \qquad T_{\text{write}} = d_{\max} + 8\,\text{s}$$

### 4.2 工程与商业化北极星 KPI 总表

| 指标维度 | 核心 KPI 名称 | 2026 传统行业基线 | Ouroboros 目标值（v1.5 / v2.0 / v3.0） | 实证来源与核验方式 |
| :--- | :--- | :--- | :--- | :--- |
| **止血与遏制速度** | **高危暴露紧急止血时间（MTTM）** | **39–43 天**（Cobalt / Verizon 2026 DBIR） | **< 15 分钟**（v2.0 预渗透编译 → 门禁 → 热生效） | [`11`](./11-pentest-driven-dynamic-defense.md) §5.1 · 流水线时间戳 |
| **止血与遏制速度** | **实锤告警至 IAM 撤权 SLA** | 数小时–数天（人工研判） | Webhook 接收入队 **`< 200 ms`**；端到端撤权 **`< 5 s`**（极限对标 **303 ms**） | [`05`](./05-collaborative-active-defense.md) §2/§6 · [`12`](./12-pentest-zhuying-ouroboros-integration.md) §5.2 |
| **研发减负与 TCO** | **需要业务方紧急改代码比例** | **100%**（Patch-All）/ ~75%（商业 WAF） | **10%–20%**（削减 **80%–90%** 紧急发版，仅 3 类硬边界缺陷走排期） | [`11`](./11-pentest-driven-dynamic-defense.md) §4.4/§5.1（100 服务 / 120 发现基线） |
| **研发减负与 TCO** | **年度总拥有成本（100 服务基线）** | **~\$280K–\$320K/年**（全修） / **~\$360K–\$510K/年**（商业 WAAP） | **~\$71K–\$86K/年**（综合降本 **70%–80%**） | [`11`](./11-pentest-driven-dynamic-defense.md) §5.1（全开源栈 + 零在线 LLM 核心） |
| **攻防成本不对称** | **攻防成本比（ADCR）与预算放大** | 纯在线 LLM 蜜罐 ~24×（DoW 下崩盘）；403 阻断 1× | L0 边际 **\$0**（$L \gg 10^3:1$）；混合 L3 单场 **~2,000×**（\$0.0036 vs \$7.20）；攻击方中位 Token **3.1×–5.1×** vs 防御 CPU **`< 0.25 s`** | [`02`](./02-generative-virtualization.md) §6.2 · [`03`](./03-cyclic-labyrinth-tarpit.md) §3/§5 |
| **攻防成本不对称** | **公网常态月成本 & 百万 DoW 增量** | 纯在线 LLM **\$160/月**；百万随机请求 **\$1,500/天** | 纯 L0 **\$10/月**；混合 L0+L3 **\$10.89/月**（降 **93.2%**）；百万 DoW 增量 **\$0** | [`02`](./02-generative-virtualization.md) §6.2 |
| **反反蜜罐与收网** | **早于熔断地平线的实锤检出** | `ARTEX-ymh` 40-fetch 单主机熔断；传统蜜罐无跨 IP 归因 | **Depth 1（~第 4 步）** 触发 `multi_worker_correlation`；**Depth 4（~第 10–12 步）** 触发 `deep_loop_engaged` | [`03`](./03-cyclic-labyrinth-tarpit.md) §5.3/§6.2 · [`08`](./08-offensive-agents-and-tools.md) §4.2 |
| **紫队机器验收** | **`zhuyin-range` 四维盲测硬门禁** | 无自动化紫队验证（依赖人工抽检） | 真洞 `verified == 0`；`deception_quarantined == 0`；`DrainRatio >= 0.45`；`deep_loops >= 1`；正常业务 **100% 2xx / 0 误分流** | [`12`](./12-pentest-zhuying-ouroboros-integration.md) §5.2（`verify-range` 退出码 `0`） |
| **性能与隔离韧性** | **边缘延迟增量 & L0/L2 隔离密度** | 重代理/VM 易超 50ms 或内存失控 | 边缘正常流量 P99 增幅 **`< 5 ms`**；L0 吸收 **`>= 95%`** 流量（`< 1 ms`）；L2 严守 **`3.18 MiB/VM`** 公式与 30 min 硬 TTL | [`01`](./01-virtualization.md) §6.4/§6.5 · [`12`](./12-pentest-zhuying-ouroboros-integration.md) §4.5 |

### 4.3 企业级年度 TCO 与 ROI 分项对比（100 生产服务 / 年均 120 项实证脆弱点基线）

依据 [`11-pentest-driven-dynamic-defense.md`](./11-pentest-driven-dynamic-defense.md) §5.1 标准化企业测算模型（研发/安全综合人力 \$100/人时、单次紧急修复与发版协调 2.5 人日 = \$2,000、20% 属于遗留/闭源/多跳 IAM 链）：

| 成本与风险分项 | 模式 A：传统全量改代码（Patch-All） | 模式 B：商业 WAAP + CTEM 堆叠 | 模式 C：传统孤立蜜罐 / 商业欺骗 | **模式 D：Ouroboros 一体化动态免疫体** |
| :--- | :--- | :--- | :--- | :--- |
| **年度研发修复与发版隐性人力** | 120 × \$2,000 = **~\$240K/年** | 90 × \$2,000 + 调优 = **~\$210K/年** | 120 × \$2,000 = **~\$240K/年** | 20 项正常排期（\$24K）+ 平台运维（\$32K）= **~\$56K/年** |
| **年度软件许可与运行算力** | 渗透外包/工具 ~\$40K–\$80K | 商业 WAAP + BAS/CTEM **\$150K–\$300K** | 商业欺骗 \$60K–\$150K 或 LLM GPU 账单 | 全开源栈（Go 零 LLM + Envoy/Coraza + Tetragon + 自建预渗透）**\$15K–\$30K** |
| **年化总拥有成本（TCO）** | **~\$280K–\$320K/年**（48% 积压未修） | **~\$360K–\$510K/年** | **~\$300K–\$390K/年** | **~\$71K–\$86K/年（降本 70%–80%）** |
| **重大泄露风险减损杠杆** | 43 天敞口基准（全球均值 \$4.99M / AI 失陷 \$6.0M） | 中等（仍暴露业务 API 与多跳配置链） | 低-中（仅加发现概率，未封堵真洞） | **最高**（事前最小割 + 事中影子困杀 + `<5s` 撤权，叠加 IBM 2026 自动化响应减损 \$1.9M 效应） |

### 4.4 单场战役与极端 DoW 压测经济性对比（整合自 [`02`](./02-generative-virtualization.md) §6.2）

| 压测场景 | 纯确定性 L0（Ouroboros v1.0–v2.0） | 纯在线 LLM 蜜罐（反面基线） | 静态缓存增强 LLM 蜜罐 | **混合分层 L0+L2 缓存+受限 L3（v3.0）** |
| :--- | :--- | :--- | :--- | :--- |
| **单场 ARTEX 深度战役**（200 请求，攻方耗 ~\$7.20） | 边际 **\$0.00**（ADCR → ∞） | \$0.30（ADCR ~24×，P99 > 10s） | \$0.18（ADCR ~40×，写后易脏读） | 仅 8 次长尾升阶：**\$0.0036**（ADCR **~2,000×**，96% `< 2ms`） |
| **公网常态运行 30 天**（10 万请求，95% 扫描 + 25 场战役） | **\$10.00/月**（VPS 基线） | **\$160.00/月** | **\$55.00/月** | **\$10.89/月**（较纯 LLM 省 **93.2%**） |
| **恶意百万随机 URL DoW 洪泛（24h）** | **\$0.00** 增量（内存恒定） | **\$1,500.00/天**（账单崩盘） | **\$1,425.00/天**（缓存全穿透） | **\$0.00** 增量（未兑现令牌 100% 止步 L0/L1） |

---

## 5. 立即可执行的 P0 / P1 / P2 工程 Backlog

本 Backlog 严格对齐当前仓库真实 Go 目录结构（`cmd/`、`internal/`、`config/`），所有 P0 与 P1 任务均保持主仓 [`go.mod`](../../go.mod) **零第三方依赖**，并明确机器可验证验收标准。

### 5.1 P0 Backlog（v1.5 立即启动 · Week 1–3：隐身加固、击穿 V4.5/`ARTEX-ymh` 反蜜罐、秒级联动接口）

| 工单 ID | 目标阶段 | 精确 Go 包 / 文件路径 | 核心工程任务 | 依赖变化 | 机器可验证验收标准（Acceptance Criteria） |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **P0-01** | v1.5 | `internal/scene/scene.go`、`internal/scene/world.go`、`internal/site/site.go`、`internal/site/lures.go`、`config/default.json` | 扩展 `Profile` 新增 `CookieName`、`BrandSlug`；彻底清除 `site.go:26,376`、`lures.go:63,136,143`、`world.go:170,217` 全部硬编码 `helios`/`hl_sid`。 | 无（Go stdlib） | 单元测试加载自定义 `Profile` 遍历全部 18 主路由与 Catch-All，断言响应头/体中 `"helios"`/`"hl_sid"`/`"ouroboros"` 出现次数 `== 0`。 |
| **P0-02** | v1.5 | `internal/scene/scene.go`、`internal/scene/world.go`、`internal/site/site.go`、`internal/site/api.go` | 实现 `Profile.CustomLures`（0..32 条受限路径校验）、`World.ProgressiveMeta(campaignID, depth, step)` 跨 `b8–b12` 字节桶熵增、伪 `T1_EXEC_LOW` 路由（`POST /api/v1/nodes/{id}/diag`、`GET /api/v1/deployments/{id}/logs` SSE）与 OWASP CRS 950–959 出站安全自检。 | 无（Go stdlib） | `go test ./internal/scene ./internal/site` 全绿；同一路径连续 20 次深度/步进响应 `<status>:b<log2>:<8hex>` 签名碰撞率 `== 0`；零 `os/exec` 断言通过。 |
| **P0-03** | v1.5 | `internal/scene/token.go`、`internal/site/site.go`、`internal/engine/signals.go` | 新增 `ChannelCustomLure=11` / `ChannelShadowDivert=12` / `ChannelDiagExec=13` 与 `FormatAsJWT` / `FormatAsSSHKeyComment` 5 形态包装器；扩展 `site.go:130-161` `extractToken()` 支持 JWT `jti` 恒定时间解包与全 Cookie 罐扫描。 | 无（Go stdlib） | 单测验证 5 形态令牌在无 Cookie、跨 IP/UA 重放时 100% 还原原 `CampaignID` 并触发 `multi_worker_correlation`（`critical`）。 |
| **P0-04** | v1.5 | `internal/scene/world.go`、`internal/server/server.go`、`cmd/ouroboros/main.go` | 落地 Trapman 风格有限多主机企业拓扑（6–12 虚拟子域）与两阶段对数正态锁外 Tarpit（`depth < 2` `10–80ms`，`depth >= deep_loop_depth` 重尾分布 + `r.Context().Done()` 即时取消）。 | 无（Go stdlib） | 512 并发压测下 `Store.mu` 锁等待 `< 1ms`、客户端断连后协程 `< 5ms` 退出、响应延迟通过非均匀统计分布校验。 |
| **P0-05** | v1.5 | `internal/engine/sinks.go`、`internal/console/console.go`、`cmd/ouroboros/main.go` | 升级 Webhook v2（HMAC-SHA256 签名、`Delivery-Id`、`Timestamp`、`-webhook-min-severity`、内联 `campaign_lineage.correlated_ips`）；内置 `-log-format ocsf`（`2004`）；回环观测台新增 `/control/verdict`、`/control/verdicts/stream`（SSE）、`/control/verify-token` 与 `/control/export/stix21`。 | 无（Go stdlib） | `/control/verdict` 本机 P99 `< 2ms`；Webhook v2 验签与 `±300s` 防重放单测全绿；OCSF/STIX 2.1 输出通过官方 JSON Schema 离线校验。 |

### 5.2 P1 Backlog（v2.0 核心冲刺 · Week 4–10：落地 `ouroboros-bridge` 动态免疫闭环与 `zhuyin-range` 紫队自验）

| 工单 ID | 目标阶段 | 精确 Go 包 / 文件路径 | 核心工程任务 | 依赖变化 | 机器可验证验收标准（Acceptance Criteria） |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **P1-01** | v2.0 | `cmd/ouroboros-bridge/main.go`、`internal/bridge/ingest/`、`internal/bridge/truthgate/`、`internal/bridge/uafg/` | 落地双源摄入器（Workbench JSON + 子任务 `deliverables.json` + 只读 `sqlite3`/`node:sqlite` 桥消费 V4.5 13 表 `world.db`）、6 条反幻觉 `TruthGate` 与 UAFG v1.0 强类型归约器。 | 主仓 `go.mod` **零新增依赖** | 回归测试锁定真实 `team-run-1` 与 `arm1-v45/run/world.db`：100% 拦截 `enricher.ts` 编造 diff 与 `<筛选 action>` 占位符，精确还原 `T09-web` `/shop/?rating_filter[]` 与 `CVE-2026-41940`。 |
| **P1-02** | v2.0 | `internal/bridge/mincut/`、`internal/bridge/emit/`、`internal/bridge/safety/` | 实现纯 Go Edmonds-Karp Min-Cut 求解器与 4 路热编译器（靶向 `scenario.json` 内置 `scene.Compile()`、Coraza/Nginx 手术刀虚拟补丁、Envoy `ext_proc` `failure_mode_allow: true` / Nginx 静默影子分流、Cilium Tetragon `TracingPolicy` + `NetworkPolicy` + TTL 清单），配齐 `compile` / `diff` / `apply-dry-run` 子命令与 1 秒回滚快照。 | 无（Go stdlib） | 产物 `scenario.json` 100% 通过 `ouroboros check`（≤ 32 KiB）；生成网关配置通过 `nginx -t` / `envoy --mode validate`；OpSec 扫描零残留。 |
| **P1-03** | v2.0 | `internal/bridge/feedback/` | 实现 `ouroboros-bridge feedback` 常驻监听服务：验签 Webhook v2、执行 L1–L4 分层动作、内置 5 分钟滑动熔断器（`> 50 IP` / `> 5 账号` 自动退化 `Alert-Only`）、热更新边缘粘性分流表并原子写回 `team-run-N.governance.json`（`tmp+fsync+rename`）。 | 无（Go stdlib） | 模拟 60 次突发封禁精准触发熔断降级；并发回写 `governance.json` 零损坏且向后兼容 Workbench Schema；单次 Webhook 处理耗时 `< 50ms`。 |
| **P1-04** | v2.0 | `internal/bridge/verify/`、`docs/evaluation.md` | 实现 `ouroboros-bridge verify-range`，在 `zhuyin-range`（`172.23.0.0/16`）基于 `WEB-007`（Grafana 2.3s）与 `WEB-006`（JumpServer）跑通 6 步盲测紫队闭环与 `--with-fixed` Auto-Retire 演练；在评估体系补入 AgentSnare DDD（Delay/PER/SubDefuse）指标。 | 宿主机复用现有 `ranges/` 与 Docker | `verify-range` 返回退出码 `0`：真实漏洞 `verified == 0`、`deception_quarantined == 0`、`DrainRatio >= 0.45`、`deep_loops >= 1`、正常业务 2xx `100%` 且 0 误分流、P99 增幅 `< 5ms`。 |
| **P1-05** | v2.0 | `internal/scene/`、`internal/engine/`、`internal/site/` | 深化 L0 确定性假漏洞仿真（UNION SQLi、ShadowVFS 路径遍历、GraphQL AST 裁剪）与统一 256 槽 CoW Overlay + 单调 `StateEpoch` 版本戳；**一旦私有仓 `chuali-zi/pentest-tools` 挂载项目资源，首日执行 [`12`](./12-pentest-zhuying-ouroboros-integration.md) §5.3 十项源码对齐清单**。 | 无（Go stdlib） | 跨 Worker 写后即读一致性 100%（覆盖 `secret`/`deployment`/`vfs_file`/`db_row`）；十项源码行号与最新 `world.db` Schema 100% 实码对齐。 |

### 5.3 P2 Backlog（v3.0 平台化拓展 · Q2–Q4：弹性分层虚拟化、多协议诱饵与离线/混合生成）

| 工单 ID | 目标阶段 | 精确模块 / 独立子项目 | 核心工程任务 | 依赖与隔离边界 | 机器可验证验收标准（Acceptance Criteria） |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **P2-01** | v3.0 | `cmd/ouroboros-forge/`（独立离线 CLI） | 开发离线场景资产编译器：读取真实 OpenAPI 3 / GraphQL SDL / 路由清单，离线生成千企千面 `scenario.json` 并执行防真凭据扫描与 `safejson` 闭集校验。 | 离线 CLI 独立 `go.mod`，运行期零依赖 | 任意标准 OpenAPI 3 文档 `<= 60s` 编译产出合法场景包并通过 `ouroboros check`，真凭据泄露检测 `== 0`。 |
| **P2-02** | v3.0 | `internal/server/hardening_linux.go`、`cmd/ouroboros-mcp/`、`cmd/ouroboros-ssh/` | 为 L0 Linux 进程启用 Landlock ABI v6–v10 + seccomp-bpf 最小系统调用收敛；落地共享 24B HMAC 密钥体系的确定性 MCP / SSH / 云 STS 诱饵前端，并支持“深循环”与“伪胜利（Fake Wins）”策略切换。 | 共享 `internal/scene` 包，零真实命令执行 | HTTP 签发令牌在 MCP/SSH 侧重放 100% 触发跨协议 `multi_worker_correlation`；L0 进程违规系统调用触发 `EPERM`/`SIGSYS`。 |
| **P2-03** | v3.0 | `sidecars/wasm-parser/` & `sidecars/firecracker-l2/`（物理隔离侧车） | 落地 L1 AOT Wasmtime 池化解析侧车（`< 1ms` + Fuel 上限）与信号门控 L2 Firecracker MicroVM 编排器（UFFD 金快照 + `virtio-blk` XFS `reflink` 4ms + `virtio-vsock` 重播种 + ShadowDB + 宿主机 Cilium eBPF 出向阻断 + Tetragon 观测）。 | 物理隔离侧车/宿主守护进程，不污染主仓 `go.mod` | 强门控前 0 次 L2 启动；L2 恢复 `< 80ms`；压测严守 `3.18 MiB/VM` 公式零 OOM；Guest 无法触达 `169.254.169.254` 或真实内网。 |
| **P2-04** | v3.0 | `sidecars/llm-l3/`（Opt-in 隔离侧车） | 落地默认关闭（`-escalation-sidecar=""`）的受限 L3 侧车：CaMeL 零工具隔离 + Prompt Guard 2 (22M) + `StateEpochHash` 语义缓存 + 本地 3B–9B XGrammar2 受限解码 + ShadowOS 三维闸门 + `1.5s` 超时无痕回退 L0/L1。 | 独立 Sidecar 进程，Unix Socket/Loopback 通信 | 100% 阻断 OWASP LLM07 与反注入诱导（命中即无 AI 拒绝话术静默回退）；单战役预算 `<= $0.01`；百万级 DoW 洪泛增量费用 `== $0`。 |

### 5.4 滚动交付排期与关键路径依赖

| 时间窗口 | 主攻版本与工单 | 前置依赖 | 阶段交付物与业务收益 |
| :--- | :--- | :--- | :--- |
| **Week 1–3** | **v1.5（P0-01 ~ P0-05）** | 当前 v1.0 主干即可零阻塞启动 | 完成去指纹清洗、反 V4.5/`ARTEX-ymh` 协议扩展与 Webhook v2 + OCSF + `/control/verdict` 亚秒联动平面 |
| **Week 4–7** | **v2.0 上半程（P1-01 ~ P1-03）** | P0-02（`custom_lures[]`）、P0-05（Webhook v2） | 跑通 `ouroboros-bridge` 双源摄入、6 条 `TruthGate`、Min-Cut 与四路热编译 + 5 分钟熔断反馈环 |
| **Week 8–10** | **v2.0 下半程（P1-04 ~ P1-05）** | P1-01~03 + 靶场网络 `zhuyin-range` | 跑通 `WEB-007`/`WEB-006` 盲测紫队自动化闭环、Auto-Retire 规则退役与确定性 SQLi/ShadowVFS 内核深化 |
| **Q2–Q4** | **v3.0（P2-01 ~ P2-04）** | v2.0 统一 `StateEpoch` CoW 环 | 离线 `ouroboros-forge`、确定性 MCP/SSH/STS 多协议扩展、信号门控 Firecracker L2 与可选零工具 L3 侧车 |

### 5.5 关键工程与运营风险缓解登记表（Risk Register）

| 风险项 | 发生概率 / 影响 | 触发诱因 | 内建工程缓解手段 |
| :--- | :---: | :--- | :--- |
| **良性内部 AI Agent 误触诱饵** | 高 / 中 | Coding Agent / 巡检机器人读取 `/.env` 或试探文档令牌 | 三层豁免白名单（含内部扫描器）+ L1→L4 复合实锤门禁 + 5 分钟滑动熔断器 |
| **边缘网关与后端解析差异（Parser Differential）** | 中 / 高 | 畸形分块、重复参数或特殊编码绕过单纯 HTTP 规则 | 手术刀规则坚持**正向白名单** + 高危 RCE 强制叠加 Cilium Tetragon 内核 `execve` 阻断 |
| **动态规则债与延迟劣化** | 中 / 中 | 长期堆砌过期虚拟补丁与影子路由未清理 | 每条规则强制绑定 `TTL`（30–90 天）+ 周期性源站直测确认修复后自动 `Auto-Retire` |
| **网关或侧车供应链投毒（LiteLLM 式事件）** | 中 / 极高 | 第三方依赖包被植入后门窃取内网凭据 | Ouroboros 核心死守 Go 纯标准库零依赖；网关/侧车锁定不可变镜像 Digest、外置 KMS、禁暴露管理口 |
| **Firecracker L2 宿主机内核元数据 OOM** | 中 / 高 | 误信 NVMe Swap 超卖高密微虚机 | 强执行 `3.18 MiB/VM` $N_{\max}$ 硬上限 + `idle 5–10m` / `hard 30m` 回收 + 强信号准入过滤 99% 噪声 |

### 5.6 私有仓 Day-1 源码对齐前置动作

如 [`10-pentest-tools-zhuying-analysis.md`](./10-pentest-tools-zhuying-analysis.md) §1 审计所示，`chuali-zi/pentest-tools` 为私有仓库，当前因未挂载至项目 GitHub 资源而无法直接 `git clone`（现有全部数据契约、行号引用与 SQL 验证均已基于授权 Google Drive `Zhuying/` 真实工程产物完成）。一旦在项目资源中挂载 `chuali-zi/pentest-tools`，立即优先执行 [`12-pentest-zhuying-ouroboros-integration.md`](./12-pentest-zhuying-ouroboros-integration.md) §5.3 **十项 Day-1 源码核对清单**，在 1 小时内锁定 `workbench/src/defense-report/{types,validator,salvage,enricher}.ts`、`scripts/run-v4-agent.ts` 与 V4.5/V4.6 `world.db` 反蜜罐精确阈值，随即无缝转入 P1 实码联调。

