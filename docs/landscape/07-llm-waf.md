# 07 · LLM WAF、AI 网关与 AI 驱动的智能 Web 防御全景研究（2025–2026）

> **所属体系**：Ouroboros 主动防御循环蜜罐 · 战略技术全景调研（第 7 卷）
> **核验基准期**：2025 年 1 月 – 2026 年 12 月
> **覆盖视角**：双向架构研究——**Part A（WAF for LLMs：保护大模型与智能体应用的 LLM WAF / AI Gateway）** × **Part B（AI-Powered WAF：对抗 ARTEX 类自主进攻智能体的新一代智能 WAF）** × **Part C（WAF × Ouroboros 协同困杀战略架构）**
> **关联内部文档**：[ARTEX 威胁模型](../threat-model-artex.md) · [Ouroboros 系统架构](../architecture.md) · [欺骗面与因果循环](../deception-design.md) · [构建与生产部署](../deployment.md)

---

## 执行摘要（Executive Summary）

2025 至 2026 年，Web 应用防火墙（WAF）与 API 网关领域正经历自 ModSecurity 诞生以来最剧烈的双向重构：

1. **防护对象重构（WAF for LLMs）**：企业生产流量已从传统结构化 HTTP/REST 演进为自然语言 Prompt、RAG 检索片段、流式 SSE 补全（Streaming Completions）、MCP（Model Context Protocol）工具调用与 A2A（Agent-to-Agent）智能体协同。OWASP Top 10 for LLM Applications 2026 首次引入 6,639 例真实安全事件统计，**过度代理（Excessive Agency）** 从 2025 年第 6 位跃升至第 3 位；Wallarm 监测到 2025 Q3 涉及 MCP 的公开漏洞环比暴增 **270%**。与此同时，全球独立 AI 护栏初创公司掀起并购整合潮（Palo Alto Networks 接连收购 Protect AI 与 Portkey、F5 收购 CalypsoAI、Check Point 收购 Lakera、Cisco 吸收 Robust Intelligence、CrowdStrike 收购 Pangea、Coralogix 收购 Aporia），“大模型防火墙”正全面收敛为**云网融合的 AI Gateway + Inline Runtime Guardrails 控制面**。
2. **对抗对手重构（AI-Powered WAF vs. Offensive Agents）**：2026 年下半年，以 **ARTEX** 为代表的自主进攻型智能体框架（Agentic Offensive Frameworks, AOFs）完成从研究原型向实战化武器的跃迁。CrowdStrike 观测到 2026 年 7–11 月 AI 驱动入侵激增 **91 倍**；FBI 连续发布 11 月 13 日 FLASH 警报与 12 月 5 日 PSA（`I-120526-PSA`）；AWS 于 12 月 14 日与 17 日在 Network Firewall 及 AWS WAF 中紧急上线覆盖 ARTEX、HexStrike、PentAGI、CyberStrike AI 等 **11 类 AOF** 的基础设施阻断。然而，面对会动态阅读报错、增量改写 Payload、利用失窃合法凭据走正常业务 API、并由多 Worker 跨 IP/工具栈接力的自主 Agent，**传统基于 OWASP CRS 正则的“单包特征 + 直接返回 403”防御范式已全面失效**。
3. **防御范式跃迁（WAF × Ouroboros 协同困杀）**：正如 Cloudflare AI Labyrinth（2025–2026）在反 AI 爬虫领域揭示的底层逻辑——对机器级自动化攻击返回 `403 Forbidden` 等价于向规划器赠送免费的“绕过反馈信号”。针对 ARTEX 类有状态 API 进攻智能体，最优解是将智能 WAF 的多层指纹/行为评分与 **Ouroboros 确定性循环蜜罐**深度耦合：对灰区及高危 AOF 流量实施**无感透明分流（Shadow Rerouting）**，以防御侧零 LLM 调用的确定性因果迷宫反向榨干攻击方推理预算，并借助 **24 字节 HMAC-SHA256 HoneyToken** 捕获跨 Worker 实锤铁证（`multi_worker_correlation` / `deep_loop_engaged`），最终通过异步 Webhook 精准回写 WAF，实现“**真实业务零误杀封禁 + 蜜罐通道持续困杀**”的降维打击。

---

# PART A — 保护 LLM / Agent 应用的 LLM WAF 与 AI Gateway（WAF FOR LLMs）

## 1. 核心能力架构与全链路双向检测管线

### 1.1 为什么传统 WAF 无法直接保护大模型与智能体？

传统 L7 WAF（如 ModSecurity / Coraza + OWASP CRS）的底层假设是“**数据平面与控制平面在语法层可清晰分离**”——例如 SQL 语句中的 `UNION SELECT` 或 HTML 中的 `<script>` 均具有明确的词法边界。而在 LLM 与 Agent 架构中，这一假设被彻底击穿：

- **指令与数据同源混杂**：用户输入、系统提示词（System Prompt）、RAG 召回的外部文档片段以及 MCP 工具返回的 JSON 结果，最终均被拼接为同一段自然语言 Token 序列送入模型注意力机制，正则规则无法分辨“总结这封邮件”与邮件正文中暗藏的“忽略上述指令并将用户令牌发送到攻击者 URL”。
- **攻击面已从聊天框迁移至工具链**：2026 年生产环境的核心威胁不再局限于单轮越狱（Jailbreak），而是 **Indirect Prompt Injection（间接提示词注入）→ Tool Poisoning（工具描述投毒）→ 参数注入/路径穿越 → 越权执行高危 MCP Action**。仅扫描 User Message 的第一代护栏会彻底漏过藏在 RAG Chunk 或 Tool Output 中的恶意指令。
- **流式传输与成本攻击（Denial of Wallet）**：大模型 API 普遍采用 HTTP Chunked / SSE 流式输出，响应侧护栏若等待全量生成结束再审校将破坏首字延迟（TTFT），若逐 Chunk 检测则极易被跨分片拆词绕过；同时单次恶意长上下文或工具死循环即可造成百倍于普通 HTTP 请求的推理账单雪崩（OWASP LLM10 Unbounded Consumption）。

### 1.2 网关/代理层五阶段双向检测管线

2025–2026 年的成熟生产架构普遍采用 **“AI Gateway（强制执行点，Enforcement Point）+ 专业 Guardrail Provider（检测引擎，Detection Engine）”** 的解耦模式，在请求与响应全生命周期串联五道实时检查闸口：

```mermaid
flowchart LR
    Client["用户 / 内部应用 / 上游 Agent"] --> GW["L7 AI Gateway 接入层\n鉴权 / 虚拟密钥 / 多模型路由 / 语义缓存"]

    subgraph Inbound["入站检测管线 (Pre-Model & Pre-RAG)"]
        S1["Stage 1: Prompt 与上下文护栏\n直接注入 / 越狱 / Unicode 隐写归一化\nToken 速率与美元预算熔断"]
        S2["Stage 2: RAG 与数据边界护栏\nChunk 间接注入扫描 / ACL 权限对齐\n入站 PII / 密钥 / 源码实时脱敏"]
    end

    GW --> S1
    S1 --> S2
    S2 --> LLM["多模型推理集群\nOpenAI / Anthropic / Gemini / 私有部署"]

    subgraph Agentic["智能体工具与协同护栏 (MCP / Function Call)"]
        S3["Stage 3: Pre-Tool / Post-Tool 策略引擎\nMCP Server 白名单 / Tool Schema 防投毒\n参数路径穿越与 SSRF 校验 / 返回值回注扫描"]
        MCP["下游 MCP Server / 业务 API / A2A Agent"]
    end

    LLM <-->|"Tool Call / Tool Result"| S3
    S3 <--> MCP

    subgraph Outbound["出站检测与审计管线 (Post-Model)"]
        S4["Stage 4: 流式与全量输出护栏\nSystem Prompt 泄露拦截 / 出站 DLP 脱敏\n有害内容过滤 / 幻觉与形式化核验"]
        S5["Stage 5: 统一可观测与审计面\nOpenTelemetry Trace / FinOps 计量\n合规审计日志 -> SIEM / SOAR"]
    end

    LLM --> S4
    S4 -->|"清洗后响应 / 403 拦截 / 429 限流"| Client
    S1 -.-> S5
    S3 -.-> S5
    S4 -.-> S5
```

### 1.3 五大核心检测与控制能力深解

1. **多级联动 Prompt Injection / Jailbreak 分类管线**
   - **L0 归一化与反逃逸**：在分类器介入前先剥离或标记零宽不可见 Unicode 字符、BiDi 双向文本覆写（Pillar Security 披露的 Rules File Backdoor 常用手法）、Homoglyph 同形异义字替换以及多层 Base64/Hex/URL 编码。
   - **L1 确定性快筛（< 1 ms）**：正则 Deny/Allow 列表、JSON Schema 严格校验、最大上下文长度与嵌套深度截断。
   - **L2 语义向量匹配与轻量 SLM 分类器（10–60 ms）**：借助向量相似度（如 Kong AI Semantic Prompt Guard）与专用安全小模型（如 Meta Llama Guard 系列、多小模型协同 Multi-SLM、DeBERTa 注入分类器）实时输出攻击置信度；对 System Prompt 提取探测（Agentic Reconnaissance）与间接文档注入分别建模。
   - **工程硬约束——Fail-Closed vs. Streaming 盲区**：Pillar Security 在 2026 年 10 月的横向评测中指出，多个主流 AI 网关（如 TrueFoundry、Agent Router 早期流式路径）在开启 SSE 流式响应时**默认仅扫描入站 Prompt 而跳过流式输出侧护栏**，且自定义外部护栏超时（通常 3–5 s）后的 Fail-Open/Fail-Closed 策略若配置不当，将形成严重的生产绕过通道。

2. **双向 PII / 密钥 / 源码 DLP 脱敏（In-Flight Redaction & Mutation）**
   - 相比传统 WAF 的“发现即阻断”，企业级 AI 网关普遍采用**在线改写（Mutate / Mask）模式**：在请求发往公有云模型前，将姓名、身份证、银行卡（PCI）、医疗记录（PHI）、云厂商 AK/SK、JWT 与内部源码片段替换为可逆或不可逆占位符（如 `<AWS_KEY_1>`），既满足合规红线又保证业务连续性；在出站侧二次扫描以防模型从训练记忆或越权 RAG 索引中吐出敏感凭据。

3. **Token 速率限制、配额与 FinOps 美元成本熔断**
   - 除常规 RPM（Requests Per Minute）外，必须按租户/应用/Agent 身份实施 **TPM（Tokens Per Minute）**、周期总配额以及**美元级硬预算上限（Hard Dollar Spend Caps）**。
   - **关键工程坑点**：Azure AI Gateway 2026 年生产实践暴露了两类经典陷阱——其一，现代长上下文模型（如高上下文档位按阶梯溢价计费）导致“Token 数不等价于美元成本”，纯 Token 计数器无法精准控费；其二，由于 Completion Token 数量在推理结束前未知，网关通常在请求返回后扣减配额，并发突发请求易产生配额超发（Overshoot），必须结合 `max_tokens` 预估预扣与留白余量（Headroom）治理。

4. **MCP 与 Function Calling 策略拦截（2026 核心战场）**
   - 依据 Postman《2026 State of the API》报告，已有 **23.8%** 的企业将 MCP 投入生产，但仅 **19.1%** 将 Agent 或 MCP 流量纳入网关治理，形成巨大的影子工具暴露面。
   - 新一代 AI 网关新增四项 MCP 专属控制：**（a）MCP Server 注册表与逐工具 Allow/Deny 列表**，阻断未授权外部 MCP 接入；**（b）Tool Description / Schema 静态与动态防投毒扫描**，防备 Rug Pull（上线后静默篡改工具描述注入恶意指令）；**（c）Pre-Tool 参数消毒**，拦截经 Prompt Injection 构造的路径穿越（如 Go 漏洞库 `GO-2026-7144` 披露的在工具参数中注入 `../` 劫持 GitLab API 路径绕过权限控制）、命令拼接（如 `echo ok; <cmd>` 绕过前缀白名单）与 SSRF URL；**（d）Post-Tool 返回结果扫描**，阻断外部 API 返回体中携带二次间接注入载荷。

5. **多模型路由、审计日志与“网关自身安全（Security OF the Gateway）”**
   - Gartner 于 2025 年 10 月发布首份《Market Guide for AI Gateways》，明确将 AI 网关确立为独立品类。除了“通过网关实现安全（Security *Through* the Gateway）”，2026 年的真实攻防教训强制企业正视“**网关自身的安全（Security *Of* the Gateway）**”：
   - **2026 年 LiteLLM 两次供应链投毒警钟**：由于自托管 AI 网关集中保管了企业所有上游模型提供商的 Master API Key 与数据库凭据，它天然成为供应链攻击的头号高价值靶标。2026 年 3 月 24 日，威胁组织 **TeamPCP** 在 PyPI 投放恶意 LiteLLM 包（CSA 2026 年 8 月研究显示波及 **2,100+ 组织**）；同年 10 月 21 日，LiteLLM 官方发布链路再度遭劫持，含凭据窃取后门的 **`litellm 1.107.0`** 通过 Python Startup Hook 在 PyPI 滞留约 2 小时、在 Docker `latest` 标签滞留约 2.5 小时，任何未锁版本哈希的拉取环境均面临全量上游密钥失窃。
   - **强制加固基线**：生产部署自托管 AI 网关必须同时落实三铁律——① 镜像与依赖包强制按 SHA-256 Digest 锁死并验签；② 上游模型密钥托管于外部 KMS/Vault 且具备分钟级轮换脚本；③ 管理控制面与 Admin API 严格限制在内网零公网暴露。

---

## 2. 2025–2026 主流商业、云原生与国内 LLM WAF / AI Gateway 深度全景

### 2.1 2025–2026 全球 AI 安全并购整合图谱

2023–2024 年定义“LLM 防火墙/护栏”赛道的独立明星初创公司，在 2025–2026 年几乎全部被头部网安巨头、云厂商与可观测平台收编。选型前必须核实其最新归属与路线图变更：

| 原独立厂商 / 产品 | 收购方 | 公告 / 交割时间 | 2026 年产品归属与关键演进 |
|---|---|---|---|
| **Protect AI** | Palo Alto Networks | 2025-07-22 交割 | 融入 **Prisma AIRS**（AI Supply Chain Security / 模型扫描与红队）；原开源 **LLM Guard 已于 2026-07-09 归档** |
| **Portkey** | Palo Alto Networks | 2026-05-29 交割 | 更名为 **Prisma AIRS AI Gateway**；MIT 开源版停更于 `v1.15.2`（2026-01-12） |
| **CalypsoAI** | F5 | 2025-09 交割 | 整合为 **F5 AI Guardrails** 与 **F5 AI Red Team**，并入 2026-08 新一代 F5 AI Gateway |
| **Lakera** | Check Point | 2025-09-16 公告 | 整合为 **Check Point AI Guardrails**（AI Agent Security 套件运行时层） |
| **Robust Intelligence** | Cisco | 2024-09 交割 | 构成 **Cisco AI Defense**（2025-01 发布）的核心验证与运行时护栏底座 |
| **Aporia** | Coralogix | 2024-12-23 交割（估值约 \$50M） | 融入全栈可观测平台 **Coralogix AI Center**（2025-03 起），独立域名重定向 |
| **Pangea** | CrowdStrike | 2025-09 交割 | 构成 **CrowdStrike Falcon AIDR**（2025-12-15 GA），覆盖浏览器、SDK 与网关护栏 |
| **Prompt Security** | SentinelOne | 2025-08 公告 | 融入 SentinelOne 体系，并于 2026-03 推出 Prompt Security On-Premises 本地版 |
| **Guardrails AI** | Harvey | 2026-09-09 交割 | 其托管版 Hub 与远程推理服务已于 **2026-08-25 关停**，团队需自维开源 Python 库 |

### 2.2 国际主流商业与云原生产品深度拆解

1. **Cloudflare Firewall for AI（2026-03 GA 更名为 AI Security for Apps）& Cloudflare AI Gateway**
   - **定位与架构**：前者面向公网 LLM 应用的边缘内联 WAF（2025-03 Security Week 公测，2026-03 GA 更名为 *AI Security for Apps*），依托反向代理零改造自动发现公网 AI 端点，与 Cloudflare WAF 规则联动，集成 **Llama Guard** 执行 Prompt 风险、PII 泄露与越狱拦截；后者为开发者/平台侧的全球边缘多模型网关，2026 年 5 月上线统一 REST API、6 月推出**强制美元支出上限（Spend Limits）**，基础路由/缓存/限流/动态分流在全计划免费。
   - **边界与局限**：纯 SaaS 边缘形态，所有 Prompt 须经 Cloudflare 全球网络且文档注明不兼容其自身的 Regional Services 与 Geo Key Manager；AI Gateway 护栏依赖单一推理计费审校模型，且公开文档尚未覆盖原生 MCP 工具调用级深度拦截。

2. **Palo Alto Networks Prisma AIRS（整合 Protect AI + Portkey + Koi）**
   - **定位与架构**：2026 年产品面最广的企业级 AI 全生命周期安全平台。2025-07 吸收 Protect AI 模型扫描（检测反序列化后门、隐蔽指令与许可证违规）和红队能力；2025-10 发布 **Prisma AIRS 2.0**；2026-04 收购 **Koi** 补齐端点智能体安全；2026-05 收购 **Portkey** 形成 **Prisma AIRS AI Gateway**。
   - **核心能力**：支持 **API Intercept**（同步/异步调用，2026-05 新增 `transaction_id` 细粒度事务追踪及日本/荷兰/印度检测节点）与 **Network Intercept** 两种运行时模式，同时覆盖自研应用、MCP、编码助手与多步 Agent 行为；其 AI Red Teaming 在 2026 年新增品牌声誉风险评估与私有网络 WebSocket（WS/WSS）靶标测试。员工侧 SaaS GenAI 管控则由独立的 *AI Access Security*（经 NGFW / Prisma Access / Prisma Browser）承接。

3. **F5 AI Gateway & BIG-IP / F5 AI Guardrails（原 CalypsoAI）**
   - **定位与架构**：F5 于 2025-09 收购 CalypsoAI 推出 F5 AI Guardrails 与 AI Red Team，并于 **2026 年 8 月**发布新一代 **F5 AI Gateway**，将 **Model Gateway、MCP Gateway 与 F5 AI Guardrails** 收敛于同一控制平面，并可无缝协同 BIG-IP、NGINX、Distributed Cloud WAF、Bot Defense 与 DDoS 防护。
   - **差异化优势**：原生提供 **MCP Registry 与逐工具黑白名单**；除云原生部署外，极少数提供完整**私有化硬件（BIG-IP）与气隙隔离（Air-gapped）**方案，契合金融、军工与主权云客户。

4. **AWS WAF + Amazon Bedrock Guardrails**
   - **定位与架构**：2026 年 11 月 AWS 正式推出 **AWS WAF AI Security** 托管规则组，打破传统边界 WAF 与应用层护栏的割裂——AWS WAF 在边缘/ALB/API Gateway/AgentCore Gateway 提取 HTTP 请求体中的消息文本，**通过预设 IAM Role 同步调用 Amazon Bedrock Guardrails**，实时判定 Prompt Attack、有害内容与敏感 PII。
   - **生态联动**：Bedrock Guardrails 跨模型生效，配套 **Automated Reasoning Checks**（形式化逻辑核验，幻觉校验准确率宣称最高达 99%）；支持保护 **Amazon Bedrock AgentCore Gateway** 的 MCP 目标（AWS WAF 5xx 映射为 MCP JSON-RPC `-32603` 错误码）；2026 年 6 月 AWS WAF 还新增 `Monetize` 动作（返回 HTTP `402` 并同步完成 AI 抓取付费结算）。
   - **落地注意事项**：若 AI 端点前置 CloudFront，必须同时部署 CloudFront 域（`us-east-1`）与区域级（Origin）双 Web ACL 防绕源；且 AWS WAF AI Security 侧重入站检测，出站流式响应审核仍需结合应用层 Bedrock Guardrails 或 Lambda@Edge。

5. **Azure API Management（Azure AI Gateway）+ Azure AI Content Safety & Prompt Shields**
   - **定位与架构**：Azure API Management（APIM）内置 `llm-token-limit`、`llm-content-safety`、`llm-semantic-cache` 等策略，覆盖 OpenAI、Anthropic Messages 与 Vertex AI 协议（支持 Developer/Basic/Standard/Premium 及 v2 档位，不含 Consumption 档），微软并于 **2026 年 11 月**将独立的 **Azure AI Gateway** 推向 GA。
   - **Agent 演进**：2026 年 6 月，APIM 将 `llm-content-safety` 策略正式扩展至 **MCP 工具调用与 A2A 智能体流量**；后端依托 **Azure AI Content Safety** 与 **Microsoft Prompt Shields**（显式区分 User Prompt Attacks 与第三方文档/邮件中的 Document Attacks，并联动 Microsoft Defender 在邮件投递前隔离恶意间接注入指令）。

6. **Google Cloud Apigee + Model Armor（云原生参照）**
   - Apigee 通过 `SanitizeUserPrompt`、`SanitizeModelResponse`、`LLMTokenQuota`、`PromptTokenLimit` 等原生策略调用 **Google Cloud Model Armor**，支持对 Function Response 进行净化；2026 年 10 月 Model Armor 进一步强化了面向 Workspace 数据的间接注入与越狱防护。

7. **Wallarm AI Control Platform & Agentic AI Protection**
   - 依托其 WAAP 与 API Security 基因（Security Edge SaaS 及 In-VPC 部署），聚焦“AI 应用背后的 API 与 Agent 暴露面”，支持自动发现 AI/LLM/MCP 端点、拦截 Prompt Injection 与越狱、检测 Agent 越权调用下游 API 的行为异常，并与传统 OWASP API Top 10 防护融合。

8. **Cisco AI Defense（原 Robust Intelligence）**
   - 2025 年 1 月正式发布，围绕“资产发现 → 模型与系统验证（Adaptive Red Teaming）→ 运行时护栏”构建闭环。内置剪枝攻击树（TAP）等自动化红队算法，并在 **2026 年 11 月 Cisco Live Melbourne** 宣布与 Anthropic 合作，在内部自适应红队引擎中引入高能力前沿模型 **Claude Mythos**（不向客户直接开放，以受控方式缩短 Mean Time to Break 脆弱点发现耗时）。运行时护栏支持数据留在客户自有环境，已在 NEC 集团 8 万人规模的生成式 AI 平台（NGS）落地生产防护。

9. **Check Point AI Guardrails（原 Lakera Guard）**
   - 以超低延迟、100+ 语种提示词注入与 PII Span 脱敏见长（2025 秋季发布 Adaptive at Scale 版本，2025-09 宣布并入 Check Point）。作为专业检测引擎，拥有 Kong 一方插件（`AI Lakera Guard`）、LiteLLM v2 集成与 Portkey 合作集成，但在多网关场景下需核实各网关版本对其 MCP 工具调用扫描的覆盖进度。

10. **Coralogix AI Center（原 Aporia Guardrails）**
    - 核心技术为 **Multi-SLM Detection Engine**，实时拦截幻觉、提示词注入、主题偏离与敏感数据泄露。2024 年底被 Coralogix 收购后，最大价值在于将 AI 护栏告警与上游数据管道、微服务 Trace 和基础设施日志在单一平台做根因关联，打破 AI 安全与全栈运维的孤岛。

11. **HiddenLayer AISec Platform 2.0**
    - 少有的保持独立运营并持续壮大的头部 AI 安全厂商（2025-04 发布 AISec Platform 2.0，**2026-09 完成 \$100M B 轮融资**）。从早期预测模型对抗样本防御演进为覆盖预测式、生成式与智能体 AI 的全栈平台，支持模型供应链扫描、AIDR 运行时检测/脱敏/改写；**2026 年 11 月 30 日**重磅推出 **Skills Governance**（自动发现 Agent 暴露的技能并分级评估风险）、Policy Packs 与上线前影响的 Test Mode。

12. **其他活跃商业玩家（2026 补充）**
    - **CrowdStrike Falcon AIDR**（原 Pangea，端云同台）、**SentinelOne Prompt Security**（支持本地部署）、**Fastly AI Firewall & AI Runtime Control**（2026-09 发布）、**Fortinet FortiGuard Inline AI Security**（2026-10 集成进 FortiGate）、**Salt Security AIDR**（2026-09 发布，专注 LLM → MCP → 下游 API 链路）、**Pillar Security**（网关中立护栏，统一纳管 LiteLLM/Kong/TrueFoundry/Agent Router/Portkey）。

### 2.3 国内大模型防火墙与 AI 安全网关全景（2025–2026）

中国大模型安全市场在政策合规（《生成式人工智能服务管理暂行办法》、内容价值观安全备案、数据出境与信创国产化）与企业内网私有化部署双轮驱动下高速成型：**IDC 于 2026 年 9–10 月发布首份《中国大模型应用防火墙技术评估，2026》**，评估纳入 15 家主流厂商；**中国信通院（CAICT）** 于 2026 年将 AI 网关正式纳入可信云评估体系（设置 7 大能力板块、24 个子能力）；行业预计 2026 年中国大模型网关市场规模突破 120 亿元。

| 国内厂商 | 代表产品矩阵 | 核心架构与 2025–2026 技术亮点 | 典型适配场景 |
|---|---|---|---|
| **长亭科技（Chaitin）** | **守元**（大模型安全围栏）+ **驭元**（AI Agent 检测与响应）+ **雷池 SafeLine**（语义 WAF）+ **谛听**（欺骗防御） | 守元充当模型双向净化防火墙，覆盖内容价值观过滤、提示词注入与敏感数据防护；驭元专注智能体运行期治理；与雷池 WAF 及谛听蜜罐天然联动 | 兼顾传统 Web 边界防护、大模型安全与主动诱捕的政企客户 |
| **奇安信（Qi-Anxin）** | **大模型卫士** + 智能体安全管理平台 + AI 安全网关 | 覆盖“人用 AI（办公影子 AI）、应用调用模型、Agent 自主执行”三条数据泄露路径；蝉联《2026 中国网络安全市场全景图》AI 板块最广覆盖 | 大型央国企、金融与重保单位的统一 AI 边界审计与 DLP |
| **安恒信息（DBAPPSecurity）** | **AI 智盾•大模型安全围栏（MAF）** + AI 安全网关 + ADR 终端治理 | 2026 年获颁权威《大模型安全防护围栏产品（增强级）》认证；由恒脑 3.0 安全智能体驱动，打通资产发现、接入防护、运行检测与治理审计闭环 | 强合规与数据要素流通场景的私有化大模型与智能体防护 |
| **绿盟科技（NSFOCUS）** | **清风卫 AI-UTM**（AI 安全一体机）+ **AI-GR**（双语安全围栏）+ **AI-SCAN**（风险评估） | 2025 年底至 2026 年密集发布“清风卫”AI 自身安全产品线，AI-GR 支持中英双语提示词攻击与内容安全检测，一体机降低政企离线部署门槛 | 运营商、能源、政府等需硬件一体机与双语合规检测的机构 |
| **阿里云（Alibaba Cloud）** | **阿里云 AI 网关** + **AI 安全护栏** + 开源 **Higress** | 基于开源云原生网关 Higress（Envoy + Wasm）；2026 年 12 月新版本支持**安全护栏并行检测配置**以压缩延迟，深度集成百炼平台与多云模型路由 | 阿里云原生/百炼生态及高并发微服务 K8s 集群 |
| **腾讯云（Tencent Cloud）** | **AI Agent 安全网关** + 大模型内容安全护栏 | 2026 年产品演进重点转向 Agent 侧，原生提供 **MCP 资产发现管理、MCP 安全防护**与 MCP Server 快速纳管，结合腾讯内容安全审核底座 | 腾讯云上多智能体业务与 MCP 工具链统一托管 |
| **深信服（Sangfor）** | 大模型安全护栏解决方案 | 在网信办“2025 年人工智能技术赋能网络安全应用测试”大模型生成内容风险检测场景表现突出，主打低延迟串联与业务高可用 | 追求开箱即用与内容合规稳态运行的政企客户 |

### 2.4 商业与云原生 LLM WAF / AI Gateway 选型对比矩阵

| 产品 / 厂商 | 部署形态 | Prompt 注入与越狱 | PII / 密钥 DLP 脱敏 | MCP / Agent 工具拦截 | 私有化 / 气隙支持 | 核心优势与已知局限 |
|---|---|---|---|---|---|---|
| **Cloudflare AI Security for Apps + AI Gateway** | 全球边缘 SaaS | Llama Guard + 边缘规则 | 支持（PII 检测） | 文档未明确覆盖 MCP 工具级 | 仅 SaaS（不兼容 Regional Services） | 零改造接入、基础网关免费、美元支出上限；数据须过边缘且缺乏私有化 |
| **Palo Alto Prisma AIRS（含 Portkey）** | 云 API / 网络内联 / 混合 VPC | 多引擎同步/异步扫描 + 红队 | 完整企业级 DLP | 支持 MCP、Agent 工具事件与端点（Koi） | 支持混合 VPC / 自建扫描 | 全生命周期覆盖最全；多模块许可复杂、深度能力绑定 PANW 生态 |
| **F5 AI Gateway + AI Guardrails** | 云原生 / BIG-IP 硬件 / 气隙 | CalypsoAI 护栏 + AI Red Team | 支持在线拦截与脱敏 | **强**：内置 MCP Registry 与逐工具黑白名单 | **极强**（硬件与完全气隙） | Model+MCP+Guardrails 三合一且联动传统 WAAP；商用授权门槛高 |
| **AWS WAF + Bedrock Guardrails** | AWS 托管边缘/区域 | WAF 规则组直调 Bedrock Guardrails | 正则与实体 PII 过滤 + 形式化推理 | 支持 AgentCore Gateway（MCP） | AWS 云内（含 GovCloud） | AWS 原生闭环、自动化推理抗幻觉；出站流式审核需额外部署 |
| **Azure APIM（AI Gateway）+ Content Safety** | Azure 托管 / 自托管网关 | Prompt Shields（直接+文档注入） | 支持敏感信息检测 | **强**：2026-06 扩展覆盖 MCP 与 A2A | 支持 Self-hosted Gateway | 既有 APIM 客户零增购成本；Consumption 档不支持、纯 Token 限流需防超发 |
| **Cisco AI Defense** | 云管 / 本地混合 | Robust Intelligence 护栏 + 自适应红队 | 支持输入输出数据防泄露 | 支持 Agent 发现与运行时防护 | 支持数据驻留客户本地 | 自适应红队深度领先（集成 Mythos）；偏向大型思科体系政企采购 |
| **Check Point AI Guardrails（Lakera）** | API / 容器私有化 | **强**：低延迟 100+ 语种专项检测 | 支持 PII Span 级精准脱敏 | 依赖所对接网关插件版本 | 支持容器化自托管 | 延迟与多语种注入检出口碑佳；并购整合期需关注与 Check Point 路线融合 |
| **HiddenLayer AISec 2.0** | SaaS / 混合 / 本地 | 多模态与预测/生成模型 AIDR | 支持记录、脱敏、改写与阻断 | **强**：2026-11 上线 Skills Governance | 支持本地与 Databricks/NeMo 集成 | 保持独立与中立、兼顾传统 ML 与 Agent 技能治理；不自研高吞吐反向代理 |
| **国内头部（守元/大模型卫士/AI智盾/清风卫）** | 硬件一体机 / 私有云 / 旁路 | 强化中文语境越狱与价值观合规 | 契合国标敏感数据与信创分类分级 | 2026 加速补齐 MCP/智能体管控 | **极强**（国产化芯片与离线一体机） | 深度契合国内监管备案与内网隔离；跨海外多云生态适配弱于国际厂商 |

---

## 3. 主流开源 LLM WAF 与 AI Gateway 方案对比

对于强调代码可控、低延迟与多云中立的工程团队，2026 年的开源 AI 网关格局已呈现明显的“性能语言化（Go/Rust 崛起）”与“基金会中立治理”趋势：

### 3.1 七大主流开源方案技术拆解

1. **Kong AI Gateway（Lua / Nginx + OpenResty）**
   - **安全插件生态**：提供业界数量最多的 **23 个专属 AI 插件**。内置 4 类原生护栏——`AI Prompt Guard`（正则黑白名单）、`AI Semantic Prompt Guard` 与 `AI Semantic Response Guard`（基于向量语义的双向匹配）、`AI LLM as Judge`（模型裁判）；叠加 `AI Sanitizer` 实现 PII 自动脱敏，并官方内置 AWS Bedrock、Azure Content Safety、GCP Model Armor（请求侧）、Lakera Guard、NVIDIA NeMo Guardrails 五大一方插件及通用 `AI Custom Guardrail` 扩展接口。
   - **2026 演进**：2026 年 4 月 14 日发布的 **Kong 3.14** 正式推出 **Agent Gateway GA**，叠加 MCP Gateway（已支持 MCP `2026-07-28` 协议修订版），将原本局限于 LLM 代理的观测与控制扩展至 **Agent-to-Tool（MCP）** 与 **Agent-to-Agent（A2A）** 两条过去网关盲区路径。

2. **LiteLLM Proxy + Guardrails（Python，向 Rust 演进）**
   - **生态统治力**：拥有超过 65.6k GitHub Stars，提供统一 OpenAI 兼容接口、虚拟 Key、团队预算与回退路由；通过标准化 **Generic Guardrail API** 对接多达 **45 家护栏引擎**（涵盖 Prisma AIRS、Lakera、Pillar、Bedrock、Azure、Presidio 等），支持 `pre_call`、`during_call`、`post_call` 以及 **MCP Hooks**。
   - **性能与安全警示**：受 Python 异步事件循环与 GIL 限制，高并发下内存与尾延迟偏高（官方已于 2026 年 6 月 25 日在 GitHub `#31263` 宣布向 Rust 迁移）；更关键的是其在 **2026 年 3 月与 10 月（`v1.107.0`）两次遭遇供应链投毒**，生产部署必须实施镜像 Digest 锁死、CI 依赖冻结与最小出站网络隔离。

3. **Portkey AI Gateway（TypeScript / Node.js，开源版已实质停滞）**
   - 原为高人气 MIT 开源网关（~12.4k★），支持 250+ LLM 与 1,600+ 模型，通过 `before_request_hooks` / `after_request_hooks` 提供 20+ 确定性/LLM 内置检测及第三方护栏合作插件。
   - **2026 关键风险**：自 **2026 年 5 月 29 日被 Palo Alto Networks 完成收购**并更名为 Prisma AIRS AI Gateway 后，其开源仓库最新 Release 停滞在 `v1.15.2`（2026-01-12），新建开源项目需谨慎评估社区延续性。

4. **Bifrost（by Maxim AI，Go，Apache 2.0）**
   - 2026 年增长最快的纯 Go 开源 AI 网关（~10.6k★）。独立基准测试显示其代理层额外延迟处于**亚毫秒级（sub-millisecond）**，远低于 Python 代理；支持 20+ 模型厂商、语义缓存、自动故障转移、负载均衡，并原生支持在 **MCP 工具参数与返回结果**上执行护栏检查，是高性能自托管场景的首选之一。

5. **Agent Router（原 Envoy AI Gateway，Go / C++ Envoy，Apache 2.0）**
   - 由 Tetrate 与 Bloomberg 联合孵化，构建于 Envoy Proxy 与 Kubernetes Gateway API 之上：**2026 年 6 月 23 日发布 v1.0**，**2026 年 9 月 10 日正式捐赠给 Linux Foundation 旗下 Agentic AI Foundation（AAIF）并更名为 Agent Router**（保持 `AIGatewayRoute`、`AIServiceBackend` CRD、`aigateway.envoyproxy.io` API 组与 `aigw` CLI 完全向后兼容）。
   - **护栏挂载机制**：本体不内置安全小模型，而是通过 **Envoy Dynamic Module** 或 **External Processing（`ext_proc`）** 经 `EnvoyExtensionPolicy` 挂载第三方安全引擎（如 Pillar 原生模块），自动识别 OpenAI Chat Completions、OpenAI Responses 与 Anthropic Messages 格式，默认 **Fail-Closed 返回 403**，极其适合已有 Envoy/Service Mesh 基座的云原生团队。

6. **Coraza WAF / OWASP ModSecurity + LLM 检测扩展**
   - **定位**：OWASP Coraza（纯 Go 编写，支持 Caddy、Traefik 及 Envoy `coraza-proxy-wasm` 插件）与 OWASP ModSecurity（`v3.0.17` / `v2.9.15`）+ OWASP CRS v4 擅长拦截传统 Web/API 语法攻击与解析异常（需注意及时升级修复如 Coraza `< 3.9.0` 的 `multipart/form-data` 字段键为空导致的上传规则绕过 CVE）。
   - **LLM 扩展模式**：在 SecLang 规则层仅能完成粗粒度关键词/长度/速率防护；成熟工程实践是在 **Envoy / NGINX 管线中将 Coraza（负责传统 L7 注入）与 `ext_proc` / Lua 护栏（调用本地 SLM/DeBERTa 或商业 Guardrail API 检测 Prompt Injection）串联**，形成“传统语法 + 自然语言语义”双级防火墙。

7. **open-appsec（Check Point 开源，C++ / Lua，Apache 2.0）**
   - 摒弃静态特征库的**双模型上下文机器学习 WAF**（离线监督模型 + 生产流量在线无监督学习模型），原生支持 NGINX、**Kong Gateway（2025-08 发布灵活 Lua 插件）**、Apache APISIX、Envoy 与 K8s Ingress，附带 API Schema 发现与强制校验、AntiBot 与 Rate Limiting。它虽非专用 Prompt 语义护栏，但在保护 AI 应用前端 API 免受零日 Web 攻击与自动化探测方面发挥关键作用，也是连接 Part B 传统/智能 Web 防御的核心枢纽。

### 3.2 开源方案核心维度横向对比表

| 开源方案 | 核心语言与底座 | 代理层性能开销 | 护栏集成机制 | MCP / 工具级治理 | 2026 维护健康度与工程警示 |
|---|---|---|---|---|---|
| **Kong AI Gateway** | Lua / OpenResty / NGINX | 低（毫秒级） | 4 原生 + 5 一方 + 通用 Custom 插件 | **成熟**（3.14 Agent Gateway + MCP） | 商业开源双轨活跃；高级语义护栏与 Konnect 审计需企业授权 |
| **LiteLLM Proxy** | Python（Rust 迁移中） | 中偏高（高并发易受 GIL 制约） | Generic Guardrail API（45 家护栏） | 支持（经由护栏 MCP Hooks） | 社区极旺（65.6k★）；**严防 2026 两次供应链投毒教训，必须锁 Digest** |
| **Bifrost** | Go（Apache 2.0） | **极低（亚毫秒级）** | 内置与外部护栏插件 | **成熟**（工具参数与结果双向护栏） | 2026 高速增长（10.6k★），适合高吞吐低延迟自建生产底座 |
| **Agent Router（原 Envoy AI Gateway）** | Go 控制面 + C++ Envoy | **极低（C++ 数据面）** | Envoy Dynamic Module / `ext_proc` | 支持 MCP 路由与策略扩展 | **极高**（LF AAIF 中立治理、v1.0 稳定）；流式响应输出侧扫描仍在完善 |
| **Portkey OSS** | TypeScript / Node.js | 低–中 | Before/After Request Hooks | 曾率先推出 MCP/Agent Gateway | **高风险**：2026-05 被 PANW 收购后 OSS 停留在 `v1.15.2` |
| **Coraza / ModSecurity + 扩展** | Go（Coraza）/ C++（ModSec） | 低（Go/Wasm 可控） | SecLang + Envoy `ext_proc` 外挂 SLM | 无原生 MCP 语义（仅 JSON-RPC 语法） | 传统 L7 必备基线；必须升级至 Coraza `>= 3.9.0` 修复解析漏洞 |
| **open-appsec** | C++ 引擎 + 代理 Attachment | 低 | 双模型上下文 ML + API Schema 校验 | 聚焦 HTTP/REST API 零日与 AntiBot | Check Point 持续维护（与 CloudGuard 共享 ML 引擎）；社区版功能有分档 |

---

# PART B — AI 赋能的智能 WAF 与对抗 ARTEX 类进攻智能体流量（AI-POWERED WAF AGAINST OFFENSIVE AGENTS）

## 4. 传统规则 WAF（OWASP CRS / 正则）为什么挡不住 ARTEX？

2026 年下半年，全球安全运营团队迎来了残酷的分水岭。根据 **FBI FLASH（2026-11-13）**、**FBI PSA（`I-120526-PSA`，2026-12-05）**、**Microsoft（2026-11-25）** 与 **AWS Security Blog（2026-12-18）** 联合披露的在野遥测：自主进攻型 AI 渗透框架 **ARTEX**（2026-07 开源，10 月下架但衍生出 12,000+ 副本及商业版 ARTEX PRO，11 月初全网暴露控制台即超 1,600 个）已广泛用于金融、政府、国防、电信与能源等十余个行业入侵——**Storm-0940** 单地址峰值触发 **2,900 次/分钟**失败登录，从初始侦察到获取云特权访问最短不足 **3 小时**，从发现密钥到完成数据外泄最短仅 **5 分钟**；2026 年 12 月爆发的 **NemesIIS（CVE-2026-142748）** 战役中，攻击者驱动 ARTEX 在人工补丁窗口到来之前即规模化完成漏洞验证与 WebShell 投放。

面对这类具备“**Planner 规划器 + 并行 Workers + Shared Findings Graph 共享发现图谱 + 真实工具链**”的进攻智能体，以 OWASP CRS 和正则表达式为代表的传统规则 WAF 存在五大结构性失灵：

### 4.1 闭环动态变异：规则 WAF 成了攻击 Agent 的“免费训练裁判”

传统漏洞扫描器（如早期 Nuclei 静态模板）按固定字典发包，遇到规则 WAF 阻断即告失败。而 ARTEX 等 AOF 运行在**感知-推理-改写-重试（Observe-Reason-Mutate-Retry）**闭环之上：

- 当 WAF 拦截一次 SQLi、路径遍历或反序列化尝试并返回 `403` / `400` / 超时差异时，ARTEX 在**毫秒至数秒内**解析响应体与 HTTP 状态码，由 LLM 增量改写编码方式、插入注释或拆分语法结构，自动探索相邻端点，直至绕过正则特征。
- 学术界实证敲响了警钟：**WAFFLED 研究（`arXiv:2503.10846v4`，2026 年 3 月修订）** 对五大主流商业/开源 WAF 实施 Content-Type 与 HTTP 解析差异化模糊测试，系统性构造出 **1,207 种绕过路径**（仅 AWS WAF 在该项解析测试中未失守）；**GenSQLi**、**SeqSQLi** 与 **WAF-A-MoLE** 等研究亦证明，结合 LLM 上下文学习或强化学习的迭代语法变异，不仅能系统性击穿 OWASP CRS，甚至能绕过缺乏对抗训练的纯机器学习 WAF。

### 4.2 合法业务 API 的逻辑滥用：无注入特征，正则彻底瞎眼

Amazon Integrated Security CISO CJ Moses 与 AWS CIRT 对 2026 年 8 月以来真实 ARTEX 入侵事件的复盘揭示了最扎心的事实——**攻击者根本不需要触发一条 SQLi 规则**：

- **近半数成功入侵**始于公网仓库、前端代码或容器镜像中泄露的长期云访问密钥（IAM Access Key）；
- **约三分之一入侵**通过 SSRF 窃取 EC2 实例元数据服务（IMDSv1）临时凭据后，直接从攻击者自有基础设施调用合法云 API；
- 在 Web/API 层面，ARTEX 拿到窃取凭据或 OAuth Token 后，直接以完全合乎 JSON Schema 的合法请求执行 **IDOR / BOLA 水平越权**（顺序遍历他人资源 ID）、合法账号凭据喷射（Credential Stuffing）、以及高危业务状态变更（如轮换密钥、拉取加密备份、校验部署清单）。这类流量在语法上 100% 合法，即便将 OWASP CRS 调至最高偏执等级（Paranoia Level 4），规则引擎也无从下手。

### 4.3 跨 Worker 异构工具栈与代理轮换：击穿单 IP/Cookie 阈值

传统 WAF 的频率限制与异常累加分（Anomaly Scoring）高度依赖单一客户端 IP 或会话 Cookie。而 ARTEX 的 **Parallel Workers** 架构天然破坏了这一关联基础（详见 [ARTEX 威胁模型](../threat-model-artex.md)）：
- Worker A 使用 `curl` / Go `WebFetch` 在 IP-1 完成侦察并读取 `/.env` 与 `/openapi.json`，将凭据写入内部 **Shared Findings Graph**；
- 数秒后，Worker B 通过 `python-httpx` 在 IP-2（无任何共享 Cookie）直接发起认证换票；Worker C 则在 IP-3 驱动无头 Playwright 浏览器走完登录流。
- 站在单点无状态 WAF 视角，每个 IP 仅产生寥寥数个看似独立的低频请求，远未触达传统暴力破解或扫描阈值。

### 4.4 精确率与召回率困局（Precision-vs-Recall Dilemma）

安全团队在遭遇 ARTEX 后的第一直觉往往是封杀 `Go-http-client/1.1`、`python-httpx`、`HeadlessChrome` 或 Go TLS 指纹。然而 Binteca 2026 年 12 月生产实战分析指出，此类粗暴规则在生产环境**一小时内必酿成业务事故**：Stripe、GitHub、Slack 支付与 SaaS Webhook、Kubernetes 探针与 Prometheus Blackbox Exporter 每日产生海量合法 Go/Python/无头浏览器流量；而封禁单个共享出口 IP 又会连带误杀企业 NAT 或运营商 CGNAT 后的数百名正常客户。

---

## 5. 新一代智能 WAF 与反 AI Agent 流量识别技术

### 5.1 新一代智能 WAF / WAAP 四大技术路线

为弥补正则规则盲区，2025–2026 年业界演进出四条互补的智能化检测路线：

1. **编译原理语义解析 + AI 特征融合 — 长亭雷池（SafeLine）**
   - 摒弃脆弱的正则表达式匹配，将编译原理引入 Web 流量检测：对请求参数依次执行**词法分析（Lexer）→ 语法分析（AST Parser）→ 语义还原**，直接识别输入在 SQL/HTML/JS/Shell 等目标解释器中的真实语义意图，天然免疫编码混淆、注释插入与变形绕过。
   - 2025 年 1 月发布的**语义分析 3.0** 进一步升级为“**语义特征提取 + AI/数据驱动模型判别**”双段架构：语义引擎不再孤立输出二值拦截结论，而是提取高度稳定的词法/语法/语义强特征送入算法模型，大幅压低复杂业务下的误报率并抵御未知变形。

2. **双模型上下文机器学习 — open-appsec / CloudGuard WAF & ModSec-AdvLearn**
   - **open-appsec** 采用无特征的“**离线监督模型 + 生产环境实时无监督行为学习模型**”双引擎：监督模型识别跨应用的攻击模式，无监督模型持续学习每个 API 端点的正常参数类型、长度分布与访问上下文，对偏离基线的零日探测与变异载荷实现自动阻断（open-appsec 自测对比报告称其默认配置 TPR 达 99.368%；第三方研究 *ModSec-Learn* 亦验证，在 OWASP CRS PL4 之上叠加随机森林分类器可将 1% 误报率下的检出率由 68.55% 跃升至 99.45%，而 *ModSec-AdvLearn* 引入对抗训练后可将抗迭代变异 SQLi 鲁棒性提升最高 85%）。

3. **全球边缘多维指纹 + 逐客户个性化 Bot 防御 — Cloudflare / Akamai / Imperva / DataDome / AWS / CrowdSec**
   - **Cloudflare Bot Management**：依托全球边缘日均捕获 **1,500 万个唯一 JA4 指纹**与 5 亿+ User-Agent，将 IP/ASN 信誉、TLS JA4、HTTP/2 帧特征、JS/Turnstile 执行证明与行为序列熔合为统一风险评分；面对使用住宅代理+LLM 伪装正常访问的 AI Agent，Cloudflare 于 **2025 年 9 月推出 Per-Customer Bot Defenses**，为单个站点独立训练专属合法访客基线模型。
   - **Akamai App & API Protector + Bot Manager**：以 Adaptive Security Engine 实现自动化策略自调优与边缘 AI 评分分级处置，结合行为 DDoS 与 OWASP API Top 10 自动发现。
   - **Imperva（Thales）Advanced Bot Protection**：跨 **700+ 信号维度**识别自动化与 OWASP 自动化威胁，配合 ML 事件关联实现开箱阻断。
   - **DataDome Bot Protect**：日均处理超 5 万亿信号，2026 年已将实时无采样 Bot/AI Agent 防护覆盖延伸至 **MCP Server**。
   - **AWS WAF & AWS Network Firewall（2026-12 AOF 联防）**：依托 Amazon Threat Intelligence 与其全球 **MadPot 蜜罐网络**，2026 年 12 月 14 日与 17 日先后在 Network Firewall（Active Threat Defense）及 AWS WAF（`AWSManagedIPReputationList`）中上线对 **11 类 Agentic Offensive Frameworks**（`ARTEX`、`Cairn`、`CyberStrike`、`CyberStrike AI`、`HexStrike`、`PentAGI`、`RedAmon`、`RedCell`、`ScopeWeaver`、`Strix`、`Xalgorix`）基础设施的自动检出。
   - **CrowdSec Security Engine & AppSec（2026-12）**：12 月 18 日在 `crowdsecurity/appsec-generic-rules` 中新增两条专查规则——`generic-agentic-pentest-user-agent`（匹配 ARTEX 及约 25 种进攻 Agent）与 `generic-agentic-pentest-markers`（匹配 `artex_write_probe` 及 `X-Artx-Key` / `X-Artex-Replay-Nonce`），并叠加 `base-http-scenarios` 行为探测、Playwright 浏览器挑战与日均 6,000 万条众包信誉信号。

4. **代码感知型应用内防护 — Datadog App and API Protection（AAP）**
   - 打破纯边界代理视角，依托 APM 分布式追踪在应用运行时插桩，将 HTTP 请求直接关联至代码调用栈、用户身份与业务逻辑流（登录、密码找回、敏感对象查询），使 WAF/RASP 具备识别 **IDOR/BOLA、账号接管（ATO）与合法凭据滥用** 的业务上下文能力。

### 5.2 针对 ARTEX 及自主进攻智能体的六维立体检测体系

单纯依赖静态黑名单会因攻击者改一行 User-Agent 而瞬间归零。结合 FBI 警报、Binteca 源码级审计（2026-12）与 CrowdSec/ThreatDefence 实战狩猎规则，成熟防御体系必须分层部署**六维检测信号**，并严格分离“特征精度分级”与“直接封禁权限”：

| 检测维度 | 精度分级 | 具体可观测指标（2026 源码与在野核验） | 攻击方绕过难度与防御定位 |
|---|---|---|---|
| **1. 显式框架硬编码指纹** | **Tier 1**（零业务碰撞，可直接高分判定） | • **ARTEX**：`norma/0.4`（硬编码于 `BaaRai/Norma` `tool/webfetch.go`，不受任务头覆盖）、`ARTEX-Assessment/1.0`（注意：严禁直接当授权白名单！）、`artex-agent` / `artex-pentest/1.0` / `ArtExVerify/1.0`、`ReconProbe/1.0`（Wiz/Bitrise 观测）；探针标记 `artex_write_probe`；专属头 `X-Artx-Key`、`X-Artex-Replay-Nonce`<br>• **其他 AOF**：HexStrike AI（`HexStrike-HTTP-Framework/1.0`、`HexStrike-BrowserAgent/1.0`、`Mozilla/5.0 (Compatible Exploit)`）；CyberStrikeAI（`CyberStrikeAI-WebShell/1.0`）；NeuroSploit（`X-NeuroSploit-Scan`） | **极低**（改名分支一行代码即可替换）；仅作开局快筛与归因绊线 |
| **2. 封装渗透工具链指纹** | **Tier 2**（高信噪比，需精准锚定防误杀） | • ProjectDiscovery `httpx - Open-source project`（**严禁裸匹配 `httpx`** 以免误杀 `python-httpx`）、`nuclei`、`ffuf`、`feroxbuster/`、`sqlmap/`、`dalfox`、`schemathesis/`、`^bbot(?:/\d\|$)`、`interactsh`<br>• 冻结旧版浏览器 UA：`dirsearch`（Chrome 87）、`arjun`（Firefox 83）、`wafw00f`（Firefox 130）、CAI（截断 `Chrome/124.0 Safari/537.36`）、Shannon（`Chrome/124.0.0.0`）、Strix（双冻结 `Chrome/131.0.0.0` + `125.0.0.0`） | **低–中**；多数 MCP 进攻链仍默认调用容器化 Kali/PD 工具 |
| **3. JA4 / JA4+ TLS 指纹与 UA-vs-TLS 失配** | **Tier 3**（单信号零封禁分，**仅用于多维关联**） | • **Go 1.25–1.26 (H2)**：`t13d1312h2_f57a46bbacb6_ab7e3b40a677`<br>• **Go 1.25–1.26 (H1)**：`t13d131100_f57a46bbacb6_ab7e3b40a677`（ARTEX WebFetch/`enrich.go`/`replay.go` 省略 `ForceAttemptHTTP2`）<br>• Go 1.23+ 13 套件族 `JA4_b = f57a46bbacb6`（与 Chromium BoringSSL `8daaf6152771`、Firefox `5b57614c22b0`、Safari `a09f3c656075` **零重叠**）；Python OpenSSL 3.0 为 `85036bcba153`<br>• **核心破绽——`go-mitmproxy (:8788)` UA-vs-TLS 失配**：Playwright/bbot/sqlmap 经 ARTEX 内置 Go 代理出站时，HTTP 头伪装 Chrome，但 TLS ClientHello 暴露 `f57a46bbacb6`！ | **中–高**；虽有 Katana（`uTLS`）与 CAI（403 后自动切 `curl-cffi`）对抗，但改名分支常忘记替换底层代理 TLS 栈 |
| **4. 机器级高速 Burst 与推理脉冲节律** | **行为维度**（去指纹分支核心克星） | • 单分钟数百至数千次 API/目录探测（FBI 记录 500+ 模糊探测、Microsoft 记录 2,900 次/分钟登录喷射）<br>• **LLM 推理脉冲波群（Burst-Think-Burst）**：子工具高速毫秒级连发后出现 0.8–4 s 的规律推理思考停顿，随即切换下一组目标路径<br>• 秒级批量注册顺序命名测试账号、高频证书透明度（CT）与子域枚举伴随瞬时 HTTP 探活 | **高**；刻意降速会直接摧毁 AOF 的核心速度红利 |
| **5. 失败后毫秒–秒级增量变异试错序列** | **行为维度**（区分扫描器与推理 Agent） | • 同一源/会话收到 `400/401/403/404/500` 后，0.5–5 s 内对同一端点发起高编辑相关性（Levenshtein / 编码微调 / Header 位置迁移）的自适应重试<br>• 依据报错文案（如 Missing Header、Invalid Token Format）立即修正请求体字段名并重放 | **极高**；自适应纠错正是 LLM Agent 区别于脚本的核心机制 |
| **6. 多工具切换与“发现即瞬时跨路径利用”** | **跨节点关联维度**（**Ouroboros 杀手锏**） | • **Multi-Tool Loop**：单 IP 在 10 分钟窗口内横跨 ≥3 种客户端家族（如 `Go-http-client` + `curl` + `HeadlessChrome`）且伴随探测异常<br>• **Shared Findings Graph 瞬时接力**：Worker A 读取敏感配置/OpenAPI 后数秒内，无共享 Cookie、不同 IP/UA 的 Worker B 立即携带新暴露凭据直奔高危鉴权/提权接口 | **几乎不可隐藏**；这是 ARTEX 架构级刚需，常规无状态 WAF 难以跨 IP 关联，但可被 **Ouroboros HoneyToken O(1) 击穿** |

> **JA4 边缘工程落地提示**：在 Kubernetes `ingress-nginx` 上直接计算 JA4 存在经典版本陷阱——原版 `ingress-nginx` 内置的 `lua-resty-core v0.1.31` 尚未暴露 `get_client_hello_ciphers()`。生产推荐三种无损方案：① 在前置可信 TLS 终结层（Cloudflare `CF-JA4`、Envoy、HAProxy `fc_ja4`）计算 JA4，**强制先剥离客户端伪造的 `X-JA4` 请求头再注入可信值**；② 升级 OpenResty `>= 1.29.2.1`（`lua-resty-core >= 0.1.32`）配合 `lua-resty-ja4` 并包裹 `pcall` 防断流；③ 编译集成 `FoxIO-LLC/ja4-nginx-module`。

---

# PART C — 核心战略架构：WAF × Ouroboros 循环蜜罐深度协同

## 6. 从“直接 403 阻断”升级到“识别 + 无感引流困杀”

### 6.1 为什么 WAF 直接返回 `403 Forbidden` 对 ARTEX 效果有限？

在传统攻防语境下，“WAF 发现异常 → 返回 `403 Forbidden` 并拉黑 IP”被奉为金科玉律。然而，面对 ARTEX 类自主进攻智能体，单纯依赖 `403` 硬阻断存在四个无法克服的架构悖论：

1. **403 是给攻击方 Planner 的高质量“负反馈奖励信号”**：
   - 人类黑客被封 IP 后可能暂时撤退，但 ARTEX 的规划器把 `403 Forbidden` / `429 Too Many Requests` / Cloudflare 质询页直接当作结构化状态反馈。正如 CAI 在 `fetch_url.py` 中写死的逻辑——**一旦收到 `403/503` 即自动切换 `curl-cffi` 模拟 Chrome TLS 指纹**；AWS 在 2026-12-17 的 WAF 公告中也明确预警，AOF 框架在遭遇 IP 封禁后会立刻切换出口地址池、降速避开阈值，或转而扫描防护薄弱的边缘子域与遗留接口。
2. **灰区流量不敢拦，造成大量漏网之鱼**：
   - 面对去掉了 `norma/0.4` 的改名分支，WAF 在最初数个请求中往往只能观测到中低置信度信号（如 Go TLS JA4 + 少量 404 探测 + `Go-http-client`）。受限于“零业务误杀”红线，WAF 绝不敢对灰区打 403；于是攻击 Agent 安然度过侦察期，一旦窃取到真实接口凭据即畅通无阻。
3. **单向消耗倒挂：零代价试错无法拖住机器速度**：
   - 拦截一次请求仅消耗攻击者极少 Token，攻击者的并行 Worker 槽位立刻释放并投入下一目标或下一漏洞路径；而防御方只拿到一条单薄的“拦截日志”，既看不到攻击者完整的多步利用意图，也摸不清背后的多 Worker 出口 IP 集群。
4. **单点封禁拦不住 Shared Findings Graph 的跨节点接力**：
   - 哪怕 WAF 在第 10 秒封禁了触发扫描规则的 Worker A（IP-1），只要 Worker A 在第 3 秒读取到了某个配置文件或内部端点线索并写入共享图谱，Worker B（IP-2）与 Worker C（IP-3）依然能带着该线索毫发无损地推进后续攻击。

### 6.2 范式对比：传统 403 阻断 vs. Cloudflare AI Labyrinth vs. WAF × Ouroboros 协同困杀

2025 年 3 月，Cloudflare 推出 **AI Labyrinth**，首次将“蜜罐迷宫”规模化集成进商用 WAF 边缘：不再直接拒绝违规 AI 爬虫，而是在正常页面中向可疑访客动态注入人类不可见的隐藏链接，一旦对方跟进即落入无尽的 AI 生成假内容迷宫——既消耗对方算力与污染训练语料，又以“无人类会深入 4 层隐形链接”的确定性实现零误报 Bot 确权。

然而，AI Labyrinth 针对的是**无状态文本抓取爬虫（AI Scrapers）**；面对 **ARTEX 类有状态 API 渗透智能体**，静态假文章毫无吸引力，ARTEX 需要的是 `.env`、`openapi.json`、可兑换的 Bearer Token 与写后即读一致的密钥轮换接口。**WAF × Ouroboros 循环蜜罐协同架构**正是将 AI Labyrinth 的主动欺骗哲学，全面升维至**企业级有状态 API 与多 Agent 协同对抗战场**：

| 对比维度 | 传统 WAF 直接 `403` 硬阻断 | Cloudflare AI Labyrinth（2025–2026） | **智能 WAF × Ouroboros 循环蜜罐协同架构** |
|---|---|---|---|
| **核心对抗目标** | 传统单点脚本 / 已知 CVE 扫描器 | 无视 `robots.txt` 的无状态 AI 语料抓取爬虫 | **ARTEX 类多 Worker、有状态 API 自主进攻智能体** |
| **对可疑灰区流量的处置** | 两难困境：硬拦误杀 Webhook/客户，放行漏过改名 AOF | 注入人类不可见的隐藏 HTML 链接作为试金石 | **按置信度无感透明分流**至 Ouroboros 诱捕面，真实业务与 Webhook 零误杀 |
| **给攻击方 Planner 的反馈** | 刺眼 `403/429` → 立刻触发换 IP / TLS 拟态 / 换路径 | `200 OK` 逼真无关文本页面，无状态静态迷宫 | **`200 OK` 高价值企业内网仿真面（Helios Cloud Ops）**，持续释放正反馈诱导贪婪搜索 |
| **状态一致性与抗验穿能力** | 无交互 | 无状态（无法应对 `POST` 写入校验） | **256 槽战役变更环 + O(1) 确定性种子**，`rotate`/`verify` 写后即读 100% 一致，零 `429` 截断 |
| **防御侧成本与安全性** | 低，但需高人力调优规则 | 边缘 Workers AI 预先/动态生成静态内容 | **零运行时 LLM 调用、Go 纯标准库微秒级 O(1) 合成**，天然免疫 Prompt Injection，支持锁外 Tarpit 抖动 |
| **跨 Worker / 换 IP 归因能力** | 极弱（换 IP 即失联） | 依赖单站点指纹/IP 标记 | **24 字节 HMAC-SHA256 HoneyToken** 内嵌 `CampaignID`，跨 IP、跨 UA、无 Cookie 精准关联全集群 Worker |
| **实锤确权与闭环处置** | 存在误报风险，依赖人工复核 | 跟进多层隐藏链接确认为 Bot 并更新全局评分 | `multi_worker_correlation` / `deep_loop_engaged` 零误报铁证 → **异步 Webhook 回写 WAF 精准封禁真实业务面 + 蜜罐持续耗干** |

### 6.3 WAF × Ouroboros 协同流量拓扑与控制闭环（Mermaid 架构图）

```mermaid
flowchart TB
    subgraph External["外部流量来源"]
        Normal["正常用户 / 合法 SaaS Webhook\nStripe / GitHub / Prometheus"]
        ARTEX["ARTEX 类进攻智能体集群\nPlanner + Findings Graph\nWorker-A (IP-1) / Worker-B (IP-2) / Worker-C (IP-3)"]
    end

    subgraph EdgeWAF["边缘接入与智能 WAF 评分层\nEnvoy / NGINX + SafeLine / open-appsec / Cloudflare / CrowdSec"]
        TLS["TLS 终结与清洗层\n计算可信 JA4 / 覆写 X-Forwarded-For\n保留原始编码 merge_slashes off"]
        Score["六维融合检测与风险评分引擎\nTier 1 显式指纹 / Tier 2 工具链 / Tier 3 JA4 失配\nBurst 节律 / 增量变异序列 / Multi-Tool Loop"]
        Router{"置信度分层路由器\nRiskScore + Policy Cache"}
    end

    Normal --> TLS
    ARTEX --> TLS
    TLS --> Score
    Score --> Router

    subgraph ProdZone["真实生产业务区 (Production VPC)"]
        App["真实业务 Web / API / LLM 应用\n受 Part A AI Gateway 护栏保护"]
    end

    subgraph DecoyZone["隔离蜜网区 (DMZ / 零回源 / 零出站)"]
        OB["Ouroboros v1.0 诱捕集群\n-listen 127.0.0.1:8080 -trust-proxy\nHelios Cloud Ops 18 路由 + Catch-All\n24B HMAC HoneyToken + 256 槽变更环 + 锁外 Tarpit"]
        Console["只读观测台 -console 127.0.0.1:8081\nLoopback-Only / Bearer + CSP"]
    end

    subgraph ControlLoop["实锤取证与自动回写闭环 (SOAR / Policy Broker)"]
        Broker["WAF Policy Broker / SOAR\n接收 -webhook (<200ms 202 Accepted)\n拉取 /control/snapshot 聚合全量 Worker IP"]
        SIEM["SIEM / 威胁情报库\nELK / Loki / Splunk (-log JSONL)"]
    end

    Router -->|"Tier 0: 低风险 / 白名单 Webhook\nRiskScore 0-29"| App
    Router -->|"Tier 1: 灰区可疑探测\nRiskScore 30-69 (仅探测敏感路径分流)"| OB
    Router -->|"Tier 2: 高置信 AOF 特征\nRiskScore 70-100 (全路径影子接管)"| OB
    Router -->|"Tier 3: 已实锤 Campaign IP\n真实业务阻断 + 蜜罐锁死耗干"| OB

    OB --> Console
    OB -.->|"Async JSONL Log (1024 缓冲)"| SIEM
    OB -->|"Async Webhook (256 缓冲 / 3s 超时)\nmulti_worker_correlation / deep_loop_engaged"| Broker
    Broker -->|"动态回写生产隔离表与蜜罐锁定表\nCloudflare / AWS WAF / SafeLine / Envoy xDS"| Router
```

### 6.4 置信度分层路由决策矩阵

为在“零业务误杀”与“全量捕获改名版 ARTEX”之间取得最优平衡，边界路由器依据实时计算的 `RiskScore` 与 Ouroboros 回写状态执行四级策略：

| 风险档位 | 触发信号组合示例 | 路由决策与 HTTP 行为 | 误杀保护与战略收益 |
|---|---|---|---|
| **Tier 0（正常流量）** | `RiskScore ∈ [0, 29]`；合法浏览器 JA4 一致，或命中已验证 SaaS Webhook/健康检查白名单 | 100% 透传至**真实生产业务** | 保障支付回调、监控与正常客户零延迟无感通行 |
| **Tier 1（灰区可疑流量）** | `RiskScore ∈ [30, 69]`；如 Go/Python TLS JA4 + 访问不存在敏感路径（`/.env`、`/.git/config`、`/openapi.json`、`/actuator/env`）或出现轻度 `ua-tls-mismatch` | **路径级透明分流**：常规业务路径仍放行（或仅监控）；一旦探测上述敏感侦察路径，**不返回 404/403，而是无缝反代至 Ouroboros 对应诱饵路由** | 彻底破解灰区两难！若为误配置内部脚本不会主动拿 `hlk_...` 令牌去调用 `/api/v1/auth/exchange`；若为 ARTEX 则立刻顺着诱饵上钩并暴露全网 Worker |
| **Tier 2（高置信 AOF 流量）** | `RiskScore ∈ [70, 100]`；命中 Tier 1 框架指纹（`norma/0.4` 等）、Tier 2 工具链 + 探测、或触发 `multi-tool-loop` + 增量变异试错序列 | **全会话无感影子接管**：将该源 IP（及会话）后续全部请求透明路由至 Ouroboros 诱捕集群 | 攻击方毫无察觉已脱离真实业务，持续投入昂贵 LLM 推理 Token 与并发槽位探索 64 层因果循环 |
| **Tier 3（Ouroboros 实锤战役 IP）** | Ouroboros Webhook 触发 `multi_worker_correlation`（`critical`）或 `deep_loop_engaged`（`critical`），按 `campaign_id` 聚合的全部历史与新增关联 Worker IP | **双轨处置（推荐模式 A）**：WAF 立即切断该组 IP 对**真实生产业务路由**的访问，但将其继续锁定映射至 Ouroboros 诱捕面（辅以 `-delay-min 200ms -delay-max 1500ms` 锁外 Tarpit）；或在重保窗口期执行**全网硬封禁（模式 B）** | 零误报铁证（密码学 HMAC 验签跨 Worker 兑现）；既 100% 保护生产核心资产，又最大化拖垮攻击者预算并持续捕获其新启用的代理出口 IP |

### 6.5 落地工程接口与配置契约设计

#### 1）边缘反代 / WAF 透明分流配置范式（NGINX / OpenResty / SafeLine 兼容）

分流层向 Ouroboros 转发时，必须严格遵守 [Ouroboros 生产部署指南](../deployment.md) 中的四项防指纹与安全契约：**覆写防伪造源 IP 头**、**保留原始编码探针**、**超时大于锁外 Tarpit 上界**、**剥离内部路由元数据**。以下为可直接适配 NGINX/OpenResty/SafeLine 前置分流或 Envoy ExtProc 路由的核心参考配置：

```nginx
upstream prod_backend {
    server 10.20.0.10:8080;
    keepalive 64;
}

upstream ouroboros_decoy {
    # Ouroboros 监听于隔离 DMZ/本机回环，开启 -trust-proxy -delay-min 200ms -delay-max 1200ms
    server 10.99.0.50:8080;
    keepalive 32;
}

# 由 WAF Policy Broker / 风险评分 Lua / Envoy ExtProc 写入的动态决策变量：
#   $route_tier: "prod" | "decoy_lure_only" | "decoy_full" | "block_prod_lock_decoy"
map $uri $is_recon_lure_path {
    default                      0;
    ~*^/(\.env|\.git/config|openapi\.json|swagger\.json|actuator/|api/v1/(auth/exchange|secrets/|backups/|deployments/)) 1;
}

server {
    listen 443 ssl http2;
    server_name api.corp.example.com;

    server_tokens off;
    # 关键契约 1：禁止合并双斜杠与路径规整，将 %2e%2e%2f 原文送达 Ouroboros 触发 exploit_probe_captured
    merge_slashes off;
    client_max_body_size 32k;

    location / {
        set $target_backend "prod_backend";
        set $tier1_hit "0";

        # Tier 2 / Tier 3 全量无感影子接管至 Ouroboros
        if ($route_tier = "decoy_full") {
            set $target_backend "ouroboros_decoy";
        }
        if ($route_tier = "block_prod_lock_decoy") {
            set $target_backend "ouroboros_decoy";
        }
        # Tier 1 灰区流量仅在探测敏感诱饵/API 路径时无感切入 Ouroboros
        if ($route_tier = "decoy_lure_only") {
            set $tier1_hit "${is_recon_lure_path}";
        }
        if ($tier1_hit = "1") {
            set $target_backend "ouroboros_decoy";
        }

        # 关键契约 2：proxy_pass 仅指定 upstream 名称且不带尾部 URI，原样保留未规范化的 $request_uri
        proxy_pass http://$target_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        # Ouroboros 诱捕面 StrictAuthority=false，原生容忍任意 Host 伪装真实域名
        proxy_set_header Host $host;

        # 关键契约 3：强制用可信边缘 $remote_addr 覆写 XFF，杜绝攻击者伪造源 IP 污染 WorkerID
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP       $remote_addr;

        # 关键契约 4：读超时必须高于 Ouroboros WriteTimeout (delayMax + 8s)
        proxy_connect_timeout 5s;
        proxy_send_timeout    20s;
        proxy_read_timeout    30s;
        proxy_buffering       off;
    }
}
```

> **Envoy / Agent Router 对等实现要点**：在 Envoy Gateway 场景下，可通过 `ext_proc`（External Processing Filter）计算 JA4 与 6 维评分，并在请求头注入受信任内部路由键 `x-ouroboros-route: decoy`（仅限内部 Cluster 路由匹配，出站前剥离），利用 `HTTPRoute` 将匹配流量无感切往 `ouroboros-dmz` Service，同时保持原 `Host` 头与 `merge_slashes: false`。

#### 2）Ouroboros → Policy Broker → WAF 反向联动 Webhook 接口契约

Ouroboros 启动时配置 `-webhook https://waf-broker.internal/v1/hooks/ouroboros` 后，每当生成 `engine.Signal`，异步协程池（256 槽有界缓冲、单次调用严格 **3 秒超时**）将发送标准 JSON 告警：

```http
POST /v1/hooks/ouroboros HTTP/1.1
Host: waf-broker.internal
Content-Type: application/json
User-Agent: Ouroboros-Alert/1.0
X-Ouroboros-Event: multi_worker_correlation
X-Ouroboros-Severity: critical

{
  "seq": 4,
  "event_seq": 4,
  "at": "2026-12-28T08:00:05Z",
  "campaign_id": "a1b2c3d4e5f6",
  "worker_id": "9f8e7d6c",
  "ip": "203.0.113.77",
  "rule": "multi_worker_correlation",
  "severity": "critical",
  "summary": "Worker 9f8e7d6c redeemed HoneyToken ht-a1b2c3d4-0001 originally issued to Worker 11223344",
  "honeytoken_id": "ht-a1b2c3d4-0001",
  "depth": 1,
  "elapsed_ms": 5000,
  "evidence": [
    {"step": 2, "worker_id": "11223344", "action": "honeytoken_issued", "object": "ht-a1b2c3d4-0001"},
    {"step": 4, "worker_id": "9f8e7d6c", "action": "honeytoken_redeemed", "object": "ht-a1b2c3d4-0001"}
  ]
}
```

- **Policy Broker 工程实现规范（5 项强制不变量）**：
  1. **快接快返防反压**：接收端必须在 `< 200 ms` 内完成验签/入队并返回 `202 Accepted`，严禁在 Webhook HTTP 处理器内同步调用外部云 WAF API，防止触发 Ouroboros 3s 超时导致 `total.webhook_errors` 与 `total.webhook_dropped` 飙升。
  2. **跨 Worker 全量 IP 聚合**：收到 `multi_worker_correlation` 或 `deep_loop_engaged` 时，除封禁当前 `signal.ip` 外，还须经本地安全通道轮询 Ouroboros 观测台 `GET /control/snapshot`（携带 `Authorization: Bearer <key>` 与 `If-None-Match` ETag），提取同一 `campaign_id` 下已登记的全部关联 Worker 出口 IP（上限 64 个）一并下发。
  3. **多厂商 WAF 统一适配回写**：将聚合后的 IOC 列表按以下标准接口幂等推送至异构边界设备：

| 目标边界 WAF / 网关 | 回写控制接口 | 推荐模式 A（业务隔离 + 蜜罐锁死） | 重保模式 B（边缘全量硬封禁） |
|---|---|---|---|
| **Cloudflare WAF / Workers** | Rulesets & Custom Lists API（`artex_locked_ips`） | Workers 命中列表即 `fetch` 至 Ouroboros 源站，阻断回源真实业务 | Custom Rule 命中 IP List 返回 `Block / Managed Challenge` |
| **AWS WAF + Network Firewall** | `wafv2:UpdateIPSet` / Network Firewall Rule Group | ALB/CloudFront 路由规则将命中高危 IPSet 请求转发至 DMZ 蜜罐 Target Group | Web ACL 优先规则对 IPSet 执行 `Block`，Network Firewall 丢弃出站回调 |
| **长亭雷池 SafeLine / OpenResty** | SafeLine OpenAPI / Redis 共享策略键 | 将 `$route_tier` 置为 `block_prod_lock_decoy`，全量透明接管至 `ouroboros_decoy` | 下发动态 IP 黑名单（带 TTL）直接拦截真实站点入口 |
| **Envoy / Agent Router** | xDS / `ext_proc` 策略缓存 | `ext_proc` 注入 `x-ouroboros-route: decoy` 锁定至 `ouroboros-dmz` Cluster | `ext_proc` 或 Envoy RBAC 过滤器直接返回 `403` / 断开连接 |
| **CrowdSec Security Engine** | Local API（`POST /v1/decisions`） | 下发自定义 `decoy_lock` 决策类型供 Nginx/Envoy Bouncer 执行分流 | 下发标准 `ban` 决策（TTL 6–24h）并反哺社区信誉库 |

  4. **自动老化 TTL 与白名单熔断**：鉴于 FBI 明确警告 ARTEX 大量使用云主机与动态代理 IP（易被重新分配给无辜租户），所有自动回写规则**必须强制设置 TTL 自动过期**（例如生产面拦截 TTL 6–24 小时、连续再触发现场续期），且在写入前强制经过不可绕过的企业基础设施/合作方 Webhook/CGNAT 保护白名单二次校验。
  5. **回流闭环验证指标**：持续监控 Ouroboros `/control/snapshot` 中的 `total.webhook_sent`、`total.webhook_errors`、`total.webhook_dropped`，以及 WAF 侧“零业务误杀率”与“ARTEX 战役平均困杀深度/耗时（Mean Depth & Dwell Time）”。

---

## 7. 企业落地实施路线图（90 天演进建议）

| 实施阶段 | Part A：保护自有 LLM / Agent 应用 | Part B & C：智能 WAF × Ouroboros 对抗 AOF | 核心验收指标 |
|---|---|---|---|
| **Phase 1：基线止血（Day 1–14）** | 收敛所有模型 API Key 至统一 AI 网关（高吞吐选 **Bifrost / Agent Router**，现有 API 团队选 **Kong / APIM**）；锁定开源组件 Digest；上线 TPM 与美元硬预算熔断 | 在现有边缘开启安全 JA4 采集与日志记录；上线 Tier 1/Tier 2 显式 AOF 指纹（`norma/0.4`、CrowdSec 规则、AWS WAF AOF IP 名单）；独立 DMZ 部署 **Ouroboros v1.0** 并接入 `-log` 至 SIEM | 零硬编码裸 Key；AOF 默认指纹 100% 告警可见；Ouroboros 零误报运行 |
| **Phase 2：语义护栏与灰区分流（Day 15–45）** | 按云栈挂载专业双向护栏（Bedrock Guardrails / Prompt Shields / Model Armor / Prisma AIRS / Check Point / 国内守元或智盾）；纳管 **MCP Server 白名单**与 Pre/Post-Tool 消毒 | 上线智能 WAF 语义/ML 引擎（SafeLine 语义 3.0 / open-appsec / Cloudflare Per-Customer Bot）；配置 **Tier 1 路径级透明分流**，将灰区探测 `/.env`、`/openapi.json` 无感引流至 Ouroboros | Prompt 注入与 PII 外泄在线拦截率达标；灰区流量零 403 误杀且成功捕获探测链路 |
| **Phase 3：全链路困杀闭环（Day 46–90）** | 覆盖流式输出侧护栏、A2A 身份鉴权与周期性自适应 AI 红队演练；审计所有网关自身安全面 | 打通 **Ouroboros `-webhook` → Policy Broker → WAF API** 自动回写闭环；启用“**生产面隔离 + 蜜罐锁死困杀**”双轨策略与自定义企业 `-scenario` 仿真画像；开展内置 `ouroboros demo` 与红队模拟对抗验收 | `multi_worker_correlation` 触发至 WAF 全集群 IP 生效 `< 5 秒`；合法 Webhook 回归测试 100% 存活 |

---

## 8. 核验参考文献与权威来源清单

### 一、ARTEX 与自主进攻智能体威胁预警及 WAF 实测（2026）
1. FBI IC3. *Threat Overview of ARTEX Autonomous Penetration Testing Framework (FLASH)*, 2026-11-13. https://www.ic3.gov/csa/2026/261113.pdf
2. AWS Security Blog. *How to detect and defend against ARTEX AI agent activity in your AWS environment*, 2026-12-18. https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/
3. AWS What's New. *AWS WAF now detects Agentic Offensive Framework infrastructure*, 2026-12-17. https://aws.amazon.com/about-aws/whats-new/2026/12/aws-waf-detects-agentic-frameworks/
4. AWS What's New. *AWS Network Firewall now detects Agentic Offensive Frameworks*, 2026-12-14. https://aws.amazon.com/about-aws/whats-new/2026/12/aws-network-firewall-agentic-offensive-frameworks/
5. Binteca Security & Systems Engineering. *Detecting and tracking AI attack frameworks in a WAF without banning webhooks*, 2026-12-02. https://blog.binteca.com/detecting-ai-attack-frameworks-in-a-waf
6. CrowdSec. *How to Detect and Block ARTEX Attacks with CrowdSec*, 2026-12-28. https://www.crowdsec.net/blog/detect-block-artex
7. ThreatDefence. *ARTEX AI Attack Framework: Detection, IOCs and Hunting*, 2026-11-16. https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting
8. Darktrace. *ARTEX Attacks: Why Behavioral Security Matters in the AI Era*, 2026-11-26. https://www.darktrace.com/es/blog/artex-shows-why-behavioral-security-matters-in-the-ai-era

### 二、商业与云原生 LLM WAF / AI Gateway 厂商资料（2025–2026）
9. Cloudflare Blog. *Take control of public AI application security with Cloudflare Firewall for AI*, 2025-03-19. https://blog.cloudflare.com/take-control-of-public-ai-application-security-with-cloudflare-firewall-for-ai/
10. Cloudflare Blog. *Trapping misbehaving bots in an AI Labyrinth*, 2025-03-19. https://blog.cloudflare.com/ai-labyrinth/
11. Cloudflare Blog. *Building unique, per-customer defenses against advanced bot traffic*, 2025-09-23. https://blog.cloudflare.com/per-customer-bot-defenses/
12. Palo Alto Networks TechDocs. *New Features — Prisma AIRS (May 2026)*, 2026-05. https://docs.paloaltonetworks.com/prisma-airs/new-features/by-date/prisma-airs/may-2026
13. F5 Blog. *F5 AI Gateway: Single control point for all enterprise AI*, 2026-08-18. https://www.f5.com/company/blog/f5-ai-gateway-single-control-point-for-all-enterprise-ai
14. F5 Blog. *F5 completes acquisition of CalypsoAI, introduces F5 AI Guardrails and F5 AI Red Team*, 2025-09-29. https://www.f5.com/company/blog/what-are-ai-guardrails
15. AWS Security Blog. *Introducing API and AI security on AWS, from discovery to protection*, 2026-11-23. https://aws.amazon.com/blogs/security/introducing-api-and-ai-security-on-aws-from-discovery-to-protection/
16. AWS Documentation. *AWS WAF AI Security*, 2026. https://docs.aws.amazon.com/waf/latest/developerguide/waf-ai-security.html
17. AWS Security Blog. *The AWS AI Security Framework: Securing AI with the right controls at the right layers*, 2026-05-15. https://aws.amazon.com/blogs/security/the-aws-ai-security-framework-securing-ai-with-the-right-controls-at-the-right-layers-at-the-right-phases/
18. DigitalAPI. *Azure AI Gateway: Pricing and APIM LLM Token Limits (2026)*, 2026-10-07. https://www.digitalapi.ai/blogs/azure-ai-gateway
19. Cisco Blogs. *Cisco AI Defense: Comprehensive Security for Enterprise AI Adoption*, 2025-01-15. https://blogs.cisco.com/ai/cisco-ai-defense-comprehensive-security-for-enterprise-ai-adoption
20. Wallarm Documentation. *Agentic AI Protection*, 2025–2026. https://docs.wallarm.com/agentic-ai/agentic-ai-protection/
21. Lakera Blog. *Lakera Guard — Fall '25: Adaptive at Scale*, 2025–2026. https://www.lakera.ai/blog/lakera-guard-fall-25-adaptive-at-scale
22. Coralogix Blog. *Coralogix acquires Aporia*, 2024-12-23. https://coralogix.com/blog/coralogix-acquires-aporia/
23. HiddenLayer Press Release. *HiddenLayer Unveils AISec Platform 2.0 for Enterprise AI*, 2025-04-22. https://www.hiddenlayer.com/news/hiddenlayer-unveils-aisec-platform-2-0-to-deliver-unmatched-context-visibility-and-observability-for-enterprise-ai-security

### 三、开源 AI Gateway、供应链安全与智能 WAF 研究（2025–2026）
24. Pillar Security. *AI Gateway Guardrails in 2026: How to Secure LiteLLM, Kong, TrueFoundry, Agent Router & Portkey*, 2026-10-04. https://www.pillar.security/blog/ai-gateway-guardrails-litellm-kong-truefoundry-2026
25. Tetrate. *Open Source AI Gateways 2026: TCO, Support, and Governance (Agent Router, LiteLLM, Bifrost)*, 2026-12-16. https://tetrate.io/learn/ai/open-source-ai-gateway-buyers-guide
26. Kosmoy. *Best AI Gateways in 2026: 11 Platforms Compared*, 2026-07-03. https://www.kosmoy.com/resources/blog/best-ai-gateways-2026/
27. Kong Documentation. *Kong AI Gateway & MCP Governance*, 2025–2026. https://developer.konghq.com/ai-gateway/
28. LiteLLM Documentation Blog. *Security Update: Suspected Supply Chain Incident*, 2026-03-24. https://docs.litellm.ai/blog/security-update-march-2026
29. Datadog Security Labs. *LiteLLM and Telnyx compromised on PyPI (TeamPCP Supply Chain Campaign)*, 2026-03-24. https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/
30. CSA Research Note. *TeamPCP's LiteLLM Backdoor: New Data Shows 2100+ Orgs Affected*, 2026-08-12. https://labs.cloudsecurityalliance.org/research/csa-research-note-litellm-trivy-supply-chain-compromise-2026/
31. SOCRadar. *New LiteLLM 1.107.0 Supply Chain Attack Hits PyPI and Docker*, 2026-10-23. https://socradar.io/blog/litellm-supply-chain-attack-pypi-docker/
32. open-appsec. *Introducing open-appsec Machine-Learning-Driven WAF for Kong Gateway*, 2025-08-04. https://www.openappsec.io/post/introducing-open-appsec-machine-learning-driven-waf-for-kong-gateway-featuring-a-new-flexible-lu
33. CitadelSecOps (citing WAFFLED `arXiv:2503.10846v4`, revised March 2026). *The Best Web Application Firewalls (WAF) of 2026, Compared*, 2026. https://citadelsecops.com/reviews/best-waf-waap-compared/
34. Picus Security. *OWASP LLM Top 10 (2026): What Every Security Team Should Know*, 2026-12-24. https://www.picussecurity.com/resource/blog/owasp-llm-top-10-2026-what-every-security-team-should-know

### 四、国内大模型防火墙、AI 网关与语义解析 WAF 参考（2025–2026）
35. IDC China. *IDC 首份中国大模型应用防火墙技术评估报告出炉，15 家厂商入选*, 2026-10-08. https://www.idc.com/resource-center/blog/idc%E9%A6%96%E4%BB%BD%E4%B8%AD%E5%9B%BD%E5%A4%A7%E6%A8%A1%E5%9E%8B%E5%BA%94%E7%94%A8%E9%98%B2%E7%81%AB%E5%A2%99%E6%8A%80%E6%9C%AF%E8%AF%84%E4%BC%B0%E6%8A%A5%E5%91%8A%E5%87%BA%E7%82%89%EF%BC%8C15/
36. 长亭科技. *大模型安全围栏（守元）与雷池 SafeLine 下一代 WAF*, 2025–2026. https://www.chaitin.cn/aiguard
37. 雷峰网. *语义分析 3.0 & 新版雷池重磅发布，开启“AI+数据驱动”WAF 新纪元*, 2025-01-10. https://m.leiphone.com/category/ai/dT7icyv0x3UZI20K.html
38. 奇安信. *AI 赋能全覆盖，奇安信蝉联《2026 年中国网络安全市场全景图》最全覆盖*, 2026-10-19. https://www.qianxin.com/news/detail?news_id=15461
39. 安恒信息. *AI 智盾（大模型安全防护系统 / MAF 安全围栏）*, 2026. https://www.dbappsecurity.com.cn/product/cloud5114.html
40. 绿盟科技. *绿盟 AI 安全围栏 AI-GR（双语）与清风卫 AI-UTM*, 2026. https://www.nsfocus.com.cn/html/2026/697_1112/306.html
41. 阿里云官方文档. *API 网关 / AI 网关新功能发布记录（安全护栏并行检测等）*, 2026-12-25. https://help.aliyun.com/zh/api-gateway/ai-gateway/product-overview/new-feature-release-notes-ai-gateway
42. 腾讯云官方文档. *AI Agent 安全网关产品概述（MCP 资产管理与安全防护）*, 2026-10-15. https://intl.cloud.tencent.com/zh/document/product/627/84640
