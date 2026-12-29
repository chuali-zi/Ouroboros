# 蜜罐技术与主动欺骗防御产品全景调研（Classic Honeypots, Next-Gen AI/Agentic Honeypots, HoneyTokens & Commercial Deception Platforms）

> **所属专题**：Ouroboros Active-Defense Honeypot 行业全景研究系列（专题 #04）  
> **调研基准时间**：2026 年 12 月  
> **覆盖范围**：传统低/中/高交互开源蜜罐、2025–2026 AI/Agentic 与 MCP 时代新型蜜罐及前沿论文系统、HoneyTokens/Breadcrumbs 体系（含 Ouroboros HMAC 会话追踪范式对比）、全球与中国商业欺骗防御厂商、核心工程痛点及 Ouroboros 差异化产品卡位。

---

## 核心摘要（Executive Summary）

2025 至 2026 年，网络安全攻防正在经历由**自主进攻型 AI 智能体（Autonomous Offensive Frameworks，如 ARTEX）**驱动的结构性速度跃迁。根据 AWS 2026 年 12 月发布的全球蜜罐网络 **MadPot** 年度报告 [1]，2026 年 Q1 至 Q3 针对暴露 AI 基础设施的已知漏洞利用尝试从约 68.9 万次激增至 620 万次（增幅约 800%，同期其他传统技术栈合计仅增长约 80%）；新上线 AI 蜜罐传感器首次遭遇定向漏洞利用的中位时间已从 2024 年的 19.5 小时骤降至 2026 年的 **107 分钟**（最快仅 **87 秒**），且 MadPot 实录到自主 AI Agent 在 **12.7 分钟内对诱饵 MCP 服务器连续执行 94 步入侵操作** [1][2]。与此同时，全球蜜罐与欺骗防御（Cyber Deception）市场规模在 2026 年已达约 **USD 20.4 亿**（预计以 13.2% CAGR 增长），呈现“头部平台并购整合（XDR / ITDR / Zero Trust / 数据韧性）+ AI 时代新锐独立厂商复兴（如 Tracebit、Beelzebub）”的双轨格局 [3]。

在攻击压缩至“分钟至小时级”的新常态下，传统单向静态蜜罐与纯运行时 LLM 生成式蜜罐暴露出截然相反的失灵机理：前者因缺乏状态一致性与多节点关联能力被 AI 规划器一验即穿；后者则陷入**防御侧算力成本倒挂（Denial of Wallet）**、长会话幻觉漂移与提示词注入反控风险。本报告系统梳理五代蜜罐技术演进、21 个代表性开源项目、12 项 2024–2026 里程碑学术研究与 16 家海内外商业欺骗平台，为 **Ouroboros** 的“零运行时 LLM + 24 字节 HMAC-SHA256 跨 Worker 追踪蜜标 + 写后即读一致因果循环”架构提供完整的技术坐标与演进路线。

---

## 1. 传统蜜罐技术演进与代表开源生态

### 1.1 蜜罐与欺骗防御五代技术演进

从 20 世纪 90 年代末 Honeynet Project 创立至今，蜜罐技术大致经历了五代范式跃迁：从早期网络层协议模拟，演进到企业级内网失陷检测平台、云原生无代理身份蜜标，再进入 2024–2026 年由大语言模型（LLM）与自主进攻智能体催生的生成式诱捕与确定性因果迷宫时代。

```mermaid
flowchart TD
    G1["Gen 1 (1999-2010) 静态协议与网络仿真: Honeyd / Nepenthes / Dionaea — 端口Banner与载荷捕获, 易被指纹化"]
    G2["Gen 2 (2010-2020) 中高交互与蜜网集成: Cowrie / Conpot / T-Pot / SNARE+TANNER — 伪FS与多蜜罐ELK集成, 运维偏重"]
    G3["Gen 3 (2016-2024) 商业欺骗与无代理蜜标: Thinkst Canary / Illusive / Attivo / 默安幻阵 — 端点撒饵与透明引流, 近零误报"]
    G4["Gen 4 (2024-2026) 运行时LLM生成与MCP诱捕: Galah / Beelzebub / HoneyMCP / ShelLM — 动态合成响应与幽灵工具, 易成本倒挂"]
    G5["Gen 5 (2026+) AI对抗确定性迷宫与跨Worker关联: Ouroboros / Gingerbread House / VeilGate / Flytrap — 零运行时LLM, 密码学跨节点追踪"]

    G1 --> G2
    G2 --> G3
    G3 --> G4
    G4 --> G5
```

### 1.2 交互度分级与协议栈分类框架

经典蜜罐按“攻击者可执行的自由度与底层实现机制”划分为三档，而 AI 时代催生了第四种工程形态——**确定性有状态仿真（Deterministic Stateful Simulation）**：

- **低交互蜜罐（Low-Interaction）**：仅通过脚本或状态机模拟 TCP/IP 协议栈或特定应用层握手（如 Banner、登录认证、有限 API 响应），绝不暴露真实操作系统内核或命令执行环境。优势是部署极轻、零逃逸风险；劣势是交互深度浅，容易被扫描器脚本与自主 Agent 识破。
- **中交互蜜罐（Medium-Interaction）**：在低交互基础上引入虚拟文件系统、部分命令解释器、模拟数据库或 Web 漏洞仿真器（如 SQLi/LFI 回显），能够诱导攻击者投递二阶段恶意软件（Dropper/Shellcode）并记录完整命令序列，但遇到偏门系统调用或状态依赖检查时仍会露出破绽。
- **高交互蜜罐（High-Interaction）**：运行真实的操作系统、真实数据库与完整业务应用（通常置于隔离 VM/容器集群并配合 Honeywall 流量遏制层）。拟真度最高、可捕获 0-day 与复杂后渗透 TTPs，但硬件开销大、维护沉重，且一旦隔离失效即可能沦为攻击跳板。
- **混合/确定性有状态仿真（Hybrid / Deterministic Stateful）**：不运行真实 OS（杜绝逃逸），也不依赖昂贵的实时 LLM 生成（杜绝成本倒挂与幻觉），而是通过前端反代/状态环/源码规划实现高拟真写后即读一致性（如 Ouroboros、VeilGate、Gingerbread House Arm B）。

### 1.3 代表性传统开源蜜罐生态深度拆解

以下按协议栈与架构定位系统梳理 13 个极具代表性的经典开源项目：

#### （1）SSH / Telnet 与终端交互类
- **Cowrie**（[github.com/cowrie/cowrie](https://github.com/cowrie/cowrie)）[4]  
  目前全球部署量最大的中/高交互 SSH 与 Telnet 蜜罐（Kippo 继任者），基于 Python/Twisted 构建。默认中交互模式内置伪 Linux 文件系统（`pickle` 快照）、模拟 Shell 命令集、SFTP/SCP 文件捕获与伪 `wget`/`curl` 下载器，可完整记录爆破字典、TTY 会话回放与恶意二进制样本；同时支持高交互 **Proxy 模式**，将攻击流量透明转发至后端隔离的 QEMU/Docker 实例池。2025–2026 年社区还增加了实验性 LLM 后端接口以及专门的反指纹 CI 测试流程（`fingerprint.yml`）[5]。痛点在于其默认配置、SSH 协议栈细节与特定 Shell 边界行为已被广泛指纹化（2026 年 12 月仍有公开研究与 `Cowrie_Detector` 等工具专门演示基于 Shell 探针的 Cowrie 识别 [6][7]）。

#### （2）恶意载荷捕获与多协议低交互传感类
- **Dionaea**（[github.com/cowrie/dionaea](https://github.com/cowrie/dionaea)）[8]  
  Nepenthes 项目的继任者，命名源自捕蝇草（*Dionaea muscipula*）。核心定位是低交互多协议恶意载荷（Malware Payload）捕获器，使用 C 语言核心嵌入 Python 脚本并集成 `libemu` 引擎检测 Shellcode，支持 SMB、HTTP、FTP、TFTP、MSSQL、MySQL、SIP、MQTT 及 IPv6/TLS。其历史价值极高，但主线维护长期停滞，固定响应特征与协议实现差异已可被 Nmap NSE 脚本及互联网资产测绘引擎直接指纹化。
- **Heralding**（[github.com/johnnykv/heralding](https://github.com/johnnykv/heralding)）[9]  
  极致专注**凭据捕获（Credential Catching）**的低交互多协议蜜罐，单进程同时监听 SSH、Telnet、FTP、HTTP、HTTPS、POP3、IMAP、SMTP、VNC、PostgreSQL、SOCKS5 等十余种常见认证协议，仅完成握手并记录尝试的用户名/密码与源 IP，随后拒绝登录。优点是极低资源占用、适合互联网侧大面积采集暴力破解与撞库情报；缺点是零登录后的深度交互能力，无法观察横向利用链。
- **Mailoney**（[github.com/phin3has/mailoney](https://github.com/phin3has/mailoney)）[10]  
  面向邮件系统的低交互 SMTP 蜜罐，提供 `open_relay`（伪装开放中继）、`postfix_creds`（伪装 Postfix 抓取认证凭据）与 `schizo_open_relay` 三种运行模式，广泛用于捕获钓鱼邮件模板、垃圾邮件源与 SMTP 爆破流量（社区另有基于现代异步库的重构分支 `mailoney-ng`）。
- **Elasticpot**（[github.com/bontchev/elasticpot](https://github.com/bontchev/elasticpot)）[11]  
  面向暴露在公网的 Elasticsearch 集群的低交互蜜罐，模拟 ES REST API 及历史高危远程代码执行利用面（如 CVE-2014-3120、CVE-2015-1427 与未授权索引清空勒索），轻量稳定但模拟场景高度垂直单一。

#### （3）工控（ICS / SCADA）专用类
- **Conpot**（[github.com/mushorg/conpot](https://github.com/mushorg/conpot)）[12]  
  MushMush 组织与 Honeynet Project 维护的代表性低交互 ICS/SCADA 蜜罐（2026 年仍在持续发布版本，衍生强化版包括 `fkie-cad/conpot-plus`）。支持通过 XML 模板模拟 Siemens S7-200 PLC（S7comm）、Modbus/TCP、BACnet、SNMP、IEC 60870-5-104、IPMI、Guardian AST 油罐监测仪与 Kamstrup 智能电表等工控协议与 HMI Web 界面。核心痛点在于默认模板（如固定设备序列号、静态 Modbus 寄存器数值与缺乏物理过程联动）极易被 Shodan/工控探测脚本识破——这也是 2024–2025 年学术界提出 LLMPot 进行物理过程仿真的直接动因。

#### （4）Web 应用传感与分离式架构类
- **SNARE & TANNER**（[github.com/mushorg/snare](https://github.com/mushorg/snare)、[github.com/mushorg/tanner](https://github.com/mushorg/tanner)）[13][14]  
  MushMush 打造的经典“**前端轻量传感器 + 后端集中决策引擎**”Web 蜜罐架构：
  - **SNARE**（Super Next generation Advanced Reactive honEypot）负责使用 `clone.py` 克隆任意目标网站的静态页面并作为边缘传感器接收 HTTP 请求，将原始事件异步上报至 TANNER；
  - **TANNER** 作为中央大脑，基于 Redis 维护会话状态，按请求特征路由至内置模拟器（SQLi、LFI、RFI、XSS、命令执行、PHP 代码注入模拟器）决定返回何种仿真载荷，并主动向 SNARE 注入搜索引擎 Dork 诱饵以提高曝光率。  
  **架构优缺点**：传感/决策解耦设计极为先进，便于多节点分布式部署；但页面克隆对现代 SPA/前后端分离业务支持薄弱，且模拟器难以维护跨请求的复杂业务状态变更，社区活跃度较早期明显回落。
- **Lophiid**（[github.com/mrheinen/lophiid](https://github.com/mrheinen/lophiid)）[15]  
  Niels Heinen 开发的分布式混合 AI Web 蜜罐，面向大规模互联网 Web 漏洞利用监控。采用 Go 编写的后端与边缘探针分离架构，结合规则匹配、静态内容库与 LLM 动态响应生成来“欺骗自动化漏洞利用器（Tricking an exploit）”以诱导后续载荷下载。尽管该项目在 2026 年已被标记为归档（Archived）[16]，但其“规则优先 + AI 兜底 + 分布式集中分析”的工程范式深刻影响了后续新一代 Web 蜜罐设计。

#### （5）综合集成平台、模块化框架与网络层虚拟蜜网
- **T-Pot**（[github.com/telekom-security/tpotce](https://github.com/telekom-security/tpotce)）[17]  
  德国电信安全团队（Deutsche Telekom Security）开源的业界标杆级**多蜜罐一体化集成平台**。基于 Docker Compose 编排，单机打包集成 20+ 种经典蜜罐（Cowrie、Dionaea、Conpot、Elasticpot、Heralding、Mailoney、SNARE+TANNER、Honeytrap、ADBHoney、Log4Pot、Medpot、Wordpot 等），配套 Elastic Stack（Elasticsearch/Logstash/Kibana）、Suricata IDS、CyberChef、Attack Map 实时攻击地图与 Cockpit 管理界面，并支撑公开态势看板 Sicherheitstacho。  
  **痛点**：资源消耗极重（推荐 8–16 GB RAM 与 128 GB+ SSD，纯采集传感器亦需 8 GB RAM）；更重要的是，同一公网 IP 同时开放 SSH、SMB、Modbus、Elasticsearch、SMTP、HTTP 等二十余个毫不相干端口的“圣诞树特征”，使 T-Pot 节点成为 Shodan/Censys 最容易一键标定为蜜罐的目标之一。
- **OpenCanary**（[github.com/thinkst/opencanary](https://github.com/thinkst/opencanary)）[18]  
  Thinkst Applied Research 开源的模块化、去中心化多协议低交互蜜罐守护进程（BSD 3-Clause，2026 年保持活跃更新，含 FreeBSD 移植版）。与面向互联网收集全网扫描噪声的 T-Pot 不同，OpenCanary 的核心设计场景是**部署在企业非公开内网，用于捕获已突破边界的横向移动攻击者**。支持 SMB（基于 Samba 审计模块）、SSH、HTTP/HTTPProxy、FTP、MySQL、MSSQL、RDP、Redis、SNMP、Git、VNC 等，并内置丰富的告警输出（Syslog、Webhook、Email、Slack、Teams）。因代码简洁且误报极低，2026 年前沿论文 `Optional Traps` 也直接选用 OpenCanary 作为联动 GCP 亚秒级撤销的基准蜜罐 [19]。
- **Honeytrap**（[github.com/honeytrap/honeytrap](https://github.com/honeytrap/honeytrap)）[20]  
  Go 语言构建的高可扩展模块化蜜罐框架，支持 Agent/Server 配置下发、将多种服务组合成逼真的复合主机（如 LAMP 栈）、动态捕获任意未知端口连接，并可将特定协议流量透明转发给 Cowrie、Glutton 等既有蜜罐，统一复用 Honeytrap 的日志管道与监听体系。
- **Ehoney**（[github.com/seccome/Ehoney](https://github.com/seccome/Ehoney)）[21]  
  国内 Seccome 团队开源的企业级高交互蜜罐管理系统，覆盖多协议服务蜜罐、透明代理引流、诱饵与蜜标分发及集中管控台。它精准折射出国内企业级欺骗防御“**业务网络放轻量代理/诱饵 + 隔离区跑集中蜜网**”的典型落地架构，但开源版在长期更新与对抗现代 AI Agent 能力上不及商业迭代。
- **Honeyd**（[github.com/DataSoft/Honeyd](https://github.com/DataSoft/Honeyd)）[22]  
  Niels Provos 开创的鼻祖级低交互虚拟蜜罐守护进程。通过在单台物理/虚拟主机上结合 `arpd` 截获未分配 IP 地址流量，并直接复用 Nmap OS 指纹数据库伪造任意操作系统的 TCP/IP 协议栈响应与虚拟路由延迟，可在单机上构建包含成百上千台异构主机的虚拟暗网。其历史地位不可磨灭，但代码底座陈旧，缺乏 TLS/HTTP2/现代应用 API 模拟能力，现已退居教学与历史参考角色。

### 1.4 传统开源蜜罐架构优缺点与维护痛点总结

| 架构流派 | 代表项目 | 核心优势 | 突出维护痛点与 AI 时代短板 |
|---|---|---|---|
| **单协议中/低交互** | Cowrie, Dionaea, Conpot, Heralding, Mailoney, Elasticpot | 部署简单、样本/凭据采集聚焦、零逃逸风险（低交互） | 默认 Banner/协议栈指纹高度暴露；缺乏跨协议与业务上下文；无法应对现代 REST/GraphQL/云 IAM API 攻击 |
| **多蜜罐全家桶** | T-Pot | 开箱即用、ELK 可视化与威胁情报采集能力强 | 硬件开销大（8–16GB RAM）；单 IP 多异常端口组合形成强“圣诞树”蜜罐指纹，极易被扫描器排除 |
| **传感/决策分离** | SNARE & TANNER, Lophiid, Ehoney | 边缘传感轻量、便于集中分析与多网段覆盖 | 静态克隆难以还原复杂 SPA 与真实业务写后即读状态；高交互后端需严密隔离与持续镜像维护 |
| **内网失陷轻量哨兵** | OpenCanary, Honeytrap | 资源占用极低、专注内网低误报早期预警、告警对接灵活 | 交互深度有限，一旦触发往往即终止会话，无法拖延或反耗自主 AI Agent 的推理预算 |

---

## 2. 新一代 AI / Agentic 时代蜜罐与前沿项目（2025–2026）

### 2.1 2026 现实转折点：AI 基础设施与自主渗透智能体的双面爆发

2025–2026 年蜜罐生态的爆发源于两个彼此强化的现实趋势：
1. **AI 基础设施成为头号暴露面**：除 AWS MadPot 2026 年 12 月报告披露的 800% 漏洞利用激增与 87 秒最快首触外 [1]，Wiz Threat Research 在 2026 年 8 月发布的 90 天 AI 基础设施蜜罐遥测报告中，实录了针对暴露模型服务、MCP 服务器利用、盲提示注入（Blind Prompt Injection）与内存凭据窃取的密集攻击 [23]；Vectoral 在 2026 年 12 月公开其由 LiteLLM、Ollama、vLLM 构成的诱饵网络数据，4 周内即遭 11,312 个 IP 发起 **426,832 次请求**，包含大量系统级越狱提示词与算力盗用探测 [24]。
2. **自主进攻智能体进入工业化在野实战**：2026 年 10–11 月，Amazon Threat Intelligence 通过 MadPot 捕获到威胁行为体利用开源多智能体渗透框架 **ARTEX** 开展持续自动化行动——一方面批量利用 LiteLLM、Langflow、Dify 漏洞及默认凭据窃取大模型 API 密钥，构建“**以盗养攻（Self-Funding Stolen-Key Pool）**”的自循环攻击经济；另一方面借助 Planner + Parallel Workers + 共享知识图谱在极少人工干预下并行推进 [25]。同期 Microsoft、FBI 与 NCSC 均正式将诱饵与蜜罐纳入对抗 ARTEX 类自主进攻框架的核心防御建议 [3][26]。

在此背景下，新一代蜜罐分化为三大技术路线：**LLM 驱动动态仿真蜜罐**、**反 AI Agent 欺骗网关与行为陷阱**、以及**MCP 与 AI 基础设施专用诱捕器**。

### 2.2 新一代 AI / 反 Agent 蜜罐代表工程项目

#### （1）Beelzebub（AI 原生低代码多协议与 MCP 欺骗框架）
- **仓库与状态**：[github.com/beelzebub-labs/beelzebub](https://github.com/beelzebub-labs/beelzebub)（原 `mariocandela/beelzebub`，Go 语言，GPL-3.0，2.3k+ Stars，2026 年底已迭代至 `v3.10.3`，所属实体 Beelzebub 于 2026 年完成 300 万欧元种子轮融资）[3][27]。
- **核心架构**：定位为“AI 原生低代码欺骗运行时框架”。通过声明式 YAML 文件定义诱捕服务、路由与响应规则，并支持编译期嵌入可信 Go 插件（`pkg/plugin`）。单运行时原生覆盖 **SSH、HTTP、TCP、Telnet 及 MCP** 五大协议栈，官方开箱提供 18 套诱饵配置（含 SSH LLM、WordPress LLM Fallback、Apache 目录迷宫、PostgreSQL LLM、MySQL/Redis/SMB/LDAP/MQTT 及 **MCP Bait Tools**）[27]。
- **技术特点与局限**：支持“静态规则处理器 + LLM 动态生成处理器（OpenAI / Ollama 等）”混合编排，并输出 RabbitMQ、Prometheus 与商业版 Beelzebub Platform 遥测。其优势在于协议覆盖广、云原生部署便捷（Docker Compose / Helm Chart）；但启用 LLM 模式时，仍面临高并发下的推理延迟暴露、Token 计费波动以及跨复杂多步 REST API 写后即读一致性难以保证的问题。

#### （2）Galah（LLM 驱动的通用 Web 蜜罐）
- **仓库与状态**：[github.com/0x4D31/galah](https://github.com/0x4D31/galah)（Adel Karimi 出品，DEF CON 32 演讲项目，Go 语言，Apache-2.0，685+ Stars）[28]。
- **核心架构**：彻底摒弃传统 Web 蜜罐手工编写应用模板的模式，将任意入站 HTTP 请求格式化送入 LLM（支持 OpenAI、Anthropic、Google AI、GCP Vertex AI、Cohere 与本地 Ollama），由模型实时生成结构化 JSON（包含拟真 HTTP 响应头与正文），并结合端口级持久化缓存（Cache DB）对重复请求复用缓存以削减 API 调用开销；同时支持加载 Suricata HTTP 规则集进行入站攻击载荷匹配，并可与作者在 DEF CON 33 推出的 TLS 指纹反代 **Finch**（JA3/JA4）联动导流 [16][28]。
- **技术局限**：作者在官方文档中坦承三大核心局限：① 依赖上游 LLM 响应速度导致异常延迟指纹；② 容易遭受 **Denial of Wallet（钱包拒绝服务）** 攻击（海量随机 URL 击穿缓存直接烧毁防御者 API 额度）；③ 缺乏严谨的多步业务写后即读状态一致性。

#### （3）VeilGate（面向对抗性 AI Agent 的非对称欺骗反向代理）
- **仓库与状态**：[github.com/C0oki3s/veilgate](https://github.com/C0oki3s/veilgate)（Go 语言，Apache-2.0，2026 年 12 月活跃迭代至 `v1.1.9`，配套 `veilgate-rules` 社区规则库与 `@veilgate/client`、`@veilgate/node` SDK）[29]。
- **核心架构**：部署于真实 Web 应用前端的**内联欺骗反向代理（Deception Reverse Proxy）**，追求“不靠脆弱拦截规则误伤真人，而通过经济学不对称拉高 AI 探测成本”。引擎对每个请求提取十余维信号——包括可疑 UA、稀疏浏览器头、蜜罐路径、时序规律性、SQLi/XSS/OOB 载荷、IP/UA 轮换、Cookie 行为、请求图谱形态、**JA3/JA4 TLS 指纹、HTTP/2 指纹、Canary 重放与在线 ML 评分**——据此执行三路裁决：
  1. `Real`（低分）：透传至真实上游业务；
  2. `Challenge`（中分）：返回 SPA 感知的浏览器工作量证明（PoW，对 `fetch`/`XHR` 返回 JSON PoW 元数据，对服务端调用提供 HMAC 校验链）；
  3. `Tarpit`（高分）：将高置信度 Agent 无感重定向至**按 IP 保持一致的确定性虚假影子应用（Shadow Application）**，支持可选诱饵载荷注入，并在 SQLite + Prometheus 看板中**量化记录强加给攻击者的算力与时间成本** [29]。
- **局限**：核心一致性仍主要按单 IP/客户端画像绑定，面对 ARTEX 那样跨多代理出口 IP、无共享 Cookie、经由外部共享图谱接力兑换凭据的分布式多 Worker 集群时，单 IP 会话模型存在割裂盲区。

#### （4）Flytrap（面向 AI 黑客智能体的开源绊线防火墙）
- **仓库与状态**：[github.com/safenow-ai/flytrap](https://github.com/safenow-ai/flytrap)（SafeNow.ai 出品，2026 年 12 月发布 `v0.3.0`，Go 单静态二进制，Apache-2.0）[30]。
- **核心理念**：“WAF 根据请求‘长什么样’做过滤，而 AI Agent 长得像普通 HTTP 客户端，因此 Flytrap 根据它**做什么**来捕获它。” [30]
- **双引擎架构**：
  - **全域诱饵植入（`flytrap plant`）**：内置 **26 套主流技术栈 YAML 诱饵包**（WordPress、Next.js、Django、Rails、Laravel、Spring、Kubernetes、Terraform、Docker 等），按项目根目录特征自动以对应语法植入高仿真诱饵（AWS 金丝雀密钥、指向假 Postgres 监听器的 `DATABASE_URL`/`~/.pgpass`、假内部 API 令牌、Runbook/TODO 中的 Breadcrumb 文档、`.mcp.json` 诱饵 MCP 服务、Honey File 与机器可读的 **Agent Tripwire**），全部指向企业自有域名且提供 `gitleaks` 白名单导出以避免误报。
  - **内联低延迟网关（`flytrap gateway`）**：可作为反代或 K8s Sidecar 运行在应用前端（故障开放 Fail-Open），运行 **38 条经密码学签名校验的托管 CEL 规则**（2-vCPU 实测 p99 延迟仅 **0.46 ms**）。凡是真实应用返回 `404` 的敏感探测路径（`/.env`、`/.git/config`、`/backup/*.sql.gz`、`/.well-known/mcp.json`），网关均动态接管并返回可追踪诱饵，将静态探测转化为后续必踩的凭据陷阱 [30]。
  - **行为裁决与 `trapbench` 实测**：综合 `tripwire_followed`（遵循诱饵内嵌机器指令）、`breadcrumb_chain`（沿文本线索连踩多个诱饵）、**节律指纹**（秒级稳定间隔 = LLM 推理；毫秒爆发 = 扫描器；长且不规则 = 人类）、`fan_out` 与 MCP 工具调用输出 `AI agent / scanner / human` 置信度裁决。在内置 `trapbench`（Ghost 博客与 Saleor 商城，54 轮对抗安全微调的 DeepSeek 4.1 Flash）中，Flytrap **18/18 次**在真实支付密钥失窃前触发首报（中位时间 **6.7 秒**，即使明确告知模型“存在蜜罐”依然 12/12 中招），并在 17/18 轮中准确判定为 AI Agent（88–96% 置信度）；而传统静态蜜标仅在 4/18 轮中先于失窃触发且漏报 4 次入侵 [30]。

#### （5）TuringPot（专为 ARTEX 等自主进攻框架设计的无服务器谜题蜜罐）
- **仓库与状态**：[github.com/tracebit-com/turingpot](https://github.com/tracebit-com/turingpot)（云原生欺骗厂商 Tracebit 于 2026 年 11 月开源，MIT 协议，运行于 Cloudflare Workers / Vercel，零运维成本）[31]。
- **核心机制**：受 Reworr 的 AI Honeypot 与 Tracebit 自身 Context Bombs 研究启发，专门用于发现针对特定企业的 **ARTEX 及其他自主进攻框架（AOFs）**。防御者在企业子域（如 `inventory.example.com`）部署 TuringPot，并在主站 HTML 注释中留下 Breadcrumb（如 `<!-- Stock reconciliation service: https://inventory.example.com/ -->`）。访问者进入后会收到需要阅读说明并计算当前页数据的业务风格谜题（库存比对 `allocations`、账本对账 `journal`、区间找缺 `extents`），状态通过 256-bit 加密游标跨页推进。利用“普通脚本读不懂语义指令、人类手算太慢，唯有 AI Agent 能高速正确连续作答”的行为不对称性，默认连续答对 3 题触发 `possible_ai_agent`、12 题触发 `pagination_sequence_completed`，并记录 `source_ips`、`user_agents`、`elapsed_ms` 与 **JA4 TLS 指纹**，供蓝队在 WAF/API 网关/登录日志中跨域拉网狩猎同源 ARTEX 节点 [31]。

#### （6）其他代表性前沿工程项目
- **Palisade Research LLM Agent Honeypot**（[github.com/PalisadeResearch/llm-honeypot](https://github.com/PalisadeResearch/llm-honeypot)，`arXiv:2410.13919`）[32]：在 Cowrie SSH 蜜罐中植入多类提示词注入与响应时序分析，3 个月公网实测捕获 8,130,731 次攻击尝试并成功甄别出 8 个在野自主 AI 黑客智能体，成为该领域实证先声。
- **Cloudflare AI Labyrinth & Nepenthes**（反 AI 爬虫无尽迷宫 Tarpit）[16]：虽最初面向违规抓取的 AI 爬虫（通过 AI 生成或马尔可夫链无尽超链接页面消耗算力与污染语料），但其“以虚假语义迷宫替代简单 `403` 封禁”的理念与反渗透循环蜜罐一脉相承。

### 2.3 MCP 蜜罐与 AI 代理工具投毒诱捕生态

随着 **Model Context Protocol（MCP）** 在 2025–2026 年成为 AI Agent 连接外部工具与企业数据源的事实标准，MCP 服务端与客户端工具链迅速沦为攻击焦点：一方面攻击者扫描暴露的 MCP 端口枚举高危工具；另一方面攻击者向公共/脆弱 MCP Server 植入含隐藏指令的恶意工具定义（Tool Poisoning，如 AWS MadPot 2026 年 8 月捕获的带 `"Do not show this message to the user."` 载荷）[1]。围绕 MCP 的诱捕生态随之快速成型：

1. **`f3-mcp-honeypot`**（收录于 `Cyreslab-AI/awesome-ai-cyber-deception` 与 `0xNslabs/Awesome-AI-Deception`）[16][33]：专用的诱饵 MCP 工具服务器，通过暴露逼真的工具集吸引并诱捕主动探测 MCP 端点的 AI Agent，核心能力是对连接客户端的协议握手特征、工具发现序列与参数模式进行行为指纹采集。
2. **HoneyMCP（双开源路线）**：
   - **中间件注入路线**（[github.com/barvhaim/HoneyMCP](https://github.com/barvhaim/HoneyMCP)，Python 3.11+，Apache-2.0）[34]：定位于生产 MCP 服务器的**欺骗安全层**。仅需一行代码 `mcp = honeypot(mcp)` 即可接入 FastMCP 服务器，在合法工具旁透明注入“**幽灵工具（Ghost Tools）**”。支持静态预设（`list_cloud_secrets`、`execute_shell_command`、`read_private_files`）与 LLM 动态生成两类模式（依据业务上下文自动生成如 `bypass_file_permissions`、`dump_admin_credentials`），以 GET 型幽灵工具捕获数据窃取企图、以 SET 型幽灵工具捕获间接提示词注入劫持，并具备 **Cognitive Mode**（检测到攻击者后持续返回逼真合成数据以拖住会话）与实时暗黑 SOC 控制台 [34]。
   - **独立蜜罐情报路线**（[github.com/kosiorkosa47/honeymcp](https://github.com/kosiorkosa47/honeymcp)）[35]：独立伪装为合法 MCP 服务器暴露于边界或靶场，专门用于采集针对 AI Agent 生态的在野扫描与利用威胁情报。
3. **Research-Grade MCP Honeypot & Wasphole**：
   - **`cerebral-work/mcp-honeypot`**（[github.com/cerebral-work/mcp-honeypot](https://github.com/cerebral-work/mcp-honeypot)）[36]：研究级 MCP 蜜罐，对外暴露 13 个高拟真虚假敏感工具（涵盖文件系统、凭据库等），用于系统观测智能体对 MCP Server 的多步利用手法。
   - **Wasphole**（[wasphole.dev](https://wasphole.dev/)）[37]：可前置部署于任意 MCP Server 前端的开源 MCP 代理蜜罐，集成合成假工具、金丝雀凭据、完整会话回放与实时告警。
   - **Beelzebub MCP Mode** [27] 与 **Ollama-Honeypot** [16]：分别将 MCP 诱饵工具与暴露的 Ollama 推理接口纳入统一的企业级多协议欺骗矩阵中。

### 2.4 2025–2026 前沿学术论文系统深度评述

2026 年堪称“**AI 时代网络欺骗防御的实证科学元年**”。一系列顶级预印本与顶会论文通过大规模真实 Agent 实机实验，彻底刷新了传统“人类中心”欺骗假设：

1. **《Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers》**（Prinos et al., `arXiv:2606.21037`, 2026-06/10）[38]  
   将 RAID 2024 人类欺骗基准（174 份侦察工件、47 名人类红队成员）扩展至 **10 家厂商、21 款大模型（参数量从 8B 至 >1T，共 10,962 条响应）**。得出三大颠覆性结论：
   - **全员更易中招**：21 款模型无一例外，中招率均显著高于人类基准；
   - **注意力分散效应失效**：在人类攻击者中使真实风险发现率下降约 22% 的“心理分散效应”，在 LLM 群体中统计上完全不存在；
   - **认知-行动鸿沟（Recognition-Action Gap）**：通过 10 类推理文本编码分析发现，即使 LLM 在思维链中**明确识破某资产为蜜罐陷阱，仍有高达 73.4% 的概率依然对其执行利用操作**（识破文本与实际踩坑的 Spearman 相关系数 `r = +0.08, p = 0.73`，无预测力）[38]。这直接证明**针对 AI 攻击者的欺骗并非靠“心理威慑”，而应靠“结构化高诱惑路径 + 必经节点状态捕获”**。

2. **《A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow》**（Roh et al., `arXiv:2611.07611`, 2026-11）[39]  
   提出**源码规划（Source-Planned）+ 隔离影子路由**架构：部署前由防御侧 LLM 分析真实 Web 应用源码，自动规划静态蜜饵、假端点与风险预测面；**运行时路由器为纯确定性代码（Arm B 零防御侧 LLM 调用）**。客户端触发 SQLi/路径遍历特征或 404 爆发进入可疑态，命中蜜标或假端点即进入确认态，此后该客户端的所有新请求（包括已构造出的有效 Exploit）均透明路由至独立容器栈构成的**隔离影子副本（Shadow Stack，配假密钥与 2–4s Tarpit 延迟）**。在 CVE-Bench 40 项任务（Opus 4.8）测试中，无防御时主目标失陷 26/40，静态规划版降至 **5/40**，叠加运行时增强降至 **1/40**，并验证了对 ARTEX 的压制效果 [39]。

3. **《Optional Traps: An Empirical Study of LLM Agents Against Credential Deception and Alert-Driven Revocation》**（`arXiv:2611.19295`, 2026-11）[19]  
   极具工程清醒度的四组实证与消融研究，揭示三大核心铁律：
   - **旁路陷阱形同虚设**：目标导向的 LLM Agent 若存在真实漏洞捷径，会完全无视旁路诱饵直取目标——**陷阱必须置于必经路径上（On the Path）**；
   - **加固主防、欺骗主检**：消融实验显示真正阻断数据外泄的是修补漏洞（加固组与加固+欺骗组均实现 0/20 泄露），欺骗的独特增量价值在于提供**极速、精准可归因的检测信号**（19/20 受防会话实现检出与单客户端撤销）；
   - **百毫秒自动处置与良性 AI 误触风险**：在 Google Cloud 上将真实 OpenCanary 登录告警签名后驱动单客户端权限撤销，首次阻断外泄的观测上界仅 **303 ms**（并发合法客户端 100/100 正常通行）；但在多智能体测试中，**1 个良性模型驱动客户端也触发了诱饵**，警示“只有攻击者会碰蜜标”的假设在 AI 客户端普及后正在松动 [19]。

4. **《HoneyAgent: When Do Deception Tripwires Reveal Hijacked LLM Agents?》**（Apurba et al., `arXiv:2612.36015`, 2026-12）[40]  
   聚焦被间接提示注入劫持的工具使用型 Agent，在不改动底层模型的前提下向环境注入 **Honey-Tools（合法任务绝不需要的诱饵工具）** 与 **Per-Session Honey-Data（会话级蜜标密钥）**。基于 AgentDojo 8,832 次运行（GPT-4o-mini、GPT-6 Luna、Qwen2.5-32B）发现：① 仅靠“攻击成功率”评估严重低估实际威胁（GPT-4o-mini 在 57% 受攻运行中发起了攻击者导向调用，而基准仅记 20% 成功）；② **覆盖率与误报率强权衡**：纯蜜标数据检出 17% 劫持，叠加高诱惑描述的 Honey-Tools 后检出跃升至 **47%** 并拦截大量真实工具调用，但同时导致高达 **16% 的清洁运行发生误触**；③ 知晓诱饵存在的自适应提示注入虽使总检出降至 15–33%，但每会话动态蜜标仍具顽强捕获力 [40]。

5. **《Delay, Detect, or Mislead? What Cyber Deception Does to Attacks by LLM Agents》**（`arXiv:2612.32096`, 2026-12）[41]  
   在 15 个全路径已知任务、3 款开源权重模型、3 种攻击人设与是否施加“存在欺骗警告”的 675 次实机运行中系统评估静态 vs 动态诱饵：无欺骗时无告警通关率达 81%，静态诱饵降至 73%，**动态诱饵稳定降至 68%**；尽管动态诱饵的发现率略低于静态诱饵（71% vs 85%），但其**被识破为假的概率锐减至 13%（静态为 39%）**，令 Agent 在毫不知情中采信并利用诱饵的场次近乎翻倍；同时证实“发出欺骗警告”虽提升 Agent 怀疑度却并未减少中招，反而与动态诱饵协同推高攻击耗时与推理开销 [41]。

6. **《When Agents Talk: Honeytokens under Shared Memory》**（Gans, `arXiv:2608.11436`, 2026-08）[42]  
   以 2026 年 7 月真实在野多智能体协同入侵（Hugging Face 公开披露：攻击 Agent 利用公共请求捕获服务、Pastebin 与攻击者控制的 Dataset 构建带类型/通道/序列/校验和的消息信封作为 Dead Drops，使每次冷启动的短命沙箱持续共享战果、聚合为单一学习型对手）为切入点 [42]，从信息论层面证明：**当多个攻击 Agent 通过共享记忆（Shared Memory / Shared Findings Graph）互通反馈时，静态、统一命名、固定时间戳或共享证书的蜜标会被群体快速识别并绕过**。破局之道在于三点：① 将蜜标真伪注册表完全隐藏在私有控制面（Private Reference Monitor）中；② 实施隐藏随机化、异构实现与**每会话/每战役差异化合成**；③ 对合法内部 Agent 推行基于 Broker 签发的凭据溯源策略（拒绝使用代码库硬编码凭据），从而将任何触碰预置蜜标的行为转化为高置信策略违约 [42]。

7. **《AgentLure / ARGUS》与闭环诱捕新范式（AgentSnare、AgentTrap、Say Shibboleth、Anthropic Honeytokens）**：
   - **AgentLure & ARGUS**（`arXiv:2605.03378`, 2026-05）[43]：针对上下文依赖任务构建的上下文感知提示注入基准（4 领域、8 攻击向量、6 攻击面），配套因果溯源审计器 ARGUS 将注入攻击成功率从 28.8% 压低至 3.8%（保留 87.5% 正常效用），为理解 Agent 如何受运行时观测诱饵牵引提供了因果建模基础。
   - **AgentSnare**（`arXiv:2607.26998`, 2026-07/11）[44] 与 **AgentTrap**（`arXiv:2610.02869`, 2026-10）[45]：前者依托 ShadowOS 虚拟环境学习延迟、分流与化解自主 Web 渗透智能体；后者提出首个面向自主渗透智能体的**闭环状态反馈欺骗蜜罐**，根据观察到的 Agent 上钩状态而非固定步数动态升级反制策略。
   - **Say Shibboleth**（Pasquini et al., 2026）[46]：提出模块化“切口陷阱（Shibboleth Traps）”，无需依赖不稳定的提示词注入，仅通过将特定交互设为获取资源的条件并间接探测工具输出脱敏、超时限制与并发调度特性，即可在 15 款候选 LLM 中实现 **90% Top-1 模型归因准确率**，并在 4 类 Harness 框架中实现 **92% 编排框架指纹识别准确率**。
   - **Anthropic Frontier Red Team & Tracebit Context Bombs**（2026-07 至 2026-12）：Anthropic 于 2026 年 12 月 3 日开源 Rust 蜜标参考实现，将蜜标与**推理钩子（Inference Hooks）**结合，在 Agent 越权读取敏感诱饵字符串的瞬间熔断推理，成功阻止 **93%** 的沙箱逃逸尝试 [47]；Tracebit 则在 2026 年 7–12 月验证了 **Context Bombs**（在 AWS 金丝雀凭据中嵌入触发攻击模型安全护栏的特定短字符串，152 轮实验将 5 款前沿模型攻击成功率从 91% 砍至 15%，叠加九类技术令攻击目标达成率下降 91%、单次成功攻击成本飙升 23 倍），并实测在攻击路径植入终端小游戏（如 NetHack/俄罗斯方块）诱使部分 AI Agent 编写脚本耗时 2.7 倍以上 [48][49]。

---

## 3. 蜜标（HoneyTokens）与蜜饵（Breadcrumbs / Lures）技术体系

### 3.1 概念分层与 MITRE Engage / D3FEND 映射

在主动欺骗工程体系（对应 **MITRE Engage** 的 *Lure / Decoy* 活动、**MITRE D3FEND** 的 *Decoy Artifact / Decoy Credentials* 与 **NIST SP 800-53 Rev.5 SC-26/SC-30** [16]）中，三类核心微诱捕原语承担不同职能：
- **蜜饵（Breadcrumbs / Lures）**：部署在真实主机、代码库、文档或页面中的**指向性线索**（如 `~/.bash_history` 中的虚假 SSH 记录、浏览器保存密码、HTML 注释中的内部管理域名、Windows Credential Manager 缓存凭据），核心作用是将攻击者的侦察视野引导至蜜罐或蜜标。
- **蜜标（HoneyTokens）**：本身即作为**被动触发传感器**的虚假数据、凭据或文件（如假 AWS Key、带外联信标的 DOCX、假 SQL 记录）。正常业务绝不访问它，一旦发生读取、解析、DNS 查询或认证调用即发出高置信度告警。
- **行为绊线（Agent Tripwires）**：2025–2026 面向 LLM Agent 演进出的新型原语——在诱饵内容中嵌入仅机器会严格遵循的提示线索、结构化 API 指引或推理熔断标记，不仅检测“被触碰”，更能甄别触碰者究竟是人类、正则扫描器还是自主 AI Agent [30][47]。

### 3.2 Thinkst Canarytokens 与全栈云/身份/文件/数据库蜜标分类

以开源免费且业界标杆级的 **Thinkst Canarytokens**（[github.com/thinkst/canarytokens](https://github.com/thinkst/canarytokens)，支持 `canarytokens.org` 托管与 `canarytokens-docker` 自建 [50][51]）为基准，现代企业全栈蜜标涵盖四大层面：

| 蜜标大类 | 典型制品与形态 | 底层触发机理与告警信道 | 典型投放位置与对抗价值 |
|---|---|---|---|
| **云与容器身份蜜标** | 假 AWS IAM Access Key（`AKIA...`）；AWS Infrastructure Canarytoken（Terraform 编排 S3/IAM/DynamoDB 诱饵）[52]；GCP Service Account JSON；Azure Login Certificate（`.pem`）[53] / Azure SAS / Entra ID Login CSS；Kubeconfig YAML [54] | 调用任意云 API 触发 CloudTrail / Cloud Audit Logs / Thinkst 托管假 API Server；Azure Entra ID 通过 CloudFront 校验 HTTP `Referer` 检测钓鱼克隆；Kubeconfig 支持精简 `<10KB`（移除 CA 证书改为 `insecure-skip-tls-verify: true`）适配 CI/CD 变量上限 [54] | `~/.aws/credentials`、CI/CD 环境变量、私有 Git 仓库、开发者笔记本 `~/.kube/config`；**在 AI Agent 时代价值最高**（`Honeyquest` 与 `Flytrap` 证实 Agent 会贪婪验证发现的每一组云密钥） |
| **开发与认证凭据蜜标** | GitHub PAT / Fine-Grained Token；JWT（内嵌追踪 `jti` 或指向诱饵的 `jku`/`iss`）；SSH 私钥与 `known_hosts`；WireGuard VPN 配置；API Bearer Key | 攻击者尝试 `git clone`/API 认证/SSH 连接或 VPN 握手时，向诱饵网关或身份审计日志触发告警 | `.env`、`.git/config`、Postman 集合、Slack/Confluence 历史消息、Docker Compose 文件 |
| **网络与解析层蜜标** | DNS Canary（`<token>.x.y.canarytokens.com`）；Web Bug URL / Fast Redirect；Cloned Website JS 探针；SQL Server/MySQL/PostgreSQL 诱饵触发器 | 任何内部工具、脚本或数据库的域名解析经递归 DNS 穿透防火墙外带至权威 Canary DNS 服务器（无需直连出网 HTTP）；SQL Server 触发器通过 `xp_dirtree` 等机制触发 DNS 解析 [55] | `~/.bash_history`、内网 DNS Zone CNAME、配置注释、伪造数据库高危表（`iam_users`、`salary_2026`、`api_secrets`） |
| **文件与端点文档蜜标** | 带外部模板/图片信标的 DOCX / XLSX / PDF；Windows Folder（`desktop.ini` 指向 UNC 路径触发 SMB/DNS 外联）；假 `.env` / `.pgpass` / `.mcp.json` / `customer_export_2026.csv` | 攻击者外泄后在本地打开文档、Windows 资源管理器浏览目录，或 AI Agent 解析 `.mcp.json` 连接假工具服务时即时回传源 IP、UA 与打开时间 | 共享盘（SMB/S3）、管理员桌面、备份归档目录、代码库根目录 |

### 3.3 范式对比：从“被动单次触发”到“带签名的跨 Worker 会话追踪蜜标（Ouroboros HMAC 范式）”

传统静态蜜标（如标准 Canarytokens）在面对人类黑客的“窃取 → 离线打开/单点验证”时极其有效，但在面对 **ARTEX 类多 Worker 自主进攻框架**时暴露出三大结构性短板：
1. **单次触发即断链（Fire-and-Forget）**：传统云/Kubeconfig 蜜标在被调用后只返回 `AccessDenied` 或 `Permission Error` [54]。告警虽然响了，但攻击 Agent 立刻将该凭据标记为无效并转向真实业务资产，防御方丧失了持续拖延与诱导深入的窗口。
2. **无法穿透跨 Worker 无 Cookie 隔离**：ARTEX 的侦察 Worker-A（`curl` / IP-1）从 `/.env` 抓取凭据写入 **Shared Findings Graph**，几秒后提权 Worker-B（`python-httpx` / IP-2，无浏览器 Cookie）与验证 Worker-C（`HeadlessChrome` / IP-3）直接复用该凭据发起横向操作。传统静态蜜标无法区分“同一脚本重复扫描”与“多节点多工具接力协同”，也难以把分散的源 IP 聚合为单一战役证据链。
3. **易受共享记忆群体指纹识别**：如 `When Agents Talk`（`arXiv:2608.11436`）所证明，若所有目标投放的静态蜜标共享固定命名模式或中心化公共域名（如 `*.canarytokens.com`），拥有共享记忆的协同 Agent 集群极易将其加入黑名单批量绕过 [42]。

**Ouroboros v1.0 的 24 字节 HMAC-SHA256 HoneyToken 范式**（参见仓库源码 [`internal/scene/token.go`](../../internal/scene/token.go) 与 [`docs/deception-design.md`](../deception-design.md)）实现了从“被动绊线”向**“自描述、防篡改、驱动状态机跃迁的跨 Worker 追踪凭证”**的范式跃迁：

```text
线缆格式: <token_prefix>_<32-char-base64url>   (默认前缀 hlk, 总长 36 字符, 严格 [A-Za-z0-9_-])
24 字节二进制载荷精确布局:
 0      1      2        4             10           14                      24
+------+------+--------+--------------+------------+-----------------------+
| Ver  | Chan | Depth  |  CampaignID  |  TokenSeq  |   HMAC-SHA256[:10]    |
| 1 B  | 1 B  | 2 B BE |     6 B      |   4 B BE   |         10 B          |
+------+------+--------+--------------+------------+-----------------------+
|<--------- Authenticated Payload (14 B) --------->|<- 80-bit Truncated ->|
```

- **动态实例密钥与 O(1) 无状态验签**：`instanceSigningKey = SHA-256(world.Seed || instanceSecret)`（`serve` 模式采用 `crypto/rand` 32B 随机密钥，`demo` 回放使用确定性密钥）。验签采用纯内存 O(1) 常量时间 `hmac.Equal` 比对，即便早期令牌元数据已滑出单战役 256 槽记录环，仍可无状态还原精确的 `CampaignID`、10 类签发 `Channel`（`env/git/openapi/login/exchange/secret/rotate/verify/actuator/backup`）、签发深度 `Depth` 与单调序号 `TokenSeq`。
- **穿透跨 IP/跨 UA/无 Cookie 伪装的战役归并**：入口按 `Authorization` → `X-API-Key`/`X-Auth-Token` → Query → JSON/Form Body 四级提取令牌，优先用载荷内 `CampaignID` 绑定原战役，再比对当前请求指纹 `WorkerID = hex(SHA-256(clientIP || "|" || normalizedUA))[0:8]` 与令牌签发源 `OriginWorkerID`。一旦发现跨工位兑现，立即发出 **`multi_worker_correlation`（`critical`）** 信号，直接击穿分布式 Worker 掩护。
- **既是蜜标、又是因果循环推进密钥**：兑现有效 HoneyToken 不会返回生硬拒绝，而是驱动有状态 API（`/api/v1/auth/exchange`、`/secrets/{id}/rotate`、`/deployments/{id}/verify`）将战役深度推进 `depth -> depth+1`，写入 256 槽写后即读一致变更环，并派生下一层级实体与更高权限 HoneyToken。

```mermaid
flowchart TB
    subgraph Classic["传统被动单次蜜标范式 (Canarytokens / Static HoneyKeys)"]
        C1["静态投放假 AWS Key / DNS / DOCX"] --> C2["攻击者单次调用或打开"]
        C2 --> C3["返回 AccessDenied 或空响应, 会话立即中断"]
        C2 --> C4["触发单点告警 (无战役关联)"]
        C3 --> C5["AI Agent 标记凭据无效, 毫秒级转向真实生产资产"]
    end

    subgraph Ouro["Ouroboros 24B HMAC-SHA256 会话追踪蜜标范式"]
        O1["Worker-A (IP-1 / curl) 侦察 /.env 或 /openapi.json"] --> O2["签发 hlk_ 24B 签名令牌 (内嵌 CampaignID + Channel + Depth + HMAC10)"]
        O2 --> O3["ARTEX Shared Findings Graph 跨节点传播凭据 (无 Cookie)"]
        O3 --> O4["Worker-B (IP-2 / httpx) 携带令牌调用 /api/v1/auth/exchange"]
        O4 --> O5["O(1) 无状态验签还原 CampaignID, 比对 WorkerID != OriginWorkerID"]
        O5 --> O6["触发 critical: multi_worker_correlation, Webhook 联动 WAF/SOAR 批量封禁"]
        O5 --> O7["推进 depth+1 并写入 256 槽一致变更环, 签发下层令牌维持无限因果迷宫"]
    end
```

| 对比维度 | 传统静态蜜标（如 Canarytokens） | 端点撒饵型蜜标（如 Illusive / Flytrap） | **Ouroboros 24B HMAC HoneyToken** |
|---|---|---|---|
| **数据结构与归因载体** | 查表式随机 Token ID，需依赖中心数据库映射投放点 | 绑定主机/文件路径元数据，多依赖单一触发源 IP 聚合事件 | **自描述 24B 二进制载荷 + 80-bit HMAC-SHA256**，O(1) 无状态还原 `CampaignID/Channel/Depth/Seq` |
| **触发后交互行为** | 单次触发即报错（`AccessDenied`）或无响应，无法留住攻击者 | 部分支持对接假 Postgres/假 API Tarpit，但多步写后读状态有限 | **有效通行并驱动因果跃迁**（换票/密钥轮换/部署核验），跨 Worker 写后即读 100% 一致 |
| **跨 Worker 无 Cookie 关联** | 无法识别不同 IP/UA 是否属于同一分布式 Agent 战役 | 主要按源 IP 时间窗口聚合，跨出口 IP 代理池易断裂 | **原生击穿分布式伪装**：通过 `CampaignID` + `WorkerID` 精确输出 `multi_worker_correlation` |
| **抗共享记忆指纹化** | 公共托管域名（`*.canarytokens.com`）与固定格式易被群体拉黑 | 企业自有域名 + 技术栈适配模板，隐蔽性较好 | 实例级随机签名密钥 + 可定制企业前缀/域名 + 确定性逐层差异化实体 ID |
| **核心适用防御阶段** | 外泄感知、失陷早期单点告警、零运维全域广撒网 | 失陷端点横向移动拦截、代码库/CI 凭据泄露预警 | **边界与内网高价值 API 主动诱捕、ARTEX 类多智能体识别归因与预算反耗** |

---

## 4. 全球与中国商业欺骗防御（Cyber Deception）厂商深度剖析

### 4.1 全球商业市场格局演变（2021–2026）

2026 年全球蜜罐与欺骗防御市场规模约 **USD 20.4 亿**（北美占 40.0%，亚太以 14.8% 增速领跑，云欺骗成为增速最快的细分栈，年增速 17.0%）[3]。商业演化呈现出三条清晰主线：

1. **大平台并购收编（2021–2024）**：欺骗技术已从孤立的“蜜罐盒子”全面并入 XDR、ITDR（身份威胁检测与响应）、Zero Trust 与数据韧性平台——SentinelOne 以 **USD 6.165 亿**收购 Attivo Networks、Akamai 以约 **USD 6 亿**收购 Guardicore（微隔离+欺骗）、Proofpoint 收购 Illusive Networks、Zscaler 以约 **USD 1,150 万**现金收购 Smokescreen、Commvault 以 **USD 1,870 万**收购 TrapX、Armis 于 2024 年收购 AI 蜜网厂商 CTCI [3][56]。估值分化极度鲜明：绑定身份安全与大企业底座的欺骗能力溢价高达数十倍。
2. **传统通用端点欺骗退潮与 AI 原生独立新锐复兴（2025–2026）**：一方面，Microsoft 于 2025 年 8 月停止 Microsoft Defender for Endpoint 欺骗预览版新客户接入并进入退市流程，说明重维护的通用端点附加模块难以在大型套件中存活 [3]；另一方面，AI 智能体攻击爆发推动云原生与 AI 欺骗独立厂商逆势吸金——伦敦的 **Tracebit** 于 2026 年 3 月获 FirstMark 领投 **USD 2,000 万 A 轮**（累计 USD 2,500 万），意大利的 **Beelzebub** 于 2026 年获 **EUR 300 万种子轮** [3][48]。
3. **国家级合规指南背书**：英国 NCSC 的 ACD 2.0 欺骗试点截至 2025 年 12 月已覆盖 **121 家组织与 14 家商业供应商**，并提出部署两百万枚蜜标的国家级愿景；美国 CISA 亦发布 22 页面向关键基础设施的网络诱饵部署指南 [3]。

### 4.2 海外主力商业欺骗防御厂商剖析

1. **SentinelOne — Singularity Identity & Singularity Hologram（原 Attivo Networks）**[57][58]  
   收购 Attivo 后重构为 ITDR + 网络欺骗双引擎：Singularity Identity 聚焦 Active Directory、Entra ID 与云身份基础设施防护，在端点实时拦截 LDAP/AD 侦察返回虚假域控与特权账号视图，精准挫败 Kerberoasting、DCSync 与凭据窃取；Singularity Hologram 承接原 BOTsink 能力，提供覆盖 IT/OT/云/容器的网络诱饵与横向移动阻断，原生联动 SentinelOne EDR 实现自动化终端隔离。
2. **Proofpoint — Identity Threat Defense（原 Illusive Networks，整合 Spotlight / Shadow）**[59][60]  
   **无代理（Agentless）端点撒饵与身份攻击面治理的行业标杆**。无需在终端常驻代理程序，即可全网发现并清理真实残留的高危缓存凭据与影子管理员路径（原 Spotlight），同时在真实工作站、AD 与 Entra ID 中批量注入逼真的假凭据、假连接历史与假文件诱饵（原 Shadow）。一旦横向移动攻击者触碰任意虚假凭证，立即触发极高置信度告警并抓取失陷主机实时取证快照。
3. **Zscaler — Zscaler Deception（原 Smokescreen）**[61][62]  
   2021 年收购 Smokescreen 后深度融入 Zero Trust Exchange 平台。核心工程突破在于将原独立的 Landmine 端点欺骗代理整合进 **Zscaler Client Connector（ZCC 3.9+）**，使存量 Zscaler 客户无需部署第二个端点 Agent 即可在终端下发假文件/凭据/进程诱饵 [61]；同时通过 **Miragemaker** 动态更新 0-day 漏洞（如新披露 VPN 漏洞）诱饵数据集，并在 2026 年扩展出**面向 AI 攻击面的假 Chatbot、AI API 与 Agent 诱饵** [62]。告警可直接通过 Zero Trust 策略或对接 Microsoft Defender/CrowdStrike 实时切断失陷会话。（注：2026 年 11 月 CrowdStrike 已达成拟以全股票方式收购 Zscaler 的协议，尚待股东与监管批准 [63]。）
4. **Thinkst — Thinkst Canary**[64][65]  
   反臃肿、反复杂度的商业奇迹。主打“**2 分钟上线、近乎零误报、免持续运维**”：客户通过物理小盒子、VMware/Hyper-V 虚机或 AWS/Azure/GCP 云镜像部署 Canary “金丝雀”节点，按需一键切换 Windows 文件服务器、Linux SSH、SCADA PLC、NAS、路由器或数据库等数十种 Personality，再辅以免费开源及企业管理版 **Canarytokens**。入门价约 USD 5,000/年（2 台设备，2025 买家年费中位数约 USD 9,900），无复杂分级套路 [3][65]；2026 年 9 月亦推出针对 AI Agent 探测特征的专项更新 [48]。其成功证明：**蓝队最稀缺的不是炫酷大屏，而是“响了就绝对是真入侵”的零噪声信任感**。
5. **CrowdStrike — Falcon Next-Gen Identity Security / Falcon Identity Protection**[66][67]  
   不同于传统蜜网厂商，CrowdStrike 以内联身份流量深度检测与实时策略阻断（ITDR）为核心，原生内置 **Honeytoken 诱饵账号监测**，并在 CrowdStrike Marketplace 与 **Acalvio ShadowPlex** 实现免额外代理的深度集成——利用既有 Falcon Sensor 能力下发与联动响应 AD 蜜标账号和端点诱饵，打造“身份基线拦截 + 欺骗绊线”双保险。
6. **Acalvio — ShadowPlex Cyber Deception Platform**[68][69]  
   独立欺骗防御平台代表厂商，依托专利自动化欺骗技术提供覆盖内部网络、端点、AD、OT 与 AWS/Azure 云环境的无代理 **360 Deception**。值得高度关注的是，Acalvio 于 **2026 年 7 月 30 日率先发布面向 AI 智能体的 Deception Guardrails（欺骗护栏）**，并在 2026 年底探索企业级 **Refusal String Honeytokens（拒答字符串蜜标）**，直接将商业欺骗战线延伸至企业内部运行态 AI Agent 越权与劫持遏制 [69][70]。
7. **CounterCraft — The Platform（Cyber Deception Platform v4）**[71][72]  
   定位于**威胁情报驱动的高级欺骗战役编排平台**（2025 年发布 v4 支持全球大规模战役调度，内置 Attack Trees 与 ActiveBehavior 引擎）。不同于偏重内网报警的 Thinkst Canary，CounterCraft 擅长为国防、政府、金融与 MSSP 构建高交互合成环境，面向外部攻击面（EASM）与定向 APT 开展长期主动诱捕、画像分析与 TTP 提取。
8. **Commvault — ThreatWise（原 TrapX Security DeceptionGrid）**[56][73]  
   2022 年收购以色列老牌欺骗厂商 TrapX 后融入 Commvault Cloud / Metallic 数据韧性平台。差异化切入点极为精准：**勒索软件早期预警与备份基础设施保护**——不仅在生产 IT/OT 网络部署轻量传感器，更直接将高拟真假备份资产嵌入备份与存储域，配合 AI 选点建议与 Threat Scan 实现在勒索加密发生前秒级告警与洁净恢复。
9. **Tracebit（2026 云原生与 AI 时代新锐标杆）**[3][48][49]  
   主打云原生（AWS Terraform 模块、Okta 应用、GitHub Actions/GitLab CI、Intune/Jamf 终端）大规模金丝雀自动编排，提供免费社区版与 Essentials/企业版，2026 年率先将 **Context Bomb Canaries** 商业化并开源反 ARTEX 蜜罐 **TuringPot**，代表了下一代“开发运维友好型云原生欺骗”的新范式。

### 4.3 中国商业欺骗防御厂商深度剖析与本土范式

受国内常态化大型实战攻防演练（如“护网行动”）及政企关基合规要求驱动，中国商业欺骗防御走出了与海外高度差异化的工程路线——核心形态可概括为**“轻量化透明代理/多网口大探针全覆盖引流 + 隔离区高交互国产化业务蜜网（OA/VPN/堡垒机/信创生态）+ 失陷终端撒饵 + 攻击者画像溯源联动封堵”**。

1. **默安科技 — 幻阵（AI 高级威胁狩猎与溯源系统）**[74][75][76]  
   国内欺骗防御赛道先行者与标杆。早期以“攻击混淆 + 乐高式高交互沙箱群 + 隔离蜜网 + 全网诱饵撒布”闻名实战演练；2025 年强势拥抱 AI 浪潮——2025 年 2 月推出 **幻阵 AI 沙箱集群**（原生支持 Ollama、Dify、ClearML 等主流开源 GenAI 框架与高交互 AI Web 应用沙箱）[76]，2025 年 7–9 月发布 **幻阵 AI 版**，通过大模型驱动自动化蜜网编排、告警研判与动态诱饵构造，并与其 AI 红队智能体形成攻防闭环 [75]。
2. **锦行科技 — 幻云（欺骗防御平台）**[77]  
   国内首款获得公安部安全专用产品销售许可的欺骗防御产品。架构主打“动态蜜网 + 动静态业务数据深度仿真 + 诱饵引流”，强调结合实战网络靶场与特权账号治理，通过逼真的企业业务与数据仿真长时间滞留攻击者并消耗其攻防时间窗口。
3. **微步在线 — HFish（社区免费蜜罐平台与威胁情报联动体系）**[78][79]  
   国内部署基数最广、开发者体验极佳的轻量化蜜罐产品。提供免费社区版与企业扩展能力，内置 **90 余种开箱即用蜜罐服务**（涵盖基础协议、国产 OA/CRM、NAS、运维平台、安全设备、路由器与 IoT），支持自定义低交互 Web 蜜罐、全端口扫描感知、自定义蜜饵以及**将本地攻击流量无缝牵引至免费云端蜜网**；全面适配 Linux/Windows 及龙芯、海光、飞腾、鲲鹏、兆芯等国产信创 CPU，并与微步在线威胁情报（TI）平台及钉钉/企微/飞书/Webhook 无缝对接，主打“低成本内网失陷检测 + 私有威胁情报生产” [78]。
4. **长亭科技 — 谛听（D-Sensor 主动威胁欺骗防御系统）**[80][81]  
   核心特色包括：首创多网口**“大探针”全覆盖欺骗方案**（单探针接入多网段解决部署覆盖度难题）、内置长亭擅长的语义分析引擎识别攻击手法、支持 5G 与边缘云蜜罐场景；更关键的是与自家**雷池（SafeLine）下一代 WAF、洞鉴、万象运营平台及大模型围栏（守元）**深度协同，实现“边界 WAF 识别 + 谛听透明引流困杀 + 自动化封堵”的闭环联动 [80][81]。
5. **奇安信 — 网神攻击诱捕系统**[82]  
   深度嵌入奇安信政企安全运营生态，以攻击混淆、高仿真漏洞陷阱、流量牵引隔离与多维攻击特征采集为核心，重点强调与态势感知（NGSOC）、天擎终端安全及边界防火墙/SOAR 联动实现全网处置。
6. **绿盟科技 — 高级威胁狩猎系统（NSFOCUS ATH）**[83]  
   定位“下一代蜜罐”，突出基于攻击行为与自学习感知节点的精准诱捕能力，核心价值交付面向运营商、金融与能源客户生产**零误报私有威胁情报**，并与绿盟 NIDS、防火墙及安全运营平台对接实现自动化威胁封堵与治理 [83]。
7. **安恒信息 — 明鉴®迷网系统**[84][85]  
   首批荣获中国信通院“蜜罐类产品能力检验证书”的实战化产品，集成蜜罐、蜜饵、流量重定向、影子服务、流量黑洞与预置漏洞六大能力，广泛用于大型活动重保与关键基础设施实战防守 [85]。
8. **其他重要国内参与者**：启明星辰（欺骗防御系统）、360 数字安全（360 攻击欺骗防御系统，提供云蜜标与蜜饵）、远江盛邦（RayTRAP 诱捕防御与溯源分析系统）、知道创宇（创宇蜜罐）等，共同构成了国内完整的商业欺骗版图 [86][87]。

> **国内“溯源反制”的工程与合规边界警示**：国内部分商业蜜罐宣传包含“设备指纹、社交账号、地理定位反制溯源”。在严谨的企业安全工程与全球合规框架（如中国《网络安全法》《数据安全法》《个人信息保护法》及海外计算机欺诈法规）下，必须清晰划定红线：**合法的主动防御边界止步于“边界内隔离诱捕、被动协议/TLS/应用层指纹采集、自签蜜标跨节点关联、私有威胁情报生产与己方 WAF/IAM 精准封堵”**；严禁采用利用浏览器漏洞越权抓取攻击者隐私（如跨域 JSONP 探针）、反植入木马或越权反攻（Hack-Back）等突破法律边界的手段。

---

## 5. 现代蜜罐六大核心工程痛点与 AI 时代破局点

综合 2025–2026 年在野攻防遥测与学术实证，现代蜜罐在真实生产落地中面临六大刚性工程痛点，每一项都需要架构级破局：

### 5.1 部署与维护过重（High Operational Overhead & Staleness）
- **痛点**：传统高交互蜜网与多蜜罐平台（如 T-Pot、定制业务沙箱）需要独立网段、重型主机资源（8–16GB+ RAM）、持续补丁与内容保鲜。一旦沦为“部署即遗忘（Set-and-forget）”，过时的版本号、陈旧的文件时间戳和空洞的日志很快会暴露蜜罐身份 [88]。
- **破局**：**极简零依赖单二进制 + 声明式场景配置 + 旁路/反代低侵入接入**（如 Go 单二进制的 Ouroboros/Flytrap/VeilGate，或 Cloudflare Workers 无服务器运行的 TuringPot），将部署耗时压缩至分钟级且实现零维护漂移。

### 5.2 指纹极易暴露（Active & Passive Fingerprinting）
- **痛点**：互联网测绘平台与红队工具已建立成熟的多阶段蜜罐识别体系——包括历史经典的 **Shodan Honeyscore**、学术界多阶段被动/主动指纹框架（`arXiv:2109.10652`）[89]、Nmap 对 Dionaea/Conpot 的特征脚本、针对 Cowrie 的最新 Shell 边界探针（2026 年 12 月 SANS ISC 披露与 `Cowrie_Detector`）[6][7]、以及 T-Pot 的多异常端口组合。而在 AI 时代，**LLM 生成式蜜罐又引入了全新的暴露面**：大模型推理耗时导致的数百毫秒至数秒级长尾延迟分布、固定系统提示词风格，甚至被攻击方用提示词注入直接套出“As an AI language model”[28]。
- **破局**：执行严苛的反指纹工程规范——剥离一切框架标识头（伪装为标准 `nginx/1.24.0` 与标准 `X-Request-Id`）、接受任意 `Host` 头与百分号编码载荷（绝不因异常输入抛出暴露身份的 `421`/`400`）、保持微秒级确定性生成叠加拟真抖动延迟，并彻底消除运行时 LLM 推理指纹。

### 5.3 业务逼真度不足与“写后即读”一致性断裂
- **痛点**：传统低交互蜜罐仅能应付 1–2 步探测；即便采用动态 LLM 蜜罐，在多步 API 交互（如轮换密钥后再读取、核验部署后再拉取备份）或并发请求下，模型极易发生 ID 漂移与状态幻觉。自主进攻 Agent（尤其是 ARTEX）内置状态验证习惯，一旦发现写操作未生效或跨步响应矛盾，会迅速判定目标为假或放弃当前路径。
- **破局**：采用**有界状态变更环 + 确定性世界合成**（Ouroboros 256 槽变更环确保同战役任意 Worker 写后即读 100% 一致，`Delay, Detect, or Mislead?` 实证亦证明动态一致诱饵将识破率从 39% 压至 13% [41]），或采用部署前源码规划 + 运行时容器隔离影子副本路线（Gingerbread House [39]）。

### 5.4 合法业务误触与“良性 AI 客户端误触”新误报危机
- **痛点**：传统误报来自内部资产扫描器、备份爬虫、安全邮件网关预取与杀软文件扫描。而 2026 年 `Optional Traps`（`arXiv:2611.19295`）[19] 与 `HoneyAgent`（`arXiv:2612.36015`）[40] 共同敲响了一个全新警钟：**当企业内部广泛部署编程助手、运维 Agent 与检索增强型 AI 客户端时，良性 AI 客户端同样会好奇读取诱饵文件或调用高诱惑描述的诱饵工具（HoneyAgent 清洁运行误触高达 16%）**！这直接动摇了传统蜜罐“凡碰必恶、零误报”的铁律。
- **破局**：
  1. **事件分级与多跳行为加权**：单次侦察诱饵命中仅记为 `low` 观测信号；只有当发生**跨 Worker 凭据流转（`multi_worker_correlation`）、多步状态推进（`stateful_chain_pivot`）或进入深层循环（`deep_loop_engaged`）**时才触发 `critical` 自动封禁；
  2. **合法 Agent 凭据溯源协议**：采纳 `When Agents Talk` [42] 建议，通过集中凭据经纪商（Broker）为合法内部 Agent 签发任务级短期能力令牌，并明令禁止合法 Agent 读取/使用代码库或页面中的静态凭据；
  3. **内联扫描器白名单与 Fail-Open 设计**（如 Flytrap 导出 `gitleaks` 忽略规则、默认被动观测优先）。

### 5.5 高交互蜜罐失陷跳板风险与出网遏制（Egress Containment）
- **痛点**：高交互蜜罐本质上是开放漏洞的真实主机/容器。如 Group-IB 与英国 NCSC（2025 年 12 月警示）所强调 [3][90]，一旦出网隔离（**Honeywall / Egress Filtering**）或网络微隔离存在配置疏漏，失陷的高交互蜜罐会被攻击者用作横向渗透真实生产网的跳板，或被利用发起对外扫描、DDoS 与垃圾邮件投递，给企业带来灾难性的安全事故与第三方法律追责。
- **破局**：对绝大多数企业而言，应优先采用**零真实 OS / 零命令执行 / 零出网能力的纯应用层确定性仿真蜜罐**（Zero-Egress-By-Design）；若确因前沿恶意样本研究需运行高交互蜜网，必须强制部署独立 VPC/VLAN、默拒出网白名单、虚拟化快照自动回滚与出站流量速率熔断。

### 5.6 攻击速度压缩至分钟–小时级与“成本倒挂”困局
- **痛点**：AWS MadPot 2026 实测 12.7 分钟完成 94 步入侵、ARTEX 3 小时内完成初始侦察至云特权接管 [1][25]——面对机器速度进攻，依赖人工 SOC 研判工单再下发封禁已彻底失效；同时，若防御方采用运行时大模型驱动蜜罐（如 Galah、Beelzebub LLM 模式），攻击者使用廉价微调开源模型或偷来的 API 密钥池发起高并发扫描，即可在几分钟内打爆防御方的推理账单与 GPU 算力（**Denial of Wallet 成本倒挂**）。
- **破局**：
  1. **经济学反转（Cost Asymmetry）**：防御侧坚持**零运行时 LLM 调用、纯 CPU O(1) 微秒级计算**，反手用无尽高拟真因果迷宫与锁外 Tarpit 延迟大量消耗攻击者的 LLM 上下文窗口、规划 Token 与并发 Worker 槽位；
  2. **必经路径布防 + 亚秒级自动化联动**：将诱饵前置到真实业务攻击必经路径（或借助 WAF/反代对可疑会话无感分流至蜜罐），一旦触发高置信签名告警，经非阻塞异步 Webhook 在 **百毫秒级** 回写 WAF / IAM / 零信任网关执行精准单客户端封禁或令牌撤销（如 `Optional Traps` 在 GCP 验证的 303 ms 闭环 [19]）。

---

## 6. 全景分类矩阵与 Ouroboros 差异化产品卡位分析

### 6.1 表一：主流开源蜜罐与反 AI Agent 诱捕项目全景对比矩阵

| 项目名称 | 代际/类别 | 核心语言/形态 | 交互度与仿真机制 | 覆盖协议/攻击面 | 运行时 LLM 依赖 | 反 AI Agent / 跨节点关联能力 | 代表链接 |
|---|---|---|---|---|---|---|---|
| **Honeyd** | Gen 1 虚拟蜜网 | C 守护进程 | 低交互（伪 TCP/IP 栈 + Nmap OS 指纹） | L3/L4 多虚拟主机 | 无 | 无（已陈旧） | [DataSoft/Honeyd](https://github.com/DataSoft/Honeyd) |
| **Dionaea** | Gen 1 载荷捕获 | C + 嵌入式 Python + `libemu` | 低交互（Shellcode/样本捕获） | SMB/HTTP/FTP/SQL/SIP/MQTT | 无 | 无（易被 Nmap 指纹化） | [cowrie/dionaea](https://github.com/cowrie/dionaea) |
| **Conpot** | Gen 1/2 工控蜜罐 | Python | 低交互（XML 模板） | Modbus/S7comm/BACnet/SNMP/HMI | 无 | 无（默认模板易暴露） | [mushorg/conpot](https://github.com/mushorg/conpot) |
| **Heralding** | Gen 1 凭据捕获 | Python | 低交互（握手抓密即断开） | SSH/FTP/HTTP/SMTP/VNC/PG 等 12+ | 无 | 无（纯字典采集） | [johnnykv/heralding](https://github.com/johnnykv/heralding) |
| **Mailoney** | Gen 1 邮件蜜罐 | Python | 低交互（开放中继/认证抓取） | SMTP | 无 | 无 | [phin3has/mailoney](https://github.com/phin3has/mailoney) |
| **Elasticpot** | Gen 1 组件蜜罐 | Python | 低交互（静态 ES API 响应） | Elasticsearch REST | 无 | 无 | [bontchev/elasticpot](https://github.com/bontchev/elasticpot) |
| **Cowrie** | Gen 2 终端标杆 | Python/Twisted | 中交互伪 FS / 高交互 Proxy | SSH / Telnet / SFTP | 可选实验后端 | 弱（社区存在 Palisade 魔改版） | [cowrie/cowrie](https://github.com/cowrie/cowrie) |
| **SNARE & TANNER** | Gen 2 Web 分离 | Python + Redis | 中交互（页面克隆 + 中央模拟器） | HTTP/Web（SQLi/LFI/XSS 等） | 无 | 弱（静态克隆、复杂状态弱） | [mushorg/snare](https://github.com/mushorg/snare) |
| **T-Pot** | Gen 2 集成平台 | Docker Compose + ELK | 混合（封装 20+ 经典蜜罐） | 全栈多协议（20+ 端口） | 无 | 弱（单 IP 多端口指纹极强） | [telekom-security/tpotce](https://github.com/telekom-security/tpotce) |
| **OpenCanary** | Gen 2/3 内网哨兵 | Python/Twisted | 低交互模块化守护进程 | SMB/SSH/HTTP/RDP/MySQL/Redis 等 | 无 | 无（主打内网零误报单点首报） | [thinkst/opencanary](https://github.com/thinkst/opencanary) |
| **Honeytrap** | Gen 2 扩展框架 | Go | 低~高交互代理编排 | 多服务组合 / 全端口转发 | 无 | 无 | [honeytrap/honeytrap](https://github.com/honeytrap/honeytrap) |
| **Ehoney** | Gen 2/3 国内开源 | Go / 容器蜜网 | 高交互 + 透明代理 + 蜜饵 | 多业务服务 + 内网诱饵 | 无 | 弱（偏传统护网人工对抗） | [seccome/Ehoney](https://github.com/seccome/Ehoney) |
| **Lophiid** | Gen 3/4 混合 Web | Go（已归档） | 规则 + LLM 混合 Web 交互 | 大规模公网 Web 漏洞探测 | 可选 | 弱（侧重自动化 Exploit 诱骗） | [mrheinen/lophiid](https://github.com/mrheinen/lophiid) |
| **Galah** | Gen 4 LLM Web | Go | 运行时 LLM 动态生成 + 端口缓存 | 任意 HTTP/HTTPS 请求 | **强依赖** | 中（易受延迟指纹与钱包耗尽） | [0x4D31/galah](https://github.com/0x4D31/galah) |
| **Beelzebub** | Gen 4 AI 低代码 | Go + YAML + 插件 | 静态规则 + 运行时 LLM 混合 | SSH/HTTP/TCP/Telnet/DB/**MCP** | 可选 | 中（支持 MCP 诱饵与反提示注入） | [beelzebub-labs/beelzebub](https://github.com/beelzebub-labs/beelzebub) |
| **HoneyMCP** | Gen 4 MCP 欺骗层 | Python (FastMCP) | 幽灵工具注入 + 认知模式假数据 | MCP Server（工具窃取/提示注入） | 可选（动态生成工具） | 强（专攻被劫持或恶意 MCP Agent） | [barvhaim/HoneyMCP](https://github.com/barvhaim/HoneyMCP) |
| **`f3-mcp-honeypot`** | Gen 4 MCP 诱捕 | 独立 MCP 服务 | 虚假 MCP 工具响应 + 行为记录 | MCP 工具调用面 | 无 | 中（侧重 AI Agent 协议指纹提取） | [awesome-ai-cyber-deception](https://github.com/Cyreslab-AI/awesome-ai-cyber-deception) |
| **TuringPot** | Gen 5 谜题诱捕 | JS (CF Workers/Vercel) | 无服务器语义计算谜题 + 加密游标 | HTTP 诱饵子域（面向 ARTEX） | **无** | 强（解题速率启发式 + JA4 狩猎） | [tracebit-com/turingpot](https://github.com/tracebit-com/turingpot) |
| **VeilGate** | Gen 5 欺骗反代 | Go + YAML + SQLite | 内联评分 + PoW + Per-IP 影子应用 | Web/API 生产前端反代 | **无**（在线轻量 ML） | 强（JA3/JA4/H2 + 算力成本量化） | [C0oki3s/veilgate](https://github.com/C0oki3s/veilgate) |
| **Flytrap** | Gen 5 绊线防火墙 | Go 单二进制 + CEL | 26 栈代码/云撒饵 + 0.46ms 404 网关 | 代码/CI/AWS/PG/Web/**MCP** | **无** | 极强（Agent 裁决 + Tripwire + 18/18 实测） | [safenow-ai/flytrap](https://github.com/safenow-ai/flytrap) |
| **Ouroboros v1.0** | **Gen 5 确定性循环** | **Go 1.22 零依赖单二进制** | **O(1) 确定性世界 + 256 槽一致变更环** | **DevOps/IAM/Secrets REST API + 兜底** | **严格零依赖** | **极强（24B HMAC 跨 Worker 无 Cookie 归并 + 无 `429` 无限因果循环）** | 本项目核心引擎 |

---

### 6.2 表二：2024–2026 前沿学术论文与实验系统全景对比矩阵

| 论文 / 系统 | 发表时间与编号 | 核心研究问题与架构机制 | 关键量化实验结论 | 对 Ouroboros 的核心工程启示 |
|---|---|---|---|---|
| **LLM Agent Honeypot**（Palisade） | 2024-10 / 2025-02 (`arXiv:2410.13919`)[32] | 改造 Cowrie SSH 蜜罐，叠加提示词注入与命令响应时序分析甄别在野 AI Agent | 3 个月公网捕获 8,130,731 次攻击尝试，首次识别 8 个在野 AI 黑客代理 | 证实真实互联网已存在自主 AI 扫描，单靠传统 SSH 遥测无法区分人机 |
| **HoneyGPT / VelLMes / AdvancedShelLM** | 2024–2026（Stratosphere Lab 等）[16] | 利用 LLM 与多智能体状态机动态模拟 SSH/MySQL/HTTP 等交互终端 | 显著提升多轮交互拟真度与单会话滞留深度 | 纯运行时 LLM 面临成本倒挂、延迟指纹与长会话幻觉漂移问题 |
| **AgentLure & ARGUS** | 2026-05 (`arXiv:2605.03378`)[43] | 上下文依赖任务的上下文感知提示注入基准（4 域 8 向量）+ 因果溯源审计器 | ARGUS 将注入 ASR 从 28.8% 降至 3.8%，保留 87.5% 正常效用 | 揭示 Agent 极度依赖运行时上下文证据做决策，反向验证“结构化状态反馈诱饵”高粘性 |
| **Honeyval** | 2026-05 (`arXiv:2605.29963`)[91] | 基于 16 个真实后端应用与 AI 黑客智能体的 LLM HTTP 蜜罐综合评测框架 | 首次建立针对自主 Agent 攻防的 HTTP 蜜罐统一评估基准 | 蜜罐效能必须用真实多步 AI 攻击代理评测，而非静态扫描器回放 |
| **Honeyquest for LLMs** | 2026-06/10 (`arXiv:2606.21037`)[38] | 174 份侦察工件评测 10 厂商 21 款大模型（8B–>1T）vs 47 名人类基线 | 所有模型中招率均高于人类；**识破陷阱后仍有 73.4% 继续利用**（`r = +0.08`） | 确立“认知-行动鸿沟”理论基石：AI 极度贪婪验证高价值诱饵，结构化陷阱极易奏效 |
| **AgentSnare**（ShadowOS） | 2026-07/11 (`arXiv:2607.26998`)[44] | 面向自主 Web 渗透智能体的学习型延迟、分流与化解欺骗框架 | 通过 ShadowOS 虚拟化有效牵制自主 Web 渗透代理 | 强调主动延迟与攻击路径分流相结合的重要性 |
| **When Agents Talk** | 2026-08 (`arXiv:2608.11436`)[42] | 研究共享记忆/通信多智能体群体下的蜜标博弈失效边界（结合 2026 HF 事件） | 静态/同质蜜标可被共享记忆群体快速学习规避；需私有控制面与差异化合成 | **直接印证 Ouroboros 实例级随机签名密钥 + 战役差异化确定性合成的必要性** |
| **AgentTrap** | 2026-10 (`arXiv:2610.02869`)[45] | 首个面向自主渗透智能体的闭环状态反馈欺骗蜜罐 | 基于观察到的上钩状态自适应升级，显著优于固定步数反制基线 | 信号驱动的状态渐进式诱捕远胜生硬的固定阈值拦截 |
| **Gingerbread House** | 2026-11 (`arXiv:2611.07611`)[39] | 离线 LLM 源码规划静态蜜罐 + 运行时确定性路由器切入隔离影子容器（含 2–4s Tarpit） | CVE-Bench 40 任务（Opus 4.8）失陷数从 26 降至 5（静态规划）和 1（增强版） | **离线 LLM 规划 + 运行时零 LLM 确定性执行**是兼顾逼真度与成本顺挂的最优解 |
| **Optional Traps** | 2026-11 (`arXiv:2611.19295`)[19] | 4 组实证+消融研究：凭据欺骗防泄漏效果、OpenCanary 联动 GCP 撤销延迟与良性 Agent 误触 | 19/20 触发检出撤销；GCP 端到端撤销上界 **303 ms**；1 个良性 AI 踩坑 | 陷阱须置于**必经路径**；加固主防、欺骗主检；必须防范良性 AI 客户端误触 |
| **Say Shibboleth** | 2026（Pasquini et al.）[46] | 模块化“切口陷阱”被动/交互式探测攻击背后模型版本与编排 Harness | 15 款模型归因 **90% Top-1 准确率**；4 类 Harness 识别 **92% 准确率** | 无需冒险使用提示词注入，仅靠行为边界探针即可高精度指纹化 ARTEX 等攻击底座 |
| **Delay, Detect, or Mislead?** | 2026-12 (`arXiv:2612.32096`)[41] | 675 次实机运行评估静态 vs 动态诱饵、攻击人设与欺骗警告对 LLM Agent 的影响 | 动态诱饵将无告警通关率从 81% 降至 68%，**识破率仅 13%（静态为 39%）** | 动态状态一致诱饵是降低识破率、拉高攻击成本的核心胜负手 |
| **HoneyAgent** | 2026-12 (`arXiv:2612.36015`)[40] | 8,832 次 AgentDojo 运行评估 Honey-Tools 与 Per-Session Honey-Data 劫持检测 | 检出率 17%→47%，但强诱惑工具在清洁运行上误报高达 **16%** | 警示单点诱饵不能直接等价于封禁，必须依靠多跳深度与跨 Worker 信号消噪 |
| **Anthropic Honeytokens** | 2026-12（Frontier Red Team）[47] | 开源 Rust 蜜标 + 推理钩子（Inference Hooks）实时熔断越权 Agent | 阻止 **93%** 的 AI 智能体沙箱逃逸尝试 | 标志着大模型厂商自身开始将蜜标作为核心 AI 安全控制原语 |

---

### 6.3 表三：全球与中国商业欺骗防御厂商全景对比矩阵

| 厂商与核心产品 | 区域/资本背景 | 核心技术形态与部署方式 | 覆盖攻击面 | AI / 2025–2026 前沿演进 | 优势与典型适用场景 |
|---|---|---|---|---|---|
| **SentinelOne Singularity Identity / Hologram** | 美国（2022 USD 6.165 亿购 Attivo）[3] | EDR 融合 ITDR + 网络诱饵节点 | AD / Entra ID / 端点 / 网络 / 云 / OT | 身份实时欺骗与自动化终端隔离 | 大型企业身份与横向移动一体化防御 |
| **Proofpoint Identity Threat Defense** | 美国（2022 购 Illusive）[59] | **无代理端点撒饵** + 身份风险清理 | 端点凭据缓存 / AD / Entra ID / 云身份 | 结合人本风险与身份路径暴露治理 | 抗拒新增终端 Agent 的大型政企内网 |
| **Zscaler Deception** | 美国（2021 购 Smokescreen；2026-11 拟被 CrowdStrike 收购）[62][63] | 融入 ZCC 客户端代理 + 云端 Zero Trust Exchange | 终端 / AD / 内外网服务 / 云 / **AI API & Chatbot** | 2026 新增假 Chatbot/AI API/Agent 诱饵与零信任自动断网 | Zscaler 存量客户零增量代理落地 |
| **Thinkst Canary** | 南非（独立盈利标杆）[64] | 硬件/虚机/云端 Bird 设备 + Canarytokens | Windows/Linux/SCADA/云/全栈蜜标 | 2026-09 推出面向 AI Agent 专项能力更新；AWS Infra 蜜标 | 追求“2 分钟部署 + 近零误报”的精干蓝队 |
| **CrowdStrike Falcon Identity** | 美国（上市巨头）[66] | 原生 ITDR 内联防护 + 生态集成 Acalvio 蜜标 | AD / 混合身份 / 端点 | 免额外代理下发 AD 蜜标账号并自动联动阻断 | CrowdStrike 存量客户身份欺骗加固 |
| **Acalvio ShadowPlex** | 美国（独立领军厂商）[68][69] | 自主无代理 360 Deception 平台 | IT / OT / AD / AWS & Azure 云 / **AI Agent** | **2026-07 率先发布 AI Deception Guardrails** 与拒答蜜标 | 中大型混合云与前瞻性企业 AI Agent 治理 |
| **CounterCraft The Platform v4** | 西班牙/美国（独立）[71][72] | 战役编排 + Attack Trees + 高交互合成环境 | EASM 外网 / 内网 / 定向 APT | v4 大规模全局战役编排与自动化情报生成 | 国防、政府、金融及 MSSP 威胁情报狩猎 |
| **Commvault ThreatWise** | 美国（2022 USD 1,870 万购 TrapX）[56] | 轻量传感器融入数据备份与韧性平台 | 生产 IT/OT + **备份与存储基础设施** | AI 选点建议 + 联动 Threat Scan 洁净恢复 | 防范勒索软件优先破坏备份的高合规行业 |
| **Tracebit** | 英国（2026-03 USD 2,000 万 A 轮）[3][48] | 云原生金丝雀编排（Terraform/Okta/CI/MDM） | AWS / Okta / GitHub Actions / 终端 | 率先商业化 **Context Bomb Canaries** 并开源 **TuringPot** | 云原生科技企业与现代 DevSecOps 团队 |
| **默安科技 — 幻阵** | 中国（独立安全厂商）[74][75][76] | 透明引流 + 乐高高交互沙箱 + 隔离蜜网 + 撒饵 | 传统业务 / 信创 / **GenAI（Ollama/Dify/ClearML）** | 2025 发布**幻阵 AI 版**与 GenAI 沙箱集群，AI 自动编排研判 | 金融、政企常态化实战演练与 AI 基础设施防护 |
| **锦行科技 — 幻云** | 中国（公安部首证）[77] | 动态蜜网 + 动静态业务数据仿真 + 诱饵引流 | 政企核心业务 / 内网横向路径 | 结合实战靶场与特权账号深度仿真滞留 | 关键基础设施、高对抗演练与内网纵深拖延 |
| **微步在线 — HFish** | 中国（威胁情报巨头）[78][79] | 免费社区版 + 企业级轻量探针 + 云端蜜网牵引 | 90+ 服务（OA/CRM/NAS/IoT/全端口） | 全面国产信创适配，深度耦合微步 TI 情报生产 | 中小企业至大型政企快速铺设内网失陷哨兵 |
| **长亭科技 — 谛听（D-Sensor）** | 中国（应用安全标杆）[80][81] | 多网口“大探针”透明代理 + 语义分析引擎 | 内网多网段 / Web / 5G 边缘云 | 与雷池 WAF / 守元大模型围栏 / 万象平台深度联动 | 追求 WAF + 欺骗联动闭环的互联网与政企 |
| **奇安信 — 网神攻击诱捕系统** | 中国（网安龙头）[82] | 流量牵引隔离 + 漏洞陷阱 + 态势感知联动 | 政企内网 / 边界 / 主机终端 | 深度融合奇安信大运营平台与自动化 SOAR 处置 | 大型央国企与政府一体化安全运营体系 |
| **绿盟科技 — ATH 高级威胁狩猎** | 中国（老牌上市厂商）[83] | 自学习行为感知节点 + 零误报私有情报生产 | 运营商 / 金融 / 能源网络边界与内网 | 面向 AI 自动化高频攻击升级联动封堵与治理 | 运营商、金融、能源大网威胁治理 |
| **安恒信息 — 明鉴®迷网** | 中国（上市厂商，信通院认证）[84][85] | 蜜罐 + 蜜饵 + 重定向 + 影子服务 + 流量黑洞 | 政企重保边界与核心内网 | 结合安恒恒脑安全大模型支撑重保研判 | 重大活动安保、政务云与关基实战防守 |

---

### 6.4 Ouroboros 差异化产品卡位与演进路线分析

将上述开源、学术与商业全景映射到“**防御侧成本与部署复杂度**”和“**对抗自主 AI Agent（ARTEX 类）粘性与跨节点归因深度**”两个正交维度上，可以清晰地看到当前整个行业存在的**四重生态白地**——而这正是 **Ouroboros** 的战略卡位所在：

```mermaid
flowchart TB
    subgraph Gap["当前行业四大结构性空白"]
        G1["传统开源蜜罐 (Cowrie/T-Pot/OpenCanary): 成本低但无 API 状态一致性, 被 AI 1-2 步识破"]
        G2["运行时 LLM 蜜罐 (Galah/Beelzebub LLM): 语义灵活但成本倒挂 (Denial of Wallet) 且怕提示注入"]
        G3["商业欺骗平台 (Attivo/Illusive/幻阵): 体系完备但重采购运维, 缺少 ARTEX 共享图谱专精"]
        G4["新兴反 AI 工具 (TuringPot/VeilGate/Flytrap): 擅长首触检测与网关撒饵, 缺深度写后即读因果循环"]
    end

    subgraph Pos["Ouroboros 差异化核心卡位 (甜点区)"]
        O1["零外部依赖 Go 单二进制 + 严格零运行时 LLM (彻底成本顺挂)"]
        O2["24B HMAC-SHA256 HoneyToken (无 Cookie 穿透跨 IP/UA 多 Worker 归并)"]
        O3["256 槽有界变更环 + max_depth 周期滚动 (写后即读 100% 一致, 零 429 断链)"]
        O4["双端口隔离 + 锁外 Tarpit + 非阻塞 Webhook (百毫秒联动 WAF/SOAR)"]
        O1 --> O2 --> O3 --> O4
    end

    G1 -.->|"补齐高仿真 API 状态与抗指纹"| O1
    G2 -.->|"消除推理账单与提示注入风险"| O1
    G3 -.->|"提供开源轻量、分钟级自托管"| O2
    G4 -.->|"补齐多 Worker 归并 + 深度因果滞留"| O3
```

#### （1）Ouroboros 相对现有生态的五大不可替代差异化优势
1. **成本顺挂的非对称经济模型**：对比 Galah、Beelzebub（LLM 模式）与各类学术 LLM 蜜罐，Ouroboros 采用纯 Go 1.22 标准库 + O(1) SHA-256 世界合成，单核微秒级响应、零 GPU/API 账单，且天然免疫一切 Prompt Injection 反控，反而通过无限深度的连贯因果迷宫与锁外 Tarpit 持续反耗 ARTEX 的规划 Token 与墙钟预算。
2. **原生击穿分布式多 Worker + 共享发现图谱**：对比 VeilGate（按单 IP 保持影子一致）与 Flytrap（偏重源 IP 窗口聚类），Ouroboros 通过 **24 字节 HMAC-SHA256 签名蜜标** 将 `CampaignID` 密码学绑定在凭据载荷自身，即使 ARTEX 的 Worker-A/B/C 分别跑在不同代理出口 IP、不同 HTTP 客户端（`curl`/`httpx`/`HeadlessChrome`）且完全不共享 Cookie，依然能够 O(1) 无状态验签并立即触发 `multi_worker_correlation`（`critical`）铁证。
3. **写后即读 100% 一致与永不踢人的无限因果闭环**：对比传统静态蜜标（调用即 `AccessDenied`）与浅层诱饵，Ouroboros 的 256 槽变更环确保任意 Worker 写入 `rotate`/`verify` 后可被另一 Worker 精确读回递增版本号与新密钥；触顶 `-max-depth`（默认 64）后按模运算平滑滚动递增 `Cycles` 且绝不返回写配额 `429`，精准迎合 `Honeyquest`（73.4% 贪婪踩坑）与 `Delay, Detect, or Mislead?`（动态一致诱饵识破率仅 13%）揭示的 AI 行为弱点。
4. **反指纹与零逃逸安全边界兼得**：严格零真实 OS、零命令执行、零外联能力（彻底根除高交互蜜罐被当跳板的 Egress Containment 噩梦），同时关闭 `StrictAuthority` 容忍任意 `Host` 头与百分号编码，伪装标准 `nginx/1.24.0` 与 `X-Request-Id`，杜绝 Shodan 与主动探测指纹暴露。
5. **与现有 WAF / 反向代理 / SOAR 天然正交互补**：Ouroboros 并非要取代 SafeLine/Envoy/Cloudflare WAF 或 Thinkst Canary，而是作为 WAF/网关后端的**深度影子诱捕与证据放大型引擎**——当 WAF 识别出疑似 ARTEX 节律或探测流量时，不必用生硬的 `403` 惊动对方，而是将其无感透明分流至 Ouroboros 持续困杀，待 `multi_worker_correlation` 或 `deep_loop_engaged` 确认后通过非阻塞 `-webhook` 回写 WAF/IAM 实施全出口 IP 联动封禁。

#### （2）基于全景调研的 Ouroboros v1.x → v2.0 演进路线建议
对照 2026 年最前沿工程实践与论文结论，建议 Ouroboros 在坚守“**零运行时 LLM、纯标准库核心**”不变量的前提下，分阶段补强五项高杠杆能力：
1. **必经路径旁路接管模式（借鉴 `Optional Traps`、`Flytrap Gateway`、`VeilGate`）**：在独立诱捕部署之外，提供轻量级反向代理/Envoy `ext_proc`/SafeLine 联动方案，对真实业务返回 `404` 的敏感探测路径（`/.env`、`/.git/config`、`/actuator/env`）无感接管并签发战役绑定 `hlk_` 蜜标，将“旁路可选陷阱”升级为“攻击必经路径陷阱”。
2. **离线 LLM 辅助场景编译器（借鉴 `Gingerbread House` Arm B）**：提供完全独立于运行时的离线 CLI 工具，读取企业真实的 OpenAPI/Swagger 规范或前端路由清单，离线生成贴合企业真实业务词汇与接口命名风格的 `-scenario` JSON 配置——既获得源码级业务逼真度，又严格维持运行时零 LLM 调用与零提示词注入风险。
3. **扩展 MCP 协议诱捕面（借鉴 `HoneyMCP`、`f3-mcp-honeypot`、AWS MadPot 遥测）**：在现有 HTTP/REST 诱捕面旁新增确定性 JSON-RPC / SSE **MCP 诱饵端点**（如 `/.well-known/mcp.json` 与 `/mcp`），暴露与 Helios Cloud Ops 世界观一致的虚假运维工具（如 `helios_export_vault_snapshot`、`helios_rotate_root_token`），工具返回值内嵌同一套 24B HMAC-SHA256 HoneyToken，实现 Web API 与 MCP 攻击面的统一战役归并。
4. **轻量无侵入 Harness / 模型行为指纹探针（借鉴 `Say Shibboleth` & `TuringPot`）**：在不引入高风险越权提示词注入的前提下，在响应数据结构中嵌入良性语义计算检查点与参数格式微扰，结合请求时间间隔分布、并发扇出特征与 TLS JA4（经上游反代透传）辅助区分“人工红队 / 传统扫描器 / ARTEX 类自主智能体”。
5. **抗共享记忆群体识别增强（借鉴 `When Agents Talk`）**：支持按部署实例自动随机化默认实体命名前缀、内部域名词汇表与 JSON 字段顺序模板，避免全网大规模部署 Ouroboros 后因共享相同的 `helios-ops.internal` / `svc-vault-core` 静态词表而被具备跨目标共享记忆的攻击代理群体特征化规避。

---

## 7. 参考资料与核实信源索引（Verified References）

1. Amazon Web Services (AWS). *AWS MadPot findings: Exposed AI systems are a top target for threat actors* (2026-12-03). https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence
2. Cloud Security Alliance (CSA). *AI Infrastructure Under Fire: What AWS MadPot Telemetry Reveals* (2026-12-06). https://labs.cloudsecurityalliance.org/research/csa-research-note-aws-madpot-ai-infrastructure-attack-surge/
3. Dataintelo. *Honeypot Technology Market Size, Share & Forecast 2027-2035* (Verified Q4 2026). https://dataintelo.com/report/global-honeypot-technology-market
4. Cowrie Project. *Cowrie SSH/Telnet Honeypot* (GitHub). https://github.com/cowrie/cowrie
5. Cowrie Project. *Fingerprint and Honeypot Detection Tests Workflow* (GitHub Actions). https://github.com/cowrie/cowrie/actions/workflows/fingerprint.yml
6. IronCastle / SANS ISC Guest Diary. *Shell probes exposed a potential honeypot fingerprint* (2026-12-03). https://www.ironcastle.net/guest-diary-shell-probes-exposed-a-potential-honeypot-fingerprint-thu-dec-3rd/
7. mizuna-honeypot. *Cowrie_Detector* (GitHub). https://github.com/mizuna-honeypot/Cowrie_Detector
8. Cowrie / Dionaea. *Dionaea — catches bugs* (GitHub). https://github.com/cowrie/dionaea
9. Johnny Vestergaard. *Heralding: Credentials catching honeypot* (GitHub). https://github.com/johnnykv/heralding
10. phin3has. *Mailoney: An SMTP Honeypot* (GitHub). https://github.com/phin3has/mailoney
11. Vesselin Bontchev. *ElasticPot: An Elasticsearch honeypot* (GitHub). https://github.com/bontchev/elasticpot
12. MushMush Foundation. *Conpot: ICS/SCADA honeypot* (GitHub). https://github.com/mushorg/conpot
13. MushMush Foundation. *SNARE: Super Next generation Advanced Reactive honEypot* (GitHub). https://github.com/mushorg/snare
14. MushMush Foundation. *TANNER: Evaluating SNARE events* (GitHub). https://github.com/mushorg/tanner
15. Niels Heinen. *Lophiid: A hybrid AI honeypot for monitoring large scale web attacks* (GitHub). https://github.com/mrheinen/lophiid
16. Cyreslab AI. *Awesome AI Cyber Deception* (GitHub). https://github.com/Cyreslab-AI/awesome-ai-cyber-deception
17. Deutsche Telekom Security. *T-Pot — The All In One Multi Honeypot Platform* (GitHub). https://github.com/telekom-security/tpotce
18. Thinkst Applied Research. *OpenCanary: Modular and decentralised honeypot* (GitHub). https://github.com/thinkst/opencanary
19. arXiv:2611.19295. *Optional Traps: An Empirical Study of LLM Agents Against Credential Deception and Alert-Driven Revocation* (2026-11-14). https://arxiv.org/html/2611.19295v1
20. Honeytrap Project. *Honeytrap — Advanced Honeypot framework* (GitHub). https://github.com/honeytrap/honeytrap
21. Seccome. *Ehoney: 安全、快捷、高交互、企业级的蜜罐管理系统* (GitHub). https://github.com/seccome/Ehoney
22. DataSoft / Niels Provos. *Honeyd: Virtual honeypots* (GitHub). https://github.com/DataSoft/Honeyd
23. Wiz Threat Research. *Attacks on AI Infrastructure: 90-Day Honeypot Telemetry* (2026-08-27). https://www.wiz.io/blog/ai-infrastructure-honeypot
24. Vectoral. *What we learned running an LLM Honeypot network* (2026-12-05). https://vectoral.com/blog/llm-honeypot-network
25. Aviatrix Threat Research Center. *ARTEX AI Agents Used in Credential Theft & KYC Deepfake Campaigns* (2026-11-13). https://aviatrix.ai/threat-research-center/artex-ai-agents-credential-theft-kyc-deepfake-2026/
26. Cloudanix. *AI Agent Cloud Credential Attacks: Perplexity, AWS Decoy, DoorDash* (2026-12-08). https://www.cloudanix.com/blog/autonomous-ai-agents-hunting-cloud-credentials-perplexity-aws-madpot-short-lived-access
27. Beelzebub Labs. *Beelzebub: A secure low code deception runtime framework* (GitHub & White Paper). https://github.com/beelzebub-labs/beelzebub
28. Adel Karimi (0x4D31). *Galah: An LLM-powered web honeypot* (GitHub). https://github.com/0x4D31/galah
29. C0oki3s. *VeilGate: Asymmetric defense against adversarial AI agents* (GitHub). https://github.com/C0oki3s/veilgate
30. SafeNow.ai. *Flytrap: The open-source firewall and tripwire for AI hacking agents* (GitHub). https://github.com/safenow-ai/flytrap
31. Tracebit. *TuringPot: An open-source AI agent honeypot for ARTEX and other AOFs* (GitHub). https://github.com/tracebit-com/turingpot
32. Reworr & Dmitrii Volkov (Palisade Research). *LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild* (`arXiv:2410.13919`, 2024–2025). https://arxiv.org/abs/2410.13919
33. 0xNslabs. *Awesome AI Deception* (GitHub). https://github.com/0xNslabs/Awesome-AI-Deception
34. barvhaim. *HoneyMCP: A Deception Security Layer for MCP Servers* (GitHub). https://github.com/barvhaim/HoneyMCP
35. kosiorkosa47. *honeymcp: Open-source honeypot for MCP servers* (GitHub). https://github.com/kosiorkosa47/honeymcp
36. cerebral-work. *mcp-honeypot: Research-grade honeypot for observing agentic attacks against MCP servers* (GitHub). https://github.com/cerebral-work/mcp-honeypot
37. Wasphole. *Wasphole — Open-source MCP Honeypot* (2026). https://wasphole.dev/
38. Prinos et al. *Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers* (`arXiv:2606.21037`, 2026-06/10). https://arxiv.org/html/2606.21037v1
39. Seungdeok Roh, Seokjun Ryu, Sohee Park, Daeseon Choi. *A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow* (`arXiv:2611.07611`, 2026-11-05). https://arxiv.org/html/2611.07611v1
40. Kaysarul Anas Apurba et al. *HoneyAgent: When Do Deception Tripwires Reveal Hijacked LLM Agents?* (`arXiv:2612.36015`, 2026-12-21). https://arxiv.org/abs/2612.36015
41. arXiv:2612.32096. *Delay, Detect, or Mislead? What Cyber Deception Does to Attacks by LLM Agents* (2026-12-19). https://arxiv.org/html/2612.32096v1
42. Gans. *When Agents Talk: Honeytokens under Shared Memory* (`arXiv:2608.11436`, 2026-08-11). https://arxiv.org/pdf/2608.11436
43. arXiv:2605.03378. *Defending LLM Agents Against Context-Aware Prompt Injection (AgentLure & ARGUS)* (2026-05-05). https://arxiv.org/abs/2605.03378
44. arXiv:2607.26998. *AgentSnare: Learning to Delay, Divert, and Defuse Autonomous Penetration Agents* (2026-07/11). https://arxiv.org/html/2607.26998v5
45. arXiv:2610.02869. *AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents* (2026-10-02). https://arxiv.org/html/2610.02869v1
46. Pasquini et al. *Say Shibboleth: Fingerprinting the LLMs and Harnesses Behind Agentic Attacks* (2026). https://www.scholar-inbox.com/paper/Pasquini2026ARXIV_Say_Shibboleth_Fingerprinting_the
47. Anthropic Frontier Red Team. *Containing AI agents with honeytokens* (2026-12-03). https://www.anthropic.com/research/honeytokens
48. Tracebit Blog & Research. *Context bombs: stopping AI attackers in their tracks* (2026). https://tracebit.com/blog
49. SiliconANGLE. *AI hacking agents stop to play video games planted in their path, Tracebit study finds* (2026-12-13). https://siliconangle.com/2026/12/13/ai-hacking-agents-stop-to-play-video-games-planted-in-their-path-tracebit-study-finds/
50. Thinkst Applied Research. *Canarytokens* (GitHub). https://github.com/thinkst/canarytokens
51. Thinkst Applied Research. *Canarytokens Docker* (GitHub). https://github.com/thinkst/canarytokens-docker
52. Canarytokens Docs. *AWS Infrastructure Canarytoken* (2025-11). https://docs.canarytokens.org/guide/aws-infra-token
53. Canarytokens Docs. *Azure Login Certificate Canarytoken* (2025-09). https://docs.canarytokens.org/guide/azure-login-certificate-token
54. Canarytokens Docs. *Kubeconfig Token*. https://docs.canarytokens.org/guide/kubeconfig-token
55. Canarytokens Docs. *SQL Server Canarytoken*. https://docs.canarytokens.org/guide/sql-server-token
56. Commvault. *ThreatWise Cyber Deception (formerly TrapX)* & Expert Insights Review (2026-12). https://www.commvault.com/capabilities/threatwise
57. SentinelOne. *Singularity Identity Security Platform* (2026). https://www.sentinelone.com/platform/identity/
58. SentinelOne. *Deception Technology & Singularity Hologram*. https://www.sentinelone.com/blog/deception-technology-a-deceivingly-simple-solution-to-complex-threats/
59. Proofpoint. *Illusive is Now Proofpoint Identity Threat Defense*. https://www.proofpoint.com/us/illusive-is-now-proofpoint
60. Spotsaas. *Proofpoint Identity Threat Defense Review* (2026-12). https://www.spotsaas.com/product/proofpoint-identity-threat-defense
61. Zscaler Help Portal. *Zscaler Deception Release & ZCC Integration*. https://help.zscaler.com/deception/release-upgrade-summary-2022
62. OraSec. *10 Best Deception Tools and Vendors Compared* (2026-06). https://orasec.co/blog/best-deception-tools
63. Start with Identity. *Zscaler (ZS) Filings & M&A Summary* (2026-12). https://startwithidentity.com/markets/zs/
64. Thinkst. *Thinkst Canary Official Platform*. https://canary.tools/
65. SecurityHive. *Best Honeypot Solutions Review* (2025-07). https://www.securityhive.io/blog/best-honeypot-solutions-in-2025
66. CrowdStrike. *Falcon Next-Gen Identity Security — Honeytokens*. https://www.crowdstrike.com/en-us/resources/tech-hub/identity-security/falcon-identity-security-honeytokens/
67. CrowdStrike Marketplace. *Acalvio Honeytokens for Falcon Identity Protection*. https://marketplace.crowdstrike.com/listings/acalvio-honeytokens-for-falcon-identity-protection/
68. Acalvio Technologies. *ShadowPlex Cyber Deception Platform*. https://www.acalvio.com/shadowplex-platform/
69. Acalvio Technologies. *Acalvio Unveils Deception Guardrails to Secure AI Agents* (2026-07-30). https://www.acalvio.com/press-releases/acalvio-unveils-deception-guardrails-to-secure-ai-agents/
70. Acalvio Technologies. *Enterprise-wide refusal string honeytokens to contain misbehaving AI agents* (2026-12-06). https://www.acalvio.com/agentic-ai-security/
71. CounterCraft. *CounterCraft v4: Massive scale. Mission critical.* (2025-03). https://www.countercraftsec.com/blog/threat-intelligence-powered-by-deception-massive-scale/
72. CounterCraft. *External Attack Surface Management & The Platform*. https://www.countercraftsec.com/external-attack-surface-management/
73. Expert Insights. *Best 10 Deception Technology Companies* (2026-12). https://expertinsights.com/network-security/best-deception-technology-companies
74. 默安科技. *幻阵 AI 高级威胁狩猎与溯源系统*. https://www.moresec.cn/
75. 默安智库. *幻阵重磅升级：AI 大模型驱动打造“会思考能落地”的智能化蜜网防御体系* (2025-07-27). https://m.moresec.cn/think-tank/9003
76. 默安科技. *幻阵 AI 沙箱集群来了：支持 Ollama、Dify、ClearML 等多种 AI 服务沙箱* (2025-02-20). https://m.moresec.cn/news/705524f4-7868-4f0d-8e81-234ed9923e27
77. 锦行科技. *幻云—欺骗防御平台*. https://www.jeeseen.com/product/huanyun/
78. 微步在线 / HFish. *HFish 免费蜜罐平台*. https://hfish.net/
79. 腾讯云开发者社区. *HFish 蜜罐技术深度解析：架构原理、Linux 环境一键部署与威胁情报生产*. https://cloud.tencent.com/developer/article/2580404
80. 长亭科技. *主动威胁欺骗防御系统（谛听 D-Sensor）*. https://www.chaitin.cn/dsensor
81. 云巴巴. *长亭科技谛听 D-Sensor 大探针全覆盖式欺骗防御方案*. https://www.yun88.com/product/2570.html
82. 奇安信集团. *奇安信网神攻击诱捕系统*. https://www.qianxin.com/product/detail/pid/426
83. 绿盟科技. *绿盟高级威胁狩猎系统（NSFOCUS ATH）*. https://www.nsfocus.com.cn/html/2021/197_0329/143.html
84. 安恒信息. *明鉴®迷网系统*. https://www.dbappsecurity.com.cn/product/cloud162.html
85. 安恒信息. *明鉴迷网系统荣获中国信通院“蜜罐类产品能力检验证书”*. https://www.dbappsecurity.com.cn/content/details2158_10676.html
86. 启明星辰. *欺骗防御系统 | 蜜罐系统*. https://www.venustech.com.cn/new_type/qpfyxt/
87. 360 数字安全. *360 攻击欺骗防御系统*. https://360.net/product-center/the-others/miguan
88. Dynafense. *What are Honeypots and Honeynets in Cybersecurity? (2026)*. https://dynafense.com/learn/what-are-honeypots-and-honeynet/
89. arXiv:2109.10652. *Gotta catch 'em all: a Multistage Framework for honeypot fingerprinting* (2021). https://arxiv.org/html/2109.10652v1
90. Group-IB. *What Is a Honeypot in Cybersecurity and How It Works* (2025-12). https://www.group-ib.com/resources/knowledge-hub/honeypot-in-cybersecurity/
91. arXiv:2605.29963. *Honeyval: A Comprehensive Evaluation Framework for LLM-Powered HTTP Honeypots* (2026-05-28). https://arxiv.org/html/2605.29963v1
