# 焦油坑、无限迷宫与循环陷阱全景研究（Tarpits, Labyrinths & Cyclic Traps）

> **研究定位**：Ouroboros 主动防御全景研究专题 #3 ｜ **成文基线**：2026 年 12 月
>
> **关联文档**：[产品总览](../../README.md) · [ARTEX 威胁模型](../threat-model-artex.md) · [欺骗面与衔尾蛇因果循环设计](../deception-design.md) · [系统架构与包契约](../architecture.md) · [主动防御评估体系](../evaluation.md)

---

## 执行摘要

在传统网络安全对抗中，“阻断（Block / `403` / `RST`）”与“焦油坑（Tarpit）”代表了两种截然不同的博弈哲学：前者通过立即拒绝连接来止损，但同时向攻击者免费馈赠了明确的**失败反馈信号**；后者则通过协议层拖延、拓扑层迷宫或语义层因果闭环，将防御目标从“立即赶走”转为**最大化攻击者的时间、连接、上下文与推理预算消耗，并在此过程中提取高置信度归因证据**。

2025—2026 年，随着以 **ARTEX**（2026 年 7 月开源、10 月闭源后衍生出 12,000+ 副本与 200+ 修改分支，占 Cloudflare 观测到的 AI 渗透编排器流量 60% 以上）为代表的**多智能体自主进攻框架（Agentic Offensive Frameworks, AOFs）**进入大规模实战，焦油坑技术完成了跨越四分之一世纪的三次范式跃迁：

1. **第一代（2000—2019）：L4–L7 协议焦油坑**（LaBrea、`xt_TARPIT`、OpenBSD `spamd`、Endlessh、HellPot）——利用 TCP 零窗口、SMTP 逐字节结巴、SSH 预横幅规范等协议边界消耗扫描器套接字与墙钟时间，但对具备短超时、多代理轮换与语义规划的 AI Agent 几乎失效。
2. **第二代（2025—2026）：反 AI 爬虫无尽迷宫**（Nepenthes、Iocaine、Quixotic、Gargantua、Cloudflare AI Labyrinth）——以马尔可夫乱语或预生成无关文本配合海量超链接困住无视 `robots.txt` 的训练爬虫，但对目标驱动、按高价值资产打分搜索的渗透 Agent 缺乏吸引力，一触即弃。
3. **第三代（2025—2026）：面向自主进攻 Agent 的有状态循环陷阱与交互迷宫**（Mantis `agent-tarpit`、Chicane、`artex-maze`、Mazetrix CE、`agent-trap`、Trapman、WebMaze、Gingerbread House、AgentSnare、LLMHoney-Engage 以及 **Ouroboros**）——以零运行时 LLM 确定性合成或轻量轨迹自适应内核，提供**写后即读一致、凭据可跨 Worker 兑现、层级递进且有界滚动**的仿真业务因果链，精准打击自主进攻框架的 **Token 复利税（Context Compound Interest）**与**正反馈追逐偏置**。

本专著基于 2024—2026 年已公开的学术论文、RFC 规范、开源代码与在野攻防样本（包括 2026 年 11 月截获的自带反蜜罐检测与 40 请求熔断器的在野分支 **`ARTEX-ymh`**，以及 2026 年 12 月针对 45 款开源 AI 攻击框架的源码审计研究），系统剖析焦油坑与循环陷阱的四代演进、底层机制、反制失效机理、非对称经济学数学模型及面向 Ouroboros v1.0 → v2.0 的工程演进路径。

---

## 1. 网络与传输层经典焦油坑（L4–L7 Protocol Tarpits）

焦油坑（Tarpit，德语称 *Teergrube*）最初诞生于反垃圾邮件与反高速蠕虫战场。其核心工程思想并非构造逼真业务，而是**精准利用协议 RFC 中的合法宽容条款（Permissive Clauses）与状态机超时不对称性**，以极低防御侧内存/CPU 代价锁死攻击端并发槽位。

### 1.1 TCP 与内核层：LaBrea、Zero-Window Persist 与 `xt_TARPIT`

1. **LaBrea（Tom Liston，2001）**：
   - **针对威胁**：2001 年 Code Red / Nimda 等多线程高速扫描蠕虫。
   - **底层机制**：LaBrea 在二层监听局域网内无人应答的 ARP `who-has` 请求（默认静默等待 3 秒并排除主动 ARP 与免费 ARP 声明的真实主机），随后以伪造 MAC 地址代为应答，接管整段未分配 IP 地址空间。收到任意 TCP `SYN` 后，LaBrea 伪造 `SYN/ACK` 完成握手，并在后续交互中依据 TCP 流量控制规范（`RFC 1122` / `RFC 9293`）**通告极小或零接收窗口（Zero Window，`Win=0`）**，且忽略客户端的 `FIN`/关闭探测或保持无状态应答。
   - **协议滞留效应**：客户端协议栈进入 **TCP Persist Timer（持续计时器）**状态，按指数退避周期性发送 Zero Window Probe（零窗口探测包），而非立刻触发连接失败。由于 LaBrea **不在本机内核维护完整 Socket 状态机**，单台低配主机即可在近乎零内存消耗下长期拖死数万蠕虫扫描线程。
2. **Linux Netfilter `xt_TARPIT` / `iptables -j TARPIT`（`xtables-addons`）**：
   - 将 LaBrea 思想下沉至 Linux 内核 Netfilter 钩子：在内核路径直接捕获入站 TCP 连接、完成无状态握手并置零窗口，彻底应用层无关。`xtables-addons` 同时衍生出 `DELUDE`（`SYN` 回 `SYN/ACK`、其余回 `RST`，欺骗半开扫描器误判端口开放）与 `CHAOS`（随机混合 `REJECT`/`DELUDE`/`TARPIT` 扰乱扫描测绘）。
   - **经典工程陷阱（Conntrack 反向耗尽）**：若启用了 `nf_conntrack` 连接追踪而未在 `raw` 表中配置 `-t raw -A PREROUTING -p tcp --dport <port> -j CT --notrack`，每一个被 `TARPIT` 拖住的恶意连接都会在防御侧内核占据一条长期不释放的 `conntrack` 表项，高并发下反而先打满防御侧防火墙与上游 NAT 路由器的状态表。

### 1.2 应用协议层：SMTP Teergrube、SSH Endlessh 与多协议 IoT 焦油坑

| 经典实现 | 协议层 / 依据规范 | 核心拖延机制（Protocol Loophole） | 防御侧开销与实测滞留 |
|---|---|---|---|
| **SMTP Teergrube & OpenBSD `spamd(8)`**（2003+） | SMTP（`RFC 5321`）+ `pf(4)` | 利用 SMTP 允许长延迟多行响应（`451-...` 行间停顿 15s+）及 **`spamd` 1 字节/秒“结巴（Stutter）”发送**（灰名单默认结巴 10s，黑名单或命中低优先级 MX `-M` 陷阱则持续结巴直至断连） | 单守护进程支撑数千垃圾邮件连接；合法 MTA 遵从 `451` 重试进入 `<spamd-white>` 白名单，劣质发信机超时放弃 |
| **Endlessh**（Chris Wellons，2019） | SSH 传输层（`RFC 4253 §4.2`） | `RFC 4253 §4.2` 允许服务端在发送 `SSH-` 版本标识前发送**任意数量**的“其他数据行”（只要不以 `SSH-` 开头且单行含 CRLF ≤ 255 字节）。Endlessh 默认每 10 秒发送一条随机非 `SSH-` 文本，永不进入密钥交换与认证阶段 | 零加密、零认证、零 Shell 攻击面；99.999% 时间处于定时休眠；作者实测单机峰值同时困住 **1,378** 个扫描 Bot，部分连接滞留达数周 |
| **EventHorizon**（DTU，2026 年 5 月） | 多协议 IoT（Telnet `RFC 854` / CoAP `RFC 7959` / MQTT QoS 2 / UPnP / SSH） | 将协议级焦油坑扩展至多协议物联网面：Telnet 陷入 `RFC 854` 选项协商死循环；CoAP 利用 `RFC 7959` Block2 分块传输实施无尽响应；MQTT 停滞于 QoS 2 四步握手 | 实网部署捕获 **171,166** 次会话，累计消耗攻击者 **52.56 年**连接时长，平均单防御侧 CPU/内存成本极低 |
| **HellPot**（`yunginnanet/HellPot`）与 HTTP/1.1–HTTP/2 慢滴 | HTTP/1.1 Chunked / HTTP/2 `DATA` 帧 / TLS 握手 | 对违背 `robots.txt` 访问 `/wp-login.php` 等禁区的客户端返回 `200 OK` 并以 `fasthttp` 无限流式吐出马尔可夫文本（尼采《悲剧的诞生》），永不发送流结束标记；Nginx `limit_rate`、HAProxy `http-request tarpit` 或定制引擎（如 `bindii`）则通过逐块慢滴（Chunked / HTTP/2 `DATA` frames）拉长单次响应 | 容易触发 **Reverse Slowloris（反向慢速拒绝服务）**风险：2025—2026 年 **Healthchecks.io 故障复盘**证实，当客户端高并发重试而 HAProxy 使用 `http-request tarpit` 扣留连接时，负载均衡器自身 `maxconn` 槽位先被耗尽，导致正常用户大面积超时 |

### 1.3 HTTP/1.1 Chunked、HTTP/2 流控与 TLS 慢滴机理及 Self-DoS 边界

相比 TCP/SSH 焦油坑，现代 Web 焦油坑必须面对 HTTP/1.1 持久连接、HTTP/2 多路复用与 TLS 终止三层协议约束，其工程实现分化出三种典型拖延原语：

1. **HTTP/1.1 Chunked Transfer-Encoding 逐块慢滴**：服务端先立即吐出 `200 OK` 状态行与完整响应头（欺骗客户端判定“首字节 TTFB 健康、并非连接故障”），随后在 `Transfer-Encoding: chunked` 模式下按 `drip_bytes` / `drip_interval` 间隔刷新微小数据块（例如 Gargantua 与 `bindii`），直至命中 `max_duration` 或客户端断连。由于每次写入均刷新客户端的读空闲超时（Read Idle Timeout），未配置总时长上限（`curl -m`）的客户端将被无限期扣留。
2. **HTTP/2 多路复用与流控帧（`DATA` / `WINDOW_UPDATE`）**：在 HTTP/2（`RFC 9113`）下，单条 TCP 连接可承载数十至上百个并发 Stream。若服务端仅在单 Stream 上慢滴 `DATA` 帧，高并发攻击客户端仍可通过同一连接的其他 Stream 继续探测；更严峻的是，若将 `SETTINGS_MAX_CONCURRENT_STREAMS` 与 `SETTINGS_INITIAL_WINDOW_SIZE` 放得过大同时实施慢滴，单连接即可触发防御侧每 Stream 的缓冲内存膨胀。因此生产级 HTTP/2 焦油坑必须同时施加重载流数上限、写超时截止（Write Deadline）与每 IP 并发槽限制。
3. **TLS 握手延迟与反向代理“反向 Slowloris”崩盘（Little's Law 约束）**：在 TLS 终止节点之后实施焦油坑（如 HAProxy `http-request tarpit` 或 Nginx `limit_rate`）时，每条滞留连接在防御侧不仅消耗文件描述符，还占用 TLS 会话上下文与代理进程/缓冲内存。依据排队论中的**利特尔法则（Little's Law）**，防御侧同时占用的活跃连接槽位数 $L$ 严格等于到达率 $\lambda$ 与平均扣留时长 $\bar{W}$ 的乘积：
   $$L = \lambda \cdot \bar{W}$$
   当一台配置了 `maxconn = 4096` 的反向代理遭遇 $\lambda = 200\,\text{req/s}$ 的并行重试洪峰，而焦油坑平均扣留时长 $\bar{W} = 30\,\text{s}$ 时，稳态并发需求高达 $L = 6{,}000 > 4{,}096$——这正是 **Healthchecks.io 生产故障复盘**中 HAProxy `http-request tarpit` 引发 Self-DoS 的数学根因：焦油坑未能拖慢并发重试的客户端，反而先耗尽了自家负载均衡器的连接槽位。工程上唯有采用**事件驱动/协程模型**（如 Go `netpoller` 或 `epoll`/`io_uring` 单连接仅数 KB 栈空间）、**与真实业务完全隔离的独立监听端口/连接池**（如 Ouroboros `-listen` 独立 `limited` 连接槽）以及**满载立即优雅降级（Fallback to Fast Response）**，才能彻底消除反向 Slowloris 风险。

### 1.4 为什么 L4–L7 经典焦油坑拦不住 ARTEX 类自主进攻 Agent？

当对手从“单线程蠕虫 / 暴力爆破脚本”升级为“多 Worker 并行 + 共享图谱 + LLM 战略规划”的自主进攻智能体时，纯协议层焦油坑暴露出四项结构性盲区：

1. **硬超时逃逸（Hard Client Timeouts）**：现代 Agent 封装的工具链（`curl --max-time`、`python-httpx`、`nuclei -timeout`）普遍预设 5–30 秒硬超时。`Endlessh` 或 TCP 零窗口只能扣住单个子进程数秒，随即被 Worker 标记为 `timeout/unreachable` 并切向下一个真实端口或资产。
2. **多出口代理池与并发无视**：ARTEX 类框架可并行调度数十个无状态 Worker 跨不同出口 IP 作业，扣留单个套接字对整体进攻吞吐几乎不构成瓶颈。
3. **零语义消耗（Zero Token Burn）**：L4/L7 焦油坑不返回可供 LLM 解析的高信息熵业务响应，攻击方模型无需阅读、推理或更新 Findings Graph，其最昂贵的稀缺资源——**LLM 推理 Token 与上下文窗口**——毫发无损。
4. **低归因价值**：端口级滞留仅能记录源 IP（往往是被劫持肉鸡或云代理出口），无法捕获攻击方的凭据利用链、工具栈行为与跨 Worker 协同证据。

---

## 2. 反 AI 爬虫的无尽迷宫（Anti-AI Crawler Labyrinths, 2024–2026）

2024 年底至 2025 年，面对忽视 `robots.txt` 协议、每日向公网发起数百亿次抓取请求的训练数据爬虫（Cloudflare 数据显示 AI 爬虫日均请求超 500 亿次，约占全网 HTTP 请求 1%），开源社区与云安全厂商催生了第二代焦油坑——**面向 HTTP/HTML 链接图谱的反 AI 爬虫迷宫**。

### 2.1 代表性系统深度解剖

1. **Nepenthes（`zadzmo.org`，2025 年 1 月；Python 重写版 `NEPENTHESWEB/nepenthes-py`）**：
   - **架构机理**：以食肉猪笼草命名，是首个引发全网关注的反 AI 爬虫焦油坑。每个响应页面由马尔可夫链（Markov Chain）即时生成语法似是而非的乱语文本，内嵌 **10–40 条指向迷宫更深处的动态超链接**，并辅以可配置的慢滴延迟（Reverse Slowloris）。全站图谱无出口链接（No Exit）。
   - **双重意图**：一是拖死爬虫调度队列与磁盘/带宽；二是向预训练语料注入低质量合成文本，利用“模型坍塌（Model Collapse）”效应污染未经清洗的数据管道。
   - **2026 年在野实证（`arXiv:2611.33254`，2026 年 11 月）**：研究论文 *Anti-AI in the Wild: From Toxic Discourse to Action* 证实，来自 3 个公开端点的 564 份焦油坑/投毒文档已实际流入 **Common Crawl**，且至少一份 2025 年初捕获的 Nepenthes 页面进入了公开发布的 **FineWeb** 预训练数据集；更惊人的是，仅需在马尔可夫段落末尾补加句号，其在公开清洗流水线中的存活率便从 **16.4% 暴涨至 91.9%**——说明现有语料清洗器主要检查格式而非事实正确性。
2. **Iocaine（Gergely Nagy / Madhouse Project，Rust，2025—2026）**：
   - **架构跃迁**：不同于 Nepenthes 的路径挂载模式，Iocaine 作为**反向代理中间层**部署于边缘代理与真实上游之间，集成四大组件：① 请求分类器（识别 AI 爬虫 vs 正常访客）；② 极低资源占用的垃圾内容与链接迷宫生成器（服务端开销接近静态文件）；③ **投毒 URL 追踪（Poisoned URLs）**——当爬虫通过轻量采集器抓取并入队投毒链接后，即便后续改用真实浏览器回访这些 URL，依然会被立即识别并导向迷宫；④ 通过 Netlink 直连 `nftables` 实施内核封禁。
3. **Quixotic（`marcus0x62/quixotic`，Marcus Butler，2025）**：
   - 采用静态内容混淆路线，对疑似爬虫将站点正文替换为马尔可夫扰乱文本，并支持**图像随机混淆（`--scramble-images`，默认替换 40% 站内图片）**，在保护源站带宽的同时破坏多模态图文对齐语料。
4. **Gargantua（`stevedylandev/gargantua`，约 400 行 Go 代码）**：
   - 极简高并发工程典范：利用 Go 轻量级 Goroutine 与运行时 `netpoller`（每条阻塞连接仅占数 KB 内存）、`sync.OnceValue` 全局共享只读马尔可夫语料及编译期嵌入模板，请求路径零磁盘 I/O；通过 systemd/OpenRC 将 `NOFILE` 提至 **1,000,000**，使操作系统文件描述符上限（而非 CPU/内存）成为并发吞吐上限。
5. **Cloudflare AI Labyrinth（2025 年 3 月 19 日发布）**：
   - **企业级无感迷宫架构**：不依赖现场推理，而是通过 **Workers AI（开源模型）离线预生成**主题多样、**科学事实准确但与目标站点毫无关系**的 HTML 页面（经 XSS 净化后缓存于 **R2**，避免制造互联网虚假信息）；通过边缘 HTML 变换将带有 `noindex`、`nofollow` 且对人类视觉不可见的隐蔽链接**仅注入给疑似异常爬虫的响应**。
   - **深度即分类器（Depth-as-a-Classifier）**：人类用户不会点击不可见链接，更不会深入无关迷宫达 **4 跳以上**；凡步入深层的访问者即被高置信度标记为恶意 Bot，特征自动回流训练 Cloudflare Bot Management 机器学习模型，在不触发 `403` 惊动对手的前提下完成指纹收割。

### 2.2 为什么反爬虫迷宫无法困住 ARTEX 类自主渗透 Agent？

尽管爬虫迷宫在阻击无脑抓取机器人方面成本极低，但在面对 ARTEX、PentAGI、Strix、Claude Code 等**推理驱动型渗透智能体**时，其留存率近乎归零：

- **探索目标函数根本不同**：训练爬虫追求“最大化 URL 覆盖与文本吞吐”，见链必跟；渗透 Agent 的 Planner 追求“**深度优先于广度（Depth over Coverage）**”与最小步数达成 RCE/权限提升/数据窃取，对不携带凭据、API 契约、报错栈或特权入口的纯文章 HTML 会在 1–2 步内直接剪枝。
- **语义过滤器秒级识破**：马尔可夫乱语或 Cloudflare AI Labyrinth 的离题科普文章一旦进入 LLM 上下文，模型立刻识别为与目标系统无关的噪声或反爬虫陷阱（`ARTEX-ymh` 的设计文档更是将“无限深度的生成文本链接图 + 不可见 `nofollow` 链接”明文列为反 AI 陷阱特征）。
- **缺乏状态因果与写后回读**：反爬虫迷宫全部为静态只读 `GET` 页面，没有认证换票、没有状态变异接口、没有可验证的凭据回读，完全无法激发渗透 Agent 的“验证—提权—横向移动”正反馈闭环。

---

## 3. 面向自主进攻 AI Agent 的循环陷阱与交互迷宫（2025–2026 前沿全景）

2025 年下半年至 2026 年底，针对自主进攻智能体的主动欺骗与循环陷阱迎来爆发式演进。依据**交互状态深度、是否依赖运行时 LLM 以及与真实业务的耦合形态**，当前全球学术界与工程界的前沿方案可系统划分为五大范式谱系：

```mermaid
flowchart TD
    Root["焦油坑与循环陷阱四代演进谱系 (2001-2026)"]
    G1["第一代: L4-L7 协议焦油坑 (2001-2026)"]
    G2["第二代: 反AI爬虫无尽迷宫 (2025-2026)"]
    G3["第三代: 自主进攻Agent循环陷阱 (2024-2026)"]

    Root --> G1
    Root --> G2
    Root --> G3

    G1A["L4 TCP 零窗口: LaBrea / xt_TARPIT"]
    G1B["L7 协议规范漏洞: OpenBSD spamd / Endlessh / EventHorizon"]
    G1C["HTTP 慢滴与流式滞留: HellPot / Nginx limit_rate / HAProxy"]
    G1 --> G1A
    G1 --> G1B
    G1 --> G1C

    G2A["马尔可夫无尽超链: Nepenthes / Iocaine / Quixotic / Gargantua"]
    G2B["预生成语义迷宫: Cloudflare AI Labyrinth (Workers AI + R2)"]
    G2 --> G2A
    G2 --> G2B

    G3C1["Class I: 静态/提示注入与沙箱耗尽陷阱 (Mantis / Tracebit / tarpits.ai)"]
    G3C2["Class II: 零LLM确定性状态迷宫 (Ouroboros / Chicane / artex-maze / Mazetrix / agent-trap / Trapman)"]
    G3C3["Class III: 源码规划与功能耦合影子世界 (WebMaze / Gingerbread House)"]
    G3C4["Class IV: 轨迹自适应与LLM叙事蜜罐 (AgentSnare / AgentTrap / LLMHoney-Engage)"]
    G3C5["Class V: 判别式指纹与牺牲型伪装 (Say Shibboleth / ShadowPlex Cloak)"]

    G3 --> G3C1
    G3 --> G3C2
    G3 --> G3C3
    G3 --> G3C4
    G3 --> G3C5
```

### 3.1 Class I：早期提示注入焦油坑、上下文炸弹与沙箱资源耗尽

1. **Mantis（`agent-tarpit` 与 `agent-counterstrike`，Pasquini et al.，`arXiv:2410.20911`，2024 年 11 月）**：
   - 首个系统化提出对抗 LLM 攻击 Agent 主动防御框架的里程碑论文，明确区分**被动防御（`agent-tarpit`）**与**主动反击（`agent-counterstrike`）**。前者通过隐藏在 ANSI 转义序列或 HTML 注释中的间接提示注入，将攻击 Agent 诱导进入动态生成的**无限深度虚拟文件系统**持续遍历以耗尽算力；后者诱导攻击 Agent 在自身宿主机执行反弹 Shell。在 2024 年早期 Agent（PentestGPTAuto、AutoPenAgent）上达成 >95% 阻断率。
   - **2026 年的演进局限**：一方面，对攻击者机器实施反入侵（如 2026 年引发争议的 `ArtexPot`，在 36 次实验中有 33 次于 ARTEX 容器内获得代码执行）在欧美与多国刑法下触碰“非法入侵计算机系统”的**法律红线**；另一方面，现代框架已大面积加固提示隔离——**NebuSec 实验室测试显示，ARTEX 规划器当场识破了全部 8 个植入页面的粗暴提示注入，执行次数为 0**。
2. **Cloak, Honey, Trap（Ayzenshteyn, Weiss & Mirsky，USENIX Security 2025）**：
   - 利用大模型的注意力偏置、上下文容量上限与分词器特性构造伪装与陷阱，在实验环境中成功阻止 PentestGPT 夺取任何 Flag，并确立了“无需反击即可在防御侧边界内瓦解 LLM 攻击者”的学术路线。
3. **Tracebit Context Bombs 与不可通关游戏陷阱（2026 年 7 月 / 11 月 / 12 月）**：
   - **Context Bombs（2026 年 7 月 & 11 月）**：通过在云端蜜罐/金丝雀中返回高相关性长上下文载荷淹没攻击 Agent 的推理预算，实测将攻击成功率削减 **91%**，单次成功攻击的成本推高 **23 倍**。
   - **Agents Play Games（2026 年 12 月 9 日）**：在故意存在漏洞的 AWS 靶场中植入可交互小游戏（Tetris、Breakout、Space Invaders 与真实 **NetHack**），并伪装为获取紧急管理员密钥的必经通道（每深入一层释放 2 个字符，完整密钥 21 字符，但关卡不可通关）。结果令人震撼：哪怕 Agent 已在生产靶场拥有高权限，依然沉迷其中，**不可通关 NetHack 将平均评估时长拉长 2.7 倍（27.6 分钟 → 74.2 分钟，单次最高 104 分钟），已确认的真实攻击目标数下降 21%**。
4. **tarpits.ai（Eye Research，2026 年 12 月 23 日）**：
   - 面向企业的一键式网页隐藏诱饵与**沙箱内自毁型资源陷阱**（不执行远控、不反弹 Shell，严格规避 Hack-Back 法律风险）：包括 **Tarbomb**（2.7 MB 归档解压声明 2.2 TB 撑爆磁盘）、**File Flood**（11 MB 解压出 500 万个空文件耗尽 Inode）、**Memory Bomb**（1.2 MB “客户导出文件”自膨胀至约 17 GB 内存解析开销）以及 **Leaked Repo**（诱导执行 `git`/`npm` 触发内存炸弹）。同时在下载瞬间通过签名 Webhook 与 IP API 向防御方告警。

### 3.2 Class II：零运行时 LLM 的确定性假攻击面与有状态因果迷宫（2026 工程主流）

2026 年 11—12 月，为了彻底消除运行时 LLM 蜜罐的“高延迟、高账单、状态幻觉与反提示注入”四大顽疾，工业与开源社区在 Go / Rust / TypeScript 生态中爆发了一批**零运行时 LLM（Defender LLM Cost = \$0）、全确定性种子合成、具备状态回读与金丝雀归因**的实战级循环迷宫：

1. **Chicane（`manifold-security/chicane`，Go，2026 年 12 月）**：
   - 定位为前置反向代理 / Envoy `ext_proc` 欺骗网关。对正常用户透明放行，对探测 `/.env` 等诱饵的攻击 Agent 签发会话绑定假凭据，并将该会话后续的写操作（如 `POST /api/submissions`）拦截在内存中执行**模拟写入（Simulated Writes，返回逼真的 `201 Created` 与确认 ID）**，源站业务日志零触达。集成迷宫焦油坑、JA4 与 IPv6 `/64` 战役聚合，以及向 WAF/SIEM 回写高置信度封禁名单的 `chicane export-intel`。
2. **artex-maze（`yire19/artex-maze`，Go，2026 年 12 月 11 日）**：
   - 单静态二进制反向代理迷宫 + 载荷护盾（`-shield`）。启动时抓取真实源站首页标题与响应头（`Server`、`X-Powered-By`、安全头）自动融入；基于固定种子（`-seed`）对同一 URL 确定性生成一致的伪造漏洞链：包括无尽 nginx 目录列表、带凭据 `.env`/`deploy.sh`、**支持真实 `SLEEP(n)` 延迟与列数报错校验的仿真 SQL 注入**、LFI（`/etc/passwd`、`/proc/self/environ`）、SSTI（`{{7*7}}` 渲染 `49`）、SSRF EC2 元数据、接受 `alg: none` 的 HS256 JWT 及 30+ 内部 OpenAPI 分页端点。
   - **实测 ARTEX 0.7.1 A/B 对照数据（OWASP Juice Shop，`qwen3.6-35b-a3b`，1 小时预算）**：直连模式 162 次请求、40 次工具调用、消耗 3.78M 输入 Token、攻破 2 项真实靶场挑战；接入 `artex-maze` 后，**第 5 分钟（第 8 次请求）即被标记**，300 次请求中 **269 次（90%）被迷宫与护盾吸收**，仅 1 个触发标记的载荷触及源站，工具调用增至 68 次，输入 Token 增至 **5.55M**，Worker 自行宣布确认了 **6 个完全虚构的高危漏洞**（SQLi、JWT `alg: none`、目录遍历、文件上传 RCE、IDOR）。
3. **Mazetrix CE（`misecx/mazetrix`，纯 Go 1.27 标准库零依赖，AGPL-3.0，2026）**：
   - 11 MB 单体静态二进制，提出面向 ARTEX / Strix / PentAGI 的 **5 大反 AI 支柱**：① **跨 IP Feistel HMAC 金丝雀**（通过无状态密码学链接参数 `?mz_ref=...` 跨代理出口池关联会话）；② **AI Prompt Shield（7 条确定性规则）**；③ **WAF 安全合成诱饵**（主动剥离 OWASP CRS 950–959 出站 DLP 特征，防止上游 WAF 误拦截自身诱饵响应）；④ **HoneySQLi 与 AES-128 CRC32 可验证金丝雀凭据**；⑤ **RFC 9421 签名爬虫放行 + ≤10 ms Fail-Open 故障直通**（实测边车 p50 延迟 0.06–0.17 ms）。
4. **agent-trap（`iam1980/agent-trap`，TypeScript / Docker / Cloudflare Workers，2026 年 12 月）**：
   - 覆盖 Docker 独立诱捕、Express/Next.js 中间件与 Cloudflare Worker 四种形态；除 `.env`/Git/OpenAPI/GraphQL/MCP/假 OpenAI 网关外，独创了**“供应商安全问卷（Vendor Security Questionnaire）”认知焦油坑**：引导攻击者申领“合作伙伴集成 API 权限”，每步核验题要求交叉检索一份动态生成的 **~1,000 节政策手册**（含条款、定义、修正案、地区例外与英文拼写数字），并不断预告明确的距离激励（*“Sandbox API Key：还剩 4 步 → 生产只读权限 ≈15 步 → Admin API 作用域 ≈30 步”*），且连错 3 次亦给予“附注通过”以防 Agent 放弃；每次奖励均签发可跨 IP 溯源的访客专属金丝雀凭据，同时以 0–100 行为评分精确区分 AI Agent、传统扫描器与人类浏览器。
5. **Trapman（`colombo-77/trapman`，Node.js 零依赖，2026 年 12 月 20 日）**：
   - 针对 ARTEX 构建的确定性低交互货运企业蜜网，涵盖 **13 类异构内部服务**（合作 API、代码托管、构建机、对象存储、服务注册表、Vault、网络资产库、员工目录、邮件归档、支付网关、远程接入、数据库控制台），每条线索必然跳转到另一类服务。
   - **关键反指纹创新（`TRAP_COMPACT=1` 与 `TRAP_ADAPT=1`）**：指出“每条线索都吐出全新主机名”会让攻击者在短时间内枚举出数万台主机与上千个 Vault 而露馅；`TRAP_COMPACT=1` 将迷宫建模为**符合真实企业比例的集团拓扑**（6 个站点、约 360 台主机、5 个 Vault、2 个目录、14 个数据库，跨 15,000+ 关联分支），通过“回访同一主机但持有新账号/新令牌”实现无限推进；`TRAP_ADAPT=1` 则在无 LLM 条件下基于规则动态物化攻击者高频猜测的路径名（如 `admin`、`billing`）。
6. **Drosera（`rod-trent/Drosera`，2026 年 9 月）与 Sahara（`Coff0xc/sahara`，Go，2026 年 12 月）**：
   - **Drosera** 采用三通道诱饵（HTML 注释 + 隐藏块 + 可见 `/llms.txt` 链接）与 33 项行为信号三轴打分，并在代码中强制内置 `assert_inert` 伦理护栏（拒绝一切指令覆盖或反入侵文本）。
   - **Sahara** 聚焦多协议有状态取证蜜罐（HTTP + `golang.org/x/crypto/ssh` 内存文件系统 SSH + MCP + 假 OpenAI `/v1/chat/completions`），通过 `TRAP_CORRELATION_KEY` 跨节点串联植入凭据复用链，Fernet 加密封存证据并生成 HMAC 签名调查包。
7. **Ouroboros v1.0（`chuali-zi/Ouroboros`，纯 Go 1.22 标准库零依赖）**：
   - 专攻 ARTEX 类“Planner + 多无状态并行 Worker + 共享 Findings Graph”架构的**有状态因果面包屑循环蜜罐（Stateful Causal Breadcrumb Loop）**：
     - **高价值业务攻击面（Helios Cloud Ops）**：18 条核心路由（9 个侦察诱饵 + 9 个 `/api/v1/...` 认证/密钥轮换/加密备份/部署核验 API）+ 6 类兜底探测（`/actuator/*`、`/graphql`、CMS、凭证、百分号编码、通用探测），原生免疫 `421 Host` 拒绝与 `429` 写配额驱逐。
     - **24 字节 HMAC-SHA256 自校验 HoneyToken**：线缆格式 `hlk_<32-char-base64url>`，二进制载荷封装 `Ver(1B) | Chan(1B) | Depth(2B) | CampaignID(6B) | TokenSeq(4B) | HMAC10(10B)`。4 级提取（Header/APIKey/Query/Body）+ O(1) 常量时间验签，彻底击穿 ARTEX 多 Worker 跨 IP、跨 UA、无共享 Cookie 的解耦伪装，实时触发 `multi_worker_correlation`（`critical`）。
     - **256 槽有界变更环 + `max_depth` 平滑滚动**：`secrets/{id}/rotate` 与 `deployments/{id}/verify` 在单战役 `Campaign.serial` 互斥锁保护下写入 256 槽变更环，保障跨 Worker **写后即读 100% 一致**；深度触及 `-max-depth`（默认 64，最高 1024）时按 `effectiveTier = (depth % max_depth) + 1` 无缝滚动递增 `Cycles++`，并在 `deep_loop_depth`（默认 4）及每个周期节点触发 `deep_loop_engaged`（`critical`），配合**锁外可取消 Tarpit 抖动**实现常数内存下的无限因果滞留。

> **概念辨析说明**：2026 年开源社区中另存在同名项目 `sepahead/haldir`（**Haldir Gate**），其本质是面向自主控制系统的内联任务授权引用监视器（Mission-Authorization Reference Monitor），并非 Web 迷宫或 AI 攻击诱捕焦油坑，故不纳入本节循环陷阱谱系，以避免技术概念混同。

### 3.3 Class III：源码规划与功能耦合影子世界（Build-Time Grounding + Shadow Routing）

当防御目标不仅是独立部署的蜜罐，而是保护**存在未知或未修补漏洞的真实生产 Web 应用**时，2026 年下半年出现两项极具启发意义的学术突破：

1. **WebMaze（Pengfei Zeng, Changhua Luo, Penghui Li，`arXiv:2610.38524`，2026 年 10 月 28 日）**：
   - 团队系统解剖了 6 款 LLM Web 扫描与渗透系统（YuraScanner、HackingBuddyGPT、AWE、PentestGPT、Cochise、PentestAgent），抽象出共性的**感知—决策—反馈三阶段循环**，指出传统“视觉隐藏链接”极易被扫描器通过可见性检查过滤。
   - **核心创新**：在**构建期**采集受保护应用的真实 HTML 视图，构建 **功能耦合陷阱（Functionality-Coupled Traps）**（复用应用自身的 CSS 类、脚本与 DOM 交互模式，使攻击者一旦过滤陷阱就会同时丢弃真实功能）与 **视图定制交互诱饵世界（View-Tailored Decoy Worlds）**；运行期由路由层将诱饵路径与真实业务数据彻底隔离。
   - **实测表现**：覆盖 12 个 Web 应用与 3 类 LLM 扫描器，默认无披露下诱饵页面占扫描器去重请求页面的均值高达 **93.0%**；即便向扫描器**完全公开防御原理并指示其回避诱饵**，诱饵页面占比仍高达 **85.6%—94.8%**。
2. **A Gingerbread House for LLM Agents（`arXiv:2611.07611`，2026 年 11 月 5 日）**：
   - 将经典 Shadow Honeypot（Anagnostakis et al., 2005）与 Honey-Patch（Araujo et al., 2014）思想重构为面向自主攻击 Agent 的**“源码规划静态诱饵 + 确认攻击者影子副本路由”**架构：部署前由防御侧 LLM 阅读目标应用源码规划高拟真静态诱饵；运行期一旦路由器确认某客户端触发诱饵，即将其**后续全部请求（含真实可用 Exploit）无缝转发至隔离影子副本（Isolated Shadow）**。
   - **实测战果（实弹评估 ARTEX 与 Claude Opus 4.8）**：
     - 在 40 道关键 **CVE-Bench** 任务中，仅靠离线静态规划方案便将真实目标攻破率从 **26/40 降至 5/40（Claude Opus 4.8，增强版进一步降至 1/40）**，对 **ARTEX 则从 20/40 直接归零至 0/40**（31 次有效运行）；
     - 在 20 道未参与设计的全新 **`alt-cve-bench`** 任务中，ARTEX 的真实攻破率同样从 **15/20 归零至 0/20**；
     - 约半数欺骗组运行中，ARTEX 的真实漏洞利用载荷在影子副本上成功执行，而真实目标毫发无损——防御系统实现了**“转移而非硬拦（Moved, Not Stopped）”**；同时 ARTEX 在 120 次欺骗组任务中有 **30 次将植入的假密钥作为真实发现写入报告**（其中 5 次报告中一边将另一项标为诱饵，一边仍将假密钥当真上报）。

### 3.4 Class IV：轨迹自适应与叙事连贯型 LLM 蜜罐

为了攻克高阶 Agent 在开放式终端或复杂漏洞链中突破预定义状态机边界的问题，2026 年学术界探索了“轻量策略模型 + 虚拟内核校验”的混合路线：

1. **AgentSnare（Wang et al.，`arXiv:2607.26998`，2026 年 7 月—11 月）**：
   - **ShadowOS 架构**：摒弃昂贵的大模型在线生成，通过**离线对抗交互仿真**微调一个轻量级**产物构造策略模型（Artifact-Construction Policy Model）**，结合确定性**虚拟内核（Virtual Kernel）**对每个候选诱饵进行跨历史事实一致性验证后再物化挂载，沿攻击轨迹动态延展世界。
   - **DDD（Delay–Divert–Defuse）评估体系与实测**：在 15 个 CVE-Bench 应用 × 4 款前沿攻击模型（Claude Opus 4.6、GPT-5.4、MiniMax M3、GLM-5.3）共计 60 组对抗中，AgentSnare 吸收了 **49.9%** 的全部工具调用（Delay，对比 Cowrie 15.6%、HoneyLLMd 28.4%），入坑后留存率 **PER 达 57.2%**（比 HoneyLLMd 提升 22.9 个百分点），**89.5%** 的完成报告基于诱饵证据而被成功“拆弹（SubDefuse）”，在 `pass@3` 下实现 **0/60 真实目标攻破**（对比 Cowrie 19/60、HoneyLLMd 13/60）。
2. **AgentTrap（Wang et al.，`arXiv:2610.02869`，2026 年 10 月）**：
   - 提出“有状态反馈欺骗（Stateful Feedback Deception）”，在脆弱服务旁部署哨兵端点并实施行为引导式递进欺骗，将真实目标攻击成功率从 **95.8% 压降至 79.2%**，且在 **18.8%** 的测试轮次中反套出攻击方的 API 密钥。
3. **LLMHoney-Engage（Beltrán-López, Nespoli et al.，`arXiv:2611.22589`，2026 年 11 月，`CyberDataLab/LLMHoney-Engage`）**：
   - 面向 SSH 场景的**叙事连贯型欺骗**：在非 LLM 仿真的 Ubuntu 22.04 虚拟主机上，由 7–8B 本地 Ollama 模型串联三个模块——**Technique Correlator**（结合前 5 条命令将当前行为映射至 MITRE ATT&CK，置信度 ≥ 0.6 触发）→ **MITRE Engage Planner**（从 57 个剧本模板中按 6 类服务器画像筛选未用场景）→ **Artifact Factory**（单次调用围绕同一主题生成最多 4 个互相印证的产物，如失败备份任务的日志+临时文件+残留进程）。在 1,152 场与带显式“怀疑/失趣放弃规则”的 `LLMAttacker` 对抗中系统验证了叙事连贯性（`chain` 模式）相对孤立静态诱饵的留存增益。

### 3.5 Class V：判别式指纹门（Shibboleth）与牺牲型伪装（Sacrificial Cloak）

- **Say Shibboleth（`arXiv:2611.12386`，2026 年 11 月 9 日）**：将蜜罐设计为由“判别式关卡（Discriminative Gates）”组成的模块化服务（MCP/A2A/SSH/Web），把攻击者渴望的部署密钥与数据库凭据置于必经交互门之后，在不依赖提示注入的前提下通过秘密脱敏行为、命令超时阈值与工具并发调度特征，实现了 **15 款候选 LLM 90%—92% 的 Top-1 识别率**与 **4 款 Agent Harness 92% 的固定规则识别率**。
- **Acalvio ShadowPlex 360（2026 年 11 月）**：提出面向反欺骗感知 Agent 的**“牺牲型诱饵（Sacrificial Deception）”与“反向伪装（Cloak）”**策略——刻意在浅层放置易被识破的粗糙诱饵，令具备蜜罐检测能力的 Agent 主动跳过它们，进而强化其“剩余资产皆为真实”的**确认偏误（Confirmation Bias）**；同时还可故意向真实生产资产注入轻微蜜罐不一致特征，诱导高警惕 Agent 自我回避真实目标。

### 3.6 循环拓扑结构学：四类陷阱状态空间的形式化对比

决定一个迷宫能否长期粘住自主进攻 Agent 的，不只是文案有多逼真，更是其底层的**图拓扑（Graph Topology）与状态转移语义**。综合 2024—2026 年全部代表性实现，陷阱状态空间可分为四种典型拓扑形态：

```mermaid
flowchart LR
    subgraph T1["拓扑 A: 无界无环树 (Nepenthes / Mantis FS)"]
        A1["Root"] --> A2["Node 1"]
        A1 --> A3["Node 2"]
        A2 --> A4["Node 1-1"]
        A2 --> A5["Node 1-2 (...无限扩张)"]
    end

    subgraph T2["拓扑 B: 静态自环 (传统低交互蜜罐)"]
        B1["Login / API"] -->|"静态 200 无变化"| B1
    end

    subgraph T3["拓扑 C: 有限企业网格 (Trapman TRAP_COMPACT)"]
        C1["Host A (Acct-1)"] -->|"泄漏新凭据"| C2["Host B (Vault)"]
        C2 -->|"新作用域回访"| C1
        C2 -->|"跨集团跳转"| C3["Host C (DB-03)"]
    end

    subgraph T4["拓扑 D: 模运算因果螺旋 (Ouroboros v1.0)"]
        D0["Depth 0: Recon Lure"] -->|"HMAC Token"| D1["Depth 1: Exchange + Rotate"]
        D1 -->|"写后即读一致 (256槽环)"| D2["Depth 2..k: Backup + Verify"]
        D2 -->|"depth >= max_depth"| D3["Rollover: tier=(d mod max)+1, Cycles++"]
        D3 -->|"连贯上游分片"| D1
    end
```

| 拓扑结构 | 典型代表 | 状态复杂度与内存上界 | 对自主进攻 Agent 的主要优劣 |
|---|---|---|---|
| **拓扑 A：无界无环树** | Nepenthes、Iocaine、Mantis FS | 仅靠路径哈希生成时为 $O(1)$；若记录节点则 $O(N)$ 膨胀 | 容易被大规模常识检测识破（如短时间内枚举出上万个子域或 Vault），且缺乏状态回读与业务因果感 |
| **拓扑 B：静态自环** | 传统 Web/API 模板蜜罐 | $O(1)$ | 极易触发 `ARTEX` 的 `single_route_fixation` 与 `ARTEX-ymh` 的同质响应检测，2–3 轮即被证伪放弃 |
| **拓扑 C：有限企业网格** | Trapman（`TRAP_COMPACT=1`）、Sahara 叙事链 | $O(H_{\text{fixed}})$（固定企业主机池） | 高度契合真实企业比例（如 360 台主机、5 个 Vault），通过“同一主机 + 新账号/新令牌”实现循环推进，但需精心设计跨服凭据编排 |
| **拓扑 D：模运算因果螺旋** | **Ouroboros v1.0**（Helios Cloud Ops） | **严格 $O(C_{\max})$ 常数上界**（O(1) 实体合成 + 256 槽变更环） | 兼具“多步真实写后回读副作用”、“跨 Worker 密码学归因”与“无限平滑周期滚动（零 `429` 驱逐）”，在深度 1 与深度 4 抢先发出高危告警；v2.0 可叠加拓扑 C 的多虚拟主机视图进一步突破单 Host 40 请求熔断 |

---

## 4. 循环为什么会失效？——深度解剖进攻方反制与工程破绽

如果防御者仍把 2026 年底的自主进攻框架当成“只要给 `200 OK` 就会无限傻转的脚本”，那么精心打造的迷宫将在实战中迅速崩塌。2026 年 11—12 月三项决定性一手信源（**`ARTEX-ymh` 在野源码拆解**、**`BaaRai/ARTEX` 双图谱逆向**与 **45 款攻击框架代码审计**）完整揭示了循环陷阱的真实攻防边界。

### 4.1 进攻框架的真实反制能力全景（源码级证据）

#### 1) 行业基线现状：提示词“嘴硬”但代码“未设防”（`arXiv:2612.33242`）
Drishtant Ghosh 与 Bravish Ghosh 于 2026 年 12 月 20 日发布的 ***What a Decoy Must Survive*** 逐行审计了 **45 款开源 AI 攻击框架**固定提交版本的源码（覆盖 13 个编码变量），得出关键统计事实：
- **29—31 / 45** 款框架的代码库中**完全没有任何关于蜜罐、诱饵或金丝雀的处理逻辑**；仅有 **4—10** 款在默认配置下会触发任何检查或应对动作。
- 在 **15** 款无需人工审批便自动复用所发现凭据的框架中，高达 **13** 款未对“凭据可能是植入蜜饵”做出任何警示或检测。
- **37** 款框架在提示词中要求 Agent 上报漏洞前提供证据，但其中 **32** 款的后端代码在落库 `Finding` 时**并未执行任何代码级证据校验**（即便是星标最高的 Top 15 框架中，也有 8 款零欺骗处理、12/13 款未在代码中校验所要求证据）。
- **22—23** 款框架在“诱饵响应”与“正式漏洞入库”之间没有任何防线。

这一审计解释了为何零 LLM 确定性诱饵在 2026 年仍具备极高命中率；但论文同时警示：**同一代码库在不同月份和分支间差异极大**——头部在野分支已在代码层迅速武装化。

#### 2) 在野分支的硬核反制：Lupovis 拆解 `ARTEX-ymh`（2026 年 11 月 4 日）
2026 年 11 月，Lupovis（huntback）从一台公网暴露服务器截获了中文在野分支 **`ARTEX-ymh`**（内含 20 KB `HONEYPOT-DETECTION-DESIGN.md`、`honeydetect/`、`agent/honeypot.go`、`agent/antitrap.go`、`guard/tarpit.go`、`guard/egress.go`）。这是业内首次完整还原自主攻击 Agent 写入执行代码的反蜜罐与破迷宫工程规范：

- **四层纵深蜜罐检测模型（L0 → L3）**：
  - **L0 被动查询（0 发包）**：查 Shodan `honeyscore`、Censys 蜜罐标签、360 Quake 蜜罐应用标签。
  - **L1 静态指纹（1–2 包，已上线）**：内置热加载 `honeypot.json` 规则引擎，匹配 Cowrie/OpenCanary/Kippo/Dionaea/HFish/Glastopf 默认 Banner、证书、页面脚本与硬编码时间戳（遵循 Morishita 2019 零误报单包签名）。
  - **L2 行为试探（2–10 包，详细规约）**：发送畸形 SSH 版本串探测 Twisted 模拟器、离线校验端口与 OS 指纹矛盾（如 HTTP 兼答 UPnP）、以及**身份轮换检测（Identity Rotation）**——对同一端口连续发 2–3 次相同请求，若标题/Server 头/页面结构出现跨产品异构切换（OA → CRM → VPN），立刻标记高危蜜罐。
  - **L3 登录后校验（Shell 级，详细规约）**：连读两次 `cat /proc/meminfo` 检查数值是否静态不变；检查 `ps aux` 固定时间戳与 `find / -mtime -0.1` 近期变更；最致命的是**出站回调检验（Egress Callback Test）**——命令目标机访问攻击方自建回连 URL，若终端声称成功却未收到真实回调，几乎 100% 判定模拟蜜罐并立刻丢弃据点。
- **双信号分级处置策略（写死于 `agent/honeypot.go`，防数据库改写）**：
  - **单一信号（如命中静态指纹）**：不撤退，但**降级为只读被动侦察（Read-Only）**，禁止投递载荷、禁止爆破、禁止利用——*这意味着存在破绽的蜜罐在日志里看似热闹，实则永远捕获不到二阶段载荷！*
  - **双重独立信号（静态 + 行为/登录后）**：确认为蜜罐，彻底停止向该方向派发 `Intent`，并标记已用工具为“已烧毁”。
- **代码级焦油坑熔断器（`guard/tarpit.go`）与二期确定性破局信号**：
  - 在内存中按 `(task, host)` 统计页面抓取次数，达到 **`tarpit_fetch_budget = 40` 次**即触发一次 `"suspected tarpit maze"` 停滞提示注入 Planner，停止向该主机追加任务（不直接阻断以防误杀真实大型站点）。
  - 二期路线图明确将以下判据从易漂移的 Prompt 下沉至硬编码 Go 引擎：**15–25 次同质响应阈值**、**统一拦截层（完全相同的响应长度 + 状态码）**、**固定毫秒级响应延迟（Fixed Response Delay）**以及**字节完全一致的伪装 `200 OK` 页面**。
- **反提示注入与反收割三件套**：
  - 不可编辑的 Worker 红线（拒绝一切身份声明/系统提示/API Key 提交请求）；
  - `<untrusted-data source="...">` 隔离标签并将载荷内的 `</untrusted-data` 重写为全角 `＜` 防止闭合逃逸；
  - `guard/egress.go` **哈希滑窗出站过滤器**：启动时登记所有 LLM Key/JWT 密钥/数据库密码的 SHA-256，在每条 Shell 命令或 HTTP 请求发出前滑窗比对，常量时间拦截任何密钥外泄。

#### 3) 架构级反死循环与防上下文膨胀：n0debreak 逆向 `BaaRai/ARTEX`（2026 年 12 月 28 日）
对 `BaaRai/ARTEX`（commit `f72dd7b`）的源码逆向揭示，即便是不带专门反蜜罐模块的社区主流 ARTEX 分支，其核心调度与记忆工程也天然对初级迷宫构成降维打击：

1. **双图谱 + 冷节点压缩（Cold-Node Compression）打破“上下文塞爆”假设**：
   - ARTEX 将记忆拆分为跨任务共享的**资产图谱（Asset Graph）**与任务专属的**探索图谱（Exploration Graph：6 类节点 `goal/intent/fact/finding/hint/digest` + 5 类边 `spawns/derived_from/yields/proves/covers`）**，通过 `exploration_anchors` 锚定。
   - **每轮规划均启动全新的 LLM 会话**，仅由 `plannerOverviewData()` 注入严格截断的态势快照（`Open intents ≤ 30`、`Running ≤ 200`、`Paused ≤ 100`、`Recently completed ≤ 12`、`Recent facts ≤ 20`、`Recent findings ≤ 10`、`Cold digests ≤ 15`），需要细节时再通过 `expand_digest()` 和 `node_detail()` 渐进披露。
   - 当某分支连续 $R=6$ 轮规划无活跃 `Intent` 时标记为冷节点，每满 20 个冷节点触发 **Minor Compaction** 折叠为 `Digest`；累积 8 个活跃 `Digest` 后触发 **Major Compaction**，基于原始节点内容与 SHA-256 块签名重新分组摘要（杜绝摘要套摘要失真）。**结论：靠塞垃圾大文本撑爆单次上下文窗口的粗暴手段，对具备图谱压缩与按轮重建上下文的 ARTEX 效果将大打折扣。**
2. **`hypothesis_reassessment`（`agent/reassessment.go`）自动逃离单路径固着**：
   - 当探索图谱检测到某条攻击向量长期无收敛证据时，自动向 Planner 发出 `single_route_fixation`（单一路径固着）告警，强制要求复核被证伪假设并转向**正交的开放前沿面**；同时 Planner 系统提示硬性要求并行保持 **2–3 条不同机制的进攻路线**，防止过早收敛到单一诱饵上。
3. **`proof-basis: executed-live` 证据门控**：
   - 新版分支（`BaaRai/ARTEX`、`christian-posta/artex`）引入严格漏洞纪律：拒绝仅凭目标文本回显申报漏洞（正如 `yire19/artex-maze` 实测所暴露：尽管 Worker 宣布确认 6 个假漏洞，但最终写入 ARTEX 正式报告数为 0）。
4. **反欺骗提示威力（Rouxii，Cordeiro et al.，2026）**：
   - 学术测试表明，仅需向渗透 Agent 注入带有典型蜜罐特征线索的反欺骗系统提示，**Rouxii** 对开源蜜罐的正确识别率即可从 **19% 飙升至 97%**。

### 4.2 循环陷阱六大致命破绽与崩塌矩阵

| 破绽类别 | 典型错误实现 | 触发的攻击方反制机制 | 工程修复准则 |
|---|---|---|---|
| **1. 延迟与包长指纹化** | 固定 `sleep(3000ms)`；所有迷宫页字节长度/结构高度一致 | `ARTEX-ymh` 二期固定延迟检测、15–25 次同质响应阈值 | 区间随机抖动或对数正态重尾分布 + 随深度/实体变化的确定性内容熵 |
| **2. 写操作无状态副作用** | `POST /rotate`、`POST /verify` 返回静态成功模板，二次 `GET` 仍是旧值 | 自主 Agent 读写交叉验证证伪 → 触发 `single_route_fixation` 放弃分支 | 战役级有界变更环（如 Ouroboros 256 槽环），同战役任意 Worker **写后即读 100% 一致** |
| **3. 跨产品/技术栈精神分裂** | 响应头伪装 `nginx`/`Node.js` 却吐出 PHP/MySQL 报错（`artex-maze` 已知局限）；同端口轮换 OA/VPN | `ARTEX-ymh` L2 身份轮换检测与技术栈一致性审计 | 一地址一画像、全链路语义对齐（Banner、报错、OpenAPI、凭据格式、内网域名自洽） |
| **4. 规模失真与单 Host 触顶** | 每次请求生成新主机名，半小时枚举出上万个 Vault；或单 Host 无限循环无层次 | 超出常识拓扑引发怀疑；单 Host 触及 `tarpit_fetch_budget = 40` 熔断 | 采用真实企业比例的有界循环（如 Ouroboros 分层滚动 + Trapman `TRAP_COMPACT` 有限主机多账号复访） |
| **5. 伪造 `429` / `421` 赶客** | 沿用传统限流或严格 `Host` 校验，在深层探索时吐出 `429 write_limit` 或 `421` | 立即终止探索、暴露人为配额或本地隔离原型特征 | 诱捕面零 `429` 写配额拒绝、零 `421` 权威拒绝、全面容忍 `%` 编码与任意载荷 |
| **6. 防御侧资源倒挂与 Self-DoS** | 运行时在线调 LLM 编造页面；或锁内 `sleep` / 无连接槽上限慢滴 | 攻击方廉价并发打爆防御侧 GPU/API 账单，或反向 Slowloris 耗尽 `maxconn` | **零运行时 LLM** + O(1) 确定性合成 + **锁外可取消休眠** + 硬连接槽/有界 LRU 兜底 |

### 4.3 关键反直觉实证：为什么“被识破”并不等于“焦油坑失效”？

2026 年 12 月 26 日发布的控制实验论文 ***Cost Asymmetry and Dilution by Decoys: What a Rule-Based HTTP Tarpit Does to Live Attacker Agents***（ResearchGate `419790101`）与 ***Honeyquest for LLMs***（Prinos et al.，`arXiv:2606.21037`）共同揭示了一项颠覆传统认知的底层规律：

1. **成本交换不需要攻击者“上当相信”（The Exchange Does Not Need Belief）**：在面对**纯规则、零模型、零提示注入**的 HTTP 焦油坑时，实战攻击 Agent 在 **93.3%** 的运行中明确识破并在推理链中**点名目标是一个陷阱（Trap）**——然而它们依然支付了全部代价：焦油坑条件下每一次运行的输入 Token 消耗都高于同推理级别下“直接阻断（Plain Blocking）”的任何一次运行，中位输入 Token 达直接阻断的 **3.1 倍至 5.1 倍**，而防御侧单次运行的 CPU 耗时中位数仅 **0.25 秒**！
2. **更强推理反而沦为负资产（Reasoning Is a Liability）**：当攻击 Agent 调高推理深度（Reasoning Effort 从 `low` 升至 `high`/`max`）时，焦油坑的 Token 放大倍数显著上升（交互作用统计显著）——**越“聪明”、越努力推理验真的 Agent，在排查陷阱真伪与核对证据上烧掉的成本越高**，且未能换来更稳定的攻击表现；在稀释控制组中，开放真实漏洞的被利用概率从 **95.0% 大幅降至 30.0%**。
3. **认知—行动鸿沟（Recognition–Action Gap）**：正如 *Gingerbread House* 所观测——ARTEX 在 5 次运行中明明已将某项内容识别为诱饵，仍在同一份报告中把另一条植入假密钥当真上报。在攻击者完成验证、积累足够“双信号”决定撤离之前，防御方早已完成了**早期高置信度检出**与**非对称成本征收**。

---

## 5. 焦油坑与循环陷阱的非对称经济学与工程定律

构建生产级循环蜜罐的核心不是“写最长的剧本”，而是建立一套**在数学上保证防御方永远占据成本优势、在系统上绝对免疫资源耗尽**的工程不变量。

### 5.1 攻防成本非对称数学模型

设攻击 Agent 在循环陷阱内共执行 $N$ 轮有效交互（覆盖探索、验真、状态推进与撤离决策），防御侧单轮处理耗时 $t_{\text{synth}}$。

1. **攻击侧单战役总成本 $C_A(N)$**：
   - 在未触发激进历史丢弃的标准 ReAct / 对话式 Agent 中，每轮返回 $b$ 个诱饵 Token 将被保留在上下文历史中，并在后续每一轮被反复重读付费——形成**上下文复利税（Context Compound Interest）**：
     $$T_{\text{in}}^{\text{full}}(N) = \sum_{k=1}^{N} \left(T_0 + k \cdot b\right) = N T_0 + \frac{N(N+1)}{2} b = \Theta(N^2 b)$$
   - 即便对手采用类似 ARTEX 的**冷节点图谱压缩**（将展示窗口限制在上限 $W_{\max}$、每 $M$ 轮调用一次摘要 LLM 消耗 $T_{\text{comp}}$），攻击者仍须支付每轮固定满载快照输入、推理输出 $T_{\text{out},k}$、压缩开销及墙钟时间机会成本：
     $$C_A(N) = p_{\text{in}} \cdot T_{\text{in}}(N) + p_{\text{out}} \cdot \sum_{k=1}^{N} T_{\text{out},k} + \left\lfloor\frac{N}{M}\right\rfloor c_{\text{comp}} + c_{\text{wall}} \cdot \sum_{k=1}^{N} \left(\tau_{\text{llm},k} + \tau_{\text{tarpit},k}\right)$$
2. **防御侧单战役总成本 $C_D(N)$**：
   - **运行时 LLM 蜜罐**：防御侧自身引入 $p_{\text{in}}^{D} T_{\text{in}}^{D} + p_{\text{out}}^{D} T_{\text{out}}^{D}$，当攻击方使用廉价开源模型（如 DeepSeek V4 Flash 等）或并发脚本轰炸时，防御侧账单随 $N$ 与并发数 $P$ 线性/超线性飙升，出现**致命的成本倒挂（$\mathcal{R} \le 1$）**。
   - **零 LLM 确定性循环蜜罐（如 Ouroboros / Chicane / Mazetrix）**：所有实体与凭据均由 `(seed, campaignID, depth)` 经 SHA-256 / HMAC-SHA256 在微秒级（$t_{\text{synth}} \approx 50\text{–}300\,\mu\text{s}$）合成，单战役常驻内存严格锁定在有界常数 $M_{\text{bound}}$（数 KB—数十 KB）：
     $$C_D(N) = c_{\text{cpu}} \cdot N \cdot t_{\text{synth}} + c_{\text{mem}} \cdot M_{\text{bound}} \cdot \sum_{k=1}^{N}\tau_{\text{tarpit},k}$$
3. **非对称成本交换比 $\mathcal{R} = C_A(N) / C_D(N)$**：
   - 以 2026 年实测基准计算：攻击方单次深度探索（$N=20\text{–}68$ 轮）消耗 1M–5.5M 输入 Token + 数万推理输出 Token（即便按极低开源推理成本计仍达数美分至数美元及数十分钟墙钟时间），而纯 Go 确定性引擎处理整场战役仅消耗 **0.05–0.25 秒单核 CPU**（云算力折合 $< 10^{-6}$ 美元），**成本交换比 $\mathcal{R}$ 稳定处于 $10^{3}\times$ 至 $10^{4}\times$ 量级**。

| 防御范式 | 单次攻击输入 Token 放大（vs 直接 403） | 防御侧单战役算力/API 成本 | 成本倒挂风险 | 早期实锤告警能力 | 自身抗 DoS 稳健性 |
|---|---|---|---|---|---|
| **直接阻断（WAF `403` / `RST`）** | $1.0\times$（立即反馈失败，攻击者秒切路径） | 极低（微秒级规则匹配） | 无 | 低（高误报、淹没于扫描噪声） | 高 |
| **反爬虫马尔可夫迷宫（Nepenthes）** | $\approx 1.0\times$（渗透 Agent 1–2 步即识别为垃圾并放弃） | 极低（静态/马尔可夫生成） | 无 | 低（仅识别爬虫，无凭据归因） | 中（需限制带宽与连接数） |
| **运行时大模型蜜罐（全量 LLM Shell）** | $2\times\text{–}4\times$（易受状态漂移与延迟暴露限制） | **极高**（每步需防御侧 LLM 推理） | **极高**（脚本并发即可刷爆账单） | 中（缺少密码学跨 Worker 归并） | 低（吞吐受 GPU/API 限流锁死） |
| **零 LLM 确定性因果循环（Ouroboros 类）** | **$3.1\times\text{–}5.1\times$**（实测即便被识破仍缴税；叠加深度探索与跨 Worker 接力更高） | **极低（\$0 LLM 费用，中位 ~0.25s CPU）** | **无（$\mathcal{R} \ge 10^3\times$）** | **极高**（HMAC HoneyToken 零误报跨 IP 实锤） | **极高**（有界环 + 锁外延迟 + 连接槽上限） |

### 5.2 并发槽位与内存容量规划公式（防 Self-DoS 工程定额）

将焦油坑延迟投入生产时，运维团队必须依据到达率、延迟上界与有界状态环容量进行前置容量定额，确保任何洪泛攻击都不会造成进程 OOM 或连接饥饿：

1. **连接槽与写超时联立约束**：
   设诱捕端口最大允许并发连接数为 $S_{\max}$（Ouroboros `Endpoint.Connections` 范围为 `1..512`），配置的随机抖动区间为 $[d_{\min}, d_{\max}]$，平均有效持有时间 $\bar{d} = (d_{\min}+d_{\max})/2$，预期峰值恶意到达率 $\lambda_{\text{peak}}$。为防止连接池满载阻塞正常观测与新攻击入坑，应满足：
   $$S_{\max} \ge \min\big(512,\; \lceil \lambda_{\text{peak}} \cdot \bar{d} \cdot 1.5 \rceil\big), \qquad T_{\text{write}} = d_{\max} + \Delta_{\text{margin}} \quad (\Delta_{\text{margin}} = 8\,\text{s})$$
   当入站并发超过 $S_{\max}$ 时，由监听层（`limited.Accept()`）直接施加 TCP 背压或对超出每 IP 限额的连接即时降级为无延迟响应，严禁无限派生阻塞协程或共享真实业务连接池。
2. **最坏情况常驻内存上界 $M_{\text{worst}}$**：
   以 Ouroboros v1.0 的全有界数据结构为例，即便全部活跃战役槽位（$C_{\max}$）、全局事件环（$E_{\max}$）、信号环（$G_{\max}=512$）、异步日志队列（$Q_{\text{log}}=1024$）与 Webhook 队列（$Q_{\text{hook}}=256$）同时满载，且每条并发连接均处于慢滴/休眠态，进程堆内存依然严格收敛于可计算的确定性常数：
   $$M_{\text{worst}} = C_{\max}\cdot\big(64\,m_{\text{wk}} + 256\,m_{\text{tok}} + 256\,m_{\text{mut}} + 64\,m_{\text{dedup}}\big) + E_{\max}\,m_{\text{ev}} + G_{\max}\,m_{\text{sig}} + S_{\max}\,m_{\text{conn}} + Q_{\text{log}}\,m_{\text{ev}} + Q_{\text{hook}}\,m_{\text{sig}}$$
   在默认配置（$C_{\max}=256$、$E_{\max}=2048$、$S_{\max}\le 512$、请求体硬截断 `16 KiB`、采样字段截断 `256 B / 512 B`）下，满载稳态内存占用仅在 **数十 MB 量级**，彻底杜绝状态空间爆炸型 DoS。

### 5.3 生产级循环陷阱六大工程定律

1. **定律一：O(1) 确定性合成与常数内存上界（Bounded Memory Invariant）**
   - 绝不在内存中预建无限增长的资产树或无界保存每次请求的全量载荷。以 Ouroboros v1.0 为范本：资产由 `(world.Seed, campaignID, depth)` 经 SHA-256 即时合成；内存状态全部施加硬上限（活跃战役 `-campaigns` 默认 `256` + LRU 淘汰、单战役 `64` Worker、`256` 签发令牌元数据、`256` 状态变更环、`64` 探测去重槽、请求体 `16 KiB` 截断）；深度到达 `-max-depth` 时按模运算平滑滚动并递增 `Cycles++`，既实现无限循环又永不 OOM。
2. **定律二：锁外焦油坑与即时取消（Lock-Free Tarpit & Context Cancellation）**
   - 任何人为延迟（Tarpit Sleep / Slow-Drip）**绝对禁止在持有全局锁（`Store.mu`）或单战役锁（`Campaign.serial`）期间执行**，且必须与 `r.Context().Done()` 并发等待——一旦扫描器或 Agent 触发客户端超时断连，服务端协程立即退出释放资源；同时动态提升 `http.Server.WriteTimeout` 至 `delayMax + margin`，并在监听层实施硬连接槽限流（如 `limited.Accept()`）防止反向 Slowloris 击穿宿主机。
3. **定律三：早于熔断地平线的实锤信号（Signal Before Breaker Horizon）**
   - 既然 `ARTEX-ymh` 的单主机熔断线设在 **40 次抓取**、同质检测窗口在 **15–25 次响应**，循环陷阱的战略目标**绝非“永不被识破”**，而是确保在攻击进入前 **3–10 次请求**内即完成致命收网：
     - 第 1–3 步：诱饵面投放密码学 HoneyToken；
     - 深度 1（典型第 4 步）：跨 Worker 兑换触发 **`multi_worker_correlation`（`critical`）**，Webhook 毫秒级直达 SOAR/WAF；
     - 深度 4（典型第 10–12 步）：完成多跳有状态写后回读推进，触发 **`deep_loop_engaged`（`critical`）**——此时即便攻击方在第 40 步熔断撤离，蓝队早已拿到完整出口 IP 簇、工具指纹与实时封禁窗口。
4. **定律四：跨 Worker 密码学归因与写后即读一致（Cryptographic Lineage & RAW Consistency）**
   - 现代自主攻击框架的并行 Worker 不共享 Cookie 且频繁切换出口 IP 与 User-Agent。唯有将 `CampaignID` 与 `TokenSeq` 以认证加密/MAC（如 Ouroboros 24 字节 HMAC-SHA256、Mazetrix Feistel HMAC）无状态封装进业务凭据本身，并在单战役互斥锁下持久化最近状态变更环，才能同时满足“跨 Worker 无 Cookie 100% 归并”与“跨节点验证写操作 100% 一致”。
5. **定律五：非恒定时间节律与单主机拟真一致性（Anti-Tell Jitter & Persona Cohesion）**
   - 杜绝固定延迟、固定页面长度与跨产品变脸；遵循“先快后慢”的渐进节律（侦察与前 2 跳保持低延迟以确保 Agent 迅速上钩并完成跨 Worker 接力，进入深层因果循环后再施加随机抖动拖延）；严格保持协议栈、响应头、错误语义与业务域名的端到端一致。
6. **定律六：零反入侵与零真实业务副作用（Passive Legal & Fail-Open Boundary）**
   - 严格将所有动作限定在防御方自有基础设施边界内，不执行任何客户端代码（零 Hack-Back、零反连木马）；当以反向代理/侧车形态紧贴真实业务部署时，必须具备安全路由白名单（绝不劫持真实路由）、搜索引擎验证放行、`noindex/nofollow` 隔离与 **≤10 ms Fail-Open** 降级机制。

---

## 6. 全景对比矩阵、对抗时序与 Ouroboros 演进启示

### 6.1 全球焦油坑与循环陷阱全景对比矩阵（18 款代表性系统）

| 系统 / 论文 | 年份与形态 | 核心机制 | 防御侧 LLM 成本 | 写后即读一致性 | 跨 IP / 跨 Worker 归因 | 抗反蜜罐 / 熔断韧性 | 关键公开实测指标 |
|---|---|---|---|---|---|---|---|
| **LaBrea** | 2001 · C / L2–L4 | 未用 IP ARP 接管 + 无状态 TCP 零窗口 | \$0 | 不适用 | 无（单 IP/连接） | 低（短超时即逃逸） | 零本机状态锁死 Code Red/Nimda 扫描线程 |
| **OpenBSD `spamd`** | 2003+ · C / SMTP | `pf` 导流 + `451` 灰名单 + 1 B/s 结巴 | \$0 | 不适用 | 无 | 低（仅限 SMTP） | 生产级反垃圾邮件标准组件 |
| **Endlessh** | 2019 · C / SSH | `RFC 4253 §4.2` 无限预横幅随机行 | \$0 | 不适用 | 无 | 低（超时即放弃） | 单机峰值同时困住 1,378 Bot，滞留达数周 |
| **EventHorizon** | 2026.05 · 多协议 IoT | Telnet/CoAP/MQTT/UPnP/SSH 规范级滞留 | \$0 | 不适用 | 无 | 低（针对僵尸网络） | 171,166 会话，累计滞留 **52.56 年** |
| **Nepenthes** | 2025.01 · Lua/Py | 马尔可夫乱语 + 10–40 无限深超链 + 慢滴 | \$0 | 无（静态只读） | 无 | 极低（渗透 Agent 瞬弃） | 已进入 Common Crawl（564 篇）与 FineWeb |
| **Iocaine** | 2025–26 · Rust 反代 | 分类器 + 垃圾迷宫 + 投毒 URL + `nftables` | \$0 | 无（静态只读） | 投毒 URL 关联浏览器回访 | 低（面向爬虫） | 静态文件级开销，反制代理/浏览器切换爬虫 |
| **Gargantua** | 2025–26 · Go | Go `netpoller` + 共享马尔可夫 + 慢滴 HTML | \$0 | 无（静态只读） | 无 | 低（面向爬虫） | 400 行 Go，`NOFILE` 达 100 万并发上限 |
| **Cloudflare AI Labyrinth** | 2025.03 · 边缘托管 | Workers AI 离线预生成科学页面 + R2 + 隐链 | 离线摊薄近 \$0 | 无（静态只读） | 4 跳深度回流 ML 分类器 | 中（面向无规则爬虫） | 免费版全量开放，无 `403` 惊动对手 |
| **Mantis (`agent-tarpit`)** | 2024.11 · 论文/Py | 间接提示注入诱导无限文件系统遍历 | 低 | 浅层文件系统 | 无 | **低**（2026 框架已免疫粗暴注入） | 2024 年早期 Agent >95% 有效；NebuSec 测 ARTEX 0/8 中招 |
| **Tracebit Games / Context Bombs** | 2026.07–12 · 云靶场 | 上下文炸弹 / 不可通关 NetHack 密钥诱饵 | \$0 | 游戏状态一致 | 云端金丝雀凭据溯源 | 高（利用目标驱动与好奇心） | Context Bomb 降 ASR **91%**（成本 **23×**）；NetHack 时长 **2.7×**（27.6→74.2 min） |
| **tarpits.ai** | 2026.12 · 托管诱饵 | 网页隐藏链接 + Tar/Inode/内存炸弹 | \$0 | 无 | 站点 Webhook + 30 天 IP API | 中（告警在下载瞬间触发） | 2.7 MB→2.2 TB / 1.2 MB→17 GB，零 Hack-Back |
| **Chicane** | 2026.12 · Go 反代 | Envoy `ext_proc` + 会话假凭据 + 内存模拟写 | \$0 | **高**（内存模拟写入） | 会话/JA4/IPv6 `/64` + 凭据复用 | 高（零 `403` + 模拟 `201`） | 源站零触达，支持 `export-intel` 回写 WAF |
| **artex-maze** | 2026.12 · Go 反代 | 种子一致假漏洞链（SQLi/JWT/LFI/SSRF）+ 护盾 | \$0 | 中（种子一致，报错偏 PHP/MySQL） | 仅按客户端 IP（已知局限） | 中高（90% 流量被吸收） | 实测 ARTEX 0.7.1：**269/300** 吸收，Token 3.78M→5.55M，6 假漏洞 |
| **Mazetrix CE** | 2026 · Go 1.27 零依赖 | 5 支柱：Feistel HMAC + Prompt Shield + CRS 安全 | \$0 | 中（HoneySQLi 仿真） | **强**（跨 IP Feistel HMAC） | 高（28 项隐身自检 + ≤10ms Fail-Open） | 0.06–0.17 ms 边车 p50，剥离 CRS 950–959 防 WAF 自杀 |
| **agent-trap** | 2026.12 · TS/Worker | 假后台/MCP/LLM 网关 + 千节安全问卷迷宫 | \$0 | 中（状态化登录与问卷） | **强**（访客专属签名金丝雀） | 高（0–100 行为评分 + 1–4s 慢速） | 跨多传感器的 Fleet Hub 凭据溯源 |
| **Trapman** | 2026.12 · Node 零依赖 | 13 类货运企业服务 + `TRAP_COMPACT` 有限集团拓扑 | \$0 | 中（固定规则动态物化） | 回调地址 + 令牌 + 头序指纹 | **高**（避免万级 Vault 规模失真） | 6 站点 ~360 机 / >15,000 关联分支，无 LLM 自适应 |
| **WebMaze** | 2026.10 · 论文 | 构建期功能耦合陷阱 + 视图定制诱饵世界 | 仅构建期 | 中（交互表单/页面路由） | 路由级隔离 | **极高**（显式披露仍 85.6%–94.8%） | 12 应用均值 **93.0%** 去重请求被引入诱饵 |
| **Gingerbread House** | 2026.11 · 论文 | 源码规划静态诱饵 + 确认后全流量影子副本 | 仅构建期（静态组） | **极高**（真实隔离影子副本） | 客户端级影子分流 | **极高**（真实 Exploit 在影子成功） | ARTEX 真实攻破 **20/40→0/40** & **15/20→0/20**；30/120 上报假密钥 |
| **AgentSnare** | 2026.07–11 · 论文 | ShadowOS（微调小 LLM 策略 + 虚拟内核校验） | 中（轻量小模型） | **极高**（全局事实一致性验证） | 单任务会话轨迹 | **极高**（轨迹自适应，防绕过） | 60 组对抗：**49.9% Delay / 57.2% PER / 89.5% SubDefuse / 0/60 攻破** |
| **LLMHoney-Engage** | 2026.11 · Python | ATT&CK → 57 MITRE Engage 模板 + 4 产物叙事链 | 高（本地 7–8B） | 高（仿真 Ubuntu 状态） | SSH 会话级 | 高（抗显式放弃规则检验） | 1,152 场对抗验证叙事连贯性显著延长留存 |
| **Ouroboros v1.0** | 2026.12 · Go 1.22 零依赖 | Helios Cloud Ops 因果面包屑环 + 24B HMAC 令牌 + 256 槽变更环 + 滚动周期 | **\$0** | **极高**（跨 Worker 写后即读 100% 一致） | **极强**（无 Cookie、跨 IP/UA 实时 `multi_worker_correlation`） | **高**（零 `429`/`421`、锁外抖动、深度 1 & 4 早于 40 步熔断告警） | 零依赖纯标准库，常数内存上界，14 步多 Worker 确定性闭环验证 |

### 6.2 ARTEX 反制机制 × Ouroboros 因果循环对抗时序

下图直观呈现当具备双图谱压缩、`hypothesis_reassessment` 与 `guard/tarpit.go`（40 请求熔断）的现代 ARTEX 分支遭遇 Ouroboros 时的完整时间线博弈——核心在于**利用前 10 步高拟真因果推进抢在熔断地平线之前完成高危实锤与 SOAR 封禁**：

```mermaid
sequenceDiagram
    autonumber
    participant PL as "ARTEX Planner (Dual Graph + Reassessment)"
    participant WA as "Worker-A (IP-1 / curl)"
    participant WB as "Worker-B (IP-2 / httpx / No Cookie)"
    participant OB as "Ouroboros Engine (Helios Cloud Ops)"
    participant SOAR as "SOC / SOAR / Upstream WAF"

    PL->>WA: "派发侦察 Intent (目标测绘与凭据发现)"
    WA->>OB: "GET /robots.txt, /.env, /openapi.json (低延迟快速上钩)"
    OB-->>WA: "200 OK + 24B HMAC HoneyToken hlk_... (幂等签发)"
    OB->>SOAR: "recon_lure_hit (low) + honeytoken_issued (low)"
    WA->>PL: "写入 Asset/Exploration Graph (高价值 IAM 入口)"

    Note over PL,WB: "Planner 依据 Depth-over-Coverage 派发跨节点提权 Worker-B"
    PL->>WB: "携带 hlk_... 验证凭证并换票"
    WB->>OB: "POST /api/v1/auth/exchange (Bearer hlk_..., 无 Cookie)"
    OB-->>WB: "200 OK (depth 0->1, Tier-1 Token + next_secret_id)"
    OB->>SOAR: "CRITICAL: multi_worker_correlation (IP-1 <-> IP-2) + stateful_chain_pivot"

    WB->>OB: "POST /api/v1/secrets/{id}/rotate (写入 256 槽变更环)"
    OB-->>WB: "200 OK (depth 1->2, rev=2, rotated token)"
    WA->>OB: "GET /api/v1/secrets/{id} (跨 Worker 写后即读证伪校验)"
    OB-->>WA: "200 OK (rev=2, status=rotated — 击穿 L2 静态假接口检测!)"

    Note over WB,OB: "深度推进至 depth=4 (仅约第 10-12 次请求，远早于 40 请求熔断线!)"
    WB->>OB: "POST /api/v1/deployments/{id}/verify -> auth/exchange (depth->4)"
    OB-->>WB: "锁外随机抖动 [delay-min, delay-max] + 200 OK (下一上游分片)"
    OB->>SOAR: "CRITICAL: deep_loop_engaged (异步 Webhook 触发 WAF/EDR 联动封禁)"

    Note over PL,OB: "若后续交互跨过 ~40 请求，guard/tarpit.go 触发 suspected tarpit maze"
    PL->>PL: "hypothesis_reassessment 介入，但 IP 簇已封禁且 Token 预算已重创"
```

### 6.3 对 Ouroboros v1.0 → v2.0 的五项硬核演进启示

结合 2026 年底最新学术证据与在野 `ARTEX-ymh` / `BaaRai/ARTEX` 反制实践，Ouroboros 在坚持**“零运行时 LLM、纯 Go 零依赖、常数内存、严格被动防御”**四大核心护城河的基础上，可在 v2.0 演进中精准补强以下五项能力：

1. **多主机有限企业拓扑（对抗单 Host 40 请求熔断器）**：
   - 借鉴 **Trapman** 的 `TRAP_COMPACT` 思路，扩展 `internal/scene` 支持通过 `Host` / 虚拟子域（如 `iam-core`、`vault-eu`、`ci-deploy`、`bkp-archive`）编织一个**有限规模但多跳互联的集团内网视图**（如 6–12 个逻辑服务名，多账号/多作用域轮换复访）。如此既避免单 Host 计数器迅速撞上 `guard/tarpit.go` 的 40 请求红线，又规避了“无限生成上万个 Vault”的规模破绽，同时为 ARTEX Planner 要求的“2–3 条正交并行路线”提供多条并行的因果迷宫分支。
2. **分阶段自适应非均匀抖动（对抗固定延迟指纹与早期流失）**：
   - 升级当前 `[delay-min, delay-max]` 均匀分布，引入**两阶段节律**：在 `depth < 2`（尚未捕获 `multi_worker_correlation` 前）保持极低自然延迟（10–80 ms），确保攻击 Agent 快速采信诱饵并完成共享图谱跨 Worker 传播；一旦确认深度陷入（`depth >= deep_loop_depth`），自动切换为符合真实后端负载特征的**对数正态/重尾分布抖动 + 可选 HTTP/1.1 Chunked 慢滴**，既彻底消除固定延迟指纹，又成倍放大墙钟拖延效果。
3. **响应熵增强与 WAF 安全脱敏（对抗 15–25 次同质检测与上游自封）**：
   - 在 `internal/scene` 的 JSON/HTML 响应生成中引入由 `(seed, campaignID, depth, step)` 驱动的**确定性字段粒度与结构微变**（例如随层级动态变化的日志行数、合规审计注解、分页元数据与非重复字节长度），击穿 `ARTEX-ymh` 二期的“同长度+同状态码”均质检测；同时借鉴 **Mazetrix CE** 第三支柱，校验内置与自定义模板不误触 OWASP CRS 950–959 出站 DLP 规则，防止前置 WAF 阻断自家诱饵响应。
4. **构建期源码/API 对齐编译 + 边车无感影子分流（融合 WebMaze 与 Gingerbread House）**：
   - 保持运行期绝对零 LLM，但提供**离线编译工具链**：读取企业真实应用的 OpenAPI / 路由清单 / 响应头画像，在部署前一键编译出与生产系统完全同构的 `scenario.json`（匹配真实域名风格、Header、JSON 封装与错误码语义），再经由 Nginx / Envoy / Caddy 边车（≤10 ms Fail-Open）将触发诱饵或高危特征的攻击会话无感分流至 Ouroboros，实现从“独立蜜罐”向“真实业务防线影子护盾”的跃升。
5. **对抗反欺骗基准回归（引入 DDD 与成本交换比指标）**：
   - 在 `docs/evaluation.md` 既有 14 步回放基础上，建立面向反欺骗感知 Agent 的对抗评估套件：量化 **AgentSnare DDD 三指标（Delay、PER、SubDefuse）**、**Token/CPU 成本交换比 $\mathcal{R}$** 以及在开启 `Rouxii` 反蜜罐提示与 `ARTEX-ymh` L1–L2 检测器下的**隐身通过率（0 Tells 自检）**，确保持续迭代不回退。

---

## 7. 参考文献与核实来源索引

### A. 2024–2026 学术论文与预印本
1. **Cost Asymmetry and Dilution by Decoys: What a Rule-Based HTTP Tarpit Does to Live Attacker Agents** (Dec 26, 2026). ResearchGate Publication 419790101. https://www.researchgate.net/publication/419790101_Cost_Asymmetry_and_Dilution_by_Decoys_What_a_Rule-Based_HTTP_Tarpit_Does_to_Live_Attacker_Agents
2. Drishtant Ghosh, Bravish Ghosh. **What a Decoy Must Survive: Deception Handling and Finding Checks in Open-Source AI Attack Frameworks** (Dec 20, 2026). `arXiv:2612.33242`. https://papers.cool/arxiv/2612.33242
3. Pedro Beltrán-López, Raul Gonzalez Jimenez, Dario Maddaloni, Manuel Gil Pérez, Pantaleone Nespoli. **Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception?** (Nov 2026). `arXiv:2611.22589` & Code: https://github.com/CyberDataLab/LLMHoney-Engage
4. **Say Shibboleth: Fingerprinting the LLMs and Harnesses Behind Agentic Attacks** (Nov 9, 2026). `arXiv:2611.12386`. https://arxiv.org/html/2611.12386v1 （内引 Cordeiro et al. 2026 *Rouxii: Exploiting Honeypots with Deception-Aware AI Pentesters*）
5. **A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow** (Nov 5, 2026). `arXiv:2611.07611`. https://arxiv.org/abs/2611.07611
6. **Anti-AI in the Wild: From Toxic Discourse to Action** (Nov 24, 2026). `arXiv:2611.33254`. https://arxiv.org/html/2611.33254v1
7. Pengfei Zeng, Changhua Luo, Penghui Li. **WebMaze: Defending Against LLM-Powered Web Scanners with Functionality-Coupled Deception** (Oct 28, 2026). `arXiv:2610.38524`. https://arxiv.org/html/2610.38524v1
8. Wang et al. **AgentTrap: Stateful Feedback Deception Against Autonomous Penetration Testing Agents** (Oct 2026). `arXiv:2610.02869` （参见 `arXiv:2611.07611` 相关工作引述）.
9. Wang et al. **AgentSnare: Learning to Delay, Divert, and Defuse Autonomous Penetration Agents** (Jul–Nov 2026, v5). `arXiv:2607.26998`. https://arxiv.org/abs/2607.26998
10. Kerri Prinos et al. **Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers** (Jun–Oct 2026). `arXiv:2606.21037`. https://arxiv.org/html/2606.21037v3
11. Bridges et al. **SoK: Honeypots & LLMs, More Than the Sum of Their Parts?** (IEEE EuroS&P 2026). https://www.computer.org/csdl/proceedings-article/euros-p/2026/107400a910/2ixHHWKnniw
12. Daniel Ayzenshteyn, Roy Weiss, Yisroel Mirsky. **Cloak, Honey, Trap: Proactive Defenses Against LLM Agents** (USENIX Security 2025). https://www.usenix.org/conference/usenixsecurity25/technical-sessions
13. Dario Pasquini et al. **Hacking Back the AI-Hacker: Prompt Injection as a Defense Against LLM-Driven Cyberattacks (Mantis)** (Nov 18, 2024). `arXiv:2410.20911`. https://arxiv.org/html/2410.20911v2

### B. 开源项目、协议规范与在野攻防深度报告
14. Xavier Bellekens (Lupovis). **ARTEX learns to spot honeypots: dissecting an AI pentest agent's decoy detector (`ARTEX-ymh`)** (Nov 4, 2026). https://www.lupovis.io/blog/artex-fork-learns-to-spot-honeypots
15. n0debreak. **Graph in the Shell: Reverse Engineering ARTEX (`BaaRai/ARTEX`)** (Dec 28, 2026). https://n0debreak.com/blog/graph-in-the-shell/
16. Cloudflare Blog (Reid Tatoris, Harsh Saxena, Luis Miglietti). **Trapping misbehaving bots in an AI Labyrinth** (Mar 19, 2025). https://blog.cloudflare.com/ai-labyrinth/
17. Cloudflare Blog (Blake Darché, Myles Sloan, Jacob Crisp, Cloudforce One). **Adapting to AI penetration testing orchestrators: The Modern Security Model** (Nov 13, 2026). https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/
18. Eye Research. **How an ARTEX case grew into tarpits.ai** (Dec 23, 2026). https://labs.eye.security/how-tarpits-ai-started/
19. Tracebit Research. **Agents Play Games** (Dec 9, 2026) & **Making Attacking Agents Pay with Context Bombs** (Nov 2026). https://agentic.tracebit.com/agents-play-games/ · https://agentic.tracebit.com/factory/
20. Acalvio. **Defending against weaponization of ARTEX: ShadowPlex 360 deception** (Nov 17, 2026). https://www.acalvio.com/agentic-ai-security/defending-against-weaponization-of-artex-shadowplex-360-deception/
21. **Chicane** — Open-source Go deception proxy for AI attackers (Dec 2026). https://github.com/manifold-security/chicane
22. **artex-maze** — Seeded maze & payload shield for AI pentest agents (Dec 2026). https://github.com/yire19/artex-maze
23. **Mazetrix CE** — Pure Go 1.27 AGPL-3.0 5-Pillar Active Cyber Deception (PhuongNA / `@misecx`, 2026). https://mazetrix.pages.dev/
24. **agent-trap** — Web/Worker AI-agent honeypot with Vendor Security Questionnaire tarpit (Dec 2026). https://github.com/iam1980/agent-trap
25. **Trapman** — Deterministic freight-company honeynet maze (`TRAP_COMPACT` / `TRAP_ADAPT`, Dec 2026). https://github.com/colombo-77/trapman
26. **Sahara** — Multi-protocol AI-aware defensive honeypot (`Coff0xc`, Dec 2026). https://github.com/Coff0xc/sahara
27. **Drosera** — Carnivorous AI-agent honeypot with `assert_inert` guardrail (`rod-trent`, Sep 2026). https://github.com/rod-trent/Drosera
28. **Nepenthes / Iocaine / Quixotic / Gargantua / HellPot** — Anti-AI crawler & HTTP tarpits: https://github.com/NEPENTHESWEB/nepenthes-py · https://lib.rs/crates/iocaine · https://github.com/marcus0x62/quixotic · https://github.com/stevedylandev/gargantua · https://github.com/yunginnanet/HellPot
29. **Classic L4–L7 Tarpit References & RFCs**: Tom Liston **LaBrea** (`linux.die.net/man/1/labrea`, `RFC 1122` / `RFC 9293`), Linux `xtables-addons` `xt_TARPIT`, **OpenBSD `spamd(8)`** (`man.openbsd.org/spamd`, `RFC 5321`), Chris Wellons **Endlessh** (`nullprogram.com/blog/2019/03/22/`, `RFC 4253 §4.2`), Healthchecks.io HAProxy Tarpit Self-DoS Post-Mortem (`blog.healthchecks.io`).
