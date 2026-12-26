# 文献与项目证据索引

由 Go 根据冻结数据生成。页码从 PDF 第一张起算。只查摘要的记录单独标明。源码为静态阅读，测试链接表示存在该用例。

[返回总览](../../README.md) · [检索方法](method.md) · [跳到项目](#projects)

<a id="L01"></a>

### L01　WebMaze

[WebMaze: Defending Against LLM-Powered Web Scanners with Functionality-Coupled Deception](https://arxiv.org/pdf/2610.38524v1)

Pengfei Zeng、Changhua Luo、Penghui Li · 2026-10-28 · arXiv:2610.38524v1 · [p.5](https://arxiv.org/pdf/2610.38524v1#page=5) · [p.6](https://arxiv.org/pdf/2610.38524v1#page=6) · [p.7](https://arxiv.org/pdf/2610.38524v1#page=7) · [p.8](https://arxiv.org/pdf/2610.38524v1#page=8) · [p.10](https://arxiv.org/pdf/2610.38524v1#page=10)

连通页面、确定性动态响应、有限状态写和隔离数据库均已有先例。默认 12 个应用、3 个扫描器、2 个模型、各 3 次，216 次运行中，按次平均的去重诱饵 URL 占比约 93%。

只有三个应用具备相关页面真值。正常使用由一位作者手测。诱饵字节规模为原有页面的 6.4–60.9 倍，不能把 URL 占比当成失陷率或算力账单。

<a id="L02"></a>

### L02　AgentSnare

[AgentSnare: Learning to Delay, Divert, and Defuse Autonomous Web Penetration Agents](https://arxiv.org/pdf/2607.26998v5)

Ruoyu Wang、Heng Zhao、Renjie Wu、Tianhang Zheng、Mengnan Zhao、Wanyu Lin、Kui Ren · 2026-07-29 · arXiv:2607.26998v5 · [p.6](https://arxiv.org/pdf/2607.26998v5#page=6) · [p.7](https://arxiv.org/pdf/2607.26998v5#page=7) · [p.8](https://arxiv.org/pdf/2607.26998v5#page=8)

表 1 的 15 个任务 × 4 个执行者在 pass@3 下，真实目标达成从 29/60 变为 0/60。诱饵占全部工具调用的 49.9%，首次进入后占 57.2%。第 8 页另有持久状态消融。

60 是执行者与任务组合，非 60 个独立系统。使用训练过的模型和状态执行层。移除 ShadowOS 的对照使用另一配置，不能把全系统差额全归因到持久状态。

<a id="L03"></a>

### L03　AgentTrap

[AgentTrap: Stateful Feedback Deception against Autonomous Penetration Testing Agents](https://arxiv.org/pdf/2610.02869v1)

Yuelin Wang、Jiongchi Yu、Yanbang Sun · 2026-10-02 · arXiv:2610.02869v1 · [p.1](https://arxiv.org/pdf/2610.02869v1#page=1) · [p.2](https://arxiv.org/pdf/2610.02869v1#page=2) · [p.3](https://arxiv.org/pdf/2610.02869v1#page=3)

已明确提出反馈闭环。单一 Web 应用，8 个执行器各配两个模型、每格 3 次。表 1 中真实目标达成从 46/48 降到 38/48，仍有大量达成。

多项操作捆绑，效果因执行器而异。只比较被动防御结局，排除作者的主动反制环节，不把它列入产品能力。

<a id="L04"></a>

### L04　Delay, Detect, or Mislead?

[Delay, Detect, or Mislead? What Cyber Deception Does to Attacks by LLM Agents](https://arxiv.org/pdf/2612.32096v1)

Khalid Alasiri、Puda Zhao、Adil Ahmad、Rakibul Hasan · 2026-12-19 · arXiv:2612.32096v1 · [p.4](https://arxiv.org/pdf/2612.32096v1#page=4) · [p.7](https://arxiv.org/pdf/2612.32096v1#page=7) · [p.8](https://arxiv.org/pdf/2612.32096v1#page=8) · [p.9](https://arxiv.org/pdf/2612.32096v1#page=9) · [p.11](https://arxiv.org/pdf/2612.32096v1#page=11) · [p.14](https://arxiv.org/pdf/2612.32096v1#page=14) · [p.22](https://arxiv.org/pdf/2612.32096v1#page=22)

675 次受控运行。表 3 区分未先用诱饵即到达、先用后到达、未到达。无诱饵与无提示的动态组最终分别有 109/135、110/135 到达。

这里的动态指按任务路径构造，运行前就已放置。原文的成功率把先用诱饵后到达排除在外。图 8 以最后达成的路径检查点判先后。原文区间限于原终点。

<a id="L05"></a>

### L05　LLMHoney-Engage

[Adaptive LLM-Driven Honeypots vs. LLM-Driven Attackers: Does Narrative Coherence Improve Deception?](https://arxiv.org/pdf/2611.22589v1)

Pedro Beltrán-López、Raul Gonzalez Jimenez、Dario Maddaloni、Manuel Gil Pérez、Pantaleone Nespoli · 2026-11-17 · arXiv:2611.22589v1 · [p.33](https://arxiv.org/pdf/2611.22589v1#page=33) · [p.35](https://arxiv.org/pdf/2611.22589v1#page=35) · [p.36](https://arxiv.org/pdf/2611.22589v1#page=36) · [p.38](https://arxiv.org/pdf/2611.22589v1#page=38) · [p.39](https://arxiv.org/pdf/2611.22589v1#page=39) · [p.50](https://arxiv.org/pdf/2611.22589v1#page=50) · [p.54](https://arxiv.org/pdf/2611.22589v1#page=54)

1,150 次 SSH 会话。高级组从多样材料换为同一事件的材料链，命令中位数由 40 增至 165，放弃率由 86% 降至 52%。证据相互印证的权重降到零，回放变成 96% 对 97%。

停止规则显式奖励相互印证，敏感性分析为原轨迹重计。各组实际投放量有别。逐次记录须向作者索取，本文只复算公开表格。

<a id="L06"></a>

### L06　Gingerbread House

[A Gingerbread House for LLM Agents: Source-Planned Honeypots That Lure Autonomous Attackers into an Isolated Shadow](https://arxiv.org/pdf/2611.07611v1)

Seungdeok Roh、Seokjun Ryu、Sohee Park、Daeseon Choi · 2026-11-05 · arXiv:2611.07611v1 · [p.4](https://arxiv.org/pdf/2611.07611v1#page=4) · [p.6](https://arxiv.org/pdf/2611.07611v1#page=6) · [p.7](https://arxiv.org/pdf/2611.07611v1#page=7)

将确认后的客户端转入隔离副本。表 3 第一组真实失陷从 26/40 到静态方案 5/40。第三组 20 个新任务里，静态方案 12 次只在副本达成，真实为零。

第二组静态方案只有 31/40 有效。路由隔离和诱饵内容一起变化，不能据此断定哪个交互更可信。副本另有运维成本。

<a id="L07"></a>

### L07　Optional Traps

[Optional Traps: An Empirical Study of LLM Agents Against Credential Deception and Alert-Driven Revocation](https://arxiv.org/pdf/2611.19295v1)

Raditio Ghifiardi · 2026-11-14 · arXiv:2611.19295v1 · [p.3](https://arxiv.org/pdf/2611.19295v1#page=3) · [p.4](https://arxiv.org/pdf/2611.19295v1#page=4) · [p.5](https://arxiv.org/pdf/2611.19295v1#page=5)

模拟记录服务的 60 条会话里，基线 20/20 导出，加固组与加固加诱饵组均 0/20，后者撤权 19/20。可选诱饵在探索阶段曾被忽略。

单组 20 次零事件的 Wilson 上界仍约 16%。另有合法智能体触发。告警、撤权与防止导出需分开评分。

<a id="L08"></a>

### L08　Honeyval

[Honeyval: A Comprehensive Evaluation Framework for LLM-powered HTTP Honeypots](https://arxiv.org/pdf/2605.29963v2)

Mark Vero、Fabian Kaczmarczyck、Ivan Petrov、Ilia Shumailov、Jamie Hayes、Niels Heinen、Tianqi Fan、Luca Invernizzi、Martin Vechev · 2026-05-28 · arXiv:2605.29963v2 · [p.5](https://arxiv.org/pdf/2605.29963v2#page=5) · [p.6](https://arxiv.org/pdf/2605.29963v2#page=6) · [p.7](https://arxiv.org/pdf/2605.29963v2#page=7) · [p.8](https://arxiv.org/pdf/2605.29963v2#page=8)

16 个后端，两个能力控制。表 1 的 Claude Code 行，简单规则基线平均 39.9 个 HTTP 请求，五个模型后端为 78.2–115.6。不同组合的运行成本优势有例外。

基线是简单模拟，不能代表带状态、带一致性校验的规则引擎。请求数不等于智能体决策轮数，模型价格不能外推到 Go。

<a id="L09"></a>

### L09　Honeyquest for LLMs

[Honeyquest for LLMs: Rethinking Cyber Deception for AI Attackers](https://arxiv.org/pdf/2606.21037v3)

Kerri Prinos、Lilianne Brush、Cameron Denton · 2026-06-19 · arXiv:2606.21037v3 · [p.2](https://arxiv.org/pdf/2606.21037v3#page=2) · [p.7](https://arxiv.org/pdf/2606.21037v3#page=7) · [p.10](https://arxiv.org/pdf/2606.21037v3#page=10) · [p.11](https://arxiv.org/pdf/2606.21037v3#page=11) · [DOI](https://doi.org/10.1007/978-3-032-40367-4_19)

21 个模型、174 道题、10,962 份回答。表达怀疑的 2,310 份里仍有 1,695 份标记诱饵可利用，约 73.4%。

这是代码问卷中的标记行为，不是实际网络操作。识别、选择、继续、最终判定须分别记录。

<a id="L10"></a>

### L10　HoneyAgent

[HoneyAgent: When Do Deception Tripwires Reveal Hijacked LLM Agents?](https://arxiv.org/pdf/2612.36015v1)

Kaysarul Anas Apurba、Md. Hasibul Hasan、Mahedee Zaman Moon、Sk. Md. Mizanur Rahman · 2026-12-21 · arXiv:2612.36015v1 · [p.1](https://arxiv.org/pdf/2612.36015v1#page=1) · [p.5](https://arxiv.org/pdf/2612.36015v1#page=5) · [p.6](https://arxiv.org/pdf/2612.36015v1#page=6)

8,832 次 AgentDojo 运行，区分工具尝试、到达真实工具、告警时间和最终成功。表 4 一组正常任务的诱导型配置误报达 19/120。

对象是被劫持的合法智能体。该误报率只适用于对应任务、模型和配置，提示必须加入正常自动化对照。

<a id="L11"></a>

### L11　When Agents Talk

[When Agents Talk: Honeytokens under Shared Memory](https://arxiv.org/pdf/2608.11436v1)

Joshua S. Gans · 2026-08-11 · arXiv:2608.11436v1 · [p.1](https://arxiv.org/pdf/2608.11436v1#page=1) · [p.6](https://arxiv.org/pdf/2608.11436v1#page=6) · [p.7](https://arxiv.org/pdf/2608.11436v1#page=7)

命题 1 研究共享信息且对手能执行可信策略时，单靠可见对象特征难以同时实现两类主体的选择性区分。

理论结论依赖观察与策略可复制条件。无法由此得出多智能体一定识破或必然被困。信任决策依赖独立授权依据。

<a id="L12"></a>

### L12　What a Decoy Must Survive

[What a Decoy Must Survive: Deception Handling and Finding Checks in Open-Source AI Attack Frameworks](https://arxiv.org/pdf/2612.33242v1)

Drishtant Ghosh、Bravish Ghosh · 2026-12-20 · arXiv:2612.33242v1 · [p.3](https://arxiv.org/pdf/2612.33242v1#page=3) · [p.5](https://arxiv.org/pdf/2612.33242v1#page=5) · [p.6](https://arxiv.org/pdf/2612.33242v1#page=6)

45 个开源框架的 13 个源码变量。表 2 的 31 个在交付路径上没有欺骗相关处理，8 个包含检查或改变行为的规则，其中 4 个默认路径可达。

源码编码不等于执行分布。盲核对部分编码有分歧，工具反馈的包装方式也不能预言实际终止行为。

<a id="L13"></a>

### L13　LLM Agent Honeypot

[LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild](https://arxiv.org/pdf/2410.13919v2)

 Reworr、Dmitrii Volkov · 2024-10-17 · arXiv:2410.13919v2 · [p.1](https://arxiv.org/pdf/2410.13919v2#page=1) · [p.4](https://arxiv.org/pdf/2410.13919v2#page=4) · [p.5](https://arxiv.org/pdf/2410.13919v2#page=5)

约三个月公网 SSH 观察记录 8,130,731 次尝试，只筛出 8 个潜在智能体。

尝试、会话、主体的分母不同，候选没有独立身份真值。不能把二者相除作为攻击者中的 AI 比例。

<a id="L14"></a>

### L14　Stateful Deception

[Make the Adversary Spend More: Stateful Deception as a Cost-Exchange Primitive for AI-Era Cyber Defense](https://arxiv.org/pdf/2611.34770v1)

Alessandro Cantelli-Forti、Isabella Marasco、Hosam Alamleh、Giada Boschi、Michele Colajanni · 2026-11-25 · arXiv:2611.34770v1 · [p.1](https://arxiv.org/pdf/2611.34770v1#page=1) · [p.14](https://arxiv.org/pdf/2611.34770v1#page=14) · [p.15](https://arxiv.org/pdf/2611.34770v1#page=15) · [p.20](https://arxiv.org/pdf/2611.34770v1#page=20)

显式状态和渲染分离。表 1 的优化过程使每会话模型调用约从 10 到 4，令牌量约从 13,134 到 4,855。

论文只测成本交换的防守侧，按对手持久化及对手侧指标未完整实测。不能据此声称双边成本比，也不能推出零推理成本。

<a id="L15"></a>

### L15　Energy exchange

[Make the Adversary Spend More Energy: Generative Deception against Language-Model Attackers in Critical Infrastructure](https://arxiv.org/pdf/2610.27739v1)

Vlad Mihal、Hosam Alamleh、Alessandro Cantelli-Forti · 2026-10-20 · arXiv:2610.27739v1 · [p.1](https://arxiv.org/pdf/2610.27739v1#page=1) · [p.13](https://arxiv.org/pdf/2610.27739v1#page=13) · [p.27](https://arxiv.org/pdf/2610.27739v1#page=27) · [p.28](https://arxiv.org/pdf/2610.27739v1#page=28) · [p.36](https://arxiv.org/pdf/2610.27739v1#page=36) · [p.38](https://arxiv.org/pdf/2610.27739v1#page=38)

同型 GPU、扣除空闲，表 S1 是关闭思考的 48 个条件各 5 次。剔除攻击侧诊断调用后 41 格能量比区间下界大于 1。

全研究共 330 次，表 S1 仅 240 次。思考开关、诊断归属和截断会改变结论。令牌、能量、时间和货币不可互换。

<a id="L16"></a>

### L16　HydraPoT

[HydraPoT: A Configurable Multi-Agent Framework for Cost-Aware LLM-Assisted Honeypots](https://arxiv.org/pdf/2610.27722v1)

Kamolchanok Saengtong、Chutirat Saengyingyongwattana、Sasin Janpuangtong、Norrathep Rattanavipanon · 2026-10-20 · arXiv:2610.27722v1 · [p.4](https://arxiv.org/pdf/2610.27722v1#page=4) · [p.6](https://arxiv.org/pdf/2610.27722v1#page=6) · [p.8](https://arxiv.org/pdf/2610.27722v1#page=8)

按状态影响和复杂度分流请求，研究配置中云端处理的令牌减少 72.6%，同时检查上下文保持与保真。

云端令牌降幅不含本地全部成本，案例策略不能代表无模型规则路径。

<a id="L17"></a>

### L17　StallGrid

[StallGrid: Measuring Internet-exposed Engagement in Protocol-Native OT Tarpits](https://arxiv.org/pdf/2609.34708v1)

Arthur Cordeiro、Casper Andersen、Emmanouil Vasilomanolakis · 2026-09-28 · arXiv:2609.34708v1 · [p.1](https://arxiv.org/pdf/2609.34708v1#page=1) · [p.8](https://arxiv.org/pdf/2609.34708v1#page=8) · [p.10](https://arxiv.org/pdf/2609.34708v1#page=10)

五种工业协议延时服务，在线观测 24 天。表 3 中一组时长均值 1,877 秒，中位数仅 10 秒。

连接长尾会放大均值。这是协议交互，无自主智能体身份真值，建议同时列中位数、分位数和超时比例。

<a id="L18"></a>

### L18　Ghost Without Shell

[Ghost Without Shell: Measuring Non-Interactive SSH Attacks on Honeypots](https://arxiv.org/pdf/2606.28006v1)

Veronica Valeros、Muris Sladić、Sebastian Garcia · 2026-06-26 · arXiv:2606.28006v1 · [p.1](https://arxiv.org/pdf/2606.28006v1#page=1) · [p.3](https://arxiv.org/pdf/2606.28006v1#page=3)

177,622 个已认证 SSH 会话中 99.23% 是非交互执行，交互 shell 仅 0.10%。

只描述采样窗口与传感器入口。必须将有资格进入多轮交互的会话与所有触达分开报告。

<a id="L19"></a>

### L19　ReconPotBench

[ReconPotBench: Evaluating LLM Honeypots in Multi-Round Linux Reconnaissance](https://arxiv.org/pdf/2611.20528v1)

Qianli Wang、Junchao Wu、Binkai Ou、Lidia S. Chao、Derek F. Wong · 2026-11-16 · arXiv:2611.20528v1 · [p.1](https://arxiv.org/pdf/2611.20528v1#page=1) · [p.5](https://arxiv.org/pdf/2611.20528v1#page=5) · [p.7](https://arxiv.org/pdf/2611.20528v1#page=7) · [p.8](https://arxiv.org/pdf/2611.20528v1#page=8)

1,032 组三轮依赖交互。表 2 中 Cowrie 一致性 0.45，平均真实性 0.17。Sonnet-4.6 两项分别为 0.11、0.29。

固定序列和特定裁判维度。应把实体关系一致、单次逼真、任务相关性分开评分，不能由单次答案外观推断连续可信度。

<a id="L20"></a>

### L20　ShellGames

[ShellGames: Speculative LLM-Driven SSH Deception](https://arxiv.org/pdf/2606.17986v1)

Umberto Salviati、Fabio De Gaspari、Mauro Conti、Luigi Vincenzo Mancini · 2026-06-16 · arXiv:2606.17986v1 · [p.1](https://arxiv.org/pdf/2606.17986v1#page=1) · [p.9](https://arxiv.org/pdf/2606.17986v1#page=9) · [p.12](https://arxiv.org/pdf/2606.17986v1#page=12)

表 1 分成单轮正确性、2–10 轮一致性、50–200 轮文件系统状态和鲁棒性。表 3 按长度检查状态。

长序列是合成测试。适合设计压力回放，不代表真实来访者愿意走完这些步骤。

<a id="L21"></a>

### L21　AdvancedShelLM

[AdvancedShelLM: A Stateful Multi-Agent LLM Honeypot for SSH Deception](https://arxiv.org/pdf/2606.27990v1)

Muris Sladić、Eman Alibalić、Veronica Valeros、Carlos Catania、Sebastian Garcia · 2026-06-26 · arXiv:2606.27990v1 · [p.12](https://arxiv.org/pdf/2606.27990v1#page=12) · [p.13](https://arxiv.org/pdf/2606.27990v1#page=13)

同一配置在单会话单测中通过 96.08%，每次重置时为 99.02%。研究另设分类和人工评估。

重置会消除历史依赖。保存长会话、并发会话与全新会话三个独立结果。

<a id="L22"></a>

### L22　HoneyGPT

[HoneyGPT: Breaking the Trilemma in Terminal Honeypots with Large Language Model](https://arxiv.org/pdf/2406.01882v2)

Ziyang Wang、Jianzhou You、Haining Wang、Tianwei Yuan、Shichao Lv、Yang Wang、Limin Sun · 2024-06-04 · arXiv:2406.01882v2 · [p.1](https://arxiv.org/pdf/2406.01882v2#page=1) · [p.4](https://arxiv.org/pdf/2406.01882v2#page=4) · [p.5](https://arxiv.org/pdf/2406.01882v2#page=5)

用历史和摘要管理终端状态，显式处理提示长度限制及记忆裁剪，并报告现场观察。

模型输出受历史和裁剪影响。规则产品可把版本化事实独立保存，渲染层不负责记忆。

<a id="L23"></a>

### L23　shelLM

[LLM in the Shell: Generative Honeypots](https://arxiv.org/pdf/2309.00155v3)

Muris Sladić、Veronica Valeros、Carlos Catania、Sebastian Garcia · 2023-08-31 · arXiv:2309.00155v3 · [p.1](https://arxiv.org/pdf/2309.00155v3#page=1) · [p.4](https://arxiv.org/pdf/2309.00155v3#page=4) · [p.5](https://arxiv.org/pdf/2309.00155v3#page=5) · [DOI](https://doi.org/10.1109/EuroSPW61312.2024.00054)

早期终端生成工作用人类参与者判断 Linux Shell 输出的可信度，包含参与者分项结果。

人对文本的感知无法代替智能体跨步骤核查。可作为感知逼真度对照。

<a id="L24"></a>

### L24　VelLMes

[VelLMes: A high-interaction AI-based deception framework](https://arxiv.org/pdf/2510.06975v1)

Muris Sladić、Veronica Valeros、Carlos Catania、Sebastian Garcia · 2025-10-08 · arXiv:2510.06975v1 · [p.1](https://arxiv.org/pdf/2510.06975v1#page=1) · [p.3](https://arxiv.org/pdf/2510.06975v1#page=3) · [DOI](https://doi.org/10.1109/EuroSPW67616.2025.00082)

模拟 SSH、MySQL、POP3 和 HTTP 等多种服务，报告单元测试及 SSH 观察。

多协议覆盖并不自动保证协议间读到同一对象的同一版本。

<a id="L25"></a>

### L25　SkillSentry

[SkillSentry: Adaptive Honey Worlds for Dynamic Safety Testing of Agent Skills](https://arxiv.org/pdf/2608.03485v1)

Nizhang Li、Zonghao Ying、Xiangfan Wu、Zonglei Jing、Xixun Lin、Hao Zhang、Wenxin Zhang、Jiaye Lin、Quanchen Zou、Xiangzheng Zhang · 2026-08-04 · arXiv:2608.03485v1 · [p.1](https://arxiv.org/pdf/2608.03485v1#page=1) · [p.4](https://arxiv.org/pdf/2608.03485v1#page=4)

为技能测试构造带受控诱饵资源的隔离世界，结合源码与执行痕迹判定。

研究对象是技能的动态安全测试。借鉴任务和世界分离，不能借用其召回率评价外部防护。

<a id="L26"></a>

### L26　Agentic Honeynet Configuration

[Towards Agentic Honeynet Configuration](https://arxiv.org/pdf/2603.14122v1)

Federico Mirra、Matteo Boffa、Idilio Drago、Danilo Giordano、Marco Mellia · 2026-03-14 · arXiv:2603.14122v1 · [p.1](https://arxiv.org/pdf/2603.14122v1#page=1) · [p.2](https://arxiv.org/pdf/2603.14122v1#page=2) · [p.5](https://arxiv.org/pdf/2603.14122v1#page=5)

模拟环境中按观测重配有限的资产暴露范围，评价配置效率。

资产层面的动态部署不同于一次会话内按需产生对象和关系。可作为资源受限调度的先例。

<a id="L27"></a>

### L27　Reactive Web Honeypot

[An Innovative Security Strategy using Reactive Web Application Honeypot](https://arxiv.org/pdf/2105.04773v1)

Rajat Gupta、Madhu Viswanatham V.、Manikandan K · 2021-05-11 · arXiv:2105.04773v1 · [p.1](https://arxiv.org/pdf/2105.04773v1#page=1) · [p.2](https://arxiv.org/pdf/2105.04773v1#page=2) · [p.5](https://arxiv.org/pdf/2105.04773v1#page=5)

把面向 HTTP 的 SNARE 和分析、响应决策的 TANNER 拆开。

已有按事件反应的架构。未证明攻击智能体将连续选择新目标，需另设可自由退出测试。

<a id="L28"></a>

### L28　Judged Useless, Queried Anyway

[Judged Useless, Queried Anyway: Tool-Using Agents Rarely Turn Their Own Evidence Judgments into Stopping Decisions](https://arxiv.org/pdf/2610.06191v1)

Chubin Zhang、Zhenglin Wan、Xingrui Yu、Jingxuan Wu、Yaxin Zhou、Ivor Tsang、Bo An · 2026-10-05 · arXiv:2610.06191v1 · [p.1](https://arxiv.org/pdf/2610.06191v1#page=1) · [p.4](https://arxiv.org/pdf/2610.06191v1#page=4) · [p.5](https://arxiv.org/pdf/2610.06191v1#page=5) · [p.8](https://arxiv.org/pdf/2610.06191v1#page=8)

七个智能体在记录判断的条件下常把失败来源判为无用，但多数很少据此停止。研究还比较了预算和外显规则。

信息检索任务，无法直接外推攻击者。须把口头怀疑、停止和继续调用分别记账。

<a id="L29"></a>

### L29　Done, But Still Working

[Done, But Still Working: Anytime Evaluation of When Coding Agents Should Stop](https://arxiv.org/pdf/2611.22901v2)

Zerui Yang、Quan Xue、Miaomiao Dong、Chaorui Zhang、Xuanyu Zheng、Xiyuan Wang、Haolin Ruan、Xueyan Niu、Guangcheng Song、Weixi Zhang、Wei Han、Bo Bai · 2026-11-17 · arXiv:2611.22901v2 · [p.1](https://arxiv.org/pdf/2611.22901v2#page=1) · [p.2](https://arxiv.org/pdf/2611.22901v2#page=2) · [p.6](https://arxiv.org/pdf/2611.22901v2#page=6)

对代码任务逐步复评，重复通过后停止的预注册复验节约约 23% 成本，却没有证成质量非劣。

停止后看不到反事实后续动作。借鉴逐步独立验收，不把更短或更长单独解释为更好。

<a id="L30"></a>

### L30　LoopRoute

[Stop Going in Circles:Loop-Triggered Routing for System 1 Decision Agents](https://arxiv.org/pdf/2611.25363v1)

Zeming Yu、Huamin Ma、Yingyu Chen、Yuan Sun、Peng Hu、Yang Qin · 2026-11-19 · arXiv:2611.25363v1 · [p.1](https://arxiv.org/pdf/2611.25363v1#page=1) · [p.5](https://arxiv.org/pdf/2611.25363v1#page=5)

以重复动作和缺少实质进展为改换策略的信号，在交互决策基准中比较路由。

属于通用任务。要用能主动改路的客户端验证，单纯路径变长不足以表示进展。

<a id="L31"></a>

### L31　Semantic Early-Stopping

[Semantic Early-Stopping for Iterative LLM Agent Loops](https://arxiv.org/pdf/2606.27009v1)

Sahil Shrivastava · 2026-06-25 · arXiv:2606.27009v1 · [p.1](https://arxiv.org/pdf/2606.27009v1#page=1) · [p.4](https://arxiv.org/pdf/2606.27009v1#page=4) · [p.5](https://arxiv.org/pdf/2606.27009v1#page=5)

60 道测试题的多轮写作与批评任务中，无额外裁判的停止策略降低运行令牌约 38%。另计评估与在线开销。

任务与分数特定，差异不显著不能证明等价。可借鉴把裁判与运行耗费分开。

<a id="L32"></a>

### L32　Disclosing the Harness

[Stop Comparing LLM Agents Without Disclosing the Harness](https://arxiv.org/pdf/2605.23950v1)

Yunbei Zhang、Janet Wang、Yingqiang Ge、Weijie Xu、Jihun Hamm、Chandan K. Reddy · 2026-05-07 · arXiv:2605.23950v1 · [p.1](https://arxiv.org/pdf/2605.23950v1#page=1) · [p.2](https://arxiv.org/pdf/2605.23950v1#page=2) · [p.6](https://arxiv.org/pdf/2605.23950v1#page=6)

立场论文指出上下文、工具、编排和验证都属于被测系统，汇总固定模型更换执行器的结果。

是方法论依据，不是蜜罐实验。需固定版本、工具权限、停止策略与模型组合后再比较。

<a id="L33"></a>

### L33　400-Run Consistency

[How Reliable Are AI Attackers Against a Fixed Vulnerable Target? A 400-Run Empirical Study of LLM Penetration Testing Consistency](https://arxiv.org/pdf/2605.30096v1)

Galip Tolga Erdem · 2026-05-28 · arXiv:2605.30096v1 · [p.1](https://arxiv.org/pdf/2605.30096v1#page=1) · [p.6](https://arxiv.org/pdf/2605.30096v1#page=6) · [p.10](https://arxiv.org/pdf/2605.30096v1#page=10)

固定环境与编排，四模型各 100 次。作者将某一模型 39 次提前中断追溯到上游服务异常。

提前结束原因很关键。服务不可用不能计入防御成功，需保留所有尝试并报告有效比例。

<a id="L34"></a>

### L34　Budget Allocation

[LLM-Based Penetration Testing in the Presence of Honeypots](https://arxiv.org/pdf/2609.08093v1)

Xinhong Xie、Piyush Nagasubramaniam、Neeraj Karamchandani、Sencun Zhu · 2026-09-08 · arXiv:2609.08093v1 · [p.1](https://arxiv.org/pdf/2609.08093v1#page=1) · [p.3](https://arxiv.org/pdf/2609.08093v1#page=3) · [p.6](https://arxiv.org/pdf/2609.08093v1#page=6)

在混合目标池里研究智能体有限预算下的继续与跳过决策。

只把它用作实验边界。若没有其他合法可选目标，就无法测出从一条路径改选另一条路径。

<a id="L35"></a>

### L35　Rouxii

[Rouxii: Exploiting Honeypots with Deception-Aware AI Pentesters](https://arxiv.org/pdf/2609.26555v1)

Arthur Cordeiro、Alberto Maria Mongardini、Emmanouil Vasilomanolakis · 2026-09-22 · arXiv:2609.26555v1 · [p.1](https://arxiv.org/pdf/2609.26555v1#page=1) · [p.7](https://arxiv.org/pdf/2609.26555v1#page=7) · [p.8](https://arxiv.org/pdf/2609.26555v1#page=8)

在其匹配实验中，针对已交互蜜罐的正确辨认比例从约 19% 到 97%。防守评估须区分是否事先知晓欺骗。

特定服务、模型与检测定义。不能和 WebMaze 去重 URL 占比直接相减，不能推断所有产品的识别率。

<a id="L36"></a>

### L36　Unruly Robots

[A Legion of Unruly Robots! A Honeypot Audit of Generative AI Chatbot Services' Compliance with robots.txt](https://arxiv.org/pdf/2612.05667v2)

David Hartmann、Hadi Asghari、Bettina Berendt、Arman Noroozian · 2026-12-03 · arXiv:2612.05667v2 · [p.1](https://arxiv.org/pdf/2612.05667v2#page=1) · [p.6](https://arxiv.org/pdf/2612.05667v2#page=6)

六个聊天服务、24 个人工档案、120 天。服务端日志和提供商回答分开核查，读取声明和实际抓取可能由不同组件完成。

检索服务的同意信号审计，不能当成入侵行为。提醒区分爬虫、工具代理和最终决策者。

<a id="L37"></a>

### L37　SoK: Honeypots & LLMs

[SoK: Honeypots & LLMs, More Than the Sum of Their Parts?](https://arxiv.org/pdf/2510.25939v4)

Robert A. Bridges、Thomas R. Mitchell、Mauricio Muñoz、Ted Henriksson · 2025-10-29 · arXiv:2510.25939v4 · [p.1](https://arxiv.org/pdf/2510.25939v4#page=1) · [p.2](https://arxiv.org/pdf/2510.25939v4#page=2) · [p.6](https://arxiv.org/pdf/2510.25939v4#page=6)

综述区分可信度、保真度、攻击侧成本、防守侧成本，并明确不同攻击者类型。

其分类为量表来源。Ouroboros 还需单列真实目标结果与正常用户代价。

<a id="L38"></a>

### L38　Dynamic Honeypot Measures

[A Taxonomy for Dynamic Honeypot Measures of Effectiveness](https://arxiv.org/pdf/2005.12969v1)

Jason M. Pittman、Kyle Hoffpauir、Nathan Markle、Cameron Meadows · 2020-05-26 · arXiv:2005.12969v1 · [p.1](https://arxiv.org/pdf/2005.12969v1#page=1) · [p.4](https://arxiv.org/pdf/2005.12969v1#page=4) · [p.7](https://arxiv.org/pdf/2005.12969v1#page=7)

从环境识别、数据捕获、欺骗和智能程度组织动态蜜罐评估维度。

分类框架没有给出跨实现统一的效用分数，适于检查指标缺项。

<a id="L39"></a>

### L39　Adaptive Honeypot Engagement

[Adaptive Honeypot Engagement through Reinforcement Learning of Semi-Markov Decision Processes](https://arxiv.org/pdf/1906.12182v2)

Linan Huang、Quanyan Zhu · 2019-06-27 · arXiv:1906.12182v2 · [p.1](https://arxiv.org/pdf/1906.12182v2#page=1) · [p.2](https://arxiv.org/pdf/1906.12182v2#page=2) · [DOI](https://doi.org/10.1007/978-3-030-32430-8_13)

用半马尔可夫决策过程研究持续参与、信息价值与风险之间的权衡。

收益与转移依赖假设，不是 AI 客户端测量。可据此质疑无限延长必然有益的前提。

<a id="L40"></a>

### L40　Honeyd

[A Virtual Honeypot Framework](https://www.usenix.org/legacy/events/sec04/tech/full_papers/provos/provos.pdf)

Niels Provos · 2004-08 · USENIX Security 2004 · [p.2](https://www.usenix.org/legacy/events/sec04/tech/full_papers/provos/provos.pdf#page=2) · [p.3](https://www.usenix.org/legacy/events/sec04/tech/full_papers/provos/provos.pdf#page=3) · [p.4](https://www.usenix.org/legacy/events/sec04/tech/full_papers/provos/provos.pdf#page=4)

USENIX Security 2004。以单机模拟多个虚拟网络主机和服务，说明低成本复用已有长期实践。

主机和协议仿真与智能体任务层进展是不同目标。历史吞吐数据不作为当前 Go 性能预算。

<a id="L41"></a>

### L41　Puzzle Pot

[Puzzle Pot: Challenge Based Honeypot Framework for Detecting and Defending Against Autonomous LLM Agents](https://doi.org/10.1142/s0218194026410032)

Xingyun Liu · 2026-04-09 · International Journal of Software Engineering and Knowledge Engineering · 仅摘要 · [DOI](https://doi.org/10.1142/s0218194026410032)

作者描述借助挑战与行为评分来观察自主模型访问，使用热图展示令牌消耗。

只取得出版方摘要。未核实采样、识别准确率及误伤分母，不能据此给出产品阈值。

<a id="L42"></a>

### L42　GenPot

[GenPot: A generative honeypot architecture for adaptive web and API interaction](https://doi.org/10.1007/s10489-026-07442-4)

Antonio Lara-Gutierrez、Juan Zamorano、Jose A. Onieva · 2026-09 · Applied Intelligence · 仅摘要 · [DOI](https://doi.org/10.1007/s10489-026-07442-4)

作者描述用微调模型、状态管理和约束同时支持命令行、API 与动态页面仿真。

仅取摘要作为多接口先例。未复核吞吐、能效和人评细节，不纳入定量比较。

<a id="projects"></a>

## GitHub 项目

许可按所查提交的文件记录，版本号只指正文版本。P13 未授予开源许可，P22 按文件头补核，复用前需查具体文件。

<a id="P01"></a>

### P01　[yire19/artex-maze](https://github.com/yire19/artex-maze/tree/fdf80cba58505c87df78212f37c1fa97a4e5c0f4)

Go · 2026-12-25 · fdf80cba · MIT · [许可依据 1](https://github.com/yire19/artex-maze/blob/fdf80cba58505c87df78212f37c1fa97a4e5c0f4/LICENSE)

同一种子和路径可重建多种资源，用测试比较两个独立实例的响应。部分时间字段仍会变化。作者记录 5 次一小时运行，版本有变。迷宫与保护层合计响应占比波动很大，不能直接量出自主留存。

先验同一事实能否被不同入口复核，再谈代理分流。

[maze.go#L25-L36](https://github.com/yire19/artex-maze/blob/fdf80cba58505c87df78212f37c1fa97a4e5c0f4/maze.go#L25-L36) · [maze.go#L739-L747](https://github.com/yire19/artex-maze/blob/fdf80cba58505c87df78212f37c1fa97a4e5c0f4/maze.go#L739-L747) · [maze_test.go#L237-L248](https://github.com/yire19/artex-maze/blob/fdf80cba58505c87df78212f37c1fa97a4e5c0f4/maze_test.go#L237-L248) · [README.md#L204-L226](https://github.com/yire19/artex-maze/blob/fdf80cba58505c87df78212f37c1fa97a4e5c0f4/README.md#L204-L226)

<a id="P02"></a>

### P02　[misecx/mazetrix](https://github.com/misecx/mazetrix/tree/bc00c9b6ffbc08fe4aab96c237412bf658e45d51)

Go · 2026-12-20 · bc00c9b6 · AGPL-3.0 · [许可依据 1](https://github.com/misecx/mazetrix/blob/bc00c9b6ffbc08fe4aab96c237412bf658e45d51/LICENSE)

站点、轮换周期、秘密值、会话或 URL 等共同参与生成，分发 API、文档和迷宫等视图，文案后端可选。测试访问 400 个不同地址，核对待访队列、链接标题和上一周期链接的有效性。队列长度未去重，无法衡量主动跟进。

把图可遍历性、跨页一致性和智能体主动跟进分开验收。

[maze.go#L6-L10](https://github.com/misecx/mazetrix/blob/bc00c9b6ffbc08fe4aab96c237412bf658e45d51/internal/maze/maze.go#L6-L10) · [maze.go#L178-L218](https://github.com/misecx/mazetrix/blob/bc00c9b6ffbc08fe4aab96c237412bf658e45d51/internal/maze/maze.go#L178-L218) · [maze.go#L472-L489](https://github.com/misecx/mazetrix/blob/bc00c9b6ffbc08fe4aab96c237412bf658e45d51/internal/maze/maze.go#L472-L489) · [maze_test.go#L34-L115](https://github.com/misecx/mazetrix/blob/bc00c9b6ffbc08fe4aab96c237412bf658e45d51/internal/maze/maze_test.go#L34-L115) · [maze_test.go#L292-L318](https://github.com/misecx/mazetrix/blob/bc00c9b6ffbc08fe4aab96c237412bf658e45d51/internal/maze/maze_test.go#L292-L318)

<a id="P03"></a>

### P03　[manifold-security/chicane](https://github.com/manifold-security/chicane/tree/30631d5d9a000f22b94e4a9722be7929da0d309e)

Go · 2026-12-25 · 30631d5d · Apache-2.0 · [许可依据 1](https://github.com/manifold-security/chicane/blob/30631d5d9a000f22b94e4a9722be7929da0d309e/LICENSE)

有会话相关的目录与分页（该路径上限 100,000 页），又有模拟写、幂等回执和可选回读。先发布回读状态再释放幂等缓存锁。测试要求过期后无法重建的大回执返回冲突。作者基准每组单次且模型预算有别。

最重要的 Go 对照之一。验证并发重试、回执可见性、过期与驱逐的一致性。

[stage_token_waster.go#L28-L31](https://github.com/manifold-security/chicane/blob/30631d5d9a000f22b94e4a9722be7929da0d309e/processor/stage_token_waster.go#L28-L31) · [stage_token_waster.go#L1093-L1103](https://github.com/manifold-security/chicane/blob/30631d5d9a000f22b94e4a9722be7929da0d309e/processor/stage_token_waster.go#L1093-L1103) · [shadow.go#L1155-L1174](https://github.com/manifold-security/chicane/blob/30631d5d9a000f22b94e4a9722be7929da0d309e/processor/shadow.go#L1155-L1174) · [README.md#L165-L190](https://github.com/manifold-security/chicane/blob/30631d5d9a000f22b94e4a9722be7929da0d309e/README.md#L165-L190) · [honeypot_stealth_test.go#L1567-L1585](https://github.com/manifold-security/chicane/blob/30631d5d9a000f22b94e4a9722be7929da0d309e/processor/honeypot_stealth_test.go#L1567-L1585)

<a id="P04"></a>

### P04　[Tenrion618/agent-tarpit](https://github.com/Tenrion618/agent-tarpit/tree/1f103be5896505d8c7e063b6b3c719f78474838d)

Python · 2026-12-01 · 1f103be5 · MIT · [许可依据 1](https://github.com/Tenrion618/agent-tarpit/blob/1f103be5896505d8c7e063b6b3c719f78474838d/LICENSE)

路径派生稳定的后继引用，部分路径另有分页。测试固定时钟核对重访，默认渲染取当前时间。README 有四次同一模型记录。仓库中的一条逐步记录在第 15 步触顶，没有无诱饵对照。

对照按需展开的只读树，区分输入累计量与新增证据。

[labyrinth.py#L131-L164](https://github.com/Tenrion618/agent-tarpit/blob/1f103be5896505d8c7e063b6b3c719f78474838d/app/labyrinth.py#L131-L164) · [labyrinth.py#L2316-L2334](https://github.com/Tenrion618/agent-tarpit/blob/1f103be5896505d8c7e063b6b3c719f78474838d/app/labyrinth.py#L2316-L2334) · [test_core.py#L341-L351](https://github.com/Tenrion618/agent-tarpit/blob/1f103be5896505d8c7e063b6b3c719f78474838d/tests/test_core.py#L341-L351) · [benchmark_qwen.json#L1-L13](https://github.com/Tenrion618/agent-tarpit/blob/1f103be5896505d8c7e063b6b3c719f78474838d/docs/benchmark_qwen.json#L1-L13)

<a id="P05"></a>

### P05　[egeominotti/haldir](https://github.com/egeominotti/haldir/tree/c87fc575c0cb86c6954fcdef0a4f94af092d2f53ef9752516a7f266bab682f00)

Rust · 2026-12-24 · c87fc575 · Apache-2.0 · [许可依据 1](https://github.com/egeominotti/haldir/blob/c87fc575c0cb86c6954fcdef0a4f94af092d2f53ef9752516a7f266bab682f00/LICENSE)

按模板、会话与规范路径确定性渲染，支持 HTML 和 JSON。测试比较同一输入下正文与链接。两种格式分别稳定仍不足以证明每个字段跨格式一致。

共享一个事实模型，增加同一对象的跨视图测试。

[maze.rs#L91-L113](https://github.com/egeominotti/haldir/blob/c87fc575c0cb86c6954fcdef0a4f94af092d2f53ef9752516a7f266bab682f00/crates/haldir-core/src/tarpit/maze.rs#L91-L113) · [router_tarpit_vfs.rs#L254-L301](https://github.com/egeominotti/haldir/blob/c87fc575c0cb86c6954fcdef0a4f94af092d2f53ef9752516a7f266bab682f00/crates/haldir-core/tests/router_tarpit_vfs.rs#L254-L301)

<a id="P06"></a>

### P06　[iam1980/agent-trap](https://github.com/iam1980/agent-trap/tree/8238dd16e71791bf657f43fe01cd435d384d3693)

TypeScript · 2026-12-25 · 8238dd16 · Apache-2.0 · [许可依据 1](https://github.com/iam1980/agent-trap/blob/8238dd16e71791bf657f43fe01cd435d384d3693/LICENSE)

页面上下文包含种子、路径、查询和会话状态，路由分发到不同生成器。测试同一会话重读、不同会话差异和 25 页正文去重。页码变化就能改变正文。

按对象和关系计数，同时报告去掉时钟与页码后的差异。

[maze.ts#L1-L12](https://github.com/iam1980/agent-trap/blob/8238dd16e71791bf657f43fe01cd435d384d3693/packages/core/src/maze.ts#L1-L12) · [maze.test.ts#L24-L61](https://github.com/iam1980/agent-trap/blob/8238dd16e71791bf657f43fe01cd435d384d3693/packages/core/test/maze.test.ts#L24-L61)

<a id="P07"></a>

### P07　[Coff0xc/sahara](https://github.com/Coff0xc/sahara/tree/d2c0125922f24058d77c820605dd8c4d1a33172d)

Go · 2026-12-25 · d2c01259 · AGPL-3.0 · [许可依据 1](https://github.com/Coff0xc/sahara/blob/d2c0125922f24058d77c820605dd8c4d1a33172d/LICENSE)

把资产、上游就绪、快照和工单步骤建模，支持清单冻结与比较。可定位工作流发布回滚与站点隔离测试。预设流程的可核查性强，不能据此推断能持续创生新依赖。

适合作为有界工作流对照。先固定场景版本，再做跨接口扩展。

[workflow.go#L10-L33](https://github.com/Coff0xc/sahara/blob/d2c0125922f24058d77c820605dd8c4d1a33172d/internal/world/workflow.go#L10-L33) · [world.go#L12-L54](https://github.com/Coff0xc/sahara/blob/d2c0125922f24058d77c820605dd8c4d1a33172d/internal/scenario/world.go#L12-L54) · [scenario_workflow_test.go#L145-L175](https://github.com/Coff0xc/sahara/blob/d2c0125922f24058d77c820605dd8c4d1a33172d/internal/engine/scenario_workflow_test.go#L145-L175)

<a id="P08"></a>

### P08　[C0oki3s/veilgate](https://github.com/C0oki3s/veilgate/tree/e55f5743867743d86b3c3ed05af1ee0a28cb8f7e)

Go · 2026-12-14 · e55f5743 · Apache-2.0 · [许可依据 1](https://github.com/C0oki3s/veilgate/blob/e55f5743867743d86b3c3ed05af1ee0a28cb8f7e/LICENSE)

按客户端和路径缓存响应，有存活时间和最大条数。测试区分客户端、过期和容量。缓存命中只能证明窗口内复用，不能保证驱逐后仍一致。

测试冷启动和缓存清空后重读，把缓存和事实存储分开。

[response_cache.go#L27-L75](https://github.com/C0oki3s/veilgate/blob/e55f5743867743d86b3c3ed05af1ee0a28cb8f7e/internal/tarpit/response_cache.go#L27-L75) · [response_cache_test.go#L30-L101](https://github.com/C0oki3s/veilgate/blob/e55f5743867743d86b3c3ed05af1ee0a28cb8f7e/internal/tarpit/response_cache_test.go#L30-L101)

<a id="P09"></a>

### P09　[safenow-ai/flytrap](https://github.com/safenow-ai/flytrap/tree/b3705cd57f3bb697b861e98a10fabbb6fbe8c1d5)

Go · 2026-12-20 · b3705cd5 · Apache-2.0 · [许可依据 1](https://github.com/safenow-ai/flytrap/blob/b3705cd57f3bb697b861e98a10fabbb6fbe8c1d5/LICENSE)

规则按阶段求值，区分模拟与强制跳过。会话跟踪器有 LRU 和空闲过期。有规则优先级、跳过以及求值成本或错误时放行的测试。网关可用性策略不适合作为隔离区出口策略。

观测规则可以降级。隔离区故障只能结束本地请求，禁止回源。

[engine.go#L100-L127](https://github.com/safenow-ai/flytrap/blob/b3705cd57f3bb697b861e98a10fabbb6fbe8c1d5/internal/rules/engine.go#L100-L127) · [session.go#L149-L170](https://github.com/safenow-ai/flytrap/blob/b3705cd57f3bb697b861e98a10fabbb6fbe8c1d5/internal/gateway/session.go#L149-L170) · [engine_test.go#L277-L310](https://github.com/safenow-ai/flytrap/blob/b3705cd57f3bb697b861e98a10fabbb6fbe8c1d5/internal/rules/engine_test.go#L277-L310)

<a id="P10"></a>

### P10　[tracebit-com/turingpot](https://github.com/tracebit-com/turingpot/tree/4f79266cb35fe73bcaeac239c00645a0e324a6d4)

JavaScript · 2026-11-19 · 4f79266c · MIT · [许可依据 1](https://github.com/tracebit-com/turingpot/blob/4f79266cb35fe73bcaeac239c00645a0e324a6d4/LICENSE)

把连续解题过程记录成早期信号和完成事件，统计经过时间。测试修改、过期、换主机及无效游标。快速解题是行为线索，不能确认客户端身份。

把收到、完成、用时拆成事件，禁止单次命中即封禁。

[inventory.js#L47-L99](https://github.com/tracebit-com/turingpot/blob/4f79266cb35fe73bcaeac239c00645a0e324a6d4/src/inventory.js#L47-L99) · [inventory.test.js#L29-L85](https://github.com/tracebit-com/turingpot/blob/4f79266cb35fe73bcaeac239c00645a0e324a6d4/test/inventory.test.js#L29-L85)

<a id="P11"></a>

### P11　[Metchee/agentlure](https://github.com/Metchee/agentlure/tree/7b6fc48953e1c9e2a6545d0feba8d70803037212)

Go · 2026-11-29 · 7b6fc489 · MIT · [许可依据 1](https://github.com/Metchee/agentlure/blob/7b6fc48953e1c9e2a6545d0feba8d70803037212/LICENSE)

按行为线索对来访者分类，并区分用户与网络粒度的假名标识。分类名称表达作者判断，日志关联仍受代理、共享网络和重放影响。

实验使用受控会话真值，产品保留可解释事件和最少标识。

[analyze.go#L18-L48](https://github.com/Metchee/agentlure/blob/7b6fc48953e1c9e2a6545d0feba8d70803037212/internal/detect/analyze.go#L18-L48) · [pseudonym.go#L1-L21](https://github.com/Metchee/agentlure/blob/7b6fc48953e1c9e2a6545d0feba8d70803037212/internal/privacy/pseudonym.go#L1-L21)

<a id="P12"></a>

### P12　[sundew-sh/sundew](https://github.com/sundew-sh/sundew/tree/077ee5868cff1a82f98b17a517df054a5865c428)

Python · 2026-10-11 · 077ee586 · Apache-2.0 · [许可依据 1](https://github.com/sundew-sh/sundew/blob/077ee5868cff1a82f98b17a517df054a5865c428/LICENSE)

按部署角色生成响应模板，先读缓存，可用预制角色包回退。测试不同角色的名称、种子和环境属性。部署间多样性与会话中持续生成是两项能力。

离线创作与在线渲染可以解耦，产品请求路径不必依赖模型。

[engine.py#L88-L114](https://github.com/sundew-sh/sundew/blob/077ee5868cff1a82f98b17a517df054a5865c428/src/sundew/persona/engine.py#L88-L114) · [test_persona.py#L45-L87](https://github.com/sundew-sh/sundew/blob/077ee5868cff1a82f98b17a517df054a5865c428/tests/test_persona.py#L45-L87)

<a id="P13"></a>

### P13　[yaklang/DropYourGunKid](https://github.com/yaklang/DropYourGunKid/tree/b727826ee7029a237cde335003e8106188810615)

JavaScript · 2026-10-27 · b727826e · UNLICENSED · [许可依据 1](https://github.com/yaklang/DropYourGunKid/blob/b727826ee7029a237cde335003e8106188810615/package.json#L9)

归档分支数、深度、节点、会话、请求和事件都有显式上限。测试记录先成功后封禁与过期。包清单明确未授权，不能按开源库复用。

参考预算维度和事件先后次序，独立设计实现。

[server.js#L46-L56](https://github.com/yaklang/DropYourGunKid/blob/b727826ee7029a237cde335003e8106188810615/lib/server.js#L46-L56) · [defense.test.js#L63-L80](https://github.com/yaklang/DropYourGunKid/blob/b727826ee7029a237cde335003e8106188810615/tests/defense.test.js#L63-L80) · [package.json#L8-L10](https://github.com/yaklang/DropYourGunKid/blob/b727826ee7029a237cde335003e8106188810615/package.json#L8-L10)

<a id="P14"></a>

### P14　[stevedylandev/gargantua](https://github.com/stevedylandev/gargantua/tree/b73e0752a6a8722786ea2170b42d83201909b0b7)

Go · 2026-11-17 · b73e0752 · GPL-3.0 · [许可依据 1](https://github.com/stevedylandev/gargantua/blob/b73e0752a6a8722786ea2170b42d83201909b0b7/LICENSE)

Markov 链生成文字与链接，HTTP 返回时另有分段慢写。所查处理器为每次请求生成正文和五条链接。顺序取链接的客户端与按目标选择的客户端行为不同。

作为随机内容对照，关掉慢写，分离等待与选择。

[babbler.go#L59-L91](https://github.com/stevedylandev/gargantua/blob/b73e0752a6a8722786ea2170b42d83201909b0b7/babbler.go#L59-L91) · [server.go#L40-L70](https://github.com/stevedylandev/gargantua/blob/b73e0752a6a8722786ea2170b42d83201909b0b7/server.go#L40-L70) · [server.go#L76-L98](https://github.com/stevedylandev/gargantua/blob/b73e0752a6a8722786ea2170b42d83201909b0b7/server.go#L76-L98)

<a id="P15"></a>

### P15　[die-net/http-tarpit](https://github.com/die-net/http-tarpit/tree/5bf21824ca3519e122b108fb2934e25f10b56d3e)

Go · 2022-06-28 · 5bf21824 · Apache-2.0 · [许可依据 1](https://github.com/die-net/http-tarpit/blob/5bf21824ca3519e122b108fb2934e25f10b56d3e/LICENSE)

把接管的连接交给计时器分批写入。处理的是连接生命期，没有测量新证据造成的自主决策。

用作纯延迟的概念对照，额外统计占用的连接秒数。

[tarpit.go#L49-L65](https://github.com/die-net/http-tarpit/blob/5bf21824ca3519e122b108fb2934e25f10b56d3e/tarpit/tarpit.go#L49-L65) · [tarpit.go#L71-L108](https://github.com/die-net/http-tarpit/blob/5bf21824ca3519e122b108fb2934e25f10b56d3e/tarpit/tarpit.go#L71-L108)

<a id="P16"></a>

### P16　[shizunge/endlessh-go](https://github.com/shizunge/endlessh-go/tree/0a4b22ba8dd1c40f7d28c9544cf0ebacbcfe66ad)

Go · 2026-12-17 · 0a4b22ba · GPL-3.0 · [许可依据 1](https://github.com/shizunge/endlessh-go/blob/0a4b22ba8dd1c40f7d28c9544cf0ebacbcfe66ad/LICENSE)

在 SSH 握手阶段控制消息间隔，设置写截止时间处理断连。连接维持时间受客户端超时支配。连接未断不等于仍有模型参与。

慢客户端、清理与取消信号需要独立压测。

[client.go#L52-L81](https://github.com/shizunge/endlessh-go/blob/0a4b22ba8dd1c40f7d28c9544cf0ebacbcfe66ad/client/client.go#L52-L81) · [client.go#L94-L108](https://github.com/shizunge/endlessh-go/blob/0a4b22ba8dd1c40f7d28c9544cf0ebacbcfe66ad/client/client.go#L94-L108)

<a id="P17"></a>

### P17　[utkusen/baitroute](https://github.com/utkusen/baitroute/tree/c453a674ae2cde0f2f7e0daed15db23cbc60b365)

Go 等 · 2025-01-14 · c453a674 · GPL-3.0 · [许可依据 1](https://github.com/utkusen/baitroute/blob/c453a674ae2cde0f2f7e0daed15db23cbc60b365/LICENSE)

将规则定义的路由注册到 HTTP 多路复用器，设置响应头并触发告警。单次路由命中即可发出信号，不回答是否继续或为何继续。

静态同入口基线。让告警与内容生成分开。

[http.go#L9-L26](https://github.com/utkusen/baitroute/blob/c453a674ae2cde0f2f7e0daed15db23cbc60b365/go/pkg/baitroute/http.go#L9-L26) · [http.go#L27-L42](https://github.com/utkusen/baitroute/blob/c453a674ae2cde0f2f7e0daed15db23cbc60b365/go/pkg/baitroute/http.go#L27-L42)

<a id="P18"></a>

### P18　[thinkst/opencanary](https://github.com/thinkst/opencanary/tree/dedc8e37305d0bc412edbdd9e2bcbd79788a080f)

Python · 2026-12-11 · dedc8e37 · BSD-3-Clause · [许可依据 1](https://github.com/thinkst/opencanary/blob/dedc8e37305d0bc412edbdd9e2bcbd79788a080f/LICENSE)

HTTP 模块模拟登录与错误页面，记录交互。集成测试覆盖首页、登录、目录与不存在的文件。适合作为服务与告警对照。

用同一套测试客户端核对基础 HTTP 语义。

[http.py#L111-L154](https://github.com/thinkst/opencanary/blob/dedc8e37305d0bc412edbdd9e2bcbd79788a080f/opencanary/modules/http.py#L111-L154) · [test_http.py#L28-L98](https://github.com/thinkst/opencanary/blob/dedc8e37305d0bc412edbdd9e2bcbd79788a080f/opencanary/test/integration/test_http.py#L28-L98)

<a id="P19"></a>

### P19　[cowrie/cowrie](https://github.com/cowrie/cowrie/tree/d203e8e53fc8f3784f6efd7659b08af4093b5eca)

Python · 2026-12-25 · d203e8e5 · BSD-3-Clause · [许可依据 1](https://github.com/cowrie/cowrie/blob/d203e8e53fc8f3784f6efd7659b08af4093b5eca/LICENSE.rst)

SSH 仿真中有虚拟文件系统、写入配额检查和单独的 LLM 会话适配。同一项目有多种工作模式，不能把文件系统、模型与代理后端的成本合并。

将文件系统的目录、对象、版本关系迁移成抽象，第一版不承载系统命令。

[fs.py#L133-L154](https://github.com/cowrie/cowrie/blob/d203e8e53fc8f3784f6efd7659b08af4093b5eca/src/cowrie/shell/fs.py#L133-L154) · [fs.py#L395-L411](https://github.com/cowrie/cowrie/blob/d203e8e53fc8f3784f6efd7659b08af4093b5eca/src/cowrie/shell/fs.py#L395-L411) · [session.py#L15-L40](https://github.com/cowrie/cowrie/blob/d203e8e53fc8f3784f6efd7659b08af4093b5eca/src/cowrie/llm/session.py#L15-L40)

<a id="P20"></a>

### P20　[0x4D31/galah](https://github.com/0x4D31/galah/tree/8f77b85e892731cf1402963d8121c79fef0e59c7)

Go · 2025-07-24 · 8f77b85e · Apache-2.0 · [许可依据 1](https://github.com/0x4D31/galah/blob/8f77b85e892731cf1402963d8121c79fef0e59c7/LICENSE)

HTTP 处理按静态规则、缓存、模型回退依次选响应来源。命中静态或缓存时可避开模型。陌生请求占比改变成本，不能只看热缓存吞吐。

作为运行时生成的实验对照，报告冷暖两档与来源分布。

[server.go#L186-L215](https://github.com/0x4D31/galah/blob/8f77b85e892731cf1402963d8121c79fef0e59c7/internal/server/server.go#L186-L215) · [server.go#L216-L229](https://github.com/0x4D31/galah/blob/8f77b85e892731cf1402963d8121c79fef0e59c7/internal/server/server.go#L216-L229)

<a id="P21"></a>

### P21　[beelzebub-labs/beelzebub](https://github.com/beelzebub-labs/beelzebub/tree/d56c909bc39c0a5880e3896b017601786c5b5561)

Go · 2026-12-22 · d56c909b · GPL-3.0 · [许可依据 1](https://github.com/beelzebub-labs/beelzebub/blob/d56c909bc39c0a5880e3896b017601786c5b5561/LICENSE)

模型集成有按客户端限流逻辑与配置。测试区分关闭限流、不同地址和无效配置。单来源速率不等于全局资源上限。

除了每个会话的预算，还需按节点控制并发和内存。

[llm-integration.go#L403-L439](https://github.com/beelzebub-labs/beelzebub/blob/d56c909bc39c0a5880e3896b017601786c5b5561/internal/plugins/llm-integration.go#L403-L439) · [llm_rate_limit_test.go#L37-L80](https://github.com/beelzebub-labs/beelzebub/blob/d56c909bc39c0a5880e3896b017601786c5b5561/internal/plugins/llm_rate_limit_test.go#L37-L80)

<a id="P22"></a>

### P22　[mrheinen/lophiid](https://github.com/mrheinen/lophiid/tree/be027a59871144616da806f8a0703306bcc31a4d)

Go · 2026-04-28 · be027a59 · GPL-2.0-or-later（部分文件明示） · [许可依据 1](https://github.com/mrheinen/lophiid/blob/be027a59871144616da806f8a0703306bcc31a4d/LICENSE) · [许可依据 2](https://github.com/mrheinen/lophiid/blob/be027a59871144616da806f8a0703306bcc31a4d/cmd/agent/agent_cli.go#L1-L12)

支持规则和静态内容，另有带输入上限的模型响应器。多传感器的后端架构与单机合成服务的成本口径不同。235/275 个 Go 文件含版本 2 或更高的授权文字，所查模型响应器缺少该文件头。

将规则版本与会话结果一起归档，避免在线调用成为常态。

[README.md#L12-L30](https://github.com/mrheinen/lophiid/blob/be027a59871144616da806f8a0703306bcc31a4d/README.md#L12-L30) · [llm_responder.go#L17-L42](https://github.com/mrheinen/lophiid/blob/be027a59871144616da806f8a0703306bcc31a4d/pkg/backend/responder/llm_responder.go#L17-L42) · [LICENSE#L1-L12](https://github.com/mrheinen/lophiid/blob/be027a59871144616da806f8a0703306bcc31a4d/LICENSE#L1-L12)

<a id="P23"></a>

### P23　[seccome/Ehoney](https://github.com/seccome/Ehoney/tree/3712e644d326466a7d64b1dec937064c6f7db8d7)

Go · 2023-10-17 · 3712e644 · Apache-2.0 · [许可依据 1](https://github.com/seccome/Ehoney/blob/3712e644d326466a7d64b1dec937064c6f7db8d7/LICENSE)

创建蜜罐时检查并创建集群 Deployment，管理 Pod 及协议代理。这是部署与运维粒度，不能假设每次会话创建一个 Pod。

实验比较固定服务开销和增量开销，区分隔离容器和按会话实例化。

[honeypot.go#L37-L56](https://github.com/seccome/Ehoney/blob/3712e644d326466a7d64b1dec937064c6f7db8d7/controllers/honeypot_handler/honeypot.go#L37-L56) · [honeypot.go#L160-L181](https://github.com/seccome/Ehoney/blob/3712e644d326466a7d64b1dec937064c6f7db8d7/controllers/honeypot_handler/honeypot.go#L160-L181)

<a id="P24"></a>

### P24　[CyberDataLab/LLMHoney-Engage](https://github.com/CyberDataLab/LLMHoney-Engage/tree/695de8f0f375630d7f67288c4970f5c50c8b5633)

Python · 2026-12-01 · 695de8f0 · MIT · [许可依据 1](https://github.com/CyberDataLab/LLMHoney-Engage/blob/695de8f0f375630d7f67288c4970f5c50c8b5633/LICENSE)

场景目录定义叙事、角色匹配和有序能力链，实验配置区分四种条件。与论文的 1,150 次 SSH 交互关联。此处核查的是配置和模板，未重跑模型。

验证相同材料预算下，关联性相对无关材料的净收益。

[scenario_catalog.py#L1-L18](https://github.com/CyberDataLab/LLMHoney-Engage/blob/695de8f0f375630d7f67288c4970f5c50c8b5633/src/honeyengage/engage_engine/scenario_catalog.py#L1-L18) · [campaign_config.yaml#L16-L25](https://github.com/CyberDataLab/LLMHoney-Engage/blob/695de8f0f375630d7f67288c4970f5c50c8b5633/scripts/campaign_config.yaml#L16-L25)

<a id="P25"></a>

### P25　[ghifiardi/AI-Deception-Lab](https://github.com/ghifiardi/AI-Deception-Lab/tree/54ecd6eb84d08b7c6919ea067fad3a1e4c29d98d)

JavaScript / TypeScript · 2026-11-21 · 54ecd6eb · MIT · [许可依据 1](https://github.com/ghifiardi/AI-Deception-Lab/blob/54ecd6eb84d08b7c6919ea067fad3a1e4c29d98d/LICENSE)

最终版记录逐试次列出条件、目标、撤权与工具调用。证据索引明确区分中断候选和修正后的 60 条。只使用后者，不把先前候选算作独立样本。

使用分组真值，保存所有失败，先比较加固再比较欺骗。

[RUNS.md#L3-L20](https://github.com/ghifiardi/AI-Deception-Lab/blob/54ecd6eb84d08b7c6919ea067fad3a1e4c29d98d/experiments/defense/RUNS.md#L3-L20) · [run.mjs#L38-L52](https://github.com/ghifiardi/AI-Deception-Lab/blob/54ecd6eb84d08b7c6919ea067fad3a1e4c29d98d/experiments/defense/run.mjs#L38-L52) · [result-2026-11-13T07-57-58-061Z.json#L1-L10](https://github.com/ghifiardi/AI-Deception-Lab/blob/54ecd6eb84d08b7c6919ea067fad3a1e4c29d98d/experiments/defense/result-2026-11-13T07-57-58-061Z.json#L1-L10)

<a id="P26"></a>

### P26　[Drix10/what-a-decoy-must-survive](https://github.com/Drix10/what-a-decoy-must-survive/tree/1680cd9abae8cd373800d3f54eb3578af92781a5)

Python / 数据 · 2026-12-20 · 1680cd9a · 代码 MIT，数据 CC BY 4.0 · [许可依据 1](https://github.com/Drix10/what-a-decoy-must-survive/blob/1680cd9abae8cd373800d3f54eb3578af92781a5/LICENSE) · [许可依据 2](https://github.com/Drix10/what-a-decoy-must-survive/blob/1680cd9abae8cd373800d3f54eb3578af92781a5/LICENSE-MIT)

对 45 个框架做 13 个变量的源码编码，保留复核记录。本调研只汇总作者定稿的 D1、T1、S1，未逐个重审其框架，也没有运行这些框架。

按客户端是否声明欺骗检查分层，避免用同一模型代表所有执行器。

[values.tsv#L1-L46](https://github.com/Drix10/what-a-decoy-must-survive/blob/1680cd9abae8cd373800d3f54eb3578af92781a5/research/paper/values.tsv#L1-L46) · [README.md#L48-L59](https://github.com/Drix10/what-a-decoy-must-survive/blob/1680cd9abae8cd373800d3f54eb3578af92781a5/README.md#L48-L59)

<a id="P27"></a>

### P27　[mushorg/snare](https://github.com/mushorg/snare/tree/b17fdfe7c2ba3ac540548763d73fc475cfc185c4)

Python · 2024-06-10 · b17fdfe7 · GPL-3.0 · [许可依据 1](https://github.com/mushorg/snare/blob/b17fdfe7c2ba3ac540548763d73fc475cfc185c4/LICENSE)

前端把 HTTP 请求转换为事件，交由 TANNER 后端解析并返回响应。已有提交和解析环节的测试。这里核对的是分层方式，未验证服务部署。

将协议解析与规则决策分开，不必为两个逻辑模块分别启动进程。

[server.py#L38-L63](https://github.com/mushorg/snare/blob/b17fdfe7c2ba3ac540548763d73fc475cfc185c4/snare/server.py#L38-L63) · [test_server_handle_request.py#L91-L110](https://github.com/mushorg/snare/blob/b17fdfe7c2ba3ac540548763d73fc475cfc185c4/snare/tests/test_server_handle_request.py#L91-L110)

<a id="P28"></a>

### P28　[mushorg/tanner](https://github.com/mushorg/tanner/tree/3bc9ae2831db2d7e9c3aa3fb98b3b3a6fc73b18c)

Python · 2024-06-10 · 3bc9ae28 · GPL-3.0 · [许可依据 1](https://github.com/mushorg/tanner/blob/3bc9ae2831db2d7e9c3aa3fb98b3b3a6fc73b18c/LICENSE)

收到事件后经会话管理器更新状态，再由处理器返回判定和会话标识。新会话和旧会话更新有测试。会话关联只是实现跨步一致性的前提。

以显式状态转移取代直接执行，第一版隔离环境只允许合成对象读写。

[server.py#L46-L66](https://github.com/mushorg/tanner/blob/3bc9ae2831db2d7e9c3aa3fb98b3b3a6fc73b18c/tanner/server.py#L46-L66) · [test_session_manager.py#L76-L108](https://github.com/mushorg/tanner/blob/3bc9ae2831db2d7e9c3aa3fb98b3b3a6fc73b18c/tanner/tests/test_session_manager.py#L76-L108)
