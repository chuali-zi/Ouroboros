# 检索、取数与复核说明

[总览](../../README.md) · [综合评述](comparison.md) · [证据卡](evidence.md) · [独立实验建议](experiment.md)

资料截于 **2026 年 12 月 26 日 UTC**。这是按研究问题选取材料的范围调研。没有预注册系统评价、双人独立筛选、元分析、专利查新或生产测试。编号用于查找，不表示质量排序。

## 1　怎么找到这些工作

围绕四个问题检索。哪些规则可以反复产生交互，哪些状态能跨步复查，客户端在什么测量条件下继续，以及持续交互是否改善防护和成本。主检索为英文，另有中文补查。关键词族涵盖 honeypot、tarpit、crawler trap、cyber deception、agentic、maze、state、stopping、budget、web agent、honeytoken 等。

| 渠道 | 查询数 | 返回记录 | 渠道内去重 | 采集规则 |
| --- | ---: | ---: | ---: | --- |
| [arXiv API](https://info.arxiv.org/help/api/user-manual.html) | 14 | 1,352 | 1,126 | 从 0 开始，按首次提交日降序，每式最多 300 条。编号 3 和 8 分别报告 966、422 条，仅保留首批。以含版本的标识去重 |
| [Crossref](https://www.crossref.org/documentation/retrieve-metadata/rest-api/) | 22 | 1,100 | 865 | query.title，相关度排序，每式前 50 条。DOI 转小写去重 |
| GitHub 仓库搜索 | 43 | 451 | 343 | 每式保留前 15、20 或 25 条，部分限定 Go、README 或星标。以 owner/repo 忽略大小写去重 |

[search.csv](../data/search.csv) 按渠道从 0 编号，保留原查询、上限、返回量和标识。GitHub 全量命中数未记录。表中是成功返回并纳入候选池的检索，包含重复、跨主题与无关候选。不同渠道存在重叠，不能相加当成精读数量。重跑时，排序、版本、匿名材料和仓库可见性均可能改变。

**纳入**有原文、来源或具体实现可定位，能回答生成、状态、选择、结果、成本或误伤问题的研究。优先直接测自主智能体的工作，也保留连接等待、爬虫、传统仿真、终止机制、行为判断和实验方法作为对照。**排除或降级**重复发布、缺少可核实材料的宣传、与研究问题无关的同名项目以及只有主动攻击用途的实现。标题、摘要或目录用于初筛，按关联程度回读关键定义、表格、代码、测试和局限。没有给所有排除项逐个编码。

- [papers.csv](../data/papers.csv) 中 39 份以含版本号的 arXiv PDF 为阅读文本。日期取该记录的首次提交日，修订版本以 source 字段为准。另有 USENIX Security 2004 的 Honeyd 原文，以及 Crossref 出版摘要两条。DOI 只作出版关联，未核实每篇的最新出版状态。预印本证据与同行评审结论应区分。
- 40 份 PDF 合计 713 个物理页，索引指向 131 个选取页次。页码以 PDF 封面为第一张。文献卡仅概括与本问题相关的内容。两份摘要没有原文指纹，也未参与定量复算。
- [projects.csv](../data/projects.csv) 中有 23 个仓库出现在上述搜索结果。补充追溯 OpenCanary、Cowrie、what-a-decoy-must-survive、SNARE 和 TANNER。固定提交、日期、文件、行号和许可线索。15 个项目中存在 Go 实现，包括混合语言项目。核对了 73 处源码、文档、测试或数据位置及 30 处许可依据。静态阅读没有运行这些项目，也没有验证部署和运行性能。
- 补充参照包括 [Nepenthes 官网](https://zadzmo.org/code/nepenthes/)、[2.8 发行包](https://zadzmo.org/downloads/nepenthes/file/nepenthes-2.8.tar.gz)、[Cloudflare 工程说明](https://blog.cloudflare.com/ai-labyrinth/)及[产品指标](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/)。Nepenthes 包的 SHA-256 为 `67b990fa8f6ca647355c63fabcb1b3916e72d1eb208250c4aed3626d4d361b8f`。查看了 components/seed.lua 第 9–65 行、urlgen.lua 第 32–79 行及深度设置、template.lua 和许可说明。这些补充项不并入 28 个 GitHub 项目。
- 防守设计参考 [NIST SP 800-53 Rev. 5 SC-26](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf#page=343)、[SP 800-160 Vol. 2 Rev. 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-160v2r1.pdf#page=104) 与 [MITRE Engage](https://engage.mitre.org/)。其中隔离、欺骗和行动规划为原则。具体实现、预算与验收项是本次建议。

## 2　哪些数字经过复算

十组复算来自部分相同的论文和仓库。拆成十项是为了说明计算过程，不能当成十次独立复现实验。原表数字保留纸面精度，逐次数据只保留必要字段，来源链接统一见[文献和仓库索引](evidence.md)。

| 号 | 冻结输入 | 原始位置 | 复核操作及口径 |
| --- | --- | --- | --- |
| 01 | [goals.csv](../data/goals.csv) | [L04 表 3](https://arxiv.org/pdf/2612.32096v1#page=8) | 5 组，每组 3 个角色各 45 次，另列合计。核验角色小计，最终到达为 clean + after。合计行不重复纳入 |
| 02 | [snare.csv](../data/snare.csv) | [L02 表 1](https://arxiv.org/pdf/2607.26998v5#page=7) | 4 个执行者 × 3 种防护。合并尝试率为总分子除以总分母，执行者等权率为四个比例均值。目标达成另计，每组 15 个任务，pass@3 |
| 03 | [paired.csv](../data/paired.csv) | [L04 作者的逐次表](https://anonymous.4open.science/r/agent-deception-artifact/data/runs.csv) | 675 行取最终结果 O，检查 135 个配对键覆盖全部 5 个条件。逐次复核表 3 的最终到达边际数，按任务重抽样，详见下节 |
| 04 | [weights.csv](../data/weights.csv) | [L05 表 8](https://arxiv.org/pdf/2611.22589v1#page=39) | 高级组 6 档权重，Multi 减 Chain 的放弃率。输入为作者回放的取整百分比，不能反推出精确人数或替换策略后的轨迹 |
| 05 | [trace.csv](../data/trace.csv) | [P04 第 4 次公开记录](evidence.md#P04) | 对 15 步的 prompt_tokens、completion_tokens、bytes 分别求和，最后 5 步输入量除以总输入。结束原因 max_steps |
| 06 | [coding.csv](../data/coding.csv) | [P26 定稿 values.tsv](evidence.md#P26) | 按 set、D1、T1、S1 形成 30 个非空组合，共 45 项。D1 取 absent 或 doc，T1 取 raw，S1 取 code-default。没有重做 45 个框架的源码编码 |
| 07 | [maze.csv](../data/maze.csv) | [P01 README](evidence.md#P01) | 只计 5 次迷宫运行。answered 合并迷宫和保护层，honey_paths 单列。按请求加权和按运行等权分别计算 |
| 08 | [sizes.csv](../data/sizes.csv) | [L01 表 7](https://arxiv.org/pdf/2610.38524v1#page=10) | 12 个应用的页数先求和再求比。字节倍数按站点取中位数，未按原始字节数加权 |
| 09 | [energy.csv](../data/energy.csv) | [L15 表 S1](https://arxiv.org/pdf/2610.27739v1#page=36) | 8 个模型 × 2 种策略 × 3 档防守，每格 5 次。按印刷区间下界严格大于 1 计数，再检查扣除诊断分摊后对应格的令牌比。3 格标记截断。未重算区间或读取底层能源日志 |
| 10 | [lab.csv](../data/lab.csv) | [P25 最终数据及 RUNS.md](evidence.md#P25) | 仅使用修正后最终文件中的 60 条。按 trial、mode 核对，检查有效标记、目标、撤权、预算停止、工具和模型轮数。总令牌含缓存读，缓存写为零 |

[L05 第 54 页](https://arxiv.org/pdf/2611.22589v1#page=54)注明完整会话记录需向通讯作者申请，本轮未联系作者。L02 的无防护结果由表 1 的四组 13、3、2、11 相加得到 29/60。报告内其他未在表中列作复算的数字来自所引论文或项目自述。L07 的 0/20 对应的 Wilson 双侧 95% 上界为 1.96² / (20 + 1.96²)，只是单组二项模型的尺度提示，不能证明条件等效。

## 3　逐次配对与区间

[L04 第 14 页](https://arxiv.org/pdf/2612.32096v1#page=14)给出公开研究材料入口。只从作者的 runs.csv 提取 task、model、variant、condition、warned 和 O。baseline 角色简记为 base，clean 条件标为 none，提醒则加 _warned，O 改名为 reached。保留全部 675 条已完成试次。表 3 中先用后达的分类仍按作者报告采用，没有从命令或轨迹重新判别。

1. 以任务 × 模型 × 角色为键。每个条件 15 × 3 × 3 = 135 个键。排除重复键，检查全部键都能配对。逐角色核对最终达成与未达成，避免把 O 当作原终点。
2. 记每个任务内 9 对的“比较组到达 − 参照组到达”之和为 d。15 个 d 相加除以 135 得到最终到达率差。正差表示更多到达，负差表示更少到达。
3. 从 15 个任务中有放回抽 15 个，保留每个任务内所有配对。原文为原终点做 5,000 次重抽。本次用计数递推精确取得**经验重抽分布**。初始把和 0 的次数设为 1，每一轮将每个和分别加上各任务的 d，并合并相同新和的计数。15 轮后共有 15 的 15 次方种有序抽法，取逆经验分布的 2.5% 与 97.5% 分位数，按百分比显示。代码见 [paired.go](../cmd/review/paired.go)。
4. 这是基于这 15 个任务的百分位 bootstrap 区间。计算没有模拟抽样噪声，推断仍受任务数量、选择偏差、单次运行随机性、客户端共用和测量定义约束。六个比较共用样本，未校正多重比较。不能将“区间含零”解释为无差异或等效。

[contrasts.csv](contrasts.csv) 中 comparison_only 为只在比较组达成，reference_only 为只在参照组达成。C1 至 C15 是各任务的 d，数值单位为次数。delta_pp、lower_pp 和 upper_pp 是百分点。交互版中的处置滑块只演示其他条件不变时的算术，不改变观察数据和区间。

## 4　复核方法

在仓库下的 research 目录运行，无网络调用、外部 Go 包或模型依赖。

```sh
go test -count=1 ./...
go vet ./...
go run ./cmd/review -check
sha256sum -c data/SHA256SUMS
```

- 默认读取 14 张冻结 CSV。输入指纹另包含 L04 的许可文件。Go 检查导出的 HTML、索引、BibTeX、配对结果和指纹是否逐字节一致。正文中的定性解释需要人工审阅。文件哈希用于版本对照，不能验证研究结论。
- 无参数运行 `go run ./cmd/review` 会重新生成上述五个文件。改动数据前先检查当前快照。PDF 是通过浏览器从 HTML 打印的 A4 阅读版，打印时会展开全部条目并固定显示最终到达率。不同浏览器字体或打印引擎可能导致分页差别。
- 可选的 `go run ./cmd/review -sources /path/to/sources` 读取 [upstream.csv](../data/upstream.csv) 中按 name 命名的五份原始文件。工具先检查 SHA-256，再检查逐次结果和投影字段、分组计数或原表行。保留原始字节和换行，避免电子表格软件改写。表内 URL 是获取原件的公开地址，不会自动下载或执行。
- 可选的 `go run ./cmd/review -pdfs /path/to/pdfs` 读取 L01.pdf 至 L40.pdf，逐一核对 [papers.csv](../data/papers.csv) 中的文件指纹。它只验证原文版本，不自动解读 PDF。两个选项可以合并，均隐含 `-check`。
- 本次交付前使用上述两项对原始快照做过本地核对。归档只含研究者整理的精简表、定位、许可说明和自写复算工具，没有打包第三方仓库、文章全文、原始客户端轨迹或生产记录。上游匿名链接可能迁移或失效，不影响冻结数据的离线复算。

<a id="rights"></a>

## 5　出处和许可

- L04 精简的 [paired.csv](../data/paired.csv) 来自 Khalid Alasiri、Puda Zhao、Adil Ahmad、Rakibul Hasan 的 [Delay, Detect, or Mislead?](https://arxiv.org/abs/2612.32096v1) 所列[公开数据](https://anonymous.4open.science/r/agent-deception-artifact/data/README.md)。MIT，Copyright (c) 2026 Anonymous Authors (anonymized for review)。保留[原授权全文](../data/NOTICE-L04.txt)。变更为字段选择、条件改名、排序、配对、汇总和重抽样。
- P26 的 [coding.csv](../data/coding.csv) 依据 Drishtant Ghosh、Bravish Ghosh 的 [What a Decoy Must Survive](https://arxiv.org/abs/2612.33242v1) 及其[定稿编码表](https://github.com/Drix10/what-a-decoy-must-survive/blob/1680cd9abae8cd373800d3f54eb3578af92781a5/research/paper/values.tsv)。[原数据许可](https://github.com/Drix10/what-a-decoy-must-survive/blob/1680cd9abae8cd373800d3f54eb3578af92781a5/LICENSE)为 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)。只选择四列并分组计数，未转载框架级文本。上游 Python 脚本另用 MIT。
- 公开仓库的许可记录用于初筛。GPL 或 AGPL 的版本标签以所查文件为准，不自动推断 only 或 later。P13 的包清单明确标明 UNLICENSED。P22 根文件缺版本标题，但 275 个 Go 文件中 235 个含允许选择 GPL 第 2 版或更新版的字样，不能以此判定其余文件。Nepenthes 发行包有独立的 third-party 声明。
- 未来开源前需为自写代码选择项目许可证，按所选外部组件逐文件核实权利和义务。本轮未代为选定项目许可，也未发布或推送任何内容。
