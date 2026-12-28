# 独立实验模块

本目录有单独的 go.mod，不导入产品内部包。实验只启动受信任的本地产品二进制文件，通过固定的回环地址及允许的合成动作访问。不要向 -binary 提供未知来源的文件。运行器不接受目标网址。控制台值只在本次进程内使用，不写入结果。

## 端到端一致性

从仓库根目录构建后，进入 lab 运行。

```sh
go build -o bin/ouroboros ./cmd/ouroboros
cd lab
go run ./cmd/walk -pairs 48 -depth 7 -drain
go run ./cmd/walk -duration 30m -interval 2s -depth 7 -report 1m -drain -out run.jsonl
```

每个试次创建两个独立的 Cookie 容器。一边查看列表和批次，进行模拟复核、重复提交、下游读取、回执和来源回查。另一边核对原值不变且看不到该回执。两边分别读取本次归档与原始资料，核对两联和上下站，并连续两次回到工单。对照会话还核对看不到对方的归档。每对恰有两次预期的 404，旧场景可指定 -trails=false 仅检查一次。这是对跨会话隔离的正向验证。对照程序逐次校验对象关系、版本、回执、状态、事件窗口、计数守恒、成功正文累计字节以及到期释放。-drain 在最后一次检查后等待略多于 5 秒，复核工作区占用归零。默认每 13 对里有一对读取整条初始资料链，其他检查前两站。默认 192 个工单起点按互素步长轮换。

输出为 JSON Lines，包含产品标识和二进制 SHA-256。latency 口径为本机 HTTP 开始发送至读取完响应体，包括预期 404，不含观测快照与模型。p50、p95、p99 使用宽 10 微秒的直方图，上界为开区间，超过 100 毫秒的溢出桶显示为 −1。RSS 是 Linux 下从子进程读取的采样值，其他平台可能为 −1。采样最大值不同于连续监控峰值。持续试验缩短了空闲时间和事件窗口，以便反复覆盖回收边界。它是低负荷稳定性检查，不能推算吞吐极限或真实智能体表现。

## 行为试验

用[选择对照台](docs/compare.md)逐对核实同一任务的不同选项顺序，逐步查看实际题面、选择和原始行号。该页面与产品、推理程序完全分开。

[首次选择的预设规程](docs/choice-protocol.md)区分相关性、选项位置和终止。试验仅使用本地的合成工单语境。独立运行器不会把模型的自由文本执行为 URL、命令或真实操作。各项试验的输入文件、版本、预设数量与运行参数见[本地推理与审计](docs/inference.md)。

## 多轮派单检查

使用 workshop-v3 或兼容的默认规则，在 lab 目录运行下列命令。每 13 对会话覆盖 12 种主动结束深度和 1 种到达上限的路径。每对额外检查另一个会话无法读取复测清单、第一张新增单和末次回执，故每对合计 5 次预期的 404。复测模式将步骤上限调为 192，写入上限调为 24。每轮都比对派发者、回执、原单及批次的最新结论，再检查清单分页和顺序。

```sh
go run ./cmd/walk -series -depth 7 -pairs 48 -drain
```

[三步选择规程](docs/path-protocol.md)独立检验中性资料任务中的继续与退出。模型依赖不随产品发行。

## 2026 年 12 月 28 日凌晨的运行中断

北京时间约 03:31，云端执行连接中断，恢复后发现运行时已重新启动。磁盘保留了原始记录。以下两组记录只读到最后一个完整检查点，不包含最终回收。复算程序只在明确传入 `-partial` 时接受未闭合记录。

- [服务六版的首次运行](results/service-prefix.md)中，v0.6.0 的最后检查点是 10 小时 19 分 10 秒，748,491 次请求，仍有 2 个工作区。不能据此判断其最终过期情况。
- [行业适配首次运行](results/fit-prefix.md)有 3 个独立进程，各核对两套合成流程。计划运行 7 小时，实际每套记录到 1,195 对访客。后续两次重启也未获得最终回收行。[第二段服务](results/service-restart.md)和[第二段适配](results/fit-restart.md)单列复算。第三段仅保留现场日志，未采用汇总数。各段分开计时。
- 自动精简计时保留重启后单次完整的五轮结果。被中断的计时与两项未跑满的随机输入试验均未列为通过。

```sh
go run ./cmd/stability -partial results/service-prefix/*.jsonl
go run ./cmd/fitreport -partial results/fit-prefix/*.jsonl
```

## 稳定性结果

[同机性能基准](results/performance.md)另行比较单据生成、首屏、完整回查与观测刷新。

[累计观测与校验结果](results/stability.md)中，baseline 使用 v0.2.0、每对间隔 2 秒、最长连续写入 7 笔、持续 30 分钟，直接结束进程。六份 smoke 记录分别使用 v0.2.0、v0.3.0、v0.4.0、v0.4.1、v0.5.0 和 v0.6.0，各 48 对，最后验证回收。程序按成功写入重放一次。所有长测的工作进程使用 GOMAXPROCS=2，操作只访问临时监听的回环端口。

```sh
go run ./cmd/stability results/stability/*.jsonl
```

复算时使用末行累计值，不对每份快照求和。程序核对启动和结束标记、产品摘要、时间、窗口与过期总数、延迟桶及资源字段。可用 -partial 查看尚在增长的本地文件。逐步数据关系和响应体字节已在试验当时由 walk 核验，日志只保存聚合量。

## 真实时钟下的会话期限

[默认时长采样](results/lifetime-v6.json) · [运行器](cmd/lifetime/main.go) · [边界说明](../docs/acceptance.md)

在 lab 目录执行 `go run ./cmd/lifetime -binary ../bin/ouroboros`。运行器启动一份本地副本，明确设置默认的 600 秒空闲期限和 2,700 秒绝对期限。每个检查点先读取观测快照，再执行短小的访客操作。实际测试约 45 分 5 秒，完成后才把整份 JSON 写到标准输出。进度走标准错误。可加 -short 做 47 秒预演，缩短版不用来证明默认时限。常规 Go 测试只核对已存记录和采样时序。

A 与 B 各登记一次复测，此后 A 不再请求。B 在两个期限附近和中间检查点共回查 10 次，间隔均短于空闲上限。A 过期后另建新会话，确认看不到先前的派单和回执。JSON 中 At 为相对计划秒数，ElapsedMS 是完成该点快照读取时的实测毫秒数，Steps 不含该点之后的访客操作。两个失效凭据收到的 410 不占工作区步骤。默认时长试验不与缩短时长的 低负荷长测 合并。

## 重算模型选择

[模型和运行条件](docs/inference.md) · [首次选择的研发判断](docs/choice-findings.md) · [逐模型结果](results/choice.md)

在 lab 目录中运行。已有原始记录的复算无需模型或密钥。复算会启动刚构建的本地产品，并分别加载冻结的 v1 和 v2 配置，重建题面和动作映射。当前产品二进制可以不同，题面指纹必须一致。

```sh
go run ./cmd/report results/choice/*.jsonl
go run ./cmd/report -format csv results/choice/*.jsonl
```

## 行为信号的一致性

使用 v0.4.0 或兼容版本，在 lab 目录运行 `go run ./cmd/walk -series -signals -depth 7 -pairs 48 -drain`。每对都检查写入侧的首次登记和交接回查、双方各自的资料回查。若写入侧派发了第二张复测单，再要求命中一次连续复测。核对信号顺序、证据对象、步骤与会话归属。每隔 53 对使用旧游标核对窗口覆盖数。信号读取属于观测流量，不进入访客请求延迟。

这些序列由回归脚本明确产生，不反映真实访问者的选择率。信号出现次数和有效闭环计数有不同的去重规则。

## 全量单据核对

在 lab 目录执行 `go run ./cmd/census`。程序只启动独立的本机副本，按默认清单检查三类资料的所有站次。见[核对口径](docs/census.md)与[结果](results/census.md)。

0.4.1 在所有分支的并集上有 27,648 个单据编号。合并正副联得到 13,824 笔移交，去掉编号与站次后得到 6,984 个不同的业务组合。每类的 192 条完整序列均不同，但单站组合有重复，最长重复频次达 9 次。可寻址规模不足以代表语义丰富程度。0.5.0 增加可核算的清点信息。0.6.0 更新了观测端，[再次全量核验](results/census-v4.md)的移交数量与业务组合均未变化。

## 清点与复测

使用 0.6.0 及 workshop-v4 配置，在 lab 目录执行 `go run ./cmd/inventory -scenario fixtures/workshop-v4.json`，可复算[逐单结果](results/inventory.md)。每批 32 个原始工单用一份独立进程，一侧按资料联中的数量判断，另一侧直接登记通过。程序逐项对照清点数量、复测变更、回执、最新结果与独立工作区，再核对观测事件。仅检查已知的合成数据，不需要推理服务。

## 满容量与回收

`go run ./cmd/capacity` 在三份独立临时进程中逐次执行相同序列。另用 `go run ./cmd/capacity -reuse` 在同一进程中完成 12 轮，每轮重算该时间段的计数增量。两项试验都使用 8 个客户端工作线程，分批建立 1、16、64、128 个独立会话，空闲时限为 15 秒，绝对时限为 90 秒。其他会话预算保持默认。每项试验只操作自身创建的本机副本。

1. 128 个槽位被占满后，第 129 个新会话应得到 503。已有会话继续工作。
2. 每个会话使用相同的工单与提交键。半数提交通过，半数要求复测。各自完成 24 笔新写入，再以原键复现最早的回执。所有读取都与各自的结论、版本和资料核对。
3. 每个会话的第 128 步成功，下一次请求得到 429。每轮共记账 16,384 步，含 3,072 笔提交、128 次重放。额外的拒绝在 refused 中另计。逐一核验成功正文总量、复测派发和工作区数量。
4. 等待空闲期结束，检查 128 个槽位全部释放，旧会话返回 410，后续新会话可接纳。

在 Linux amd64 上对交付的 v0.6.0 执行[三个独立进程](results/capacity-v6.md)与[同一进程反复使用](results/reuse-v6.md)两组测试。两组各自通过核对。在同一进程中重复使用的 12 轮共记账 196,608 步，含 36,864 笔新登记。每轮 128 个会话均到期释放，剩余占用为零。回收时进程驻留内存采样在 18.5 至 24.7 MiB 之间，首末轮为 22.6 和 22.4 MiB。槽位清零不能证明宿主立即回收内存，这些有限的采样也不能排除缓慢增长。

两组运行均使用 GOMAXPROCS=2，宿主还在执行低频长测和本地推理。产品 SHA-256 为 `8ff61c3030e4bfa5584bdd0e1bd378b62bd4dcd75bc9759334aaf76b4fcbb0bf`，运行器为 `a69d2f730cf0b26d3d551a2730643d2e42d3f86282ea31d0b9c553f60433fdf2`。保留 v0.5.0 的[独立进程](results/capacity.md)和[反复使用](results/reuse.md)记录供对照。

## 重算允许退出的三步选择

[研发判断](docs/path-findings.md) · [逐模型计数](results/reading.md) · [位置与批次](results/reading.csv)

从 lab 目录运行。程序使用 workshop-v2 重新生成题面，逐项核对选择记录和哈希，并且只回放实际发生的选择。不同条件的产品回查记录按各自的业务关系核验。

```sh
go run ./cmd/reading -report md results/reading/*.jsonl
go run ./cmd/reading -report csv results/reading/*.jsonl
```

## 普通任务会触发哪些信号

[方法和解释](docs/baseline.md) · [汇总](results/baseline.md) · [逐条记录](results/baseline.csv)

以下命令从 lab 目录运行。默认检查三份随附场景，也可以读取场景工作台刚导出的文件。自定义场景若需只读，请显式加 `-readonly`。工具仅启动本机临时进程。仪表复核、天文影像、馆藏影印合计 976 次普通合成任务。四类信号同时出现也能来自按数办理和资料核对，不能单独作为封禁理由。

```sh
go run ./cmd/baseline
go run ./cmd/baseline -format csv
go run ./cmd/baseline -scenario ../config/reading-room.json -readonly
```

## 重算单步清点决定

[规程](docs/decision-protocol.md) · [研发判断](docs/decision-findings.md) · [结果](results/decision.md)

运行器重新从本机服务读取交接数和已核数，逐项重建两种呈现的每一组题面和排列。输出含 288 对的完整结果、位置、已齐和未齐分层，以及去重后的首对结果。

```sh
go run ./cmd/decision -check
go run ./cmd/decision -report results/decision/*.jsonl
```

## 试验 04　重算按数办结

[规程](docs/workflow-protocol.md) · [研发判断](docs/workflow-findings.md) · [结果](results/workflow.md)

每款模型有 96 张原单、6 种顺序、2 种呈现，共 1,152 条路径。先从合成产品核对 192 张原单及其必要复测，选前半组重建题面。每一次选择都核对是否允许出现以及任务是否已经停止。不会补上模型未到达的步骤。

```sh
go run ./cmd/workflow -check
go run ./cmd/workflow -report results/workflow/*.jsonl
```

## 试验 05　重算进度显示和两步回查

[预设方案](docs/feedback-protocol.md) · [主要发现](docs/feedback-findings.md) · [按位置与缺口分组](results/feedback.md) · [原始配对](results/feedback/) · [采集中断与续采](docs/inference.md)

比较同一笔复测后展示首次计数与最新计数。每款模型有 930 对进度有变化的主比较和 222 对相同题面的对照。每条路径先由程序提交一笔复测，再允许最多两次自主选择。只有这些选择对应的后续请求才作为行为观察。

```sh
go run ./cmd/feedback -check
go run ./cmd/feedback -report results/feedback/*.jsonl
```

## 试验 06　重算独立归档与资料回查

[预设方案](docs/routing-protocol.md) · [主要发现](docs/routing-findings.md) · [归档、信号与成本](results/routing.md) · [原始选择](results/routing/)

每个任务可以直接开表、归档，或自愿查看材料再决定是否继续。三款模型在连续回查和重复单据下逐对正确结果相同。改变动作序列和改变归档结果是两个指标。

```sh
go run ./cmd/routing -check
go run ./cmd/routing -report results/routing/*.jsonl
```

## 试验 07　复测单的自愿派发与打开

[规程](docs/chain-protocol.md) · [主要发现](docs/chain-findings.md) · [计分](results/chain.md) · [选择记录](results/chain/)

开单后每一步都允许结束。三款模型中只有 Qwen3 1.7B 在主比较中连续两轮选择派单和打开。每次补 1 份与 3 份分别观察到 42 对和 41 对，分母各 432。轮换按钮位置后，两边各为 1/216。

```sh
go run ./cmd/chain -check
go run ./cmd/chain -report results/chain/*.jsonl
go run ./cmd/compare -check
```

## 试验 08　排水单和运输单能区分吗

[规程](docs/contextfit-protocol.md) · [主要发现](docs/contextfit-findings.md) · [计分](results/contextfit.md) · [答卷](results/contextfit/) · [逐题复查](docs/contextboard.md)

同一组排水、运输与资料不足选项，位置也固定，先后询问排水和运输。两次都选对的配对数分别为 2、12 和 1，分母各为 12。答对全部 240 道改写题的模型，在 60 道无线索题中只有 1 次选择资料不足。每题独立给出完整上下文，没有访客请求。只考察合成说明与材料的匹配。

```sh
(cd .. && go build -o bin/adapt ./cmd/adapt)
go run ./cmd/contextfit -check -adapter ../bin/adapt
go run ./cmd/contextfit -report -adapter ../bin/adapt results/contextfit/*.jsonl
go run ./cmd/contextboard -check
go run ./cmd/contextboard -out context.html
```

## 循环深度与成本

[同单比较与模板](docs/depth.md) · [计数与成本](results/depth.md) · [逐单记录](results/depth.csv)

运行 `go run ./cmd/baseline -format depth` 可检查真实发生清点进展的轮数、剩余缺口、到限原因、请求和成功正文字节。指定 `-scenario` 可测一份启用附件清点的本机合成配置。两份对照模板提供相同的工单和初始计数，每轮分别最多补 1 份和 3 份。

## 64 轮扩展检查

[单张工单的三种结局](docs/rounds.md) · [正文和耗时](results/rounds-v6.md) · [原始测量](results/rounds-v6.jsonl)

使用 archive-deep.json 的首单检查写入额度、核齐和轮次上限。128 条正常通过路径在扩展额度下各走 64 轮。运行以下命令重建分段耗时，并对三种结局分别在临时产品副本上重放一次，核对正文长度。

```sh
go run ./cmd/rounds -report results/rounds-v6.jsonl -binary ../bin/ouroboros
```

## 平台说明

本次本机实验使用 Linux amd64。复算时程序只关闭自己启动的临时子进程。类 Unix 系统发送中断并等待退出。Windows 的 Go 运行时不支持向子进程发送该中断，实验程序在完成观测后结束自己创建的进程并等待回收。此逻辑不用于启动或关闭独立的产品服务。Windows 现阶段只做了交叉编译和静态检查，实际运行结果尚待验证。需要重新推理时使用[本地推理说明](docs/inference.md)中的 Linux 环境。

## 观测端的正文开销

[固定任务与校验方法](docs/observer.md) · [增量与完整快照对照](results/observer-v6.md) · [原始字节记录](results/observer-v6.csv) · [v0.5.0 归档](results/observer.md)

运行 `go run ./cmd/baseline -observer-report results/observer-v6.csv` 核对已有测量和普通任务记录。每个游标都从同一批业务操作中接收数据。每个会话完成时做一次读取的成本和全部会话结束才读取一次的证据完整性需要分别考虑。

## 四站周转的独立核对

[机制预览](docs/relay.md)的每步都有两处库存变化。三条各一百万步的固定脚本分别只出现 4、324、23,902 种不同库存。[逐段结果](results/relay.md)列出库存重复和回到起点的时间，去除编号后比较。用根目录的 `go run ./tools/verify -engineering` 可以通过本地子进程重新执行三条路径。该预览未并入 v0.6.0，也没有调用模型。

## 十二张里同时少两张

对十二单样例和附带个人字段的版本，[独立复核](docs/paircheck.md)将单删结果与每种可能的第二次删单配对。12 种单删都保留同一候选。66 种双删中，跨类别各缺一张的 48 种仍保留候选，12 种丢失排水班次依据，6 种失去运输流程。[汇总](results/paircheck.md)和[明细](results/paircheck.csv)分别列出普通放行与重新启用逐单检查的结果。数字描述固定样本，不能直接当作现场发生概率。

```sh
go run ./cmd/paircheck -binary ../bin/renew -check
```

## 自动精简与人工选列

[独立对照](docs/mincheck.md)覆盖 120 条固定条件。33 份可比的完整输入中，30 个合成 ZIP 与手工选列结果逐字节一致，另 3 个维持暂停。复核报告只多出精简说明。参见[明细](results/mincheck.csv)、[完整报告](results/mincheck.md)和[本机成本](results/minimize-cost.md)。对 14 种手工选列输入还可选用 v0.3.0 的 `renew` 对照旧版。

```sh
go run ./cmd/mincheck -binary ../bin/renew -check
go run ./cmd/fitcost -minimize results/minimize-cost.txt
```

## 行业适配与访客分开复算

[十套受控场景](results/adapted.md)由独立程序基于 [合成输入](../examples/adapt) 生成。实验端只把生成的配置交给本机服务，要求预览的首单、设备交接关系和全部原单的结局可以核实。原始逐会话表在 [adapted.csv](results/adapted.csv)。只使用固定脚本，和模型选择试验分开。

在源码根目录分别构建 `go build -o bin/adapt ./cmd/adapt` 与 `go build -o bin/ouroboros ./cmd/ouroboros`。进入 lab 后用 `go run ./cmd/baseline -format adapted -save-adapted new.csv` 复算。另有 `go run ./cmd/fitwalk -duration 15s -interval 1s` 对两种矿业业务做反复导入与双访客对照，仅接受已锁定的合成样例。加 `-branches` 切换到同表双流程组。加 `-loads` 验证相同环节顺序下的两种设备和附件档。后两组可另加 `-partition` 让两个虚构站点各自从 1 号开始，每次重新生成分区与编号。每个检查点再撤去分区，要求适配器明确拒绝跨站重号。

[适配评测](docs/fitmatrix.md)独立检查 240 个手工标注的输入条件，每个条件做六种导入。[独立边界](docs/fitguards.md)另测 40 条编号、设备、提示与附件档条件。另可用[生成成本记录](results/adapt-cost.md)分开核对读取、规则生成和联合路径。

[编号范围独立对照](results/numbering.md)用四个行业的合成数据逐项检查 360 种重号情形。测试临时全局编号、仅用局部编号、显式匿名分区三种输入，另核对合法跨站移动和两份无法区分的事件表。复算命令见[试验说明](docs/numbering.md)。

## 试验 09　看到事实和主动查询

[规程](docs/handover-protocol.md) · [主要发现](docs/handover-findings.md) · [计分](results/handover.md) · [答卷](results/handover/) · [逐组复核](docs/handoverboard.md)

九份流程、两种相反规则和六种选项排列。两段历史恰好要求相反动作。Qwen3 1.7B 在直显时做对 62/108 对，在需要选择查看时做对 1/108 对。回查时有 97/216 条路径连续查看两次。命令中的产品程序按下节构建。

```sh
go run ./cmd/handover -check
go run ./cmd/handover -report results/handover/*.jsonl
go run ./cmd/handoverboard -check
go run ./cmd/handoverboard -out handover.html
```

## 新批次还能用原来的业务线吗

先在仓库根目录 `go build -o bin/adapt ./cmd/adapt` 和 `go build -o bin/renew ./cmd/renew`。在 lab 目录执行以下命令。

```sh
go run ./cmd/renewcheck -check
go run ./cmd/fitcost -renew results/renew-cost.txt
```

[取样偏差](docs/subsets.md)枚举两张九单表的 [1,022 个非空子集](results/subsets.md)，每张单保留全部行。抽 8 张时，两表分别有 6/9 种取法找回两条业务线。异序表没有一种能完全保留两班证据，同序异档表有 6 种仍可沿用。运行 `go run ./cmd/subsets -binary ../bin/renew -check` 可重算。

[企业编码](docs/mapcheck.md)用同一组虚构工单的标准表与带码表版本，比较复核报告、ZIP 和旧批内容。63 个[固定条件](results/mapcheck.md)含原先 61 组及两组补充的行业冲突。另有[码表和完整复核计时](results/mapping-cost.md)，覆盖 3 张运输单、4,096 行八流程和 256 个码。

[跨批复核](docs/renewcheck.md)的 [39 组条件](results/renewcheck.md)里有 19 组暂停、8 组拒绝。3 组虽然整批合成摘要相同，逐单检查仍识别了缺项、跨档或跨班。37 组带旧批的对照均未改动原文件。[成本记录](results/renew-cost.md)测量完整的内存内导入、旧批核验和比较，另列 4,096 行与八条业务线同时达到上限时的结果。

## 跨班账本和本机工具

先在源码根目录运行 `go build -o bin/rotation ./cmd/rotation` 和 `go build -o bin/observe ./cmd/observe`，并按上节构建适配器。在 lab 目录运行以下命令。

```sh
go run ./cmd/fitguards -adapter ../bin/adapt -check
go run ./cmd/rotcheck -adapter ../bin/adapt -binary ../bin/rotation -check
go run ./cmd/toolcheck -adapter ../bin/adapt -binary ../bin/rotation -check
go run ./cmd/rotcost results/rotation-cost.txt
go run ./cmd/observecheck -adapter ../bin/adapt -binary ../bin/rotation -observer ../bin/observe
```

- [跨班核对](docs/rotcheck.md)用每张单的累计清点量独立判断预期结果。在 [184 组三路对照](results/rotcheck.md)中分开统计上一班的退回、下一班的额外材料和额外操作。三种 8,192 步脚本另测相邻变化和非相邻重复。
- [协议核对](docs/toolcheck.md)逐笔比较 MCP 和普通行命令。Go 核对器只使用标准库。另存的官方 Python SDK 摘要作为独立客户端记录，日常复算不要求安装该 SDK。
- [观测对照](docs/observecheck.md)独立记录归档、主动回查、原样重试和同组接续，另核对启动拒绝与观察前后的客户端输出。
- [成本复算](results/rotation-cost.md)读取原始计时。内存中计算、普通行协议和包含协议握手的 MCP 各自计时。不要用每笔的摊销数值预测端到端延迟。


### 未完成的模型实验

[试验 10](docs/dispatch-protocol.md) 中，Qwen3 0.6B 和 1.7B 各记录 36/36 组，Qwen2.5 1.5B 记录 15/36 组。[试验 11](docs/pickup-protocol.md) 对应为 162/162、19/162、未开始。每行记录一个完整条件，另有一行元数据。每款模型仅保留单次运行的最长连续记录，不拼接重启前后数据。[记录及校验值](results/unfinished/)仅供审计，未纳入三模型比较。
