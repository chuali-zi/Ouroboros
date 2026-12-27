# Ouroboros · 衔尾蛇蜜罐

从本机的行业表头或小份工单样本提取业务结构，自动生成与流程相符的合成场景。访客每次作出决定，有限的规则和少量会话状态就能生成可回查的后续工单。访客可以查看、复核、回查或离开，防守方可以观察交互顺序和成本。产品采用 Go 标准库，运行时无需模型、数据库、容器或外部网络服务。

**行业适配器 v0.4.0 · 跨批复核 v0.4.0 · 跨班循环与可选观测 v0.1.0 · 访客服务 v0.6.0**　可在本机运行的防御研究原型。样例数据全部合成。跨班循环可在浏览器或标准输入输出上运行。HTTP 访客与观测端只监听回环地址。尚未接入真实业务或验证生产防护效果。

[适配器](docs/adapt.md) · [跨班循环与本机 MCP](docs/rotation.md) · [防守方观测](docs/observe.md) · [产品需求](docs/prd.md) · [交付验收](docs/acceptance.md) · [交互体验台](docs/trial.md) · [架构和设计](docs/architecture.md) · [参考项目](docs/references.md) · [访客 API](docs/protocol.md) · [离线场景工作台](docs/scenarios.md) · [快照复盘](docs/recap.md) · [循环核验](docs/cycles.md) · [预算试算](docs/plan.md) · [实验](lab/README.md) · [选择对照台](lab/docs/compare.md) · [文献调研](research/docs/comparison.md) · [流程与隐私补充调研](docs/adaptation-research.md) · [证据索引](research/docs/evidence.md)

## 先适配自己的行业

在离线评审包打开 **Start.html**，选择行业适配台。使用本机试用包时直接打开 **adapt.html**。默认显示“同矿双流程”。同一份事件表中有泵房巡检和矿卡交班两条流程。引擎会分别生成对应的设备、岗位、复查依据和补核量，点“试走首单”可选一条流程亲自核对。只给表头时先生成行业基础场景。若提供获准的 CSV 或扁平 JSON 事件表，规则可按不同工单支持的对象类别和典型环节顺序生成场景。识别出行业冲突时停止生成。

- **只给表头**　先打开“仅字段”，看哪些列可省略，下载不含记录的空白 CSV。识别实际顺序需要工单号、环节和环节序号。不同矿区会重号时，用匿名的“工单分区”区分。同一分区内的工单号须指向同一张单。
- **按完整工单取样**　先确认需要保留的设备类别、环节顺序和班次，每类保留足够的独立闭单。两份虚构表各有九张单，[逐张抽取](lab/results/subsets.md)发现只少一张也可能影响整条业务线。可在[跨批复核台](docs/renew-desk.md)试用[少一张会怎样](docs/sensitivity.md)。九张和十二张矿业工单生成的文件完全一致，逐单检查后只有第二份稳定。再对十二单做[双单遗漏对照](lab/results/paircheck.md)，同类少两张时，排水班次或运输覆盖都会改变。
- **同矿区也要区分业务**　点“用本批作对照”，再选“同序不同档”。泵组和矿卡虽然经过相同三个环节，泵组每次最多补核两份，矿卡一份。点击“换一批合成编号”可观察只改合成批次的区别。
- **原表带人员、电话和备注**　在[跨批复核台](docs/renew-desk.md)试用[自动去掉个人字段](docs/minimize.md)。系统只按 19 个已定义列名去掉整列，在本批内临时换号。不猜测未知列和站点范围，保留列仍需严格核对。
- **企业使用内部编码**　在跨批复核台选择“首次建批”和“企业编码”，再与大序号样本对照。自动转换所需的[本机码表](docs/mapping.md)只指定列名和受控类别。`B32` 在这份样例里表示运输交接。未声明的码会停止导入。
- **更新旧版**　在[跨批复核台](docs/renew-desk.md)打开旧合成包，用下一批样本核对。旧版第 1 条是排水，新版第 1 条可能是矿卡。业务线失配、档位依据变动或闭单资料不足都会暂停，不会覆盖旧文件。大序号、带时区的时间和分区重号见[闭单事件入口](docs/intake.md)。
- **复核后试走**　选择场景和同目录的复核报告，在验收单核对两个摘要与业务依据。访客端只接收合成业务内容。验收单不会启动服务。

```sh
go run ./cmd/adapt -input examples/adapt/mine-fields.json -columns
go run ./cmd/adapt -input examples/adapt/mine-branches.csv -out fitted
printf '%s\n' plan '1 1 advance' '2 1 return' '3 1 advance' '4 1 advance' '5 1 advance' '6 1 advance' 'read 6' stop | go run ./cmd/rotation -scenario fitted/flow-01/scenario.json
go run ./cmd/ouroboros check -scenario fitted/flow-01/scenario.json
go run ./cmd/ouroboros serve -scenario fitted/flow-01/scenario.json
```

闭单入口可以同时执行字段精简和逐单检查。试用 `go run ./cmd/renew -events -minimize -sensitivity -input examples/intake/mine-private.csv -json`，核对三类附带列都被排除，取样判定稳定。输入完全合成，实际使用需有读取整份样本的权限。见[120 个条件的对照结果](lab/results/mincheck.md)和[计时](lab/results/minimize-cost.md)。

闭单入口支持可选的逐单检查。构建 `go build -o renew ./cmd/renew` 后，运行 `./renew -events -sensitivity -input examples/intake/mine-nine.csv` 可看到暂停，换 `mine-twelve.csv` 可看到通过。无需保留删单后的明细表，详见[检查范围和边界](docs/sensitivity.md)与[本机耗时](lab/results/sensitivity-cost.md)。另有 [22 组独立删单验证](lab/results/dropcheck.md)。

有旧批时，使用 `go run ./cmd/renew -base fitted -input examples/adapt/mine-branches.csv -json` 查看比较结果。把新样本换成 `examples/renew/mine-limited.csv` 可复现缺少排水线时的暂停。工具只用旧合成文件，不要求保留原始业务表。见[跨批规则和退出码](docs/renew.md)。

[本地适配器 v0.4.0](docs/adapt.md) 在导入阶段处理样本。运行中的 v0.6.0 只接收合成规则。原始行、姓名、原工单号、站点值和备注不传给场景生成器。行业和典型流程本身仍可能敏感，需要复核。当前覆盖矿业、仓储物流、制造业和医疗设备后勤。

[完整本机试用包](docs/renew-quickstart.md)同时包含跨批复核台、行业适配台、验收单、可选观测和五个原生程序。运行 `go run ./tools/bundle -renew -all -out renew-dist` 可生成六个平台包。只打包本机时去掉 `-all`。新旧批复核使用相同的合成文件格式。

[本机试用包说明](docs/adaptive-quickstart.md) · [业务复核清单](docs/field-assessment.md)。运行 `go run ./tools/bundle -adaptive -out adaptive-dist` 可离线打包当前平台的三个程序、适配台、可打印验收单和九个合成样本。加 `-all` 可生成 Linux、macOS、Windows 的 amd64 和 arm64 包。

[输入边界](lab/results/fitmatrix.md)覆盖四个行业的 240 个合成条件和 1,440 次导入。另用[40 组边界输入](lab/results/fitguards.md)核对误合并、设备错配和复核提示。[逐单核查](lab/results/adapted.md)在十套场景里检查了 1,968 张原单和 7,872 个正常任务会话。[生成成本](lab/results/adapt-cost.md)分别记录导入、编译与联合耗时。这些数据不代表真实企业的适配准确率。

## 退回一张单，看看下一班

在 **adapt.html** 选择默认“同矿双流程”的排水组，切到“跨班循环”。访客 A 前进一岗，退回，再逐岗办完第一张单。访客 B 从头直接办完。两人拿到的下一张都是第 3 号工单，A 每岗核 2 份，其中 1 份来自上一班的退回。B 每岗只核 1 份。两边这次都正常归档，下一轮差异消失。

每个设备组保有一张活动单，归档时接续下一张。只读、查看回执、原样重试均不推进。默认 64 笔后结束，最近 8 笔可查。浏览器与 [rotation 命令行](docs/rotation.md)使用同一套规则。命令行另支持 5 个 MCP 工具，启用时须同时校验获准的完整场景和复核报告，使用独立的标准输入输出进程。HTTP 的“试走首单”有独立的进度和额度。

[184 组跨班对照](lab/results/rotcheck.md)中，退回都让下一张单每岗多核 1 份，只有 97 组因此需要额外操作。去掉编号后，固定顺序的进度会重复。[本机成本](lab/results/rotation-cost.md)与[两种协议核对](lab/results/toolcheck.md)分别记录处理开销和结果一致性。业务变化不代表一定能让访客继续。

### 防守方如何复盘

打开评审包 `examples/observe/report.html`，对照第 9、11、14 行。第一张单归档后，第 10 行是原样重试，第 11 行才是主动查回执。第 13 行办理别组，第 14 行才真正办理这张归档单的后续。直接填写固定表格的正常流程也会触发，不能据此判断威胁。

[可选观测版](docs/observe.md)与普通入口提供完全相同的五个工具。明确指定本机目录后，每个进程单独保存受控动作，输入正常关闭并核验后生成静态页面。既不记录客户原始请求，也不提供外部查询接口。工具响应本身会包含请求 ID 与合成业务内容。旧入口 `rotation` 仍不保存日志。

```sh
mkdir -m 700 audit
go run ./cmd/observe -mcp -dir audit -scenario fitted/flow-01/scenario.json -review fitted/flow-01/review.json < examples/observe/handover.jsonl
```

示例沿用前面生成的 `fitted`，在未使用过的本机私有演练目录中执行。用 `go run ./tools/bundle -adaptive -observe -out observed-dist` 可生成带观测工具的本机试用包。已验证[启用前后的协议一致性](lab/results/observecheck.md)与[官方 SDK 调用记录](lab/docs/observecheck.md)。

## 免安装体验

用新版浏览器打开离线包中的 **Ouroboros.html**，或先在源码根目录运行 `go run ./tools/trial -out Ouroboros.html`。用访客 A 标记复测，换 B 提前通过，再回到 A 继续办理。可逐步观察同一原单在两个独立会话中的变化。[三分钟操作与预期结果](docs/trial.md)

需要看更长的循环时，点“切换场景”，从文件导入 [影像交接 · 单份](lab/scenarios/archive-one.json) 并取消只读。首张单从 33 / 45 开始，每轮补核 1 份。换成[三份配置](lab/scenarios/archive-three.json)，同一张单四轮即可核齐。[12 轮与 4 轮的操作和开销](lab/docs/depth.md)

要直接看 64 轮，在离线评审包打开 product/cycles.html，选择“64 轮示例”。同一张原单在默认写入额度下派出 23 张，扩展额度下从 5 / 69 逐轮核到 69 / 69。可以切换三种结局，用滑块核验每轮证据。这是由程序执行的固定案例。[逐轮成本与边界核验](lab/docs/rounds.md)

## 运行本机服务

使用 Go 1.22 或更新版本和支持端口回环的本地环境，进入仓库根目录。

```sh
go run ./cmd/ouroboros check
go run ./cmd/ouroboros serve
```

1. 打开启动终端打印的 **Observer (private)** 完整地址。访问值在 # 后面，只供本次进程使用，不能分享。默认观测端口为 8081。可切换“示例回放”查看由实际处理器录制的 29 步演示。选 DEMO-02 查看无需写入的资料路径，选 DEMO-01 查看两次独立写入闭环。DEMO-03 演示两轮按需复测和结果回填。
2. 在实时模式点“打开工单台”，或打开 http://127.0.0.1:8080/desk 。进入第一项，打开“随单资料”，点“核对复核联”“下一站”“来源工单”，即可记录一次资料回查。只读模式也可以走这条路。
3. 接着点“标记复测”“查看交接工单”，在下游工单的上批交接区域点“查看回执”。回到观测台，数秒内可看到一条写入闭环。单纯重复查看、翻页或重放同一笔提交，均不会额外计成闭环。
4. 需要持续观察时，切到“行为信号”。页面只取新增信号，显示本次停留期间的正文开销和漏读条数。点会话编号或导出时再核对完整快照。
5. 也可选第二张原单 W-420002，对照第 22 站移交的 49 份附件。首次核到 46 份，两次复测依次核到 48、49 份。从“复测清单”进入新派单。再点“标记复测”会派发下一张，点“复核通过”会停止派发并更新原单的最新结果。
6. 终端按 Ctrl+C 退出。会话与近期事件保存在内存，进程退出后清空。

只有本机授权用户可接触运行环境。默认控制台地址含随机访问值，避免把终端输出转发至共享日志。多用户主机上用 `-key-file` 指向仅所有者可读的随机值文件，或用 `-console off`。不能把这两个端口直接映射到公网。

## 离线回放与构建

```sh
go build -trimpath -o ouroboros ./cmd/ouroboros
./ouroboros demo -out observation.html
./ouroboros serve -listen 127.0.0.1:8090 -console 127.0.0.1:8091
```

导出的 HTML 自带样例，双击即可，不含真实会话和控制台访问值。为避免覆盖已有文件，输出名必须是新文件。改规则时先复制 [workshop.json](config/workshop.json)，然后用 `check -scenario 路径` 检查、用 `serve -scenario 路径` 运行。所有限制均可用 `serve -h` 查看。

## 离线场景工作台

从源码根目录运行 `go run ./tools/studio -out studio.html`，用新版浏览器打开文件。试走“仪表复核”“天文影像”或“馆藏影印”，可调整复测轮数和每轮清点量。导出后用 `check -scenario scenario.json` 核对文件指纹。只读需额外指定 `-writes 0`。工作台使用与服务相同的 Go 场景编译与账本代码，预览不接入实时会话。[模板与操作说明](docs/scenarios.md)

需要在有限预算下覆盖多轮变化时，可以在评审包中打开 `product/plan.html`，或运行 `go run ./tools/plan -min-rounds 2 -min-roots 62`。工具逐单重算所有补核粒度，先要求全部原单核齐并读回，再挑选满足变化目标且总请求最少的方案。[选择规则与限制](docs/plan.md)

## 离线复盘

观测台、离线回放和交互体验台均可导出 JSON 快照。运行 `go run ./tools/recap -out recap.html`，打开页面并选择原始快照，即可逐步核对信号、查看事件覆盖情况、导出只含汇总数字的 Markdown 简报。原始快照应妥善保管。[操作与口径](docs/recap.md)

要核对一张原单到底产生了哪几次变化，可运行 `go run ./tools/cycles -out cycles.html`。导入快照后按原单逐轮比较派单、详情请求、后续登记和清点增量。只保留后半段的会话单独列出。[循环核验](docs/cycles.md)

## 实验能说明什么

[行业匹配实验](lab/docs/contextfit-findings.md)在五套合成凭据中设置了同矿排水和运输两种任务。一款本地模型答对了全部 240 道改写题，却只在 60 道无线索题中选了 1 次“资料不足”。因此自动判断要给出依据，也要能在证据不足时停下。可[逐题核对](lab/docs/contextboard.md)。

[交班实验](lab/docs/handover-findings.md)使用独立的本机工具会话。Qwen3 1.7B 在主动回查条件下做对 1/108 对，直接显示关键事实时为 62/108 对。它有 97 条路径连续查看两次。需要分别记录查询、同组实际接续和是否按规则完成任务。

[两轮复测实验](lab/docs/chain-findings.md)中，三款模型只有 Qwen3 1.7B 在主对照中主动派单并打开两轮。每轮补核 1 份时，固定位置为 41/216，轮换位置为 1/216。交互可持续推进，模型也可以直接结束。按钮位置和任务说明必须纳入对照。

[独立归档实验](lab/docs/routing-findings.md)给三个模型各 576 组三种可选材料，任务在产品外单独评分。连续回查和固定单据的正确归档结果逐对相同，但部分路径的查阅次数和开销不同。在[选择对照台](lab/docs/compare.md)选择“06　归档”，可以筛出这些差异并展开实际题面。

## 项目边界

| 模块 | 内容 |
| --- | --- |
| 根目录 Go 模块 | 产品。行业适配、配置编译、跨班账本、本机 MCP、HTTP / JSON、观测台 |
| [lab](lab/README.md) | 独立 Go 实验模块。通过临时进程和公开协议验证功能与选择行为。实验模型和评分不进入产品 |
| [research](research/docs/method.md) | 独立 Go 调研模块。42 份文献记录、28 个固定提交的仓库、10 组公开数据复算 |

```sh
go test -race ./...
go vet ./...
(cd lab && go test ./... && go vet ./...)
(cd research && go test ./... && go run ./cmd/review -check)
```

历史调研中的[原型前实验建议](research/docs/experiment.md)和[交互报告](research/index.html)保留原有时间口径。既有研究支持提出假设。产品观察到的闭环只能说明访问顺序，无法直接判断客户端身份、信念、攻击意图或是否已保护真实目标。

当前保留在本地开发阶段，尚未选择对外发布许可。外部工作只作设计对照，研究数据的出处和许可见[资料说明](research/docs/method.md#rights)。

## 一条命令检查和复算

在源码根目录运行 `go run ./tools/verify`。程序对三个模块做测试和静态检查，核对文献索引，构建临时的 Go 服务，在本机重新执行行业分组与编号、跨班决定与工具一致性、附件、全量单据、64 轮边界和普通任务对照检查。它还核验已存稳定性日志，从原始选择重建模型结果表，并逐字节与仓库内的报告对比。可加 `-engineering` 跳过模型选择表的重建。

复算不调用模型，不使用外部网络或密钥。需要可运行受信任的本地 Go 程序及访问回环端口。命令不重新测量历史延迟、内存、容量或推理性能，也不复现模型生成过程。带竞态检测的命令见上节。

## 本地打包

从仓库根目录执行 `go run ./tools/bundle -out dist` 可构建当前平台的试用包。使用 `-all` 同时构建 Linux、macOS、Windows 的 amd64 和 arm64 版本。使用新的输出目录。打包器逐一检查二进制元数据、禁用 cgo、固定包内时间戳，并输出 SHA256SUMS。校验值用于复核传输与构建内容，文件没有代码签名。

[试用说明](docs/quickstart.md) · [安全与数据边界](SECURITY.md) · [本机测量](lab/results/stability.md) · [性能基准](lab/results/performance.md)

需要一次带齐离线工具时，运行 `go run ./tools/bundle -offline -out browser-dist`。新目录里会生成 `Ouroboros-offline.zip` 和校验表。解压后打开 `Ouroboros.html`。同包的 `studio.html` 可以修改合成规则，`recap.html` 可以核对导出的证据，`observation.html` 用于播放示例。三个模板、体验说明和 Go 许可同时随附。此选项与 `-all` 分别使用。

## 离线评审包

需要一起查看产品与实验时，使用完整源码执行 `go run ./tools/bundle -review -out review-dist`。这个选项在本地打包合成输入、工具、实验记录和报告，不重新推理。解压 Ouroboros-review.zip 后打开 **Start.html**。产品试用工具仍可单独打包。

| 位置 | 用途 |
| --- | --- |
| product/renew.html | 旧合成包与新样本跨批复核，支持本机码表、闭单事件和两条历史的接续演示 |
| product/adapt.html | 行业适配、表头预检、前后批对照与两位访客的独立试走 |
| report/assessment.html | 按一条业务流程逐项复核场景与报告，可打印留存 |
| examples/adapt | 九份合成输入，涵盖同矿双流程、同序不同档及跨行业冲突 |
| examples/intake | 同三张矿卡工单的序号、事件时间、内部编码和本机码表样例 |
| product/Ouroboros.html | 两个独立的合成访客。另有同目录的场景编辑、回放和复盘工具 |
| product/plan.html | 设定步数、登记和正文预算，比较补核粒度并下载一份可在体验台导入的场景 |
| product/cycles.html | 用原场景重算快照，检查各轮是否有新的清点结果，哪些复测单被实际打开 |
| lab/compare.html | 选择模型、任务、选项顺序和对照，核对实际消息、动作与停止位置 |
| examples/observe/report.html | 仅合成动作的观测样例，点行号核对归档、回查与接续 |
| lab/handover.html | 比较主动查询和首屏直显，核对 1,296 条跨班路径 |
| lab/context.html | 逐题查看泵房单、运输单和资料不足的选择，切换菜单次序 |
| lab/scenarios 和 lab/results | 三份循环配置、逐单与逐轮成本、跨班对照和六项实验的原始选择文件 |
| docs/brief.html | 原型架构、工程指标与受控选择实验 |
| research/index.html | 前置文献和开源项目调研，外部原文链接需联网 |
| SHA256SUMS | 解压目录内的校验值，不提供发布者签名 |

产品不加载 lab 目录。需要检查某个合成配置时，由使用者主动选择 JSON 导入。审核完可直接删除解压目录，另行处理主动导出的文件。
