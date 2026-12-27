# 衔尾蛇 · 本机完整试用包

先把压缩包解压到一个本机私有目录。使用前核对来源、平台、版本和校验表。摘要只用于核对内容，当前没有发布签名。所有入口都可以用内置的虚构工单演练。无需真实企业数据、外部模型、密钥、数据库或容器。

## 三分钟看懂两条循环

1. **先打开 adapt.html**，选择“同矿双流程”。切换排水泵组和矿用运输车，检查两套不同的交接环节。进入“跨班循环”，让访客 A 前进一岗再退回，接着核到归档。访客 B 直接核到归档。两人的进度独立。上一张退回过，下一张每岗多一份。
2. **再打开 renew.html**。默认例子里，上批 01 是排水，新批 01 是矿卡。程序把它与上批 02 对应。本次样本中只有一张排水单，无法支持排水流程，因而暂停换批。上批完整合成文件保持不变。
3. 把本批改成“双流程不变”，查看通过后的接续演示。两种操作历史都在本机从候选包重建。排水线第一岗核 1 份或 2 份都只需一次。运输线每次核 1 份，额外一份就要多一次。也可以选择首次生成，分别试用大序号、时间和企业编码。三份样本使用不同的列或排序依据，得到相同的矿卡交接流程。
4. 选[自动去掉个人字段](docs/minimize.md)。这份演练表夹带员工、电话和备注，分区之间还会重号。检查只报告去掉了哪些类别。保持开关，继续核对两条合成流程。
5. 在复核台试试[少一张会怎样](docs/sensitivity.md)。九单和十二单样例生成相同文件，只有十二单样例在每次少一整单时仍保持不变。
6. 完整候选 ZIP 只交给复核人员。解压后在 **assessment.html** 选择同一子目录里的 scenario.json 和 review.json，完成业务检查。涉及真实业务的更新仍需授权负责人确认。试用包不会自动上线或替换服务。

打开上述 HTML 需要支持 WebAssembly、Web Crypto 和 DecompressionStream 的新版浏览器。具体步骤见 [跨批复核台](docs/renew-desk.md)、[事件表格式](docs/intake.md)、[本机码表](docs/mapping.md)、[适配台和本机命令](adaptive-quickstart.md)、[业务检查表](field-assessment.md)。

## 只用命令行

Linux 与 macOS 用户在解压目录里执行以下命令。输出位置必须尚未存在。

```sh
./renew -base examples/renew/mine-baseline.zip -input examples/mine-branches.csv -json
./renew -base examples/renew/mine-baseline.zip -input examples/mine-branches.csv -variant 2 -out candidate
./renew -events -input examples/intake/mine-time.csv -out events.zip -zip
./renew -events -mapping examples/intake/mine-mapping.json -input examples/intake/mine-codes.csv -base events.zip -json
./renew -events -sensitivity -input examples/intake/mine-twelve.csv -out stable.zip -zip
./renew -events -minimize -sensitivity -input examples/intake/mine-private.csv -base stable.zip -json
./ouroboros check -scenario candidate/flow-01/scenario.json
printf '%s\n' plan '1 1 advance' '2 1 return' '3 1 advance' '4 1 advance' '5 1 advance' '6 1 advance' 'read 6' stop | ./rotation -scenario candidate/flow-01/scenario.json
```

Windows PowerShell 用户在解压目录里执行以下命令。

```powershell
.\renew.exe -base examples\renew\mine-baseline.zip -input examples\mine-branches.csv -json
.\renew.exe -base examples\renew\mine-baseline.zip -input examples\mine-branches.csv -variant 2 -out candidate
.\renew.exe -events -input examples\intake\mine-time.csv -out events.zip -zip
.\renew.exe -events -mapping examples\intake\mine-mapping.json -input examples\intake\mine-codes.csv -base events.zip -json
.\renew.exe -events -sensitivity -input examples\intake\mine-twelve.csv -out stable.zip -zip
.\renew.exe -events -minimize -sensitivity -input examples\intake\mine-private.csv -base stable.zip -json
.\ouroboros.exe check -scenario candidate\flow-01\scenario.json
'plan','1 1 advance','2 1 return','3 1 advance','4 1 advance','5 1 advance','6 1 advance','read 6','stop' | .\rotation.exe -scenario candidate\flow-01\scenario.json
```

想验证少一张的风险，执行 `./renew -events -sensitivity -input examples/intake/mine-nine.csv -base stable.zip -json`，预期显示 `changed` 并返回 3。

要试暂停条件，将第一条命令的本批输入换成 `examples/renew/mine-limited.csv`。预期返回 3，表示需要复核。0 表示允许准备本机候选，1 为数据或读写错误，2 为参数问题。`-out` 只会创建新的位置。没有这个选项时仅在终端展示结果。`-base` 接受完整合成目录或 ZIP，省略表示首次生成。可用 `-expect` 附上前一次独立记录的完整 `candidate_sha256`。这项摘要按合成成员计算，与 ZIP 外层文件的校验值不同。

## 各个程序做什么

| 程序 | 版本 | 功能 |
|---|---|---|
| adapt | 0.4.0 | 处理表头、普通 CSV 和扁平 JSON，准备场景及复核材料 |
| renew | 0.2.0 | 重新适配新样本，支持闭单事件与本机码表，核对完整旧合成批次，另存通过检查的候选 |
| rotation | 0.1.0 | 运行本机单访客跨班账本，支持普通行模式和五个只作用于账本的 MCP 工具 |
| observe | 0.1.0 | 在选择启用时记录同一套工具的有限事件，生成防守方离线报告 |
| ouroboros | 0.6.0 | 核验场景，或单独运行本机单工单复测服务 |

[跨班工具](rotation.md)与[本机观测](observe.md)分别说明如何接入。可直接查看 `examples/observe/report.html`。这是固定动作样例，包含归档、重试、回查和同组接续。仅凭这些动作不能判断访客身份或意图。

## 数据留在本机的边界

- 只处理授权范围内的小样。避免输入真实姓名、联系方式、患者信息、凭据或秘密。程序会短暂在内存中处理输入，浏览器、调试工具或系统可能留下痕迹。
- 先检查工单编号是否可能在分区间重复。使用闭单事件表时应先取得每张已完成工单的全部步骤。普通样本基于聚合判断。闭单入口还逐单检查附件和班次，同一份合成结果也可能因为证据变少而暂停。
- 同一类业务可以产生相同的合成摘要。请独立确认来源、授权和采样范围。保存场景、复核报告和合成索引前，仍要评估披露业务类别和流程顺序的风险。没有匿名性保证。
- 使用本机受控目录，读写期间不要同时替换路径、改名或移动目录。程序不能抵御不可信进程并发改动上级目录。请保留旧版。新候选通过复核后，再由人员决定是否切换。
- 当前原型仅用于授权、隔离的本机研究。不要公开发布测试服务。源码和独立实验另行提供，许可与分发状态见源码说明。
