# 衔尾蛇 · 本机行业适配试用包

这个包包括行业适配器 v0.3.1、访客服务 v0.6.0 和 9 份合成输入。它面向本机授权演练，不需要云服务、数据库、模型密钥或容器。使用前核对平台、来源以及 SHA256SUMS 中的文件摘要。摘要只用于核对文件，尚无发布签名。

## 不运行命令也能体验

1. 完整解压后用支持 WebAssembly 和 DecompressionStream 的新版浏览器打开 **adapt.html**。
2. 选择“同矿双流程”。一份虚构工单表自动生成排水泵组和矿用运输车两条独立流程。检查移交岗位、单据与清点量，切换流程时会重置试走。
3. 点“试走首单”。让访客 A 标记复测，重试上次登记，再打开复测单。切到访客 B 查看初始记录。访客 A 的变化不会出现在 B 的原单里。
4. 在“脱敏与依据”查看流程来源。可下载当前流程的场景 JSON 和独立的复核报告，或下载全部流程的 ZIP。这些文件只供防守方复核。
5. 打开 **assessment.html**，分别选择同一个流程的 scenario.json 与 review.json。对照两份完整文件摘要，用八项检查复核预期与产物。切换文件会清除勾选。可打印验收单，页面不会保存选项。打开 field-assessment.md 查看无编号和少数流程的核查方法。

若要试自己的结构，先用“仅字段”输入 `矿区,井筒,工单号`。查看列的用途，点“下载空白 CSV”。空表不包含原有数据行，会补上环节和环节序号。需要根据环节顺序生成流程时，可用“本地文件”导入 examples 里的合成样本。现场数据需另行获得授权，只取完成测试所需的最小字段。不要使用凭据、患者信息、未经批准的真实记录或含秘密的样本。

在“同矿双流程”点“用本批作对照”，再选“同序不同档”。这两批都有泵组与矿卡，但新批次的业务步骤变了。切到“换一批合成编号”时还可检查变体的区别。“本批未见”只代表当前输入中没观察到。对照仅保留本页中的受控分类，点击“清空”结束试用。

## Linux 与 macOS

在解压目录中运行下列命令。输出目录 fitted 必须尚未存在。

```sh
./adapt -input examples/mine-fields.json -columns
./adapt -input examples/mine-fields.json -skeleton
./adapt -input examples/mine-branches.csv -preview
./adapt -input examples/mine-branches.csv -out fitted
./ouroboros check -scenario fitted/flow-01/scenario.json
./ouroboros serve -scenario fitted/flow-01/scenario.json
```

## Windows PowerShell

在解压目录打开 PowerShell。输出目录 fitted 必须尚未存在。

```powershell
.\adapt.exe -input examples\mine-fields.json -columns
.\adapt.exe -input examples\mine-fields.json -skeleton
.\adapt.exe -input examples\mine-branches.csv -preview
.\adapt.exe -input examples\mine-branches.csv -out fitted
.\ouroboros.exe check -scenario fitted\flow-01\scenario.json
.\ouroboros.exe serve -scenario fitted\flow-01\scenario.json
```

## 操作和退出

- 首次运行使用上方命令启动排水流程。访客打开 http://127.0.0.1:8080/desk 。需要试用运输流程时先停止进程，在同一解压目录把服务命令里的 flow-01 改为 flow-02 并再次启动。
- 只有防守方打开终端打印的 Observer (private) 私有地址。访问值只在本次运行有效，请勿截图或转发。两个监听端口都只能在本机使用，不要配置公网映射或把终端输出发到公共日志。
- 用 Ctrl+C 停止进程，会话和内存事件随进程结束。输入、已导出的合成配置和下载的快照不会自动删除，需妥善保管。默认最多 128 个工作区，每个限 128 步、24 次登记、1 MiB 成功响应正文，空闲 10 分钟或累计 45 分钟后失效。
- 复核报告 review.json、流程清单 index.json 与原始样本只供防守方使用。给访客进程的唯一输入是选定的 scenario.json。首次体验不要使用外部服务、生产入口或真实访客。

## 文件与规则

| 示例 | 预期 |
| --- | --- |
| mine-branches.csv | 在同一矿业样本内分出两条流程，生成 index.json 和两个独立目录 |
| mine-loads.csv | 环节相同，按泵组与矿卡各自稳定的附件量档分成两条，分别核对补核节奏 |
| mine-drainage.csv、mine-haulage.csv | 生成两种不同的单流程矿业场景 |
| factory.csv、warehouse.csv、equipment.json | 分别识别制造、仓储、院内设备后勤 |
| mine-fields.json | 只用表头，产生矿业基础流程 |
| mixed-fields.json | 存在已识别的行业冲突，拒绝生成 |

前两条命令分别预检列用途、打印空表表头。它们只接收一行 CSV 列名或单独的 columns 列表。ready 表示是否已有工单号、环节、环节序号三类列。行业仍可能待核实，空表的三列也可能由工具补齐。

单流程只在输出目录生成 scenario.json 与 review.json。多流程可用 `-scope 2` 只导出第 2 项。序号根据当前样本的有效流程排序，换样后请以新的索引为准。可用 `-variant 2` 更换一批合成编号。输入支持 UTF-8 CSV、扁平 JSON 记录数组或单独的 columns 字段名列表。上限 1 MiB、4,096 条记录、每行 64 列、每个值 16 KiB。

先确认工单号在哪个范围内唯一，再去除站点信息。若甲、乙矿区都用 001 号，就给每行增加一列“工单分区”，分别填写匿名的甲和乙。同一单各行必须一致。工具发现同编号、同分区对上了两个不同的已知站点，会拒绝生成。若站点值已经全部改成同一占位符，工具无法替你发现所有重号。若为真实的跨站交接，先确认编号全表唯一，再只提供站点列名。

识别自有流程需要工单号、环节和环节序号。JSON 工单号建议用字符串，数字仅支持非负整数。支持度按不同工单计算。每条采用的流程至少有 3 张不同工单，入选流程合计至少占可关联工单的三分之二。同一顺序下，只有不同设备分别有足够工单支持不同的附件量档时才继续拆分。仅有班次差异时保留合并流程。行业、对象和流程来自受控词表，未知词不会原样拼入场景。数据不足时可能采用行业通用规则。多条流程无法可靠分组、设备与已知专用环节冲突、或不同领域有冲突时，需重新检查输入。

身份、精确业务量、定位值和原始备注不会传给场景生成器。行业类别和流程模式本身仍可能敏感。这个过程没有提供匿名性证明，输出要经过本地审核。闭环信号只表明特定动作出现过，正常操作也会触发，不能单独据此认定恶意或自动封禁。
