# 衔尾蛇 · 防守方本机观测

打开示例 `examples/observe/report.html`，跟着第 9、11、14 行看一遍。上一张单先归档，访客主动查了归档回执，又给同组的下一张单做了第一笔核对。这三个动作都能从合成账本复算。记录能解释动作顺序，不能据此判断身份、动机或是否看懂了回执。

本机观测版包括适配器 v0.4.0、跨班工具 v0.1.0、观测工具 v0.1.0 和访客服务 v0.6.0。使用场景生成和普通跨班试走请看[适配器试用](adaptive-quickstart.md)与[五个 MCP 工具](rotation.md)。单工单 HTTP 服务有单独的进度与观测端。只使用普通跨班工具时不会生成这些记录。

## 第一次复现

使用专门的本地演练目录。核对发行包来源、平台、SHA256SUMS。解压后打开 `adapt.html` 核对“同矿双流程”，第一条是排水。示例是公开虚构数据。以下命令只适用于本机观测版试用包，新建目录均须尚未存在。源码使用者见文末。

**Linux 或 macOS**　在解压目录执行。

```sh
./adapt -input examples/mine-branches.csv -out fitted
mkdir -m 700 audit
./observe -mcp -scenario fitted/flow-01/scenario.json -review fitted/flow-01/review.json -dir audit < examples/observe/handover.jsonl
```

**Windows PowerShell**　在解压目录执行。请选本人账户专用且权限合适的目录，示例协议输入只含 ASCII。

```powershell
.\adapt.exe -input examples\mine-branches.csv -out fitted
New-Item -ItemType Directory -Path audit
Get-Content -LiteralPath examples\observe\handover.jsonl | .\observe.exe -mcp -scenario fitted\flow-01\scenario.json -review fitted\flow-01\review.json -dir audit
```

终端会看到 15 行协议回复。进入 `audit` 中新建的 `session-` 开头的目录，打开 `report.html`。用同一版本、同一批次、相同额度和示例消息，`events.jsonl` 将与 `examples/observe/events.jsonl` 逐字节相同。样例报告位于试用包和离线评审包，源码只保留固定输入，由打包程序重新生成示例输出。

| 输入行 | 请求的作用 | 预期 |
| --- | --- | --- |
| 1、2 | 协议初始化和就绪通知 | 通知不回复，不算业务操作 |
| 3 | 读合成计划 | 看到设备组和交接次序 |
| 4 至 9 | 甲组前进一岗，退回，再逐岗核齐 | 第 6 笔登记归档第 1 号单，接续第 3 号单，每岗多核一份 |
| 10 | 原样重试第 6 笔 | 回到已有结果，不算主动查询 |
| 11、12 | 两次主动查第 6 笔回执 | 两次成功回查，同一张单只算一次首次提前查询 |
| 13、14 | 先办理乙组，再办理甲组 | 第 14 行完成甲组的三步记录 |
| 15、16 | 请求停止，随后再试登记 | 账本停止，后一次登记被拒绝 |

## 本机客户端接入

提供 `observe` 或 `observe.exe` 的绝对路径，启动参数依次为 `-mcp`、`-scenario`、获准场景绝对路径、`-review`、同目录配套报告绝对路径、`-dir`、现有私有目录绝对路径。只在防守侧设置这些路径。需要限制本会话登记数时再传 `-limit` 和 1 至 64 的整数，默认为 64。

观测进程直接提供与 `rotation -mcp` 相同的五个本机工具。不要在两个工具进程之间转发一份会话。每位访客一个进程，每次启动新建一个随机命名的子目录。不要把路径、真实工单、客户身份或复核报告发给模型。先确认客户端自身的保存、遥测与模型调用方式，限制进程数量与运行时长。要结束观测须关闭标准输入。工具中的 `stop` 仅停止新登记，仍然允许读取。

观测文件仅在明确选择此入口后生成。程序不读企业原表。它在本机校验两份受控合成文件，拒绝基础流程、错配或不符合原样导出格式的文件。它不能证明原始证据量、审批人身份或授权来源。人工验收请用 `assessment.html`。如不需要记录，请使用 `rotation -mcp`。

## 如何复算

1. 每条输入投影成一行固定类型。文件头绑定两份合成产物的完整摘要和本次额度。仅记录生效操作的步号、组号，回查和原样重试仅记录原登记步号。业务拒绝只保留固定原因。其余协议消息只区分正常回复、错误和无回复。不会把原始消息、失败参数、请求 ID、客户端名称、时间、设备名或文件路径复制到记录。
2. 成功输入结束后，以新账本重做所有已登记操作，核对最后的活动单、计数、结束状态和仍可读取的回执。全部一致后写入完成行，并生成无脚本的本机报告。未正常结束可能只留下部分记录。不要手工补齐。没有报告时，先检查终端状态，再尝试只读复算。
3. 对同组归档回执，在接续单尚无登记时第一次成功主动读取，算一次提前回查。只有后来在该接续单首次实际登记才算三步齐全。别组动作可以穿插。已停止或已到限时仍可能查到回执，但之后不会完成接续。重复查阅不重复记首次。单看到了回执无法证明客户端读过、理解或依据它作出决定。

从给定目录选择一个具体的会话文件 `events.jsonl`。在仅有一个样例会话时可以直接使用下列命令。多个会话请明确指定文件。

```sh
./observe -replay audit/session-*/events.jsonl -scenario fitted/flow-01/scenario.json -review fitted/flow-01/review.json
```

```powershell
$log = Get-ChildItem -Path audit\session-*\events.jsonl
if ($log.Count -eq 1) { .\observe.exe -replay $log.FullName -scenario fitted\flow-01\scenario.json -review fitted\flow-01\review.json }
```

默认将整份重算 JSON 输出到标准输出。`-html` 改为输出 HTML。请自己保管两份对应的配置文件。缺少完成行、格式损坏、原样场景或报告不匹配、账本无法复算时都拒绝输出。

## 范围和保留

- 每条 MCP 输入最多 32 KiB，不含行尾，最多接受 `3 × 登记额度 + 32` 行，含通知。记录总长度上限 32 KiB，UTF-8，LF 换行。默认最多 224 行事件，另有头尾两行。完整报告的大小另计。
- 只需记录时也会在正常结束后生成 HTML。目录和文件默认请求 0700 与 0600 权限，具体取决于系统和 ACL。程序不验证父目录的访问控制，也不自动清理。请按内部留存期限删除测试记录、页面和导出文件。
- 摘要可以核对相同内容，无法抵御有权替换整个记录的人重新计算摘要。由于拒绝参数和协议信息被丢弃，复算只能检查保留动作、状态和部分必要顺序。合成场景指纹、交班关系和活动顺序仍可能敏感。未经授权不要外发。示例演练也会出现三步齐全，不能用作自动封禁规则。

## 从源码构建

在根目录使用 Go 1.22 或更高版本。`go run ./tools/bundle -adaptive -observe -out observed-dist` 生成当前平台试用包。可加 `-all` 生成六个平台。直接运行源码时，以上命令把 `./adapt`、`./observe` 分别替换为 `go run ./cmd/adapt` 和 `go run ./cmd/observe`，输入样例路径改为 `examples/adapt/mine-branches.csv`。`examples/observe/handover.jsonl` 路径不变。服务仅供本机授权防守演练。
