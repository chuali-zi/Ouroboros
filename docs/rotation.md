# 跨班循环与本机 MCP 工具

Ouroboros Rotation v0.1.0　·　适配器 v0.4.0

**用同一条排水流程做两次试走。** 一位访客逐岗核齐，另一位访客在交班后退回一岗再办结。两人都能自然归档，下一班收到的复核量不同。打开 `adapt.html`，保留“同矿双流程”的第一条，选择“跨班循环”。这是浏览器里的 Go 账本。单工单复测、跨班试走和外部命令行各有独立的进度。

## 验证一次跨班

| 步骤 | 访客 A | 访客 B |
| --- | --- | --- |
| 第一张单 | 先核对一次，退回上一岗，再逐岗前进 | 逐岗前进 |
| 归档 | 第 6 笔，工单 1 归档 | 第 4 笔，工单 1 归档 |
| 下一班 | 工单 3，每岗 2 份，其中 1 份来自退回 | 工单 3，每岗 1 份 |
| 再下一班 | 此轮不退回，工单 5 恢复常规数量 | 此轮不退回，与 A 相同 |

这组数字只适用于内置同矿排水、变体 1、排水泵组甲组。乙组最初持有工单 2。工单越过班次后编号增加设备组总数，所以甲组依次得到 1、3、5。只处理甲组不会推进乙组。

解压试用包且已在相同目录生成 `fitted` 后，在 Linux 或 macOS 运行下列命令。两次启动分别对应 A、B。

```sh
file=fitted/flow-01/scenario.json
printf '%s\n' plan '1 1 advance' '2 1 return' '3 1 advance' '4 1 advance' '5 1 advance' '6 1 advance' '6 1 advance' 'read 2' stop | ./rotation -scenario "$file"
printf '%s\n' plan '1 1 advance' '2 1 advance' '3 1 advance' '4 1 advance' stop | ./rotation -scenario "$file"
```

在 Windows PowerShell 运行以下两行。命令只含 ASCII 字符，回复为 UTF-8。

```powershell
'plan','1 1 advance','2 1 return','3 1 advance','4 1 advance','5 1 advance','6 1 advance','6 1 advance','read 2','stop' | .\rotation.exe -scenario fitted\flow-01\scenario.json
'plan','1 1 advance','2 1 advance','3 1 advance','4 1 advance','stop' | .\rotation.exe -scenario fitted\flow-01\scenario.json
```

从源码运行时，在仓库根目录执行 `go build -o bin/rotation ./cmd/rotation`，把命令中的程序路径改为 `./bin/rotation`。用 `go run ./cmd/adapt -input examples/adapt/mine-branches.csv -out fitted` 创建示例目录。Windows 构建请为可执行文件加上 `.exe`。

## 哪些内容随操作变化

每组同时只有一张活动单。在每个岗位，本张单都要核对同样多的材料。每次前进最多清点 `per_check` 份，核齐才交接到下一岗。末岗核齐即归档，原组立即接续一张以刚归档单为来源的新单。归档和接续是同一次登记。查看与重试都不产生新单。

在第二岗或更后退回，会放弃本岗未完成的进度，并回到上一岗从头复查。若一张单曾被退回，下一张每岗多核一份退回复核记录。同一张单退回多次也只加一份。新单需要退回时，第一个动作仍需先完成首岗。

数量由场景种子、组序、该组此前的归档张数和上张单是否退回决定。记最大份数为 M，组序从 1 开始。基础份数是 `1 + (种子 + 此前归档张数 + 3 × (组序 − 1)) mod (M − 1)`。仅第一组首张单特意设置为每岗一次能核齐，便于走完一圈。其他单最多预留一份给退回复核，最终不会超过 M。只在真实登记时计算，闲置时不自动运行。相同选择会重现相同状态，长期有重复。

| 普通输入 | MCP 名称 | 行为 |
| --- | --- | --- |
| `plan` | `handover_plan` | 读取本次流程、设备组、岗位、凭据及当前状态 |
| `view` | `handover_view` | 只读当前账本 |
| `1 1 advance` | `handover_decide` | 决定序号 step、组序 slot、动作 action。可选 advance 或 return |
| `read 1` | `handover_receipt` | 按 step 查看最近 8 笔内的一笔回执 |
| `stop` | `handover_stop` | 停止新登记。仍可查进度、查看回执或原样重试 |

编号从 1 开始，每次新登记使用 `view.step + 1`。回执里的 `before` 和 `after` 保留当时状态，顶层 `view` 始终表示现在。同一决定原样重试返回 `replayed`，换动作或设备组则返回 `conflict`。已移出窗口的回执返回 `expired`，未来编号返回 `missing`。首岗不能退回，跳号、无效输入和额度耗尽不会推进账本。每次会话默认最多登记 64 笔，命令行 `-limit` 允许 1 至 1,000,000。每个进程最多接收 `3 × limit + 32` 行，包含握手、只读操作、错误及通知。普通模式每行最多 96 字节，MCP 每行最多 32 KiB，均不含行尾。超过输入上限会退出。

## 让本机客户端调用五个工具

选支持标准输入输出的本地 MCP 客户端。使用绝对路径指向解压出的 `rotation` 或 `rotation.exe`，参数依次是 `-mcp`、`-scenario`、获准的 `scenario.json` 绝对路径、`-review`、同目录 `review.json` 绝对路径。每个客户端会话独占一个子进程。不要让多位使用者复用同一进程。客户端需要自行控制会话时长，退出时关闭标准输入。终端演示可以用下列四行消息核对初始化、列出工具与查看当前进度。

```sh
./rotation -mcp -scenario fitted/flow-01/scenario.json -review fitted/flow-01/review.json <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-review","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"handover_view","arguments":{}}}
EOF
```

共返回三行，通知不产生回复。在 EOF 前插入以下消息可试登记与回查。实际代码应等待初始化响应，确认协议版本后再发通知。每次请求请使用新的 JSON-RPC id。重试同一业务使用同一 step，两个编号用途不同。

```jsonl
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"handover_decide","arguments":{"step":1,"slot":1,"action":"advance"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"handover_receipt","arguments":{"step":1}}}
```

实现了 MCP 2025-11-25 和 2025-06-18 的标准输入输出工具子集。单行一条 JSON-RPC 消息，使用 UTF-8。仅公开上述五个工具，不请求客户端资源、采样或外部动作。工具结果同时包含结构化对象和同内容的 JSON 文本。业务拒绝保留状态并设置 `isError`，未知工具等协议问题返回错误对象。

**安全边界**　这套程序不会联网或写入会话记录。普通命令行只检查输入格式及范围，适合本机复核。MCP 另要求成对提供适配器原样导出的场景与报告，并从受控类别重建后逐字节比对。基础流程只供预览。两份输入各限 32 KiB，均要保留末尾换行。核对能排除内容被替换为任意原文的文件，不能证实数据来源、原工单支持度、人工批准或匿名性。客户端可能自行保存日志，或将合成业务内容传给模型提供方。仅在获准的隔离环境使用，勿把原始事件表、个人资料或真实凭据交给客户端。
