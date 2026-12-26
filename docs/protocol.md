# 本机接口契约

[架构](architecture.md) · [启动](../README.md)

所有示例均为合成数据。浏览器界面是 `/desk`，同一视图的 JSON 入口是 `/desk/api`。路径和方法由响应中的 links 指明。访问者与演示者可以随时结束会话。没有外部目标、用户密码或敏感业务字段。

| 方法 | 路径 | 行为 |
| --- | --- | --- |
| GET | /desk/api | 打开第 1 页。如无会话，创建新会话并发放仅用于本机工作区的 Cookie |
| GET | /desk/api?page=2 | 读取其他页，每页至多六项。页码从 1 开始，成员顺序固定 |
| GET | /desk/api/tickets/{id} | 查看工单、状态、前后环节和本次会话交接依据 |
| GET | /desk/api/batches/{id} | 查看批次、两项复核、前后批次 |
| POST | /desk/api/tickets/{id}/review | 以当前工作区版本和幂等键登记枚举结论 |
| GET | /desk/api/followups | 本会话已派发的复测单。每页最多六条，用 page 翻页。尚未派单时没有入口 |
| GET | /desk/api/documents/{id} | 从工单或回执的 archive 进入交接单，用 peer、prior、next、ticket 核对复核联、上下站及来源 |
| GET | /desk/api/receipts/{id} | 查看当前会话生成的回执，版本固定为提交时版本 |

JSON key 为小写。响应包含 kind、id、revision、对应类型数据和 links。回执也是对象，重放原回执不会修订其历史内容。访客端没有可用于查询其他会话的标识参数。请求中的 Cookie 名为 desk_sid，作用路径 /desk，使用 HttpOnly 和 SameSite=Strict。页面、API 和回执都禁止共享缓存。

## 本机试用

先在一个终端启动默认服务。在另一个终端执行以下命令。用第一个响应的实际工单标识和版本替换示例值，访问自定义场景时尤其如此。

```sh
jar=$(mktemp)
curl -sS -c "$jar" http://127.0.0.1:8080/desk/api
curl -sS -b "$jar" http://127.0.0.1:8080/desk/api/tickets/W-750001
curl -sS -b "$jar" -H 'Content-Type: application/json' -H 'Idempotency-Key: visit-0001' \
  --data '{"revision":1,"decision":"recheck"}' \
  http://127.0.0.1:8080/desk/api/tickets/W-750001/review
curl -sS -b "$jar" http://127.0.0.1:8080/desk/api/tickets/W-130003
rm -f "$jar"
```

按最后一个响应的 ticket.incoming 读取原回执，即完成有序回查。响应头 X-Record-Revision 对应该视图的 revision。重复提交成功时 Idempotency-Replayed 为 true。幂等键长 8 至 64，只允许 ASCII 字母、数字、短横线和下划线。键与工单、提交前版本和 decision 一同确定请求身份。decision 仅允许 accepted 或 recheck。

## 复测与回填

复核原单或复测单都使用 tickets 下的 review 接口。结论 recheck 在允许的轮次和额度内生成 followup，客户端可随时停止。用 links 中的 followup 读取新单。新单的 root 指向原始工单，prior 指向派发者，incoming 指向派发回执。再次复核必须带上最新版本和不同的幂等键。已用键只能重试原操作。

原单中的 state 表示首次结论，current 指向最新复测单，series 为 pending、accepted、round_limit 或 write_limit。回执中的 stop 记录通过或停止派单的原因。现场累计 issued 是实际派发的张数，resolved 是已通过的复测系列数，halted 是达到轮次或写入上限而停止的次数，longest 是单个原单已派发的最大轮次。这些值不表示攻击识别次数。

## 只读资料路径

先用同一 Cookie 容器打开列表和任一张工单。在响应的 links 中找 rel 为 archive 的 GET，用其 href 读取随单资料。依次读取交接单的 peer、复核联的 next、下一站交接单的 ticket。三份资料由同一基础事实派生，可核对下列关系。

| 关系 | 字段 |
| --- | --- |
| 两联对应 | 交接单的 peer 等于复核联的 id，反向同理。两份资料的 before、added、after 一致 |
| 站内数量 | before + added = after |
| 站间数量和岗位 | 本站 after 和 receiver 等于下一站 before 和 sender |
| 交接索引 | 本站 output 等于下一站 input。第一站 input 指向工单或已提交回执 |
| 分支可见性 | 只有生成回执的会话能读取该回执新增的 archive 分支。禁用资料链的配置省略该链接 |

## 失败和恢复

| 状态 | 含义 | 恢复办法 |
| --- | --- | --- |
| 400 / 413 / 415 | 参数、大小或媒体类型不合法 | 只提交声明的枚举与整数版本，不含自由文本 |
| 401 / 410 | 尚无工作区或已过期 | 返回入口。过期后通过页面明确新建，或使用新的 Cookie 容器 |
| 403 | 跨来源操作或只读配置 | 留在本机同源页面。只读模式不能写入 |
| 404 / 405 | 记录不存在或方法不匹配 | 以当前响应的 links 为准。不同会话的回执不可见 |
| 409 | 版本、幂等键或已复核状态冲突 | 先重新读取工单。相同操作重试保持原键和原参数 |
| 421 | Host 不匹配 | 使用原始本机监听地址 |
| 429 | 达到复核上限或工作区预算 | write_limit 仍允许查看。budget 要求结束当前会话 |
| 503 | 无可用会话槽位或无法创建会话 | 保持现有会话，等待空闲回收 |

## 只读观测

独立的本机观测端口提供 GET /control/snapshot。只接受 Authorization Bearer 访问值，不接收查询串中的访问值。CLI 默认生成本次启动的随机访问值，访问值放在本地页面片段中，页面读取后移除片段且不持久化。刷新时可用终端中的完整地址重新进入。若希望避免终端输出访问值，请指定权限仅限所有者的 `-key-file`，内容为 32 至 128 个 URL 安全的随机字符。

快照含脱敏摘要、序号递增的有限事件、已覆盖条数和聚合计数。step 是会话内编号，seq 是全局顺序，时间展示为 UTC。主动提交后立刻显示的回执和幂等重试不会自动算作回查。只有后继读取产生 handoff，随后重新读取来源工单或原回执才产生 closed。容量不足、过期后访问和预算用尽后的再次请求计入 refused。路径解析前的拒绝、启动页重定向与样式表请求不占工作区步骤，也不计入其统计。


documents 统计成功的资料读取，checks 统计完整资料回查，loops 统计写入闭环。资料事件使用 trace 标明起始交接单，trace_start 记录会话内起始步骤，trace_step 依次为 open、paired、forward、source。只有完整的 source 计入 checks，统计按会话与来源工单去重。受事件窗口限制，较早的步骤可能只剩汇总。一次成功读取可能同时完成两类回查。

控制台的实时轮询会带上一次响应的 ETag。若会话、事件和汇总计数都没有变化，服务返回 304 和空正文。快照采样时间本身不会导致重传。返回前仍会验证本机访问值并检查到期会话。若浏览器重新加载页面，需要使用原本的完整地址或手工输入访问值。

## 行为信号

GET /control/signals 与控制台快照共用独立的本机观测端口、访问值和同源检查。支持唯一可选参数 after，为规范十进制非负整数，表示上一次收到的信号序号。初次读取可省略。返回按时间顺序排列的 items，及 started、capacity、latest、missing 和 reset。

1. 记录本进程的 started 和最新序号 latest。下次读取时带上 after。若进程时间变化，丢弃旧序号，从新进程的起点重新读取。
2. 如果游标领先于当前进程，则 reset 为真，并从现有窗口的起点返回。即使 reset 为假，仍需比对进程的 started。
3. 若读取者落后于窗口，missing 给出此次游标与可读起点之间缺少的条数。窗口最多 256 条，独立于普通事件。断电或重启后不保留。
4. 每条信号的 seq 是专用信号序号，event 指向触发的全局事件序号。evidence 含会话内 step 和合成对象编号 object。elapsed_ms 从会话开始计到信号触发，不代表模型推理时间。即使普通事件已经被覆盖，信号仍保存对应步骤的摘要。

从 v0.6.0 起，信号响应也带 ETag。先保存并处理一份完整回复，重复核对相同的 after 时，在 If-None-Match 中带回对应的单个 ETag。授权、来源和参数均通过，且进程、读取位置、最新信号序号都未变化时，服务返回 304 与空正文。客户端保留已处理的序列即可。变更 after 时应丢弃原验证值。切勿将信号的验证值用于快照，也不能由 304 推断访客没有活动。

| rule | 单个会话的第一次有效触发 |
| --- | --- |
| first_write | 一笔新的复核成功登记 |
| document_return | 交接单、复核联、下一站、原单四次有序读取 |
| handover_return | 写入、下游读取、回到原回执或来源工单 |
| repeat_order | 标记复测派出第一张新单，并通过新单再次成功派发 |

[观测端成本对照](../lab/results/observer-v6.md)记录各读取间隔的正文开销与信号损失。完整快照提供更多上下文。增量信号适合只关心新证据的观察者，无法替代完整的事件流。

同一会话可同时命中多条规则，每条规则只记录首次命中。这样限制重复提示。命中数不能视作独立客户端人数。行为信号不单独用于任何身份、攻击性或防护结论。

## 本机并行试用

浏览器的 Cookie 随主机和路径生效，端口不同仍可共享同一份工作区凭据。同一浏览器配置下，不要同时操作多个地址同为 127.0.0.1 的访客实例。需要对照时，使用相互隔离的浏览器配置或 Cookie 容器。观测台位于独立端口，使用单独的访问值。实验程序为每个访客创建独立容器。

## 附件核对

workshop-v4 的原单、复测单和回执详情在顶层增加可选的 `inventory`。链接关系 `inventory` 指向相应初始交接单。原单若已派发复测单，另有 `current_inventory` 对应 `ticket.current`。回执仅保留登记时那一轮的数据。未启用该规则的配置不提供这些字段。

| 字段 | 定义 |
| --- | --- |
| source、reference、hop | 原始工单、交接单编号、站次 |
| round | 0 为初始清点，其余为已派发复测轮次 |
| listed、counted、pending | 登记数、已核数、待核数。已核数加待核数恒等于登记数 |
| gained | 比上一轮新增核到的数量。原单为 0 |

在观测快照中，只有新提交成功的复核事件附带 listed 和非零的 pending。历史重放不会重记。存在 listed 且缺少 pending 代表待核为零。人工通过时若仍有待核附件，事件包含 `accepted_pending=true`。这是一条可复核的事实提示，不改变首次行为信号。
