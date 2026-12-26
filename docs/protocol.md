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
