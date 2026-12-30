# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v2.5.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐、预渗透动态防御编译器与 CI 回归验证平台（含 `ouroboros` `v2.5.0`、`ouroboros-sim` `v2.5.0` 及兼容的 `ouroboros-bridge` `v2.0.0` 三枚纯 Go 1.22 零依赖二进制）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：在对外呈现高仿真多协议企业基础设施欺骗面并输出标准原生入侵遥测的同时，在执行面维持零副作用与强沙箱边界，确保蜜罐节点本身不会演变为新的生产攻击跳板。

---

## 1. 欺骗面与编译器安全不变量（无真实后端 / 无命令执行 / 绝不反击）

- **零真实业务后端与零生产凭据**：默认画像 **Helios Cloud Ops** 及所有自定义场景（支持 `cookie_name` / `hosts` / `enable_org_mesh` / `custom_lures` 全路由 OpSec 零泄露净化，涵盖 REST、MCP、GraphQL、`DiagWorkflow`、SSE 与 `OrgMesh`）中的服务、节点、密钥、备份清单与发布对象均由 `internal/scene` 在内存中依据配置种子与 `SHA-256` 确定性合成。进程不连接任何真实数据库、真实 KMS、云厂商 API 或企业内网业务回源。
- **零命令执行与零动态脚本解释**：诱捕监听面（`internal/site`：REST、确定性 MCP JSON-RPC 2.0、有界 GraphQL、`DiagWorkflow` 与 SSE 日志流）、SSH HASSH 诱捕器（`internal/sshdecoy`）、策略编译器（`internal/bridge` / `cmd/ouroboros-bridge`）与基准仿真器（`cmd/ouroboros-sim`）**全程严禁导入或调用 `os/exec`**，不调用宿主机 Shell、不提供真实 SSH 用户认证/PTY/命令执行、不提供文件上传落地接口、不加载动态插件，也不包含运行时 LLM 推理调用（天然免疫针对防御侧模型的 Prompt Injection 反控）。
- **纯内存 `DiagWorkflow` 封闭边界**：`POST .../nodes/{id}/diag` 仅接受 5 项封闭白名单诊断配置（`health_check`、`env_audit`、`net_mesh`、`vault_seal`、`runtime_check`），`GET .../jobs/{id}` 仅返回 OpSec 洁净的合成遥测行（`output: []string`、零输入反射、零系统调用），`GET .../deployments/{id}/logs` 严格吐出 4 帧确定性 SSE + `data: [DONE]` 后立即结束。
- **绝不实施反击（No Hack-Back）**：除运维人员显式配置的 `-webhook` 告警外，Ouroboros 绝不向攻击者或外部网络发起任何主动探测、回连或攻击性载荷投放。
- **零原样回显与输入净化**：访客 HTTP 请求体解析受限于 `16 KiB`（GraphQL 查询体额外收紧至 **`8 KiB`** 且零 `regexp`）；`OrgMesh` `NormalizeVHost` 剥离端口、转小写、拒绝控制字符并截断至 `96 B`；不向 HTML 或响应头原样反射未转义用户输入；遥测 `user_agent`、`path`、`query` 截断至 `256 B`，`payload_sample` 截断至 `512 B` 并剥离控制字符。
- **多形态与纪元轮转 HoneyToken 严格作用域隔离**：所有可配置前缀（`<token_prefix>_`，启用 `-epoch-interval` 时按纪元槽经 HMAC-SHA256 派生动态前缀与每槽专属 `SigningKey`）的 4 种形态诱饵令牌（`bearer`、`jwt`、`api_key`、`cookie`）均锚定本进程随机 `instanceSecret`（32 字节密码学随机），仅在本蜜罐实例内具备状态意义，进程重启即自动失效。运维人员严禁在自定义 `-scenario` 或预渗透输入源中保留任何真实生产凭据或真实内网敏感明文。

---

## 2. 网络物理隔离与暴露面边界

Ouroboros 在代码层将**对外 HTTP 诱捕面**、**可选 SSH HASSH 诱捕面**与**对内回环观测/核验/导出面**强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP 多协议诱捕面（Decoy Surface）** | `-listen`（默认 `127.0.0.1:8080`） | 支持任意数字 `IP:port` 或 `:port`（如 `0.0.0.0:8080`、`[::]:8080`）；`StrictAuthority = false`，容忍任意 `Host` 头与虚拟主机以支持 `OrgMesh` 并消除蜜罐指纹。 | 应部署于独立 DMZ、隔离蜜网 VLAN 或无内网出向路由的受限容器；宿主机/安全组出站策略应默认拒绝（Default Deny），仅按需放行明确指定的 `-webhook` 目标地址。 |
| **SSH HASSH 诱捕面（SSH Decoy）** | `-ssh-listen`（默认 `""` **关闭**） | 纯 Go RFC 4253 TCP 监听；信号量上限 `DefaultMaxConns = 64`（钳制 `1..512`）、`MaxBannerBytes = 255 B`、`MaxPacketBytes = 8 KiB`、`DefaultReadTimeout = 5s`；**零真实 SSH 认证、零 Shell、零 `os/exec`**；提取客户端 Banner 与 `SSH_MSG_KEXINIT` MD5 HASSH 后执行可取消延迟并干净关闭连接。 | 仅在需要采集横向 SSH 探测指纹时显式启用，同样应隔离于蜜网 VLAN / DMZ，绝勿与运维管理 SSH（如宿主机 22 端口）混用端口或安全组。 |
| **回环观测、核验与 STIX 导出面（Observer Console）** | `-console`（默认 `127.0.0.1:8081`，可设为 `off`） | 通过 `server.Local` 强制仅允许回环地址（loopback-only）绑定；`StrictAuthority = true`，校验 `Host` 权威性并抵御 DNS 重绑定。 | **严禁**将观测台端口通过端口映射或公网代理直接暴露。远程运维或 TIP（MISP/OpenCTI）采集应通过 SSH 端口转发（`ssh -L 8081:127.0.0.1:8081`）或本机受控侧车访问；无人值守纯采集节点建议设为 `-console off`。 |

---

## 3. 观测、核验与 STIX 2.1 导出台鉴权、`-key-file` 约束与浏览器加固

- **常时间 Bearer 鉴权（覆盖全部 5 个回环接口）**：所有回环控制面端点均强制校验 `Authorization: Bearer <key>`，内部使用常时间 `SHA-256` 摘要比对消除时序侧信道：
  1. `GET /control/snapshot`（零查询参数）；
  2. `GET /control/signals?after=<uint64>`；
  3. `GET /control/verdict?ip=<ip>`（严格限定单个 `netip.ParseAddr` 合法 IP 参数）；
  4. `POST /control/verify-token`（严格限定 `POST`、零查询参数、`<= 4096 B` JSON 正文）；
  5. **`GET /control/export/stix21`**（强制回环独占、严格限定 `GET` 且**禁止任何查询参数**、通过 `c.authorize` 常时间 Bearer 鉴权与 Same-Origin 检查、仅基于只读快照导出 `application/stix+json;version=2.1` 与弱 `ETag: W/"stix-..."`）。
- **临时随机密钥与 `-key-file` 规范**：
  - 未指定 `-key-file` 时，每次启动自动生成高熵随机 Bearer 密钥并仅打印至本地终端；请避免将启动终端输出重定向至低权限共享日志系统或直接截图外传。
  - 需要固定密钥时，使用 `-key-file <path>` 读取外部文件：内容须为 `32..128` 字符的 URL 安全随机串；底层通过 `boundedFile` 校验为普通文件且**拒绝符号链接**；Unix 平台严格要求权限为 `0600`（禁止组与其他用户具备任何读/写/执行权限）。
  - 若同时指定 `-console off` 与 `-key-file`，程序将直接报错退出，避免配置语义冲突。
- **浏览器端防注入与跨站防护**：观测台页面与 API 实施严格 Content Security Policy（`script-src 'sha256-...'` 精确锁定内联脚本哈希）及 Same-Origin / `Sec-Fetch-Site` 检查，阻断跨站请求伪造与恶意脚本注入。
- **宿主机边界说明**：观测台鉴权旨在防范同机非授权 HTTP 访问与浏览器跨站窃取；具备宿主机 `root` 或同运行用户权限的管理员仍可读取进程内存与本地文件，宿主机访问控制需由操作系统与容器运行时保障。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

Ouroboros 使用来源 IP 与规范化 `User-Agent` 共同派生 `WorkerID = SHA-256(clientIP + "|" + normalizedUA)[:8]`，用于精确区分多 Worker 并发活动。因此 IP 来源的可信度直接关系到遥测与关联准确性：

- **默认安全策略（`-trust-proxy=false`）**：始终以 TCP 连接对端地址 `RemoteAddr` 作为客户端 IP，**完全忽略** `X-Forwarded-For` 与 `X-Real-IP`。在直接面向公网或不可信网络暴露 `-listen` 时必须保持默认 `false`，防止攻击者伪造转发头污染源 IP 遥测或人为制造虚假 Worker 指纹。
- **受控反代模式（`-trust-proxy=true`）**：仅当 `-listen` 位于受信任的 Nginx / Envoy / WAF / 云负载均衡之后，且外部流量无法绕过反代直连诱捕端口时启用。启用后按顺序从 `X-Forwarded-For` 解析最左侧合法 IP（回退至 `X-Real-IP` 及 `RemoteAddr`）；反代层必须配置覆写或清洗客户端自带的不可信转发头（配置示例见 [部署指南](docs/deployment.md)）。
- **SSH 监听面说明**：`-ssh-listen` 仅处理原始 TCP 连接，直接取对端 TCP IP，不信任任何 HTTP 转发头。

---

## 5. 资源上界与抗 DoS 韧性

自主进攻框架与扫描器往往伴随高并发、深嵌套 GraphQL 放大、慢速 SSH 握手与持续深路径探测。Ouroboros v2.5.0 通过多层确定性硬上界保障自身内存与可用性可控：

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **HTTP 连接与传输超时** | `limited` 连接槽监听器；默认 `WriteTimeout = 15s`（配置 Tarpit 时自动抬升至 `delayMax + 8s`）。 | 限制文件描述符耗尽与慢速写阻塞。 |
| **SSH HASSH 诱捕器硬边界（`-ssh-listen`）** | `DefaultMaxConns = 64`（钳制 `1..512`）、`DefaultReadTimeout = 5s`、`MaxBannerBytes = 255 B`、`MaxPacketBytes = 8 KiB`；锁外可取消延迟后立即关闭连接，零认证/零 Shell/零 `os/exec`。 | 免疫畸形/超大 RFC 4253 二进制包 OOM/panic 与 SSH 连接洪水攻击。 |
| **有界 GraphQL 解析器（零 `regexp`）** | `maxGraphQLBodyBytes = 8 KiB`、`maxGraphQLDepth = 6`、`maxGraphQLSelections = 32`、`maxGraphQLAliases = 16`、`maxGraphQLTokens = 1024`。 | 彻底杜绝 ReDoS、深度嵌套查询爆炸与 Alias/Batching 放大 DoS。 |
| **纯内存 `DiagWorkflow` 与 SSE 边界** | 复用既有 256 槽 `mutationLRU`（`job:<id>`），封闭 5 项配置白名单，零 `os/exec`；`GET .../deployments/{id}/logs` 严格输出 **4 帧 SSE + `data: [DONE]`** 后即关闭流。 | 杜绝无限长 SSE 悬挂占满连接槽、外部命令执行或任务表无界膨胀。 |
| **输入载荷与配置大小** | HTTP 访客请求体上限 `16 KiB`；回环 `POST /control/verify-token` 上限 `4 KiB`；`-scenario` 上限 `32 KiB`（`safejson` 拒绝符号链接、零 `null`、`[a-z_]` 键名）；`ouroboros-bridge` 单源文件上限 `16 MiB`。 | 抵御超大请求体/文件 OOM 与畸形配置注入。 |
| **战役、`OrgMesh`、`EpochWindow` 与 `CampaignMeter`** | `-campaigns` 默认 `256`（`1..4096`），配 `-idle`（`900s`）与 `-lifetime`（`7200s`）LRU 淘汰；每战役 `workers <= 64`、`issuedTokens <= 256`、`mutations <= 256`、`vhosts <= 16`（`MaxMeshHosts = 16`）；`EpochWindow` 固定 `[6]EpochSlot` 无锁 `atomic.Pointer`；`CampaignMeter` 纯值嵌入 + 固定 `[24]uint32` 环（零额外堆分配）。 | 杜绝随机虚拟主机、纪元轮转或成本计量引入额外堆膨胀与锁争用；无写配额 `429` 中断。 |
| **事件与信号缓冲** | `-events` 内存事件环默认 `2048`（`64..16384`）；`SignalLimit = 512`。 | 固定遥测内存占用，旧记录按环覆盖并统计 `overwritten`。 |
| **两阶段锁外 Tarpit 抖动** | `-delay-min`（`0..10s`）与 `-delay-max`（`delay-min..15s`）在释放 `Store.mu` 及 `Campaign.serial` 后按深度两阶段执行并监听 `r.Context().Done()`；经 `RecordStall` 短锁记账 `stall_ms`/`client_aborts`。 | 慢速延迟与客户端中途断连绝不阻塞全局引擎锁或其它战役。 |
| **非阻塞异步遥测与签名 Webhook v2** | `-log`（`jsonl` / OCSF `2004`）通道容量 `1024`；`-webhook` 通道容量 `256`、超时 `3s`、优雅排空 `2s`，支持 `-webhook-secret` 计算 `X-Ouroboros-Signature-256`（绝不回显明文）。 | 磁盘 I/O 抖动或下游 SOAR 故障绝不拖垮诱捕响应；防止内网伪造或篡改告警。 |

> [!NOTE]
> 应用层有界缓存不能替代基础设施级资源隔离。生产环境仍应结合 `systemd`（`MemoryMax` / `CPUQuota`）或容器 cgroup 限制进程总内存、CPU 与网络带宽配额。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联与实时联动封禁，Ouroboros 会记录攻击来源 IP、`User-Agent`、规范化虚拟主机 `vhost`、请求方法/路径/查询串、截断清理后的请求载荷样本（`<= 512 B`）、SSH 客户端 Banner 与 HASSH 指纹、纪元滞后 `epoch_lag` 及 HoneyToken 签发/兑换谱系。
- **授权部署与数据保护**：仅在您拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 落盘文件默认以 `0600` 权限创建（仅属主可读写）；请将 JSONL/OCSF 日志、Webhook 告警、STIX 2.1 Bundle 与离线导出报告视作安全事件敏感数据妥善保管与定期脱敏归档。
- **不可信载荷处理**：捕获的 `user_agent`、`vhost`、`path`、`query`、`payload_sample` 及 SSH `ClientBanner` 来自真实潜在攻击者，可能包含注入尝试字符串。下游 SIEM、SOAR 剧本、MISP/OpenCTI 或可视化报表在消费时必须遵循最小权限与输出转义原则，切勿直接拼接到 Shell 命令或非参数化查询中。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕与预渗透策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现以下高风险安全问题：

- 观测台回环约束或 Bearer / CSP / Same-Origin 鉴权绕过（含 `/control/export/stix21`）；
- 诱捕面（含 `/mcp`、`/graphql`、`DiagWorkflow`、SSE、`-ssh-listen`）或 `ouroboros-bridge` 触发未预期外连（非 `-webhook` 配置目标）、命令执行、XSS 反射、响应头注入或二进制协议解包 panic；
- HoneyToken、`EpochWindow` 或 Signed Webhook v2 签名验证缺陷；
- 可绕过有界内存/解析深度限制导致进程 OOM 或死锁的 DoS 向量。

请**勿**在公开 Issue 或公共讨论区披露细节，也切勿附上真实观测台密钥、Webhook 签名密钥、生产网络拓扑或未脱敏的攻击捕获日志。请通过项目维护者指定的私密安全通道（如仓库 GitHub Security Advisories）提交报告，并在报告中提供：

1. `./ouroboros version`（及涉及组件 `ouroboros-bridge version` / `ouroboros-sim version`）输出与运行平台信息；
2. 脱敏后的启动参数与自定义场景配置摘要（如有）；
3. 最小化复现步骤与预期/实际行为对比。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [多协议 MTD、GraphQL/DiagWorkflow、SSH HASSH 与 STIX 2.1 指南](docs/polyglot-mtd.md)
- [Bridge 策略编译器与 Sim 回归指南](docs/bridge.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
