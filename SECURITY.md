# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v2.0.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的主动防御循环蜜罐、预渗透动态防御编译器与 CI 回归验证平台（含 `ouroboros`、`ouroboros-bridge`、`ouroboros-sim` 三枚纯 Go 1.22 零依赖二进制）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：在对外呈现高仿真企业基础设施欺骗面并输出高置信度入侵遥测的同时，在执行面维持零副作用与强沙箱边界，确保蜜罐节点本身不会演变为新的生产攻击跳板。

---

## 1. 欺骗面与编译器安全不变量（无真实后端 / 无命令执行 / 绝不反击）

- **零真实业务后端与零生产凭据**：默认画像 **Helios Cloud Ops** 及所有自定义场景（支持 `cookie_name` / `hosts` / `custom_lures` 全路由 OpSec 零泄露净化）中的服务、节点、密钥、备份清单与发布对象均由 `internal/scene` 在内存中依据配置种子与 `SHA-256` 确定性合成。进程不连接任何真实数据库、真实 KMS、云厂商 API 或企业内网业务回源。
- **零命令执行与零动态脚本解释**：诱捕监听面（`internal/site`，含确定性 `POST /mcp` 与 `POST /api/v1/mcp` JSON-RPC 2.0 表面）、策略编译器（`internal/bridge` / `cmd/ouroboros-bridge`）与基准仿真器（`cmd/ouroboros-sim`）**全程严禁导入或调用 `os/exec`**，不调用宿主机 Shell、不执行外部二进制、不提供文件上传落地接口、不加载动态插件，也不包含运行时 LLM 推理调用（天然免疫针对防御侧模型的 Prompt Injection 反控）。
- **绝不实施反击（No Hack-Back）**：除运维人员显式配置的 `-webhook` 告警外，Ouroboros 绝不向攻击者或外部网络发起任何主动探测、回连或攻击性载荷投放。
- **零原样回显与输入净化**：访客请求体解析采用受限于 `16 KiB` 的宽松 JSON/表单解析（不向 HTML 或响应头原样反射未转义用户输入，防范反射型 XSS 与响应头注入）；进入遥测记录的 `user_agent`、`path`、`query` 严格截断至 `256 B`，`payload_sample` 截断至 `512 B`，并剥离控制字符。
- **多形态 HoneyToken 严格作用域隔离**：所有可配置前缀（`<token_prefix>_`，默认 `hlk`）的 4 种形态诱饵令牌（原生 `bearer`、HS256 风格 `jwt`、`api_key` `ak_<tok>`、`cookie`）均基于本进程专属密钥 `instanceSigningKey = SHA-256(world.Seed || instanceSecret)`（每次 `serve` 启动生成 32 字节密码学随机 `instanceSecret`）签名，仅在本蜜罐实例内具备状态意义，进程重启即自动失效。运维人员严禁在自定义 `-scenario` 或预渗透输入源中保留任何真实生产凭据或真实内网敏感明文。

---

## 2. 网络物理隔离与暴露面边界

Ouroboros 在代码层将**对外诱捕面**与**对内回环观测/核验面**强制拆分为两个独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与 `StrictAuthority` | 安全部署边界 |
|---|---|---|---|
| **诱捕面（Decoy Surface）** | `-listen`（默认 `127.0.0.1:8080`） | 支持任意数字 `IP:port` 或 `:port`（如 `0.0.0.0:8080`、`[::]:8080`）；`StrictAuthority = false`，容忍任意 `Host` 头与虚拟主机以消除蜜罐指纹。 | 应部署于独立 DMZ、隔离蜜网 VLAN 或无内网出向路由的受限容器；宿主机/安全组出站策略应默认拒绝（Default Deny），仅按需放行明确指定的 `-webhook` 目标地址。 |
| **回环观测与核验面（Observer Console）** | `-console`（默认 `127.0.0.1:8081`，可设为 `off`） | 通过 `server.Local` 强制仅允许回环地址（loopback-only）绑定；`StrictAuthority = true`，校验 `Host` 权威性并抵御 DNS 重绑定。 | **严禁**将观测台端口通过端口映射或公网代理直接暴露。远程运维应通过 SSH 端口转发（如 `ssh -L 8081:127.0.0.1:8081`）或本机受控边缘代理/侧车访问；无人值守纯采集节点建议直接设置 `-console off`。 |

---

## 3. 观测与核验台鉴权、`-key-file` 约束与浏览器加固

- **常时间 Bearer 鉴权（覆盖全部 4 个回环接口）**：观测与边缘核验接口（`GET /control/snapshot`、`GET /control/signals`、`GET /control/verdict?ip=<ip>`、`POST /control/verify-token`）均强制校验 `Authorization: Bearer <key>`，内部使用常时间 `SHA-256` 摘要比对，消除密钥比较时序侧信道；`GET /control/verdict` 严格限定单个 `netip.ParseAddr` 合法 IP 参数，`POST /control/verify-token` 严格限定 `POST` 方法、零查询参数与 `<= 4096 B` JSON 请求体。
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

---

## 5. 资源上界与抗 DoS 韧性

自主进攻框架与扫描器往往伴随高并发、深路径探测与慢速连接行为。Ouroboros 通过多层确定性硬上界保障自身内存与可用性可控：

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **连接与传输超时** | `limited` 连接槽监听器；默认 `WriteTimeout = 15s`（配置 Tarpit 时自动抬升至 `delayMax + 8s`）。 | 限制文件描述符耗尽与慢速写阻塞。 |
| **输入载荷与配置大小** | 访客请求体解析上限 `16 KiB`；回环 `POST /control/verify-token` 请求体上限 `4 KiB`；`-scenario` 自定义配置上限 `32 KiB`（`safejson` 拒绝符号链接、零 `null`、仅接受 `[a-z_]` 键名）；`ouroboros-bridge` 单评估源文件读取上限 `16 MiB`。 | 抵御超大请求体/文件 OOM 与畸形配置注入。 |
| **战役与状态内存** | `-campaigns` 默认 `256`（范围 `1..4096`），配 `-idle`（默认 `900s`）与 `-lifetime`（默认 `7200s`）过期清理，满载时优先清理过期项并 LRU 淘汰最久未固定空闲战役；每战役 `workers <= 64`、`issuedTokens <= 256`、`mutations` LRU/Ring `<= 256`。 | 杜绝海量随机来源或无限深度变异导致的内存泄漏；无写配额 `429` 中断。 |
| **事件与信号缓冲** | `-events` 内存事件环默认 `2048`（范围 `64..16384`）；`SignalLimit = 512`。 | 固定遥测内存占用，旧记录按环覆盖并统计 `overwritten`。 |
| **两阶段锁外 Tarpit 抖动** | `-delay-min`（`0..10s`）与 `-delay-max`（`delay-min..15s`）在释放 `Store.mu` 及战役 `serial` 锁之后按深度两阶段执行，并监听 `r.Context().Done()` 即时退出。 | 慢速延迟与客户端中途断连绝不阻塞全局引擎锁或其它战役。 |
| **非阻塞异步遥测与签名 Webhook v2** | `-log`（支持 `-log-format jsonl|ocsf`，OCSF `class_uid: 2004`）通道容量 `1024`；`-webhook` 通道容量 `256`、单次请求超时 `3s`、退出优雅排空 `2s`，支持 `-webhook-secret` 计算 `X-Ouroboros-Signature-256` HMAC-SHA256 防篡改签名（绝不在日志或控制台回显密钥明文）。队列溢出时丢弃最新项并累加 `total.log_dropped` / `total.webhook_dropped` / `total.webhook_errors`。 | 磁盘 I/O 抖动或下游 SOAR 故障绝不拖垮诱捕响应；防止内网伪造或篡改告警。 |

> [!NOTE]
> 应用层有界缓存不能替代基础设施级资源隔离。生产环境仍应结合 `systemd`（`MemoryMax` / `CPUQuota`）或容器 cgroup 限制进程总内存、CPU 与网络带宽配额。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨 Worker 关联与实时联动封禁，Ouroboros 会记录攻击来源 IP、`User-Agent`、请求方法、路径、查询串、截断清理后的请求载荷样本（`<= 512 B`）及 HoneyToken 签发/兑换谱系。
- **授权部署与数据保护**：仅在您拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 落盘文件默认以 `0600` 权限创建（仅属主可读写）；请将 JSONL/OCSF 日志、Webhook 告警与离线导出报告视作安全事件敏感数据妥善保管与定期脱敏归档。
- **不可信载荷处理**：捕获的 `user_agent`、`path`、`query` 与 `payload_sample` 来自真实潜在攻击者，可能包含注入尝试字符串。下游 SIEM、SOAR 剧本或可视化报表在消费时必须遵循最小权限与输出转义原则，切勿直接拼接到 Shell 命令或非参数化查询中。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕与预渗透策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现以下高风险安全问题：

- 观测台回环约束或 Bearer / CSP / Same-Origin 鉴权绕过；
- 诱捕面（含 `/mcp`）或 `ouroboros-bridge` 触发未预期外连（非 `-webhook` 配置目标）、命令执行、XSS 反射或响应头注入；
- HoneyToken 或 Signed Webhook v2 签名验证缺陷；
- 可绕过有界内存限制导致进程 OOM 或死锁的 DoS 向量。

请**勿**在公开 Issue 或公共讨论区披露细节，也切勿附上真实观测台密钥、Webhook 签名密钥、生产网络拓扑或未脱敏的攻击捕获日志。请通过项目维护者指定的私密安全通道（如仓库 GitHub Security Advisories）提交报告，并在报告中提供：

1. `./ouroboros version`（及涉及组件 `ouroboros-bridge version` / `ouroboros-sim version`）输出与运行平台信息；
2. 脱敏后的启动参数与自定义场景配置摘要（如有）；
3. 最小化复现步骤与预期/实际行为对比。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [Bridge 策略编译器与 Sim 回归指南](docs/bridge.md)
- [产品需求文档（PRD）](docs/prd.md)
- [ARTEX 类自主进攻 Agent 威胁模型](docs/threat-model-artex.md)
- [系统架构与并发/遥测契约](docs/architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](docs/deception-design.md)
- [构建、配置与生产部署指南](docs/deployment.md)
- [主动防御验证与评估体系](docs/evaluation.md)
- [核心技术创新总纲](docs/innovations/README.md)
- [全景技术调研百科](docs/landscape/README.md)
