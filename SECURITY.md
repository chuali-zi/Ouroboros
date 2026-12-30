# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v3.0.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐、离线 API 场景编译器、Fail-Open 影子分流边缘代理、预渗透动态防御编译器与 CI 回归验证平台（含 `ouroboros` `v3.0.0`、`ouroboros-edge` `v3.0.0`、`ouroboros-forge` `v3.0.0`、`ouroboros-sim` `v3.0.0` 及兼容的 `ouroboros-bridge` `v2.0.0` 共 **5 枚纯 Go 1.22 零依赖二进制**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：在对外呈现高仿真多协议与云原生企业基础设施欺骗面并输出标准原生入侵遥测的同时，在执行面维持零副作用与强沙箱边界，确保蜜罐与边缘代理节点本身不会演变为新的生产攻击跳板或业务单点故障。

---

## 1. 欺骗面、编译器与边缘代理安全不变量（无真实后端 / 无命令执行 / 绝不反击）

- **零真实业务后端与零生产凭据**：默认画像 **Helios Cloud Ops** 及所有自定义场景（包括由 `ouroboros-forge` 从 OpenAPI/Swagger/路由清单编译或由 `ouroboros-bridge` 从预渗透报告编译的 `scenario.json`，全路由零 `helios` / `hl_sid` / `HLIA` / `ouroboros` 泄露）中的服务、节点、密钥、备份清单与发布对象均由 `internal/scene` 在内存中依据配置种子与 `SHA-256` 确定性合成。进程不连接任何真实数据库、真实 KMS、真实云厂商 API 或真实业务数据存储。
- **云元数据（IMDS）与 Kubernetes API 诱捕面零宿主机/云上访问边界（v3.0.0）**：`internal/site/cloud.go` 暴露的 `/latest/meta-data/...`（签发 `ChannelCloudMeta = 14`）、`/api/v1/namespaces/{ns}/secrets`（签发 `ChannelK8sAPI = 15`）与 `/apis/apps/v1/namespaces/{ns}/deployments` **完全在内存中由 `w.CloudMeta(...)` 与 `w.BaseServices(...)` 确定性合成**；**绝不**向宿主机 `169.254.169.254`、云厂商 STS/IAM、真实 Kubernetes API Server 或容器内 `/var/run/secrets/kubernetes.io/serviceaccount` 发起任何网络访问或文件读取。响应绝不回显 `{role}` 路径段，且对非法 DNS-1123 `{ns}` 返回不反射输入的 `400` K8s `Status` JSON。
- **零命令执行与零动态脚本解释**：全部 5 枚二进制（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）**全程严禁导入或调用 `os/exec`**，不调用宿主机 Shell、不提供真实 SSH 用户认证/PTY/命令执行、不提供文件上传落地接口、不加载动态插件，也不包含运行时 LLM 推理调用（天然免疫针对防御侧模型的 Prompt Injection 反控）。
- **纯内存 `DiagWorkflow` 封闭边界**：`POST .../nodes/{id}/diag` 仅接受 5 项封闭白名单诊断配置（`health_check`、`env_audit`、`net_mesh`、`vault_seal`、`runtime_check`），`GET .../jobs/{id}` 仅返回 OpSec 洁净的合成遥测行（零输入反射、零系统调用），`GET .../deployments/{id}/logs` 严格吐出 4 帧确定性 SSE + `data: [DONE]` 后立即结束。
- **绝不实施反击（No Hack-Back）**：除运维人员显式配置的 `-webhook` 告警及 `ouroboros-edge` 显式指定的 `-origin` / `-decoy` / `-console` 上游外，Ouroboros 绝不向攻击者或外部网络发起任何主动探测、回连或攻击性载荷投放。
- **零原样回显与输入净化**：访客 HTTP 请求体解析受限于 `16 KiB`（GraphQL 查询体额外收紧至 **`8 KiB`** 且零 `regexp`）；`OrgMesh` `NormalizeVHost` 剥离端口、转小写、拒绝控制字符并截断至 `96 B`；不向 HTML、K8s/IMDS 或响应头原样反射未转义用户输入；遥测 `user_agent`、`path`、`query` 截断至 `256 B`，`payload_sample` 截断至 `512 B` 并剥离控制字符。
- **15 通道多形态与纪元轮转 HoneyToken 严格作用域隔离**：所有 4 形态（`bearer`、`jwt`、`api_key`、`cookie`）与 15 通道（含 `14=cloud_meta`、`15=k8s_api`）诱饵令牌均锚定本进程 32 字节随机 `instanceSecret`，仅在本实例内具备状态意义，进程重启即失效。运维人员严禁在自定义 `-scenario`、`ouroboros-forge` 输入规格或预渗透源文件中保留真实生产凭据明文。

---

## 2. 网络物理隔离与暴露面边界

Ouroboros v3.0.0 在代码层将**对外 HTTP 诱捕面**、**可选 SSH HASSH 诱捕面**、**对内回环观测/核验/SSE/STIX 面**以及 **`ouroboros-edge` 数据面/管理面**强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP 多协议与云原生诱捕面（Decoy Surface）** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | 支持数字 `IP:port` 或 `:port`；`StrictAuthority = false`，容忍任意 `Host` 头以支持 `OrgMesh` 并消除蜜罐指纹。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`；宿主机出站默认拒绝（Default Deny），仅放行显式 `-webhook` 目标。 |
| **SSH HASSH 诱捕面（SSH Decoy）** | `ouroboros serve -ssh-listen`（默认 `""` **关闭**） | 纯 Go RFC 4253 TCP 监听；`DefaultMaxConns = 64`（钳制 `1..512`）、`MaxBannerBytes = 255 B`、`MaxPacketBytes = 8 KiB`、`DefaultReadTimeout = 5s`；**零真实认证、零 Shell、零 `os/exec`**。 | 仅在需要采集横向 SSH 指纹时显式启用，隔离于蜜网 VLAN / DMZ，绝勿与运维管理 SSH（22 端口）混用。 |
| **回环观测、核验、SSE 判别与 STIX 导出面（Observer Console）** | `ouroboros serve -console`（默认 `127.0.0.1:8081`，可设为 `off`） | 通过 `server.Local` 强制仅允许回环地址（loopback-only）绑定；`StrictAuthority = true`；连接槽上限 **`32`**（支持 16 路 SSE + UI/RPC）。 | **严禁**通过端口映射或公网代理直接暴露。远程运维或 TIP 采集应经 SSH 隧道或本机受控侧车（如 `ouroboros-edge`）访问；无人值守纯采集节点建议设为 `-console off`。 |
| **Fail-Open 影子分流边缘代理（Edge Proxy）** | `ouroboros-edge serve -listen`（默认 `127.0.0.1:8000`）与 `-admin`（默认 `off`） | 数据面经 `server.Listen` 绑定并静默转发 `origin` / `decoy`（**零 `X-Ouroboros-*` 头**，故障自动 Fail-Open 回源）；`-admin` 经 `server.Local` 强制回环独占暴露只读 `GET /edge/stats`。 | 将 `-console` 指向本机回环 Ouroboros 控制面并配合 `0600` `-key-file`；首次接入生产业务前先以 `-mode alert-only` 灰度验证。 |

---

## 3. 观测、核验、SSE 判别总线与 STIX 2.1 鉴权及 `-key-file` 约束

- **常时间 Bearer 鉴权（覆盖全部 6 个回环接口）**：所有回环控制面端点均强制校验 `Authorization: Bearer <key>`，内部使用常时间 `SHA-256` 摘要比对消除时序侧信道：
  1. `GET /control/snapshot`（零查询参数）；
  2. `GET /control/signals?after=<uint64>`；
  3. `GET /control/verdict?ip=<ip>`（严格限定单个 `netip.ParseAddr` 合法 IP 参数）；
  4. `POST /control/verify-token`（严格限定 `POST`、零查询参数、`<= 4096 B` JSON 正文）；
  5. `GET /control/export/stix21`（强制回环独占、限定 `GET`、零查询参数、弱 `ETag: W/"stix-..."`）；
  6. **`GET /control/verdicts/stream`（v3.0.0）**（强制回环独占、限定 `GET`、**禁止任何查询参数**否则返回 `400`、常时间 Bearer 鉴权、订阅上限 **`MaxVerdictSubscribers = 16`**、单订阅缓冲 **`VerdictSubscriberBufSize = 64`**；满载直接返回 **`503 Service Unavailable`** `{"error":"subscriber_limit_reached"}`；通过 `http.NewResponseController` 清除 15s `WriteTimeout`，并在 `SIGINT`/`SIGTERM` 时由 `Store.CloseVerdictStreams()` 立即解除阻塞）。
- **临时随机密钥与 `-key-file` `0600` 强校验（`ouroboros` & `ouroboros-edge` 共用规范）**：
  - `ouroboros serve` 未指定 `-key-file` 时生成一次性高熵随机密钥；持久化固定密钥须经 `-key-file <path>` 读取（`32..128` 字符 URL 安全串，通过 `boundedFile` 校验普通文件且**拒绝符号链接**，Unix 严格要求权限 **`0600`**）。
  - `ouroboros-edge serve` 只要配置 `-console != ""` 就**强制要求**指定 `-key-file`，同样校验属主独占 `0600` 普通文件且绝不在日志或错误消息中打印 `bearerKey` 明文。
  - 若 `ouroboros` 同时指定 `-console off` 与 `-key-file`，程序直接报错退出。
- **浏览器端防注入与跨站防护**：观测台实施严格 CSP（`script-src 'sha256-...'`）及 Same-Origin / `Sec-Fetch-Site` 检查，阻断跨站请求伪造与脚本注入。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

Ouroboros 使用来源 IP 与规范化 `User-Agent` 共同派生 `WorkerID = SHA-256(clientIP + "|" + normalizedUA)[:8]`：

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认均严格以 TCP `RemoteAddr` 作为客户端 IP，**完全忽略** `X-Forwarded-For` 与 `X-Real-IP`。直连公网暴露时必须保持默认 `false`。
- **受控反代模式（`-trust-proxy=true`）**：仅当服务位于受信任的 `ouroboros-edge` / Nginx / Envoy / 云 LB 之后且外部流量无法绕过反代直连诱捕端口时启用。当使用 `ouroboros-edge` 将影子流量转发至本机 `ouroboros`（`-listen 127.0.0.1:8080 -trust-proxy`）时，`ouroboros-edge` 自动将 `X-Forwarded-For` 与 `X-Real-IP` 清洗为可信 `clientIP`（绝不注入 `X-Ouroboros-*` 头）。
- **SSH 监听面说明**：`-ssh-listen` 直接取对端 TCP IP，不信任任何 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

Ouroboros v3.0.0 通过全栈确定性硬上界保障内存、连接数与业务可用性严格可控：

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **HTTP 连接与 SSE 控制面限流** | `limited` 连接槽监听器；Console 连接槽提升至 **`32`**；SSE `/control/verdicts/stream` 严格限定 **`16` 并发订阅 × `64` 缓冲槽**（满载返回 `503`，慢消费非阻塞丢弃最新事件，严禁在持有 `Store.mu`/`Campaign.serial` 时获取 `verdictHub.mu`）。 | 限制文件描述符耗尽，避免慢速 SSE 订阅者阻塞或死锁主引擎热路径。 |
| **SSH HASSH 诱捕器硬边界（`-ssh-listen`）** | `DefaultMaxConns = 64`（钳制 `1..512`）、`DefaultReadTimeout = 5s`、`MaxBannerBytes = 255 B`、`MaxPacketBytes = 8 KiB`；零认证/零 Shell/零 `os/exec`。 | 免疫畸形/超大 RFC 4253 二进制包 OOM/panic 与 SSH 连接洪水攻击。 |
| **有界 GraphQL 解析器（零 `regexp`）** | `maxGraphQLBodyBytes = 8 KiB`、`maxGraphQLDepth = 6`、`maxGraphQLSelections = 32`、`maxGraphQLAliases = 16`、`maxGraphQLTokens = 1024`。 | 杜绝 ReDoS、深嵌套查询爆炸与 Alias/Batching 放大 DoS。 |
| **纯内存 `DiagWorkflow` 与云 IMDS/K8s 边界** | `DiagWorkflow` 复用 256 槽 `mutationLRU`、封闭 5 项白名单、4 帧 SSE 即结束；IMDS/K8s 仅允许 `GET`/`HEAD`（其他返回 `405`），严格校验 `{role}`（`1..64` `[A-Za-z0-9._-]`）与 `{ns}`（DNS-1123 `1..63`），零外部访问与零输入反射。 | 杜绝无限长流、外部命令执行、SSRF 穿透与错误响应反射注入。 |
| **输入载荷与离线编译器上界** | HTTP 访客请求体 `16 KiB`；`/control/verify-token` `4 KiB`；`-scenario` `32 KiB`（`safejson` 拒绝对符号链接、零 `null`、`[a-z_]` 键名）；`ouroboros-bridge` 单源 `16 MiB`；**`ouroboros-forge` 单输入 `4 MiB`（`MaxInputBytes`）、`MaxEndpoints = 512`、`MaxLuresCap = 32`、原子 `O_EXCL` `0644` 输出并经 `scene.Compile()` `<= 32 KiB` 强检**。 | 抵御超大 OpenAPI/Swagger/渗透报告解析 OOM、符号链接劫持与畸形配置注入。 |
| **`ouroboros-edge` Fail-Open 与策略上界（v3.0.0）** | **策略文件上限 `MaxPolicyBytes = 8 MiB`**（`Lstat`/`SameFile` 拒绝符号链接，RE2 正则 `ExploitPattern <= 512 B` 启动即 Fail-Fast 免疫 ReDoS）；`VerdictCache`（`60s` / `4096` 槽）；300s 滑动窗口 `Breaker`（默认 `-max-divert-ips 50` 超限自动熔断 Fail-Open 回源）；Console RPC 硬超时 **`50ms`** Fail-Open；影子转发缓冲 `<= 64 KiB` 请求体支持 Decoy 故障时无损重放回源 `origin`。 | 即使遭遇规则误配、Console 超时/宕机或 Decoy 不可达，生产业务仍保持 100% Fail-Open 可用性。 |
| **战役、`OrgMesh`、`EpochWindow` 与 `CampaignMeter`** | `-campaigns` 默认 `256`（`1..4096`），每战役 `workers <= 64`、`issuedTokens <= 256`、`mutations <= 256`、`vhosts <= 16`；`EpochWindow` 固定 `[6]EpochSlot` 无锁原子指针；`CampaignMeter` 纯值嵌入 + `[24]uint32` 环零额外堆分配。 | 杜绝随机虚拟主机、纪元轮转或成本计量导致内存无界膨胀与写配额 `429`。 |
| **非阻塞异步遥测与签名 Webhook v2** | `-log`（`jsonl` / OCSF `2004` `v3.0.0`）通道 `1024`；`-webhook` 通道 `256`、超时 `3s`、优雅排空 `2s`，支持 `-webhook-secret` 计算 `X-Ouroboros-Signature-256`。 | 下游磁盘或 SOAR 故障绝不拖垮诱捕响应。 |

### 原生 Go Fuzzing 持续安全验证（7 个核心模糊目标）

v3.0.0 在所有解析不可信外部输入的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 常规执行，CI 可按需扩展 `-fuzztime`）：

- **令牌与封闭配置解析（`internal/scene/fuzz_test.go`）**：`FuzzExtractRawToken`、`FuzzVerifyAnyToken`、`FuzzCompileScenario`
- **有界 GraphQL 解析器（`internal/site/fuzz_test.go`）**：`FuzzGraphQLParser`
- **RFC 4253 二进制 SSH 解包与 HASSH（`internal/sshdecoy/fuzz_test.go`）**：`FuzzSSHReadPacketAndHASSH`
- **OpenAPI / Swagger / 路由离线编译（`internal/forge/fuzz_test.go`）**：`FuzzForgeParseAuto`
- **边缘代理策略加载与 RE2 编译（`internal/edge/fuzz_test.go`）**：`FuzzEdgePolicyLoad`

> [!NOTE]
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `systemd`（`MemoryMax` / `CPUQuota`）或容器 cgroup 限制进程总内存、CPU 与网络带宽配额。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联与边缘实时分流，Ouroboros 会记录攻击来源 IP、`User-Agent`、规范化虚拟主机 `vhost`、请求方法/路径/查询串、截断清理后的请求载荷样本（`<= 512 B`）、SSH 客户端 Banner 与 HASSH 指纹、纪元滞后 `epoch_lag` 及 15 通道 HoneyToken 签发/兑换谱系。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 落盘文件默认以 `0600` 权限创建；请将 JSONL/OCSF 日志、Webhook 告警、SSE 裁决流、STIX 2.1 Bundle 与离线报告视作敏感安全数据妥善保管。
- **不可信载荷处理**：捕获的 `user_agent`、`vhost`、`path`、`query`、`payload_sample` 及 SSH `ClientBanner` 来自不可信来源，下游 SIEM、SOAR、MISP/OpenCTI 或报表消费时必须遵循最小权限与输出转义原则。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现以下高风险安全问题：

- 观测台回环约束或 Bearer / CSP / Same-Origin 鉴权绕过（含 `/control/export/stix21` 与 `/control/verdicts/stream`）；
- 诱捕面（含 `/mcp`、`/graphql`、`DiagWorkflow`、云 IMDS/K8s、`-ssh-listen`）、`ouroboros-edge`、`ouroboros-forge` 或 `ouroboros-bridge` 触发未预期外连、宿主机元数据/文件读取、命令执行、XSS 反射、响应头注入或解析 panic；
- HoneyToken、`EpochWindow`、Signed Webhook v2 或 `ouroboros-edge` Fail-Open/熔断隔离缺陷；
- 可绕过有界内存/解析深度/订阅者上限导致进程 OOM 或死锁的 DoS 向量。

请**勿**在公开 Issue 或公共讨论区披露细节，也切勿附上真实观测台密钥、Webhook 签名密钥、生产网络拓扑或未脱敏的攻击捕获日志。请通过项目维护者指定的私密安全通道（如仓库 GitHub Security Advisories）提交报告，并提供：

1. `./ouroboros version`（及涉及的 `ouroboros-edge` / `ouroboros-forge` / `ouroboros-bridge` / `ouroboros-sim` 版本）输出与运行平台信息；
2. 脱敏后的启动参数与自定义场景/策略配置摘要；
3. 最小化复现步骤与预期/实际行为对比。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [离线 OpenAPI / Swagger 场景编译器指南（ouroboros-forge）](docs/forge.md)
- [Fail-Open 影子分流边缘代理指南（ouroboros-edge）](docs/edge-proxy.md)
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
