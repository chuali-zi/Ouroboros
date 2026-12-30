# 安全边界、架构隔离与合规声明

Ouroboros（衔尾蛇）v4.0.0 是一套面向自主进攻型 AI Agent（如 ARTEX 类多 Agent 框架）的多协议动态目标主动防御循环蜜罐、多节点 HMAC 威胁裁决联邦网、认知摩擦自适应与合成内部 AI 网关 / 企业 RAG 诱捕面、离线全链路取证与 MITRE ATT&CK 映射引擎、跨协议数据面与外带 DNS 金丝雀诱捕（Redis RESP2/RESP3、PostgreSQL v3.0 Wire 与 RFC 1035 UDP DNS）、深度 Git/S3 循环迷宫、离线 API 场景编译器、零停机原子热重载 Fail-Open 影子分流边缘代理、预渗透动态防御编译器、Console UI v4.0 与 SOC Sigma/IOC 导出平台、原生 OpenMetrics 可观测性与 CI 回归验证平台（全部 **5 枚纯 Go 1.22 零依赖二进制**统一为 **`v4.0.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`，全仓 **22/22 有测试覆盖 Go 包**）。其安全设计遵循**“主动欺骗诱捕、被动安全执行、严格网络隔离、有界资源防护”**四项核心原则：在对外呈现高仿真多协议、合成 AI 网关/RAG、数据面、带外 DNS 与云原生企业基础设施欺骗面并实现跨节点 HMAC 裁决联防的同时，在执行面维持零副作用与强沙箱边界，确保蜜罐、联邦节点与边缘代理本身不会演变为新的生产攻击跳板、广播风暴源、DNS 反射放大源或业务单点故障。

---

## 1. 欺骗面、联邦网、离线取证、协议诱捕器与边缘代理安全不变量（无真实后端 / 无命令执行 / 绝不反击）

- **零真实业务后端、零真实 LLM 推理与零生产凭据**：默认画像 **Helios Cloud Ops**、4 套行业预设（`config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json`）及所有自定义场景（包括由 `ouroboros-forge` 或 `ouroboros-bridge` 编译的 `scenario.json`，全路由及 AI 网关/RAG、Redis/PostgreSQL/UDP DNS/Git/S3 输出零 `helios` / `hl_sid` / `HLIA` / `ouroboros` / `hlk` 泄露）中的服务、节点、密钥、AI 模型/RAG 命中文档、Redis 键空间、PostgreSQL 表行、DNS 记录、Git OID、S3 备份清单与发布对象均由 `internal/scene` 及各诱捕器在内存中依据配置种子与 `SHA-256` 确定性合成。进程不连接任何真实数据库、真实 Redis、上游递归 DNS、对象存储、Git 仓库、KMS、云厂商 API 或真实大模型推理服务。
- **合成内部 AI 网关 / 企业 RAG 零推理零反射边界（v4.0.0 新增）**：`internal/site/ai_gateway.go`（5 条路由：`/v1/models`、`/v1/chat/completions`、`/v1/files`、`/api/v1/rag/collections`、`/api/v1/rag/search`）强制执行 `<= 32 KiB` 请求体硬上限（超限返回 `413`），**绝不调用任何真实 LLM、绝不将攻击者 Prompt 或搜索查询反射回响应体**（`model` 与 `collection` 仅允许命中规范世界白名单否则回退默认值），天然免疫防御侧 Prompt Injection 反控与 DoW 推理算力耗尽。
- **多节点 HMAC 威胁裁决联邦防伪造、防重放与防广播风暴边界（v4.0.0 新增）**：`internal/federation` 为纯 Go 1.22 标准库无环叶包（零 `internal/*` 与 `os/exec` 导入）；共享密钥由 `LoadKeyFile` 严格执行 `os.Lstat` 拒符号链接、`mode & 0177 == 0`（仅允许 `0600`/`0400`）普通文件、`os.SameFile` 防 TOCTOU 与 `32..128 B` 校验且永不回显日志；入站 `POST /federation/ingest` 强制 `<= 256 KiB`、`X-Ouroboros-Fed-Sig: sha256=<hex>` 恒定时间 `hmac.Equal` 验签、`±5m` 时间窗 + 4096 槽 Nonce Ring 重放防护（`409`）、8192 条 / 10m TTL 有界合并表；出站推送禁用 HTTP 重定向（`http.ErrUseLastResponse`），并由 `Store` 与 `Hub` 双重阻止远端裁决二次转发或自回环，彻底杜绝跨节点广播风暴。
- **离线全链路取证引擎安全边界（v4.0.0 新增）**：`internal/forensics` 为纯 Go 1.22 标准库无环叶包（零 `internal/*`、`os/exec`、`time.Now()`）；`AnalyzeFile` 严格执行 `os.Lstat` + `os.SameFile` 拒绝符号链接与非普通文件，`ouroboros forensics -out` 经 `atomicWriteFile` 拒绝覆盖符号链接或目录；流式解析严守 `256 KiB/行`、`256 MiB` 输入总上限、`4096` 战役上界、`8192` IOC 上界与 `256` 单战役时间线上界；Markdown/Sigma YAML/IOC CSV 渲染器分别执行表格/HTML 控制字符净化、`yamlQuote` 严格双引号转义与 OWASP 公式注入中和。
- **纯 Go RFC 1035 UDP DNS 反放大与零依赖边界**：`internal/dnsdecoy` **严禁导入 `internal/engine`、`regexp`、`os/exec` 或任何第三方包**；强制限制 UDP 报文 `12 <= len(pkt) <= 512` 且响应恒 `<= MaxResponseBytes (512)`；非标准/响应包（`QR=1`）/超长/超频包**静默丢弃（0 字节）**，畸形 QNAME/指针环/截断包仅回固定 **12 字节 `FORMERR`**（`<= len(req)`），`ANY`/`AXFR`/`IXFR` 恒返 **`NOTIMP`**（0 Answer）；压缩指针使用栈上 `[8]uint64` 位图 + `MaxCompressionJumps = 16` 零堆分配防环；内建非阻塞并发信号量（`64`，钳制 `1..512`）与有界 4096 桶 LRU 每 IP 令牌桶；合成 `A`/`AAAA` 严格限定 RFC 5737 `198.51.100.0/24`、RFC 1918 `10.240.0.0/16` 与 RFC 3849 `2001:db8::/32`，永不引导攻击流量指向公网第三方。
- **深度 Git 侦察与循环 S3 XML 迷宫防穿越边界**：`internal/site/labyrinth.go` 全部路由仅放行 `GET`/`HEAD`（其余返回 `405` + `Allow: GET, HEAD`），绝不访问宿主机文件系统或真实 Git/S3 后端；`hasRawPathTraversal` 对 `Path`/`RawPath`/`RequestURI` 拦截 `..`、`%2e`、`%5c`、`\`、`%00`、`\x00`；`validS3Bucket`/`validS3Key` 与有界游标 `parseS3ContinuationCursor`（`<= 128 B`、`<= 1_000_000` 页、SHA-256 标签校验）对一切非法输入均返回零反射标准 XML 错误。
- **Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕边界**：`internal/redisdecoy` 与 `internal/pgdecoy` **严禁导入 `internal/engine`**、零第三方驱动、零 `regexp`、零 `os/exec`；Redis 诱捕器在分配任何缓冲前强制校验帧长度与参数上限，永不落地 RDB/AOF 文件；PostgreSQL 诱捕器采用纯词法零正则 SQL 路由，对全部写操作强制返回 `SQLSTATE 42501` 拒绝且不持久化任何状态。
- **云元数据（IMDS）与 Kubernetes API 诱捕面零宿主机/云上访问边界**：`internal/site/cloud.go` 暴露的 `/latest/meta-data/...`（签发 `ChannelCloudMeta = 14`）、`/api/v1/namespaces/{ns}/secrets`（签发 `ChannelK8sAPI = 15`，并在 `items[1].data` 追加 Base64 `redis_url`/`database_url`）与 `/apis/apps/v1/namespaces/{ns}/deployments` **完全在内存中由 `w.CloudMeta(...)` 与 `w.BaseServices(...)` 确定性合成**；**绝不**访问 `169.254.169.254`、云 STS/IAM、真实 Kubernetes API Server 或 `/var/run/secrets/kubernetes.io/serviceaccount`。
- **零命令执行与零动态脚本解释**：全部 5 枚二进制（`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）**全程严禁导入或调用 `os/exec`**，不调用宿主机 Shell、不提供真实 SSH 用户认证/PTY/命令执行、不提供文件上传落地接口、不加载动态插件，也不包含运行时 LLM 推理调用。
- **纯内存 `DiagWorkflow` 封闭边界**：`POST .../nodes/{id}/diag` 仅接受 5 项封闭白名单诊断配置（`health_check`、`env_audit`、`net_mesh`、`vault_seal`、`runtime_check`），`GET .../jobs/{id}` 仅返回 OpSec 洁净的合成遥测行，`GET .../deployments/{id}/logs` 严格吐出 4 帧确定性 SSE + `data: [DONE]` 后立即结束。
- **绝不实施反击（No Hack-Back）**：除运维人员显式配置的 `-webhook` 告警、`-fed-peers` 集群联邦对等节点及 `ouroboros-edge` 显式指定的 `-origin` / `-decoy` / `-console` 上游外，Ouroboros 绝不向攻击者或外部网络发起任何主动探测、回连或攻击性载荷投放。
- **零原样回显、YAML/CSV 防注入与输入净化**：访客 HTTP 请求体解析受限于 `32 KiB`（`maxBodyParseBytes = 32 << 10`，AI 网关超限精确返回 `413`；GraphQL 保持 `<= 8 KiB` 零 `regexp`）；Redis/PG 帧编码器自动剥离 `\r`/`\n`/`\x00`；Sigma v2 导出器（在线与离线取证）通过 `yamlQuote` 对全部字符串严格双引号转义杜绝 YAML 键/锚点注入；IOC CSV 导出器通过 `neutralizeCSVFormula` 对首字符为 `=`、`+`、`-`、`@`、`\t`、`\r` 的单元格前置单引号 `'` 防御 OWASP 表格公式注入；`OrgMesh` `NormalizeVHost` 截断至 `96 B`；遥测 `user_agent`/`path`/`query` 截断至 `256 B`，`payload_sample` 截断至 `512 B` 并剥离控制字符。
- **21 通道多形态与纪元轮转 HoneyToken 严格作用域隔离**：所有 4 形态（`bearer`、`jwt`、`api_key`、`cookie`）与 **21 通道**（`1..21`，保留 `ChannelGit = 2` 并涵盖 `14=cloud_meta`、`15=k8s_api`、`16=redis`、`17=postgres`、`18=dns`、`19=object_store`、`20=git_commit`、**`21=ai_gateway`**）诱饵令牌均锚定本进程 32 字节随机 `instanceSecret`，进程重启即失效。运维人员严禁在自定义配置中保留真实生产凭据明文。

---

## 2. 网络物理隔离、容器/K8s/systemd 硬化与暴露面边界

Ouroboros v4.0.0 在代码层将**对外 HTTP/AI 网关/迷宫诱捕面**、**可选 SSH / Redis / PostgreSQL / UDP DNS 协议诱捕面**、**可选多节点 HMAC 联邦入站面**、**对内回环观测/核验/SSE/SOC 导出/OpenMetrics 面**以及 **`ouroboros-edge` 数据面/回环管理面**强制拆分为独立监听器：

| 监听面 | 参数与默认值 | 绑定约束与安全特性 | 安全部署边界 |
|---|---|---|---|
| **HTTP 多协议、AI 网关/RAG、云原生与 Git/S3 迷宫诱捕面** | `ouroboros serve -listen`（默认 `127.0.0.1:8080`） | 支持数字 `IP:port` 或 `:port`；`StrictAuthority = false`，容忍任意 `Host` 头以支持 `OrgMesh` 并消除蜜罐指纹；请求体解析上限 `32 KiB`。 | 部署于独立 DMZ / 隔离蜜网 VLAN 或位于 `ouroboros-edge` 后方仅监听 `127.0.0.1:8080`；宿主机出站默认拒绝，仅放行显式 `-webhook` / `-fed-peers` 目标。 |
| **SSH HASSH 诱捕面** | `ouroboros serve -ssh-listen`（默认 `""` **关闭**） | 纯 Go RFC 4253 TCP 监听；`DefaultMaxConns = 64`（`1..512`）、`MaxBannerBytes = 255 B`、`MaxPacketBytes = 8 KiB`、`DefaultReadTimeout = 5s`；零认证/零 Shell/零 `os/exec`。 | 隔离于蜜网 VLAN / DMZ，绝勿与运维管理 SSH（22 端口）混用。 |
| **Redis RESP2/RESP3 诱捕面** | `ouroboros serve -redis-listen`（默认 `""` **关闭**） | 纯 Go TCP 监听；`DefaultMaxConns = 64`（`1..512`）、`IdleTimeout = 15s`、`ConnMaxDuration = 60s`、`MaxCommands = 128`（`1..1024`）、`MaxTotalCommandBytes = 32 KiB`。 | 仅在蜜网 VLAN / DMZ 隔离部署，绝勿与真实生产 Redis 混用端口。 |
| **PostgreSQL v3.0 诱捕面** | `ouroboros serve -pg-listen`（默认 `""` **关闭**） | 纯 Go TCP 监听；`DefaultMaxConns = 64`（`1..512`）、`IdleTimeout = 15s`、`ConnMaxDuration = 60s`、`MaxQueries = 64`（`1..512`）、`MaxStartupBytes = 8 KiB`、`MaxMessageBytes = 32 KiB`；写操作恒返 `42501`。 | 仅在蜜网 VLAN / DMZ 隔离部署，绝勿与真实数据库混用端口。 |
| **UDP DNS 外带金丝雀诱捕面** | `ouroboros serve -dns-listen`（默认 `""` **关闭**） | 纯 Go RFC 1035 UDP 监听（`listenUDP` 强检数值 `IP:port`/`:port`）；`MaxPacketBytes = MaxResponseBytes = 512`、栈位图防环、`ANY`/`AXFR`/`IXFR` 返 `NOTIMP`、每 IP 令牌桶（30/s, 突发 60, 4096 桶）、`MaxConcurrent = 64`。 | 隔离于蜜网 VLAN / 专用委派子域（如 `*.oast.<domain>` 委派至 `5353/udp`），勿暴露为公网开放递归解析器。 |
| **多节点 HMAC 联邦入站面（v4.0.0）** | `ouroboros serve -fed-listen`（默认 `""` **关闭**） | 经 `server.Listen` 独立监听（连接槽 `32`），仅开放 `POST /federation/ingest`；强制 `0600` `-fed-key-file`、恒定时间 HMAC-SHA256 验签、`<= 256 KiB`、`±5m` + 4096 Nonce Ring 重放防护与双重防广播风暴。 | **严禁暴露至公网**；仅在受信任私有 VPC/VPN 内网段或经 mTLS/HTTPS 内部网桥互联，防火墙限定白名单对等节点 IP。 |
| **回环观测、核验、SSE、SOC 导出与 OpenMetrics 面** | `ouroboros serve -console`（默认 `127.0.0.1:8081`，可设为 `off`） | 通过 `server.Local` 强制仅允许回环地址绑定；`StrictAuthority = true`；连接槽上限 **`32`**（覆盖 16 路 SSE + Console UI v4.0 / RPC / SOC 导出 / Prometheus 抓取）。 | **严禁**通过端口映射、Kubernetes Service 或公网代理直接暴露。远程采集须经 SSH 隧道或共享回环侧车；无人值守纯采集节点建议设为 `-console off`。 |
| **Fail-Open 影子分流边缘代理** | `ouroboros-edge serve -listen`（默认 `127.0.0.1:8000`）与 `-admin`（默认 `off`） | 数据面经 `server.Listen` 绑定并静默转发 `origin` / `decoy`（**零 `X-Ouroboros-*` 头**，故障自动 Fail-Open 回源，`atomic.Pointer[Policy]` 零停机热重载）；`-admin` 经 `server.Local` + `StrictAuthority = true` 回环独占暴露 `GET /edge/stats`、`GET /edge/metrics` 与 `POST /edge/reload`。 | 将 `-console` 指向本机回环控制面并配 `0600` `-key-file`；绝不向外部网络暴露 `-admin` 端口；首次接入生产前先用 `-mode alert-only` 灰度验证。 |

### 容器、`systemd` 与 Kubernetes Pod Security `restricted` 硬化边界（`deploy/`）

`deploy/` 生产编排套件在基础设施层全面落实最小权限隔离（详见 [可观测性与生产部署手册](docs/observability-and-deploy.md)）：

- **容器与 Docker Compose（`deploy/Dockerfile`, `deploy/docker-compose.yml`）**：采用无 Shell 的 `gcr.io/distroless/static-debian12:nonroot` 镜像（`v4.0.0`），全服务强制 `user: "65532:65532"`、`read_only: true`、`cap_drop: [ALL]`、`security_opt: [no-new-privileges:true]`；`ouroboros-edge` 与 `prometheus` 经 `network_mode: "service:ouroboros"` 共享回环，使 `8081` / `8001` 永不对外映射（`6379`/`5432`/`5353/udp` 与可选联邦 `8444` 默认注释关闭，按需在私有网段启用）。
- **Linux `systemd`（`deploy/systemd/{ouroboros,ouroboros-edge}.service`）**：共享非特权用户 `ouroboros:ouroboros` 与 `UMask=0077`，强制启用 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、`PrivateDevices=yes`、`ProtectKernelTunables=yes`、`ProtectKernelModules=yes`、`ProtectControlGroups=yes`、`MemoryDenyWriteExecute=yes`、`CapabilityBoundingSet=`、`AmbientCapabilities=`、`SystemCallArchitectures=native`、`RestrictNamespaces=yes`、`LockPersonality=yes`、`RestrictSUIDSGID=yes`、`RestrictRealtime=yes`；`ouroboros-edge.service` 配 `ExecReload=/bin/kill -HUP $MAINPID` 实现零停机策略刷新。
- **Kubernetes Pod Security `restricted`（`deploy/k8s/`）**：命名空间开启 `pod-security.kubernetes.io/enforce: restricted`，Pod 设 `automountServiceAccountToken: false`、`runAsNonRoot: true`、`65532:65532`、`readOnlyRootFilesystem: true`、`capabilities.drop: ["ALL"]`、`seccompProfile.type: RuntimeDefault`；`scenario.json` 使用 `subPath` 挂载规避 `..data` 符号链接，`-key-file`（及可选 `-fed-key-file`）经 initContainer 写入 RAM `emptyDir` 并设 `0600`；`Service` 绝不暴露 `8081`/`8001`；`NetworkPolicy` 默认全拒绝并最小白名单放通。

---

## 3. 观测、核验、SSE、SOC 导出、OpenMetrics 鉴权、Console UI v4.0 CSP 与低基数红线

- **常时间 Bearer 鉴权（覆盖全部 10 个回环控制面接口）**：所有回环控制面端点均强制校验 `StrictAuthority`（`Host` 不匹配返回 `421`）、`Origin` / `Sec-Fetch-Site`（不符返回 `403`）以及单一 `Authorization: Bearer <key>` 恒定时间 SHA-256 摘要比对（不符返回 `401` + `WWW-Authenticate: Bearer realm="Ouroboros"`）：
  1. `GET /control/snapshot`（零查询参数）；
  2. `GET /control/signals?after=<uint64>`；
  3. `GET /control/verdict?ip=<ip>`（严格限定单个 `netip.ParseAddr` 合法 IP 参数，自动合并本地与活跃联邦裁决）；
  4. `POST /control/verify-token`（严格限定 `POST`、零查询参数、`<= 4096 B` JSON 正文，覆盖全 21 通道）；
  5. `GET /control/export/stix21`（回环独占、限定 `GET`、零查询参数、弱 `ETag: W/"stix-..."`，含 `"ai-gateway-decoy"` 标签）；
  6. `GET /control/export/sigma`（回环独占、限定 `GET`、零查询参数、严格 `yamlQuote` 转义、弱 `ETag: W/"sigma-..."` 与 `Content-Disposition: attachment; filename="ouroboros-sigma-rules.yml"`）；
  7. `GET /control/export/iocs.json`（回环独占、限定 `GET`、零查询参数、弱 `ETag: W/"iocs-json-..."` 与 `Content-Disposition: attachment; filename="ouroboros-iocs.json"`）；
  8. `GET /control/export/iocs.csv`（回环独占、限定 `GET`、零查询参数、OWASP 公式注入防护、弱 `ETag: W/"iocs-csv-..."` 与 `Content-Disposition: attachment; filename="ouroboros-iocs.csv"`）；
  9. `GET /control/verdicts/stream`（回环独占、限定 `GET`、禁止任何查询参数否则返回 `400`、常时间 Bearer 鉴权、`MaxVerdictSubscribers = 16` × `64` 缓冲槽，满载返回 `503`，同步推送本地与提级后的联邦裁决）；
  10. `GET /control/metrics`（原生 OpenMetrics，回环独占、限定 `GET`、严禁查询参数或请求体、输出 `text/plain; version=0.0.4; charset=utf-8` 与 `Cache-Control: private, no-store`，不设 `ETag`）。
- **Edge 回环管理面（`GET /edge/stats`, `GET /edge/metrics`, `POST /edge/reload`）**：均经 `server.Local` + `StrictAuthority: true` 保护，严格限制方法（`405` + `Allow`）、拒绝任何 query/body/`RawPath`/`IsAbs`（`400`）；`POST /edge/reload` 在未配 `-plan` 时返回 `409 Conflict`，策略校验失败返回 `400` 且保留旧策略在线。
- **OpenMetrics 低基数安全红线（`/control/metrics` 与 `/edge/metrics`，总计 62 族 / 68 序列）**：
  - `GET /control/metrics` 严格限定 **49 个指标族、55 条固定时间序列**（v4.0.0 末尾追加 `#46 ouroboros_ai_gateway_probes_total`、`#47 ouroboros_friction_tokens_inflated_total`、`#48 ouroboros_federation_verdicts_ingested_total`、`#49 ouroboros_federation_verdicts_active`；仅 `ouroboros_info{version,profile,scenario_version}` 与 `ouroboros_signals_total{rule}` 固定 7 规则枚举携带标签）；`GET /edge/metrics` 严格限定 **13 个指标族、13 条固定时间序列**（仅 `ouroboros_edge_info{version,mode}` 携带标签）。
  - 标签值统一执行 Prometheus 0.0.4 转义，**严禁**任何高基数或敏感标签（禁止 IP、`worker_id`、`campaign_id`、`token_id`、`origin_node_id`、`path`、`user_agent`、AI Prompt/RAG 查询、DNS `qname`、S3 key、Redis 键名、SQL 文本、Bearer 密钥、联邦共享密钥、Webhook 密钥与动态纪元前缀）。
- **临时随机密钥、`-key-file` 与 `-fed-key-file` `0600` 强校验**：未指定 `-key-file` 时生成一次性高熵随机密钥；持久化观测台密钥须为 `32..128` 字符 URL 安全串、`boundedFile` 拒绝符号链接且 Unix 权限严格 `mode & 0077 == 0`；联邦共享密钥经 `federation.LoadKeyFile` 强制 `Lstat` + `SameFile` + `mode & 0177 == 0`（`0600`/`0400`）与 `32..128 B` 校验且绝不打印明文。
- **Console UI v4.0 严格 CSP 与凭据不入 URL 防护**：`internal/console/{page.html,app.js,style.css}` 保持零外链 CDN、零内联事件处理器与严格 CSP（`default-src 'none'; connect-src 'self'; script-src 'sha256-...'`）；Live 模式通过 `fetch` `Authorization: Bearer` 头消费 SSE（含联邦徽标）与下载 STIX/Sigma/IOC，OpenMetrics 预览抽屉使用 `.textContent` 安全渲染，杜绝 DOM XSS。

---

## 4. 反向代理与源 IP 信任边界（`-trust-proxy`）

Ouroboros 使用来源 IP 与规范化 `User-Agent` 共同派生 `WorkerID = SHA-256(clientIP + "|" + normalizedUA)[:8]`：

- **默认安全策略（`-trust-proxy=false`）**：`ouroboros` 与 `ouroboros-edge` 默认均严格以 TCP `RemoteAddr` 作为客户端 IP，**完全忽略** `X-Forwarded-For` 与 `X-Real-IP`。直连公网暴露时必须保持默认 `false`。
- **受控反代模式（`-trust-proxy=true`）**：仅当服务位于受信任的 `ouroboros-edge` / Nginx / Envoy / 云 LB 之后且外部流量无法绕过反代直连诱捕端口时启用。`ouroboros-edge` 转发时自动清洗为可信 `clientIP` 且绝不注入 `X-Ouroboros-*` 头。
- **SSH / Redis / PostgreSQL / UDP DNS 监听面说明**：`-ssh-listen`、`-redis-listen`、`-pg-listen` 与 `-dns-listen` 均直接取对端网络套接字 IP（自动解包 IPv4-in-IPv6），不信任任何 HTTP 转发头。

---

## 5. 资源上界、Fail-Open 保障与原生 Go Fuzzing 抗 DoS 韧性

Ouroboros v4.0.0 通过全栈确定性硬上界保障内存、连接数与业务可用性严格可控：

| 保护层面 | 内置约束与默认上界 | 防护效果 |
|---|---|---|
| **HTTP 连接与 SSE 控制面限流** | `limited` 连接槽监听器；Console 连接槽 **`32`**；SSE `/control/verdicts/stream` 严格限定 **`16` 并发订阅 × `64` 缓冲槽**（满载返回 `503`，慢消费非阻塞丢弃计入 `ouroboros_verdict_stream_dropped_total`）。 | 限制文件描述符耗尽，避免慢速 SSE 订阅者阻塞或死锁主引擎热路径。 |
| **多节点 HMAC 联邦硬边界（`-fed-listen`, v4.0.0）** | 连接槽 `32`；入站正文 `<= 256 KiB`（`413`）；批大小 `1..64`；时间窗 `±5m` + `4096` 槽 Nonce Ring（`409`）；有界合并表 `8192` 条 / `10m` TTL；出站队列 `1024`（满丢弃不阻塞）；`MaxPeers = 32`；推送超时 `2s`、禁重定向。 | 免疫伪造信封、重放洪水、大载荷 OOM、表膨胀与集群广播风暴。 |
| **合成 AI 网关 / RAG 硬边界（v4.0.0）** | `maxBodyParseBytes = 32 KiB`（超限精确返 `413`）；零真实 LLM 推理；零用户输入反射（模型/集合严格规范白名单）；`ChannelAIGateway = 21` 幂等签发。 | 彻底杜绝 Prompt Injection 反控、反射 XSS 与防御侧 GPU/推理 DoW。 |
| **离线取证引擎硬边界（`ouroboros forensics`, v4.0.0）** | `MaxLineBytes = 256 KiB`（超长/坏行跳过记 `ParseErrors`）；`MaxInputBytes = 256 MiB`；`MaxCampaigns = 4096`；`MaxIOCs = 8192`；`MaxTimelinePerCampaign = 256`；`Lstat`+`SameFile` 禁符号链接读/写。 | 抵御超大归档日志 OOM、畸形行崩流、符号链接覆写与表格公式注入。 |
| **UDP DNS 外带诱捕器硬边界（`-dns-listen`）** | `MaxPacketBytes = MaxResponseBytes = 512`、`MaxCompressionJumps = 16` + 栈 `[8]uint64` 位图、`ANY`/`AXFR`/`IXFR` 返 `NOTIMP`、畸形查询仅回 12B `FORMERR`、非标/超频静默丢弃、非阻塞并发上限 `64` (`1..512`)、每 IP LRU 令牌桶 `30/s` / 突发 `60` / 最多 `4096` 桶、`WriteTimeout = 2s`。 | 免疫 DNS 反射放大、压缩指针死循环、伪造源 IP 洪水 OOM 与协程耗尽。 |
| **深度 Git 与循环 S3 XML 迷宫硬边界** | 仅允许 `GET`/`HEAD`；`hasRawPathTraversal` 拒 `..`/`%2e`/`%5c`/`\`/`%00`；`validS3Bucket` (`3..63 B`)、`validS3Key` (`<= 256 B`, `<= 8` 段)、`maxS3CursorBytes = 128`、`maxS3CursorPage = 1_000_000`，零输入反射。 | 杜绝路径穿越、畸形游标 OOM/XSS 反射与无限分配。 |
| **SSH / Redis / PostgreSQL 诱捕器硬边界** | 统一 `DefaultMaxConns = 64`（`1..512`）；SSH `MaxPacketBytes = 8 KiB`；Redis `MaxArgs = 64` / `MaxTotalCommandBytes = 32 KiB` / `MaxCommands = 128` / DP Glob `<= 256 B`；PG `MaxStartupBytes = 8 KiB` / `MaxMessageBytes = 32 KiB` / `MaxQueries = 64` / 写操作恒返 `42501`。 | 免疫二进制畸形帧 OOM、无限循环、CRLF/SQL 注入与 ReDoS。 |
| **有界 GraphQL 与 `DiagWorkflow` / 云 IMDS & K8s** | GraphQL 零 `regexp`（`<= 8 KiB`、深度 `<= 6`、选择集 `<= 32`、别名 `<= 16`、Token `<= 1024`）；`DiagWorkflow` 封闭 5 项白名单 + 4 帧 SSE；IMDS/K8s 仅 `GET`/`HEAD` 且零输入反射、零宿主机访问。 | 杜绝 ReDoS、深度查询放大、SSRF 穿透与无限长流。 |
| **输入载荷、离线编译器、`governance.json` 与 `preflight` 拒符号链接** | HTTP 请求体 `32 KiB`；`/control/verify-token` `4 KiB`；`-scenario` `32 KiB`；`ouroboros-bridge` 单源与 `governance.json` `<= 16 MiB`（`Lstat` + `SameFile` 拒绝符号链接）；`ouroboros-forge` 单输入 `4 MiB`、`MaxEndpoints = 512`、`MaxLuresCap = 32`。 | 抵御超大输入 OOM、符号链接劫持（TOCTOU）与畸形配置注入。 |
| **`ouroboros-edge` Fail-Open、原子热重载与策略上界** | 策略文件 `<= 8 MiB`（拒绝符号链接，RE2 `<= 512 B`）；`atomic.Pointer[Policy]` 热路径零锁 + `reloadMu` 防 ABA + 坏策略旧规则保活；`VerdictCache`（`60s` / `4096` 槽）；300s 零分配 `Breaker`（默认 `50` 唯一 IP）；`50ms` Console RPC 硬超时；`<= 64 KiB` 请求体无损回源重放。 | 即使热重载传入坏策略、Console 超时或 Decoy 宕机，生产业务仍保持 100% Fail-Open 可用性。 |
| **战役、`OrgMesh`、`EpochWindow`、`CampaignMeter` 与异步 Sink** | `-campaigns` 默认 `256`（`1..4096`），每战役 `workers <= 64`、`issuedTokens <= 256`、`mutations <= 256`、`vhosts <= 16`；`EpochWindow` 固定 `[6]EpochSlot`；OpenMetrics 严格锁死 `55`（Core）+ `13`（Edge）= **`68`** 条固定序列；`-log` 队列 `1024`、`-webhook` 队列 `256`（超时 `3s`）。 | 杜绝内存无界膨胀、TSDB 基数爆炸与下游拥塞拖垮诱捕面。 |

### 原生 Go Fuzzing 持续安全验证（全仓共 16 个 `func Fuzz*` 跨 12 个包）

v4.0.0 在所有解析不可信外部输入的关键边界均内置了 Go 1.22 原生模糊测试目标（种子语料库随 `go test -race ./...` 覆盖全部 22/22 有测包常规执行，CI 可按需扩展 `-fuzztime`）：

- **令牌与封闭配置解析（`internal/scene/fuzz_test.go`，3 个目标）**：`FuzzExtractRawToken`、`FuzzVerifyAnyToken`、`FuzzCompileScenario`
- **有界 GraphQL、S3 循环迷宫游标与合成 AI 网关（`internal/site/fuzz_test.go`，v4.0.0 +1，共 3 个目标）**：`FuzzGraphQLParser`、`FuzzS3ContinuationCursor`、**`FuzzAIGatewayRequest`**
- **多节点 HMAC 联邦信封解析与防重放（`internal/federation/fuzz_test.go`，v4.0.0 新增，1 个目标）**：**`FuzzFederationEnvelope`**
- **离线取证双格式 JSONL/OCSF 流式解析（`internal/forensics/fuzz_test.go`，v4.0.0 新增，1 个目标）**：**`FuzzForensicsIngest`**
- **RFC 1035 UDP DNS 线缆与防环解析（`internal/dnsdecoy/fuzz_test.go`，1 个目标）**：`FuzzDNSWirePacket`
- **RFC 4253 二进制 SSH 解包与 HASSH（`internal/sshdecoy/fuzz_test.go`，1 个目标）**：`FuzzSSHReadPacketAndHASSH`
- **Redis RESP2/RESP3 有界解析器（`internal/redisdecoy/fuzz_test.go`，1 个目标）**：`FuzzRedisRESPParser`
- **PostgreSQL v3.0 线缆解析与词法 SQL 状态机（`internal/pgdecoy/fuzz_test.go`，1 个目标）**：`FuzzPGWireProtocol`
- **OpenAPI / Swagger / 路由离线编译（`internal/forge/fuzz_test.go`，1 个目标）**：`FuzzForgeParseAuto`
- **边缘代理策略加载与 RE2 编译（`internal/edge/fuzz_test.go`，1 个目标）**：`FuzzEdgePolicyLoad`
- **预渗透报告编译、OpSec 净化与 Nginx 配平（`internal/bridge/fuzz_test.go`，1 个目标）**：`FuzzBridgeCompileBundle`
- **封闭 Schema JSON 解码器（`internal/safejson/decode_test.go`，1 个目标）**：`FuzzDecodeReview`

> [!NOTE]
> 应用层有界缓存与原生模糊测试不能替代基础设施级隔离。生产环境仍应结合 `deploy/systemd/`（`MemoryMax` / `CPUQuota` + 全部硬化指令）或 `deploy/k8s/`（Pod Security `restricted` + `NetworkPolicy` + 资源配额）限制进程总内存、CPU 与网络带宽。

---

## 6. 遥测数据敏感性与合规边界

- **明确的主动防御遥测范围**：为支撑蓝队溯源、跨协议关联、离线取证、多节点联防与边缘实时分流，Ouroboros 会记录攻击来源 IP、`User-Agent`（含 `redis-client/*`、`pg-client/*`、`dns-client/*`）、规范化虚拟主机 `vhost`、请求方法/路径/查询串、截断清理后的请求载荷样本（`<= 512 B`）、SSH Banner/HASSH、Redis 命令/敏感键、PostgreSQL 用户/库名/SQL 摘要/敏感表、DNS 查询 `qname`/`qtype`/`exfil_label`、AI 网关/RAG 路由与摩擦膨胀计数、纪元滞后 `epoch_lag` 及 **21 通道** HoneyToken 签发/兑换谱系。
- **授权部署与数据保护**：仅在拥有合法管理权限的 DMZ、蜜网、云环境或受控演练靶场中部署 Ouroboros。`-log` 落盘文件默认以 `0600` 权限创建；请将 JSONL/OCSF 日志、离线取证报告、Webhook 告警、联邦密钥、SSE 裁决流、STIX 2.1 Bundle、Sigma YAML 与 IOC JSON/CSV 导出视作敏感安全数据妥善保管。
- **不可信载荷处理**：捕获的各类网络输入均来自不可信来源。尽管 Ouroboros 已对 Markdown/Sigma YAML 实施严格转义、对 IOC CSV 实施 OWASP 公式中和并截断剥离控制字符，下游 SIEM、SOAR、电子表格或报表系统消费时仍必须遵循最小权限与输出转义原则。
- **产品边界重申**：Ouroboros 专注于运行期主动欺骗诱捕、多节点联防、离线日志取证、边缘 Fail-Open 分流与离线场景/策略编译，**不是静态代码审计工具**，不接入代码仓库或真实生产数据存储。

---

## 7. 安全漏洞报告

如您在使用或审计 Ouroboros 过程中发现以下高风险安全问题：

- 观测台或边缘管理面回环约束、`StrictAuthority` 或 Bearer / CSP / Same-Origin 鉴权绕过（含 `/control/export/{stix21,sigma,iocs.json,iocs.csv}`、`/control/verdicts/stream`、`/control/metrics`、Console UI v4.0、`/edge/metrics` 与 `/edge/reload`）；
- 多节点联邦网（`POST /federation/ingest`）HMAC 验签绕过、重放窗/Nonce Ring 绕过、广播风暴环路或 `-fed-key-file` 密钥权限/泄露缺陷；
- OpenMetrics 高基数标签注入、Sigma YAML 注入、CSV 公式注入绕过、离线取证符号链接越界或敏感信息（密钥、动态纪元前缀等）泄露；
- 诱捕面（含合成 AI 网关/RAG、`/mcp`、`/graphql`、`DiagWorkflow`、云 IMDS/K8s、深度 Git/S3 迷宫、`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-dns-listen`）、`ouroboros-edge`、`ouroboros-forge` 或 `ouroboros-bridge`（含 `preflight` / `governance.json`）触发 DNS 放大、未预期外连、符号链接越界读取、宿主机元数据/文件读取、命令执行、XSS/Prompt 反射、帧/响应头注入或解析 panic；
- HoneyToken、`EpochWindow`、Signed Webhook v2 或 `ouroboros-edge` Fail-Open/熔断/热重载隔离缺陷；
- 可绕过有界内存/解析深度/连接/令牌桶或订阅者上限导致进程 OOM 或死锁的 DoS 向量。

请**勿**在公开 Issue 或公共讨论区披露细节，也切勿附上真实观测台密钥、联邦共享密钥、Webhook 签名密钥、生产网络拓扑或未脱敏的攻击捕获日志。请通过项目维护者指定的私密安全通道（如仓库 GitHub Security Advisories）提交报告，并提供：

1. `./ouroboros version`（及涉及的其他二进制版本）输出与运行平台信息；
2. 脱敏后的启动参数与自定义场景/策略配置摘要；
3. 最小化复现步骤与预期/实际行为对比。

---

## 相关文档

- [产品概览与快速上手](README.md)
- [多节点 HMAC 联邦裁决网、认知摩擦与 AI 网关诱捕及离线取证手册（v4.0.0）](docs/federation-and-forensics.md)
- [外带 DNS 金丝雀、Git/S3 迷宫、Edge 热重载与 SOC 导出手册](docs/dns-and-labyrinth.md)
- [数据面协议诱捕手册（Redis RESP & PostgreSQL Wire）](docs/data-decoys.md)
- [可观测性、行业预设与生产编排手册（v4.0.0）](docs/observability-and-deploy.md)
- [量化性能基准与攻防成本实测报告（v4.0.0）](docs/benchmarks.md)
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
