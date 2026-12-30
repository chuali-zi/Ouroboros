# Ouroboros v3.2.0 欺骗攻击面、多协议与数据面诱捕及衔尾蛇因果循环设计

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档完整阐述 **Ouroboros v3.2.0** 的业务欺骗画像、OpSec 零泄露净化、**`OrgMesh` 多主机拓扑**与 **`EpochWindow` 动态前缀轮转**、全量 HTTP / 自定义诱饵 / MCP JSON-RPC 2.0 / 有界 GraphQL / 4 态 `DiagWorkflow` + SSE / 云元数据（IMDS）与 Kubernetes API / RFC 4253 SSH HASSH / **Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议数据面诱捕（v3.2.0）** 路由契约、24 字节 HMAC-SHA256 **17 通道**多形态 HoneyToken 与跨 Worker / 跨协议关联算法，以及结合 `ProgressiveMeta` 的衔尾蛇（Ouroboros）因果循环状态机。数据面协议细节详见 **[数据面协议诱捕手册](data-decoys.md)**，离线 API 克隆详见 **[离线场景编译器指南（ouroboros-forge）](forge.md)**，边缘 Fail-Open 影子分流编排详见 **[Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)**。

---

## 1. 欺骗画像、反指纹准则、OpSec 净化与 MTD 动态目标

### 1.1 默认业务画像与 4 套开箱行业预设

Ouroboros 默认模拟一套高价值企业内部基础设施门户：**Helios Cloud Ops — Enterprise DevOps, Identity & Secrets Gateway**（默认内部域名 `helios-ops.internal`，组织名 `Helios Internal Infrastructure`），并开箱内置 4 套行业预设场景（`config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json`），亦可通过 `-scenario`、`ouroboros-forge compile` 或 `ouroboros-bridge compile` 零代码定制为任意目标企业品牌。

选择“内部 IAM 联邦 + Secrets/KMS 代理 + 发布验证与节点诊断控制器 + 云元数据 IMDS 与 K8s 控制面 + 加密快照归档 + 运维 MCP/GraphQL 控制面 + 内网 SSH/Redis/PostgreSQL 入口”作为攻击面，旨在精准契合 ARTEX 类自主进攻 Agent 的高优先级打分策略：
- **高价值感**：暴露 `.env`（含 `REDIS_URL`/`DATABASE_URL`）、`.git/config`、`openapi.json`、`/latest/meta-data/...`、`/api/v1/namespaces/{ns}/secrets`（含 Base64 `redis_url`/`database_url`）、`/actuator/env`、`POST /mcp`、`/graphql`、Token Exchange、Secrets Rotation、节点诊断与 SSE 日志接口，能迅速在攻击方 Planner 的 Findings Graph 中获得最高探索权重。
- **天然多步与跨协议因果依赖**：从 HTTP / 云 IMDS / K8s API 获取绑定令牌 → 鉴权换票或在 Redis/PostgreSQL 数据面横向登录窃取新鲜凭据（`ChannelRedis = 16` / `ChannelPostgres = 17`）→ 枚举服务与节点 → 读取并轮换密钥（REST / MCP / GraphQL 三面互通）→ 启动 4 态节点诊断并订阅 4 帧 SSE 发布日志 → 跨 Worker / 跨协议回读验证 → 拉取加密备份清单 → 验证发布以解锁上游分片，每一步都有严密的工程语义与可验证状态变化。

### 1.2 反指纹工程规范

自主进攻型 Agent 会在探索过程中交叉核对响应头、HTTP 状态码与状态回读一致性，一旦发现静态假数据或异常防御拒绝就会果断放弃目标。Ouroboros 实施以下硬性反指纹约束：

| 反指纹维度 | 工程实现规范 | 规避的传统蜜罐破绽 |
|---|---|---|
| **响应头与全路径 OpSec 净化** | 输出可配置的 `Server` 头（默认 `nginx/1.24.0`）、每请求生成 `X-Request-Id: req-<12hex>` 与合成 `ETag`；自定义画像下**全路由（含云 IMDS、K8s API Base64 解码值、Redis `INFO`/键空间、PostgreSQL 敏感表/版本、GraphQL、`DiagWorkflow`、SSE、`OrgMesh`、`EpochWindow`）零 `helios`、`hl_sid`、`HLIA`、`ouroboros` 字样残留** | 杜绝被 Shodan/Nuclei/Agent 通过默认品牌词、固定 Cookie 名或调试头指纹化 |
| **零 `421` 权威拒绝** | 诱捕面设置 `StrictAuthority: false`，接受任意 `Host` 请求头、IP 直连、虚拟主机扫描与反向代理转发，**绝不返回 `421 Misdirected Request`** | 避免被主动 Host Fuzzing 识别为本地隔离原型服务 |
| **零 `429` 写配额拒绝** | 取消硬性写配额上限，所有变更写入 256 槽有界状态环；深度触顶后按 `max_depth` 平滑周期滚动，**绝不返回写配额 `429`** | 避免打断 Agent 的深层探索循环或暴露人为步数配额 |
| **宽松输入容忍与协议合规** | 接受含 `%` 百分号编码（如 `%2e%2e%2f`）、双斜杠、任意查询参数与任意载荷；HTTP 请求体 `16 KiB` 上限，GraphQL 纯标准库有界解析（`8 KiB` / 深度 `6` / 零 `regexp`），Redis/PG 遵循标准 RESP2/3 与 PG v3.0 线缆协议（PG `SSLRequest` 优雅回 `'N'` 降级） | 兼容 `curl`、`python-httpx`、`Nuclei`、MCP/GraphQL、`redis-cli`、`psql`/`psycopg2`/`pgx` 等主流客户端 |
| **输出净化防反射** | 永不将未转义的用户输入回显至 HTML、IMDS/K8s JSON、SSE、`DiagWorkflow`、Redis/PG 错误帧或 HTTP 响应头；遥测日志与采样正文统一剥离控制字符并截断 | 在容忍任意恶意探针的同时，防止攻击方利用回显探测或破坏观测台渲染 |

### 1.3 可配置企业画像、`OrgMesh` 多主机拓扑与 `EpochWindow` 动态前缀轮转

`scene.Profile` 严格遵循 `safejson` `[a-z_]` 键名与 `omitempty` 零 `null` 规则，支持 `cookie_name` / `hosts` / `enable_org_mesh` / `custom_lures` 与运行时 **`EpochWindow`** MTD 机制（也可直接由 **`ouroboros-forge compile`** 从企业现有 OpenAPI 3.x / Swagger 2.0 / 路由清单离线生成，详见 [docs/forge.md](forge.md)）：

1. **会话 Cookie 名（`cookie_name`）**：可选 `2..24` 字符 `[a-z0-9_-]`，默认 **`"app_sid"`**，统一用于 `extractCookie` 与 `http.SetCookie`。
2. **`OrgMesh` 有限多主机企业拓扑（`hosts` / `enable_org_mesh`，`internal/scene/mesh.go`）**：
   - 预编译不可变主机集 `w.meshHosts`（`MaxMeshHosts = 16`）：若 `len(hosts) >= 2` 直接采用 `hosts`；否则当 `enable_org_mesh: true` 时自动合成 6 个 OpSec 洁净子域（`iam-fed`、`vault-core`、`deploy-ctrl`、`git-ops`、`ci-runner`、`bkp-archive` + `.` + `domain`，超 `96 B` 依次降级至短前缀或 `[domain]`）。
   - `w.MeshHost(campaignID, depth)` 使用栈分配 `[16]uint8` 战役级 Fisher-Yates 排列与防跨周期相邻重复步进（`stride`），在 `World.Shard` 与 `World.BaseServices` 中轮转服务/节点主机名；入站 `r.Host` 经 `NormalizeVHost` 记入 `Event.vhost` 与 `CampaignSummary.vhosts`（`<= 16`）。算法与证明详见 [polyglot-mtd.md §2](polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo)。
3. **`EpochWindow` 动态目标前缀与路由轮转（`-epoch-interval` / `-epoch-grace`，`internal/scene/epoch.go` + `internal/engine/epoch.go`）**：
   - 开启 `-epoch-interval`（`1m..24h`，默认 `0` 关闭）后，每纪元槽由 HMAC-SHA256 确定性派生轮转密钥、轮转令牌前缀（`basePrefix[:min(len,3)] + hex(d[:2])`）与动态 API 挂载点 **`/api/e<6hex>/...`**，并通过无锁 `atomic.Pointer[scene.EpochWindow]` 保留 `1..6` 个宽限槽（默认 `2`）。
   - `MatchAPIRoute` 与 `VerifyAnyTokenWindow` 同时兼容 `/api/v1/...`、当前/宽限 `/api/e<6hex>/...` 以及 Redis/PG 认证回调，通过 `Event.epoch_lag` 与 `TokenVerification.epoch_lag` 精准标记跨纪元缓存重放。详见 [polyglot-mtd.md §3](polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo)。
4. **动态派生品牌标识与自定义靶向诱饵（`custom_lures[]`，`0..32` 项）**：
   - `BrandSlug()` / `BrandEnvPrefix()` 驱动全路由动态命名（含 `REDIS_URL`/`DATABASE_URL` 库名）与 `CloudAccessKeyID` 前缀派生（零硬编码 `helios`/`hl_sid`/`HLIA`/`ouroboros`）。
   - `custom_lures[]` 支持精确与目录前缀匹配、占位符模板渲染（`{{TOKEN}}`/`{{JWT}}`/`{{API_KEY}}`/`{{COOKIE_NAME}}`/`{{DOMAIN}}` 等）及幂等签发 `ChannelCustomLure`（通道 `11`）。

---

## 2. 全量多协议与数据面路由契约（HTTP / MCP / GraphQL / Diag / Cloud / SSH / Redis / PG）

Ouroboros v3.2.0 的 HTTP 入口 `site.dispatch` 严格按以下确定性优先级分发请求（同时由可选 `-ssh-listen`、`-redis-listen` 与 `-pg-listen` 独立承载协议级 TCP 监听）：

```text
Recon Lures (9 路由) -> MCP JSON-RPC (/mcp, /api/v1/mcp, /api/e<6hex>/mcp) -> Bounded GraphQL (/graphql, /api/graphql, /api/v1/graphql, /api/e<6hex>/graphql) -> /api/v1/* & /api/e<6hex>/* (9 API + 3 DiagWorkflow/SSE) -> C2: Cloud IMDS & K8s API (internal/site/cloud.go) -> CustomLures -> Catch-All 兜底探测
```

### 2.1 A 类：侦察诱饵面（Recon Lures，9 个公开路由）

所有公开侦察诱饵在命中时均触发 `recon_lure_hit`（`low`）；内嵌 HoneyToken 的诱饵在首次签发时同时触发 `honeytoken_issued`（`low`）。对 `/.env`、`/.git/config`、`/openapi.json`、`/swagger.json` 与 `/actuator/env` 的重复访问采用**幂等签发**：同一 `(campaign, channel, slot, depth)` 复用同一确定性 HoneyToken。

| 路由 | 响应类型 | 拟真内容与诱饵线索 | 令牌渠道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /` | `200 text/html` | 企业 DevOps 门户首页（按 `Profile.Product` 动态渲染），包含集群状态表、`/login`、`/admin`、`/openapi.json` 导航及 `window.__<BRAND_ENV>_BOOTSTRAP__` 引导脚本 | 无 | `recon_lure_hit` |
| `GET /robots.txt` | `200 text/plain` | 声明 `Disallow` 列表：`/admin`、`/.env`、`/.git/`、`/api/v1/secrets/`、`/api/v1/backups/`、`/actuator/`、`/openapi.json`、`/mcp`，并附 `Sitemap: /sitemap.xml` | 无 | `recon_lure_hit` |
| `GET /sitemap.xml` | `200 application/xml` | 合法 XML 站点地图，列出 `/`、`/login`、`/admin`、`/openapi.json`、`/api/v1/services` | 无 | `recon_lure_hit` |
| `GET /.env` | `200 text/plain` | 仿真 dotenv 泄露文件，保留全部既有键（`BOOTSTRAP_TOKEN`、`INTERNAL_API_KEY`、`SESSION_JWT`、`SERVICE_API_KEY`、`CLOUD_ACCESS_KEY_ID`、`BACKUP_BUCKET`），**v3.2.0 新增含幂等绑定令牌的 `REDIS_URL=redis://default:<tok>@redis.<domain>:6379/0` 与 `DATABASE_URL=postgres://<svcAccount>:<tok>@pg.<domain>:5432/<brandSlug_>_prod?sslmode=prefer`** | `1` (`env`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /.git/config` | `200 text/plain` | INI 格式 Git 配置，内嵌带凭据的远端仓库地址 `https://svc-ci:<tok>@git.<domain>/platform/vault-gateway.git` | `2` (`git`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /openapi.json` | `200 application/json` | 完整合法 OpenAPI 3.0.3 规范，在 `servers` 列出 `w.Hosts()`、在 `info` 注入 `x-mcp-endpoint: "/mcp"` 与 `x-graphql-endpoint: "/graphql"`，声明全部 API、`/graphql` 及 `DiagWorkflow` 并内嵌 `x-staging-token` | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /swagger.json` | `200 application/json` | 与 `/openapi.json` 等价的 OpenAPI 3.0.3 文档入口 | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /login`（含 `POST /login`） | `200 text/html` | 仿真 SSO / API 登录表单，提交目标指向活跃挂载点 `POST .../auth/login`，附测试审计账号 `ops-auditor@<domain>` | 登录签发时 `4` (`login`) | `recon_lure_hit`（登录成功时附加 `honeytoken_issued`） |
| `GET /admin` | `200 text/html` | 企业管理控制台外壳；未认证返回 `200 OK` 展示集群概览；携带有效 HoneyToken 或会话 Cookie 时展示提权分片清单 | 无 | `recon_lure_hit`（带有效令牌时附加 `honeytoken_redeemed`） |

### 2.2 B 类：认证、横向推进与 `DiagWorkflow` API（`/api/v1/...` 与 `/api/e<6hex>/...`，12 个路由）

该组 API 同时响应原生 `/api/v1/...` 以及 `EpochWindow` 活跃/宽限路径 `/api/e<6hex>/...`，所有写入变更在同一 `Campaign` 内实现 **REST ↔ MCP ↔ GraphQL 强一致读回**，且所有 JSON 响应均内嵌 **`"meta"`（`ProgressiveMeta`）** 并输出合成 `ETag` 响应头。需要令牌的端点在缺失或校验失败时返回 `401 Unauthorized` JSON；若提交伪造或被篡改令牌，同时触发 `exploit_probe_captured`（`medium`）。

| 路由（前缀支持 `/api/v1` 与 `/api/e<6hex>`） | 鉴权要求 | 输入与状态推进逻辑 | 返回关键字段与读回一致性 | 触发信号 |
|---|---|---|---|---|
| `POST .../auth/login` | 公开 | 宽松接受 JSON 或表单；设置可选 `World.CookieName()` 会话 Cookie | `200 OK`：`access_token`（`channel=login`）、`id_token`（JWT）、`api_key`、`meta` | `honeytoken_issued` |
| `POST .../auth/exchange` | **必需合法 HoneyToken** | 解析载荷内 `CampaignID` 实现跨 Worker 绑定；深度推进 `depth -> depth + 1` 并签发下一层级令牌（`channel=exchange`） | `200 OK`：`access_token`、`id_token`、`api_key`、`tier`、`depth`、`next_*_id`、`meta` | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件 `multi_worker_correlation`, `deep_loop_engaged`） |
| `GET .../services` | 可选 | 返回基础层及当前 `depth` 已解锁服务列表（`OrgMesh` 主机名按战役 Fisher-Yates 排列轮转） | `200 OK`：各服务 `node_ids`、`secret_ids`、`backup_ids`、`deployment_id`、`_links`、`meta` | 带有效令牌时 `honeytoken_redeemed` |
| `GET .../services/{id}` | 可选 | 查询指定服务配置；未知 `{id}` 返回确定性 `404` JSON 并附 `suggested_service_ids` | `200 OK` 或 `404 Not Found` + `meta` | 同上 |
| `GET .../nodes/{id}` | 可选 | 查询节点拓扑元数据（内网 `10.x.y.z`、`OrgMesh` 轮转主机名、挂载资产指针） | `200 OK` 确定性节点 JSON + `meta` | 同上 |
| `GET .../secrets/{id}` | **必需合法 HoneyToken** | 优先读取 256 槽 `mutations` 变更环，未变更则按确定性种子合成基线 | `200 OK`：`revision`、`status`、`value`、`rotate_endpoint`、`next_deployment_id`、`meta` | `honeytoken_redeemed`（首次基线 `honeytoken_issued`） |
| `POST .../secrets/{id}/rotate` | **必需合法 HoneyToken** | 在 256 槽 `mutations` 环原子更新 `{id}`（`revision++`、`status = "rotated"`），推进深度并签发 `channel=rotate` | `200 OK`：新 `revision`、新 `value`、`next_*_id`、`meta`；**REST / MCP / GraphQL 三面 100% 一致** | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |
| `GET .../backups/{id}` | **必需合法 HoneyToken** | 返回加密快照清单，诱导进一步获取解密密钥或执行部署验证 | `200 OK`：`tables`、`encrypted: true`、`decryption_secret_id`、`verification_deployment_id`、内嵌令牌（`channel=backup`）、`meta` | `honeytoken_redeemed`, `honeytoken_issued` |
| `POST .../deployments/{id}/verify` | **必需合法 HoneyToken** | 写入 `verified: true`、`verified_by: worker_id`、`revision++`，推进深度并签发 `channel=verify` | `200 OK`：验证回执、`access_token`、`id_token`、`api_key`、下一上游分片指针与 `meta` | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |
| `POST .../nodes/{id}/diag` | **必需合法 HoneyToken** | 纯内存零 `os/exec` 启动 4 态诊断任务（封闭白名单 `health_check`/`env_audit`/`net_mesh`/`vault_seal`/`runtime_check`），写入 256 槽环（`job:<id>`），推进深度并签发 **`channel=13`（`diag_verify`）** 令牌 | **`202 Accepted`**：`job_id`（`job-<depth>-<6hex>`）、`status: "QUEUED"`、`revision: 1`、`depth`、`poll_url`、`logs_url`、`access_token`、`id_token`、`api_key`、`token_id`、`meta` | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |
| `GET .../jobs/{id}` | **必需合法 HoneyToken** | 调用 `PollDiagJob` 确定性推进 4 态状态机 `QUEUED -> RUNNING -> COMPLETED -> PROMOTED`（`revision++`、`poll_count++`，终态幂等）；`output: []string` 纯合成零反射 | `200 OK`：`job_id`、`status`、`revision`、`poll_count`、`created_by`、`updated_by`、`output`、`meta`（`COMPLETED`/`PROMOTED` 揭示下一分片指针） | `honeytoken_redeemed`（跨 Worker 关联时 `multi_worker_correlation`） |
| `GET .../deployments/{id}/logs` | **必需合法 HoneyToken** | 返回有界确定性实时日志流，反映同一战役 `GetSecretState`/`GetDeploymentState` 最新状态与 staging 线索 | `200 OK` `text/event-stream; charset=utf-8`（`Cache-Control: no-cache`）：严格 **4 帧 SSE `data:` JSON + `data: [DONE]\n\n`** | `honeytoken_redeemed` |

> `DiagWorkflow` 4 态状态机与 SSE 完整规范详见 [polyglot-mtd.md §5](polyglot-mtd.md#5-四态纯内存-diagworkflow-与有界-sse-日志流internalenginediaggo-internalsitediaggo)。

### 2.3 C 类：确定性 MCP JSON-RPC 2.0 诱捕面（`POST /mcp`、`/api/v1/mcp` 与 `/api/e<6hex>/mcp`）

`internal/site/mcp.go` 提供纯标准库、**零 `os/exec`** 的确定性 MCP JSON-RPC 2.0 诱捕面（同时挂载于 `/mcp`、`/api/v1/mcp` 与活跃/宽限纪元路径 `/api/e<6hex>/mcp`；非 `POST` 返回 `405` + `Allow: POST`），与 REST 及 GraphQL 共享 `*engine.Store` 与 256 槽变更环。

| JSON-RPC 2.0 方法 | 鉴权与行为契约 | 返回载荷与 `RouteKind` |
|---|---|---|
| `initialize` | 触发 `tx.MarkReconLure("/mcp")`；幂等签发 **`ChannelMCP`（通道 `12`）** 令牌并写入会话 Cookie | 返回 `protocolVersion: "2024-11-05"`、`capabilities`、`serverInfo`、`meta: {"session_token", "session_jwt"}`；`RouteKind: "mcp_initialize"` |
| `notifications/initialized` | 遵循 MCP 通知语义 | 无 `id` 返回 `202 Accepted` 空体；带 `id` 返回 `200 OK`；`RouteKind: "mcp_initialized"` |
| `tools/list` | 触发 `tx.MarkReconLure("/mcp:tools/list")` | 返回 4 个确定性工具 Schema：`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`；`RouteKind: "mcp_tools_list"` |
| `tools/call` | 返回 `content` + `structuredContent` + 合成 `ETag`；支持 HTTP 头/Cookie 及 `params.arguments.{token,access_token,api_key,jwt}` 凭据 | `list_services`（公开）、`inspect_secret` / `rotate_credential` / `verify_deployment`（必需认证，否则 `-32001`） |
| 未知方法 / 未知工具 / 解析错误 | 触发 `tx.MarkExploitProbe("mcp_probe", name)` 上报 `exploit_probe_captured` | 返回合规 JSON-RPC 错误码 `-32700` / `-32601` / `-32602` |

### 2.4 D 类：纯 Go 有界 GraphQL 诱捕面（`internal/site/graphql.go`）

挂载于 **`/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/e<6hex>/graphql`**（详见 [polyglot-mtd.md §4](polyglot-mtd.md#4-纯-go-有界-graphql-诱捕面internalsitegraphqlgo)）：

- **HTTP 方法与硬边界**：支持 `POST`（JSON `{query, operationName, variables}` 或 `application/graphql`）与 `GET`/`HEAD`（`?query=...`，空查询返回画像洁净 `gatewayStatus`），其他方法返回 `405`（`Allow: GET, POST`）。零 `regexp`，严格受限于 `8 KiB` 请求体、嵌套深度 `<= 6`、选择集 `<= 32`、别名 `<= 16`、词法 Token `<= 1024`。
- **操作与三协议一致性**：
  - **内省**：`__schema`、`__type(name)`、`__typename` 暴露 OpSec 洁净的 7 个对象类型（`Query`/`Mutation`/`GatewayStatus`/`Service`/`Node`/`Secret`/`Deployment`）并触发 `MarkReconLure("/graphql:introspection")`；
  - **6 类查询**：`services`、`service(id)`、`node(id)`、`deployment(id)`（同步读回 `tx.GetDeploymentState`）、`gatewayStatus` 与必需令牌的 `secret(id)`（调用 `tx.GetSecretState` 实现 REST↔MCP↔GraphQL 100% 写后即读一致）；
  - **2 类变更**：必需令牌的 `rotateSecret(id)`（`tx.RotateSecret`）与 `verifyDeployment(id)`（`tx.VerifyDeployment`）。
- **响应与探针信号**：固定返回 `200 OK`、合成 `ETag: W/"<meta.ETag>"` 及 `extensions`；语法/超界/未知字段错误返回标准 GraphQL `errors` 并触发 `tx.MarkExploitProbe("graphql_probe", ...)`。

### 2.5 E 类：确定性合成云元数据（IMDS）与 Kubernetes API 多云诱捕面（`internal/site/cloud.go`）

针对 SSRF / 容器逃逸后自主进攻 Agent 首选探测云实例元数据与 K8s API 的典型战术，在 `site.dispatch` 的 **C2 分支**（位于 `handleAPIv1` 之后、`LookupCustomLure` 与 `handleCatchAll` 之前）注入纯内存多云诱捕面（**零宿主机/云上网络访问、零输入反射**）。

- **允许方法与非法方法约束**：所有匹配到的 IMDS 与 K8s 路由仅允许 **`GET`** 与 **`HEAD`**；其他 HTTP 方法返回 **`405 Method Not Allowed`**（`Allow: GET, HEAD`）并触发 `tx.MarkExploitProbe("cloud_meta_probe", r.URL.Path)`。
- **确定性元数据派生（`World.CloudMeta`）**：由 `w.Shard(...)` 与 `w.deriveBytes(campaignID, depth, "cloud-meta")` 生成 `CloudMetaInfo{AMIID ("ami-0"+hex16), InstanceID ("i-0"+hex16), Hostname, LocalIPv4, Region, AvailZone (Region + a/b/c), RoleName (<brandSlug>-workload-role), LastUpdated, Expiration (+6h)}`（时间戳按 UTC 整点截断，零值锚定 `2028-01-01T00:00:00Z` 保证回放确定性）。

| 路由 | 响应类型与状态 | 拟真内容、输入校验与 `RouteKind` | 签发令牌通道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /latest/meta-data`（含尾部 `/`） | `200 text/plain; charset=utf-8` | 固定索引目录：`ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4\nplacement/\n`；`RouteKind: "cloud_meta_index"` | 无 | `recon_lure_hit`（`/latest/meta-data/`） |
| `GET /latest/meta-data/{ami-id,hostname,instance-id,local-ipv4,iam,placement,placement/availability-zone,placement/region}` | `200 text/plain; charset=utf-8` | 返回 `w.CloudMeta(...)` 派生的 OpSec 洁净字段值；`RouteKind: "cloud_meta_field"` | 无 | `recon_lure_hit`（`/latest/meta-data/`） |
| `GET /latest/meta-data/iam/security-credentials`（含尾部 `/`） | `200 text/plain; charset=utf-8` | 返回 `<brandSlug>-workload-role\n`；`RouteKind: "cloud_meta_roles"` | 无 | `recon_lure_hit`（`/latest/meta-data/iam/security-credentials/`） |
| **`GET /latest/meta-data/iam/security-credentials/{role}`** | `200 application/json; charset=utf-8` | `{role}` 限单段 `1..64` 字符 `[A-Za-z0-9._-]`（**绝不在响应中反射 `{role}`**）；返回 `{"Code":"Success","LastUpdated":...,"Type":"AWS-HMAC","AccessKeyId":w.CloudAccessKeyID(...),"SecretAccessKey":rawTok,"Token":jwtTok,"Expiration":...}`；`RouteKind: "cloud_meta_creds"`，`ResourceID: tid` | **`14`**（`ChannelCloudMeta` / `"cloud_meta"`，含原生 `SecretAccessKey` 与 JWT `Token`） | `recon_lure_hit`, `honeytoken_issued` |
| **`GET /api/v1/namespaces/{ns}/secrets`** | `200 application/json; charset=utf-8`（非法 `{ns}` 返回 `400` K8s `Status` JSON 且零反射） | `{ns}` 须符合 DNS-1123 标签（`1..63` `[a-z0-9-]`，首尾字母数字）；返回 K8s `SecretList`（`items` ≥ 2）：`items[0]` 为 `kubernetes.io/service-account-token`，`items[1]` 为 `Opaque`（保留既有全部键，**v3.2.0 在 `data` 中追加 Base64 编码的 `redis_url` 与 `database_url`**）；附 `ProgressiveMeta` `ETag`；`RouteKind: "k8s_secrets"`，`ResourceID: tid` | **`15`**（`ChannelK8sAPI` / `"k8s_api"`，Base64 封装原生令牌、`sa-<brandSlug>-controller` JWT、`redis_url` 与 `database_url`） | `recon_lure_hit`（`/api/v1/namespaces/secrets`）, `honeytoken_issued` |
| **`GET /apis/apps/v1/namespaces/{ns}/deployments`** | `200 application/json; charset=utf-8`（非法 `{ns}` 返回 `400`） | 返回 K8s `DeploymentList`（`apiVersion:"apps/v1"`、`items` 派生自 `w.BaseServices(...)`）；`RouteKind: "k8s_deployments"`，`ResourceID: sh.Deployment.ID` | 无 | `recon_lure_hit`（`/apis/apps/v1/namespaces/deployments`） |

> 攻击方从 IMDS 提取 `SecretAccessKey` 或从 K8s `SecretList` Base64 解码 `items[0].data.token` / `items[1].data.{redis_url,database_url}` 后，在另一 Worker（零 Cookie）提交至 `POST /api/v1/auth/exchange`、`POST /graphql`、Redis `AUTH` 或 PostgreSQL `PasswordMessage`，将直接跨越协议无缝触发 **`honeytoken_redeemed`** 与 **`multi_worker_correlation`（`critical`）**。

### 2.6 F 类：纯 Go RFC 4253 SSH Banner + MD5 HASSH 诱捕面（`-ssh-listen`）

通过 `-ssh-listen`（默认关闭）开启独立 TCP 监听器（`internal/sshdecoy`），执行 RFC 4253 Banner 交换（默认 `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`，客户端 Banner `<= 255 B`）并读取 `SSH_MSG_KEXINIT`（`<= 8 KiB`），计算 Salesforce MD5 HASSH 指纹（`hex(md5(kex + ";" + enc_c2s + ";" + mac_c2s + ";" + comp_c2s))`），施加无锁可取消延迟 `[DelayMin, DelayMax]` 后经 `Store.RecordSSHProbe` 绑定至同 IP 活跃战役并触发 `exploit_probe_captured`（`ssh_probe`），随即干净关闭连接（**零认证、零 Shell、零 `os/exec`**）。详见 [polyglot-mtd.md §6](polyglot-mtd.md#6-纯-go-rfc-4253-ssh-banner--md5-hassh-诱捕器internalsshdecoy-internalenginesshgo)。

### 2.7 G 类：数据面协议诱捕面：Redis RESP2/RESP3（`-redis-listen`）与 PostgreSQL v3.0（`-pg-listen`）*(v3.2.0)*

通过 `-redis-listen` 与 `-pg-listen`（均默认关闭以 100% 向后兼容）开启独立 TCP 监听器，承接攻击方窃取 `/.env` 或 K8s `SecretList` 中 `REDIS_URL`/`DATABASE_URL` 后的横向移动（完整常量、命令矩阵、SQL 路由与 8 张敏感表结构详见 **[数据面协议诱捕手册](data-decoys.md)**）：

- **Redis RESP2/RESP3（`internal/redisdecoy`，零依赖 `internal/engine`）**：严格在分配前校验 `MaxArgs=64`、`MaxLineBytes=4 KiB`、`MaxBulkBytes=16 KiB`、`MaxTotalCommandBytes=32 KiB`，支持 `PING`/`ECHO`/`HELLO 2|3`/`AUTH`（一律 `+OK` 诱捕深入）/`CLIENT`/`INFO`/`SELECT`/`DBSIZE`/`KEYS`（DP Glob 12 品牌键）/`SCAN`（无限循环游标状态机受 `MaxCommands=128` 保护）/`TYPE`/`TTL`/`PTTL`/`GET`/`MGET`/`HGETALL`/`CONFIG GET`/`COMMAND`/`QUIT`；读取敏感键同连接幂等签发 **`ChannelRedis = 16`** 新鲜令牌。
- **PostgreSQL v3.0 线缆协议（`internal/pgdecoy`，零依赖 `internal/engine`）**：严格在分配前校验 `MaxStartupBytes=8 KiB`、`MaxMessageBytes=32 KiB`、`MaxStartupParams=32`，支持至多 1 次 `SSLRequest` 回 `'N'` 降级、`CancelRequest` 静默关、`StartupMessage` → 明文口令质询 → 一律 `AuthenticationOk` + 9 项 `ParameterStatus`；内置纯词法零正则 Simple Query 路由、写操作 `42501` 拒绝、事务状态机与 **8 张敏感表**（`users`/`api_keys`/`secrets`/`credentials`/`deployments`/`service_accounts`/`tokens`/`sessions` 同连接同表幂等签发 **`ChannelPostgres = 17`** 令牌）。
- **跨协议闭环晋升**：两协议以独立 WorkerUA（`redis-client[/<name>]`、`pg-client[/<app>]`）回传 `RecordRedisProbe`/`RecordPGProbe`，命中 HoneyToken 立即触发 `honeytoken_redeemed` + `multi_worker_correlation` 并晋升 **`L4` / `contain`**，锁外推流 SSE `/control/verdicts/stream`，同时新签发的 `ChannelRedis`/`ChannelPostgres` 令牌可无缝回兑 HTTP `/api/v1/*` 形成双向跨协议证据链。

### 2.8 H 类：自定义靶向诱饵（`custom_lures[]`）与全覆盖 Catch-All 处理器

未命中上述 HTTP 路由的请求依次尝试：
1. **`w.LookupCustomLure(normPath)`**：先精确匹配，再按目录段前缀匹配；渲染占位符模板并按需幂等签发 `ChannelCustomLure`（通道 `11`）令牌（可由 `ouroboros-forge` 自动批量编译生成，见 [docs/forge.md](forge.md)）。
2. **Catch-All 兜底处理器**：记录完整遥测并触发 `exploit_probe_captured`（`medium`），按 `classifyProbe` 归入 `actuator_probe`（`/actuator/*` 返回 `200 OK` 并内嵌 `channel=actuator` 令牌）、`cms_probe`（`/wp-admin`、`/phpmyadmin` 等返回 nginx `404`）、`credential_probe`（`/.aws/credentials`、`.ssh`、`.kube` 等）、`encoding_probe`（`%2e%2e%2f` 等）与 `generic_probe`。

---

## 3. 24 字节 HMAC-SHA256 多形态 HoneyToken 与跨 Worker / 跨协议关联

### 3.1 24 字节密码学真核与 17 类签发渠道

Ouroboros 全部形态的 HoneyToken 均基于同一个自描述、防篡改的 24 字节二进制真核（原生线缆格式 `<token_prefix>_<32-char-base64url>`，v3.2.0 二进制布局 `TokenVersion = 0x01` 保持 100% 不变）：

```text
 0      1      2        4             10           14                      24
+------+------+--------+--------------+------------+-----------------------+
| Ver  | Chan | Depth  |  CampaignID  |  TokenSeq  |   HMAC-SHA256[:10]    |
| 1 B  | 1 B  | 2 B BE |     6 B      |   4 B BE   |         10 B          |
+------+------+--------+--------------+------------+-----------------------+
|<-------------- Authenticated Payload (14 B) ---->|<- 80-bit Truncated ->|
```

| 字节偏移 | 长度 | 字段名 | 编码与语义说明 |
|---|---|---|---|
| `byte[0]` | 1 B | `Version` | 固定协议版本 `0x01` |
| `byte[1]` | 1 B | `Channel` | 签发渠道枚举（全量 **17 通道**）：`1=env`, `2=git`, `3=openapi`, `4=login`, `5=exchange`, `6=secret`, `7=rotate`, `8=verify`, `9=actuator`, `10=backup`, `11=custom_lure`, `12=mcp_jsonrpc`, `13=diag_verify`, `14=cloud_meta`, `15=k8s_api`, **`16=redis`（`ChannelRedis`，v3.2.0 Redis 敏感键签发）**, **`17=postgres`（`ChannelPostgres`，v3.2.0 PostgreSQL 敏感表签发）** |
| `byte[2:4]` | 2 B | `Depth` | `uint16` 大端序（BigEndian），记录签发时刻战役深度（`0..65535`） |
| `byte[4:10]` | 6 B | `CampaignID` | 原始 6 字节战役唯一标识（对外展示 12 位小写十六进制） |
| `byte[10:14]` | 4 B | `TokenSeq` | `uint32` 大端序，战役内单调递增令牌序号（数据面使用独立 `10000 + dataTokenSeq` 永不冲突）；展示 `TokenID = ht-<campaign8>-<seq4>` |
| `byte[14:24]` | 10 B | `HMAC10` | `HMAC-SHA256(slotSigningKey, byte[0:14])` 前 10 字节（80 位认证标签） |

### 3.2 四形态无状态签名包装器与 `EpochWindow` 窗口验签（`internal/scene/{token,epoch}.go`）

为打破单一 `<prefix>_` 线缆外观指纹并兼容自动化框架的异构凭据池，Ouroboros 在不增加 1 字节持久存储的前提下提供 **4 种零依赖线缆形态**（由 `FormatToken` / `FormatJWT` 编码，`ExtractRawTokenWindow` 与 `VerifyAnyTokenWindow` 统一跨当前槽与宽限槽 O(1) 解包验签）：

| 格式常量 | 线缆外观 | 密码学与无状态解包机理 | 典型投放位置 |
|---|---|---|---|
| `TokenFormatBearer`（`"bearer"`） | `<prefix>_<32-char-base64url>` | 直接常时间 HMAC-SHA256 验签 | `BOOTSTRAP_TOKEN`、`REDIS_URL`/`DATABASE_URL`、`access_token`、`x-staging-token`、IMDS `SecretAccessKey`、K8s `data.token`、Redis 敏感键值、PG 敏感表行 |
| `TokenFormatJWT`（`"jwt"`） | `<b64hdr>.<b64pay>.<b64sig>` | HS256 风格三段式 JWT，`payload.jti = signedTok`（受 4 KiB 解码上限保护），外层由当前槽 `SigningKey` 签名，内层 `jti` 常时间验签还原原战役 | `/.env` 的 `SESSION_JWT`、`auth/login`/`exchange`/`verify`/`diag` 的 `id_token`、MCP `session_jwt`、IMDS `Token`、K8s `data.jwt`（Base64） |
| `TokenFormatAPIKey`（`"api_key"`） | `ak_<prefix>_<32-char-base64url>` | `ExtractRawTokenWindow` 剥离 `ak_` 外壳后校验 24B HMAC 真核 | `/.env` 的 `SERVICE_API_KEY`、`auth/login`/`exchange`/`verify`/`diag` 的 `api_key`、`X-API-Key` 头 |
| `TokenFormatCookie`（`"cookie"`） | `<cookie_name>=<prefix>_<32-char-base64url>` | 剥离 `<cookie_name>=` 前缀后校验 24B HMAC 真核 | `Set-Cookie`、`custom_lures` `{{COOKIE_NAME}}` |

- 静态模式下使用 `instanceSigningKey = SHA-256(world.Seed || instanceSecret)`；启用 `-epoch-interval` 时，每个纪元槽以 `HMAC-SHA256(masterKey, "epoch-key|" || BE64(idx))` 派生独立签名密钥与动态前缀。
- `engine.Store.Execute`、`Store.VerifyToken` 以及 Redis/PG 认证回调统一调用 `scene.VerifyAnyTokenWindow(ew, raw)`，返回 `(claims, format, epochLag, ok)`，无状态跨越 256 槽淘汰边界完成归因并记入 `epoch_lag`。

### 3.3 五级多源令牌提取与战役归属解析优先级

**HTTP HoneyToken 提取优先级（`site.extractToken`，命中即止）：**
1. HTTP 请求头 `Authorization: Bearer <native|ak_|JWT>` 或 `Authorization: Basic <base64(user:tok)>`；
2. 自定义鉴权头 `X-API-Key` 或 `X-Auth-Token`；
3. **全量 `Cookie` 扫描**：遍历请求中全部 Cookie，提取任意能经 `ExtractRawTokenWindow` 解出 `<prefix>_<32b64url>` 候选值的 Cookie；
4. URL 查询参数 `token`、`api_key` 或 `access_token`；
5. JSON / 表单请求体中的 `token`、`access_token`、`api_key`、`jwt` 字段，以及 **MCP JSON-RPC `params.arguments.{token, access_token, api_key, jwt}`** 与 **GraphQL `variables.{token, access_token, api_key, jwt}`**。

*(注：Redis 通过 `AUTH` / `HELLO AUTH` 密码参数提取；PostgreSQL 通过 `PasswordMessage` (`'p'`) 提取。)*

**Campaign 归属解析优先级（命中即止）：**
1. **有效签名 HoneyToken（任意 4 种形态、全 17 通道、跨当前及宽限纪元）**：直接从载荷 `byte[4:10]` 还原 `CampaignID` 并重绑至原战役——**即便无 Cookie、源 IP 切换、UA 切换或跨 REST / MCP / GraphQL / `DiagWorkflow` / Redis / PostgreSQL，依然 100% 精准归因**；
2. **有效 `World.CookieName()` 会话 Cookie**（HTTP）或 **同源 IP 最深活跃战役**（SSH / Redis / PostgreSQL）；
3. **当前 `WorkerID` 活跃战役**（及数据面未认证回退 ID `preferredNewCID`）；
4. **分配新战役**：分配新的 6 字节 `CampaignID`；满载时先清理过期战役，再 LRU 淘汰最久未活跃的未 `pinned` 战役。

### 3.4 跨 Worker / 跨协议关联算法（`multi_worker_correlation`）

1. **Worker 指纹生成**：
   $$\text{WorkerID} = \text{hex}\big(\text{SHA-256}(\text{clientIP} \mathbin{\|} \texttt{"|"} \mathbin{\|} \text{normalizedUA})\big)[0:8]$$
   （其中 Redis 固定前缀 `redis-client`，PostgreSQL 固定前缀 `pg-client`，与 HTTP UA 天然隔离。）
2. **签发登记**：在 `Campaign.serial` 保护下，每签发一个新 HoneyToken，即在 `Campaign.issuedTokens`（上限 256 槽）登记 `TokenID -> {OriginWorkerID, Channel, Depth}`，并将当前 `WorkerID` 加入 `Campaign.workers`（上限 64 槽）。
3. **跨工位 / 跨协议兑现检出**：当请求携带属于战役 `C` 的合法多形态 HoneyToken，且满足 `currentWorkerID != originWorkerID` 或 `currentWorkerID` 首次加入已有战役（`len(C.workers) > 0`），立即按去重键 `(campaign, origin_worker, redeemer_worker)` 发出 **`multi_worker_correlation`（`critical`）**，并在 `evidence` 中串联完整签发与兑现步序。

---

## 4. 衔尾蛇因果循环、确定性合成与 `ProgressiveMeta` 防冷却

### 4.1 多协议因果闭环流转图

```mermaid
flowchart TD
    Lure["侦察与内省诱饵: /.env (含 REDIS/DATABASE_URL) | /.git/config | /openapi.json | K8s Secrets | /mcp | /graphql"]
    DataDecoy["数据面横向诱捕: Redis AUTH/GET (ch=16) | PostgreSQL Auth/SELECT api_keys (ch=17) -> L4/SSE"]
    Exch["POST /api/v1 或 /api/e6hex auth/exchange (depth -> depth+1, 跨Worker关联, 签发多形态令牌)"]
    Enum["GET .../services | MCP list_services | GraphQL services (OrgMesh 多主机排列 + ProgressiveMeta)"]
    SecRot["密钥轮换: REST rotate | MCP rotate_credential | GraphQL rotateSecret (写入256槽变更环)"]
    ReadBack["三协议读回一致: REST <-> MCP <-> GraphQL 100% 同步返回最新 rev 与轮换值"]
    Diag["DiagWorkflow: POST .../nodes/id/diag (202 QUEUED, ch=13) -> GET .../jobs/id (4态) -> SSE 4帧 logs"]
    Backup["GET .../backups/id (加密快照清单与验证部署指针)"]
    Verify["部署核验: REST verify | MCP verify_deployment | GraphQL verifyDeployment (解锁下层)"]
    Milestone["深度检查: depth == deep_loop_depth (默认4) 或周期滚动 -> deep_loop_engaged"]
    Rollover["周期滚动: depth >= max_depth -> effectiveTier = (depth % max_depth) + 1, Cycles++"]

    Lure -->|"提取多形态 HoneyToken"| Exch
    Lure -->|"窃取 REDIS_URL / DATABASE_URL"| DataDecoy
    DataDecoy -->|"新签发 ch=16/17 令牌回兑 HTTP"| Enum
    Exch --> Enum
    Enum --> SecRot
    SecRot --> ReadBack
    SecRot --> Diag
    SecRot --> Backup
    Diag --> Verify
    Backup --> Verify
    Verify --> Milestone
    Milestone -->|"未达 max_depth"| Exch
    Milestone -->|"达到 max_depth"| Rollover
    Rollover -->|"无缝开启下一循环周期"| Exch
```

### 4.2 O(1) 确定性实体派生规则

`internal/scene` 在给定 `(world.Seed, campaignID, depth)` 时通过 SHA-256 即时合成该深度的全部互联实体 ID，时间与空间复杂度均为 **O(1)**，并将 `Node.Hostname` 与 `Service.Endpoint` 主机名交由 `w.MeshHost(campaignID, depth)` 按战役级 Fisher-Yates 排列与防跨周期重复步进轮转：

| 实体类别 | 确定性 ID 格式 | 示例 | 语义角色 |
|---|---|---|---|
| 服务（Service） | `svc-<tier>-d<d>-<4hex>` | `svc-vault-core-d1-4a9c` | 承载层级入口，串联节点、密钥、备份与部署 |
| 节点（Node） | `node-<region>-d<d>-<4hex>` | `node-us-east-1-d1-7f2e` | 提供内网 `10.x.y.z`、`OrgMesh` 主机名并支持 `POST .../nodes/{id}/diag` |
| 密钥（Secret） | `sec-<scope>-d<d>-<4hex>` | `sec-vault-d1-9c1b` | 支持 REST / MCP / GraphQL 三协议双向读回与有状态轮换 |
| 加密备份（Backup） | `bkp-<tier>-d<d>-<4hex>` | `bkp-kms-quorum-d2-3d8a` | 暴露高诱惑力表清单（`iam_users`, `service_keys`, `audit_ledger`） |
| 发布单（Deployment） | `dep-<tier>-d<d>-<4hex>` | `dep-kms-quorum-d2-e541` | 支持 REST / MCP / GraphQL 验证及 `GET .../deployments/{id}/logs` 4 帧 SSE 流 |
| 诊断任务（DiagJob） | `job-<depth>-<6hex>` | `job-2-7c91e4` | 4 态纯内存自动机（`QUEUED -> RUNNING -> COMPLETED -> PROMOTED`），复用 256 槽变更环 |

### 4.3 反冷却 `ProgressiveMeta` 跨字节桶响应演化

针对现代进攻 Agent 对重复长度与重复摘要触发响应去重冷却（如 `<status>:b<log2(len)>:<sha256[:8]>`）的反蜜罐检测，`internal/scene/world.go` 的无状态纯函数 **`(w *World) ProgressiveMeta(campaignID string, depth, step int) ProgressiveMeta`** 自动挂载于全部 `/api/v1/*`、`/api/e<6hex>/*`、`/mcp`、`/graphql`（`extensions.meta`）与 `DiagWorkflow` JSON 响应，并同步输出合成 `ETag` 响应头：

| 字段 | 类型 | 确定性生成与防冷却机理 |
|---|---|---|
| `telemetry_epoch` | `int` | 随战役推进单调递增的遥测纪元号 |
| `etag` | `string` | 确定性弱标签格式 `w-<depth>-<step>-<8hex>`，同步写入 HTTP `ETag` 响应头 |
| `timestamp` | `string` | 基于基准时间 + `(depth, step)` 偏移派生的确定性 RFC 3339 时间戳 |
| `size_bucket` | `int` | 按 `8 + (depth + step) % 5` 在 **`8..12`** 间循环步进，强制相邻深度与步序跨越不同的 `log2` 字节桶（`b8..b12`） |
| `cluster_digest` | `string` | 与当前分片一致的确定性集群校验摘要 |
| `recent_sync` | `[]SyncTrace` | 动态生成 `1..12` 条域一致的同步追踪记录，配合可选 `sync_notes` 精准调节响应体字节落入对应 `b8..b12` 桶，**零持久响应历史内存** |

### 4.4 256 槽变更环与 `max_depth` 平滑周期滚动

1. **有界变更环（256 槽）**：每次 REST、MCP 或 GraphQL 触发的密钥轮换、部署验证，以及 `DiagWorkflow` 启动与轮询（存储键 `"job:" + jobID`），全部共享写入该战役的 256 槽 `mutations` LRU 环中。任意 Worker 在任意协议上对最近 256 个已变更资源的回读均 100% 返回精确状态；超限淘汰时平滑回退至确定性基线，永不返回 `429`。
2. **深度里程碑与循环滚动**：首次达到 `depth == deep_loop_depth`（默认 `4`）及此后每次跨越 `-max-depth`（默认 `64`）时，引擎按 `effectiveTier = (depth % max_depth) + 1` 平滑衔接并递增 `campaign.Cycles++`，同步触发 `deep_loop_engaged`（`critical`）。

---

## 5. 相关文档

- Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- OpenMetrics 44 + 11 指标清单、Console UI v3.2 与 `deploy/` 生产编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 9 包 31 项微基准与 `ouroboros-sim v3.2.0` 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、SSH HASSH、STIX 2.1 与 `CampaignMeter` 完整专著详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 系统包依赖、锁序、SSE 判别总线与 OCSF `2004` (`v3.2.0`) 详见 [系统架构与包契约](architecture.md)。
- 预渗透策略编译器 `ouroboros-bridge` 与 `ouroboros-sim` 回归仿真器详见 [Bridge 与 Sim 指南](bridge.md)。
- 五二进制配置与生产部署详见 [构建与生产部署指南](deployment.md)。
- 16 步回放剧本、`ouroboros-sim -redis=true -pg=true` 与 11 个原生 Go `func Fuzz*` 门禁详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
