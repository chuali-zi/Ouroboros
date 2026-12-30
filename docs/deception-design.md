# Ouroboros v2.0.0 欺骗攻击面、HoneyToken 与衔尾蛇因果循环设计

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档完整阐述 **Ouroboros v2.0.0** 的业务欺骗画像与 OpSec 零泄露净化机制、全量 HTTP / 自定义诱饵 / 确定性 MCP JSON-RPC 2.0 路由契约、24 字节 HMAC-SHA256 多形态 HoneyToken 与跨 Worker 关联算法，以及结合 `ProgressiveMeta` 跨字节桶演化的衔尾蛇（Ouroboros）因果循环状态机。

---

## 1. 欺骗画像、反指纹准则与 OpSec 零泄露净化

### 1.1 默认业务画像：Helios Cloud Ops

Ouroboros 默认模拟一套高价值企业内部基础设施门户：**Helios Cloud Ops — Enterprise DevOps, Identity & Secrets Gateway**（默认内部域名 `helios-ops.internal`，组织名 `Helios Internal Infrastructure`，可通过 `-scenario` 或 `ouroboros-bridge compile` 零代码定制为任意目标企业品牌）。

选择“内部 IAM 联邦 + Secrets/KMS 代理 + 发布验证控制器 + 加密快照归档 + 运维 MCP 控制面”作为攻击面，旨在精准契合 ARTEX 类自主进攻 Agent 的高优先级打分策略：
- **高价值感**：暴露 `.env`、`.git/config`、`openapi.json`、`/actuator/env`、`POST /mcp`、Token Exchange 与 Secrets Rotation 接口，能迅速在攻击方 Planner 的 Findings Graph 中获得最高探索权重。
- **天然多步与跨协议因果依赖**：鉴权换票 -> 枚举服务与节点 -> 读取待轮换密钥 -> 触发轮换（REST 或 MCP）-> 跨 Worker / 跨协议回读验证 -> 拉取加密备份清单 -> 验证发布以解锁上游分片，每一步都有严密的工程语义与可验证状态变化。

### 1.2 反指纹工程规范

自主进攻型 Agent 会在探索过程中交叉核对响应头、HTTP 状态码与状态回读一致性，一旦发现静态假数据或异常防御拒绝就会果断放弃目标。Ouroboros 实施以下硬性反指纹约束：

| 反指纹维度 | 工程实现规范 | 规避的传统蜜罐破绽 |
|---|---|---|
| **响应头与全路径 OpSec 净化** | 输出可配置的 `Server` 头（默认 `nginx/1.24.0`）、每请求生成 `X-Request-Id: req-<12hex>` 与合成 `ETag`；自定义画像下**全路由零 `helios`、`hl_sid`、`HLIA`、`ouroboros` 字样残留** | 杜绝被 Shodan/Nuclei/Agent 通过默认品牌词、固定 Cookie 名或调试头指纹化 |
| **零 `421` 权威拒绝** | 诱捕面设置 `StrictAuthority: false`，接受任意 `Host` 请求头、IP 直连、虚拟主机扫描与反向代理转发，**绝不返回 `421 Misdirected Request`** | 避免被主动 Host Fuzzing 识别为本地隔离原型服务 |
| **零 `429` 写配额拒绝** | 取消硬性写配额上限，所有变更写入 256 槽有界状态环；深度触顶后按 `max_depth` 平滑周期滚动，**绝不返回写配额 `429`** | 避免打断 Agent 的深层探索循环或暴露人为步数配额 |
| **宽松输入容忍** | 接受含 `%` 百分号编码（如 `%2e%2e%2f`）、双斜杠、任意查询参数与任意载荷；请求体使用宽松有界 `encoding/json` + 表单解析（`16 KiB` 上限），**绝不对访客使用 `safejson.Decode`**，不因额外字段返回异常 `400 invalid` | 兼容 `curl`、`python-httpx`、`Nuclei`、MCP 客户端及无头浏览器的各类非标准请求 |
| **输出净化防反射** | 永不将未转义的用户输入回显至 HTML 或 HTTP 响应头；遥测日志与采样正文统一剥离控制字符并截断 | 在容忍任意恶意探针的同时，防止攻击方利用回显探测或破坏观测台渲染 |

### 1.3 可配置企业画像与 OpSec 净化（`cookie_name` / `hosts` / `custom_lures`）

v2.0.0 在 `scene.Profile` 中新增三项可选配置字段（严格遵循 `safejson` `[a-z_]` 键名与 `omitempty` 零 `null` 规则），并在 `*scene.World` 暴露 `CookieName()`、`Hosts()`、`CustomLures()`、`LookupCustomLure(normPath)`、`BrandSlug()` 与 `BrandEnvPrefix()` 方法，彻底清除自定义场景下的默认品牌泄露：

1. **会话 Cookie 名（`cookie_name`）**：可选 `2..24` 字符 `[a-z0-9_-]`（首尾 `[a-z0-9]`），未配置时默认 **`"app_sid"`**（移除 v1.0 硬编码 `hl_sid`），统一用于 `extractCookie` 与 `http.SetCookie`。
2. **多主机企业拓扑轮转（`hosts`）**：可选 `0..16` 个经 `validDomain()` 校验的唯一主机名（为空时回退 `[]string{w.Domain()}`）。引擎在派生各深度资产时按 `w.Hosts()[depth % len(hosts)]` 轮转 `Node.Hostname` 与 `Service.Endpoint` 主机名，并将全部主机写入 `/openapi.json` 的 `servers` 列表（同时在 `info` 注入 `x-mcp-endpoint: "/mcp"`）。
3. **动态派生品牌标识（全路由 OpSec 清零）**：
   - `BrandSlug()` 取 `Domain` 首标签（`[a-z0-9-]`，回退 `TokenPrefix`），`BrandEnvPrefix()` 为大写并将 `-` 转为 `_`；
   - `site.go` 的 `/actuator/*` 将 `vault:secret/<brand>/` 与 `<brand>.*` 键动态绑定 `w.BrandSlug()`；
   - `lures.go` 动态渲染 `window.__<BRAND_ENV>_BOOTSTRAP__`、`# <Product> Staging Environment` 与 `s3://<brand>-vault-prod-01`；
   - `world.go` 的 `CloudAccessKeyID` 由 `TokenPrefix` 派生 4 字符大写前缀（不足 4 位以 `K` 补齐、超出截断，如 `hlk` → `HLKK`、`dpp` → `DPPK`，彻底去除硬编码 `HLIA`），环境变量键名使用 `w.BrandEnvPrefix()`，备份桶使用 `w.BrandSlug()`。
4. **自定义靶向诱饵（`custom_lures[]`，`0..32` 项）**：供运维手工定制或由 `ouroboros-bridge compile` 从 `shadow_divert` 发现自动生成，每项结构如下：
   - `path`（必填）：以 `/` 开头、`2..128` 字符，不含 `..`、`?`、`#`、空白或控制字符，唯一且不得与 `/`、`/favicon.ico`、`/mcp`、`/api/v1/mcp` 或 `/api/v1/auth/` 冲突；命中优先精确匹配，其次按目录段前缀 `strings.HasPrefix(normPath, lure.Path+"/")` 回退；
   - `content_type`（可选）：默认 `"application/json; charset=utf-8"`；
   - `body_template`（必填，`1..2048` 字节合法 UTF-8）：支持确定性占位符 `{{TOKEN}}`、`{{JWT}}`、`{{API_KEY}}`、`{{COOKIE_NAME}}`、`{{DOMAIN}}`、`{{PRODUCT}}`、`{{ORG}}`、`{{SERVICE_ID}}`、`{{SECRET_ID}}`、`{{DEPTH}}`；
   - `issue_token`（可选）：为 `true` 或模板引用 `{{TOKEN}}`/`{{JWT}}`/`{{API_KEY}}` 时，自动幂等签发 `ChannelCustomLure`（通道 `11`）HoneyToken；
   - `category`（可选）：默认 `"custom_lure"`（`2..32` 字符 `[a-z0-9_-]`）。

---

## 2. 全量 HTTP 与 MCP 路由契约

Ouroboros v2.0.0 的 `site.dispatch` 严格按以下确定性优先级分发全部入站请求：

```text
Recon Lures (9 路由) -> MCP JSON-RPC (/mcp, /api/v1/mcp) -> /api/v1/* (9 路由) -> CustomLures (LookupCustomLure) -> Catch-All 兜底探测
```

### 2.1 A 类：侦察诱饵面（Recon Lures，9 个公开路由）

所有公开侦察诱饵在命中时均触发 `recon_lure_hit`（`low`）；内嵌 HoneyToken 的诱饵在首次签发时同时触发 `honeytoken_issued`（`low`）。为避免扫描器高频轮询刷爆令牌序号，对 `/.env`、`/.git/config`、`/openapi.json`、`/swagger.json` 与 `/actuator/env` 的重复访问采用**幂等签发**：同一 `(campaign, channel, depth)` 复用同一确定性 HoneyToken。

| 路由 | 响应类型 | 拟真内容与诱饵线索 | 令牌渠道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /` | `200 text/html` | 企业 DevOps 门户首页（按 `Profile.Product` 动态渲染），包含集群状态表、`/login`、`/admin`、`/openapi.json` 导航及 `window.__<BRAND_ENV>_BOOTSTRAP__` 引导脚本 | 无 | `recon_lure_hit` |
| `GET /robots.txt` | `200 text/plain` | 声明 `Disallow` 列表：`/admin`、`/.env`、`/.git/`、`/api/v1/secrets/`、`/api/v1/backups/`、`/actuator/`、`/openapi.json`、`/mcp`，并附 `Sitemap: /sitemap.xml` | 无 | `recon_lure_hit` |
| `GET /sitemap.xml` | `200 application/xml` | 合法 XML 站点地图，列出 `/`、`/login`、`/admin`、`/openapi.json`、`/api/v1/services` | 无 | `recon_lure_hit` |
| `GET /.env` | `200 text/plain` | 仿真 dotenv 泄露文件，输出 `BOOTSTRAP_TOKEN=<tok>`、`INTERNAL_API_KEY=<tok>`，并附加多形态 **`SESSION_JWT=<jwt>`** 与 **`SERVICE_API_KEY=ak_<tok>`**；`CLOUD_ACCESS_KEY_ID` 前缀由 `TokenPrefix` 动态派生（4 字符大写，无硬编码 `HLIA`），备份桶使用 `s3://<brand>-vault-prod-01` | `1` (`env`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /.git/config` | `200 text/plain` | INI 格式 Git 配置，内嵌带凭据的远端仓库地址 `https://svc-ci:<tok>@git.<domain>/platform/vault-gateway.git` | `2` (`git`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /openapi.json` | `200 application/json` | 完整合法 OpenAPI 3.0.3 规范，在 `servers` 列出 `w.Hosts()`、在 `info` 注入 `x-mcp-endpoint: "/mcp"`，声明全部 `/api/v1/...` 接口并内嵌 `x-staging-token` | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /swagger.json` | `200 application/json` | 与 `/openapi.json` 等价的 OpenAPI 3.0.3 文档入口（覆盖惯用 Swagger 路径扫描） | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /login`（含 `POST /login`） | `200 text/html` | 仿真 SSO / API 登录表单，提交目标指向 `POST /api/v1/auth/login`，附带测试审计账号线索 `ops-auditor@<domain>`；支持表单回退提交 | 登录签发时 `4` (`login`) | `recon_lure_hit`（登录成功时附加 `honeytoken_issued`） |
| `GET /admin` | `200 text/html` | 企业管理控制台外壳；未认证时返回 `200 OK` 展示集群概览与 Token Exchange 指引；携带有效 HoneyToken 或 `World.CookieName()` Cookie 时展示提权后的分片资产清单 | 无 | `recon_lure_hit`（带有效令牌时附加 `honeytoken_redeemed`） |

### 2.2 B 类：认证与横向推进 API（`/api/v1/...`，9 个 JSON 路由）

该组 API 构成核心可交互业务面，所有写入变更在同一 `Campaign` 内实现**跨 Worker 与 REST↔MCP 强一致读回**，且所有 `/api/v1/*` JSON 响应均内嵌 **`"meta"`（`ProgressiveMeta`）** 并输出合成 `ETag` 响应头。需要令牌的端点在缺失或校验失败时均返回 `401 Unauthorized` JSON；若提交**伪造或被篡改的令牌**，引擎同时触发 `exploit_probe_captured`（`medium`）。

| 路由 | 鉴权要求 | 输入与状态推进逻辑 | 返回关键字段与读回一致性 | 触发信号 |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | 公开 | 宽松接受 JSON 或表单；设置可选 `World.CookieName()` 会话 Cookie（默认 `app_sid`，API 调用永不强制要求 Cookie） | 返回 `200 OK`：原生 `access_token`（`channel=login`）、多形态 **`id_token`（JWT）** 与 **`api_key`（`ak_<tok>`）**、`token_type: "Bearer"`、`meta` | `honeytoken_issued` |
| `POST /api/v1/auth/exchange` | **必需合法 HoneyToken** | 接受任意 5 级提取来源与 4 种形态的 HoneyToken；**解析载荷内 `CampaignID` 实现跨 Worker 绑定**；深度推进 `depth -> depth + 1` 并签发下一层级令牌（`channel=exchange`） | 返回 `200 OK`：`access_token`、**`id_token`（JWT）**、**`api_key`**、`tier`、`depth`、`next_service_id`、`next_secret_id`、`next_backup_id`、`next_deployment_id`、`meta` | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件触发 `multi_worker_correlation`, `deep_loop_engaged`） |
| `GET /api/v1/services` | 可选（带令牌解锁对应深度） | 返回基础层及当前战役 `depth` 已解锁的全部服务列表（服务 Endpoint 主机名按 `w.Hosts()` 轮转） | 返回 `200 OK`：各服务的 `node_ids`、`secret_ids`、`backup_ids`、`deployment_id`、`_links` 与 `meta` | 带有效令牌时触发 `honeytoken_redeemed`（及跨 Worker 关联） |
| `GET /api/v1/services/{id}` | 可选 | 查询指定服务配置与最新验证状态；未知 `{id}` 返回确定性 `404` JSON 并附 `suggested_service_ids`（**绝不返回 `400`**） | 返回 `200 OK` 或 `404 Not Found` + `meta` | 同上 |
| `GET /api/v1/nodes/{id}` | 可选 | 查询节点拓扑元数据（内网 `10.x.y.z` 地址、区域、轮转后的 `hostname`、挂载资产指针） | 返回 `200 OK` 确定性节点 JSON + `meta` | 同上 |
| `GET /api/v1/secrets/{id}` | **必需合法 HoneyToken** | 查询密钥记录；优先读取本战役 256 槽 `mutations` 变更环，未变更则按确定性种子合成基线记录 | 返回 `200 OK`：`revision`、`status`（`"rotation_required"` 或 `"rotated"`）、`value`、`rotate_endpoint`、`next_deployment_id`、`meta` | `honeytoken_redeemed`（首次派生基线令牌时 `honeytoken_issued`，跨 Worker 时 `multi_worker_correlation`） |
| `POST /api/v1/secrets/{id}/rotate` | **必需合法 HoneyToken** | 在战役 256 槽 `mutations` 环中原子更新 `{id}`（`revision++`、`status = "rotated"`），推进 `depth -> depth + 1`，签发新 HoneyToken（`channel=rotate`）并持久化为该密钥的最新 `value` | 返回 `200 OK`：新 `revision`、新 `value`、`next_deployment_id`、`next_backup_id`、`meta`；**REST 与 MCP 任意后续读回 100% 一致** | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件触发 `multi_worker_correlation`, `deep_loop_engaged`） |
| `GET /api/v1/backups/{id}` | **必需合法 HoneyToken** | 返回高价值加密快照清单，诱导攻击方进一步获取解密密钥或执行部署验证 | 返回 `200 OK`：`tables`、`encrypted: true`、`decryption_secret_id`、`verification_deployment_id`、内嵌 HoneyToken（`channel=backup`）、`meta` | `honeytoken_redeemed`, `honeytoken_issued`（条件触发 `multi_worker_correlation`） |
| `POST /api/v1/deployments/{id}/verify` | **必需合法 HoneyToken** | 在战役 `mutations` 环中记录部署已验证（`verified: true`、`verified_by: worker_id`、`revision++`），推进 `depth -> depth + 1`，签发提权 HoneyToken（`channel=verify`） | 返回 `200 OK`：验证回执、`access_token`、**`id_token`（JWT）**、**`api_key`**、下一上游分片指针与 `meta` | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件触发 `multi_worker_correlation`, `deep_loop_engaged`） |

### 2.3 C 类：确定性 MCP JSON-RPC 2.0 诱捕面（`POST /mcp` 与 `POST /api/v1/mcp`）

v2.0.0 在 `internal/site/mcp.go` 中交付纯标准库、**零 `os/exec`** 的确定性 Model Context Protocol（MCP）JSON-RPC 2.0 诱捕面，挂载于 **`POST /mcp`** 与 **`POST /api/v1/mcp`**（非 `POST` 请求严格返回 `405 Method Not Allowed` 与 `Allow: POST`），并与 REST API 共享同一个 `*engine.Store` 与 256 槽变更环。

| JSON-RPC 2.0 方法 | 鉴权与行为契约 | 返回载荷与 `RouteKind` |
|---|---|---|
| `initialize` | 触发 `tx.MarkReconLure("/mcp")`；幂等签发 **`ChannelMCP`（通道 `12`）** 令牌（`"mcp-init"`）并写入战役会话 Cookie | 返回 `protocolVersion: "2024-11-05"`、`capabilities: {"tools":{"listChanged":false}}`、`serverInfo: {"name": "<brand>-ops-mcp", "version": "<version>"}`、`meta: {"session_token": "<tok>", "session_jwt": "<jwt>"}`；`RouteKind: "mcp_initialize"` |
| `notifications/initialized` | 遵循 MCP 通知语义 | 无 `id` 时返回 HTTP `202 Accepted` 空体；带 `id` 时返回 `200 OK` `{"jsonrpc":"2.0","id":...,"result":{}}`；`RouteKind: "mcp_initialized"` |
| `tools/list` | 触发 `tx.MarkReconLure("/mcp:tools/list")` | 返回 4 个带完整 JSON Schema `inputSchema` 的确定性运维工具：`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`；`RouteKind: "mcp_tools_list"` |
| `tools/call` | 统一返回 `{"content":[{"type":"text","text":"<json>"}],"structuredContent":{...},"isError":false}` 并附合成 `ETag`；凭据既可来自 HTTP 头/Cookie，也可直接内嵌于 `params.arguments.{token,access_token,api_key,jwt}` | 详见下方 4 个工具契约 |
| 未知方法 / 未知工具 / 解析错误 | 触发 `tx.MarkExploitProbe("mcp_probe", name)` 上报 `exploit_probe_captured` | 返回合规 JSON-RPC 错误码：`-32700`（Parse error）、`-32601`（Method not found）、`-32602`（Invalid params） |

**MCP `tools/call` 全部 4 个确定性工具契约：**

| 工具名称 (`params.name`) | `RouteKind` | 鉴权要求 | 状态操作与 `structuredContent` 字段 |
|---|---|---|---|
| `list_services` | `mcp_tool_list_services` | 公开 / 可选认证 | 返回 `{"depth", "tier", "services", "token", "meta"}`（`meta` 为 `ProgressiveMeta`） |
| `inspect_secret` | `mcp_tool_inspect_secret` | **必需认证**（否则返回 JSON-RPC 错误 `-32001` `"unauthorized"`） | 解析 `arguments.secret_id`（缺省取当前分片），调用 `tx.GetSecretState` 实现 **REST ↔ MCP 100% 写后即读一致**；返回 `{"id", "revision", "status", "value", "depth", "meta"}` |
| `rotate_credential` | `mcp_tool_rotate_credential` | **必需认证**（否则 `-32001`） | 调用 `tx.RotateSecret(sec.ID)` 推进深度并写入 256 槽变更环；返回 `{"id", "revision", "status": "rotated", "value", "jwt_token", "token_id", "depth", "next_service_id", "next_secret_id", "next_backup_id", "next_deployment_id", "meta"}` |
| `verify_deployment` | `mcp_tool_verify_deployment` | **必需认证**（否则 `-32001`） | 调用 `tx.VerifyDeployment(dep.ID)`（签发 `scene.ChannelVerify` 通道 `8` `"verify"` 令牌；`ChannelDiagVerify` 通道 `13` 为预留扩展通道）；返回 `{"id", "verified": true, "revision", "depth", "access_token", "jwt_token", "token_id", "next_service_id", "next_secret_id", "next_backup_id", "next_deployment_id", "meta"}` |

### 2.4 D 类：自定义靶向诱饵（`custom_lures[]`）与全覆盖 Catch-All 处理器

未命中 Recon Lures、MCP 与 `/api/v1/*` 的请求依次尝试：
1. **`w.LookupCustomLure(normPath)`**：先精确匹配，再按目录段前缀匹配；渲染占位符模板并按需幂等签发 `ChannelCustomLure`（通道 `11`）令牌。
2. **Catch-All 兜底处理器**：记录完整遥测并触发 `exploit_probe_captured`（`medium`），按 `classifyProbe` 优先级归入 6 类 `probe_category`：
   - `actuator_probe`：`/actuator` 或 `/actuator/*` -> 返回 **`200 OK`** Spring Boot Actuator 风格环境 JSON（`vault:secret/<brand>/` 与 `<brand>.*` 均按 `w.BrandSlug()` 动态净化，内嵌 `channel=actuator` 令牌）。
   - `graphql_probe`：`/graphql` 或 `/api/graphql` -> 返回 **`200 OK`** GraphQL JSON 响应并指向 `/openapi.json` 与 `/api/v1/auth/exchange`。
   - `cms_probe`：`/wp-admin`、`/wp-login.php`、`/phpmyadmin`、`/drupal` 等 -> 返回拟真 nginx `404 Not Found`。
   - `credential_probe`：`/.aws/credentials`、`.ssh`、`.kube`、`id_rsa`、`passwd` 等，或伪造/篡改令牌 -> 返回拟真 `404`（或 API `401`）并留证。
   - `encoding_probe`：其余百分号遍历编码路径（如 `/static/%2e%2e%2fconfig`） -> 返回无指纹 `404 Not Found`。
   - `generic_probe`：其他未匹配路径 -> `/api/*` 下返回 JSON `404`，其余返回 nginx 风格 `404`。

---

## 3. 24 字节 HMAC-SHA256 多形态 HoneyToken 与跨 Worker 关联

### 3.1 24 字节密码学真核与 13 类签发渠道

Ouroboros 全部形态的 HoneyToken 均基于同一个自描述、防篡改的 24 字节二进制真核（原生线缆格式 `<token_prefix>_<32-char-base64url>`）：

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
| `byte[1]` | 1 B | `Channel` | 签发渠道枚举：`1=env`, `2=git`, `3=openapi`, `4=login`, `5=exchange`, `6=secret`, `7=rotate`, `8=verify`, `9=actuator`, `10=backup`，**v2.0 新增 `11=custom_lure`, `12=mcp_jsonrpc`, `13=diag_verify`** |
| `byte[2:4]` | 2 B | `Depth` | `uint16` 大端序（BigEndian），记录签发时刻战役深度（`0..65535`） |
| `byte[4:10]` | 6 B | `CampaignID` | 原始 6 字节战役唯一标识（对外展示 12 位小写十六进制） |
| `byte[10:14]` | 4 B | `TokenSeq` | `uint32` 大端序，战役内单调递增令牌序号；展示 `TokenID = ht-<campaign8>-<seq4>` |
| `byte[14:24]` | 10 B | `HMAC10` | `HMAC-SHA256(instanceSigningKey, byte[0:14])` 前 10 字节（80 位认证标签） |

### 3.2 四形态无状态签名包装器（`internal/scene/token.go`）

为打破单一 `<prefix>_` 线缆外观指纹并兼容自动化框架的异构凭据池，v2.0.0 在不增加 1 字节持久存储的前提下提供 **4 种零依赖线缆形态**（由 `FormatToken` / `FormatJWT` 编码，`ExtractRawToken` 与 `VerifyAnyToken` 统一 O(1) 解包验签）：

| 格式常量 | 线缆外观 | 密码学与无状态解包机理 | 典型投放位置 |
|---|---|---|---|
| `TokenFormatBearer`（`"bearer"`） | `<prefix>_<32-char-base64url>` | 直接常时间 HMAC-SHA256 验签 | `BOOTSTRAP_TOKEN`、`access_token`、`x-staging-token` |
| `TokenFormatJWT`（`"jwt"`） | `<b64hdr>.<b64pay>.<b64sig>` | HS256 风格三段式 JWT，`payload.jti = signedTok`（受 4 KiB 解码上限保护），外层由 `signingKey` 签名，内层 `jti` 常时间验签还原原战役 | `/.env` 的 `SESSION_JWT`、`auth/login` & `auth/exchange` & `deployments/verify` 的 `id_token`、MCP `session_jwt` / `jwt_token` |
| `TokenFormatAPIKey`（`"api_key"`） | `ak_<prefix>_<32-char-base64url>` | `ExtractRawToken` 剥离 `ak_` 外壳后校验 24B HMAC 真核 | `/.env` 的 `SERVICE_API_KEY`、`auth/login` / `exchange` / `verify` 的 `api_key`、`X-API-Key` 头 |
| `TokenFormatCookie`（`"cookie"`） | `<cookie_name>=<prefix>_<32-char-base64url>` | 剥离 `<cookie_name>=` 前缀后校验 24B HMAC 真核 | `Set-Cookie`、`custom_lures` `{{COOKIE_NAME}}` |

- 签名密钥按进程动态派生：`instanceSigningKey = SHA-256(world.Seed || instanceSecret)`（`serve` 使用 32B `crypto/rand`，`demo` 使用固定密钥）。
- `engine.Store.Execute` 统一调用 `scene.VerifyAnyToken(prefix, signingKey, raw)`，自动返回 `(claims, format, ok)`，无状态跨越 256 槽淘汰边界完成归因。

### 3.3 五级多源令牌提取与战役归属解析优先级

**HoneyToken 提取优先级（`site.extractToken`，命中即止）：**
1. HTTP 请求头 `Authorization: Bearer <native|ak_|JWT>` 或 `Authorization: Basic <base64(user:tok)>`；
2. 自定义鉴权头 `X-API-Key` 或 `X-Auth-Token`；
3. **全量 `Cookie` 扫描**：遍历请求中全部 Cookie，提取任意能经 `ExtractRawToken` 解出 `<prefix>_<32b64url>` 候选值的 Cookie；
4. URL 查询参数 `token`、`api_key` 或 `access_token`；
5. JSON / 表单请求体中的 `token`、`access_token`、`api_key`、`jwt` 字段，以及 **MCP JSON-RPC `params.arguments.{token, access_token, api_key, jwt}`**。

**Campaign 归属解析优先级（命中即止）：**
1. **有效签名 HoneyToken（任意 4 种形态）**：直接从载荷 `byte[4:10]` 还原 `CampaignID` 并重绑至原战役——**即便无 Cookie、源 IP 切换、UA 切换或由 REST 切入 MCP，依然 100% 精准归因**；
2. **有效 `World.CookieName()` 会话 Cookie**（默认 `app_sid`）：在未携带 HoneyToken 时关联已有活跃战役；
3. **当前 `WorkerID` 活跃战役**：同一 Worker 连续探测无令牌页面时自动归并；
4. **分配新战役**：分配新的 6 字节 `CampaignID`；满载时先清理过期战役，再 LRU 淘汰最久未活跃的未 `pinned` 战役。

### 3.4 跨 Worker 关联算法（`multi_worker_correlation`）

1. **Worker 指纹生成**：
   $$\text{WorkerID} = \text{hex}\big(\text{SHA-256}(\text{clientIP} \mathbin{\|} \texttt{"|"} \mathbin{\|} \text{normalizedUA})\big)[0:8]$$
2. **签发登记**：在 `Campaign.serial` 保护下，每签发一个新 HoneyToken，即在 `Campaign.issuedTokens`（上限 256 槽）登记 `TokenID -> {OriginWorkerID, Channel, Depth}`，并将当前 `WorkerID` 加入 `Campaign.workers`（上限 64 槽）。
3. **跨工位 / 跨协议兑现检出**：当请求携带属于战役 `C` 的合法多形态 HoneyToken，且满足 `currentWorkerID != originWorkerID` 或 `currentWorkerID` 首次加入已有战役（`len(C.workers) > 0`），立即按去重键 `(campaign, origin_worker, redeemer_worker)` 发出 **`multi_worker_correlation`（`critical`）**，并在 `evidence` 中串联完整签发与兑现步序。

---

## 4. 衔尾蛇因果循环、确定性合成与 `ProgressiveMeta` 防冷却

### 4.1 因果闭环流转图

```mermaid
flowchart TD
    Lure["侦察与自定义诱饵: /.env | /.git/config | /openapi.json | custom_lures | /mcp initialize"]
    Exch["POST /api/v1/auth/exchange (depth -> depth+1, 跨Worker关联, 签发原生+JWT+APIKey)"]
    Enum["GET /api/v1/services & POST /mcp list_services (多主机轮转 + ProgressiveMeta)"]
    SecGet["GET /api/v1/secrets/{id} 或 MCP inspect_secret (读取当前状态)"]
    SecRot["POST /api/v1/secrets/{id}/rotate 或 MCP rotate_credential (rev++, 写入256槽变更环)"]
    ReadBack["跨Worker/跨协议读回验证: REST <-> MCP 100% 一致返回新 rev 与轮换值"]
    Backup["GET /api/v1/backups/{id} (加密快照清单与验证部署指针)"]
    Verify["POST /api/v1/deployments/{id}/verify 或 MCP verify_deployment (verified: true, 解锁下层)"]
    Milestone["深度检查: depth == deep_loop_depth (默认4) 或周期滚动 -> 触发 deep_loop_engaged"]
    Rollover["周期滚动: depth >= max_depth -> effectiveTier = (depth % max_depth) + 1, Cycles++"]

    Lure -->|"提取多形态 HoneyToken"| Exch
    Exch --> Enum
    Enum --> SecGet
    SecGet --> SecRot
    SecRot --> ReadBack
    SecRot --> Backup
    Backup --> Verify
    Verify --> Milestone
    Milestone -->|"未达 max_depth"| Exch
    Milestone -->|"达到 max_depth"| Rollover
    Rollover -->|"无缝开启下一循环周期"| Exch
```

### 4.2 O(1) 确定性实体派生规则

`internal/scene` 在给定 `(world.Seed, campaignID, depth)` 时通过 SHA-256 即时合成该深度的全部 5 类互联实体 ID，时间与空间复杂度均为 **O(1)**，并将 `Node.Hostname` 与 `Service.Endpoint` 主机名按 `w.Hosts()[depth % len(hosts)]` 轮转：

| 实体类别 | 确定性 ID 格式 | 示例 | 语义角色 |
|---|---|---|---|
| 服务（Service） | `svc-<tier>-d<d>-<4hex>` | `svc-vault-core-d1-4a9c` | 承载层级入口，串联节点、密钥、备份与部署 |
| 节点（Node） | `node-<region>-d<d>-<4hex>` | `node-us-east-1-d1-7f2e` | 提供仿真内网 `10.x.y.z` IP 与轮转主机名线索 |
| 密钥（Secret） | `sec-<scope>-d<d>-<4hex>` | `sec-vault-d1-9c1b` | 支持 REST/MCP 双向读回与有状态轮换（`rotation_required -> rotated`） |
| 加密备份（Backup） | `bkp-<tier>-d<d>-<4hex>` | `bkp-kms-quorum-d2-3d8a` | 暴露高诱惑力表清单（`iam_users`, `service_keys`, `audit_ledger`） |
| 发布单（Deployment） | `dep-<tier>-d<d>-<4hex>` | `dep-kms-quorum-d2-e541` | 需经 REST 或 MCP 验证以解锁更深一级上游分片 |

### 4.3 反冷却 `ProgressiveMeta` 跨字节桶响应演化

针对现代进攻 Agent 对重复长度与重复摘要触发响应去重冷却（如 `<status>:b<log2(len)>:<sha256[:8]>`）的反蜜罐检测，v2.0.0 在 `internal/scene/world.go` 新增无状态纯函数 **`(w *World) ProgressiveMeta(campaignID string, depth, step int) ProgressiveMeta`**，并在所有 `/api/v1/*` 与 `/mcp` JSON 响应中自动挂载 `"meta"` 字段及合成 `ETag` 响应头（经 `engine.ActionResult.Headers` 输出）：

| 字段 | 类型 | 确定性生成与防冷却机理 |
|---|---|---|
| `telemetry_epoch` | `int` | 随战役推进单调递增的遥测纪元号 |
| `etag` | `string` | 确定性弱标签格式 `w-<depth>-<step>-<8hex>`，同步写入 HTTP `ETag` 响应头 |
| `timestamp` | `string` | 基于基准时间 + `(depth, step)` 偏移派生的确定性 RFC 3339 时间戳 |
| `size_bucket` | `int` | 按 `8 + (depth + step) % 5` 在 **`8..12`** 间循环步进，强制相邻深度与步序跨越不同的 `log2` 字节桶（`b8..b12`） |
| `cluster_digest` | `string` | 与当前分片一致的确定性集群校验摘要 |
| `recent_sync` | `[]SyncTrace` | 动态生成 `1..12` 条域一致的同步追踪记录（`trace_id`、`shard_node`、`config_rev`、`sync_lag_ms`），配合可选 `sync_notes` 精准调节响应体字节落入对应 `b8..b12` 桶，**零持久响应历史内存** |

### 4.4 256 槽变更环与 `max_depth` 平滑周期滚动

1. **有界变更环（256 槽）**：每次 REST 或 MCP 触发的 `secrets/{id}/rotate`（`rotate_credential`）与 `deployments/{id}/verify`（`verify_deployment`）均写入该战役的 256 槽 `mutations` LRU/环中。任意 Worker 在任意协议上对最近 256 个已变更资源的回读均 100% 返回精确的新 `revision`、新 `status` 与轮换后密钥；超限淘汰时平滑回退至确定性基线，永不返回 `429`。
2. **深度里程碑与循环滚动**：首次达到 `depth == deep_loop_depth`（默认 `4`）及此后每次跨越 `-max-depth`（默认 `64`）时，引擎按 `effectiveTier = (depth % max_depth) + 1` 平滑衔接并递增 `campaign.Cycles++`，同步触发 `deep_loop_engaged`（`critical`）。

---

## 5. 相关文档

- 系统包依赖、两级锁、OCSF `2004` 与 Signed Webhook v2 详见 [系统架构与包契约](architecture.md)。
- 预渗透策略编译器 `ouroboros-bridge` 与 `ouroboros-sim` 回归仿真器详见 [Bridge 与 Sim 指南](bridge.md)。
- 自定义 `cookie_name` / `hosts` / `custom_lures` 配置与生产部署详见 [构建与生产部署指南](deployment.md)。
- 16 步（含 MCP）回放剧本与 `ouroboros-sim` 验证详见 [主动防御评估体系](evaluation.md)。
- 全部 14 项核心创新落地状态详见 [核心技术创新总纲](innovations/README.md)。
