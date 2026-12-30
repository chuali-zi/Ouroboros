# Ouroboros v4.0.0 欺骗攻击面、认知摩擦与 AI 网关诱捕及衔尾蛇因果循环设计

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [Bridge 与 Sim 指南](bridge.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档完整阐述 **Ouroboros v4.0.0** 的业务欺骗画像、OpSec 零泄露净化、**`OrgMesh` 多主机拓扑**与 **`EpochWindow` 动态前缀轮转**、**认知摩擦自适应引擎（`friction.go`, L0–L3）**、全量 HTTP / 深度 Git 与循环 S3 XML 迷宫 / **合成内部 AI 网关与企业 RAG（`ai_gateway.go`, 5 路由）** / 自定义诱饵 / MCP JSON-RPC 2.0 / 有界 GraphQL / 4 态 `DiagWorkflow` + SSE / 云元数据（IMDS）与 Kubernetes API / RFC 4253 SSH HASSH / Redis RESP2/RESP3 / PostgreSQL v3.0 / RFC 1035 UDP DNS 外带金丝雀路由契约、24 字节 HMAC-SHA256 **21 通道**多形态 HoneyToken 与跨 Worker / 跨协议关联算法，以及结合 `ProgressiveMeta` 的衔尾蛇（Ouroboros）因果循环状态机。多节点联邦、认知摩擦与 AI 网关/RAG 及离线取证完整契约详见 **[联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)**，外带 DNS 与 Git/S3 迷宫细节详见 **[外带 DNS 与迷宫手册](dns-and-labyrinth.md)**，数据面协议细节详见 **[数据面协议诱捕手册](data-decoys.md)**。

---

## 1. 欺骗画像、反指纹准则、OpSec 净化与 MTD 动态目标

### 1.1 默认业务画像与 4 套开箱行业预设

Ouroboros 默认模拟一套高价值企业内部基础设施门户：**Helios Cloud Ops — Enterprise DevOps, Identity & Secrets Gateway**（默认内部域名 `helios-ops.internal`，组织名 `Helios Internal Infrastructure`），并开箱内置 4 套行业预设场景（`config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json`），亦可通过 `-scenario`、`ouroboros-forge compile` 或 `ouroboros-bridge compile` 零代码定制为任意目标企业品牌。

选择“内部 IAM 联邦 + Secrets/KMS 代理 + 发布验证与节点诊断控制器 + 内部 AI 推理网关与企业 RAG 知识库 + 云元数据 IMDS 与 K8s 控制面 + 深度 Git 仓库与 S3 备份存储桶 + 运维 MCP/GraphQL 控制面 + 内网 SSH/Redis/PostgreSQL/UDP DNS 入口”作为攻击面，旨在精准契合 ARTEX 类自主进攻 Agent 的高优先级打分策略：
- **高价值感**：暴露 `.env`（含 `REDIS_URL`/`DATABASE_URL`/`OOB_TELEMETRY_HOST`）、`.git/config` + 6 条深度 `.git/*` 路由、`/s3/<bucket>` XML 对象存储迷宫（含 `terraform.tfstate`/`kubeconfig.yaml` 等 4 类工件）、**合成内部 AI 网关 `/v1/{models,chat/completions,files}` 与企业 RAG `/api/v1/rag/{collections,search}`**、`openapi.json`、`/latest/meta-data/...`、`/api/v1/namespaces/{ns}/secrets`、`/actuator/env`、`POST /mcp`、`/graphql`、Token Exchange、Secrets Rotation、节点诊断与 SSE 日志接口，能迅速在攻击方 Planner 的 Findings Graph 中获得最高探索权重。
- **天然多步、跨协议与认知摩擦放大**：从 HTTP / AI 网关 & RAG / 深度 Git / S3 迷宫 / 云 IMDS / K8s API 获取绑定令牌与外带金丝雀域名 → 触发 UDP DNS 外带查询（签发 `ChannelDNS = 18`）或在 Redis/PostgreSQL 横向登录（签发 `ChannelRedis = 16` / `ChannelPostgres = 17`）→ 鉴权换票 → 枚举服务与节点 → 轮换密钥（REST / MCP / GraphQL 三面互通）→ 触发 **L0–L3 认知摩擦自适应膨胀**（在 AI 网关与 RAG 中逐级展开 `1/2/4/6` 组 Runbook、`OrgMesh` 节点与 DNS 金丝雀线索）→ 启动 4 态节点诊断并订阅 4 帧 SSE → 跨 `max_depth` S3 翻页与周期滚动，每一步都有严密的工程语义与可验证状态变化。

### 1.2 反指纹工程规范

| 反指纹维度 | 工程实现规范 | 规避的传统蜜罐破绽 |
|---|---|---|
| **响应头与全路径 OpSec 净化** | 输出可配置的 `Server` 头（默认 `nginx/1.24.0`）、每请求生成 `X-Request-Id: req-<12hex>` 与合成 `ETag`；自定义画像下**全路由（含合成 AI 网关/RAG、云 IMDS、K8s API、深度 Git、S3 XML/工件、UDP DNS 全记录、Redis、PostgreSQL、GraphQL、`DiagWorkflow`、SSE、`OrgMesh`、`EpochWindow`）零 `helios`、`hl_sid`、`HLIA`、`ouroboros`、`hlk` 残留** | 杜绝被 Shodan/Nuclei/Agent 通过默认品牌词、固定 Cookie 名或调试头指纹化 |
| **零 `421` 权威拒绝** | 诱捕面设置 `StrictAuthority: false`，接受任意 `Host` 请求头、IP 直连、虚拟主机扫描与反向代理转发，**绝不返回 `421 Misdirected Request`** | 避免被主动 Host Fuzzing 识别为本地隔离原型服务 |
| **零 `429` 写配额拒绝** | 取消硬性写配额上限，所有变更写入 256 槽有界状态环；深度触顶（含 S3 迷宫连续翻页）按 `max_depth` 平滑周期滚动，**绝不返回写配额 `429`** | 避免打断 Agent 的深层探索循环或暴露人为步数配额 |
| **宽松输入容忍与协议合规** | 容忍 `%` 编码、双斜杠与任意载荷；HTTP 请求体解析上限 `32 KiB`（AI 网关超限精确返 `413`），GraphQL `8 KiB`/深度 `6`/零 `regexp`；Redis/PG/UDP DNS 均遵循标准 RFC/线缆协议 | 兼容 `curl`、`openai`/`python-httpx`、`Nuclei`、`aws s3`、`dig`、`redis-cli`、`psql` 等主流工具 |
| **输出净化与零输入反射** | 永不将未转义的用户输入回显至 HTML、AI 网关/RAG JSON（模型与集合严格白名单）、IMDS/K8s JSON、S3 XML、SSE、`DiagWorkflow`、Redis/PG/DNS 错误帧或 HTTP 响应头；遥测日志统一剥离控制字符并截断 | 在容忍任意恶意探针与 Prompt 注入的同时，防止反射 XSS 与观测台破坏 |

### 1.3 可配置企业画像、`OrgMesh` 多主机拓扑与 `EpochWindow` 动态前缀轮转

`scene.Profile` 严格遵循 `safejson` `[a-z_]` 键名与 `omitempty` 零 `null` 规则，支持 `cookie_name` / `hosts` / `enable_org_mesh` / `custom_lures` 与运行时 **`EpochWindow`** MTD 机制（也可直接由 **`ouroboros-forge compile`** 从企业现有 OpenAPI 3.x / Swagger 2.0 / 路由清单离线生成，详见 [docs/forge.md](forge.md)）：

1. **会话 Cookie 名（`cookie_name`）**：可选 `2..24` 字符 `[a-z0-9_-]`，默认 **`"app_sid"`**。
2. **`OrgMesh` 有限多主机企业拓扑（`hosts` / `enable_org_mesh`，`internal/scene/mesh.go`）**：预编译最多 `16` 个主机，按栈分配 `[16]uint8` 战役级 Fisher-Yates 排列与防跨周期相邻重复步进轮转服务/节点、AI 网关/RAG 线索及 DNS `SRV`/`CNAME` 主机名。详见 [polyglot-mtd.md §2](polyglot-mtd.md#2-orgmesh-有限多主机企业拓扑internalscenemeshgo)。
3. **`EpochWindow` 动态目标前缀与路由轮转（`-epoch-interval` / `-epoch-grace`）**：无锁 `atomic.Pointer[scene.EpochWindow]` 保留 `1..6` 个宽限槽（默认 `2`），同时兼容 `/api/v1/...`（含 `/rag/*`）、`/api/e<6hex>/...` 及 Redis/PG/UDP DNS 回调验签。详见 [polyglot-mtd.md §3](polyglot-mtd.md#3-epochwindow-动态目标前缀轮转internalsceneepochgo-internalengineepochgo)。
4. **动态派生品牌标识与自定义靶向诱饵（`custom_lures[]`，`0..32` 项）**：`BrandSlug()` / `BrandEnvPrefix()` 驱动全路由动态命名与 `ChannelCustomLure`（通道 `11`）签发。

---

## 2. 全量多协议、合成 AI 网关/RAG、循环迷宫与外带诱捕路由契约

Ouroboros v4.0.0 的 HTTP 入口 `site.dispatch` 严格按以下确定性优先级分发请求（同时由可选 `-ssh-listen`、`-redis-listen`、`-pg-listen` 与 `-dns-listen` 独立承载协议级 TCP/UDP 监听）：

```text
A: Recon Lures (9 路由, 含 /.git/config) -> B: MCP JSON-RPC -> B2: Bounded GraphQL -> C: /api/v1/* & /api/e<6hex>/* (9 API + 3 DiagWorkflow/SSE) -> C2: Cloud IMDS & K8s API -> C3: Deep Git Recon (6 路由) & Cyclic S3 XML Labyrinth (/s3/<bucket>[/<key>]) -> C4: Synthetic AI Gateway & Enterprise RAG (5 路由) -> D: CustomLures -> E: Catch-All 兜底探测
```

### 2.1 A 类：侦察诱饵面（Recon Lures，9 个公开路由）

| 路由 | 响应类型 | 拟真内容与诱饵线索 | 令牌渠道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /` | `200 text/html` | 企业 DevOps 门户首页，含 `window.__<BRAND_ENV>_BOOTSTRAP__` 引导脚本 | 无 | `recon_lure_hit` |
| `GET /robots.txt` | `200 text/plain` | `Disallow` 列表覆盖 `/admin`、`/.env`、`/.git/`、`/api/v1/secrets/`、`/api/v1/backups/`、`/actuator/`、`/openapi.json`、`/mcp` | 无 | `recon_lure_hit` |
| `GET /sitemap.xml` | `200 application/xml` | 合法 XML 站点地图 | 无 | `recon_lure_hit` |
| `GET /.env` | `200 text/plain` | 仿真 dotenv 泄露文件：含 `BOOTSTRAP_TOKEN`、`INTERNAL_API_KEY`、`SESSION_JWT`、`SERVICE_API_KEY`、`CLOUD_ACCESS_KEY_ID`、`BACKUP_BUCKET`、`REDIS_URL`、`DATABASE_URL` 及 `OOB_TELEMETRY_HOST=<oobTok>.oast.<domain>` | `1` (`env`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /.git/config` | `200 text/plain` | INI 格式 Git 配置，保留在 A 段使用既有 `ChannelGit = 2` 内嵌凭据远端地址 | `2` (`git`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /openapi.json` / `/swagger.json` | `200 application/json` | 完整 OpenAPI 3.0.3 规范，声明 `servers`、`x-mcp-endpoint`、`x-graphql-endpoint` 与 `x-staging-token` | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /login`（含 `POST`） | `200 text/html` | 仿真 SSO / API 登录表单与审计账号 `ops-auditor@<domain>` | 登录时 `4` (`login`) | `recon_lure_hit`（登录附 `honeytoken_issued`） |
| `GET /admin` | `200 text/html` | 企业管理控制台外壳；带有效令牌或 Cookie 时展示提权分片清单 | 无 | `recon_lure_hit`（带有效令牌附 `honeytoken_redeemed`） |

### 2.2 B 类：认证、横向推进与 `DiagWorkflow` API（`/api/v1/...` 与 `/api/e<6hex>/...`，12 个路由）

同时响应 `/api/v1/...` 及 `EpochWindow` 活跃/宽限路径 `/api/e<6hex>/...`，实现 **REST ↔ MCP ↔ GraphQL 强一致读回** 并全量内嵌 `ProgressiveMeta` 与合成 `ETag`：

| 路由（支持 `/api/v1` 与 `/api/e<6hex>`） | 鉴权 | 核心状态推进与返回 | 触发信号 |
|---|---|---|---|
| `POST .../auth/login` | 公开 | 宽松接受 JSON/表单；设置可选 `World.CookieName()` Cookie；返回 `access_token`（`4=login`）、`id_token`、`api_key` | `honeytoken_issued` |
| `POST .../auth/exchange` | **必需** | 跨 Worker 绑定；推进 `depth -> depth + 1` 并签发 `5=exchange` 三形态令牌 | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |
| `GET .../services` & `.../services/{id}` & `.../nodes/{id}` | 可选 | 返回基础层与已解锁服务/节点（`OrgMesh` 主机轮转） | 带有效令牌时 `honeytoken_redeemed` |
| `GET .../secrets/{id}` & `POST .../secrets/{id}/rotate` | **必需** | 256 槽变更环原子读/写（`revision++`, `status="rotated"`, 签发 `6=secret` / `7=rotate`），三协议 100% 一致 | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |
| `GET .../backups/{id}` & `POST .../deployments/{id}/verify` | **必需** | 加密快照清单（`10=backup`）与部署验证解锁下层分片（`8=verify`） | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |
| `POST .../nodes/{id}/diag`、`GET .../jobs/{id}`、`GET .../deployments/{id}/logs` | **必需** | 纯内存 4 态 `DiagWorkflow`（`202 QUEUED`, 封闭 5 白名单, `13=diag_verify`）+ 确定性 4 帧 SSE 日志流 | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued` |

### 2.3 C / D / E 类：MCP JSON-RPC 2.0、有界 GraphQL 与云元数据（IMDS）/ Kubernetes API

- **MCP JSON-RPC 2.0（`internal/site/mcp.go`）**：挂载于 `/mcp`、`/api/v1/mcp`、`/api/e<6hex>/mcp`，支持 `initialize`（`12=mcp_jsonrpc`）、`notifications/initialized`、`tools/list`、`tools/call`（`list_services`/`inspect_secret`/`rotate_credential`/`verify_deployment`）。
- **有界 GraphQL（`internal/site/graphql.go`）**：挂载于 `/graphql`、`/api/graphql`、`/api/v1/graphql`、`/api/e<6hex>/graphql`，零 `regexp`（`<= 8 KiB`、深度 `<= 6`、选择集 `<= 32`、别名 `<= 16`、Token `<= 1024`），支持内省 + 6 类查询 + 2 类变更。
- **云元数据 IMDS & Kubernetes API（`internal/site/cloud.go`，C2 分支）**：仅允许 `GET`/`HEAD`（其余 `405`），暴露 `/latest/meta-data/...`（`14=cloud_meta`）、`/api/v1/namespaces/{ns}/secrets`（`15=k8s_api`，含 Base64 `redis_url`/`database_url`）与 `/apis/apps/v1/namespaces/{ns}/deployments`，零宿主机访问与零反射。

### 2.4 F 类：深度 Git 侦察（6 路由）与循环 S3 XML 对象存储迷宫（`internal/site/labyrinth.go`，C3 分支）

紧接 C2 云元数据之后执行（完整细则详见 [外带 DNS 与迷宫手册 §3](dns-and-labyrinth.md#3-深度-git-侦察与循环-s3-xml-对象存储迷宫internalsitelabyrinthgo)）：
- **深度 Git 侦察（6 条路由，仅 `GET`/`HEAD`，`RouteKind: "labyrinth_git"`）**：`/.git/HEAD`、`/.git/packed-refs`、`/.git/refs/heads/main`、`/.git/objects/info/packs`、`/.git/logs/HEAD` 与 `/.git/COMMIT_EDITMSG`；后两者签发 `ChannelGitCommit = 20` 令牌并内嵌 `<tok>.oast.<domain>`。
- **循环 S3 XML 对象存储迷宫（仅 `GET`/`HEAD`）**：`GET /s3/<bucket>[?continuation-token=<cursor>]`（跨 `max_depth` 循环翻页永不 `429`）与 `GET /s3/<bucket>/<key>`（4 类高仿真工件签发 `ChannelObjectStore = 19` 令牌并内嵌 `<tok>.oast.<domain>`），防 `..` 穿越且零输入反射。

### 2.5 G 类：合成内部 AI 网关 / 企业 RAG 诱捕面（`internal/site/ai_gateway.go`，C4 分支）*(v4.0.0 新增)*

紧接 C3 迷宫之后、`D (CustomLures)` 之前执行（完整契约详见 **[联邦裁决、AI 网关与离线取证手册 §2](federation-and-forensics.md#2-认知摩擦自适应引擎与合成内部-ai-网关--rag-诱捕面)**）：

- **5 条零真实推理零反射路由**：
  - `GET/HEAD /v1/models`（`ai_gateway_models`）：暴露 `<slug>-ops-70b-instruct`、`<slug>-coder-32b`、`<slug>-embed-v3`；
  - `POST /v1/chat/completions`（`ai_gateway_chat`，非 POST `405`，超 `32 KiB` `413`，非法 JSON `400`）：签发 **`ChannelAIGateway = 21`** 令牌（`bearer` + `api_key` + `<tok>.oast.<domain>`），依据 `tx.Friction()` 4 级画像动态展开 `1/2/4/6` 组 Runbook、`OrgMesh` 节点与 DNS 金丝雀线索并调用 `tx.RecordFrictionInflation(...)`；
  - `GET/HEAD /v1/files`（`ai_gateway_files`）：3 份品牌化合成微调/评估 JSONL 清单；
  - `GET/HEAD /api/v1/rag/collections`（及 `/api/e<6hex>/rag/collections`，`ai_gateway_rag_collections`）：3 个品牌化企业 RAG 集合；
  - `POST /api/v1/rag/search`（及 `/api/e<6hex>/rag/search`，`ai_gateway_rag_search`，`<= 32 KiB`）：零查询反射，按 `FrictionLevel (0..3)` 动态扩展命中文档并签发 **`ChannelAIGateway = 21`** 令牌。
- **遥测与 STIX/Sigma 联动**：全部路由调用 `tx.MarkAIGatewayProbe()` + `tx.MarkReconLure(...)`，递增 `#46 ouroboros_ai_gateway_probes_total` 与 `#47 ouroboros_friction_tokens_inflated_total`，STIX 2.1 附加 **`"ai-gateway-decoy"`** 标签，在线 Sigma Rule 2 与离线取证规则 `T1213`/`T1592` 自动纳管。

### 2.6 H 类：多协议 TCP/UDP 独立诱捕面（SSH / Redis / PostgreSQL / UDP DNS）

- **RFC 4253 SSH HASSH（`-ssh-listen`，`internal/sshdecoy`）**：`SSH_MSG_KEXINIT` 解包与 MD5 HASSH 指纹，零认证/Shell/`os/exec`。
- **Redis RESP2/RESP3（`-redis-listen`，`internal/redisdecoy`）**：零依赖 `internal/engine`，19 类命令 + DP Glob 12 品牌键 + 循环 `SCAN`，敏感键签发 `ChannelRedis = 16`。
- **PostgreSQL v3.0（`-pg-listen`，`internal/pgdecoy`）**：零依赖 `internal/engine`，SSL 降级 `'N'` + 纯词法零正则 SQL 路由 + 写操作恒返 `42501`，8 张敏感表签发 `ChannelPostgres = 17`。
- **RFC 1035 UDP DNS 外带金丝雀（`-dns-listen`，`internal/dnsdecoy`）**：零依赖 `internal/engine` / `regexp`，512B 反放大、栈 `[8]uint64` 位图防环、`ANY` 返 `NOTIMP`、4096 桶 LRU 限速、保留 Base64url 原大小写，签发 `ChannelDNS = 18` 并按 `dns-client/<exfilLabel>` 隔离并发 Worker。

### 2.7 I 类：自定义靶向诱饵（`custom_lures[]`）与 Catch-All 兜底处理器

先匹配 `w.LookupCustomLure(normPath)`（`ChannelCustomLure = 11`），未命中落入 Catch-All 分类为 `actuator_probe`（`9=actuator`）、`cms_probe`、`credential_probe`、`encoding_probe` 与 `generic_probe`。

---

## 3. 24 字节 HMAC-SHA256 多形态 HoneyToken 与跨 Worker / 跨协议关联

### 3.1 24 字节密码学真核与全量 21 个签发渠道（`1..21`）

Ouroboros 全部形态的 HoneyToken 均基于同一个 24 字节二进制真核（`TokenVersion = 0x01` 保持 100% 向后兼容）：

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
| `byte[1]` | 1 B | `Channel` | 签发渠道枚举（全量 **21 通道 `1..21`**）：`1=env`, `2=git`（保留用于 `/.git/config`）, `3=openapi`, `4=login`, `5=exchange`, `6=secret`, `7=rotate`, `8=verify`, `9=actuator`, `10=backup`, `11=custom_lure`, `12=mcp_jsonrpc`, `13=diag_verify`, `14=cloud_meta`, `15=k8s_api`, `16=redis`, `17=postgres`, `18=dns`, `19=object_store`, `20=git_commit`, **`21=ai_gateway`（`ChannelAIGateway`, v4.0.0）** |
| `byte[2:4]` | 2 B | `Depth` | `uint16` 大端序，签发时刻战役深度（`0..65535`） |
| `byte[4:10]` | 6 B | `CampaignID` | 原始 6 字节战役唯一标识（12 位小写十六进制） |
| `byte[10:14]` | 4 B | `TokenSeq` | `uint32` 大端序，单调递增序号（数据面/DNS 使用独立 `10000 + dataTokenSeq`）；展示 `TokenID = ht-<campaign8>-<seq4>` |
| `byte[14:24]` | 10 B | `HMAC10` | `HMAC-SHA256(slotSigningKey, byte[0:14])` 前 10 字节（80 位认证标签） |

### 3.2 四形态无状态签名包装器与 `EpochWindow` 窗口验签

支持 `TokenFormatBearer`（`<prefix>_<32b64url>`）、`TokenFormatJWT`（HS256 风格 `payload.jti`）、`TokenFormatAPIKey`（`ak_<prefix>_...`）与 `TokenFormatCookie`（`<cookie_name>=<prefix>_...`）四形态，经 `VerifyAnyTokenWindow(ew, raw)` 在 HTTP、AI 网关/RAG、Redis、PostgreSQL 与 UDP DNS 统一跨宽限纪元无锁验签（`991.1 ns/op`）。

### 3.3 多源令牌提取与战役归属解析优先级

- **HTTP 提取优先级**：`Authorization: Bearer|Basic` → `X-API-Key`/`X-Auth-Token` → 全量 `Cookie` → URL 查询参数 → JSON/表单/MCP `params.arguments`/GraphQL `variables`。
- **数据面与外带 DNS 提取**：Redis 经 `AUTH`/`HELLO AUTH`；PostgreSQL 经 `PasswordMessage`；UDP DNS 经 `RawLabels` 单标签及相邻双标签拼接（保留 Base64url 原大小写，上限 16 次验签）。
- **Campaign 归属优先级**：1) 有效签名 HoneyToken（全 **21 通道** / 4 形态 / 宽限纪元）→ 2) 有效会话 Cookie 或同源 IP 最深活跃战役 → 3) 当前 `WorkerID` 活跃战役 → 4) 分配新战役。

### 3.4 跨 Worker / 跨协议关联算法（`multi_worker_correlation`）

1. **Worker 指纹生成**：
   $$\text{WorkerID} = \text{hex}\big(\text{SHA-256}(\text{clientIP} \mathbin{\|} \texttt{"|"} \mathbin{\|} \text{normalizedUA})\big)[0:8]$$
   其中 Redis 使用 `redis-client[/<name>]`，PostgreSQL 使用 `pg-client[/<app>]`，UDP DNS 使用 `dns-client[/<exfilLabel>]`，既与 HTTP UA 天然区分，又在共享 NAT/回环 IP 下按 `ExfilLabel` 精确隔离并发战役。
2. **跨工位 / 跨协议检出与跨节点联邦同步**：任意有效令牌被不同 `worker_id` 兑现立即发射 **`multi_worker_correlation`（`critical` / `L4`）**，锁外实时推送至本机 SSE `/control/verdicts/stream` 与 `ouroboros-edge`，并经可选多节点 HMAC 联邦网同步至全集群。

---

## 4. 衔尾蛇因果循环、认知摩擦自适应与 `ProgressiveMeta` 防冷却

### 4.1 多协议、AI 网关与迷宫因果闭环流转图

```mermaid
flowchart TD
    Lure["侦察诱饵: /.env | /.git/config | /openapi.json | K8s Secrets"]
    AIGW["C4 合成 AI 网关 & 企业 RAG: /v1/models, /v1/chat/completions, /api/v1/rag/* (ch=21, 认知摩擦 L0-L3)"]
    Lab["深度 Git (6路由, ch=20) & 循环 S3 XML 迷宫 (/s3/bucket 跨 max_depth + 4类工件, ch=19)"]
    OOB["外带与数据面诱捕: UDP DNS OOB (ch=18) | Redis (ch=16) | PostgreSQL (ch=17) -> L4/SSE/联邦"]
    Exch["POST /api/v1 或 /api/e6hex auth/exchange (depth -> depth+1, 跨Worker关联)"]
    Enum["GET .../services | MCP list_services | GraphQL services (OrgMesh + ProgressiveMeta)"]
    SecRot["密钥轮换: REST rotate | MCP rotate_credential | GraphQL rotateSecret (256槽变更环)"]
    ReadBack["三协议读回一致: REST <-> MCP <-> GraphQL 100% 同步返回最新状态"]
    Diag["DiagWorkflow: POST .../nodes/id/diag (202 QUEUED, ch=13) -> GET .../jobs/id -> SSE 4帧"]
    Verify["部署核验: REST/MCP/GraphQL verify (解锁下层)"]
    Milestone["深度检查: depth == deep_loop_depth (默认4) 或周期滚动 -> deep_loop_engaged + FrictionCognitiveTrap"]
    Rollover["周期滚动: depth >= max_depth -> effectiveTier = (depth % max_depth) + 1, Cycles++"]

    Lure -->|"提取 HoneyToken"| Exch
    Lure -->|"探测内网 AI 网关 / RAG"| AIGW
    Lure -->|"深度侦察 / 探索 BACKUP_BUCKET"| Lab
    Lure -->|"外带 DNS / 连接串横向"| OOB
    AIGW -->|"ch=21 令牌回兑与 Runbook 引导"| Exch
    AIGW -->|"内嵌 tok.oast.domain & /s3/*"| OOB
    Lab -->|"工件内嵌 tok.oast.domain"| OOB
    Lab -->|"S3 翻页 s3_list_page"| Milestone
    Lab -->|"ch=19/20 令牌回兑"| Exch
    OOB -->|"新签发 ch=16/17/18 令牌回兑 HTTP"| Enum
    Exch --> Enum
    Enum --> SecRot
    SecRot --> ReadBack
    SecRot --> Diag
    Diag --> Verify
    Verify --> Milestone
    Milestone -->|"未达 max_depth"| Exch
    Milestone -->|"达到 max_depth"| Rollover
    Rollover -->|"无缝开启下一循环周期"| Exch
```

### 4.2 O(1) 确定性实体派生、认知摩擦 L0–L3、`ProgressiveMeta` 与 256 槽变更环

- **O(1) 实体派生**：给定 `(world.Seed, campaignID, depth)` 经 SHA-256 即时合成 `svc-*`、`node-*`、`sec-*`、`bkp-*`、`dep-*` 与 `job-*`；`OrgMesh` 按战役 Fisher-Yates 排列轮转主机名。
- **认知摩擦自适应（`internal/engine/friction.go`）**：基于 `Campaign.serial` 保护字段实时升级 `L0 baseline` → `L1 breadcrumb` → `L2 expansion` → `L3 cognitive_trap`（上下文倍率 `1×..4×`、目标线索 `1..6`），在合成 AI 网关/RAG 中动态扩增高置信 Runbook、跨主机 `OrgMesh` 与 OOB DNS 线索，持续抬高对手上下文 Token 支出。
- **`ProgressiveMeta` 跨桶响应演化**：按 `size_bucket = 8 + (depth + step) % 5` 在 `b8..b12` 步进，并输出确定性弱 `ETag: W/"w-<depth>-<step>-<8hex>"`，对抗 Agent 响应去重冷却。
- **256 槽变更环与平滑周期滚动**：REST/MCP/GraphQL 密钥轮换、部署核验与 `DiagWorkflow` 共享 256 槽 LRU 环；触达 `-max-depth`（包括 S3 迷宫翻页推进）按 `effectiveTier = (depth % max_depth) + 1` 平滑衔接并递增 `Cycles++`，触发 `deep_loop_engaged`（`critical`）且永不返回 `429`。

---

## 5. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与离线 ATT&CK 取证完整规范详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 线缆协议诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- OpenMetrics **49 + 13 = 62 指标族（68 序列）**、Console UI v4.0、**18 条 Prometheus 告警**与 `deploy/` 生产编排详见 [可观测性与生产部署手册](observability-and-deploy.md)。
- **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- `OrgMesh`、`EpochWindow`、有界 GraphQL、`DiagWorkflow` + SSE、SSH HASSH、STIX 2.1 与 `CampaignMeter` 详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 系统包依赖、锁序、SSE 判别总线与 OCSF `2004` (`v4.0.0`) 详见 [系统架构与包契约](architecture.md)。
- 预渗透策略编译器 `ouroboros-bridge` 与 `ouroboros-sim` 回归仿真器详见 [Bridge 与 Sim 指南](bridge.md)。
- 五二进制配置与生产部署详见 [构建与生产部署指南](deployment.md)。
- 16 步回放剧本、`ouroboros-sim v4.0.0` 与 **16 个原生 Go `func Fuzz*`** 门禁详见 [主动防御评估体系](evaluation.md)。
- 核心创新落地矩阵详见 [核心技术创新总纲](innovations/README.md)。
