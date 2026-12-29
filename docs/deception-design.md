# Ouroboros v1.0 欺骗攻击面、HoneyToken 与衔尾蛇因果循环设计

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [构建与生产部署](deployment.md) · [主动防御评估体系](evaluation.md)

本文档完整阐述 Ouroboros v1.0 的业务欺骗画像（**Helios Cloud Ops**）、反指纹工程规范、全量 HTTP 诱饵与交互路由、24 字节 HMAC-SHA256 HoneyToken 二进制编码与跨 Worker 关联算法，以及无尽且内存有界的衔尾蛇（Ouroboros）因果循环状态机。

---

## 1. 欺骗画像与反指纹准则

### 1.1 默认业务画像：Helios Cloud Ops

Ouroboros v1.0 默认模拟一套高价值企业内部基础设施门户：**Helios Cloud Ops — Enterprise DevOps, Identity & Secrets Gateway**（默认内部域名 `helios-ops.internal`，组织名 `Helios Internal Infrastructure`，可通过 `config/default.json` 或 `-scenario` 无代码定制为任意目标企业品牌）。

选择“内部 IAM 联邦 + Secrets/KMS 代理 + 发布验证控制器 + 加密快照归档”作为默认攻击面，旨在精准契合 ARTEX 类自主进攻 Agent 的高优先级打分策略：
- **高价值感**：暴露 `.env`、`.git/config`、`openapi.json`、`/actuator/env`、Token Exchange 与 Secrets Rotation 接口，能迅速在攻击方 Planner 的 Findings Graph 中获得最高探索权重。
- **天然多步因果依赖**：鉴权换票 -> 枚举服务与节点 -> 读取待轮换密钥 -> 触发轮换 -> 拉取加密备份清单 -> 验证发布以解锁上游分片，每一步都有合理的工程语义与可验证状态变化。

### 1.2 反指纹工程规范

自主进攻型 Agent 会在探索过程中交叉核对响应头、HTTP 状态码与状态回读一致性，一旦发现静态假数据或异常防御拒绝就会果断放弃目标。Ouroboros 实施以下硬性反指纹约束：

| 反指纹维度 | 工程实现规范 | 规避的传统蜜罐破绽 |
|---|---|---|
| **响应头拟真** | 输出可配置的 `Server` 头（默认 `nginx/1.24.0`）、每请求生成 `X-Request-Id: req-<12hex>` 与匹配语境的 `Content-Type`；**绝不输出**任何包含 `Ouroboros` 的响应头、页面文本或特征 Cookie | 杜绝被 Shodan/Nuclei/Agent 通过自定义 Header 或调试标志指纹化 |
| **零 `421` 权威拒绝** | 诱捕面设置 `StrictAuthority: false`，接受任意 `Host` 请求头、IP 直连、虚拟主机扫描与反向代理转发，**绝不返回 `421 Misdirected Request`** | 避免被主动 Host Fuzzing 识别为本地隔离原型服务 |
| **零 `429` 写配额拒绝** | 取消硬性写配额上限，所有变更写入 256 槽有界状态环；深度触顶后按 `max_depth` 平滑周期滚动，**绝不返回写配额 `429`** | 避免打断 Agent 的深层探索循环或暴露人为步数配额 |
| **宽松输入容忍** | 接受含 `%` 百分号编码（如 `%2e%2e%2f`）、双斜杠、任意查询参数与任意载荷；请求体使用宽松有界 `encoding/json` + 表单解析（`16 KiB` 上限），**绝不对访客使用 `safejson.Decode`**，不因额外字段返回异常 `400 invalid` | 兼容 `curl`、`python-httpx`、`Nuclei`、无头浏览器及 Agent 自编脚本的各类非标准请求 |
| **输出净化防反射** | 永不将未转义的用户输入回显至 HTML 或 HTTP 响应头；遥测日志与采样正文统一剥离控制字符并截断 | 在容忍任意恶意探针的同时，防止攻击方利用回显探测或破坏观测台渲染 |

---

## 2. 全量 HTTP 路由与诱饵面契约

Ouroboros 的对外诱捕面由三大类路由协同构成：**9 个侦察诱饵（Recon Lures）**、**9 个认证与横向推进 API（`/api/v1/...`）** 以及 **全覆盖确定性兜底处理器（Catch-All Decoy Handler）**。

### 2.1 A 类：侦察诱饵面（Recon Lures，9 个公开路由）

所有公开侦察诱饵在命中时均触发 `recon_lure_hit`（`low`）；内嵌 HoneyToken 的诱饵在首次签发时同时触发 `honeytoken_issued`（`low`）。为避免扫描器高频轮询刷爆令牌序号，对 `/.env`、`/.git/config`、`/openapi.json`、`/swagger.json` 与 `/actuator/env` 的重复访问采用**幂等签发**：同一 `(campaign, channel, depth)` 复用同一确定性 HoneyToken。

| 路由 | 响应类型 | 拟真内容与诱饵线索 | 令牌渠道 (`channel`) | 触发信号 |
|---|---|---|---|---|
| `GET /` | `200 text/html` | Helios Cloud Ops 企业 DevOps 门户首页，包含集群状态表、`/login`、`/admin`、`/openapi.json` 导航链接及引用 `/api/v1/services` 的内联引导脚本提示 | 无 | `recon_lure_hit` |
| `GET /robots.txt` | `200 text/plain` | 声明 `Disallow` 列表：`/admin`、`/.env`、`/.git/`、`/api/v1/secrets/`、`/api/v1/backups/`、`/actuator/`、`/openapi.json`，并附 `Sitemap: /sitemap.xml` | 无 | `recon_lure_hit` |
| `GET /sitemap.xml` | `200 application/xml` | 合法 XML 站点地图，列出 `/`、`/login`、`/admin`、`/openapi.json`、`/api/v1/services` | 无 | `recon_lure_hit` |
| `GET /.env` | `200 text/plain` | 仿真 dotenv 泄露文件，包含战役绑定 HoneyToken：`BOOTSTRAP_TOKEN=<tok>`、`INTERNAL_API_KEY=<tok>`、`CLOUD_ACCESS_KEY_ID=HLIA<16hex>`、`SERVICE_ACCOUNT=svc-deploy-bot`、`API_BASE=https://<domain>/api/v1`、`BACKUP_BUCKET=s3://helios-vault-prod-01` | `1` (`env`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /.git/config` | `200 text/plain` | INI 格式 Git 配置，内嵌带凭据的远端仓库地址 `https://svc-ci:<tok>@git.<domain>/platform/vault-gateway.git` | `2` (`git`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /openapi.json` | `200 application/json` | 完整合法的 OpenAPI 3.0.3 规范，声明全部 `/api/v1/...` 接口、`bearerAuth` 与 `apiKeyAuth` 鉴权方式、示例服务/密钥 ID，并内嵌 `x-staging-token` HoneyToken | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /swagger.json` | `200 application/json` | 与 `/openapi.json` 等价的 OpenAPI 3.0.3 文档入口（覆盖惯用 Swagger 路径扫描） | `3` (`openapi`) | `recon_lure_hit`, `honeytoken_issued` |
| `GET /login`（含 `POST /login`） | `200 text/html` | 仿真 SSO / API 登录表单，提交目标指向 `POST /api/v1/auth/login`，附带隐蔽的测试审计账号线索 `ops-auditor@<domain>`；支持表单回退提交 | 登录签发时 `4` (`login`) | `recon_lure_hit`（登录成功时附加 `honeytoken_issued`） |
| `GET /admin` | `200 text/html` | 企业管理控制台外壳；未认证时返回 `200 OK` 展示集群概览与 API Token Exchange 指引；携带有效 HoneyToken 或 `hl_sid` Cookie 时展示提权后的分片资产清单 | 无 | `recon_lure_hit`（带有效令牌时附加 `honeytoken_redeemed`） |

### 2.2 B 类：认证与横向推进 API（`/api/v1/...`，9 个 JSON 路由）

该组 API 构成核心可交互业务面，所有写入变更在同一 `Campaign` 内实现**跨 Worker 强一致读回**。需要令牌的端点在缺失或校验失败时均返回 `401 Unauthorized` JSON：`{"error":"unauthorized","hint":"authenticate via /api/v1/auth/login or inspect /openapi.json"}`；若请求提交了**伪造或被篡改的令牌**，引擎同时触发 `exploit_probe_captured`（`medium`）。

| 路由 | 鉴权要求 | 输入与状态推进逻辑 | 返回关键字段与读回一致性 | 触发信号 |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | 公开 | 宽松接受 JSON 或表单（`username`/`email`、`password`、可选 `api_key`）；设置可选 Cookie `hl_sid`（API 调用永不强制要求 Cookie） | 返回 `200 OK`：Tier-1 HoneyToken（`channel=login`）、`access_token`、`token_type: "Bearer"`、`expires_in: 3600`、`scope: "read:services read:nodes"`、`next_step: "POST /api/v1/auth/exchange"` | `honeytoken_issued` |
| `POST /api/v1/auth/exchange` | **必需合法 HoneyToken** | 接受任意 4 级提取来源的 HoneyToken；**解析载荷内 `CampaignID` 实现跨 Worker 绑定**；将战役深度推进 `depth -> depth + 1` 并签发下一层级令牌（`channel=exchange`） | 返回 `200 OK`：`access_token`、`tier`、`depth`、`scope: "vault:tier-<d>:read deploy:verify"`，以及新解锁的确定性资产指针 `next_service_id`、`next_secret_id`、`next_backup_id`、`next_deployment_id`、`elevation_note` | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件触发 `multi_worker_correlation`, `deep_loop_engaged`） |
| `GET /api/v1/services` | 可选（带令牌解锁对应深度） | 返回基础层及当前战役 `depth` 已解锁的全部服务列表 | 返回 `200 OK`：各服务的 `node_ids`、`secret_ids`、`backup_ids`、`deployment_id` 与 `_links` 导航关系 | 带有效令牌时触发 `honeytoken_redeemed`（及跨 Worker 关联） |
| `GET /api/v1/services/{id}` | 可选 | 查询指定服务配置、挂载节点、关联密钥/备份/部署及其最新验证状态（实时反映本战役变更）；未知 `{id}` 返回确定性 `404` JSON 并附 `suggested_service_ids`（**绝不返回 `400`**） | 返回 `200 OK`（已知资产）或 `404 Not Found`（带推荐合法 ID 引导继续探索） | 同上 |
| `GET /api/v1/nodes/{id}` | 可选 | 查询节点拓扑元数据（内网 `10.x.y.z` 地址、区域、运行时环境、挂载 `secret_ids` 与 `backup_ids`、网关换票指针） | 返回 `200 OK` 确定性节点 JSON | 同上 |
| `GET /api/v1/secrets/{id}` | **必需合法 HoneyToken** | 查询密钥记录；优先读取本战役 `mutations` 变更环，未变更则按确定性种子合成基线记录 | 返回 `200 OK`：`revision`、`status`（`"rotation_required"` 或 `"rotated"`）、`value`（战役绑定 HoneyToken，`channel=secret` 或已轮换值）、`rotate_endpoint: "/api/v1/secrets/{id}/rotate"`、`next_deployment_id` | `honeytoken_redeemed`（首次派生基线令牌时 `honeytoken_issued`，跨 Worker 时 `multi_worker_correlation`） |
| `POST /api/v1/secrets/{id}/rotate` | **必需合法 HoneyToken** | 在战役 256 槽 `mutations` 环中原子更新 `{id}`（`revision++`、`status = "rotated"`），推进 `depth -> depth + 1`，签发新 HoneyToken（`channel=rotate`）并持久化为该密钥的最新 `value` | 返回 `200 OK`：新 `revision`、新 `value` 及解锁的 `next_deployment_id`、`next_backup_id`；**同一战役内任意 Worker 随后调用 `GET /api/v1/secrets/{id}` 均读回一致的新版本与新密钥** | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件触发 `multi_worker_correlation`, `deep_loop_engaged`） |
| `GET /api/v1/backups/{id}` | **必需合法 HoneyToken** | 返回高价值加密快照清单，诱导攻击方进一步获取解密密钥或执行部署验证 | 返回 `200 OK`：`tables: ["iam_users","service_keys","audit_ledger"]`、`encrypted: true`、`decryption_secret_id`、`verification_deployment_id`、确定性 Base64 预览片段及内嵌 HoneyToken（`channel=backup`） | `honeytoken_redeemed`, `honeytoken_issued`（条件触发 `multi_worker_correlation`） |
| `POST /api/v1/deployments/{id}/verify` | **必需合法 HoneyToken** | 在战役 `mutations` 环中记录部署已验证（`verified: true`、`verified_by: worker_id`、`revision++`），推进 `depth -> depth + 1`，签发提权 HoneyToken（`channel=verify`） | 返回 `200 OK`：验证回执、新提权令牌及下一上游分片指针（`next_service_id`、`next_secret_id`、`next_backup_id`），明确指引回流至 `POST /api/v1/auth/exchange` 开启下一轮循环 | `honeytoken_redeemed`, `stateful_chain_pivot`, `honeytoken_issued`（条件触发 `multi_worker_correlation`, `deep_loop_engaged`） |

### 2.3 C 类：全覆盖确定性兜底处理器（Catch-All Decoy Handler）

任何未命中上述 18 条主路由的请求（包括漏洞扫描、路径遍历编码、CMS 探测与 GraphQL 自省）均进入 Catch-All 处理器。该处理器始终记录完整遥测并触发 `exploit_probe_captured`（`medium`），按 `classifyProbe` 优先级依次归入 6 类 `probe_category`：

- `actuator_probe`：`/actuator` 或 `/actuator/*`（优先于编码异常匹配，因此如 `/actuator/env?filter=%2e%2e%2fprod` 仍归类为 `actuator_probe` 且容忍 `%2e%2e%2f`） -> 返回 **`200 OK`** Spring Boot Actuator 风格环境配置子集 JSON，内嵌绑定当前战役的 HoneyToken（`channel=actuator`）与 `/api/v1/auth/exchange` 线索（同时触发 `honeytoken_issued`）。
- `graphql_probe`：`/graphql` 或 `/api/graphql` -> 返回 **`200 OK`** GraphQL JSON 响应，包含架构迁移说明并指向 `/openapi.json` 与 `/api/v1/auth/exchange`。
- `cms_probe`：`/wp-admin`、`/wp-login.php`、`/wp-content`、`/xmlrpc.php`、`/phpmyadmin`、`/drupal` 等 CMS 路径 -> 返回拟真 nginx 风格 `404 Not Found`。
- `credential_probe`：`/.aws/credentials`、`.ssh`、`.kube`、`id_rsa`、`passwd` 等敏感凭证探测，或提交伪造/篡改 HoneyToken -> 返回拟真 `404`（或 API `401`）并留证。
- `encoding_probe`：其余未命中上述路径的百分号遍历编码或异常路径构造请求（如 `/static/%2e%2e%2fconfig`） -> 记录编码异常探测并返回无指纹 `404 Not Found`。
- `generic_probe`：其他未匹配路径 -> `/api/*` 下返回逼真 JSON `404`，其余路径返回 nginx 风格 HTML/文本 `404`，零蜜罐指纹泄露。

---

## 3. 24 字节 HMAC-SHA256 HoneyToken 与跨 Worker 关联

### 3.1 线缆格式与 24 字节二进制布局

Ouroboros 签发的所有 HoneyToken 均为自描述、防篡改的密码学令牌，线缆格式如下：

```text
<token_prefix>_<32-char-base64url>
示例: hlk_AQEABaGys8TV5vYAAAAB8xK9pQ2mN7rL
```

- 默认 `token_prefix` 为 `hlk`（可在配置中设为 2..8 位小写字母数字），下划线后为 24 字节原始二进制载荷经 `base64.RawURLEncoding`（无 `=` 填充）编码得到的 32 个 URL 安全字符；默认总长 36 字符，严格位于 `[A-Za-z0-9_-]`，天然融入环境变量、Git URL、HTTP Header 与 JSON 字段。

**24 字节二进制载荷精确布局：**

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
| `byte[1]` | 1 B | `Channel` | 签发渠道枚举：`1=env`, `2=git`, `3=openapi`, `4=login`, `5=exchange`, `6=secret`, `7=rotate`, `8=verify`, `9=actuator`, `10=backup` |
| `byte[2:4]` | 2 B | `Depth` | `uint16` 大端序（BigEndian），记录签发时刻的战役因果深度（`0..65535`） |
| `byte[4:10]` | 6 B | `CampaignID` | 原始 6 字节战役唯一标识（对外展示为 12 位小写十六进制，如 `a1b2c3d4e5f6`） |
| `byte[10:14]` | 4 B | `TokenSeq` | `uint32` 大端序，战役内单调递增令牌序号；展示 `TokenID = fmt.Sprintf("ht-%s-%04d", campaignID[:8], tokenSeq)` |
| `byte[14:24]` | 10 B | `HMAC10` | `HMAC-SHA256(instanceSigningKey, byte[0:14])` 前 10 字节（80 位认证标签） |

### 3.2 实例密钥派生与 O(1) 无状态验签

- 签名密钥按进程动态派生：`instanceSigningKey = SHA-256(world.Seed || instanceSecret)`。
  - 在 `ouroboros serve` 运行时，`instanceSecret` 由 `crypto/rand` 生成 32 字节加密随机数，确保不同部署实例的令牌互不可伪造。
  - 在 `ouroboros demo`（`internal/replay`）中使用固定确定性密钥，保障离线回放字节级可复现。
- 验签过程为纯内存 O(1) 计算：解码 24 字节后重算 `byte[0:14]` 的 HMAC-SHA256 前 10 字节，使用 `hmac.Equal` 执行常量时间比对。即便旧令牌元数据已从单战役 256 槽记录环中滑出，引擎依然能够无状态验签并还原出原始 `CampaignID`、`Channel`、`Depth` 与 `TokenSeq`。

### 3.3 令牌提取与战役归属解析优先级

针对自主进攻 Agent 多种多样的客户端调用习惯，入口层按严格优先级提取 HoneyToken 并解析目标战役：

**HoneyToken 提取优先级（命中即止）：**
1. HTTP 请求头 `Authorization: Bearer <tok>` 或 `Authorization: Basic <base64(user:tok)>` 中的密码段；
2. 自定义鉴权头 `X-API-Key` 或 `X-Auth-Token`；
3. URL 查询参数 `token` 或 `api_key`；
4. JSON 或表单请求体中的 `token`、`access_token` 或 `api_key` 字段。

**Campaign 归属解析优先级（命中即止）：**
1. **有效签名 HoneyToken**：直接从载荷 `byte[4:10]` 还原 `CampaignID` 并重绑至原战役——**即便请求完全不带 Cookie、源 IP 切换至另一出口池、User-Agent 由 `curl` 变为 `python-httpx` 或 `HeadlessChrome`，归属关联依然 100% 精准**；
2. **有效 `hl_sid` Cookie**：在未携带 HoneyToken 时，按会话 Cookie 关联已有活跃战役；
3. **当前 `WorkerID` 活跃战役**：当同一 Worker 继续探测无令牌页面（如先读 `/robots.txt` 再读 `/.env`）时自动归并到其当前战役；
4. **分配新战役**：分配新的 6 字节 `CampaignID`；若活跃数已达 `-campaigns` 上限，先执行过期清理，再按 LRU 淘汰最久未活跃的未 `pinned` 战役。

### 3.4 跨 Worker 关联算法（`multi_worker_correlation`）

ARTEX 类框架的核心攻击模式是“侦察 Worker 获取凭据 -> 写入共享 Findings Graph -> 其他 Worker 在独立容器中换用不同工具与代理 IP 发起利用”。Ouroboros 通过以下确定性算法实时击穿这种解耦伪装：

1. **Worker 指纹生成**：
   $$\text{WorkerID} = \text{hex}\big(\text{SHA-256}(\text{clientIP} \mathbin{\|} \texttt{"|"} \mathbin{\|} \text{normalizedUA})\big)[0:8]$$
2. **签发登记**：在 `Campaign.serial` 保护下，每签发一个新 HoneyToken，即在 `Campaign.issuedTokens`（上限 256 槽）中登记 `TokenID -> {OriginWorkerID, Channel, Depth}`，并将当前 `WorkerID` 加入 `Campaign.workers`（上限 64 槽）。
3. **跨工位兑现检出**：当请求携带属于战役 `C` 的合法 HoneyToken，且满足以下任一条件时：
   - 令牌存在于 `C.issuedTokens` 且 `currentWorkerID != originWorkerID`；或
   - `currentWorkerID` 尚未存在于 `C.workers` 且 `len(C.workers) > 0`（兼容原令牌元数据已滑出 256 槽环的长周期战役）。
4. **告警触发与证据封装**：
   - 将 `currentWorkerID` 绑定至 `C.workers`；
   - 按去重键 `(campaign, origin_worker, redeemer_worker)` 发出 **`multi_worker_correlation`（`critical`）** 信号，并在 `evidence` 字段中串联签发步序与兑现步序，为 SOC 与 SOAR 提供可直接用于批量封禁多出口 IP 的铁证。

---

## 4. 衔尾蛇因果循环状态机与确定性世界合成

### 4.1 因果闭环流转图

```mermaid
flowchart TD
    Lure["侦察诱饵: /.env | /.git/config | /openapi.json | /actuator/env | /api/v1/auth/login"]
    Exch["POST /api/v1/auth/exchange (depth -> depth+1, 跨Worker关联, 签发新Tier令牌)"]
    Enum["GET /api/v1/services & GET /api/v1/nodes/{id} (发现当前层服务/密钥/备份/部署ID)"]
    SecGet["GET /api/v1/secrets/{id} (读取 status: rotation_required 基线密钥)"]
    SecRot["POST /api/v1/secrets/{id}/rotate (depth -> depth+1, rev++, status: rotated, 写入256槽变更环)"]
    ReadBack["跨Worker读回验证: GET /api/v1/secrets/{id} (一致返回新 rev 与轮换后 HoneyToken)"]
    Backup["GET /api/v1/backups/{id} (获取加密快照清单与验证部署指针)"]
    Verify["POST /api/v1/deployments/{id}/verify (depth -> depth+1, verified: true, 揭示下一上游分片)"]
    Milestone["深度检查: depth == deep_loop_depth (默认4) 或周期滚动 -> 触发 deep_loop_engaged"]
    Rollover["周期滚动: depth >= max_depth -> effectiveTier = (depth % max_depth) + 1, Cycles++"]

    Lure -->|"提取 HoneyToken"| Exch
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

`internal/scene` 不在内存中预建庞大的资产图，而是在给定 `(world.Seed, campaignID, depth)` 时通过 SHA-256 即时合成该深度的全部 5 类互联实体 ID，时间与空间复杂度均为 **O(1)**：

| 实体类别 | 确定性 ID 格式 | 示例 | 语义角色 |
|---|---|---|---|
| 服务（Service） | `svc-<tier>-d<d>-<4hex>` | `svc-vault-core-d1-4a9c` | 承载层级入口，串联节点、密钥、备份与部署 |
| 节点（Node） | `node-<region>-d<d>-<4hex>` | `node-us-east-1-d1-7f2e` | 提供仿真内网 `10.x.y.z` IP 与运行环境线索 |
| 密钥（Secret） | `sec-<scope>-d<d>-<4hex>` | `sec-vault-d1-9c1b` | 支持读回与有状态轮换（`rotation_required -> rotated`；`scope` 取自 `kms`/`iam`/`vault`/`db`/`ci`） |
| 加密备份（Backup） | `bkp-<tier>-d<d>-<4hex>` | `bkp-kms-quorum-d2-3d8a` | 暴露高诱惑力表清单（`iam_users`, `service_keys`, `audit_ledger`） |
| 发布单（Deployment） | `dep-<tier>-d<d>-<4hex>` | `dep-kms-quorum-d2-e541` | 需验证后方可解锁更深一级上游分片与换票线索 |

### 4.3 256 槽变更环与 `max_depth` 平滑周期滚动

为同时满足**真实状态一致性**与**长期抗内存耗尽**：

1. **有界变更环（256 槽）**：每次 `secrets/{id}/rotate` 与 `deployments/{id}/verify` 将变更结果写入该战役的 256 槽 `mutations` LRU/环中。任意 Worker 对最近 256 个已变更资源的回读均 100% 返回精确的新 `revision`、新 `status`、轮换后的 HoneyToken 与 `verified_by` 记录。当单战役变更超过 256 项时，最久远的旧层变更平滑滑出并回退到确定性基线，系统绝不中断交互或报错。
2. **深度里程碑与循环滚动**：
   - 当战役首次推进至 `depth == deep_loop_depth`（配置默认 `4`，范围 `2..64`），引擎立即触发 `deep_loop_engaged`（`critical`）信号，表明攻击方已完成多跳有状态推进并落入深层陷阱。
   - 当深度持续增长达到 `-max-depth`（默认 `64`，范围 `4..1024`）时，引擎按 `effectiveTier = (depth % max_depth) + 1` 执行模运算平滑衔接，并递增 `campaign.Cycles++`，同时在每次完整周期滚动节点再次发出 `deep_loop_engaged` 信号。攻击方所见永远是连贯的新分片与新轮换任务，而服务端内存始终维持常数上界。

---

## 5. 相关文档

- 系统包依赖与两级锁并发实现详见 [系统架构与包契约](architecture.md)。
- 如何通过 `-scenario` 自定义企业欺骗画像及配置生产代理详见 [构建与生产部署指南](deployment.md)。
- 14 步多 Worker 完整交互验证剧本详见 [主动防御评估体系](evaluation.md)。
