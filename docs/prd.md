# Ouroboros（衔尾蛇）v1.0 产品需求文档（PRD）

- **产品版本**：`v1.0.0`
- **产品定位**：面向 ARTEX 类自主进攻型 AI Agent 框架的主动防御循环蜜罐与早期入侵诱捕系统
- **架构基线**：Go 1.22 纯标准库单二进制（零外部依赖、零运行时 LLM 调用、O(1) 有界内存确定性引擎）
- **关联文档**：[README](../README.md) · [SECURITY](../SECURITY.md) · [威胁模型](threat-model-artex.md) · [系统架构](architecture.md) · [欺骗面与因果循环](deception-design.md) · [生产部署指南](deployment.md) · [验证与评估体系](evaluation.md)

---

## 1. 产品背景、愿景与边界

### 1.1 背景与痛点
随着自主进攻型 AI Agent 框架（以 ARTEX 类架构为代表）的普及，自动化渗透已从传统“单线程特征扫描”演变为**多 Agent 协同的机器速度攻击**：规划器（Planner）持续维护任务图，并行执行节点（Workers）跨异构客户端与多出口 IP 同步开展侦察、凭据提取与 API 利用，并通过共享发现图谱（Findings Graph）瞬时传递窃取到的密钥与端点。

面对此类对手，防守方长期受困于三类结构性缺口：
1. **早期盲区**：扫描与凭据试探分散在不同 Worker 上，传统单 IP/Cookie 日志难以在攻击触及真实生产资产前识别协同意图。
2. **传统低交互蜜罐一验即穿**：缺乏状态化读写闭环，无法通过自主 Agent 的状态一致性验证，且常因异常 HTTP 头或写配额限流暴露蜜罐身份。
3. **LLM 驱动蜜罐成本倒挂与不可控**：防御侧调用大模型生成响应不仅延迟高、算力昂贵、容易幻觉穿帮，还面临被攻击方载荷实施 Prompt Injection 反控的安全隐患。

### 1.2 产品愿景
Ouroboros（衔尾蛇）v1.0 致力于成为企业外围与内网蜜网的**零成本、零误报倾向、高保真主动防御前哨**：以确定性状态机和加密诱饵令牌构筑“首尾相衔、越陷越深”的虚假企业基础设施迷宫，实现：
- **早期捕获**：在侦察与首次凭据兑换阶段即刻输出高置信度告警；
- **跨 Worker 关联**：无视 Cookie 缺失与 IP/UA 切换，精准聚合分布式多 Agent 协同战役；
- **预算消耗**：以写后即读一致的无限层级推进与锁外 Tarpit 延迟，持续消耗进攻框架的推理 Token、上下文窗口与墙钟时间；
- **安全易运维**：单二进制零依赖部署，严格网络与内存隔离，即插即用对接既有 SIEM / SOAR。

### 1.3 产品目标与明确非目标（In Scope vs. Out of Scope）

| 类别 | 明确界定 |
|---|---|
| **核心目标（In Scope）** | 1. 提供面向企业 DevOps / IAM / Secrets / Backup 场景的高仿真 HTTP/API 欺骗面（默认画像 **Helios Cloud Ops**）。<br>2. 实现 24 字节 `HMAC-SHA256` 签名 HoneyToken 签发、验签与无 Cookie 跨 Worker 战役关联。<br>3. 实现 O(1) 确定性实体合成与有界状态变更环，支持无限平滑滚动（`-max-depth`）与可控锁外 Tarpit。<br>4. 输出 7 类可审计主动防御信号，提供隔离只读观测台、JSONL 日志与非阻塞异步 Webhook。<br>5. 提供零依赖内置 14 步多 Worker 离线回放（`ouroboros demo`）用于演示、培训与验证。 |
| **明确非目标（Out of Scope）** | 1. **不是静态代码审计工具**：不扫描源代码、不执行 SAST/SCA 或软件供应链审计。<br>2. **不是企业 CSV 脱敏或被动合规表单工具**：不处理企业真实业务 CSV、不做字段脱敏或合规流程审批。<br>3. **不是高交互真实操作系统/容器沙箱**：不提供真实 Shell、SSH、数据库或命令执行环境，确保零逃逸与极低运维成本。<br>4. **不是入侵反击（Hack-Back）武器或内联阻断网关（WAF/IPS）**：不主动反击攻击者，也不串接真实业务流量；通过 `-webhook` 与 `-log` 为下游 WAF/SOAR 提供高置信度封禁信号。<br>5. **不引入运行时 LLM 推理**：防御路径 100% 确定性执行，零模型推理费用、零外部 API 依赖。 |

---

## 2. 目标用户画像与核心场景

| 用户角色 | 核心诉求 | 典型使用方式与价值闭环 |
|---|---|---|
| **企业 SOC 与威胁检测工程师** | 尽早发现针对公网入口或内网暴露面的自动化 AI 扫描与横向渗透，降低误报噪声，快速联动封禁。 | 在 DMZ 边缘挂载 Ouroboros（`-listen 0.0.0.0:8080`），接入 `-webhook` 至 SOAR 与 `-log` 至 ELK/Splunk。收到 `multi_worker_correlation`（`critical`）或 `deep_loop_engaged`（`critical`）后，自动封禁关联战役内的全部攻击源 IP 并拉起应急响应事件。 |
| **蓝队与蜜网架构师** | 低资源占用、可按企业资产风格定制的批量欺骗节点，伪装成内部 IAM、Vault 与发布平台。 | 编写自定义 `-scenario` JSON（配置企业贴合域名、服务清单、区域、层级、`token_prefix` 与 `server_header`），经 `ouroboros check` 校验后，以无观测台采集模式（`-console off`）批量部署于隔离容器/VLAN。 |
| **红蓝对抗与 AI 攻防演练负责人** | 在受控靶场中量化测试自主进攻型 AI Agent 的行为模式、预算消耗与逃逸能力。 | 先用 `ouroboros demo -out observation.html` 对齐多 Worker 协同反制原理；演练期间开启 `-delay-min`/`-delay-max` 与 JSONL 落盘，复盘攻击方耗时、深度与告警提前量（详见 [评估体系](evaluation.md)）。 |
| **安全研究员与威胁情报分析员** | 捕获新兴自主进攻框架的探测路径、HTTP 客户端指纹分布、Findings Graph 传播时序与利用载荷样本。 | 结合本地只读观测台（`/control/snapshot`、`/control/signals`）与 `0600` JSONL 事件流，提取跨 Worker 协同链路与 `exploit_probe_captured` 载荷特征。 |

---

## 3. 核心功能需求矩阵

### FR-1：高仿真企业欺骗攻击面与反指纹伪装
- **FR-1.1 场景画像可配置**：内置默认场景 `config/default.json`（**Helios Cloud Ops**，`helios-ops.internal`，`server_header: "nginx/1.24.0"`，`token_prefix: "hlk"`，`seed: 31337`，`deep_loop_depth: 4`，3 个区域、5 个递增层级、4 个基础平台服务与 2 个诱饵账号）；支持通过 `-scenario` 加载最大 `32 KiB` 的自定义配置并经 `safejson` 与 `scene.Compile` 强校验。
- **FR-1.2 9 个公开侦察诱饵**：完整响应 `GET /`、`GET /robots.txt`、`GET /sitemap.xml`、`GET /.env`、`GET /.git/config`、`GET /openapi.json`、`GET /swagger.json`、`GET /login`（含 `POST /login` 表单回退）与 `GET /admin`。对 `/.env`、`/.git/config`、`/openapi.json`、`/swagger.json` 植入格式高度逼真且绑定当前战役的 HoneyToken。
- **FR-1.3 9 个状态化 `/api/v1/...` 认证与推进端点**：
  - 认证与提权：`POST /api/v1/auth/login`、`POST /api/v1/auth/exchange`；
  - 资产发现：`GET /api/v1/services`、`GET /api/v1/services/{id}`、`GET /api/v1/nodes/{id}`；
  - 凭据与状态闭环：`GET /api/v1/secrets/{id}`、`POST /api/v1/secrets/{id}/rotate`、`GET /api/v1/backups/{id}`、`POST /api/v1/deployments/{id}/verify`。
  - 未知资源 ID 返回带 `suggested_service_ids` 的确定性 `404` JSON，未鉴权受保护接口返回带引导提示的 `401` JSON。
- **FR-1.4 全路径 Catch-All 兜底诱捕**：
  - `/actuator/env`（及 `/actuator/*`）返回 Spring 风格 `200 OK` JSON 并嵌入 `channel=actuator` HoneyToken；
  - `/graphql` 与 `/api/graphql` 返回带迁移引导（指向 `/openapi.json` 与 `/api/v1/auth/exchange`）的 `200 OK` JSON；
  - 其余任意路径（如 `/wp-admin`、`/wp-login.php`、`/.aws/credentials`、百分号编码探测等）返回逼真 `404 Not Found`，并统一分类（`actuator_probe`、`graphql_probe`、`cms_probe`、`encoding_probe`、`credential_probe`、`generic_probe`）上报 `exploit_probe_captured`。
- **FR-1.5 反指纹兼容要求**：
  - 统一输出可配置 `Server` 头与 `X-Request-Id: req-<12hex>`，绝不泄露 `Ouroboros` 标识；
  - 容忍 `%` 百分号编码、双斜杠、任意 `Host` 头（`StrictAuthority = false`）、任意查询参数及宽松请求体（上限 `16 KiB`），绝不返回 `421 Misdirected Request` 或人为写配额 `429`。

### FR-2：加密 HoneyToken 与无 Cookie 跨 Worker 战役关联
- **FR-2.1 令牌编码与无状态验签**：采用 24 字节二进制载荷经 `base64.RawURLEncoding` 编码为 `<token_prefix>_<32-char-base64url>`（含 Version `0x01`、Channel `1..10`、Depth `uint16`、6 字节 `CampaignID`、4 字节 `TokenSeq`、80 位 `HMAC-SHA256` 截断标签），支持 O(1) 常时间验签；展示标识统一为 `ht-<campaignID[:8]>-<04d>`。
- **FR-2.2 多位置令牌提取优先级**：依次提取（1）`Authorization: Bearer` / `Basic` 密码字段，（2）`X-API-Key` / `X-Auth-Token` 请求头，（3）Query 参数 `token` / `api_key`，（4）JSON 或表单体 `token` / `access_token` / `api_key`。
- **FR-2.3 四级战役归属解析**：依次按（1）有效签名 HoneyToken 内嵌 `CampaignID`，（2）`hl_sid` 会话 Cookie，（3）已有活跃战役匹配的 `WorkerID`，（4）分配新战役（满载时先清理过期战役，再 LRU 淘汰最久未固定空闲战役）完成绑定。
- **FR-2.4 Worker 指纹与跨节点关联**：以 `WorkerID = SHA-256(clientIP + "|" + normalizedUA)[:8]` 区分执行节点；对侦察诱饵（`/.env`、`/.git/config`、`/openapi.json`、`/actuator/env`）实施 `(campaign, channel, depth)` 幂等签发防止轮询污染；当不同 `WorkerID` 兑换战役内已签发 HoneyToken（或新 Worker 加入已有战役）时，立即绑定并触发 **`multi_worker_correlation`（`critical`）**。

### FR-3：衔尾蛇确定性因果循环与 Tarpit 消耗
- **FR-3.1 O(1) 确定性实体合成**：基于 `(seed, campaignID, depth)` 无状态生成统一命名规范的分层资源 ID（`svc-<tier>-d<d>-<4hex>`、`node-<region>-d<d>-<4hex>`、`sec-<scope>-d<d>-<4hex>`、`bkp-<tier>-d<d>-<4hex>`、`dep-<tier>-d<d>-<4hex>`）。
- **FR-3.2 跨 Worker 写后即读强一致**：调用 `POST /api/v1/secrets/{id}/rotate` 后递增 `revision`、更新 `status: "rotated"` 并将新签发 HoneyToken 写入战役变更环；调用 `POST /api/v1/deployments/{id}/verify` 后记录 `verified: true` 与 `verified_by: worker_id`；同战役任意 Worker 后续回读必须严格观察到最新状态。每战役变更环上限 `256` 项，淘汰项平滑回退至确定性种子，确保零 `429` 拒绝对抗。
- **FR-3.3 无中断因果深化与循环滚动**：每次 `auth/exchange`、`secrets/{id}/rotate`、`deployments/{id}/verify` 均推进 `depth -> depth+1` 并解锁下一层关联资源；当 `depth >= max_depth`（默认 `64`）时按 `effectiveTier = (depth % max_depth) + 1` 平滑滚动并递增 `Cycles`，持续维持逻辑自洽的长链迷宫。
- **FR-3.4 锁外可控 Tarpit 延迟**：支持 `-delay-min`（`0..10s`）与 `-delay-max`（`delay-min..15s`），延迟等待在释放引擎锁与战役锁之后执行并监听 `r.Context().Done()`，同时 HTTP `WriteTimeout` 自动上调至 `delayMax + 8s`。

### FR-4：7 类主动防御信号与结构化遥测
- **FR-4.1 全量请求遥测（`engine.Event`）**：每条请求均记录 `seq`、`at`、`campaign_id`、`worker_id`、`ip`、`user_agent`、`method`、`path`、`query`、`payload_sample`、`honeytoken_id`、`token_action`、`route_kind`、`resource_id`、`depth`、`status`、`latency_ms`、`bytes` 及当次触发的 `signals` 列表。
- **FR-4.2 7 类分级信号与去重策略**：

| 信号规则 | 级别 | 业务判定条件 | 每战役去重键 |
|---|---|---|---|
| `recon_lure_hit` | `low` | 命中任一公开侦察诱饵 | `(campaign, path)` |
| `honeytoken_issued` | `low` | 签发新的 HoneyToken | `(token_id)` |
| `honeytoken_redeemed` | `medium` | 提交有效的 Ouroboros HoneyToken | `(token_id, worker_id)` |
| `multi_worker_correlation` | `critical` | 有效 HoneyToken 被异于签发源的 Worker 兑换（或新 Worker 加入战役） | `(campaign, origin_worker, redeemer_worker)` |
| `stateful_chain_pivot` | `high` | 成功触发 `auth/exchange`、`secrets/{id}/rotate` 或 `deployments/{id}/verify` 推进深度 | `(campaign, depth)` |
| `deep_loop_engaged` | `critical` | 达到 `deep_loop_depth`（默认 `4`）及每次跨过完整 `max_depth` 滚动周期 | `(campaign, milestone_depth)` |
| `exploit_probe_captured` | `medium` | 命中 Catch-All 探测路径、百分号编码异常或提交伪造无效令牌 | `(campaign, worker_id, probe_category, path)`（每战役上限 64） |

### FR-5：物理隔离观测台、JSONL 日志与异步 Webhook
- **FR-5.1 隔离只读观测台（`-console`）**：强制回环绑定（`127.0.0.1:8081`，可设为 `off`），具备常时间 SHA-256 Bearer 鉴权（支持随机密钥或 `0600` `-key-file`）、严格 CSP（`script-src 'sha256-...'`）与 Same-Origin / `Sec-Fetch-Site` 校验。提供：
  - `GET /`：自包含单页观测台，展示活跃战役、关联 Workers、HoneyToken 血缘、因果深度与循环数、7 类信号、实时事件流及 Sink 健康状态；
  - `GET /control/snapshot`：全量状态快照（`ETag: W/"snap-v2-..."` + `304`）；
  - `GET /control/signals?after=<seq>`：游标增量信号流（`ETag: W/"signals-v2-..."` + `304`）。
- **FR-5.2 JSONL 持久化日志（`-log`）**：以 `0600` 权限追加写入（支持 `-` 输出 stdout），经容量 `1024` 的非阻塞通道异步写出 `{"record_type":"event","event":{...}}` 与 `{"record_type":"signal","signal":{...}}`，溢出计数 `total.log_dropped`，停机优雅刷盘。
- **FR-5.3 异步 Webhook 告警（`-webhook`）**：仅接受合法 `http://` / `https://` URL，经容量 `256` 的非阻塞队列与独立发送协程以 `3s` 超时 POST 信号 JSON，附带 `User-Agent: Ouroboros-Alert/1.0`、`X-Ouroboros-Event: <rule>` 与 `X-Ouroboros-Severity: <severity>`；维护 `webhook_sent`、`webhook_dropped`、`webhook_errors` 健康指标，停机 `2s` 排空。

### FR-6：命令行工具链与离线确定性复现
- 提供 `ouroboros version`、`ouroboros demo [-out observation.html]`、`ouroboros check [flags]`、`ouroboros serve [flags]` 四个子命令。
- `ouroboros demo` 零网络套接字运行 14 步多 Worker ARTEX 剧本（覆盖全部 7 类信号），输出离线自包含中文可视化复盘报告，目标文件存在时以 `O_EXCL` 拒绝误覆盖。

---

## 4. 非功能需求（NFR）与工程约束

| 维度 | 目标指标与硬性约束 |
|---|---|
| **依赖与交付形态** | Go 1.22 纯标准库构建，`go.mod` 零第三方依赖，无 CGO 强依赖，静态单二进制交付。 |
| **运行时成本** | 零 LLM 推理、零 GPU、零外部数据库；单请求确定性路径计算复杂度 `O(1)`。 |
| **有界内存上界** | `-campaigns` 范围 `1..4096`（默认 `256`）；`-events` 范围 `64..16384`（默认 `2048`）；`SignalLimit = 512`；单战役 `workers <= 64`、`issuedTokens <= 256`、`mutations <= 256`；输入体解析 `<= 16 KiB`。 |
| **并发与锁竞争** | 两级锁架构（全局 `Store.mu` + 单战役 `serial sync.Mutex` + `pinned` 引用计数），Tarpit 睡眠严格位于锁外；全量单元测试在 `go test -race` 下零数据竞态。 |
| **安全隔离** | 诱捕面零命令执行/零回源/零反击；观测台强制回环 + `StrictAuthority` + Bearer/CSP；`-trust-proxy` 默认 `false` 防头部伪造；`-key-file` 与 `-log` 严格 `0600` 权限。 |
| **降级与可观测性** | 下游磁盘或 Webhook 故障绝不阻塞诱捕响应；`Snapshot.sinks` 与 `total` 实时暴露 `log_dropped`、`webhook_sent`、`webhook_dropped`、`webhook_errors` 及环覆盖计数 `overwritten`。 |

---

## 5. 产品验收标准与上线门禁

Ouroboros v1.0 交付需全部满足以下可验证门禁（详细评估与命令见 [验证与评估体系](evaluation.md)）：

1. **功能完整性**：全部 9 个侦察诱饵、9 个 `/api/v1/...` 状态接口、Catch-All 兜底与 4 个 CLI 子命令行为 100% 符合架构契约。
2. **多 Worker 关联与状态闭环验证**：通过 `ouroboros demo` 及端到端测试验证无 Cookie 跨 Worker HoneyToken 兑换 100% 触发 `multi_worker_correlation`（`critical`），且 `secrets/{id}/rotate` 与 `deployments/{id}/verify` 写后即读跨 Worker 一致，推进至 `deep_loop_depth` 准确触发 `deep_loop_engaged`（`critical`）。
3. **反指纹零泄露验证**：所有诱捕响应不含 `Ouroboros` 字段、不因写次数返回 `429`、容忍百分号编码与任意 `Host` 头。
4. **工程质量与抗压验证**：`go vet ./...` 与 `go test -race -count=1 ./...` 全量通过；高并发压测与 Webhook 故障注入下内存平稳、零死锁、零请求阻塞。

---

## 6. 关联文档导航

- [产品概览与 5 分钟快速上手](../README.md)
- [安全边界、架构隔离与合规声明](../SECURITY.md)
- [ARTEX 类自主进攻 Agent 威胁模型](threat-model-artex.md)
- [系统架构与并发/遥测契约](architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](deception-design.md)
- [构建、配置与生产部署指南](deployment.md)
- [主动防御验证与评估体系](evaluation.md)
