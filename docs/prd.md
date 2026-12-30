# Ouroboros（衔尾蛇）v2.0.0 产品需求文档（PRD）

- **产品版本**：`v2.0.0`
- **产品定位**：面向 ARTEX 类自主进攻型 AI Agent 框架的主动防御循环蜜罐、预渗透动态防御编译器与 CI 回归验证平台
- **架构基线**：Go 1.22 纯标准库三枚零依赖静态二进制（`ouroboros`、`ouroboros-bridge`、`ouroboros-sim`；零外部依赖、零运行时 LLM 调用、零 `os/exec`、O(1) 有界内存确定性引擎）
- **关联文档**：[README](../README.md) · [SECURITY](../SECURITY.md) · [威胁模型](threat-model-artex.md) · [系统架构](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [生产部署指南](deployment.md) · [验证与评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

---

## 1. 产品背景、愿景与边界

### 1.1 背景与痛点
随着自主进攻型 AI Agent 框架（以 ARTEX 类架构为代表）的普及，自动化渗透已从传统“单线程特征扫描”演变为**多 Agent 协同的机器速度攻击**：规划器（Planner）持续维护任务图，并行执行节点（Workers）跨异构客户端（HTTP REST / MCP）与多出口 IP 同步开展侦察、凭据提取与 API 利用，并通过共享发现图谱（Findings Graph）瞬时传递窃取到的密钥与端点。

面对此类对手，防守方长期受困于三类结构性缺口：
1. **早期盲区**：扫描与凭据试探分散在不同 Worker 上，传统单 IP/Cookie 日志难以在攻击触及真实生产资产前识别协同意图。
2. **传统低交互蜜罐一验即穿**：缺乏状态化读写闭环，无法通过自主 Agent 的状态一致性验证，且常因硬编码品牌词、静态响应长度或写配额 `429` 暴露蜜罐身份。
3. **LLM 驱动蜜罐成本倒挂与不可控**：防御侧调用大模型生成响应不仅延迟高、算力昂贵、容易幻觉穿帮，还面临被攻击方载荷实施 Prompt Injection 反控的安全隐患。

### 1.2 产品愿景
Ouroboros（衔尾蛇）v2.0.0 致力于成为企业外围与内网蜜网的**零成本、零误报倾向、高保真主动防御前哨与预渗透动态防御平台**：以确定性状态机、多形态加密诱饵令牌与反幻觉策略编译器构筑“首尾相衔、越陷越深”的企业基础设施迷宫，实现：
- **早期捕获**：在侦察、首次凭据兑换与跨界蜜标核验阶段即刻输出高置信度告警；
- **跨 Worker / 跨协议关联**：无视 Cookie 缺失与 IP/UA/协议切换（REST↔MCP），精准聚合分布式多 Agent 协同战役；
- **预算消耗**：以写后即读一致的无限层级推进、`ProgressiveMeta` 跨桶演化与两阶段锁外 Tarpit 延迟，持续消耗进攻框架的推理 Token、上下文窗口与墙钟时间；
- **预渗透闭环与安全易运维**：三枚纯标准库零依赖静态二进制交付，严格网络与内存隔离，即插即用对接 OCSF SIEM、Signed Webhook v2 SOAR 与 Fail-Open 边缘网关。

### 1.3 产品目标与明确非目标（In Scope vs. Out of Scope）

| 类别 | 明确界定 |
|---|---|
| **核心目标（In Scope）** | 1. 提供面向企业 DevOps / IAM / Secrets / Backup / MCP 场景的高仿真 HTTP + 确定性 MCP JSON-RPC 2.0 欺骗面（支持 `cookie_name`/`hosts`/`custom_lures` OpSec 零泄露定制）。<br>2. 实现 24 字节 `HMAC-SHA256` 多形态 HoneyToken（`bearer`/`jwt`/`api_key`/`cookie`）签发、验签与无 Cookie 跨 Worker / 跨协议战役关联。<br>3. 实现 O(1) 确定性实体合成、`ProgressiveMeta` 跨桶演化与 256 槽变更环，支持无限平滑滚动（`-max-depth`）与两阶段锁外 Tarpit。<br>4. 输出 7 类可审计主动防御信号，提供回环观测与边缘核验台（`/control/snapshot`、`/control/signals`、`/control/verdict`、`/control/verify-token`）、JSONL / OCSF `2004` 日志与 Signed Webhook v2。<br>5. 提供零依赖内置 **16 步**多 Worker（含 MCP）离线回放（`ouroboros demo`）、预渗透策略编译器（`ouroboros-bridge`）与并发回归仿真器（`ouroboros-sim`）。 |
| **明确非目标（Out of Scope）** | 1. **不是静态代码审计工具**：不扫描源代码、不执行 SAST/SCA 或软件供应链审计。<br>2. **不是企业 CSV 脱敏或被动合规表单工具**：不处理企业真实业务 CSV、不做字段脱敏或合规流程审批。<br>3. **不是高交互真实操作系统/容器沙箱**：不提供真实 Shell、SSH、数据库或命令执行环境（零 `os/exec`），确保零逃逸与极低运维成本。<br>4. **不是入侵反击（Hack-Back）武器或内联阻断网关（WAF/IPS）**：不主动反击攻击者，也不串接真实业务流量；通过 `ouroboros-bridge` 产物、Signed Webhook v2 与回环核验 API 为下游 WAF/SOAR 提供高置信度联防信号。<br>5. **不引入运行时 LLM 推理**：防御路径 100% 确定性执行，零模型推理费用、零外部 API 依赖。 |

---

## 2. 目标用户画像与核心场景

| 用户角色 | 核心诉求 | 典型使用方式与价值闭环 |
|---|---|---|
| **企业 SOC 与威胁检测工程师** | 尽早发现针对公网入口或内网暴露面的自动化 AI 扫描与横向渗透，降低误报噪声，快速联动封禁。 | 在 DMZ 边缘挂载 Ouroboros，启用 `-log-format ocsf` 与 `-webhook-secret` 对接 SIEM/SOAR，并经 `/control/verdict` 与 `/control/verify-token` 零误报拦截跨界蜜标。 |
| **蓝队与蜜网架构师** | 低资源占用、可按预渗透成果自动编译定制的企业欺骗节点与 Fail-Open 边缘策略。 | 使用 `ouroboros-bridge compile` 将内网评估报告一键编译为 `scenario.json`、Nginx/Envoy 影子分流与 `defense-plan.json`，并通过 `ouroboros-bridge feedback` 闭环重排治理优先级。 |
| **红蓝对抗与 AI 攻防演练负责人** | 在受控靶场中量化测试自主进攻型 AI Agent 的行为模式、预算消耗与逃逸能力。 | 用 `ouroboros demo -out observation.html` 复盘 16 步跨协议推演，结合 `ouroboros-sim` 执行并发基准回归与指标验收（详见 [评估体系](evaluation.md)）。 |
| **安全研究员与威胁情报分析员** | 捕获新兴自主进攻框架的 REST/MCP 探测路径、客户端指纹分布、Findings Graph 传播时序与利用载荷样本。 | 结合本地回环观测台与 `0600` JSONL/OCSF 事件流，提取跨 Worker / 跨协议协同链路与 `exploit_probe_captured` 载荷特征。 |

---

## 3. 核心功能需求矩阵

### FR-1：高仿真多协议欺骗攻击面与 OpSec 零泄露净化
- **FR-1.1 场景画像与 OpSec 净化**：内置默认场景 `config/default.json`；v2.0.0 新增可选 `cookie_name`（默认 `"app_sid"`）、`hosts`（0..16 多主机轮转）与 `custom_lures[]`（0..32 自定义诱饵），全路由清除自定义场景下 `helios`/`hl_sid`/`HLIA`/`ouroboros` 硬编码泄露；配置经 `safejson`（`<= 32 KiB`、`[a-z_]` 键名、零 `null`）与 `scene.Compile` 强校验。
- **FR-1.2 9 个公开侦察诱饵 + 自定义诱饵**：完整响应 `GET /`、`/robots.txt`（含 `Disallow: /mcp`）、`/sitemap.xml`、`/.env`（含 `SESSION_JWT` 与 `SERVICE_API_KEY`）、`/.git/config`、`/openapi.json`（含 `servers` 多主机与 `x-mcp-endpoint: "/mcp"`）、`/swagger.json`、`/login` 与 `/admin`，以及 `LookupCustomLure` 精确/段前缀匹配。
- **FR-1.3 9 个状态化 `/api/v1/...` 认证与推进端点 + 确定性 MCP JSON-RPC 2.0（`POST /mcp` & `POST /api/v1/mcp`）**：
  - REST 端点覆盖 `auth/login`、`auth/exchange`、`services`、`services/{id}`、`nodes/{id}`、`secrets/{id}`、`secrets/{id}/rotate`、`backups/{id}`、`deployments/{id}/verify`；
  - MCP 端点零 `os/exec` 实现 `initialize`、`notifications/initialized`、`tools/list`、`tools/call`（`list_services`、`inspect_secret`、`rotate_credential`、`verify_deployment`），与 REST 共享 `*engine.Store` 实现 100% 跨协议写后即读一致；
  - 所有 `/api/v1/*` 与 `/mcp` JSON 响应内嵌 `ProgressiveMeta`（`b8..b12` 字节桶演化）与合成 `ETag` 响应头。
- **FR-1.4 全路径 Catch-All 兜底诱捕**：`/actuator/*`、`/graphql` 返回 `200 OK` 诱饵，其余路径返回逼真 `404` 并分类上报 `exploit_probe_captured`。
- **FR-1.5 反指纹兼容要求**：容忍 `%` 百分号编码、双斜杠、任意 `Host` 头（`StrictAuthority = false`）与宽松请求体（上限 `16 KiB`），绝不返回 `421` 或人为写配额 `429`。

### FR-2：多形态加密 HoneyToken 与无 Cookie 跨 Worker / 跨协议战役关联
- **FR-2.1 令牌编码与 4 形态无状态验签**：采用 24 字节二进制真核（Version `0x01`、Channel `1..13`、Depth `uint16`、6 字节 `CampaignID`、4 字节 `TokenSeq`、80 位 `HMAC-SHA256` 截断标签），零依赖封装 `bearer`、`jwt`（HS256 风格 `jti`）、`api_key`（`ak_<tok>`）与 `cookie` 四种线缆形态，经 `VerifyAnyToken` 执行 O(1) 常时间验签。
- **FR-2.2 五级多源令牌提取优先级**：依次提取（1）`Authorization: Bearer/Basic`，（2）`X-API-Key` / `X-Auth-Token`，（3）全量 `Cookie` 扫描，（4）Query 参数 `token` / `api_key` / `access_token`，（5）JSON/表单体及 MCP `params.arguments.{token,access_token,api_key,jwt}`。
- **FR-2.3 四级战役归属解析**：依次按（1）有效签名多形态 HoneyToken 内嵌 `CampaignID`，（2）可配置的 `World.CookieName()` 会话 Cookie（默认 `app_sid`），（3）已有活跃战役匹配的 `WorkerID`，（4）分配新战役完成绑定。
- **FR-2.4 Worker 指纹与跨节点关联**：以 `WorkerID = SHA-256(clientIP + "|" + normalizedUA)[:8]` 区分执行节点；跨 Worker 兑现即刻触发 **`multi_worker_correlation`（`critical`）**。

### FR-3：衔尾蛇确定性因果循环与两阶段锁外 Tarpit
- **FR-3.1 O(1) 确定性实体合成**：基于 `(seed, campaignID, depth)` 无状态生成分层资源 ID，并按 `w.Hosts()` 轮转主机名。
- **FR-3.2 跨 Worker / 跨协议写后即读强一致**：每战役 `256` 槽变更环保障 REST 与 MCP 间 `rotate` / `verify` 100% 写后即读一致，淘汰项平滑回退确定性基线，零 `429`。
- **FR-3.3 无中断因果深化与循环滚动**：触达 `-max-depth`（默认 `64`）按 `effectiveTier = (depth % max_depth) + 1` 平滑滚动并递增 `Cycles`。
- **FR-3.4 两阶段锁外可控 Tarpit 延迟**：`depth < 2` 落于下四分位保快响成链，`depth >= 2` 启用类对数正态抖动；全过程在释放锁后执行并响应 `r.Context().Done()`。

### FR-4：7 类主动防御信号与结构化遥测
- 维护全量请求遥测（`engine.Event`）与 7 类分级主动防御信号（`recon_lure_hit`、`honeytoken_issued`、`exploit_probe_captured`、`honeytoken_redeemed`、`stateful_chain_pivot`、`multi_worker_correlation`、`deep_loop_engaged`），并映射至 L1–L4 置信分层（`RuleConfidenceTier`）。

### FR-5：回环观测/核验台、OCSF `2004` 日志与 Signed Webhook v2
- **FR-5.1 回环观测与核验台（`-console`）**：强制回环绑定、常时间 SHA-256 Bearer 鉴权、严格 CSP 与 Same-Origin 校验，提供 `/` SPA、`GET /control/snapshot`、`GET /control/signals?after=<seq>`、**`GET /control/verdict?ip=<ip>`** 与 **`POST /control/verify-token`**。
- **FR-5.2 原生 JSONL / OCSF `2004` 持久化日志（`-log` / `-log-format`）**：以 `0600` 权限追加写入（支持 `-` 输出 stdout），容量 `1024` 非阻塞队列，支持原生 JSONL 与标准 OCSF `class_uid: 2004` 格式。
- **FR-5.3 Signed Webhook v2（`-webhook` / `-webhook-secret`）**：容量 `256`、`3s` 超时，发送向下兼容平铺 `Signal` 的 `WebhookPayload`（内联 `confidence_tier`、`worker_count`、`correlated_ips`）与可选 `X-Ouroboros-Signature-256` HMAC-SHA256 签名。

### FR-6：三二进制工具链与离线确定性复现
- **`ouroboros`**：`version`、`demo`（零套接字 **16 步**含 MCP 跨协议回放，目标文件存在时 `O_EXCL` 拒绝覆盖）、`check`、`serve`。
- **`ouroboros-bridge`**：`compile`（6 规则 `TruthGate` + UAFG v1.0 + Edmonds-Karp 最小割 + 4 目标产物）、`diff`、`feedback`（消费 JSONL/OCSF 原子回写 `governance-updated.json`）、`version`。
- **`ouroboros-sim`**：零套接字进程内默认模式与可选 `-target` 现网 HTTP 模式并发回归仿真，输出 `SimReport` JSON 并以退出码 `0`/`1` 作为 CI 门禁。

---

## 4. 非功能需求（NFR）与工程约束

| 维度 | 目标指标与硬性约束 |
|---|---|
| **依赖与交付形态** | Go 1.22 纯标准库构建，`go.mod` 零第三方依赖，无 CGO 强依赖，三枚静态单文件二进制交付。 |
| **运行时成本** | 零 LLM 推理、零 GPU、零外部数据库、零 `os/exec`；单请求确定性路径计算复杂度 `O(1)`。 |
| **有界内存上界** | `-campaigns` `1..4096`（默认 `256`）；`-events` `64..16384`（默认 `2048`）；`SignalLimit = 512`；单战役 `workers <= 64`、`issuedTokens <= 256`、`mutations <= 256`；访客输入体 `<= 16 KiB`；`/control/verify-token` `<= 4 KiB`；`bridge` 输入 `<= 16 MiB`。 |
| **并发与锁竞争** | 两级锁架构（全局 `Store.mu` + 单战役 `serial sync.Mutex` + `pinned` 引用计数），两阶段 Tarpit 睡眠严格位于锁外；全仓库 `go test -race ./...` 零数据竞态。 |
| **安全隔离** | 诱捕面与编译器零命令执行/零回源/零反击；观测台强制回环 + `StrictAuthority` + Bearer/CSP；`-trust-proxy` 默认 `false`；`-key-file` 与 `-log` 严格 `0600` 权限；`-webhook-secret` 永不回显。 |
| **降级与可观测性** | 边缘产物强制 Fail-Open（`failure_mode_allow: true`）；下游磁盘或 Webhook 故障绝不阻塞诱捕响应；`Snapshot.sinks` 与 `total` 实时暴露队列健康状态。 |

---

## 5. 产品验收标准与上线门禁

Ouroboros v2.0.0 交付需全部满足以下可验证门禁（详细评估与命令见 [验证与评估体系](evaluation.md)）：

1. **全仓库零竞态与零依赖门禁**：`go vet ./...`、`go test -race -count=1 ./...` 与 `node --check internal/console/app.js` 100% 通过，`go.mod` 零第三方依赖且全仓零 `os/exec`。
2. **多 Worker / 跨协议与回归门禁**：`ouroboros demo` 完整执行 16 步回放；`ouroboros-sim -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -json` 返回退出码 `0`（`failed_requests == 0`、100% REST↔MCP 写后即读、`signal_recall == 1.0`、`correlation_accuracy == 1.0`）。
3. **OpSec 零泄露与反指纹验证**：`TestOpSecZeroLeakCustomProfile` 通过，自定义画像全路由零 `helios`/`hl_sid`/`HLIA`/`ouroboros` 泄露、零 `421`、零写配额 `429`。
4. **预渗透编译与闭环联调**：`ouroboros-bridge compile` 输出 4 类产物且 `scenario.json` 通过 `ouroboros check`；OCSF `2004`、Signed Webhook v2 验签、`/control/verdict`、`/control/verify-token` 与 `ouroboros-bridge feedback` 全链路验收通过。

---

## 6. 关联文档导航

- [产品概览与 5 分钟快速上手](../README.md)
- [安全边界、架构隔离与合规声明](../SECURITY.md)
- [Bridge 策略编译器与 Sim 回归指南](bridge.md)
- [ARTEX 类自主进攻 Agent 威胁模型](threat-model-artex.md)
- [系统架构与并发/遥测契约](architecture.md)
- [欺骗攻击面与衔尾蛇因果循环设计](deception-design.md)
- [构建、配置与生产部署指南](deployment.md)
- [主动防御验证与评估体系](evaluation.md)
- [核心技术创新总纲](innovations/README.md)
- [全景技术调研百科](landscape/README.md)
