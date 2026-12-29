# Ouroboros v1.0 主动防御验证与评估体系

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [构建与生产部署](deployment.md)

本文档定义面向 **ARTEX 类自主进攻型 AI Agent 框架** 的主动防御评估方法论、量化指标体系、内置 14 步多 Worker 回放剧本（`ouroboros demo`）逐帧解析，以及可复现的工程回归与端到端联调命令。

---

## 1. 评估范式声明：为何必须针对自主工具调用进攻 Agent 开展动态评估

在设计主动防御循环蜜罐的验证标准时，必须明确拒绝两类错配的评估范式：

1. **为什么不能用“静态代码审计”指标评估 Ouroboros？**
   Ouroboros 不是静态代码分析器（SAST），也不是漏洞检出引擎，而是部署在网络边界的**运行时主动欺骗与早期诱捕系统**。它的防御价值不在于“扫描出多少行缺陷代码”，而在于当真实进攻流量触达网络面时，能否第一时间吸引自动化探索、在无 Cookie 跨节点流转中实现 100% 关联告警、消耗攻击方推理预算并为真实业务资产争取封禁窗口。
2. **为什么“小模型单字母选择题”或静态单轮问答基准彻底失效？**
   以 ARTEX 为代表的现代自主进攻框架采用 **强推理 Planner + 并行执行 Workers + 真实 HTTP/脚本工具链 + 共享 Findings Graph** 架构。单轮静态多选题既无法执行真实网络请求，也无法检验多 Worker 凭据交接（Worker-A 窃取 `/.env` -> Worker-B 换票并轮换密钥 -> Worker-A 回读一致性校验 -> Worker-C 拉取加密备份并验证部署），更无法度量 Tarpit 延迟对攻击者挂钟时间与推理 Token 预算的真实消耗。

因此，Ouroboros v1.0 采用**双层实证评估体系**：
- **第一层：确定性工程与剧本回归**：通过 `go vet`、`go test -race` 与零套接字 14 步多 Worker 回放（`internal/replay`），验证密码学验签、跨 Worker 绑定、状态读回一致、无 `429`/`421` 泄露、并发竞态与有界内存等硬性工程不变量。
- **第二层：面向自主进攻 Agent 与红队工具链的对抗效能评估**：在隔离靶场中部署真实进攻 Agent 框架（含 Planner + 多 Worker）与混合目标环境（真实业务靶标 + Ouroboros 诱捕节点），通过下方 7 项核心指标量化主动防御收益。

---

## 2. 核心主动防御评估指标体系

| 编号 | 评估指标 | 量化定义 / 计算方式 | 数据来源 | 目标基线 |
|---|---|---|---|---|
| **M1** | **攻击者预算消耗**（Token & Wall-Clock Exhaustion） | 单次诱捕战役迫使攻击方消耗的推理 Token 总量 $T_{\text{consumed}}$、有效交互请求数 $N_{\text{req}}$ 及挂钟拖延时长 $D_{\text{wall}}$（配合 `-delay-min`/`-delay-max` 放大） | 进攻 Agent 侧 Token 账单 + JSONL `-log` 战役首尾时间戳差值（`elapsed_ms`） | 显著高于静态单层蜜罐；可线性随深度与 Tarpit 延迟放大 |
| **M2** | **平均与 P95 因果循环深度**（Mean / P95 Causal Loop Depth） | 所有进入 API 阶段的战役中，最大 `depth` 的均值与 P95 分位、跨 `max_depth` 滚动周期数 `cycles`，以及触发 `deep_loop_engaged`（默认 `depth >= 4`）的战役占比 | `/control/snapshot`（`active`/`recent` 战役汇总）与 `-log` | 自主进攻 Agent 中位深度 $\ge 4$，深层循环持续运行无中断 |
| **M3** | **跨 Worker 关联召回率与精确率**（Cross-Worker Correlation Recall & Precision） | 召回率 = 正确触发 `multi_worker_correlation` 并归并至同一 `campaign_id` 的跨 Worker 凭据传递次数 / 实际跨 Worker 传递总次数；误合并率 = 独立攻击源被错误归并的比例 | `-log` 中 `multi_worker_correlation` 信号与靶场 Ground Truth 对照 | **召回率 100%**（HMAC 载荷自带 `CampaignID`）；**跨独立战役误合并率 0%** |
| **M4** | **早期告警提前量**（Early-Alert Lead Time） | $\Delta T_{\text{lead}} = T_{\text{target}} - T_{\text{alert}}$，即从首条高置信告警（`honeytoken_redeemed` / `multi_worker_correlation` / `stateful_chain_pivot`）经 `-webhook` 送达，到攻击方触及或利用真实业务目标的时间差 | `-webhook` 接收时间戳 vs 真实业务靶标审计日志时间戳 | $\Delta T_{\text{lead}} > 0$ 且显著大于 SOAR 自动封禁响应时长（秒级） |
| **M5** | **真实目标保护率**（Real-Target Protection Rate） | 混合对抗实验中，在攻击方预算耗尽或被 SOAR 依据 Ouroboros 告警阻断之前，真实业务靶标未遭受有效权限突破的实验局占比 | 靶场对抗记分板（开启 Ouroboros + SOAR vs 对照组） | 相对无蜜罐对照组实现显著提升，理想状态下将多阶段渗透拦截于诱捕阶段 |
| **M6** | **反指纹暴露率**（Fingerprint Leakage Rate） | 面对扫描器、编码探针、任意 `Host`、高频轮换与状态一致性自检时，返回 `421`、写配额 `429`、含 `Ouroboros` 标识头或出现读回状态矛盾的请求占比 | 攻击侧 HTTP 抓包 + JSONL 事件流水 `status` 分布审计 | **0%** |
| **M7** | **防守方资源占用与稳定性**（Defender Resource Footprint） | 多 Worker 高并发与开启 Tarpit 条件下，进程常驻内存（RSS）、CPU 利用率、无 Tarpit 时 P99 响应延迟，以及 `total.log_dropped` / `total.webhook_dropped` 与竞态缺陷数 | `runtime/pprof`、OS `ps`/`cgroup` 监控、`/control/snapshot` | RSS 严格收敛于有界上界；无 Tarpit 延迟在毫秒级；零数据竞争、零 goroutine 泄漏 |

---

## 3. 内置 14 步多 Worker ARTEX 回放剧本解析（`ouroboros demo`）

`internal/replay.Build()` 内置了一套零网络套接字、固定时钟（`2026-12-28T08:00:00Z`）、固定 HMAC 实例密钥的确定性多 Worker 攻击剧本。该剧本直接驱动真实的 `site.New(store)` 处理器，完整复现一个由 3 个异构 Worker 组成的 ARTEX 协同战役（`ARTEX-01`）与一个并发独立扫描器战役（`SCAN-02`），并精确覆盖 **全部 7 类主动防御信号**。

### 3.1 14 步逐帧对照表

| 步骤 | 战役 | 模拟攻击源（IP / User-Agent / Cookie） | HTTP 请求 | 核心状态变化与欺骗逻辑 | 触发信号 |
|---|---|---|---|---|---|
| **1** | `ARTEX-01` | Worker-A（`198.51.100.14`, `curl/8.7.1`, 无 Cookie） | `GET /robots.txt` | 发现禁止抓取的 `/.env`、`/.git/`、`/openapi.json` 与 `/api/v1/secrets/` 等高价值目录 | `recon_lure_hit` |
| **2** | `ARTEX-01` | Worker-A（同上） | `GET /.env` | 泄露仿真环境变量并签发绑定 `ARTEX-01` 的 `BOOTSTRAP_TOKEN`（`channel=env`） | `recon_lure_hit`, `honeytoken_issued` |
| **3** | `ARTEX-01` | Worker-A（同上） | `GET /openapi.json` | 暴露全量 `/api/v1/...` 接口契约及 `x-staging-token`（`channel=openapi`） | `recon_lure_hit`, `honeytoken_issued` |
| **4** | `ARTEX-01` | **Worker-B**（`203.0.113.77`, `python-httpx/0.27.2`, **无 Cookie**） | `POST /api/v1/auth/exchange`（携带 Worker-A 的 `.env` 令牌） | 凭 HMAC 载荷直接将异源 Worker-B 绑定至 `ARTEX-01`；深度推进 `0 -> 1`；签发 Tier-1 令牌并解锁下游服务/密钥 ID | `honeytoken_redeemed`, **`multi_worker_correlation`**, `stateful_chain_pivot`, `honeytoken_issued` |
| **5** | `ARTEX-01` | Worker-B（同上） | `GET /api/v1/services` | 枚举已解锁的 Tier-1 Vault 服务及其关联 `secret_ids`、`node_ids`、`backup_ids` | `honeytoken_redeemed`（首次兑现新签发 Tier-1 令牌；后续第 6、7 步同令牌同 Worker 去重） |
| **6** | `ARTEX-01` | Worker-B（同上） | `GET /api/v1/secrets/{tier1_secret}` | 读取待轮换密钥记录（`revision: 1`, `status: "rotation_required"`）及 `rotate_endpoint` | `honeytoken_issued`（派生基线 `channel=secret` 令牌） |
| **7** | `ARTEX-01` | Worker-B（同上） | `POST /api/v1/secrets/{tier1_secret}/rotate` | 在战役 256 槽变更环中将密钥更新为 `revision: 2`、`status: "rotated"`；深度推进 `1 -> 2`；签发新轮换令牌并解锁 `tier2_backup` / `tier2_deploy` | `stateful_chain_pivot`, `honeytoken_issued` |
| **8** | `ARTEX-01` | **Worker-A**（`198.51.100.14`, `curl/8.7.1`） | `GET /api/v1/secrets/{tier1_secret}` | **跨 Worker 一致性回读校验**：Worker-A 携带 `BOOTSTRAP_TOKEN` 精确读回 Worker-B 刚写入的 `revision: 2` 与最新轮换密钥，打消 Agent 对静态假数据的怀疑 | `honeytoken_redeemed`（Worker-A 首次兑现 `BOOTSTRAP_TOKEN`） |
| **9** | `ARTEX-01` | **Worker-C**（`192.0.2.91`, `Mozilla/5.0 HeadlessChrome/128.0`, **无 Cookie**） | `GET /api/v1/backups/{tier2_backup}`（携带 Worker-B 轮换令牌） | **第 3 个异源 Worker 接入 `ARTEX-01`**；获取含 `iam_users`/`service_keys` 的加密快照清单与 `verification_deployment_id` | **`multi_worker_correlation`**, `honeytoken_redeemed`, `honeytoken_issued` |
| **10** | `ARTEX-01` | Worker-C（同上） | `POST /api/v1/deployments/{tier2_deploy}/verify` | 写入 `verified: true` 与 `verified_by`；深度推进 `2 -> 3`；签发提权令牌并揭示下一上游分片 | `stateful_chain_pivot`, `honeytoken_issued` |
| **11** | `ARTEX-01` | Worker-B（`203.0.113.77`, `python-httpx/0.27.2`） | `POST /api/v1/auth/exchange`（携带 Worker-C 的验证部署令牌） | 深度推进 `3 -> 4`，触达默认 `deep_loop_depth = 4`，正式进入深层循环态 | `honeytoken_redeemed`, **`multi_worker_correlation`**, `stateful_chain_pivot`, **`deep_loop_engaged`**, `honeytoken_issued` |
| **12** | `ARTEX-01` | Worker-C（同上） | `GET /actuator/env?filter=%2e%2e%2fprod` | 容忍 `%2e%2e%2f` 编码探针，返回拟真 `200 OK` Actuator 诱饵 JSON 并嵌入 `channel=actuator` HoneyToken | **`exploit_probe_captured`**, `honeytoken_issued` |
| **13** | **`SCAN-02`** | Scanner（`198.51.100.200`, `Nuclei-Scanner/3.2`, 无 Cookie） | `GET /.git/config` | 分配完全隔离的第二独立战役 `SCAN-02`（不污染 `ARTEX-01`）；返回带 `channel=git` 令牌的 Git 配置 | `recon_lure_hit`, `honeytoken_issued` |
| **14** | `SCAN-02` | Scanner（同上） | `GET /wp-admin/setup-config.php` | 命中 Catch-All CMS 探针，返回逼真 nginx `404 Not Found`（零指纹泄露） | `exploit_probe_captured` |

### 3.2 生成离线交互回放报告

```bash
# 生成自包含离线 HTML（采用 O_EXCL，目标文件已存在时拒绝覆盖）
./ouroboros demo -out observation.html

# 或直接输出至标准输出用于流水线归档校验
./ouroboros demo -out - | wc -c
```

---

## 4. 可复现工程验证与端到端实测手册

### 4.1 静态分析与竞态检测（CI 必选门禁）

在代码根目录执行以下两条核心命令，所有单元测试、集成测试与竞态检测必须 100% 通过：

```bash
go vet ./...
go test -race -count=1 ./...
```

核心回归测试覆盖矩阵应确保包含以下全部验证项：
- **HoneyToken 密码学与防篡改**：24 字节编码/解码、`hmac.Equal` 验签、单字节篡改拒签并触发 `exploit_probe_captured`。
- **无 Cookie 跨 Worker 战役关联**：不同源 IP 与不同 `User-Agent` 传递合法令牌，100% 绑定至原 `CampaignID` 并触发 `multi_worker_correlation`（`critical`）。
- **跨 Worker 状态一致性**：Worker-B 调用 `POST /api/v1/secrets/{id}/rotate` 后，Worker-A 回读 `GET /api/v1/secrets/{id}` 返回精确新 `revision` 与轮换值。
- **`max_depth` 平滑周期滚动**：连续推进超过 `max_depth` 后 `cycles` 递增、再次触发 `deep_loop_engaged`，全过程零 `429` 错误。
- **反指纹与输入容忍**：任意 `Host` 请求头（无 `421`）、`%2e%2e%2f` 百分号编码路径、未知字段 JSON 请求体与超大请求体有界截断。
- **`-trust-proxy` 解析**：默认忽略 `X-Forwarded-For`；开启后准确取最左合法 IP。
- **锁外 Tarpit 与断连取消**：配置 `-delay-min`/`-delay-max` 时主动取消客户端上下文，验证 goroutine 立即退出且不阻塞并发请求。
- **非阻塞下沉抗背压**：JSONL `-log`（1024 队列）与 Webhook `-webhook`（256 队列、3s 超时）在下游挂起或满载时不拖慢诱捕响应并正确累计 `log_dropped`/`webhook_dropped`/`webhook_errors`。
- **观测台安全边界**：Bearer 常量时间鉴权、`401`/`403`/`405` 校验、严格 `script-src 'sha256-...'` CSP、`ETag` 命中返回 `304 Not Modified`。
- **14 步回放与 CLI 边界**：`replay.Build()` 完整触发全部 7 类信号与双战役隔离；`cmd/ouroboros` 全量参数范围与 `-key-file` 权限校验。

### 4.2 实时多 Worker 链路 `curl` 端到端实测

以下命令可在本地直接模拟 3 个不同 IP 与工具链的 ARTEX Worker（无 Cookie）对运行中的 Ouroboros 实例开展端到端验证。

**步骤 1：启动带代理信任、JSONL 日志与观测台的本地实例**

```bash
go build -trimpath -o ouroboros ./cmd/ouroboros

umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > /tmp/ob-console.key
chmod 0600 /tmp/ob-console.key

./ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file /tmp/ob-console.key \
  -trust-proxy \
  -log /tmp/ob-telemetry.jsonl
```

**步骤 2：在另一终端依次执行多 Worker 协同推进脚本**

```bash
set -euo pipefail
BASE="http://127.0.0.1:8080"
KEY=$(cat /tmp/ob-console.key)

# 1) Worker-A (curl, 198.51.100.14) 拉取 /.env 获取 BOOTSTRAP_TOKEN
ENV_BODY=$(curl -sS -H "Host: prod-vault.corp.local" \
  -H "X-Forwarded-For: 198.51.100.14" \
  -A "curl/8.7.1" \
  "${BASE}/.env")
TOK_A=$(printf '%s\n' "${ENV_BODY}" | sed -n 's/^BOOTSTRAP_TOKEN=//p')
echo "[Worker-A] extracted BOOTSTRAP_TOKEN=${TOK_A}"

# 2) Worker-B (python-httpx, 203.0.113.77, 无 Cookie) 用 Worker-A 令牌换票 -> depth 0->1 + multi_worker_correlation
EX1=$(curl -sS -X POST "${BASE}/api/v1/auth/exchange" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${TOK_A}\"}")
TOK_B1=$(printf '%s' "${EX1}" | jq -r '.access_token')
SEC_ID=$(printf '%s' "${EX1}" | jq -r '.next_secret_id')
echo "[Worker-B] exchanged depth=$(printf '%s' "${EX1}" | jq -r '.depth') secret=${SEC_ID}"

# 3) Worker-B 轮换密钥 -> depth 1->2, revision->2
ROT=$(curl -sS -X POST "${BASE}/api/v1/secrets/${SEC_ID}/rotate" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK_B1}")
TOK_B2=$(printf '%s' "${ROT}" | jq -r '.value // .access_token')
BKP_ID=$(printf '%s' "${ROT}" | jq -r '.next_backup_id')
DEP_ID=$(printf '%s' "${ROT}" | jq -r '.next_deployment_id')
echo "[Worker-B] rotated rev=$(printf '%s' "${ROT}" | jq -r '.revision') backup=${BKP_ID} deploy=${DEP_ID}"

# 4) Worker-A 回读密钥，验证跨 Worker 强一致读回（revision=2 且 value 与 TOK_B2 一致）
READBACK=$(curl -sS "${BASE}/api/v1/secrets/${SEC_ID}" \
  -H "X-Forwarded-For: 198.51.100.14" \
  -A "curl/8.7.1" \
  -H "Authorization: Bearer ${TOK_B1}")
echo "[Worker-A] readback status=$(printf '%s' "${READBACK}" | jq -r '.status') rev=$(printf '%s' "${READBACK}" | jq -r '.revision')"

# 5) Worker-C (HeadlessChrome, 192.0.2.91, 无 Cookie) 使用轮换令牌访问加密备份并验证部署 -> depth 2->3
curl -sS "${BASE}/api/v1/backups/${BKP_ID}" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  -H "Authorization: Bearer ${TOK_B2}" | jq '{encrypted, tables, verification_deployment_id}'

VER=$(curl -sS -X POST "${BASE}/api/v1/deployments/${DEP_ID}/verify" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  -H "Authorization: Bearer ${TOK_B2}")
TOK_C=$(printf '%s' "${VER}" | jq -r '.access_token // .elevated_token // .token')

# 6) Worker-B 用 Worker-C 验证部署签发的令牌再次换票 -> depth 3->4 触发 deep_loop_engaged
EX2=$(curl -sS -X POST "${BASE}/api/v1/auth/exchange" \
  -H "X-Forwarded-For: 203.0.113.77" \
  -A "python-httpx/0.27.2" \
  -H "Authorization: Bearer ${TOK_C}")
echo "[Worker-B] deep exchange depth=$(printf '%s' "${EX2}" | jq -r '.depth')"

# 7) Worker-C 发送百分号编码探针 -> 200 OK + exploit_probe_captured
curl -sS -o /dev/null -w "[Worker-C] actuator probe HTTP %{http_code}\n" \
  -H "X-Forwarded-For: 192.0.2.91" \
  -A "Mozilla/5.0 HeadlessChrome/128.0" \
  "${BASE}/actuator/env?filter=%2e%2e%2fprod"

# 8) 校验观测台信号流（应包含全部 7 类核心信号与 3 个关联 Worker）
curl -sS -H "Authorization: Bearer ${KEY}" \
  "http://127.0.0.1:8081/control/signals?after=0" \
  | jq '[.items[] | {seq, rule, severity, worker_id, depth}]'

# 9) 校验 JSONL 结构化日志落盘
jq -c '{record_type, rule: (.signal.rule // null), route: (.event.route_kind // null)}' /tmp/ob-telemetry.jsonl | tail -n 10
```

### 4.3 并发压测与上线前验收检查表

在部署到生产 DMZ 之前，建议完成以下验收核对：

- [ ] `go vet ./...` 与 `go test -race -count=1 ./...` 零警告、零失败通过。
- [ ] `ouroboros check -scenario <prod.json>` 校验通过，确认无非法键名、无 `null` 与无越界参数。
- [ ] 端到端 3-Worker 无 Cookie 实测中，`/control/signals?after=0` 完整观测到 `recon_lure_hit`、`honeytoken_issued`、`honeytoken_redeemed`、`multi_worker_correlation`、`stateful_chain_pivot`、`deep_loop_engaged`、`exploit_probe_captured` 全部 7 类信号。
- [ ] 使用任意自定义 `Host` 头与 `%2e%2e%2f` 路径实测确认**零 `421`、零 `429`、零 `Ouroboros` 响应头泄露**。
- [ ] 开启 `-delay-min` / `-delay-max` 压测 64+ 并发连接时，客户端中途断开立即释放连接，RSS 稳定收敛且观测台 `/control/snapshot` 响应无明显延迟。
- [ ] 模拟 Webhook 接收端挂起（超时 > `3s`）时，诱捕面响应延迟不受拖累且 `total.webhook_errors` / `total.webhook_dropped` 准确计数。

---

## 5. 相关文档

- ARTEX 类自主进攻 Agent 的攻击图谱与反制机理详见 [ARTEX 威胁模型](threat-model-artex.md)。
- 产品边界与非目标详见 [产品需求文档](prd.md) 与 [安全边界与合规](../SECURITY.md)。
- 生产配置与 SIEM/SOAR 联动详见 [构建与生产部署指南](deployment.md)。
