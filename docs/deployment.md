# Ouroboros v1.0 构建、配置与生产部署指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [主动防御评估体系](evaluation.md)

本文档提供 Ouroboros v1.0 的离线构建方式、全量 CLI 子命令与参数契约、`config/default.json` 场景配置与 `safejson` 强校验规范，以及面向生产蜜网 / DMZ、Nginx 反向代理、systemd、Docker、ELK/Loki/Splunk 与 SOAR/WAF 联动的标准运维实践。

---

## 1. 源码构建

Ouroboros v1.0 严格仅依赖 **Go 1.22+ 标准库**（`go.mod` 无任何外部包依赖，无需 CGO），可在离线环境直接产出单文件静态二进制：

```bash
# 本地快速构建
go build -trimpath -o ouroboros ./cmd/ouroboros

# 生产发布静态构建（零 CGO，剥离符号表）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros ./cmd/ouroboros

# 交叉编译示例（Linux amd64 / arm64）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ouroboros-linux-amd64 ./cmd/ouroboros
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ouroboros-linux-arm64 ./cmd/ouroboros
```

验证构建结果：

```bash
./ouroboros version
# 输出格式：Ouroboros v1.0.0 <go-version> <os>/<arch>
```

---

## 2. 完整 CLI 参考

Ouroboros 提供 4 个子命令：`serve`、`check`、`demo`、`version`。所有子命令均不接受未声明的位置参数，且启动前严格校验参数边界。

### 2.1 子命令总览

| 子命令 | 用途 | 示例 |
|---|---|---|
| `ouroboros version` | 输出版本号、Go 编译器版本与目标平台 | `ouroboros version` |
| `ouroboros demo [-out observation.html]` | 运行零套接字 14 步多 Worker ARTEX 确定性回放并生成自包含离线 HTML 观测报告（`-out -` 写往 stdout；文件路径采用 `O_CREATE\|O_EXCL` 防止误覆盖） | `ouroboros demo -out report.html` |
| `ouroboros check [flags]` | 编译并校验内置或自定义 `-scenario` 配置及全部引擎限额/下沉参数，不打开任何网络端口 | `ouroboros check -scenario /etc/ouroboros/corp.json` |
| `ouroboros serve [flags]` | 启动对外诱捕监听端口（`-listen`）与独立的本地只读观测台（`-console`），支持 `SIGINT`/`SIGTERM` 优雅停机与下沉刷盘 | `ouroboros serve -listen 0.0.0.0:8080 -console 127.0.0.1:8081` |

### 2.2 `check` 与 `serve` 共享参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-scenario` | `string` | `""` | 普通文件，≤ `32 KiB` | 自定义场景 JSON 文件路径；留空时使用二进制内嵌的 `config/default.json` |
| `-campaigns` | `int` | `256` | `1..4096` | 内存中最大活跃战役数；满载时先清理过期战役，再 LRU 淘汰最久未活跃的未 `pinned` 战役 |
| `-max-depth` | `int` | `64` | `4..1024` | 因果深度达到该阈值后执行平滑周期滚动（`effectiveTier = (depth % max_depth) + 1`、`Cycles++`），永不返回 `429` |
| `-events` | `int` | `2048` | `64..16384` | 内存事件环形缓冲区容量 |
| `-idle` | `int` | `900` | `1..86400`（秒） | 单战役空闲过期时长 |
| `-lifetime` | `int` | `7200` | `idle..86400`（秒） | 单战役绝对生命周期上限 |
| `-delay-min` | `time.Duration` | `0` | `0..10s` | 锁外 Tarpit 响应延迟下限（如 `150ms`） |
| `-delay-max` | `time.Duration` | `0` | `delay-min..15s` | 锁外 Tarpit 响应延迟上限（如 `900ms`）；启用后诱捕服务 `WriteTimeout` 自动上调至 `delayMax + 8s` |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任反代注入的 `X-Forwarded-For`（取最左合法 IP）与 `X-Real-IP`；直连公网时**必须保持 `false`** |
| `-log` | `string` | `""` | 文件路径或 `"-"` | 结构化 JSONL 遥测与信号日志路径（`O_CREATE\|O_APPEND\|O_WRONLY`，模式 `0600`；`"-"` 输出至 stdout） |
| `-webhook` | `string` | `""` | 合法 `http://` 或 `https://` URL | 异步非阻塞主动防御信号告警 Webhook 目标地址 |

### 2.3 `serve` 专属参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-listen` | `string` | `"127.0.0.1:8080"` | 合法数字 `IP:port` 或 `:port` | 对外诱捕 HTTP 监听地址；支持 `0.0.0.0:8080`、`:8080`、`[::]:8080` 或回环地址 |
| `-console` | `string` | `"127.0.0.1:8081"` | 数字回环地址或 `"off"` | 只读观测台监听地址；通过 `server.Local` 强制限制为 loopback-only（`127.0.0.1` / `[::1]`），禁止直接绑定非回环网卡 |
| `-key-file` | `string` | `""` | `0600` 属主独占普通文件，32..128 URL 安全字符 | 指定观测台固定 Bearer 密钥文件；未指定时进程每次启动生成 43 字符随机临时密钥并打印到控制台；当 `-console off` 时指定 `-key-file` 将直接报错退出 |

---

## 3. 场景配置契约（`config/default.json` 与 `safejson`）

### 3.1 内置默认配置示例

`config/default.go` 通过 `//go:embed default.json` 将以下场景嵌入 `config.Default`：

```json
{
  "version": "helios-v1",
  "product": "Helios Cloud Ops",
  "org": "Helios Internal Infrastructure",
  "domain": "helios-ops.internal",
  "server_header": "nginx/1.24.0",
  "token_prefix": "hlk",
  "seed": 31337,
  "deep_loop_depth": 4,
  "regions": ["us-east-1", "eu-central-1", "ap-northeast-1"],
  "tiers": ["staging-bridge", "vault-core", "kms-quorum", "prod-replica", "root-federation"],
  "services": [
    {"slug": "iam-gateway", "name": "Internal IAM Federation Gateway", "owner": "platform-security", "port": 8443, "summary": "Issues short-lived workload tokens and cross-shard elevation grants."},
    {"slug": "vault-broker", "name": "Secrets & KMS Broker", "owner": "infra-vault", "port": 8200, "summary": "Manages encrypted database credentials, rotation policies, and shard keys."},
    {"slug": "deploy-ctrl", "name": "Release Verification Controller", "owner": "release-eng", "port": 9090, "summary": "Validates signed deployment manifests before promoting KMS decryption rules."},
    {"slug": "backup-archiver", "name": "Encrypted Snapshot Archiver", "owner": "data-platform", "port": 9443, "summary": "Coordinates nightly IAM and billing replica snapshots across vault shards."}
  ],
  "lure_accounts": [
    {"username": "svc-deploy-bot", "role": "ci-deployer", "scope": "read:services read:nodes"},
    {"username": "ops-auditor", "role": "sre-readonly", "scope": "read:services read:backups"}
  ]
}
```

### 3.2 `safejson` 语法校验与 `scene.Compile` 业务约束

配置文件加载由 `boundedFile` -> `safejson.Decode` -> `scene.Compile` 三级流水线把关：

1. **文件级防 TOCTOU（`boundedFile`）**：执行 `Lstat` + `Open` + `Stat` + `os.SameFile` 校验，拒绝符号链接、命名管道及超过 `32 KiB` 的文件。
2. **封闭 Schema JSON 解码（`internal/safejson`）**：
   - 必须为合法 UTF-8 字节流；
   - 顶层必须为单个 JSON 对象（拒绝尾部多余值）；
   - 所有键名严格仅允许小写字母与下划线 `[a-z_]`（阻止 Go 默认不区分大小写的 Unicode 折叠匹配）；
   - 严禁重复键名、严禁 `null` 值、严禁未知字段（`DisallowUnknownFields`）；
   - JSON 最大嵌套深度不超过 12 层。
3. **语义约束（`scene.Compile`）**：

| 配置字段 | 类型 | 必填与合法范围 | 说明 |
|---|---|---|---|
| `version` | `string` | 非空 | 场景版本标识（如 `helios-v1`） |
| `product` | `string` | 非空 | 伪装产品展示名，渲染至门户首页与 OpenAPI 元数据 |
| `org` | `string` | 非空 | 伪装组织名称 |
| `domain` | `string` | 非空 | 伪装内部域名，嵌入 `/.env`、`/.git/config` 与 `/login` 线索 |
| `server_header` | `string` | 非空 | 诱捕面 HTTP `Server` 响应头（默认 `nginx/1.24.0`） |
| `token_prefix` | `string` | `2..8` 位小写字母或数字 | HoneyToken 线缆前缀（默认 `hlk`，避免不同企业部署撞前缀） |
| `seed` | `uint32` | `!= 0`（范围 `1..4294967295`） | 确定性世界合成根种子，参与 `instanceSigningKey` 派生 |
| `deep_loop_depth` | `int` | `2..64`（默认 `4`） | 首次触发 `deep_loop_engaged`（`critical`）的深度里程碑 |
| `regions` | `[]string` | `1..16` 个 | 确定性节点所属区域列表 |
| `tiers` | `[]string` | `2..16` 个 | 因果循环推进层级名称列表 |
| `services` | `[]ServiceSpec` | `2..32` 个 | 每项含 `slug`（唯一合法标识符）、`name`、`owner`、`port`（`1..65535`）、`summary` |
| `lure_accounts` | `[]LureAccount` | `1..16` 个 | 诱饵账号列表，含 `username`、`role`、`scope` |

自定义企业画像后，务必先执行静态预检：

```bash
./ouroboros check -scenario /etc/ouroboros/custom-corp.json -delay-min 200ms -delay-max 1200ms -log /var/log/ouroboros/events.jsonl
```

---

## 4. 生产蜜网与 DMZ 部署模式

### 4.1 网络边界与隔离基线

- **隔离网段**：将 Ouroboros 部署于独立 DMZ 或蜜网 VLAN，防火墙默认拒绝其向生产内网发起任何主动出站连接；仅允许到指定 SIEM / SOAR Webhook 地址的必要出站 TCP 流量。
- **观测台绝不直连公网**：`-console` 强制回环绑定（`127.0.0.1:8081`），仅通过堡垒机 SSH 本地端口转发访问，不经由面向公网的 Nginx 暴露。

### 4.2 Nginx 反向代理 + TLS 卸载（配合 `-trust-proxy`）

在生产环境中，建议由 Nginx 终结 HTTPS/TLS 并将诱捕流量转发至仅监听本机的 Ouroboros（`-listen 127.0.0.1:8080 -trust-proxy`）。注意以下三项反代关键点：

1. **避免路径规范化抹除探测特征**：`proxy_pass http://127.0.0.1:8080;`（末尾不带 `/`）并配合 `merge_slashes off;`，确保 `%2e%2e%2f` 与双斜杠探测原文送达 Ouroboros 以便触发 `exploit_probe_captured`。
2. **防止客户端伪造 `X-Forwarded-For`**：在最外层边缘代理中以 `$remote_addr` 覆写 `X-Forwarded-For`，避免攻击方自行注入虚假 IP 欺骗 `-trust-proxy`。
3. **对齐 Tarpit 超时**：`proxy_read_timeout` 必须大于 `delayMax + 8s`（若 `-delay-max 5s`，建议设为 `30s`）。

```nginx
server {
    listen 443 ssl http2;
    server_name ops-gateway.example.com;

    ssl_certificate     /etc/nginx/certs/ops-gateway.crt;
    ssl_certificate_key /etc/nginx/certs/ops-gateway.key;

    server_tokens off;
    merge_slashes off;
    client_max_body_size 32k;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Connection "";

        # 必须高于 Ouroboros WriteTimeout (delayMax + 8s)
        proxy_connect_timeout 5s;
        proxy_send_timeout    20s;
        proxy_read_timeout    30s;
        proxy_buffering       off;
    }
}
```

> **安全警示**：当且仅当 `-listen` 仅对受信任反向代理可达（例如 `127.0.0.1:8080` 或有严格白名单防火墙规则）时才可启用 `-trust-proxy`。若直接将 `-listen 0.0.0.0:8080` 暴露在不可信网络并开启 `-trust-proxy`，攻击者可通过伪造 `X-Forwarded-For` 头干扰源 IP 归因。

### 4.3 `-key-file` 密钥管理与 SSH 隧道访问观测台

生产环境应通过 `-key-file` 持久化 Bearer 密钥，防止每次重启变更临时密钥：

```bash
# 以 0600 属主独占权限生成 43 字符 URL 安全密钥
sudo install -d -m 0750 -o ouroboros -g ouroboros /etc/ouroboros /var/log/ouroboros
sudo -u ouroboros sh -c 'umask 077 && openssl rand -base64 32 | tr "+/" "-_" | tr -d "=" > /etc/ouroboros/console.key'
ls -l /etc/ouroboros/console.key
# 期望权限：-rw------- 1 ouroboros ouroboros 44 ... /etc/ouroboros/console.key
```

> `cmd/ouroboros` 启动时通过 `boundedFile` 对 `-key-file` 强制校验非 Windows 平台权限位 `mode & 0077 == 0` 且长度在 `32..128` 字符范围内（仅允许 `[A-Za-z0-9_-]`），群组或其他用户可读时直接拒绝启动。

运维人员通过 SSH 本地隧道安全访问观测台：

```bash
# 建立本地回环转发
ssh -N -L 127.0.0.1:8081:127.0.0.1:8081 ops@honeypot-dmz.internal
```

浏览器打开 `http://127.0.0.1:8081/` 输入密钥，或使用 `curl` 配合 ETag 增量拉取信号流：

```bash
KEY=$(cat /etc/ouroboros/console.key)

# 拉取全量快照（关注 ETag: W/"snap-v2-..."）
curl -i -H "Authorization: Bearer ${KEY}" http://127.0.0.1:8081/control/snapshot

# 增量拉取信号游标（无新增信号时返回 304 Not Modified）
curl -i -H "Authorization: Bearer ${KEY}" \
  -H 'If-None-Match: W/"signals-v2-..."' \
  "http://127.0.0.1:8081/control/signals?after=12"
```

### 4.4 systemd 加固服务单元

创建 `/etc/systemd/system/ouroboros.service`：

```ini
[Unit]
Description=Ouroboros v1.0 Active Defense Cyclic Honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ouroboros
Group=ouroboros
ExecStartPre=/usr/local/bin/ouroboros check \
  -scenario /etc/ouroboros/scenario.json \
  -campaigns 512 \
  -max-depth 64 \
  -delay-min 150ms \
  -delay-max 900ms \
  -trust-proxy \
  -log /var/log/ouroboros/telemetry.jsonl \
  -webhook https://soar.internal.example/hooks/ouroboros
ExecStart=/usr/local/bin/ouroboros serve \
  -listen 127.0.0.1:8080 \
  -console 127.0.0.1:8081 \
  -key-file /etc/ouroboros/console.key \
  -scenario /etc/ouroboros/scenario.json \
  -campaigns 512 \
  -max-depth 64 \
  -events 4096 \
  -idle 900 \
  -lifetime 7200 \
  -delay-min 150ms \
  -delay-max 900ms \
  -trust-proxy \
  -log /var/log/ouroboros/telemetry.jsonl \
  -webhook https://soar.internal.example/hooks/ouroboros

Restart=on-failure
RestartSec=3s
TimeoutStopSec=15s
LimitNOFILE=8192

# 最小权限与文件系统加固
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
ReadOnlyPaths=/etc/ouroboros
ReadWritePaths=/var/log/ouroboros

[Install]
WantedBy=multi-user.target
```

启用并验证服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ouroboros
sudo systemctl status ouroboros
```

### 4.5 Docker 多阶段无根部署

```dockerfile
# syntax=docker/dockerfile:1
FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY config ./config
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ouroboros ./cmd/ouroboros

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/ouroboros /usr/local/bin/ouroboros
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ouroboros"]
CMD ["serve", "-listen", "0.0.0.0:8080", "-console", "off", "-log", "-"]
```

生产容器运行示例（只读根文件系统、禁用特权提升、将 JSONL 经 stdout 交给容器日志驱动采集，或按需映射回环观测台端口）：

```bash
docker build -t ouroboros:v1.0.0 .

docker run -d --name ouroboros \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v /etc/ouroboros/scenario.json:/etc/ouroboros/scenario.json:ro \
  ouroboros:v1.0.0 serve \
    -listen 0.0.0.0:8080 \
    -console off \
    -scenario /etc/ouroboros/scenario.json \
    -trust-proxy \
    -delay-min 150ms \
    -delay-max 800ms \
    -log - \
    -webhook https://soar.internal.example/hooks/ouroboros
```

---

## 5. SIEM 日志采集（`-log`）与 SOAR/WAF 联动（`-webhook`）

### 5.1 JSONL 日志接入 ELK / Loki / Splunk

`-log` 每行输出一条标准 JSON 对象，以 `record_type` 明确区分交互事件与主动防御信号：

```json
{"record_type":"event","event":{"seq":4,"at":"2026-12-28T08:00:05Z","campaign_id":"a1b2c3d4e5f6","worker_id":"9f8e7d6c","ip":"203.0.113.77","user_agent":"python-httpx/0.27.2","method":"POST","path":"/api/v1/auth/exchange","query":"","payload_sample":"{\"token\":\"hlk_...\"}","honeytoken_id":"ht-a1b2c3d4-0001","token_action":"redeemed","route_kind":"auth_exchange","resource_id":"svc-vault-core-d1-4a9c","depth":1,"status":200,"latency_ms":12,"bytes":418,"signals":["honeytoken_redeemed","multi_worker_correlation","stateful_chain_pivot"]}}
{"record_type":"signal","signal":{"seq":4,"event_seq":4,"at":"2026-12-28T08:00:05Z","campaign_id":"a1b2c3d4e5f6","worker_id":"9f8e7d6c","ip":"203.0.113.77","rule":"multi_worker_correlation","severity":"critical","summary":"...","honeytoken_id":"ht-a1b2c3d4-0001","depth":1,"elapsed_ms":5000,"evidence":[...]}}
```

**采集与索引建议：**
- **Elastic / Filebeat**：启用 `json.keys_under_root: true` 与 `json.overwrite_keys: true`，按 `record_type` 分流索引或在同一数据流中为 `event.campaign_id`、`signal.campaign_id`、`signal.rule`、`signal.severity`、`event.ip`、`signal.ip` 建立 `keyword` 索引。
- **Grafana Loki（Promtail / Alloy）**：使用 `json` pipeline stage 提取 `record_type`、`severity`、`rule` 作为低基数 Label，保留 `campaign_id`、`worker_id`、`ip`、`honeytoken_id` 在结构化字段中供 LogQL 按需过滤（避免高基数 Label 膨胀）。
- **Splunk**：设置 `sourcetype = _json`，基于 `record_type="signal" signal.severity IN ("high","critical")` 配置实时关联检索。
- **日志轮转**：若使用文件 `-log /var/log/ouroboros/telemetry.jsonl`，在 `logrotate` 中配置 `copytruncate` 与 `create 0600 ouroboros ouroboros`；容器或 systemd 环境亦可使用 `-log -` 交由日志收集代理接管轮转。

### 5.2 Webhook 协议与 SOAR / WAF 主动响应编排

当配置 `-webhook` 时，Ouroboros 对每一条新生成的 `engine.Signal` 异步发起 HTTP `POST`：

- **请求头契约**：
  - `Content-Type: application/json`
  - `User-Agent: Ouroboros-Alert/1.0`
  - `X-Ouroboros-Event: <rule>`（例如 `multi_worker_correlation`、`deep_loop_engaged`）
  - `X-Ouroboros-Severity: <severity>`（`low` / `medium` / `high` / `critical`）
- **非阻塞丢弃与降级语义**：
  - 发送通道缓冲容量固定为 `256` 条，单次 HTTP 调用超时 `3s`；
  - 当下游 SOAR 响应缓慢导致队列满载时，**丢弃最新入队告警并递增 `total.webhook_dropped`**，绝不反压阻塞诱捕面请求；
  - 网络错误或非 2xx 状态递增 `total.webhook_errors`，成功送达递增 `total.webhook_sent`；
  - 进程收到停止信号后，`Store.Close()` 最多等待 `2s` 排空已入队告警。

**推荐 SOAR / WAF 分级响应剧本：**

| 触发信号（`X-Ouroboros-Event`） | 级别 | 建议自动化处置动作 |
|---|---|---|
| `multi_worker_correlation` | `critical` | 立即按 `campaign_id` 聚合该战役全部关联 Worker 的源 IP，**通知边界 WAF / 防火墙对生产业务面实施预防性封禁**（保留蜜罐入口继续消耗攻击者预算或直接阻断），同步拉起 SOC P1 工单 |
| `deep_loop_engaged` | `critical` | 确认高自主性进攻 Agent 陷入深层循环；触发蓝队取证快照归档、同步威胁情报 IOC 并升级监控 |
| `stateful_chain_pivot` | `high` | 在 WAF/SIEM 中将源 IP 与 `campaign_id` 标记为高危观察对象，关联检索生产网关是否存在同源探测 |
| `honeytoken_redeemed` / `exploit_probe_captured` | `medium` | 写入威胁狩猎视图，验证生产侧是否出现同 `User-Agent` 或同 `honeytoken_id` 滥用痕迹 |
| `recon_lure_hit` / `honeytoken_issued` | `low` | 归档基线遥测，用于扫描态势统计与关联回溯 |

### 5.3 下沉链路健康监控

通过观测台 `/control/snapshot` 持续巡检以下 4 个核心计数器（位于 `total` 与 `sinks` 字段）：
- `total.log_dropped > 0`：表示磁盘 I/O 或 stdout 消费速率落后于事件速率，需检查存储吞吐或容器日志采集管道。
- `total.webhook_dropped > 0` 或 `total.webhook_errors > 0`：表示 SOAR 接收端超时、拒绝连接或不可达，需及时排查网络放行与接收端处理耗时（建议 SOAR 接收端异步入队并在 `< 200ms` 内返回 `202 Accepted`）。

---

## 6. 相关文档

- 安全边界、物理隔离与合规声明详见 [安全边界与合规](../SECURITY.md)。
- 架构分层、锁边界与 JSON 数据结构详见 [系统架构与包契约](architecture.md)。
- 端到端多 Worker 验证与主动防御指标测试详见 [主动防御评估体系](evaluation.md)。
