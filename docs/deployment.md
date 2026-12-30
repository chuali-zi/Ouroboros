# Ouroboros v2.5.0 构建、配置与生产部署指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档提供 **Ouroboros v2.5.0** 三枚零依赖二进制的离线构建方式、全量 CLI 参数契约（含 `-ssh-listen`、`-epoch-interval`、`-epoch-grace`、`-log-format` 与 `-webhook-secret`）、`config/default.json` 与扩展字段（`cookie_name` / `hosts` / `enable_org_mesh` / `custom_lures`）强校验规范，以及生产蜜网 / DMZ、边缘核验 API、`GET /control/export/stix21`（MISP / OpenCTI 轮询）、OCSF `2004` 与 Signed Webhook v2 运维实践。

---

## 1. 源码构建（三枚纯标准库二进制）

Ouroboros v2.5.0 严格仅依赖 **Go 1.22+ 标准库**（`go.mod` 无任何外部包依赖，无需 CGO），可在离线环境直接产出全套静态二进制：

```bash
# 本地快速构建全部三枚二进制
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 生产发布静态构建（零 CGO，剥离符号表）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros        ./cmd/ouroboros
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-bridge ./cmd/ouroboros-bridge
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ouroboros-sim    ./cmd/ouroboros-sim

# 交叉编译示例（Linux amd64 / arm64）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ouroboros-linux-amd64 ./cmd/ouroboros
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ouroboros-linux-arm64 ./cmd/ouroboros
```

验证构建结果：

```bash
./ouroboros version
./ouroboros-sim version
./ouroboros-bridge version
# ouroboros / ouroboros-sim：v2.5.0 <go-version> <os>/<arch>
# ouroboros-bridge：v2.0.0 <go-version> <os>/<arch>（100% 兼容 v2.5.0 场景与遥测）
```

---

## 2. 完整 CLI 参考

### 2.1 `ouroboros` 主引擎子命令总览

`ouroboros` 提供 4 个子命令：`serve`、`check`、`demo`、`version`。所有子命令均不接受未声明的位置参数，且启动前严格校验参数边界。

| 子命令 | 用途 | 示例 |
|---|---|---|
| `ouroboros version` | 输出版本号（`v2.5.0`）、Go 编译器版本与目标平台 | `ouroboros version` |
| `ouroboros demo [-out observation.html]` | 运行零套接字 **16 步**多 Worker（含 MCP JSON-RPC 跨协议）确定性回放并生成自包含离线 HTML 报告（`-out -` 写往 stdout；文件路径采用 `O_CREATE\|O_EXCL` 防止误覆盖） | `ouroboros demo -out report.html` |
| `ouroboros check [flags]` | 编译并校验内置或自定义 `-scenario` 配置、纪元轮转参数与全部引擎限额/下沉参数，不打开任何网络端口 | `ouroboros check -scenario /etc/ouroboros/corp.json -epoch-interval 1h -epoch-grace 2 -log-format ocsf` |
| `ouroboros serve [flags]` | 启动对外 HTTP 多协议诱捕面（`-listen`）、可选 SSH HASSH 诱捕面（`-ssh-listen`）与独立回环观测/核验/STIX 导出台（`-console`），支持 `SIGINT`/`SIGTERM` 协调优雅停机与下沉刷盘 | `ouroboros serve -listen 0.0.0.0:8080 -ssh-listen 0.0.0.0:2222 -console 127.0.0.1:8081` |

### 2.2 `check` 与 `serve` 共享参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-scenario` | `string` | `""` | 普通文件，≤ `32 KiB` | 自定义场景 JSON 文件路径；留空时使用二进制内嵌的 `config/default.json` |
| `-campaigns` | `int` | `256` | `1..4096` | 内存中最大活跃战役数；满载时先清理过期战役，再 LRU 淘汰最久未活跃的未 `pinned` 战役 |
| `-max-depth` | `int` | `64` | `4..1024` | 因果深度达到该阈值后执行平滑周期滚动（`effectiveTier = (depth % max_depth) + 1`、`Cycles++`），永不返回 `429` |
| `-events` | `int` | `2048` | `64..16384` | 内存事件环形缓冲区容量 |
| `-idle` | `int` | `900` | `1..86400`（秒） | 单战役空闲过期时长 |
| `-lifetime` | `int` | `7200` | `idle..86400`（秒） | 单战役绝对生命周期上限 |
| `-delay-min` | `time.Duration` | `0` | `0..10s` | 两阶段锁外 Tarpit 与 SSH 握手延迟下限（如 `150ms`） |
| `-delay-max` | `time.Duration` | `0` | `delay-min..15s` | 两阶段锁外 Tarpit 与 SSH 握手延迟上限（如 `900ms`）；启用后 HTTP 诱捕服务 `WriteTimeout` 自动上调至 `delayMax + 8s` |
| `-epoch-interval` | `time.Duration` | `0`（关闭） | `0` 或 `1m..24h` | **`EpochWindow` 动态目标轮转周期**（v2.5.0）：启用后按槽经 HMAC-SHA256 轮转 HoneyToken 前缀、签发密钥与 `/api/e<6hex>/...` 动态挂载点 |
| `-epoch-grace` | `int` | `2` | 启用轮转时 `1..6`；关闭时 `0..6` | **`EpochWindow` 历史宽限槽数量**（v2.5.0）：在宽限期内旧纪元令牌与 `/api/e<6hex>/...` 路由持续验签有效，并在遥测中记录 `epoch_lag` |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任反代注入的 `X-Forwarded-For`（取最左合法 IP）与 `X-Real-IP`；直连公网时**必须保持 `false`** |
| `-log` | `string` | `""` | 文件路径或 `"-"` | 结构化遥测与信号日志路径（`O_CREATE\|O_APPEND\|O_WRONLY`，模式 `0600`；`"-"` 输出至 stdout） |
| `-log-format` | `string` | `"jsonl"` | `"jsonl"` \| `"ocsf"` | 日志输出格式：`"jsonl"` 为原生 `record_type` 封装；`"ocsf"` 输出 **OCSF Detection Finding `class_uid: 2004`** NDJSON（`v2.5.0`） |
| `-webhook` | `string` | `""` | 合法 `http://` 或 `https://` URL | 异步非阻塞 Signed Webhook v2 告警目标地址 |
| `-webhook-secret` | `string` | `""` | 任意非空密钥字符串 | 启用 Webhook v2 HMAC-SHA256 签名（`X-Ouroboros-Signature-256: sha256=<hex>`）；进程日志与检查输出**绝不回显该密钥明文** |

### 2.3 `serve` 专属参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-listen` | `string` | `"127.0.0.1:8080"` | 合法数字 `IP:port` 或 `:port` | 对外 HTTP 多协议诱捕面（REST、MCP、GraphQL、`DiagWorkflow`/SSE、`CustomLures`）监听地址；支持 `0.0.0.0:8080`、`:8080`、`[::]:8080` 或回环地址 |
| `-ssh-listen` | `string` | `""`（关闭） | 空串或合法数字 `IP:port` / `:port` | **可选 RFC 4253 SSH Banner + MD5 HASSH Tarpit 诱捕监听地址**（v2.5.0，如 `0.0.0.0:2222`）；内置 `DefaultMaxConns = 64`（钳制 `1..512`）、`MaxPacketBytes = 8 KiB`、`DefaultReadTimeout = 5s`、**零真实 SSH 认证/Shell/os/exec**，并与 `server.Run` 共享上下文协调优雅排空 |
| `-console` | `string` | `"127.0.0.1:8081"` | 数字回环地址或 `"off"` | 回环观测、边缘核验与 STIX 2.1 导出台监听地址（`/control/snapshot`、`/control/signals`、`/control/verdict`、`/control/verify-token`、**`/control/export/stix21`**）；强制 loopback-only |
| `-key-file` | `string` | `""` | `0600` 属主独占普通文件，32..128 URL 安全字符 | 指定观测台固定 Bearer 密钥文件；未指定时进程每次启动生成 43 字符随机临时密钥并打印到控制台；当 `-console off` 时指定 `-key-file` 将直接报错退出 |

### 2.4 `ouroboros-bridge` 与 `ouroboros-sim` 运维速查

完整参数、6 规则 `TruthGate`、Edmonds-Karp 最小割与 `SimReport` 指标契约详见 [Bridge 与 Sim 指南](bridge.md) 与 [主动防御评估体系](evaluation.md)：

```bash
# 1. 从预渗透报告编译 4 目标动态防御产物（scenario.json / nginx-defense.conf / envoy-routes.json / defense-plan.json）
./ouroboros-bridge compile -bundle ./team-run-1.bundle.json -report ./team-run-1.defense-report.json -out ./out/defense

# 2. 语义对比新旧防御计划变更
./ouroboros-bridge diff -old ./out/defense-prev -new ./out/defense -json

# 3. 消费线上 JSONL / OCSF 2004 日志闭环重排治理优先级并原子写出 governance-updated.json
./ouroboros-bridge feedback -log /var/log/ouroboros/telemetry.jsonl -governance ./team-run-1.governance.json -plan ./out/defense/defense-plan.json -out ./out/feedback

# 4. v2.5.0 零套接字 CI 回归门禁与容量压测（含 MCP + GraphQL + DiagWorkflow 6 项/战役 RAW 与 CampaignMeter）
./ouroboros-sim -scenario ./out/defense/scenario.json -campaigns 16 -workers 3 -depth 6 -max-depth 4 -mcp=true -graphql=true -diag=true -json
```

---

## 3. 场景配置契约（`config/default.json` 与 `safejson`）

### 3.1 内置默认配置示例

`config/default.go` 通过 `//go:embed default.json` 将以下场景嵌入 `config.Default`（v1.0 / v2.0 场景文件在 v2.5.0 下 **100% 向后兼容**，无需任何修改）：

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
| `product` | `string` | 非空 | 伪装产品展示名，渲染至门户首页与 OpenAPI / GraphQL 元数据 |
| `org` | `string` | 非空 | 伪装组织名称 |
| `domain` | `string` | 非空 | 伪装内部域名，嵌入 `/.env`、`/.git/config`、`/login` 与 `OrgMesh` 自动合成子域 |
| `server_header` | `string` | 非空 | 诱捕面 HTTP `Server` 响应头（默认 `nginx/1.24.0`） |
| `token_prefix` | `string` | `2..8` 位小写字母或数字 | HoneyToken 基准前缀（默认 `hlk`；启用 `-epoch-interval` 时作为纪元动态前缀基串） |
| `seed` | `uint32` | `!= 0`（范围 `1..4294967295`） | 确定性世界合成根种子，参与 `instanceSigningKey` 与 `OrgMesh` 排列派生 |
| `deep_loop_depth` | `int` | `2..64`（默认 `4`） | 首次触发 `deep_loop_engaged`（`critical`）的深度里程碑 |
| `regions` | `[]string` | `1..16` 个 | 确定性节点所属区域列表 |
| `tiers` | `[]string` | `2..16` 个 | 因果循环推进层级名称列表 |
| `services` | `[]ServiceSpec` | `2..32` 个 | 每项含 `slug`（唯一合法标识符）、`name`、`owner`、`port`（`1..65535`）、`summary` |
| `lure_accounts` | `[]LureAccount` | `1..16` 个 | 诱饵账号列表，含 `username`、`role`、`scope` |
| `cookie_name` | `string` | 可选，默认 `"app_sid"`；`2..24` 字符 `[a-z0-9_-]`（首尾 `[a-z0-9]`） | 会话 Cookie 名称 |
| `hosts` | `[]string` | 可选，`0..16` 个唯一合法域名（经 `validDomain` 校验） | 显式多主机企业拓扑域名列表；`len >= 2` 时直接驱动 `OrgMesh` 战役级 Fisher-Yates 排列 |
| **`enable_org_mesh`** | `bool` | 可选，默认 `false`（严格 `[a-z_]`，`omitempty`） | **v2.5.0 新增**：设为 `true` 且 `len(hosts) < 2` 时，基于 `domain` 自动合成 6 个 OpSec 洁净内网子域（`iam-fed` / `vault-core` / `deploy-ctrl` / `git-ops` / `ci-runner` / `bkp-archive` + `.` + `domain`，超 `96 B` 自动降级短前缀或 `[domain]`）并启用战役级防重复步进轮转 |
| `custom_lures` | `[]CustomLure` | 可选，`0..32` 项（禁止写为 `null`，未用时省略） | 自定义靶向诱饵，每项含必填 `path`（`/` 开头、`2..128` 字符）与 `body_template`（`1..2048` 字节，支持 `{{TOKEN}}`/`{{JWT}}`/`{{API_KEY}}`/`{{COOKIE_NAME}}`/`{{DOMAIN}}`/`{{PRODUCT}}`/`{{ORG}}`/`{{SERVICE_ID}}`/`{{SECRET_ID}}`/`{{DEPTH}}`），可选 `content_type`、`issue_token`、`category` |

v2.5.0 可选扩展片段示例（兼容 `safejson` 封闭 Schema，零 `null` 值）：

```json
{
  "cookie_name": "corp_sid",
  "enable_org_mesh": true,
  "custom_lures": [
    {
      "path": "/internal/debug/config",
      "content_type": "application/json; charset=utf-8",
      "body_template": "{\"domain\":\"{{DOMAIN}}\",\"jwt\":\"{{JWT}}\",\"api_key\":\"{{API_KEY}}\",\"service_id\":\"{{SERVICE_ID}}\"}",
      "issue_token": true,
      "category": "debug_config"
    }
  ]
}
```

自定义企业画像或 `ouroboros-bridge compile` 生成 `scenario.json` 后，务必先执行静态预检：

```bash
./ouroboros check \
  -scenario /etc/ouroboros/custom-corp.json \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -log-format ocsf \
  -delay-min 200ms \
  -delay-max 1200ms \
  -log /var/log/ouroboros/events.jsonl
```

---

## 4. 生产蜜网与 DMZ 部署模式

### 4.1 网络边界与隔离基线

- **隔离网段**：将 Ouroboros 部署于独立 DMZ 或蜜网 VLAN，防火墙默认拒绝其向生产内网发起任何主动出站连接；仅允许到指定 SIEM / SOAR Webhook 地址的必要出站 TCP 流量。
- **观测与核验台绝不直连公网**：`-console` 强制回环绑定（`127.0.0.1:8081`），仅面向本机边缘代理/守护进程或堡垒机 SSH 本地端口转发开放，不经由面向公网的 Nginx 暴露。

### 4.2 Nginx 反向代理 + TLS 卸载（配合 `-trust-proxy`）

在生产环境中，建议由 Nginx 终结 HTTPS/TLS 并将诱捕流量转发至仅监听本机的 Ouroboros（`-listen 127.0.0.1:8080 -trust-proxy`），或直接采用 `ouroboros-bridge compile` 生成的 Fail-Open `nginx-defense.conf` / `envoy-routes.json`：

1. **避免路径规范化抹除探测特征**：`proxy_pass http://127.0.0.1:8080;`（末尾不带 `/`）并配合 `merge_slashes off;`，确保 `%2e%2e%2f` 与双斜杠探测原文送达 Ouroboros。
2. **防止客户端伪造 `X-Forwarded-For`**：在最外层边缘代理中以 `$remote_addr` 覆写 `X-Forwarded-For`，避免攻击方注入虚假 IP 欺骗 `-trust-proxy`。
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

### 4.3 `-key-file` 密钥管理、边缘核验 API 与 MISP / OpenCTI STIX 2.1 轮询集成

生产环境应通过 `-key-file` 持久化 Bearer 密钥，防止每次重启变更临时密钥：

```bash
# 以 0600 属主独占权限生成 43 字符 URL 安全密钥
sudo install -d -m 0750 -o ouroboros -g ouroboros /etc/ouroboros /var/log/ouroboros
sudo -u ouroboros sh -c 'umask 077 && openssl rand -base64 32 | tr "+/" "-_" | tr -d "=" > /etc/ouroboros/console.key'
ls -l /etc/ouroboros/console.key
# 期望权限：-rw------- 1 ouroboros ouroboros 44 ... /etc/ouroboros/console.key
```

> `cmd/ouroboros` 启动时通过 `boundedFile` 对 `-key-file` 强制校验非 Windows 平台权限位 `mode & 0077 == 0` 且长度在 `32..128` 字符范围内（仅允许 `[A-Za-z0-9_-]`），群组或其他用户可读时直接拒绝启动。

运维人员可通过 SSH 本地隧道访问观测台（`ssh -N -L 127.0.0.1:8081:127.0.0.1:8081 ops@honeypot-dmz.internal`），同时本机边缘网关 / Sidecar / TIP 采集器可调用回环控制面全部 5 个接口：

```bash
KEY=$(cat /etc/ouroboros/console.key)

# 1) 拉取全量快照与增量信号流（支持 ETag / 304 Not Modified）
curl -i -H "Authorization: Bearer ${KEY}" http://127.0.0.1:8081/control/snapshot
curl -i -H "Authorization: Bearer ${KEY}" \
  -H 'If-None-Match: W/"signals-v2-..."' \
  "http://127.0.0.1:8081/control/signals?after=12"

# 2) 边缘网关查询单个 IP 实时风险裁决（仅允许单个合法 IP 参数）
curl -sS -H "Authorization: Bearer ${KEY}" \
  "http://127.0.0.1:8081/control/verdict?ip=203.0.113.77" | jq .

# 3) 生产网关零误报核验跨界 HoneyToken（支持 4 形态与宽限纪元 epoch_lag；限 POST 且 Body <= 4096 B）
curl -sS -X POST \
  -H "Authorization: Bearer ${KEY}" \
  -H "Content-Type: application/json" \
  -d '{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."}' \
  "http://127.0.0.1:8081/control/verify-token" | jq .
```

**MISP / OpenCTI 定时轮询 `GET /control/export/stix21` 示例（条件 ETag + 确定性 UUIDv5 去重）：**

```bash
#!/usr/bin/env bash
set -euo pipefail
KEY=$(cat /etc/ouroboros/console.key)
ETAG_FILE="/var/lib/ouroboros-tip/stix.etag"
OUT_BUNDLE="/var/lib/ouroboros-tip/ouroboros-stix21.json"
mkdir -p "$(dirname "${ETAG_FILE}")"

HDRS=(-H "Authorization: Bearer ${KEY}" -H "Accept: application/stix+json;version=2.1")
if [[ -s "${ETAG_FILE}" ]]; then
  HDRS+=(-H "If-None-Match: $(cat "${ETAG_FILE}")")
fi

# 严格回环独占且禁止查询参数；无新战役变化时返回 304 Not Modified
HTTP_CODE=$(curl -sS -D /tmp/stix.hdrs -o "${OUT_BUNDLE}.tmp" -w "%{http_code}" \
  "${HDRS[@]}" "http://127.0.0.1:8081/control/export/stix21")

if [[ "${HTTP_CODE}" == "304" ]]; then
  rm -f "${OUT_BUNDLE}.tmp"
  exit 0
fi

mv "${OUT_BUNDLE}.tmp" "${OUT_BUNDLE}"
awk 'tolower($1)=="etag:"{print $2}' /tmp/stix.hdrs | tr -d '\r' > "${ETAG_FILE}"

# 推送至 MISP（/events/upload_stix）或 OpenCTI STIX 2.1 导入器（相同态势 UUIDv5 幂等去重）
# curl -sS -X POST -H "Authorization: ${MISP_API_KEY}" \
#   -H "Content-Type: application/stix+json;version=2.1" \
#   --data-binary @"${OUT_BUNDLE}" "https://misp.internal.example/events/upload_stix"
```

**生产网关 Fail-Open 边缘核验接入要点（Nginx / Envoy 侧车）：**
- 调用 `127.0.0.1:8081/control/verdict` 与 `/control/verify-token` 应配置短超时（如 `50ms`）与 **Fail-Open** 降级（超时直通源站）；
- 若 `/control/verdict` 返回 `action == "shadow_divert"` 或 `"contain"`，静默路由至 Ouroboros 隔离上游（绝不返回惊动对手的 `403`）；
- 若真实生产 API 拦截到 `Authorization` / `X-API-Key` / `Cookie` 经 `/control/verify-token` 返回 `"valid": true`，即刻判定为 **100% 零误报跨界蜜标重放**（同时检查 `epoch_lag` 判断是否属历史缓存剧本），推送 L4 实时告警并联动 IdP 吊销会话。

### 4.4 systemd 加固服务单元

创建 `/etc/systemd/system/ouroboros.service`（建议将 `-webhook-secret` 通过 `EnvironmentFile` 以 `0600` 权限注入，避免命令行明文暴露；按需取消 `-ssh-listen` 注释以开启独立 SSH HASSH 诱捕端口）：

```ini
[Unit]
Description=Ouroboros v2.5.0 Polyglot MTD Active Defense Cyclic Honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ouroboros
Group=ouroboros
EnvironmentFile=/etc/ouroboros/secrets.env
ExecStartPre=/usr/local/bin/ouroboros check \
  -scenario /etc/ouroboros/scenario.json \
  -campaigns 512 \
  -max-depth 64 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -delay-min 150ms \
  -delay-max 900ms \
  -trust-proxy \
  -log /var/log/ouroboros/telemetry.jsonl \
  -log-format ocsf \
  -webhook https://soar.internal.example/hooks/ouroboros
ExecStart=/usr/local/bin/ouroboros serve \
  -listen 127.0.0.1:8080 \
  -ssh-listen 0.0.0.0:2222 \
  -console 127.0.0.1:8081 \
  -key-file /etc/ouroboros/console.key \
  -scenario /etc/ouroboros/scenario.json \
  -campaigns 512 \
  -max-depth 64 \
  -events 4096 \
  -idle 900 \
  -lifetime 7200 \
  -epoch-interval 1h \
  -epoch-grace 2 \
  -delay-min 150ms \
  -delay-max 900ms \
  -trust-proxy \
  -log /var/log/ouroboros/telemetry.jsonl \
  -log-format ocsf \
  -webhook https://soar.internal.example/hooks/ouroboros \
  -webhook-secret ${OUROBOROS_WEBHOOK_SECRET}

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
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ouroboros        ./cmd/ouroboros && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ouroboros-bridge ./cmd/ouroboros-bridge && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ouroboros-sim    ./cmd/ouroboros-sim

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/ouroboros /out/ouroboros-bridge /out/ouroboros-sim /usr/local/bin/
USER nonroot:nonroot
EXPOSE 8080 2222
ENTRYPOINT ["/usr/local/bin/ouroboros"]
CMD ["serve", "-listen", "0.0.0.0:8080", "-console", "off", "-log", "-", "-log-format", "ocsf"]
```

生产容器运行示例（只读根文件系统、禁用特权提升、按需开启 `-epoch-interval` 与 `-ssh-listen`）：

```bash
docker build -t ouroboros:v2.5.0 .

docker run -d --name ouroboros \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:2222:2222 \
  -v /etc/ouroboros/scenario.json:/etc/ouroboros/scenario.json:ro \
  ouroboros:v2.5.0 serve \
    -listen 0.0.0.0:8080 \
    -ssh-listen 0.0.0.0:2222 \
    -console off \
    -scenario /etc/ouroboros/scenario.json \
    -epoch-interval 1h \
    -epoch-grace 2 \
    -trust-proxy \
    -delay-min 150ms \
    -delay-max 800ms \
    -log - \
    -log-format ocsf \
    -webhook https://soar.internal.example/hooks/ouroboros
```

---

## 5. SIEM 日志采集（`-log` / `-log-format`）与 Signed Webhook v2（`-webhook` / `-webhook-secret`）

### 5.1 原生 JSONL 与 OCSF `2004` 日志接入 ELK / Loki / Splunk / Security Lake

- **原生 JSONL（`-log-format jsonl`，默认）**：每行输出一条带 `record_type`（`"event"` | `"signal"`）的标准 JSON 对象。
- **OCSF `2004` Detection Finding（`-log-format ocsf`）**：每行输出一条标准 OCSF JSON（`OCSFProduct.Version = "v2.5.0"`、`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id: 1..5`、`time` Unix ms、`src_endpoint.ip`、`finding_info` 及包含 `campaign_id` / `worker_id` / `rule` / `depth` / `honeytoken_id` 的 `unmapped` 对象），可直接送入 Amazon Security Lake、Splunk ES、Elastic Security 或被 `ouroboros-bridge feedback` 消费。

**采集与索引建议：**
- **Elastic / Filebeat**：启用 `json.keys_under_root: true` 与 `json.overwrite_keys: true`，按 `record_type` 或 `class_uid`（`2004`）路由至对应数据流。
- **Grafana Loki（Promtail / Alloy）**：仅提取低基数字段（`record_type`、`severity`、`rule` 或 `severity_id`）作为 Label，避免将高基数 `campaign_id` / `ip` 设为 Label。
- **Splunk / Amazon Security Lake**：启用 `-log-format ocsf` 开箱即用映射 `class_uid=2004`；文件日志配合 `logrotate` `copytruncate` 与 `create 0600 ouroboros ouroboros`。

### 5.2 Signed Webhook v2 协议与 SOAR / WAF 主动响应编排

当配置 `-webhook` 时，Ouroboros 对每条新生成的 `engine.Signal` 异步发送 **`WebhookPayload`**（平铺内嵌全部 `Signal` 字段保持 100% 向下兼容，同时携带 `schema_version: "ouroboros.webhook.v2"`、`delivery_id`、`timestamp`、`confidence_tier`、`worker_count`、`correlated_ips`）：

- **请求头契约**：
  - `Content-Type: application/json`、`User-Agent: Ouroboros-Alert/1.0`
  - `X-Ouroboros-Event: <rule>`、`X-Ouroboros-Severity: <severity>`
  - `X-Ouroboros-Confidence-Tier: <L1|L2|L3|L4>`
  - `X-Ouroboros-Delivery-Id: del-<campaignID>-<seq>`
  - `X-Ouroboros-Timestamp: <unix_seconds>`
  - **`X-Ouroboros-Signature-256: sha256=<hex>`**（配置 `-webhook-secret` 时输出，计算 `HMAC-SHA256(secret, raw_body)`）
- **非阻塞丢弃与降级语义**：缓冲容量 `256` 条、单次超时 `3s`，队列满丢弃最新告警并递增 `total.webhook_dropped`，失败递增 `total.webhook_errors`，`Store.Close()` 最多等待 `2s` 排空。

**SOAR 接收端验签示例（Python / OpenSSL 逻辑等价于 `engine.VerifyWebhookSignature`）：**

```python
import hashlib, hmac

def verify_ouroboros_webhook(secret: str, raw_body: bytes, sig_header: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header)
```

**推荐 L1–L4 SOAR / WAF 分级响应剧本：**

| 触发信号（`X-Ouroboros-Event`） | 置信层级 | 建议自动化处置动作 |
|---|---|---|
| `multi_worker_correlation` / `deep_loop_engaged` | `L4`（`critical`） | 直接读取载荷内联的 **`correlated_ips`**（无需二次回查），通知边缘 WAF 对生产面实施隔离、联动 IdP 吊销可疑会话并拉起 SOC P1 工单 |
| `honeytoken_redeemed` / `stateful_chain_pivot` | `L3`（`medium`/`high`） | 将会话切入 Fail-Open 影子路由持续消耗预算，并检索生产面是否存在同令牌跨界重放 |
| `exploit_probe_captured` | `L2`（`medium`） | 写入威胁狩猎视图（含 GraphQL 与 SSH HASSH 探测指纹）并对脆弱入口开启轻摩擦观测 |
| `recon_lure_hit` / `honeytoken_issued` | `L1`（`low`） | 归档基线遥测，供 `ouroboros-bridge feedback` 闭环聚合 |

### 5.3 下沉链路健康监控

通过观测台 `/control/snapshot` 持续巡检 `sinks`（`log_format`、`webhook_signed`）与 `total` 计数器（含 `defender_exec_us`、`stall_ms`、`client_aborts`）：
- `total.log_dropped > 0`：检查磁盘 I/O 或容器日志驱动吞吐。
- `total.webhook_dropped > 0` 或 `total.webhook_errors > 0`：排查 SOAR 接收端可达性与耗时（建议 `< 200ms` 异步响应 `202 Accepted`）。

---

## 6. 相关文档

- v2.5.0 五大新能力算法、路由与实测示例详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 安全边界、物理隔离与合规声明详见 [安全边界与合规](../SECURITY.md)。
- `ouroboros-bridge` 编译器与 `ouroboros-sim` 回归工具详见 [Bridge 与 Sim 指南](bridge.md)。
- 架构分层、锁边界与 OCSF/Webhook/STIX/Verdict 契约详见 [系统架构与包契约](architecture.md)。
- 16 步回放剧本、`CampaignMeter` 与 `ouroboros-sim` 自动化验收详见 [主动防御评估体系](evaluation.md)。
