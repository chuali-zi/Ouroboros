# Ouroboros v4.0.0 构建、配置与生产部署指南

> 导航：[产品总览](../README.md) · [安全边界与合规](../SECURITY.md) · [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md) · [外带 DNS 与迷宫手册](dns-and-labyrinth.md) · [数据面协议诱捕手册](data-decoys.md) · [可观测性与生产部署手册](observability-and-deploy.md) · [量化性能基准报告](benchmarks.md) · [离线场景编译器](forge.md) · [Fail-Open 边缘代理](edge-proxy.md) · [多协议 MTD 与 STIX 2.1](polyglot-mtd.md) · [产品需求文档](prd.md) · [ARTEX 威胁模型](threat-model-artex.md) · [系统架构与包契约](architecture.md) · [欺骗面与因果循环](deception-design.md) · [Bridge 与 Sim 指南](bridge.md) · [主动防御评估体系](evaluation.md) · [技术创新总纲](innovations/README.md) · [全景技术调研](landscape/README.md)

本文档提供 **Ouroboros v4.0.0** **5 枚零依赖二进制**（全线统一 **`v4.0.0`**：`ouroboros`、`ouroboros-bridge`、`ouroboros-edge`、`ouroboros-forge`、`ouroboros-sim`）的离线构建与多架构可复现发版、全量 CLI 参数契约（含 `-fed-listen`/`-fed-peers`/`-fed-key-file`/`-node-id`、`ouroboros forensics` 子命令与 `-redis-listen`/`-pg-listen`/`-dns-listen`）、`config/default.json` 与 **4 套行业预设场景（`config/presets/`）**规范，以及 `deploy/` 生产编排套件、`ouroboros-edge` 零停机热重载（`SIGHUP` + `POST /edge/reload`）、Console UI v4.0、OpenMetrics（`/control/metrics` 49 族 55 序列 & `/edge/metrics` 13 族 13 序列，共 **62 族 / 68 序列**）、SSE `/control/verdicts/stream`、STIX 2.1 / Sigma v2 YAML / IOC JSON & CSV、OCSF `2004`（`v4.0.0`）与 Signed Webhook v2 运维实践。

> **100% 向后兼容承诺（`v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3 -> v4.0.0`）**：升级至 `v4.0.0` 无需修改既有 `scenario.json`、`/control/snapshot` 或 `/edge/stats` 消费方、既有 `ouroboros-bridge` 流水线或 CLI 退出码契约；`-ssh-listen`、`-redis-listen`、`-pg-listen`、`-dns-listen` 与 `-fed-listen`/`-fed-peers` 默认均关闭。

---

## 1. 源码构建与多架构可复现发版（5 枚纯标准库零依赖二进制）

Ouroboros v4.0.0 严格仅依赖 **Go 1.22+ 标准库**（`go.mod` 无任何外部包依赖，无需 CGO），可在离线环境直接产出全部 5 枚单文件静态二进制，或直接运行内置发版脚本 `deploy/scripts/build-release.sh` 生成多架构二进制与确定性 `SHA256SUMS.txt`：

```bash
# 方式 A：本地快速构建全部 5 枚二进制
go build -trimpath -o ouroboros        ./cmd/ouroboros
go build -trimpath -o ouroboros-bridge ./cmd/ouroboros-bridge
go build -trimpath -o ouroboros-edge   ./cmd/ouroboros-edge
go build -trimpath -o ouroboros-forge  ./cmd/ouroboros-forge
go build -trimpath -o ouroboros-sim    ./cmd/ouroboros-sim

# 方式 B：一键多架构可复现静态发版（默认 VERSION=v4.0.0, linux/amd64, linux/arm64, darwin/arm64 + SHA256SUMS.txt）
./deploy/scripts/build-release.sh

# 或仅构建单架构并校验 SHA-256 清单
TARGETS="linux/amd64" OUT_DIR="dist/v4.0.0-linux" ./deploy/scripts/build-release.sh
(cd dist/v4.0.0-linux && sha256sum -c SHA256SUMS.txt)
```

验证构建结果：

```bash
./ouroboros version
./ouroboros-bridge version
./ouroboros-edge version
./ouroboros-forge version
./ouroboros-sim version
# 全部 5 枚二进制统一输出：v4.0.0 <go-version> <os>/<arch>
```

---

## 2. 完整 CLI 参考

### 2.1 `ouroboros` 主引擎子命令总览

`ouroboros` 提供 **5 个**子命令：`serve`、`check`、**`forensics`（v4.0.0 新增）**、`demo`、`version`。所有子命令均不接受未声明的位置参数，且启动前严格校验参数边界。

| 子命令 | 用途 | 示例 |
|---|---|---|
| `ouroboros version` | 输出版本号（`v4.0.0`）、Go 编译器版本与目标平台 | `ouroboros version` |
| `ouroboros demo [-out observation.html]` | 运行零套接字 **16 步**多 Worker（含 MCP JSON-RPC 跨协议）确定性回放并生成自包含离线 HTML 报告（`-out -` 写往 stdout；文件路径采用 `O_CREATE\|O_EXCL` 防止误覆盖） | `ouroboros demo -out report.html` |
| `ouroboros check [flags]` | 编译并校验内置、行业预设或自定义 `-scenario` 配置、纪元轮转参数与全部引擎限额/下沉参数，不打开任何网络端口 | `ouroboros check -scenario config/presets/finops-gateway.json -epoch-interval 1h -epoch-grace 2 -log-format ocsf` |
| `ouroboros serve [flags]` | 启动对外 HTTP / 合成 AI 网关 & RAG / Git & S3 迷宫诱捕面（`-listen`）、可选 SSH / Redis / PG / UDP DNS 诱捕面、**可选多节点 HMAC 联邦（`-fed-*`）**与独立 Console UI v4.0 回环台（`-console`），支持 `SIGINT`/`SIGTERM` 协调优雅停机 | `ouroboros serve -listen 127.0.0.1:8080 -fed-listen 10.0.1.10:8444 -fed-peers https://10.0.1.11:8444/federation/ingest -fed-key-file /etc/ouroboros/fed.key -node-id dmz-node-a -console 127.0.0.1:8081` |
| **`ouroboros forensics [flags]`** *(v4.0.0)* | 离线流式分析 native JSONL 或 OCSF `2004` 日志、执行全部 9 项 MITRE ATT&CK 映射与 ADCR 复盘并导出 4 种确定性报告（退出码 `0`=成功、`2`=参数非法、`1`=文件/I/O/符号链接错误；详见 [联邦与取证手册 §3](federation-and-forensics.md#3-离线全链路取证与-mitre-attck-映射引擎internalforensics--ouroboros-forensics)） | `ouroboros forensics -in /var/log/ouroboros/events.jsonl -format markdown -out ./report.md` |

### 2.2 `check` 与 `serve` 共享参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-scenario` | `string` | `""` | 普通文件，≤ `32 KiB`（拒符号链接） | 自定义或行业预设（`config/presets/*.json`）场景路径（可由 `ouroboros-forge` 或 `ouroboros-bridge` 编译）；留空时使用内嵌 `config/default.json` |
| `-campaigns` | `int` | `256` | `1..4096` | 内存中最大活跃战役数；满载时先清理过期战役，再 LRU 淘汰最久未活跃的未 `pinned` 战役 |
| `-max-depth` | `int` | `64` | `4..1024` | 因果深度达到该阈值后执行平滑周期滚动（`effectiveTier = (depth % max_depth) + 1`、`Cycles++`），永不返回 `429` |
| `-events` | `int` | `2048` | `64..16384` | 内存事件环形缓冲区容量 |
| `-idle` | `int` | `900` | `1..86400`（秒） | 单战役空闲过期时长 |
| `-lifetime` | `int` | `7200` | `idle..86400`（秒） | 单战役绝对生命周期上限 |
| `-delay-min` | `time.Duration` | `0` | `0..10s` | 两阶段锁外 Tarpit 与 SSH/Redis/PostgreSQL 握手延迟下限（如 `150ms`） |
| `-delay-max` | `time.Duration` | `0` | `delay-min..15s` | 两阶段锁外 Tarpit 与协议诱捕延迟上限（如 `900ms`）；启用后 HTTP 诱捕服务 `WriteTimeout` 自动上调至 `delayMax + 8s` |
| `-epoch-interval` | `time.Duration` | `0`（关闭） | `0` 或 `1m..24h` | `EpochWindow` 动态目标轮转周期：启用后按槽经 HMAC-SHA256 轮转 HoneyToken 前缀、签发密钥与 `/api/e<6hex>/...` 动态挂载点 |
| `-epoch-grace` | `int` | `2` | 启用轮转时 `1..6`；关闭时 `0..6` | `EpochWindow` 历史宽限槽数量：在宽限期内旧纪元令牌与路由在 HTTP/AI 网关/Redis/PG/UDP DNS 持续验签有效，并记录 `epoch_lag` |
| `-trust-proxy` | `bool` | `false` | `true` / `false` | 是否信任反代（如 `ouroboros-edge` / Nginx）注入的 `X-Forwarded-For` 与 `X-Real-IP`；直连公网时**必须保持 `false`** |
| `-log` | `string` | `""` | 文件路径或 `"-"` | 结构化遥测与信号日志路径（`O_CREATE\|O_APPEND\|O_WRONLY`，模式 `0600`；`"-"` 输出至 stdout） |
| `-log-format` | `string` | `"jsonl"` | `"jsonl"` \| `"ocsf"` | 日志输出格式：`"jsonl"` 为原生 `record_type` 封装；`"ocsf"` 输出 **OCSF Detection Finding `class_uid: 2004`** NDJSON（**`v4.0.0`**） |
| `-webhook` | `string` | `""` | 合法 `http://` 或 `https://` URL | 异步非阻塞 Signed Webhook v2 告警目标地址 |
| `-webhook-secret` | `string` | `""` | 任意非空密钥字符串 | 启用 Webhook v2 HMAC-SHA256 签名（`X-Ouroboros-Signature-256: sha256=<hex>`）；进程日志与检查输出**绝不回显该密钥明文** |

### 2.3 `serve` 专属参数契约

| 参数 | 类型 | 默认值 | 有效范围 / 约束 | 说明 |
|---|---|---|---|---|
| `-listen` | `string` | `"127.0.0.1:8080"` | 合法数字 `IP:port` 或 `:port` | 对外 HTTP 多协议、合成 AI 网关/RAG、云原生与深度 Git/S3 迷宫诱捕面监听地址 |
| `-ssh-listen` | `string` | `""`（关闭） | 空串或合法数字 `IP:port` / `:port` | 可选 RFC 4253 SSH Banner + MD5 HASSH Tarpit 诱捕监听地址（`MaxConns = 64`、零认证/Shell/`os/exec`） |
| `-redis-listen` | `string` | `""`（关闭） | 空串或合法数字 `IP:port` / `:port` | 可选纯 Go Redis RESP2/RESP3 诱捕监听地址（如 `0.0.0.0:6379`；签发 `ChannelRedis = 16`） |
| `-pg-listen` | `string` | `""`（关闭） | 空串或合法数字 `IP:port` / `:port` | 可选纯 Go PostgreSQL v3.0 线缆协议诱捕监听地址（如 `0.0.0.0:5432`；签发 `ChannelPostgres = 17`、写拒绝 `42501`） |
| `-dns-listen` | `string` | `""`（关闭） | 空串或合法数字 UDP `IP:port` / `:port` | 可选纯 Go RFC 1035 UDP DNS 外带金丝雀诱捕监听地址（如 `0.0.0.0:5353`；签发 `ChannelDNS = 18`） |
| **`-fed-listen`** *(v4.0.0)* | `string` | `""`（关闭） | 空串或合法数字 `IP:port` / `:port` | 可选多节点 HMAC 联邦入站监听地址（如 `10.0.1.10:8444`，仅服务 `POST /federation/ingest`，连接槽 `32`，须限定私有私网） |
| **`-fed-peers`** *(v4.0.0)* | `string` | `""`（关闭） | 逗号分隔 `http://` 或 `https://` URL，最多 `32` 个 | 可选对等联邦节点地址列表（自动补全 `/federation/ingest`，禁 userinfo/query/fragment） |
| **`-fed-key-file`** *(v4.0.0)* | `string` | `""` | `0600`/`0400` 属主独占普通文件（拒符号链接、`32..128 B`） | 集群共享 HMAC-SHA256 密钥文件；**启用 `-fed-listen` 或 `-fed-peers` 时必填**，未启用联邦时单独传入将报错 |
| **`-node-id`** *(v4.0.0)* | `string` | `""`（自动派生） | `1..128` 可打印非空白 ASCII | 联邦节点唯一标识，留空时默认派生为 `<slug>-<host>-<worldID[:6]>` |
| `-console` | `string` | `"127.0.0.1:8081"` | 数字回环地址或 `"off"` | 回环观测（Console UI v4.0）、边缘核验、SSE `/control/verdicts/stream`、STIX 2.1、Sigma v2 YAML / IOC JSON & CSV 与 **OpenMetrics `GET /control/metrics`（49 指标族 55 序列）** 台（连接槽 `32`） |
| `-key-file` | `string` | `""` | `0600` 属主独占普通文件，32..128 URL 安全字符 | 观测台固定 Bearer 密钥文件（可供 `ouroboros-edge` 与 Prometheus 共用）；`-console off` 时指定将报错 |

### 2.4 `ouroboros-forge`、`ouroboros-edge`、`ouroboros-bridge` 与 `ouroboros-sim` 运维速查

完整参数与工程细节请参阅 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)、[外带 DNS 与迷宫手册](dns-and-labyrinth.md)、[数据面协议诱捕手册](data-decoys.md)、[可观测性与生产部署手册](observability-and-deploy.md)、[离线场景编译器指南](forge.md)、[Fail-Open 边缘代理指南](edge-proxy.md)、[Bridge 与 Sim 指南](bridge.md) 及 [主动防御评估体系](evaluation.md)：

```bash
# 1. ouroboros-forge：从 OpenAPI 3.0 / Swagger 2.0 / 路由清单离线编译 OpSec 洁净 scenario.json（<= 32 KiB）
./ouroboros-forge compile -input ./api-spec.json -domain corp-ops.internal -enable-org-mesh -out ./out/scenario.json

# 2. ouroboros-bridge v4.0.0：结合治理退场编译 4 目标产物、7 项离线 preflight 闸门、diff 退场合并与遥测 feedback
./ouroboros-bridge compile -bundle ./team-run-1.bundle.json -report ./team-run-1.defense-report.json \
  -governance ./team-run-1.governance.json -out ./out/defense
./ouroboros-bridge preflight -dir ./out/defense -governance ./team-run-1.governance.json
./ouroboros-bridge diff -old ./out/defense-prev -new ./out/defense -retire-out ./team-run-1.governance.json -json
./ouroboros-bridge feedback -log /var/log/ouroboros/telemetry.jsonl -governance ./team-run-1.governance.json -plan ./out/defense/defense-plan.json -out ./out/feedback

# 3. ouroboros-edge v4.0.0：校验并启动 Fail-Open 代理，支持 SIGHUP 或 POST /edge/reload 零停机原子策略热重载
./ouroboros-edge check -plan ./out/defense -allowlist "127.0.0.1/32,10.0.0.0/8"
./ouroboros-edge serve -listen 0.0.0.0:8000 -origin http://127.0.0.1:9000 -decoy http://127.0.0.1:8080 \
  -plan ./out/defense -console http://127.0.0.1:8081 -key-file /etc/ouroboros/console.key -admin 127.0.0.1:8001

# 4. ouroboros-sim v4.0.0：全栈 10 项专项 CI 回归门禁（含 AI 网关/RAG 与双节点 HMAC 联邦）
./ouroboros-sim -scenario config/presets/finops-gateway.json -campaigns 16 -workers 3 -depth 6 -max-depth 4 \
  -mcp=true -graphql=true -diag=true -cloud=true -redis=true -pg=true -dns=true -labyrinth=true \
  -ai-gateway=true -federation=true -json
```

---

## 3. 场景配置契约（`config/default.json`、4 套行业预设与 `safejson`）

### 3.1 内置默认配置与 4 套开箱行业预设

`config/default.go` 通过 `//go:embed default.json` 将以下场景嵌入 `config.Default`（**`v1.0 / v2.0 / v2.5 / v3.0 / v3.1 / v3.2 / v3.3` 场景文件在 `v4.0.0` 下 100% 向后兼容**，无需任何修改）。此外，`config/presets/` 内置 4 套开箱行业预设（全量经 `config/presets_test.go` 验证 `< 4 KiB`、`enable_org_mesh: true`、3 条靶向诱饵及 100% OpSec 零泄露，完整对照见 [可观测性与生产部署手册 §3](observability-and-deploy.md#3-configpresets-四套行业预设场景)）：

- `config/presets/finops-gateway.json`（Meridian Clearing Fabric / `meridian-pay.internal` / `mpay` / `nginx/1.26.1`）
- `config/presets/saas-idp-mesh.json`（Vanguard Auth Mesh / `vanguard-idp.internal` / `vgid` / `envoy`）
- `config/presets/ai-model-hub.json`（Aether Model Fabric / `aether-ml.internal` / `amlx` / `nginx/1.25.4`）
- `config/presets/k8s-platform-ops.json`（Stratos Cluster Ops / `stratos-k8s.internal` / `sk8s` / `Caddy`）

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

### 4.3 `-key-file` 密钥管理、SSE 判别总线订阅、`ouroboros-forge` / `ouroboros-edge` 编排与 STIX 2.1 轮询

生产环境应通过 `-key-file` 持久化 Bearer 密钥，防止每次重启变更临时密钥（同一 `0600` 密钥文件可由同机的 `ouroboros` 与 `ouroboros-edge` 共享）：

```bash
# 以 0600 属主独占权限生成 43 字符 URL 安全密钥
sudo install -d -m 0750 -o ouroboros -g ouroboros /etc/ouroboros /var/log/ouroboros
sudo -u ouroboros sh -c 'umask 077 && openssl rand -base64 32 | tr "+/" "-_" | tr -d "=" > /etc/ouroboros/console.key'
ls -l /etc/ouroboros/console.key
# 期望权限：-rw------- 1 ouroboros ouroboros 44 ... /etc/ouroboros/console.key
```

> `cmd/ouroboros` 与 `cmd/ouroboros-edge` 启动时均强制校验 `-key-file` 为普通文件（拒绝符号链接）且 Unix 权限位满足 `mode & 0077 == 0`（`0600`），群组或其他用户可读时直接拒绝启动。

运维人员可通过 SSH 本地隧道访问观测台（`ssh -N -L 127.0.0.1:8081:127.0.0.1:8081 ops@honeypot-dmz.internal`），同时本机边缘网关 / Sidecar / Prometheus / TIP 采集器可调用回环控制面全部 **10 个**接口：

```bash
KEY=$(cat /etc/ouroboros/console.key)

# 1) 拉取全量快照与增量信号流（支持 ETag / 304 Not Modified）
curl -i -H "Authorization: Bearer ${KEY}" http://127.0.0.1:8081/control/snapshot
curl -i -H "Authorization: Bearer ${KEY}" \
  -H 'If-None-Match: W/"signals-v2-..."' \
  "http://127.0.0.1:8081/control/signals?after=12"

# 2) 边缘网关查询单个 IP 实时风险裁决（含联邦合并）与跨界令牌零误报核验（覆盖全部 21 通道与宽限纪元）
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/verdict?ip=203.0.113.77" | jq .
curl -sS -X POST -H "Authorization: Bearer ${KEY}" -H "Content-Type: application/json" \
  -d '{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."}' \
  "http://127.0.0.1:8081/control/verify-token" | jq .

# 3) 实时订阅回环 SSE 判别总线（并发订阅上限 16 × 64 缓冲槽，满载返回 503）
curl -sS -N -H "Authorization: Bearer ${KEY}" -H "Accept: text/event-stream" \
  "http://127.0.0.1:8081/control/verdicts/stream"

# 4) 采集原生 OpenMetrics（v4.0.0：49 指标族 55 条固定低基数序列，无 ETag/304）
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/metrics" | head -n 25

# 5) 一键导出 SOC 检测规则（Sigma v2 YAML）与结构化 IOC（JSON & OWASP 防注入 CSV，均支持弱 ETag/304）
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/export/sigma" -o ouroboros-sigma-rules.yml
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/export/iocs.json" | jq '{schema_version, total}'
curl -sS -H "Authorization: Bearer ${KEY}" "http://127.0.0.1:8081/control/export/iocs.csv" | head -n 5
```

**`ouroboros-forge` + `ouroboros-edge` 生产部署与零停机热重载模式（v4.0.0 推荐）：**

1. **零预渗透快速克隆业务诱捕面（`ouroboros-forge`）或直接启用行业预设（`config/presets/`）**：可直接加载 `config/presets/{finops-gateway,saas-idp-mesh,ai-model-hub,k8s-platform-ops}.json`，或通过 `ouroboros-forge compile` 生成 `<= 32 KiB` 且零品牌泄露的场景，随后经 `ouroboros check` 与 `ouroboros-sim` 全开 10 项门禁验收上线（详见 [离线场景编译器指南](forge.md)）。
2. **原生 Fail-Open L1–L4 影子分流与零停机热重载（`ouroboros-edge v4.0.0`）**：将 `ouroboros-edge` 部署在业务源站与 Ouroboros 诱捕面之前，先通过 `ouroboros-bridge preflight -dir ./out/defense` 验收编译产物，再挂载 `defense-plan.json` 并连接本机 `-console http://127.0.0.1:8081` + `0600` `-key-file`：
   - 首发灰度建议以 **`-mode alert-only`** 启动，通过回环 `GET /edge/stats` 与 **`GET /edge/metrics`（13 指标族 13 序列）**（`-admin 127.0.0.1:8001`）核对无误后再切换 `-mode enforce`；
   - 后续每当 `defense-plan.json` 更新，**无需重启进程**：直接发送 `SIGHUP`（`systemctl reload ouroboros-edge`）或调用回环 **`POST http://127.0.0.1:8001/edge/reload`** 完成 `atomic.Pointer[Policy]` 原子切换，坏策略报错时旧策略继续在线保活（完整规范见 [Fail-Open 边缘代理指南](edge-proxy.md) 与 [外带 DNS 与迷宫手册 §4](dns-and-labyrinth.md#4-ouroboros-edge-零停机原子策略热重载)）。

**MISP / OpenCTI 定时轮询 `GET /control/export/stix21` 示例（条件 ETag + 确定性 UUIDv5 去重，含 `"ssh-decoy"`/`"redis-decoy"`/`"pg-decoy"`/`"dns-decoy"`/`"ai-gateway-decoy"` 标签；Console UI v4.0 亦内置 STIX / Sigma / IOC 一键下载）：**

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

### 4.4 官方生产编排套件（`deploy/`：systemd、Docker Compose 与 Kubernetes Kustomize）

仓库 **`deploy/`** 目录内置全套生产级部署模板（完整拓扑、Console UI v4.0、Prometheus **18 条内置告警规则**与全部参数剖析见 **[可观测性与生产部署手册 §2](observability-and-deploy.md#2-deploy-生产编排套件与共享回环拓扑)**）：

| 编排形态 | 仓库官方文件 | 核心安全与运维要点 |
| :--- | :--- | :--- |
| **Linux `systemd`** | `deploy/systemd/ouroboros.service`、`deploy/systemd/ouroboros-edge.service` | 共享 `ouroboros:ouroboros` 用户与 `UMask=0077` 合法共读 `0600 /etc/ouroboros/console.key`（含可选跨节点联邦 `-fed-*` 参数注释示例）；含 `ExecStartPre` 静态预检、`ExecReload=/bin/kill -HUP $MAINPID` 零停机热重载与全套最小权限硬化指令 |
| **Docker & Compose（共享回环全栈）** | `deploy/Dockerfile`、`deploy/docker-compose.yml`、`deploy/prometheus/{prometheus,alerts}.yml` | `golang:1.22` → `gcr.io/distroless/static-debian12:nonroot`（`v4.0.0`，打包 5 枚二进制 + 4 套 `config/presets/`，`USER 65532:65532`）；`ouroboros-edge` 与 `prometheus` 经 `network_mode: "service:ouroboros"` 共享回环，绝不对外暴露 `8081`/`8001`；预留注释化的 `6379`/`5432`/`5353/udp` 与可选联邦 `8444` 按需启用 |
| **Kubernetes Kustomize（7 份清单）** | `deploy/k8s/{namespace,configmap-scenario,deployment-ouroboros,deployment-edge,service,networkpolicy,kustomization}.yaml` | 强制 Pod Security `restricted`；`scenario.json` 用 `subPath` 绕过 `..data` 符号链接；`prepare-console-key` initContainer 将 Secret 拷入 RAM `emptyDir` 并设 `65532:65532` + `0600`（附可选跨节点联邦参数注释）；`Service` 绝不暴露 `8081`/`8001`；3 条 `NetworkPolicy` 默认全拒绝 |
| **多架构可复现发版** | `deploy/scripts/build-release.sh`（`0755`） | `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags="-s -w"` 构建全部 5 枚二进制（默认 `VERSION=v4.0.0`）并生成确定性 `SHA256SUMS.txt` |

**快速落地命令：**

```bash
# 1) Linux systemd（以官方硬化单元文件部署双服务，支持 systemctl reload ouroboros-edge 热重载）
sudo cp deploy/systemd/ouroboros.service deploy/systemd/ouroboros-edge.service /etc/systemd/system/
sudo cp config/presets/finops-gateway.json /etc/ouroboros/scenario.json
sudo systemctl daemon-reload
sudo systemctl enable --now ouroboros ouroboros-edge

# 2) Docker Compose（含 ouroboros + ouroboros-edge + prometheus + 内网示例 origin）
mkdir -p ./deploy/secrets
(umask 077 && openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > ./deploy/secrets/console.key)
sudo chown 65532:65532 ./deploy/secrets/console.key && sudo chmod 0600 ./deploy/secrets/console.key
OUROBOROS_PRESET=finops-gateway docker compose -f deploy/docker-compose.yml up --build -d

# 3) Kubernetes Kustomize（需先创建 ouroboros-console-key Secret）
kubectl apply -f deploy/k8s/namespace.yaml
KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
kubectl -n ouroboros create secret generic ouroboros-console-key --from-literal=console.key="${KEY}"
kubectl apply -k deploy/k8s
```

---

## 5. SIEM 日志采集（`-log` / `-log-format`）、离线取证、Signed Webhook v2 与 Prometheus 监控

### 5.1 原生 JSONL、OCSF `2004` 日志与 `ouroboros forensics` 离线取证

- **原生 JSONL（`-log-format jsonl`，默认）**：每行输出一条带 `record_type`（`"event"` | `"signal"`）的标准 JSON 对象。
- **OCSF `2004` Detection Finding（`-log-format ocsf`）**：每行输出一条标准 OCSF JSON（**`OCSFProductVersion = "v4.0.0"`**、`class_uid: 2004`、`category_uid: 2`、`type_uid: 200401`、`activity_id: 1`、`severity_id: 1..5`、`time` Unix ms、`src_endpoint.ip`、`finding_info` 及 `unmapped` 对象），可直接送入 Amazon Security Lake、Splunk ES、Elastic Security，或直接供 `ouroboros forensics` 离线取证与 `ouroboros-bridge feedback` 消费。

**采集与索引建议：**
- **Elastic / Filebeat**：启用 `json.keys_under_root: true` 与 `json.overwrite_keys: true`，按 `record_type` 或 `class_uid`（`2004`）路由至对应数据流。
- **Grafana Loki（Promtail / Alloy）**：仅提取低基数字段（`record_type`、`severity`、`rule` 或 `severity_id`）作为 Label，避免将高基数 `campaign_id` / `ip` 设为 Label。
- **Splunk / Amazon Security Lake & 离线复盘**：启用 `-log-format ocsf` 开箱即用映射 `class_uid=2004`；配合 `logrotate` `copytruncate` 与 `create 0600 ouroboros ouroboros`，归档日志可直接运行 `ouroboros forensics -in <archive.jsonl> -format markdown|json|sigma|iocs-csv` 输出确定性取证报告。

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
| `multi_worker_correlation` / `deep_loop_engaged` | `L4`（`critical`） | 直接读取载荷内联的 **`correlated_ips`**（含 HTTP/AI 网关↔Redis/PostgreSQL/UDP DNS 跨协议横向移动），经多节点 HMAC 联邦与 `ouroboros-edge` SSE 全集群实时分流，或导出 Sigma/IOC 下发封禁、联动 IdP 吊销会话并拉起 SOC P1 工单 |
| `honeytoken_redeemed` / `stateful_chain_pivot` | `L3`（`medium`/`high`） | 通过 `ouroboros-edge` 静默切入 Fail-Open 影子路由持续消耗预算，并检索生产面是否存在同令牌跨界重放 |
| `exploit_probe_captured` | `L2`（`medium`） | 写入威胁狩猎视图（含 GraphQL、深度 Git/S3、云 IMDS/K8s、SSH HASSH、Redis、PostgreSQL 与 UDP DNS），自动进入跨节点联邦同步 |
| `recon_lure_hit` / `honeytoken_issued` | `L1`（`low`） | 归档基线遥测（含合成 AI 网关/RAG 侦察），供 `ouroboros forensics` 与 `ouroboros-bridge feedback` 闭环聚合 |

### 5.3 下沉链路与 Prometheus OpenMetrics 健康监控

推荐直接挂载 `deploy/prometheus/{prometheus,alerts}.yml`（含 **18 条内置告警规则**）抓取回环 `GET /control/metrics`（**49 族 55 序列**）与 `GET /edge/metrics`（**13 族 13 序列**，总计 **62 族 / 68 序列**），或在 **Console UI v4.0** 中使用 OpenMetrics 实时预览抽屉巡检：
- **`ouroboros_ai_gateway_probes_total`** / **`ouroboros_friction_tokens_inflated_total`**：合成 AI 网关/RAG 探测与认知摩擦膨胀监控（对应 `OuroborosAIGatewayDecoyProbed` 告警）。
- **`ouroboros_federation_verdicts_ingested_total`** / **`ouroboros_federation_verdicts_active`**：跨节点联邦裁决同步与活跃免疫监控（对应 `OuroborosFederationVerdictsActive` 告警）。
- `ouroboros_redis_probes_total` / `ouroboros_pg_probes_total` / `ouroboros_dns_probes_total`：数据面与外带 DNS 探测增量（对应 `OuroborosRedisDecoyProbed`、`OuroborosPGDecoyProbed`、`OuroborosDNSDecoyProbed` 告警）。
- `ouroboros_edge_policy_reload_errors_total`：Edge 热重载失败计数（对应 `critical` 告警 `OuroborosEdgePolicyReloadFailed`，触发时旧策略仍在线，可立刻执行 `ouroboros-edge check` 排障）。
- `ouroboros_sink_log_dropped_total`、`ouroboros_sink_webhook_dropped_total`、`ouroboros_sink_webhook_errors_total`、`ouroboros_verdict_stream_dropped_total`、`ouroboros_edge_sse_connected == 0` 或 `ouroboros_edge_breaker_open == 1`：排查下沉背压、本机 Console 连通性或大面积分流熔断。

---

## 6. 相关文档

- 多节点 HMAC 联邦裁决网、认知摩擦自适应、合成 AI 网关/RAG 与 `ouroboros forensics` 详见 [联邦裁决、AI 网关与离线取证手册](federation-and-forensics.md)。
- UDP DNS 外带金丝雀、深度 Git/S3 循环迷宫、Edge 原子热重载与 SOC Sigma/IOC 导出详见 [外带 DNS 与迷宫手册](dns-and-labyrinth.md)。
- Redis RESP2/RESP3 与 PostgreSQL v3.0 数据面诱捕详见 [数据面协议诱捕手册](data-decoys.md)。
- OpenMetrics 全部 **49 + 13 = 62 指标族（68 序列）**、Console UI v4.0、**18 条 Prometheus 告警**、`deploy/` 全栈编排与 4 套行业预设详解见 [可观测性与生产部署手册](observability-and-deploy.md)。
- 全部 **12 包 39 项微基准**与 `ouroboros-sim v4.0.0` 吞吐/ADCR 实测详见 [量化性能基准报告](benchmarks.md)。
- 离线 OpenAPI / Swagger 场景编译器详见 [离线场景编译器指南（ouroboros-forge）](forge.md)。
- Fail-Open L1–L4 影子分流边缘代理详见 [Fail-Open 边缘代理指南（ouroboros-edge）](edge-proxy.md)。
- 多协议 MTD 与 STIX 2.1 工程规范详见 [多协议 MTD 与 STIX 2.1 指南](polyglot-mtd.md)。
- 安全边界、物理隔离与合规声明详见 [安全边界与合规](../SECURITY.md)。
- `ouroboros-bridge`（Auto-Retire & `preflight`）与 `ouroboros-sim v4.0.0` 回归工具详见 [Bridge 与 Sim 指南](bridge.md)。
- 架构分层、**22/22 有测 Go 包** Import DAG、三级锁序与 OpenMetrics/SSE/OCSF/SOC 契约详见 [系统架构与包契约](architecture.md)。
- `ouroboros-sim v4.0.0`、**39 项微基准**与全仓 **16 个原生 Go `func Fuzz*`** 验收详见 [主动防御评估体系](evaluation.md)。
